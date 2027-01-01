package com.qhen.system;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.database.ContentObserver;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.PowerManager;
import android.provider.Settings;
import android.util.Log;

/**
 * Optionally turns Wi-Fi off while the device sleeps on battery and restores it on wake. Runs on
 * its own thread so Wi-Fi service calls never delay the hub sleep sequence.
 */
public final class QHenSleepWifiController implements QHenExtension, SleepWifiPolicy.Device {
  private static final String TAG = "QHenSleepWifi";
  private static final String PREFS_SLEEP_WIFI = "qhen_sleep_wifi";
  private static final String PREF_ENABLED = "enabled";
  private static final String PREF_RESTORE_PENDING = "restore_pending";

  // Settings.Global.WIFI_ON values from WifiSettingsStore.
  private static final int WIFI_ENABLED = 1;
  private static final int WIFI_ENABLED_APM_OVERRIDE = 2;

  private final Context appContext;
  private final SharedPreferences prefs;
  private final PowerManager powerManager;
  private final Handler workerHandler;
  private final SleepWifiPolicy policy = new SleepWifiPolicy(this);

  public QHenSleepWifiController(Context context, Context deviceProtectedContext) {
    appContext = context.getApplicationContext();
    prefs = deviceProtectedContext.getSharedPreferences(PREFS_SLEEP_WIFI, Context.MODE_PRIVATE);
    powerManager = (PowerManager) appContext.getSystemService(Context.POWER_SERVICE);

    HandlerThread thread = new HandlerThread("QHenSleepWifiThread");
    thread.setDaemon(true);
    thread.start();
    workerHandler = new Handler(thread.getLooper());
  }

  private static final class PowerReceiver extends BroadcastReceiver {
    private final QHenSleepWifiController owner;

    PowerReceiver(QHenSleepWifiController owner) {
      this.owner = owner;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
      // The sticky battery broadcast can still report the old plug state on a disconnect.
      boolean unplugged = Intent.ACTION_POWER_DISCONNECTED.equals(intent.getAction());
      owner.sync(!unplugged && owner.isPluggedIn());
    }
  }

  private static final class WifiSettingObserver extends ContentObserver {
    private final SleepWifiPolicy policy;

    WifiSettingObserver(Handler handler, SleepWifiPolicy policy) {
      super(handler);
      this.policy = policy;
    }

    @Override
    public void onChange(boolean selfChange) {
      policy.onWifiSettingChanged();
    }
  }

  @Override
  public void start() {
    IntentFilter filter = new IntentFilter(Intent.ACTION_POWER_DISCONNECTED);
    filter.addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED);
    try {
      appContext.registerReceiver(
          new PowerReceiver(this), filter, null, workerHandler, Context.RECEIVER_EXPORTED);
      appContext
          .getContentResolver()
          .registerContentObserver(
              Settings.Global.getUriFor(Settings.Global.WIFI_ON),
              false,
              new WifiSettingObserver(workerHandler, policy));
    } catch (Throwable t) {
      Log.w(TAG, "Failed registering sleep Wi-Fi listeners", t);
    }
  }

  @Override
  public void onScreenStateChanged(boolean interactive) {
    postSync();
  }

  public void setFeatureEnabled(boolean enabled) {
    prefs.edit().putBoolean(PREF_ENABLED, enabled).apply();
    postSync();
  }

  private void postSync() {
    workerHandler.post(() -> sync(isPluggedIn()));
  }

  // Reads the live screen state so queued events from quick toggles all settle on the latest one.
  private void sync(boolean pluggedIn) {
    policy.sync(powerManager.isInteractive(), pluggedIn);
  }

  private boolean isPluggedIn() {
    Intent battery =
        appContext.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
    return battery != null && battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0;
  }

  @Override
  public boolean isFeatureEnabled() {
    return prefs.getBoolean(PREF_ENABLED, false);
  }

  // WifiService updates WIFI_ON before setWifiEnabled returns, while WifiManager.getWifiState()
  // lags behind during transitions.
  @Override
  public boolean isWifiOn() {
    int state =
        Settings.Global.getInt(appContext.getContentResolver(), Settings.Global.WIFI_ON, 0);
    return state == WIFI_ENABLED || state == WIFI_ENABLED_APM_OVERRIDE;
  }

  // Deprecated for third-party apps only; system apps need just CHANGE_WIFI_STATE. WifiService
  // refuses the call in airplane mode.
  @Override
  @SuppressWarnings("deprecation")
  public boolean setWifiOn(boolean on) {
    try {
      return appContext.getSystemService(WifiManager.class).setWifiEnabled(on);
    } catch (Throwable t) {
      Log.w(TAG, "Failed turning Wi-Fi " + (on ? "on" : "off"), t);
      return false;
    }
  }

  @Override
  public boolean isRestorePending() {
    return prefs.getBoolean(PREF_RESTORE_PENDING, false);
  }

  @Override
  public boolean setRestorePending(boolean pending) {
    return prefs.edit().putBoolean(PREF_RESTORE_PENDING, pending).commit();
  }
}
