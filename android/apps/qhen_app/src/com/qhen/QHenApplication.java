package com.qhen;

import android.app.ActivityManager;
import android.app.AppOpsManager;
import android.app.Application;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.database.ContentObserver;
import android.media.AudioManager;
import android.net.Uri;
import android.os.Handler;
import android.os.LocaleList;
import android.os.Looper;
import android.os.Process;
import android.provider.Settings;
import android.service.quicksettings.TileService;
import android.text.TextUtils;
import android.util.Log;
import com.qhen.pslink.PsLinkOverlay;
import com.qhen.pslink.QHenPsLinkController;
import com.qhen.system.QHenExtension;
import com.qhen.system.QHenPowerController;
import com.qhen.system.QHenProps;
import com.qhen.system.QHenSleepWifiController;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Persistent system application coordinating Mute button state, display power, and PlayStation Link
 * via Q-HEN control properties and platform services.
 */
public class QHenApplication extends Application {
  private static final String TAG = "QHenApplication";
  private static final String QMASTER_PKG = "com.playstation.qlite.qmaster";
  private static final String SYSTEM_UI_PKG = "com.playstation.qlite.systemui";
  private static final String ACTION_SHOW_STATUS_BAR =
      "com.playstation.systemui.action.SHOW_STATUS_BAR";
  private static final String ACTION_HIDE_STATUS_BAR =
      "com.playstation.systemui.action.HIDE_STATUS_BAR";
  private static final String SONY_KEY_DISPATCH_SERVICE =
      "com.playstation.qlite.services.audioservicehost/"
          + "com.playstation.qlite.services.keydispatch.KeyDispatchService";
  private static final String QHEN_KEY_SERVICE = "com.qhen/.QHenKeyService";
  private static final String PSLINK_TILE_SPEC = "custom(com.qhen/.PsLinkTileService)";
  private static final String PSLINK_TILE_CLASS = "PsLinkTileService";
  private static final String LIGHTBAR_TILE_SPEC = "custom(com.qhen/.LightBarTileService)";
  private static final String USB_TILE_SPEC = "custom(com.qhen/.UsbModeTileService)";
  private static final String USB_TILE_CLASS = "UsbModeTileService";
  private static final String PERF_TILE_SPEC = "custom(com.qhen/.PerfModeTileService)";
  private static final String PERF_TILE_CLASS = "PerfModeTileService";
  private static final String SETTING_SYSUI_QS_TILES = "sysui_qs_tiles";
  private static final String PREFS_PSLINK = "qhen_pslink";
  private static final String PREF_QS_TILE_MIGRATED = "pslink_qs_tile_migrated";
  private static final String PREF_USB_TILE_MIGRATED = "usb_qs_tile_migrated";
  private static final String PREF_PERF_TILE_MIGRATED = "perf_qs_tile_migrated";

  private static volatile QHenApplication sInstance;
  private static volatile boolean sQmasterForeground;

  private volatile boolean qmasterForeground;
  private volatile boolean qmasterSeenForeground;
  private volatile boolean qmasterObserverRegistered;
  private volatile int qmasterUid = Process.INVALID_UID;
  private volatile boolean micMuted;
  private volatile SharedPreferences deviceProtectedPrefs;
  private volatile PsLinkOverlay psLinkOverlay;
  private volatile QHenPsLinkController psLinkController;
  private volatile QHenSleepWifiController sleepWifiController;
  private volatile QHenExtension[] extensions = new QHenExtension[0];
  private LocaleList lastLocales;

  @Override
  public void onCreate() {
    super.onCreate();
    sInstance = this;
    lastLocales = getResources().getConfiguration().getLocales();
    // Restore prior mute flag and ensure a valid lightbar property exists if the persistent
    // process starts or restarts.
    micMuted = "1".equals(QHenProps.get(QHenProps.MIC_MUTED, "0"));
    QHenProps.setAsync(QHenProps.MIC_MUTED, micMuted ? "1" : "0");
    QHenProps.setAsync(QHenProps.QMASTER_FG, "0");
    qmasterUid = resolveQmasterUid();
    if (QHenProps.get(QHenProps.LIGHTBAR, "").trim().isEmpty()) {
      QHenProps.setAsync(QHenProps.LIGHTBAR, LightBarTileService.DEFAULT_LIGHTBAR_RGB);
    }

    Context dpContext = createDeviceProtectedStorageContext();
    deviceProtectedPrefs = dpContext.getSharedPreferences(PREFS_PSLINK, Context.MODE_PRIVATE);
    psLinkOverlay = new PsLinkOverlay(this);
    psLinkController = new QHenPsLinkController(this, psLinkOverlay, deviceProtectedPrefs);

    sleepWifiController = new QHenSleepWifiController(this, dpContext);
    QHenExtension[] platformExtensions = QHenExtensions.createAll(this);
    QHenExtension[] loadedExtensions =
        Arrays.copyOf(platformExtensions, platformExtensions.length + 1);
    loadedExtensions[platformExtensions.length] = sleepWifiController;
    extensions = loadedExtensions;
    QHenPowerController powerController =
        new QHenPowerController(this, psLinkController, loadedExtensions);
    watchUsageStatsPermission();
    registerQmasterObserver();
    preserveAccessibilityServices();
    ensurePsLinkTileMigrated();
    syncUsbModeTileAvailability();
    syncPerfModeTileAvailability();
    psLinkController.start();
    powerController.start();
    for (QHenExtension extension : loadedExtensions) {
      extension.start();
    }
  }

  @Override
  public void onConfigurationChanged(Configuration newConfig) {
    super.onConfigurationChanged(newConfig);
    LocaleList newLocales = newConfig.getLocales();
    if (Objects.equals(newLocales, lastLocales)) {
      return;
    }
    lastLocales = newLocales;
    // Because com.qhen is persistent, refresh cached Quick Settings tile labels, injected Settings
    // summaries, and PS Link locale state explicitly when the system language changes.
    requestTileRefresh(this, LightBarTileService.class);
    if (UsbModeTileService.isSupported()) {
      requestTileRefresh(this, UsbModeTileService.class);
    }
    if (PerfModeTileService.isSupported()) {
      requestTileRefresh(this, PerfModeTileService.class);
    }
    ChargeLimitSummaryProvider.notifyChanged(this);
    if (psLinkController != null) {
      psLinkController.onLocaleChanged();
    } else {
      requestTileRefresh(this, PsLinkTileService.class);
    }
  }

  public static void requestTileRefresh(Context context, Class<? extends TileService> tileClass) {
    try {
      TileService.requestListeningState(context, new ComponentName(context, tileClass));
    } catch (Throwable err) {
      Log.d(TAG, "requestListeningState skipped: " + err.getMessage());
    }
  }

  public static QHenApplication getInstance() {
    return sInstance;
  }

  public boolean isMicMuted() {
    return micMuted;
  }

  public static boolean isQmasterForeground() {
    QHenApplication app = sInstance;
    if (app != null && !app.qmasterObserverRegistered) {
      app.registerQmasterObserver();
    }
    return sQmasterForeground;
  }

  private int resolveQmasterUid() {
    try {
      return getPackageManager().getPackageUid(QMASTER_PKG, 0);
    } catch (PackageManager.NameNotFoundException ignored) {
      return Process.INVALID_UID;
    }
  }

  private void watchUsageStatsPermission() {
    AppOpsManager appOps = (AppOpsManager) getSystemService(Context.APP_OPS_SERVICE);
    if (appOps == null) {
      return;
    }
    try {
      appOps.startWatchingMode(
          AppOpsManager.OPSTR_GET_USAGE_STATS,
          getPackageName(),
          (op, packageName) -> {
            if (!qmasterObserverRegistered) {
              registerQmasterObserver();
            }
          });
    } catch (Throwable t) {
      Log.w(TAG, "Failed watching PACKAGE_USAGE_STATS app-op", t);
    }
  }

  private synchronized void registerQmasterObserver() {
    if (qmasterObserverRegistered) {
      return;
    }
    ActivityManager am = (ActivityManager) getSystemService(Context.ACTIVITY_SERVICE);
    if (am == null) {
      return;
    }
    int cutpoint = ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND;
    try {
      am.addOnUidImportanceListener(this::handleUidImportance, cutpoint);
      qmasterObserverRegistered = true;
      if (qmasterUid == Process.INVALID_UID) {
        qmasterUid = resolveQmasterUid();
      }
      if (qmasterUid != Process.INVALID_UID) {
        applyQmasterForeground(am.getUidImportance(qmasterUid) <= cutpoint);
      }
    } catch (Throwable t) {
      Log.w(TAG, "Failed registering OnUidImportanceListener", t);
    }
  }

  private void handleUidImportance(int uid, int importance) {
    if (qmasterUid == Process.INVALID_UID) {
      qmasterUid = resolveQmasterUid();
    }
    if (uid == qmasterUid && qmasterUid != Process.INVALID_UID) {
      applyQmasterForeground(
          importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND);
    }
  }

  private synchronized void applyQmasterForeground(boolean isForeground) {
    if (isForeground == qmasterForeground) {
      return;
    }
    qmasterForeground = isForeground;
    sQmasterForeground = isForeground;
    if (isForeground) {
      qmasterSeenForeground = true;
    }
    if (qmasterSeenForeground) {
      Intent sb = new Intent(isForeground ? ACTION_SHOW_STATUS_BAR : ACTION_HIDE_STATUS_BAR)
          .setPackage(SYSTEM_UI_PKG)
          .addFlags(Intent.FLAG_RECEIVER_FOREGROUND);
      sendBroadcast(sb);
    }
    QHenProps.setAsync(QHenProps.QMASTER_FG, isForeground ? "1" : "0");
    if (!isForeground) {
      AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
      if (am != null) {
        try {
          if (am.isMicrophoneMute() != micMuted) {
            am.setMicrophoneMute(micMuted);
          }
        } catch (Throwable t) {
          Log.w(TAG, "Failed restoring microphone mute state", t);
        }
      }
    }
  }

  public QHenPsLinkController getPsLinkController() {
    return psLinkController;
  }

  public QHenSleepWifiController getSleepWifiController() {
    return sleepWifiController;
  }

  public PsLinkOverlay getPsLinkOverlay() {
    return psLinkOverlay;
  }

  public static boolean isExternalUsbHostActive() {
    QHenApplication app = sInstance;
    if (app == null) {
      return false;
    }
    for (QHenExtension extension : app.extensions) {
      if (extension.isExternalUsbHostActive()) {
        return true;
      }
    }
    return false;
  }

  public static void toggleHardwareMicMute() {
    QHenApplication app = sInstance;
    if (app != null) {
      app.toggleMicMute();
    }
  }

  private synchronized void toggleMicMute() {
    setMicMuted(!micMuted, false);
  }

  public synchronized void setMicMuted(boolean muted, boolean fromPsLink) {
    boolean changed = micMuted != muted;
    micMuted = muted;
    syncAudioManagerMute(muted);
    if (changed) {
      QHenProps.setAsync(QHenProps.MIC_MUTED, muted ? "1" : "0");
    }
    if (changed && psLinkController != null) {
      psLinkController.onHostMicMuteChanged(muted, fromPsLink);
    }
  }

  private static final class AccessibilityObserver extends ContentObserver {
    private final QHenApplication app;

    AccessibilityObserver(Handler handler, QHenApplication app) {
      super(handler);
      this.app = app;
    }

    @Override
    public void onChange(boolean selfChange) {
      app.ensureAccessibilityServicesEnabled();
    }
  }

  private static final class QsTilesObserver extends ContentObserver {
    private final ContentResolver resolver;
    private final QHenApplication app;

    QsTilesObserver(Handler handler, ContentResolver resolver, QHenApplication app) {
      super(handler);
      this.resolver = resolver;
      this.app = app;
    }

    @Override
    public void onChange(boolean selfChange) {
      app.ensureUsbModeTileMigrated();
      SharedPreferences prefs = app.deviceProtectedPrefs;
      if (prefs != null && prefs.getBoolean(PREF_USB_TILE_MIGRATED, false)) {
        resolver.unregisterContentObserver(this);
      }
    }
  }

  private static final class PerfQsTilesObserver extends ContentObserver {
    private final ContentResolver resolver;
    private final QHenApplication app;

    PerfQsTilesObserver(Handler handler, ContentResolver resolver, QHenApplication app) {
      super(handler);
      this.resolver = resolver;
      this.app = app;
    }

    @Override
    public void onChange(boolean selfChange) {
      app.ensurePerfModeTileMigrated();
      SharedPreferences prefs = app.deviceProtectedPrefs;
      if (prefs != null && prefs.getBoolean(PREF_PERF_TILE_MIGRATED, false)) {
        resolver.unregisterContentObserver(this);
      }
    }
  }

  private static final class BootOrUnlockReceiver extends BroadcastReceiver {
    private final QHenApplication app;

    BootOrUnlockReceiver(QHenApplication app) {
      this.app = app;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
      app.ensureAccessibilityServicesEnabled();
      if (!app.qmasterObserverRegistered) {
        app.registerQmasterObserver();
      }
      app.ensurePsLinkTileMigrated();
      app.syncUsbModeTileAvailability();
      app.syncPerfModeTileAvailability();
      if (app.psLinkController != null) {
        app.psLinkController.onBootOrUnlock();
      }
    }
  }

  // Keep QHenKeyService enabled across boot, unlock, and external settings changes so it stays
  // bound to host the PS Link TYPE_ACCESSIBILITY_OVERLAY without requiring manual user setup.
  private void preserveAccessibilityServices() {
    ContentResolver cr = getContentResolver();
    Uri uri = Settings.Secure.getUriFor(Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
    if (uri != null) {
      cr.registerContentObserver(
          uri, false, new AccessibilityObserver(new Handler(Looper.getMainLooper()), this));
    }
    IntentFilter filter = new IntentFilter(Intent.ACTION_USER_UNLOCKED);
    filter.addAction(Intent.ACTION_BOOT_COMPLETED);
    registerReceiver(new BootOrUnlockReceiver(this), filter, Context.RECEIVER_EXPORTED);
    ensureAccessibilityServicesEnabled();
  }

  void ensureAccessibilityServicesEnabled() {
    try {
      ContentResolver cr = getContentResolver();
      String raw = Settings.Secure.getString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
      Set<String> services = new LinkedHashSet<>();
      if (!TextUtils.isEmpty(raw)) {
        TextUtils.SimpleStringSplitter splitter = new TextUtils.SimpleStringSplitter(':');
        splitter.setString(raw);
        while (splitter.hasNext()) {
          String entry = splitter.next().trim();
          if (!entry.isEmpty()) {
            services.add(entry);
          }
        }
      }
      services.add(SONY_KEY_DISPATCH_SERVICE);
      services.add(QHEN_KEY_SERVICE);

      String desired = TextUtils.join(":", services);
      if (!desired.equals(raw)) {
        Settings.Secure.putString(cr, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES, desired);
      }
      if (Settings.Secure.getInt(cr, Settings.Secure.ACCESSIBILITY_ENABLED, 0) != 1) {
        Settings.Secure.putInt(cr, Settings.Secure.ACCESSIBILITY_ENABLED, 1);
      }
    } catch (Throwable t) {
      Log.w(TAG, "Deferred accessibility service settings sync: " + t.getMessage());
    }
  }

  /**
   * One-shot migration placing the PS Link tile right after Bluetooth (or Internet if Bluetooth is
   * absent) in an existing sysui_qs_tiles list, matching quick_settings_tiles_default so it stays
   * visible in the first Quick Settings row. Leaves an empty or "default" setting untouched so
   * SystemUI populates from quick_settings_tiles_default first, and records completion so later
   * user reordering or removal is preserved.
   */
  void ensurePsLinkTileMigrated() {
    if (deviceProtectedPrefs == null
        || deviceProtectedPrefs.getBoolean(PREF_QS_TILE_MIGRATED, false)) {
      return;
    }
    try {
      ContentResolver resolver = getContentResolver();
      String raw = Settings.Secure.getString(resolver, SETTING_SYSUI_QS_TILES);
      if (TextUtils.isEmpty(raw)) {
        return;
      }
      String trimmed = raw.trim();
      if (trimmed.isEmpty() || "default".equals(trimmed)) {
        return;
      }
      List<String> tiles = new ArrayList<>();
      for (String token : trimmed.split(",")) {
        String entry = token.trim();
        if (!entry.isEmpty() && !entry.contains(PSLINK_TILE_CLASS)) {
          tiles.add(entry);
        }
      }
      if (tiles.isEmpty()) {
        return;
      }
      int anchorIndex = tiles.indexOf("bt");
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf("internet");
      }
      tiles.add(anchorIndex + 1, PSLINK_TILE_SPEC);
      String updated = TextUtils.join(",", tiles);
      if (updated.equals(raw)
          || Settings.Secure.putString(resolver, SETTING_SYSUI_QS_TILES, updated)) {
        deviceProtectedPrefs.edit().putBoolean(PREF_QS_TILE_MIGRATED, true).apply();
      }
    } catch (Throwable err) {
      Log.w(TAG, "Deferred PS Link QS tile migration: " + err.getMessage());
    }
  }

  /**
   * Enables UsbModeTileService only on platforms with the internal USB-C mux hub (bengal),
   * disables the tile component on other platforms, and performs a one-shot Quick
   * Settings placement right after Light Bar.
   */
  void syncUsbModeTileAvailability() {
    boolean supported = UsbModeTileService.isSupported();
    try {
      ComponentName component = new ComponentName(this, UsbModeTileService.class);
      int desiredState =
          supported
              ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
              : PackageManager.COMPONENT_ENABLED_STATE_DISABLED;
      PackageManager pm = getPackageManager();
      if (pm != null && pm.getComponentEnabledSetting(component) != desiredState) {
        pm.setComponentEnabledSetting(component, desiredState, PackageManager.DONT_KILL_APP);
      }
      if (supported && pm != null) {
        pm.getServiceInfo(component, PackageManager.MATCH_DISABLED_COMPONENTS);
      }
    } catch (Throwable err) {
      Log.w(TAG, "Failed updating UsbModeTileService component state: " + err.getMessage());
      return;
    }
    if (!supported) {
      return;
    }
    ensureUsbModeTileMigrated();
    if (deviceProtectedPrefs != null
        && !deviceProtectedPrefs.getBoolean(PREF_USB_TILE_MIGRATED, false)) {
      try {
        ContentResolver resolver = getContentResolver();
        Uri uri = Settings.Secure.getUriFor(SETTING_SYSUI_QS_TILES);
        if (uri != null) {
          resolver.registerContentObserver(
              uri,
              false,
              new QsTilesObserver(new Handler(Looper.getMainLooper()), resolver, this));
        }
      } catch (Throwable err) {
        Log.w(TAG, "Failed observing sysui_qs_tiles for USB tile migration: " + err.getMessage());
      }
    }
  }

  void ensureUsbModeTileMigrated() {
    if (deviceProtectedPrefs == null
        || deviceProtectedPrefs.getBoolean(PREF_USB_TILE_MIGRATED, false)) {
      return;
    }
    try {
      ContentResolver resolver = getContentResolver();
      String raw = Settings.Secure.getString(resolver, SETTING_SYSUI_QS_TILES);
      if (TextUtils.isEmpty(raw)) {
        return;
      }
      String trimmed = raw.trim();
      if (trimmed.isEmpty() || "default".equals(trimmed)) {
        return;
      }
      List<String> tiles = new ArrayList<>();
      for (String token : trimmed.split(",")) {
        String entry = token.trim();
        if (!entry.isEmpty() && !entry.contains(USB_TILE_CLASS)) {
          tiles.add(entry);
        }
      }
      if (tiles.isEmpty()) {
        return;
      }
      int anchorIndex = tiles.indexOf(LIGHTBAR_TILE_SPEC);
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf(PSLINK_TILE_SPEC);
      }
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf("bt");
      }
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf("internet");
      }
      tiles.add(anchorIndex + 1, USB_TILE_SPEC);
      String updated = TextUtils.join(",", tiles);
      if (updated.equals(raw)
          || Settings.Secure.putString(resolver, SETTING_SYSUI_QS_TILES, updated)) {
        deviceProtectedPrefs.edit().putBoolean(PREF_USB_TILE_MIGRATED, true).apply();
      }
    } catch (Throwable err) {
      Log.w(TAG, "Deferred USB QS tile migration: " + err.getMessage());
    }
  }

  /**
   * Enables PerfModeTileService only on platforms supporting Q-HEN CPU/GPU performance mode
   * (bengal), disables the tile component on other platforms, and performs a one-shot Quick
   * Settings placement right after USB Hub.
   */
  void syncPerfModeTileAvailability() {
    boolean supported = PerfModeTileService.isSupported();
    try {
      ComponentName component = new ComponentName(this, PerfModeTileService.class);
      int desiredState =
          supported
              ? PackageManager.COMPONENT_ENABLED_STATE_ENABLED
              : PackageManager.COMPONENT_ENABLED_STATE_DISABLED;
      PackageManager pm = getPackageManager();
      if (pm != null && pm.getComponentEnabledSetting(component) != desiredState) {
        pm.setComponentEnabledSetting(component, desiredState, PackageManager.DONT_KILL_APP);
      }
      if (supported && pm != null) {
        pm.getServiceInfo(component, PackageManager.MATCH_DISABLED_COMPONENTS);
      }
    } catch (Throwable err) {
      Log.w(TAG, "Failed updating PerfModeTileService component state: " + err.getMessage());
      return;
    }
    if (!supported) {
      return;
    }
    ensurePerfModeTileMigrated();
    if (deviceProtectedPrefs != null
        && !deviceProtectedPrefs.getBoolean(PREF_PERF_TILE_MIGRATED, false)) {
      try {
        ContentResolver resolver = getContentResolver();
        Uri uri = Settings.Secure.getUriFor(SETTING_SYSUI_QS_TILES);
        if (uri != null) {
          resolver.registerContentObserver(
              uri,
              false,
              new PerfQsTilesObserver(new Handler(Looper.getMainLooper()), resolver, this));
        }
      } catch (Throwable err) {
        Log.w(
            TAG, "Failed observing sysui_qs_tiles for Performance tile migration: " + err.getMessage());
      }
    }
  }

  void ensurePerfModeTileMigrated() {
    if (deviceProtectedPrefs == null
        || deviceProtectedPrefs.getBoolean(PREF_PERF_TILE_MIGRATED, false)) {
      return;
    }
    try {
      ContentResolver resolver = getContentResolver();
      String raw = Settings.Secure.getString(resolver, SETTING_SYSUI_QS_TILES);
      if (TextUtils.isEmpty(raw)) {
        return;
      }
      String trimmed = raw.trim();
      if (trimmed.isEmpty() || "default".equals(trimmed)) {
        return;
      }
      List<String> tiles = new ArrayList<>();
      for (String token : trimmed.split(",")) {
        String entry = token.trim();
        if (!entry.isEmpty() && !entry.contains(PERF_TILE_CLASS)) {
          tiles.add(entry);
        }
      }
      if (tiles.isEmpty()) {
        return;
      }
      int anchorIndex = tiles.indexOf(USB_TILE_SPEC);
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf(LIGHTBAR_TILE_SPEC);
      }
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf(PSLINK_TILE_SPEC);
      }
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf("bt");
      }
      if (anchorIndex < 0) {
        anchorIndex = tiles.indexOf("internet");
      }
      tiles.add(anchorIndex + 1, PERF_TILE_SPEC);
      String updated = TextUtils.join(",", tiles);
      if (updated.equals(raw)
          || Settings.Secure.putString(resolver, SETTING_SYSUI_QS_TILES, updated)) {
        deviceProtectedPrefs.edit().putBoolean(PREF_PERF_TILE_MIGRATED, true).apply();
      }
    } catch (Throwable err) {
      Log.w(TAG, "Deferred Performance QS tile migration: " + err.getMessage());
    }
  }

  private void syncAudioManagerMute(boolean muted) {
    AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
    if (am == null) {
      return;
    }
    try {
      if (am.isMicrophoneMute() != muted) {
        am.setMicrophoneMute(muted);
      }
    } catch (Throwable t) {
      Log.w(TAG, "Failed updating microphone mute state", t);
    }
  }
}
