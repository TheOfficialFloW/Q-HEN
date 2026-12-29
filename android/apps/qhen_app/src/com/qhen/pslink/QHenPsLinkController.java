package com.qhen.pslink;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbInterface;
import android.hardware.usb.UsbManager;
import android.media.AudioDeviceCallback;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.Message;
import android.os.PowerManager;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.TextUtils;
import android.util.Log;
import com.qhen.PsLinkTileService;
import com.qhen.QHenApplication;
import com.qhen.R;
import com.qhen.pslink.PsLinkFirmwareUpdater.FirmwareBundle;
import com.qhen.pslink.PsLinkFirmwareUpdater.HidControlTransport;
import com.qhen.pslink.PsLinkFirmwareUpdater.ProgressListener;
import com.qhen.pslink.PsLinkHidV1Protocol.InterfaceProbe;
import com.qhen.pslink.PsLinkReports.AudioSettings;
import com.qhen.pslink.PsLinkReports.DeviceInfo;
import com.qhen.pslink.PsLinkReports.InNetworkEntry;
import com.qhen.pslink.PsLinkReports.Version;
import com.qhen.pslink.PsLinkState.AdapterStatus;
import com.qhen.pslink.PsLinkState.DeviceSnapshot;
import com.qhen.pslink.PsLinkState.NearbySnapshot;
import java.io.File;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Coordinates the PlayStation Link USB adapter lifecycle, HID v1 and CDC v2 polling, ALSA headset
 * registration, absolute volume and microphone mute synchronization, and UI state snapshots.
 *
 * <p>All USB I/O and mutable adapter state live exclusively on QHenPsLinkThread; listeners receive
 * immutable {@link PsLinkState} snapshots on the main thread.
 */
public final class QHenPsLinkController implements Handler.Callback {
  private static final String TAG = "QHenPsLinkController";

  static final String PREF_USER_ENABLED = "pslink_user_enabled";
  // Default off so the internal PS Link adapter stays in airplane mode and allows USB autosuspend
  // until the user enables PlayStation Link in Quick Settings or Settings.
  public static final boolean DEFAULT_USER_ENABLED = false;

  private static final String ACTION_VOLUME_CHANGED = "android.media.VOLUME_CHANGED_ACTION";
  private static final String EXTRA_VOLUME_STREAM_TYPE = "android.media.EXTRA_VOLUME_STREAM_TYPE";
  private static final String EXTRA_VOLUME_STREAM_VALUE = "android.media.EXTRA_VOLUME_STREAM_VALUE";

  private static final int MSG_INIT = 1;
  private static final int MSG_EVALUATE = 2;
  private static final int MSG_POLL = 3;
  private static final int MSG_SCREEN_OFF = 4;
  private static final int MSG_RETRY_INITIAL_VOLUME = 5;

  private static final long POLL_ACTIVE_MS = 100L;
  private static final long POLL_IDLE_MS = 300L;
  private static final long CONNECT_SETTLE_MS = 1500L;
  private static final long EQ_NAME_SELECT_DELAY_MS = 100L;
  private static final long DEVICE_RESET_SETTLE_MS = 1000L;
  private static final long ADAPTER_RESET_SETTLE_MS = 500L;
  private static final long ECHO_SUPPRESS_MS = 500L;
  private static final long INITIAL_UNMUTE_WINDOW_MS = 3000L;
  // Exceed one in-flight HID EP0 transfer or CDC v2 event-loop join (after cancel() aborts longer
  // protocol waits) so teardown closes the USB FD before QHenPowerController schedules internal
  // hub sleep.
  private static final long SCREEN_OFF_WAIT_MS =
      Math.max(PsLinkHidV1Protocol.TRANSFER_TIMEOUT_MS, PsLinkCdcSession.JOIN_TIMEOUT_MS) + 300L;
  private static final long OTG_RECHECK_DELAY_MS = 300L;
  private static final long INITIAL_VOLUME_RETRY_MS = 150L;
  private static final int INITIAL_VOLUME_MAX_RETRIES = 4;
  private static final int MAX_CONSECUTIVE_POLL_FAILURES = 10;

  /** Listener invoked on the main thread whenever the published PS Link snapshot changes. */
  public interface StateListener {
    void onPsLinkStateChanged(PsLinkState state);
  }

  /** Callback invoked on the main thread when an asynchronous adapter command completes. */
  public interface ResultCallback {
    void onResult(boolean success);
  }

  /** Callback invoked on the main thread with adapter firmware update progress (0..100). */
  public interface FirmwareProgressListener {
    void onFirmwareUpdateProgress(int percent);
  }

  /**
   * Mutable per-slot state cached on the worker thread while a device is present in report 0x82.
   */
  private static final class SlotState {
    final int slot;
    DeviceInfo info;
    String userName = "";
    String productName = "";
    boolean nameLoaded;
    int speakerVolume;
    int sidetoneVolume;
    int eqPreset;
    final String[] eqPresetNames = new String[PsLinkReports.EQ_PRESET_COUNT];
    final int[][] eqBands = new int[PsLinkReports.EQ_PRESET_COUNT][PsLinkReports.EQ_BAND_COUNT];

    SlotState(int slot) {
      this.slot = slot;
      Arrays.fill(eqPresetNames, "");
    }

    String resolveDisplayName(Context context) {
      if (!TextUtils.isEmpty(userName)) {
        return userName;
      }
      if (!TextUtils.isEmpty(productName)) {
        return productName;
      }
      if (info != null) {
        String knownName =
            PsLinkReports.defaultDeviceName(info.category, info.vendorId, info.productId);
        if (knownName != null) {
          return knownName;
        }
      }
      return context.getString(R.string.pslink_default_device_name);
    }

    DeviceSnapshot toSnapshot(Context context) {
      return new DeviceSnapshot(
          slot,
          info.uuid,
          resolveDisplayName(context),
          info.category,
          info.vendorId,
          info.productId,
          info.formatFirmwareVersion(),
          PsLinkReports.batteryLevelToPercent(info.batteryLevel),
          info.charging,
          info.poweredExternally,
          info.leftPresent,
          info.rightPresent,
          PsLinkReports.batteryLevelToPercent(info.leftBatteryLevel),
          PsLinkReports.batteryLevelToPercent(info.rightBatteryLevel),
          info.leftCharging,
          info.rightCharging,
          info.caseBatteryLevel,
          PsLinkReports.batteryLevelToPercent(info.caseBatteryLevel),
          speakerVolume,
          sidetoneVolume,
          PsLinkReports.supportsSidetone(info.category),
          eqPreset,
          eqPresetNames,
          eqBands);
    }
  }

  private final QHenApplication app;
  private final Context appContext;
  private final PsLinkOverlay overlay;
  private final SharedPreferences prefs;
  private final PsLinkAudioBridge audioBridge;
  private final PsLinkStatusBarIcon statusBarIcon;
  private final PowerManager powerManager;
  private final HandlerThread workerThread;
  private final Handler workerHandler;
  private final Handler mainHandler = new Handler(Looper.getMainLooper());
  private final CopyOnWriteArrayList<StateListener> listeners = new CopyOnWriteArrayList<>();

  // Reusable poll buffers (worker thread only).
  private final byte[] inNetworkBuf = new byte[PsLinkReports.SIZE_IN_NETWORK];
  private final byte[] deviceInfoBuf = new byte[PsLinkReports.SIZE_DEVICE_INFO];
  private final SlotState[] slots = new SlotState[PsLinkReports.MAX_SLOTS];

  // Worker-thread state.
  private PsLinkProtocol protocol;
  private String openDeviceName;
  private String airplaneSyncedDeviceName;
  private AdapterStatus adapterStatus = AdapterStatus.UNAVAILABLE_USB;
  private boolean adapterPresent;
  private String adapterVersion;
  private int bundledAdapterVersionCode = Integer.MIN_VALUE;
  private boolean adapterUpdateInProgress;
  private int errorMessageRes;
  private boolean userEnabled;
  private boolean wiredHeadsetConnected;
  private boolean audioCallbackInitialized;
  private int connectedSlot = -1;
  private boolean connectedHasInput;
  private int initializingSlot = -1;
  private long initializingDeadlineMs;
  private int consecutivePollFailures;
  private UUID lastNearbyUuid;
  private UUID lastUpdatePromptUuid;
  private NearbySnapshot currentNearby;
  private boolean volumeBehaviorConfigured;
  private boolean pendingInitialVolumeSync;
  private int initialVolumeSyncAttempts;
  private int lastSyncedStreamVolume = -1;
  private long volumeEchoSuppressUntilMs;
  private long headsetVolumeEchoSuppressUntilMs;
  private boolean awaitingInitialConnectUnmute;
  private long initialUnmuteDeadlineMs;
  private int lastReportedMicVolume = -1;
  private long muteEchoSuppressUntilMs;
  private boolean started;

  // Cross-thread state. screenLock guards inFlightProtocol, screenInteractive transitions, and
  // interruptible settle waits so screen-off cancels any opening, silencing, or active protocol
  // without racing its creation.
  private final Object screenLock = new Object();
  private PsLinkProtocol inFlightProtocol;
  private volatile boolean screenInteractive = true;
  private volatile boolean volumeUiSuppressed;
  private volatile PsLinkState publishedState;

  public QHenPsLinkController(
      QHenApplication app, PsLinkOverlay overlay, SharedPreferences deviceProtectedPrefs) {
    this.app = app;
    this.appContext = app.getApplicationContext();
    this.overlay = overlay;
    this.prefs = deviceProtectedPrefs;
    this.audioBridge = new PsLinkAudioBridge(appContext, deviceProtectedPrefs);
    this.statusBarIcon = new PsLinkStatusBarIcon(appContext);
    this.powerManager = (PowerManager) appContext.getSystemService(Context.POWER_SERVICE);
    this.userEnabled = prefs.getBoolean(PREF_USER_ENABLED, DEFAULT_USER_ENABLED);
    this.screenInteractive = powerManager == null || powerManager.isInteractive();
    this.publishedState = PsLinkState.initial(userEnabled, app.isMicMuted());

    this.workerThread = new HandlerThread("QHenPsLinkThread");
    this.workerThread.setDaemon(true);
    this.workerThread.start();
    this.workerHandler = new Handler(workerThread.getLooper(), this);
  }

  public void start() {
    if (started) {
      return;
    }
    started = true;

    IntentFilter filter = new IntentFilter();
    filter.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
    filter.addAction(UsbManager.ACTION_USB_DEVICE_DETACHED);
    filter.addAction(Intent.ACTION_AIRPLANE_MODE_CHANGED);
    filter.addAction(ACTION_VOLUME_CHANGED);
    filter.addAction(AudioManager.ACTION_MICROPHONE_MUTE_CHANGED);
    try {
      appContext.registerReceiver(
          new SystemEventReceiver(this), filter, null, workerHandler, Context.RECEIVER_EXPORTED);
    } catch (Throwable err) {
      Log.w(TAG, "Failed registering PS Link broadcast receiver", err);
    }

    workerHandler.sendEmptyMessage(MSG_INIT);
  }

  public PsLinkState getState() {
    return publishedState;
  }

  public void addListener(StateListener listener) {
    if (listener == null) {
      return;
    }
    listeners.addIfAbsent(listener);
    PsLinkState snapshot = publishedState;
    if (Looper.myLooper() == Looper.getMainLooper()) {
      listener.onPsLinkStateChanged(snapshot);
    } else {
      mainHandler.post(() -> listener.onPsLinkStateChanged(publishedState));
    }
  }

  public void removeListener(StateListener listener) {
    listeners.remove(listener);
  }

  public void setVolumeUiSuppressed(boolean suppressed) {
    volumeUiSuppressed = suppressed;
  }

  /**
   * Handles screen interactive transitions from QHenPowerController. On screen-off, tears down ALSA
   * routing and closes the USB FD promptly before the internal hub enters sleep.
   */
  public void onScreenStateChanged(boolean interactive) {
    PsLinkProtocol toCancel = null;
    synchronized (screenLock) {
      screenInteractive = interactive;
      if (!interactive) {
        toCancel = inFlightProtocol;
        screenLock.notifyAll();
      }
    }
    if (interactive) {
      workerHandler.removeMessages(MSG_EVALUATE);
      workerHandler.sendEmptyMessage(MSG_EVALUATE);
      return;
    }
    // Abort any in-flight CDC v2 or HID v1 start, silence, or multi-second command wait without
    // blocking before awaiting worker-thread teardown.
    if (toCancel != null) {
      toCancel.cancel();
    }
    overlay.dismissNearby();
    workerHandler.removeMessages(MSG_POLL);
    workerHandler.removeMessages(MSG_RETRY_INITIAL_VOLUME);
    if (Thread.currentThread() == workerThread) {
      handleScreenOff();
      return;
    }
    CountDownLatch latch = new CountDownLatch(1);
    Message msg = workerHandler.obtainMessage(MSG_SCREEN_OFF, latch);
    workerHandler.sendMessageAtFrontOfQueue(msg);
    try {
      if (!latch.await(SCREEN_OFF_WAIT_MS, TimeUnit.MILLISECONDS)) {
        Log.w(TAG, "Timed out waiting for PS Link screen-off teardown");
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
    }
  }

  public void onBootOrUnlock() {
    workerHandler.post(() -> statusBarIcon.sync(publishedState, true));
    workerHandler.removeMessages(MSG_EVALUATE);
    workerHandler.sendEmptyMessage(MSG_EVALUATE);
  }

  /**
   * Refreshes the adapter locale report, fallback device names, status bar icon description, and
   * Quick Settings tile after a system language change, since com.qhen stays alive across it.
   */
  public void onLocaleChanged() {
    workerHandler.post(() -> {
      if (protocol != null) {
        syncAdapterLocale();
      }
      refreshNearbyDisplayName();
      publishState();
      // Sync even when PsLinkState is unchanged so the localized icon description updates.
      statusBarIcon.sync(publishedState, false);
      mainHandler.post(
          () -> QHenApplication.requestTileRefresh(appContext, PsLinkTileService.class));
    });
  }

  public void onHostMicMuteChanged(boolean muted, boolean fromPsLink) {
    workerHandler.post(() -> {
      if (!fromPsLink && protocol != null && connectedSlot != -1) {
        sendConsoleMute(connectedSlot, muted);
      }
      publishState();
    });
  }

  public void setUserEnabled(boolean enabled) {
    workerHandler.post(() -> {
      if (userEnabled == enabled) {
        return;
      }
      userEnabled = enabled;
      prefs.edit().putBoolean(PREF_USER_ENABLED, enabled).apply();
      if (enabled) {
        airplaneSyncedDeviceName = null;
      }
      evaluateAdapterState();
    });
  }

  public void retry() {
    workerHandler.post(() -> {
      airplaneSyncedDeviceName = null;
      errorMessageRes = 0;
      evaluateAdapterState();
    });
  }

  public void retryIfBlocked() {
    workerHandler.post(() -> {
      if (adapterStatus == AdapterStatus.MIC_PRIVACY_BLOCKED
          || adapterStatus == AdapterStatus.ERROR) {
        evaluateAdapterState();
      }
    });
  }

  public void setSpeakerVolume(int level) {
    int clamped = PsLinkReports.clampLevel(level);
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null || connected == null) {
        return;
      }
      byte[] report = PsLinkReports.encodeSpeakerVolume(connected.slot, clamped);
      if (!protocol.setReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + connected.slot, report)) {
        Log.w(TAG, "Failed setting speaker volume to " + clamped);
        return;
      }
      connected.speakerVolume = clamped;
      headsetVolumeEchoSuppressUntilMs = SystemClock.elapsedRealtime() + ECHO_SUPPRESS_MS;
      syncMediaVolumeToHost(clamped, false);
      publishState();
    });
  }

  public void setSidetoneVolume(int level) {
    int clamped = PsLinkReports.clampLevel(level);
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null || connected == null) {
        return;
      }
      byte[] report = PsLinkReports.encodeSidetoneVolume(connected.slot, clamped);
      if (!protocol.setReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + connected.slot, report)) {
        Log.w(TAG, "Failed setting sidetone volume to " + clamped);
        return;
      }
      connected.sidetoneVolume = clamped;
      publishState();
    });
  }

  public void setEqPreset(int preset) {
    int clamped = PsLinkReports.clampPreset(preset);
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null || connected == null) {
        return;
      }
      byte[] report = PsLinkReports.encodeEqPreset(connected.slot, clamped);
      if (!protocol.setReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + connected.slot, report)) {
        Log.w(TAG, "Failed selecting EQ preset " + clamped);
        return;
      }
      connected.eqPreset = clamped;
      publishState();
    });
  }

  public void renameEqPreset(int preset, String newName, ResultCallback callback) {
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null
          || connected == null
          || preset < PsLinkReports.EQ_USER_PRESET_FIRST
          || preset >= PsLinkReports.EQ_PRESET_COUNT) {
        postResult(callback, false);
        return;
      }
      String trimmed = newName != null ? newName.trim() : "";
      int reportId = PsLinkReports.REPORT_EQ_NAME_BASE + connected.slot;
      byte[] writeBuf = PsLinkReports.encodeEqNameWrite(connected.slot, preset, trimmed);
      boolean ok = protocol.setReport(reportId, writeBuf);
      if (ok) {
        String readBack = readEqPresetName(connected.slot, preset);
        connected.eqPresetNames[preset] = readBack != null ? readBack : trimmed;
        publishState();
      }
      postResult(callback, ok);
    });
  }

  public void resetEqPreset(int preset, ResultCallback callback) {
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null
          || connected == null
          || preset < PsLinkReports.EQ_USER_PRESET_FIRST
          || preset >= PsLinkReports.EQ_PRESET_COUNT) {
        postResult(callback, false);
        return;
      }
      int[] zeros = new int[PsLinkReports.EQ_BAND_COUNT];
      byte[] bandsBuf = PsLinkReports.encodeEqUserBands(connected.slot, preset, zeros);
      boolean bandsOk =
          protocol.setReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + connected.slot, bandsBuf);
      byte[] nameBuf = PsLinkReports.encodeEqNameWrite(connected.slot, preset, "");
      boolean nameOk =
          protocol.setReport(PsLinkReports.REPORT_EQ_NAME_BASE + connected.slot, nameBuf);
      if (bandsOk) {
        Arrays.fill(connected.eqBands[preset], 0);
      }
      if (nameOk) {
        connected.eqPresetNames[preset] = "";
      }
      if (bandsOk || nameOk) {
        publishState();
      }
      postResult(callback, bandsOk && nameOk);
    });
  }

  public void renameDevice(String newName, ResultCallback callback) {
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      String trimmed = newName != null ? newName.trim() : "";
      if (protocol == null || connected == null || trimmed.isEmpty()) {
        postResult(callback, false);
        return;
      }
      int reportId = PsLinkReports.REPORT_NAME_BASE + connected.slot;
      byte[] writeBuf = PsLinkReports.encodeName(connected.slot, trimmed);
      if (!protocol.setReport(reportId, writeBuf)) {
        postResult(callback, false);
        return;
      }
      byte[] readBuf = new byte[PsLinkReports.SIZE_NAME];
      if (protocol.getReport(reportId, readBuf)) {
        String readBack = PsLinkReports.parseName(readBuf).trim();
        connected.userName = !readBack.isEmpty() ? readBack : trimmed;
      } else {
        connected.userName = trimmed;
      }
      publishState();
      postResult(callback, true);
    });
  }

  public void disconnectDevice() {
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null || connected == null) {
        return;
      }
      byte[] report = PsLinkReports.encodeDisconnect(connected.slot);
      if (!protocol.setReport(PsLinkReports.REPORT_CONTROL, report)) {
        Log.w(TAG, "Failed sending disconnect for slot " + connected.slot);
        return;
      }
      handleDeviceDisconnected(connected.slot, true);
      publishState();
      scheduleNextPoll();
    });
  }

  public void resetConnectedDevice(ResultCallback callback) {
    workerHandler.post(() -> {
      SlotState connected = getConnectedSlotState();
      if (protocol == null || connected == null) {
        postResult(callback, false);
        return;
      }
      int slot = connected.slot;
      String previousName = connected.resolveDisplayName(appContext);
      int category = connected.info != null ? connected.info.category : 0;
      workerHandler.removeMessages(MSG_POLL);
      byte[] report = PsLinkReports.encodeDeviceFactoryReset(slot);
      if (!protocol.setReport(PsLinkReports.REPORT_CONTROL, report)) {
        scheduleNextPoll();
        postResult(callback, false);
        return;
      }
      sleepWhileInteractive(DEVICE_RESET_SETTLE_MS);
      if (protocol != null && screenInteractive && connectedSlot == slot) {
        refreshConnectedSlotAfterReset(connected);
        overlay.showToast(
            PsLinkUiUtils.categoryIconRes(category),
            appContext.getString(R.string.pslink_toast_device_reset, previousName));
        publishState();
      }
      scheduleNextPoll();
      postResult(callback, true);
    });
  }

  public void clearAdapterPairings(ResultCallback callback) {
    workerHandler.post(() -> {
      if (protocol == null) {
        postResult(callback, false);
        return;
      }
      workerHandler.removeMessages(MSG_POLL);
      byte[] report = PsLinkReports.encodeAdapterFactoryReset();
      if (!protocol.setReport(PsLinkReports.REPORT_CONTROL, report)) {
        scheduleNextPoll();
        postResult(callback, false);
        return;
      }
      if (connectedSlot != -1) {
        handleDeviceDisconnected(connectedSlot, false);
      }
      clearAllSlots();
      lastNearbyUuid = null;
      lastUpdatePromptUuid = null;
      overlay.dismissNearby();
      sleepWhileInteractive(ADAPTER_RESET_SETTLE_MS);
      if (protocol != null && screenInteractive) {
        adapterStatus = AdapterStatus.READY;
      }
      publishState();
      scheduleNextPoll();
      postResult(callback, true);
    });
  }

  /**
   * Flashes the bundled PSW adapter firmware (/system_ext/priv-app/ota_package/psw) onto the
   * attached PlayStation Link USB adapter using stock signed HID v1 or CDC v2 DFU, then
   * re-initializes the adapter so the updated firmware becomes active immediately.
   */
  public void updateAdapterFirmware(
      FirmwareProgressListener progressListener, ResultCallback callback) {
    workerHandler.post(() -> {
      if (adapterUpdateInProgress) {
        postResult(callback, false);
        return;
      }
      FirmwareBundle bundle =
          PsLinkFirmwareUpdater.loadBundle(new File(PsLinkFirmwareUpdater.DEFAULT_FIRMWARE_DIR));
      if (bundle == null) {
        Log.w(TAG, "PS Link adapter firmware bundle missing or invalid");
        postResult(callback, false);
        return;
      }
      UsbDevice device = findSupportedAdapter();
      UsbManager usbManager = audioBridge.getUsbManager();
      if (device == null || usbManager == null) {
        Log.w(TAG, "No supported PS Link adapter attached for firmware update");
        postResult(callback, false);
        return;
      }
      if (!usbManager.hasPermission(device)) {
        audioBridge.grantUsbPermission(device);
      }
      if (!usbManager.hasPermission(device)) {
        Log.w(TAG, "Missing USB permission for PS Link adapter firmware update");
        postResult(callback, false);
        return;
      }

      adapterUpdateInProgress = true;
      overlay.dismissNearby();
      teardownAdapter(true);
      publishState();

      PowerManager.WakeLock wakeLock = null;
      if (powerManager != null) {
        try {
          wakeLock =
              powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "QHen:PsLinkAdapterDfu");
          wakeLock.setReferenceCounted(false);
          wakeLock.acquire(120_000L);
        } catch (Throwable err) {
          Log.w(TAG, "Failed acquiring DFU wake lock: " + err.getMessage());
          wakeLock = null;
        }
      }

      ProgressListener forwardProgress =
          percent -> {
            if (progressListener != null) {
              mainHandler.post(() -> progressListener.onFirmwareUpdateProgress(percent));
            }
          };

      boolean updated = false;
      try {
        updated = executeAdapterDfu(usbManager, device, bundle, forwardProgress);
        if (updated) {
          waitForReenumeratedAdapter(bundle.versionCode);
        }
      } finally {
        if (wakeLock != null) {
          try {
            wakeLock.release();
          } catch (Throwable ignored) {
          }
        }
        adapterUpdateInProgress = false;
        airplaneSyncedDeviceName = null;
        evaluateAdapterState();
      }
      postResult(callback, updated);
    });
  }

  private static final class UsbHidControlTransport implements HidControlTransport {
    private final UsbDeviceConnection conn;
    private final QHenPsLinkController owner;
    private final UsbDevice device;

    UsbHidControlTransport(UsbDeviceConnection conn, QHenPsLinkController owner, UsbDevice device) {
      this.conn = conn;
      this.owner = owner;
      this.device = device;
    }

    @Override
    public int controlTransfer(
        int requestType,
        int request,
        int value,
        int index,
        byte[] buffer,
        int length,
        int timeoutMs) {
      return conn.controlTransfer(requestType, request, value, index, buffer, length, timeoutMs);
    }

    @Override
    public boolean isConnected() {
      return owner.isDeviceStillAttached(device);
    }
  }

  private static final class OpenedAdapterConnection {
    final UsbDeviceConnection conn;
    final Version version;
    final InterfaceProbe probe;

    OpenedAdapterConnection(
        UsbDeviceConnection conn, Version version, InterfaceProbe probe) {
      this.conn = conn;
      this.version = version;
      this.probe = probe;
    }
  }

  private OpenedAdapterConnection openAdapterConnection(
      UsbManager usbManager, UsbDevice device, boolean grantPermission) {
    if (grantPermission && !usbManager.hasPermission(device)) {
      audioBridge.grantUsbPermission(device);
    }
    if (!usbManager.hasPermission(device)) {
      return null;
    }
    UsbDeviceConnection conn = openUsbConnectionSafely(usbManager, device);
    if (conn == null) {
      return null;
    }
    Version version = PsLinkReports.parseBcdDevice(conn.getRawDescriptors());
    InterfaceProbe probe = PsLinkHidV1Protocol.inspectInterfaces(device);
    return new OpenedAdapterConnection(conn, version, probe);
  }

  private boolean executeAdapterDfu(
      UsbManager usbManager,
      UsbDevice device,
      FirmwareBundle bundle,
      ProgressListener progressListener) {
    OpenedAdapterConnection opened = openAdapterConnection(usbManager, device, false);
    if (opened == null) {
      Log.w(TAG, "Failed opening USB connection for adapter DFU");
      return false;
    }
    UsbDeviceConnection conn = opened.conn;
    InterfaceProbe probe = opened.probe;
    if (probe.hasCdcV2) {
      PsLinkCdcSession.Transport transport =
          PsLinkCdcV2Protocol.createTransport(
              conn, probe.cdcInterface, probe.cdcInEndpoint, probe.cdcOutEndpoint);
      if (!transport.claim()) {
        transport.close();
        return false;
      }
      try {
        Log.i(TAG, "Starting CDC v2 adapter firmware update to " + bundle.versionString);
        boolean ok =
            PsLinkFirmwareUpdater.updateCdc(
                transport,
                device.getProductId(),
                bundle,
                progressListener,
                PsLinkCdcSession.SYSTEM_CLOCK,
                PsLinkFirmwareUpdater.THREAD_SLEEPER);
        Log.i(TAG, "Finished CDC v2 adapter firmware update (ok: " + ok + ")");
        return ok;
      } finally {
        transport.close();
      }
    }
    if (probe.hidInterface != null) {
      UsbInterface hidInterface = probe.hidInterface;
      int interfaceId = hidInterface.getId();
      if (!conn.claimInterface(hidInterface, true)) {
        conn.close();
        Log.w(TAG, "Failed claiming HID interface " + interfaceId + " for adapter DFU");
        return false;
      }
      try {
        HidControlTransport hidTransport = new UsbHidControlTransport(conn, this, device);
        Log.i(TAG, "Starting HID v1 adapter firmware update to " + bundle.versionString);
        boolean ok =
            PsLinkFirmwareUpdater.updateHid(
                hidTransport,
                interfaceId,
                device.getProductId(),
                bundle,
                progressListener,
                PsLinkCdcSession.SYSTEM_CLOCK,
                PsLinkFirmwareUpdater.THREAD_SLEEPER);
        Log.i(TAG, "Finished HID v1 adapter firmware update (ok: " + ok + ")");
        return ok;
      } finally {
        try {
          conn.releaseInterface(hidInterface);
        } catch (Throwable ignored) {
        }
        conn.close();
      }
    }
    conn.close();
    Log.w(TAG, "No supported DFU interface found on PS Link adapter");
    return false;
  }

  private void waitForReenumeratedAdapter(int targetVersionCode) {
    long deadline = SystemClock.elapsedRealtime() + 4000L;
    while (SystemClock.elapsedRealtime() < deadline) {
      UsbDevice candidate = findSupportedAdapter();
      if (candidate != null) {
        UsbManager usbManager = audioBridge.getUsbManager();
        if (usbManager != null) {
          if (!usbManager.hasPermission(candidate)) {
            audioBridge.grantUsbPermission(candidate);
          }
          UsbDeviceConnection probeConn = openUsbConnectionSafely(usbManager, candidate);
          if (probeConn != null) {
            Version ver = PsLinkReports.parseBcdDevice(probeConn.getRawDescriptors());
            probeConn.close();
            if (ver != null && ((ver.major << 8) | ver.minor) == targetVersionCode) {
              return;
            }
          }
        }
      }
      SystemClock.sleep(100L);
    }
  }

  @Override
  public boolean handleMessage(Message msg) {
    if (msg.what == MSG_INIT) {
      handleInit();
      return true;
    }
    if (msg.what == MSG_EVALUATE) {
      evaluateAdapterState();
      return true;
    }
    if (msg.what == MSG_POLL) {
      pollOnce();
      return true;
    }
    if (msg.what == MSG_SCREEN_OFF) {
      try {
        handleScreenOff();
      } finally {
        if (msg.obj instanceof CountDownLatch) {
          ((CountDownLatch) msg.obj).countDown();
        }
      }
      return true;
    }
    if (msg.what == MSG_RETRY_INITIAL_VOLUME) {
      tryInitialVolumeSync();
      return true;
    }
    return false;
  }

  private void handleInit() {
    audioBridge.reconcileStaleDevices();
    wiredHeadsetConnected = audioBridge.hasWiredAnalogHeadset();
    AudioManager audioManager = audioBridge.getAudioManager();
    if (audioManager != null) {
      try {
        audioManager.registerAudioDeviceCallback(
            new PsLinkAudioDeviceCallback(this), workerHandler);
      } catch (Throwable err) {
        Log.w(TAG, "Failed registering AudioDeviceCallback", err);
      }
    }
    boolean interactiveNow = powerManager == null || powerManager.isInteractive();
    synchronized (screenLock) {
      screenInteractive = interactiveNow;
      if (!interactiveNow) {
        screenLock.notifyAll();
      }
    }
    if (interactiveNow) {
      evaluateAdapterState();
    } else {
      publishState();
    }
    // Clear any stale status bar icon left across a process restart even if state stayed initial.
    statusBarIcon.sync(publishedState, false);
  }

  private void handleScreenOff() {
    workerHandler.removeMessages(MSG_POLL);
    workerHandler.removeMessages(MSG_RETRY_INITIAL_VOLUME);
    overlay.dismissNearby();
    // Suppress disconnect toast during screen-off teardown and allow nearby banner on next wake.
    teardownAdapter(false);
    if (adapterStatus == AdapterStatus.CONNECTED) {
      adapterStatus = AdapterStatus.READY;
    }
    lastNearbyUuid = null;
    lastUpdatePromptUuid = null;
    airplaneSyncedDeviceName = null;
    publishState();
  }

  private void evaluateAdapterState() {
    workerHandler.removeMessages(MSG_POLL);
    if (!screenInteractive) {
      return;
    }
    UsbDevice device = findSupportedAdapter();
    if (device == null) {
      teardownAdapter(true);
      airplaneSyncedDeviceName = null;
      adapterPresent = false;
      adapterVersion = null;
      errorMessageRes = 0;
      adapterStatus =
          audioBridge.isUsbOtgActive()
              ? AdapterStatus.UNAVAILABLE_OTG
              : AdapterStatus.UNAVAILABLE_USB;
      overlay.dismissNearby();
      publishState();
      return;
    }

    adapterPresent = true;
    boolean airplaneMode = isSystemAirplaneModeOn();
    if (airplaneMode || !userEnabled) {
      handleRadioDisabled(
          device, airplaneMode ? AdapterStatus.AIRPLANE_MODE : AdapterStatus.DISABLED);
      return;
    }

    airplaneSyncedDeviceName = null;
    if (protocol != null && protocol.isAlive() && device.getDeviceName().equals(openDeviceName)) {
      adapterStatus = connectedSlot != -1 ? AdapterStatus.CONNECTED : AdapterStatus.READY;
      publishState();
      scheduleNextPoll();
      return;
    }

    if (protocol != null) {
      teardownAdapter(true);
    }
    openAdapter(device);
  }

  private void handleRadioDisabled(UsbDevice device, AdapterStatus targetStatus) {
    overlay.dismissNearby();
    lastNearbyUuid = null;
    lastUpdatePromptUuid = null;
    if (protocol != null) {
      if (connectedSlot != -1) {
        handleDeviceDisconnected(connectedSlot, true);
      }
      clearAllSlots();
      if (protocol.setReport(
          PsLinkReports.REPORT_CONTROL, PsLinkReports.encodeAirplaneMode(true))) {
        airplaneSyncedDeviceName = openDeviceName;
      }
      closeProtocolOnly();
    } else if (!device.getDeviceName().equals(airplaneSyncedDeviceName)) {
      if (syncDongleAirplaneOnce(device)) {
        airplaneSyncedDeviceName = device.getDeviceName();
      }
    }
    errorMessageRes = 0;
    adapterStatus = targetStatus;
    publishState();
  }

  /**
   * Briefly opens the adapter to put its radio into airplane mode, then closes for autosuspend.
   * Returns true only when the silencing command succeeded so transient failures can be retried.
   */
  private boolean syncDongleAirplaneOnce(UsbDevice device) {
    UsbManager usbManager = audioBridge.getUsbManager();
    if (usbManager == null) {
      return false;
    }
    OpenedAdapterConnection opened = openAdapterConnection(usbManager, device, true);
    if (opened == null) {
      return false;
    }
    if (opened.version != null) {
      adapterVersion = opened.version.toString();
    }
    UsbDeviceConnection conn = opened.conn;
    InterfaceProbe probe = opened.probe;
    if (probe.hasCdcV2) {
      PsLinkCdcV2Protocol tempCdc =
          new PsLinkCdcV2Protocol(
              conn,
              probe.cdcInterface,
              probe.cdcInEndpoint,
              probe.cdcOutEndpoint,
              device.getProductId(),
              readAdapterSerial(device, conn));
      if (!registerInFlightProtocol(tempCdc)) {
        tempCdc.close();
        return false;
      }
      try {
        return tempCdc.silence();
      } finally {
        clearInFlightProtocol(tempCdc);
        tempCdc.close();
      }
    }
    if (probe.hidInterface == null) {
      conn.close();
      return false;
    }
    PsLinkHidV1Protocol tempProtocol = new PsLinkHidV1Protocol(conn, probe.hidInterface);
    if (!registerInFlightProtocol(tempProtocol)) {
      tempProtocol.close();
      return false;
    }
    try {
      if (!tempProtocol.start()) {
        return false;
      }
      return tempProtocol.setReport(
          PsLinkReports.REPORT_CONTROL, PsLinkReports.encodeAirplaneMode(true));
    } finally {
      clearInFlightProtocol(tempProtocol);
      tempProtocol.close();
    }
  }

  private void openAdapter(UsbDevice device) {
    UsbManager usbManager = audioBridge.getUsbManager();
    if (usbManager == null) {
      setErrorState(R.string.pslink_error_usb_unavailable, "USB service unavailable");
      return;
    }
    boolean grantAttempted = false;
    if (!usbManager.hasPermission(device)) {
      grantAttempted = audioBridge.grantUsbPermission(device);
    }
    if (!usbManager.hasPermission(device)) {
      if (isBlockedByMicPrivacy(device, grantAttempted)) {
        adapterStatus = AdapterStatus.MIC_PRIVACY_BLOCKED;
        errorMessageRes = 0;
        publishState();
      } else {
        setErrorState(R.string.pslink_error_usb_permission, "USB permission denied");
      }
      return;
    }

    OpenedAdapterConnection opened = openAdapterConnection(usbManager, device, false);
    if (opened == null) {
      if (!isDeviceStillAttached(device)) {
        evaluateAdapterState();
        return;
      }
      if (isBlockedByMicPrivacy(device, !usbManager.hasPermission(device))) {
        adapterStatus = AdapterStatus.MIC_PRIVACY_BLOCKED;
        errorMessageRes = 0;
        publishState();
      } else {
        setErrorState(R.string.pslink_status_error_body, "Failed to open USB adapter");
      }
      return;
    }

    adapterVersion = opened.version != null ? opened.version.toString() : null;
    UsbDeviceConnection conn = opened.conn;
    InterfaceProbe probe = opened.probe;
    PsLinkProtocol openedProtocol;
    String protocolLabel;
    if (probe.hasCdcV2) {
      openedProtocol =
          new PsLinkCdcV2Protocol(
              conn,
              probe.cdcInterface,
              probe.cdcInEndpoint,
              probe.cdcOutEndpoint,
              device.getProductId(),
              readAdapterSerial(device, conn));
      protocolLabel = "CDC v2";
    } else if (probe.hidInterface != null) {
      openedProtocol = new PsLinkHidV1Protocol(conn, probe.hidInterface);
      protocolLabel = "HID v1";
    } else {
      conn.close();
      setErrorState(
          R.string.pslink_error_no_interface, "No supported USB interface found on adapter");
      return;
    }

    if (!registerInFlightProtocol(openedProtocol)) {
      openedProtocol.close();
      return;
    }
    if (!openedProtocol.start()) {
      boolean wasAlive = openedProtocol.isAlive();
      clearInFlightProtocol(openedProtocol);
      openedProtocol.close();
      if (screenInteractive && wasAlive) {
        setErrorState(
            R.string.pslink_error_claim_failed,
            "Failed to initialize adapter " + protocolLabel + " interface");
      }
      return;
    }

    protocol = openedProtocol;
    openDeviceName = device.getDeviceName();
    consecutivePollFailures = 0;
    errorMessageRes = 0;

    if (!screenInteractive || !openedProtocol.isAlive()) {
      abortOpeningProtocol();
      return;
    }
    syncAdapterLocale();
    if (!screenInteractive || !openedProtocol.isAlive()) {
      abortOpeningProtocol();
      return;
    }
    ensureDongleRadioEnabled();
    if (!screenInteractive || !openedProtocol.isAlive()) {
      abortOpeningProtocol();
      return;
    }

    adapterStatus = AdapterStatus.READY;
    Log.i(
        TAG,
        "Opened PS Link "
            + protocolLabel
            + " adapter "
            + openDeviceName
            + " (fw "
            + adapterVersion
            + ")");
    publishState();
    workerHandler.sendEmptyMessage(MSG_POLL);
  }

  private void syncAdapterLocale() {
    String languageTag = PsLinkUiUtils.primaryLocale(appContext).toLanguageTag();
    if (!TextUtils.isEmpty(languageTag) && !"und".equals(languageTag)) {
      protocol.setReport(PsLinkReports.REPORT_LOCALE, PsLinkReports.encodeLocale(languageTag));
    }
  }

  private void ensureDongleRadioEnabled() {
    byte[] controlBuf = new byte[PsLinkReports.SIZE_CONTROL_GET];
    boolean readOk = protocol.getReport(PsLinkReports.REPORT_CONTROL, controlBuf);
    // Explicitly clear airplane mode if enabled (for example left on by stock OOBE) or unreadable.
    if (!readOk || PsLinkReports.parseAirplaneMode(controlBuf)) {
      boolean cleared =
          protocol.setReport(PsLinkReports.REPORT_CONTROL, PsLinkReports.encodeAirplaneMode(false));
      Log.i(TAG, "Cleared PS Link adapter airplane mode (ok: " + cleared + ")");
    }
  }

  private boolean isBlockedByMicPrivacy(UsbDevice device, boolean permissionRefusedAfterGrant) {
    // Infer a microphone privacy block from a refused USB grant because querying
    // SensorPrivacyManager state requires OBSERVE_SENSOR_PRIVACY (internal|role|installer).
    return permissionRefusedAfterGrant
        && audioBridge.supportsMicPrivacyToggle()
        && isDeviceStillAttached(device);
  }

  private void setErrorState(int messageRes, String logMessage) {
    Log.w(TAG, logMessage);
    adapterStatus = AdapterStatus.ERROR;
    errorMessageRes = messageRes;
    publishState();
  }

  private void pollOnce() {
    if (protocol == null || !screenInteractive) {
      return;
    }
    Arrays.fill(inNetworkBuf, (byte) 0);
    if (!protocol.getReport(PsLinkReports.REPORT_IN_NETWORK, inNetworkBuf)) {
      handlePollFailure();
      return;
    }
    consecutivePollFailures = 0;

    List<InNetworkEntry> entries = PsLinkReports.parseInNetwork(inNetworkBuf);
    boolean[] seen = new boolean[PsLinkReports.MAX_SLOTS];
    NearbySnapshot nextNearby = null;
    NearbySnapshot nextUpdateNeeded = null;
    boolean stateDirty = false;

    for (InNetworkEntry entry : entries) {
      if (!screenInteractive || protocol == null) {
        return;
      }
      int slot = entry.slot;
      seen[slot] = true;
      Arrays.fill(deviceInfoBuf, (byte) 0);
      if (!protocol.getReport(PsLinkReports.REPORT_DEVICE_INFO_BASE + slot, deviceInfoBuf)) {
        continue;
      }
      DeviceInfo info =
          PsLinkReports.parseDeviceInfo(slot, deviceInfoBuf, protocol.supportsExtendedDeviceInfo());
      if (info == null) {
        continue;
      }
      SlotState slotState = slots[slot];
      if (slotState == null) {
        slotState = new SlotState(slot);
        slots[slot] = slotState;
      }
      if (info.connected) {
        stateDirty |= handleConnectedSlotTick(slotState, info);
        continue;
      }
      stateDirty |= handleDisconnectedSlotTick(slotState, info);
      boolean needsUpdate = protocol.deviceNeedsUpgrade(info.firmwareMajor, info.firmwareMinor);
      if (needsUpdate) {
        if (nextUpdateNeeded == null && PsLinkReports.isUpdateNoticeEligible(info)) {
          nextUpdateNeeded = buildNearbySnapshot(slotState, info, true);
        }
      } else if (nextNearby == null && PsLinkReports.isNearbyEligible(info)) {
        nextNearby = buildNearbySnapshot(slotState, info, false);
      }
    }

    // Reconcile slots that disappeared from report 0x82.
    if (connectedSlot != -1 && !seen[connectedSlot]) {
      handleDeviceDisconnected(connectedSlot, true);
      stateDirty = true;
    }
    if (initializingSlot != -1 && !seen[initializingSlot]) {
      initializingSlot = -1;
    }
    for (int idx = 0; idx < PsLinkReports.MAX_SLOTS; idx++) {
      if (!seen[idx]) {
        slots[idx] = null;
      }
    }

    if (nextNearby == null) {
      nextNearby = nextUpdateNeeded;
    }
    if (connectedSlot != -1 || initializingSlot != -1) {
      nextNearby = null;
    }
    if (updateNearbyState(nextNearby)) {
      stateDirty = true;
    }

    if (stateDirty) {
      publishState();
    }
    scheduleNextPoll();
  }

  private void handlePollFailure() {
    consecutivePollFailures++;
    if (consecutivePollFailures < MAX_CONSECUTIVE_POLL_FAILURES) {
      scheduleNextPoll();
      return;
    }
    if (findSupportedAdapter() == null) {
      evaluateAdapterState();
    } else {
      teardownAdapter(true);
      setErrorState(R.string.pslink_error_comm_lost, "Lost communication with PS Link adapter");
    }
  }

  private boolean handleConnectedSlotTick(SlotState slotState, DeviceInfo info) {
    int slot = slotState.slot;
    long now = SystemClock.elapsedRealtime();

    // Only audio categories (headset, earbuds, coupled speakers) carry a routable audio endpoint.
    if (!PsLinkReports.isAudioDeviceCategory(info.category)) {
      slotState.info = info;
      if (slot == initializingSlot) {
        initializingSlot = -1;
      }
      if (slot == connectedSlot) {
        handleDeviceDisconnected(slot, true);
        return true;
      }
      return false;
    }

    if (slot == connectedSlot) {
      return updateActiveConnectedSlot(slotState, info, now);
    }
    if (connectedSlot != -1) {
      // Single active audio device model; ignore secondary slot while one is connected.
      slotState.info = info;
      return false;
    }
    if (slot != initializingSlot) {
      initializingSlot = slot;
      initializingDeadlineMs = now + CONNECT_SETTLE_MS;
      slotState.info = info;
      return false;
    }
    if (now < initializingDeadlineMs) {
      slotState.info = info;
      return false;
    }

    // Settle gate elapsed: read metadata, register ALSA headset, and sync mute/volume.
    initializingSlot = -1;
    completeDeviceConnect(slotState, info);
    return true;
  }

  private void completeDeviceConnect(SlotState slotState, DeviceInfo info) {
    int slot = slotState.slot;
    slotState.info = info;
    slotState.speakerVolume = info.speakerVolume;
    loadSlotNames(slotState);
    loadAudioSettings(slotState);
    if (!screenInteractive || protocol == null) {
      return;
    }

    connectedSlot = slot;
    adapterStatus = AdapterStatus.CONNECTED;
    currentNearby = null;
    lastReportedMicVolume = info.microphoneVolume;

    long now = SystemClock.elapsedRealtime();
    boolean hostMuted = app.isMicMuted();
    if (info.microphoneVolume == PsLinkReports.MAX_LEVEL) {
      awaitingInitialConnectUnmute = false;
    } else {
      awaitingInitialConnectUnmute = true;
      initialUnmuteDeadlineMs = now + INITIAL_UNMUTE_WINDOW_MS;
    }
    sendConsoleMute(slot, hostMuted);

    String displayName = slotState.resolveDisplayName(appContext);
    boolean hasInput = hasAudioInput(info);
    connectedHasInput = hasInput;
    volumeBehaviorConfigured = false;
    pendingInitialVolumeSync = false;
    initialVolumeSyncAttempts = 0;
    if (audioBridge.registerHeadset(displayName, hasInput)) {
      pendingInitialVolumeSync = true;
      AudioDeviceInfo existing = audioBridge.findActivePsLinkOutput();
      if (existing != null) {
        configurePsLinkOutput(existing);
      }
    }

    overlay.dismissNearby();
    overlay.showToast(
        PsLinkUiUtils.categoryIconRes(info.category),
        appContext.getString(R.string.pslink_toast_connected, displayName));
    Log.i(TAG, "Connected PS Link device: " + displayName + " (slot " + slot + ")");
    // Publish immediately so audio routing and UI reflect the connection before reading custom EQ
    // preset names (each user preset requires a 100 ms adapter select delay).
    publishState();
    loadUserEqPresetNames(slotState);
  }

  private boolean updateActiveConnectedSlot(SlotState slotState, DeviceInfo info, long now) {
    DeviceInfo previous = slotState.info;
    slotState.info = info;

    boolean hasInput = hasAudioInput(info);
    if (hasInput != connectedHasInput) {
      connectedHasInput = hasInput;
      audioBridge.setInputRegistered(hasInput);
    }

    handleHeadsetMicVolume(slotState.slot, info.microphoneVolume, now);

    boolean volumeChanged = false;
    if (now >= headsetVolumeEchoSuppressUntilMs && info.speakerVolume != slotState.speakerVolume) {
      slotState.speakerVolume = info.speakerVolume;
      syncMediaVolumeToHost(info.speakerVolume, !volumeUiSuppressed);
      volumeChanged = true;
    }

    return previous == null
        || previous.batteryLevel != info.batteryLevel
        || previous.charging != info.charging
        || previous.poweredExternally != info.poweredExternally
        || previous.leftBatteryLevel != info.leftBatteryLevel
        || previous.rightBatteryLevel != info.rightBatteryLevel
        || previous.caseBatteryLevel != info.caseBatteryLevel
        || previous.leftPresent != info.leftPresent
        || previous.rightPresent != info.rightPresent
        || previous.leftCharging != info.leftCharging
        || previous.rightCharging != info.rightCharging
        || volumeChanged
        || previous.firmwareMajor != info.firmwareMajor
        || previous.firmwareMinor != info.firmwareMinor;
  }

  private void handleHeadsetMicVolume(int slot, int micVolume, long now) {
    if (awaitingInitialConnectUnmute && micVolume == PsLinkReports.MAX_LEVEL) {
      awaitingInitialConnectUnmute = false;
      lastReportedMicVolume = micVolume;
      if (app.isMicMuted()) {
        sendConsoleMute(slot, true);
      }
      return;
    }
    if (awaitingInitialConnectUnmute && now >= initialUnmuteDeadlineMs) {
      awaitingInitialConnectUnmute = false;
    }

    if (micVolume == lastReportedMicVolume) {
      return;
    }
    lastReportedMicVolume = micVolume;
    if (now < muteEchoSuppressUntilMs) {
      return;
    }
    boolean headsetMuted = micVolume == 0;
    if (headsetMuted != app.isMicMuted()) {
      app.setMicMuted(headsetMuted, true);
    }
  }

  private boolean handleDisconnectedSlotTick(SlotState slotState, DeviceInfo info) {
    int slot = slotState.slot;
    boolean uuidChanged = slotState.info != null && !slotState.info.uuid.equals(info.uuid);
    if (uuidChanged) {
      slotState.nameLoaded = false;
      slotState.userName = "";
      slotState.productName = "";
    }
    slotState.info = info;
    if (slot == initializingSlot) {
      initializingSlot = -1;
    }
    if (slot == connectedSlot) {
      handleDeviceDisconnected(slot, true);
      return true;
    }
    return false;
  }

  private void handleDeviceDisconnected(int slot, boolean showToast) {
    SlotState slotState = PsLinkReports.isValidSlot(slot) ? slots[slot] : null;
    String displayName =
        slotState != null
            ? slotState.resolveDisplayName(appContext)
            : appContext.getString(R.string.pslink_default_device_name);
    int category =
        slotState != null && slotState.info != null
            ? slotState.info.category
            : PsLinkReports.CATEGORY_HEADSET;

    connectedSlot = -1;
    connectedHasInput = false;
    volumeBehaviorConfigured = false;
    pendingInitialVolumeSync = false;
    awaitingInitialConnectUnmute = false;
    lastReportedMicVolume = -1;
    lastSyncedStreamVolume = -1;
    workerHandler.removeMessages(MSG_RETRY_INITIAL_VOLUME);
    audioBridge.unregisterHeadset();

    if (protocol != null && screenInteractive) {
      adapterStatus = AdapterStatus.READY;
    }
    if (showToast && screenInteractive) {
      overlay.showToast(
          PsLinkUiUtils.categoryIconRes(category),
          appContext.getString(R.string.pslink_toast_disconnected, displayName));
    }
    Log.i(TAG, "Disconnected PS Link device: " + displayName + " (slot " + slot + ")");
  }

  private NearbySnapshot buildNearbySnapshot(
      SlotState slotState, DeviceInfo info, boolean firmwareNeedsUpdate) {
    ensureSlotNameLoaded(slotState);
    return new NearbySnapshot(
        slotState.slot,
        info.uuid,
        slotState.resolveDisplayName(appContext),
        info.category,
        firmwareNeedsUpdate);
  }

  private boolean updateNearbyState(NearbySnapshot nextNearby) {
    boolean changed =
        currentNearby == null ? nextNearby != null : !currentNearby.equals(nextNearby);
    currentNearby = nextNearby;
    if (nextNearby == null || !screenInteractive || overlay.isNearbyVisible()) {
      return changed;
    }
    if (nextNearby.firmwareNeedsUpdate) {
      if (!nextNearby.uuid.equals(lastUpdatePromptUuid)) {
        lastUpdatePromptUuid = nextNearby.uuid;
        logFirmwareUpdateRequired(nextNearby);
        overlay.showFirmwareUpdateRequired(nextNearby.name);
      }
      return changed;
    }
    if (nextNearby.uuid.equals(lastUpdatePromptUuid)) {
      lastUpdatePromptUuid = null;
    }
    if (!nextNearby.uuid.equals(lastNearbyUuid)) {
      lastNearbyUuid = nextNearby.uuid;
      overlay.showNearby(nextNearby.name);
    }
    return changed;
  }

  private void logFirmwareUpdateRequired(NearbySnapshot nearby) {
    SlotState slotState = PsLinkReports.isValidSlot(nearby.slot) ? slots[nearby.slot] : null;
    DeviceInfo info = slotState != null ? slotState.info : null;
    String version =
        info != null
            ? PsLinkReports.formatVersion(info.firmwareMajor, info.firmwareMinor)
            : "unknown";
    Log.w(
        TAG,
        "Nearby PS Link device requires firmware update: "
            + nearby.name
            + " (fw "
            + version
            + ", slot "
            + nearby.slot
            + ")");
  }

  private void refreshConnectedSlotAfterReset(SlotState slotState) {
    int slot = slotState.slot;
    Arrays.fill(deviceInfoBuf, (byte) 0);
    if (protocol.getReport(PsLinkReports.REPORT_DEVICE_INFO_BASE + slot, deviceInfoBuf)) {
      DeviceInfo info =
          PsLinkReports.parseDeviceInfo(slot, deviceInfoBuf, protocol.supportsExtendedDeviceInfo());
      if (info != null) {
        slotState.info = info;
        slotState.speakerVolume = info.speakerVolume;
      }
    }
    loadSlotNames(slotState);
    loadAudioSettings(slotState);
    loadUserEqPresetNames(slotState);
    syncMediaVolumeToHost(slotState.speakerVolume, false);
  }

  private void ensureSlotNameLoaded(SlotState slotState) {
    if (!slotState.nameLoaded) {
      loadSlotNames(slotState);
    }
  }

  private void loadSlotNames(SlotState slotState) {
    slotState.nameLoaded = true;
    byte[] nameBuf = new byte[PsLinkReports.SIZE_NAME];
    if (protocol.getReport(PsLinkReports.REPORT_NAME_BASE + slotState.slot, nameBuf)) {
      slotState.userName = PsLinkReports.parseName(nameBuf).trim();
    } else {
      slotState.userName = "";
    }
    byte[] productBuf = new byte[PsLinkReports.SIZE_PRODUCT_NAME];
    if (protocol.getReport(PsLinkReports.REPORT_PRODUCT_NAME_BASE + slotState.slot, productBuf)) {
      slotState.productName = PsLinkReports.parseName(productBuf).trim();
    } else {
      slotState.productName = "";
    }
  }

  private void loadAudioSettings(SlotState slotState) {
    byte[] buf = new byte[PsLinkReports.SIZE_AUDIO_SETTINGS];
    if (!protocol.getReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + slotState.slot, buf)) {
      return;
    }
    AudioSettings settings = PsLinkReports.parseAudioSettings(buf);
    if (settings == null) {
      return;
    }
    if (settings.speakerVolume != null) {
      slotState.speakerVolume = settings.speakerVolume.intValue();
    }
    if (settings.sidetoneVolume != null) {
      slotState.sidetoneVolume = settings.sidetoneVolume.intValue();
    }
    if (settings.eqPreset != null) {
      slotState.eqPreset = settings.eqPreset.intValue();
    }
    for (int preset = 0; preset < PsLinkReports.EQ_PRESET_COUNT; preset++) {
      if (settings.eqPresetValid[preset]) {
        System.arraycopy(
            settings.eqBands[preset], 0, slotState.eqBands[preset], 0, PsLinkReports.EQ_BAND_COUNT);
      } else {
        Arrays.fill(slotState.eqBands[preset], 0);
      }
    }
  }

  private void loadUserEqPresetNames(SlotState slotState) {
    // Factory presets (0..EQ_USER_PRESET_FIRST - 1) always display localized built-in labels.
    for (int preset = PsLinkReports.EQ_USER_PRESET_FIRST;
        preset < PsLinkReports.EQ_PRESET_COUNT;
        preset++) {
      if (!screenInteractive || protocol == null) {
        return;
      }
      String name = readEqPresetName(slotState.slot, preset);
      slotState.eqPresetNames[preset] = name != null ? name : "";
    }
  }

  private String readEqPresetName(int slot, int preset) {
    int reportId = PsLinkReports.REPORT_EQ_NAME_BASE + slot;
    byte[] selectBuf = PsLinkReports.encodeEqNameSelect(slot, preset);
    if (!protocol.setReport(reportId, selectBuf)) {
      return null;
    }
    // Adapter requires a brief delay after selecting an EQ preset before returning its name.
    sleepWhileInteractive(EQ_NAME_SELECT_DELAY_MS);
    if (!screenInteractive || protocol == null) {
      return null;
    }
    byte[] readBuf = new byte[PsLinkReports.SIZE_EQ_NAME];
    if (!protocol.getReport(reportId, readBuf)) {
      return null;
    }
    return PsLinkReports.parseEqName(readBuf).trim();
  }

  private void sendConsoleMute(int slot, boolean muted) {
    byte[] report = PsLinkReports.encodeConsoleMute(slot, muted);
    if (protocol.setReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + slot, report)) {
      muteEchoSuppressUntilMs = SystemClock.elapsedRealtime() + ECHO_SUPPRESS_MS;
    }
  }

  private void configurePsLinkOutput(AudioDeviceInfo deviceInfo) {
    if (!volumeBehaviorConfigured) {
      volumeBehaviorConfigured = audioBridge.setAbsoluteVolumeBehavior(deviceInfo);
    }
    if (pendingInitialVolumeSync) {
      tryInitialVolumeSync();
    }
  }

  private void tryInitialVolumeSync() {
    workerHandler.removeMessages(MSG_RETRY_INITIAL_VOLUME);
    SlotState connected = getConnectedSlotState();
    if (!pendingInitialVolumeSync || connected == null) {
      pendingInitialVolumeSync = false;
      return;
    }
    if (syncMediaVolumeToHost(connected.speakerVolume, false)) {
      pendingInitialVolumeSync = false;
      return;
    }
    if (initialVolumeSyncAttempts < INITIAL_VOLUME_MAX_RETRIES) {
      initialVolumeSyncAttempts++;
      workerHandler.sendEmptyMessageDelayed(MSG_RETRY_INITIAL_VOLUME, INITIAL_VOLUME_RETRY_MS);
    } else {
      pendingInitialVolumeSync = false;
    }
  }

  /**
   * Mirrors a PS Link speaker level (0..15) onto STREAM_MUSIC only when media is currently routed
   * to the PS Link ALSA address. Returns true if media was routed to PS Link.
   */
  private boolean syncMediaVolumeToHost(int level, boolean showUi) {
    if (!audioBridge.isMediaRoutedToPsLink()) {
      return false;
    }
    int target = audioBridge.setMediaVolumeFromLevel(level, showUi);
    if (target >= 0) {
      lastSyncedStreamVolume = target;
      volumeEchoSuppressUntilMs = SystemClock.elapsedRealtime() + ECHO_SUPPRESS_MS;
    }
    return true;
  }

  private void handleVolumeChanged(Intent intent) {
    int streamType = intent.getIntExtra(EXTRA_VOLUME_STREAM_TYPE, -1);
    int streamValue = intent.getIntExtra(EXTRA_VOLUME_STREAM_VALUE, -1);
    if (streamType != AudioManager.STREAM_MUSIC || streamValue < 0) {
      return;
    }
    SlotState connected = getConnectedSlotState();
    if (protocol == null || connected == null || !audioBridge.isMediaRoutedToPsLink()) {
      return;
    }
    long now = SystemClock.elapsedRealtime();
    if (now < volumeEchoSuppressUntilMs && streamValue == lastSyncedStreamVolume) {
      return;
    }
    int maxVol = audioBridge.getMediaMaxVolume();
    if (maxVol <= 0) {
      return;
    }
    int level = PsLinkReports.streamVolumeToLevel(streamValue, maxVol);
    if (level == connected.speakerVolume) {
      return;
    }
    byte[] report = PsLinkReports.encodeSpeakerVolume(connected.slot, level);
    if (protocol.setReport(PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + connected.slot, report)) {
      connected.speakerVolume = level;
      headsetVolumeEchoSuppressUntilMs = now + ECHO_SUPPRESS_MS;
      publishState();
    }
  }

  private void handleSystemMicMuteChanged() {
    AudioManager audioManager = audioBridge.getAudioManager();
    if (audioManager != null) {
      boolean muted = audioManager.isMicrophoneMute();
      if (muted != app.isMicMuted()) {
        app.setMicMuted(muted, false);
      }
    }
    if (adapterStatus == AdapterStatus.MIC_PRIVACY_BLOCKED && screenInteractive) {
      evaluateAdapterState();
    }
  }

  private void teardownAdapter(boolean showDisconnectToast) {
    workerHandler.removeMessages(MSG_POLL);
    workerHandler.removeMessages(MSG_RETRY_INITIAL_VOLUME);
    if (connectedSlot != -1) {
      handleDeviceDisconnected(connectedSlot, showDisconnectToast);
    } else {
      audioBridge.unregisterHeadset();
    }
    clearAllSlots();
    closeProtocolOnly();
  }

  private void abortOpeningProtocol() {
    closeProtocolOnly();
    if (screenInteractive) {
      setErrorState(R.string.pslink_error_comm_lost, "Lost communication with PS Link adapter");
    }
  }

  private void closeProtocolOnly() {
    PsLinkProtocol active = protocol;
    protocol = null;
    openDeviceName = null;
    consecutivePollFailures = 0;
    if (active != null) {
      clearInFlightProtocol(active);
      active.close();
    }
  }

  private boolean registerInFlightProtocol(PsLinkProtocol candidate) {
    synchronized (screenLock) {
      if (!screenInteractive) {
        return false;
      }
      inFlightProtocol = candidate;
      return true;
    }
  }

  private void clearInFlightProtocol(PsLinkProtocol candidate) {
    synchronized (screenLock) {
      if (inFlightProtocol == candidate) {
        inFlightProtocol = null;
      }
    }
  }

  private void clearAllSlots() {
    Arrays.fill(slots, null);
    connectedSlot = -1;
    initializingSlot = -1;
    currentNearby = null;
  }

  private SlotState getConnectedSlotState() {
    return PsLinkReports.isValidSlot(connectedSlot) ? slots[connectedSlot] : null;
  }

  private void scheduleNextPoll() {
    workerHandler.removeMessages(MSG_POLL);
    if (protocol == null || !screenInteractive) {
      return;
    }
    long delay = (connectedSlot != -1 || initializingSlot != -1) ? POLL_ACTIVE_MS : POLL_IDLE_MS;
    workerHandler.sendEmptyMessageDelayed(MSG_POLL, delay);
  }

  private void refreshNearbyDisplayName() {
    if (currentNearby == null || !PsLinkReports.isValidSlot(currentNearby.slot)) {
      return;
    }
    SlotState slotState = slots[currentNearby.slot];
    if (slotState == null || slotState.info == null) {
      return;
    }
    currentNearby =
        new NearbySnapshot(
            currentNearby.slot,
            currentNearby.uuid,
            slotState.resolveDisplayName(appContext),
            currentNearby.category,
            currentNearby.firmwareNeedsUpdate);
  }

  private int getBundledAdapterVersionCode() {
    if (bundledAdapterVersionCode == Integer.MIN_VALUE) {
      int code =
          PsLinkFirmwareUpdater.readAvailableVersionCode(
              new File(PsLinkFirmwareUpdater.DEFAULT_FIRMWARE_DIR));
      if (code > 0) {
        bundledAdapterVersionCode = code;
      } else {
        return -1;
      }
    }
    return bundledAdapterVersionCode;
  }

  private String resolveAvailableAdapterUpdateVersion() {
    if (!adapterPresent || TextUtils.isEmpty(adapterVersion)) {
      return null;
    }
    int currentCode = PsLinkReports.parseVersionCode(adapterVersion);
    int bundledCode = getBundledAdapterVersionCode();
    if (currentCode <= 0 || bundledCode <= currentCode) {
      return null;
    }
    return PsLinkReports.formatVersionCode(bundledCode);
  }

  private void publishState() {
    SlotState connected = getConnectedSlotState();
    DeviceSnapshot deviceSnapshot =
        connected != null && connected.info != null ? connected.toSnapshot(appContext) : null;
    PsLinkState next =
        new PsLinkState(
            adapterStatus,
            userEnabled,
            adapterPresent,
            adapterVersion,
            resolveAvailableAdapterUpdateVersion(),
            adapterUpdateInProgress,
            wiredHeadsetConnected,
            app.isMicMuted(),
            deviceSnapshot,
            currentNearby,
            errorMessageRes);
    PsLinkState previous = publishedState;
    if (next.equals(previous)) {
      return;
    }
    publishedState = next;
    statusBarIcon.sync(next, false);
    boolean tileChanged = !next.isTileEquivalent(previous);
    mainHandler.post(() -> {
      for (StateListener listener : listeners) {
        listener.onPsLinkStateChanged(next);
      }
      if (tileChanged) {
        QHenApplication.requestTileRefresh(appContext, PsLinkTileService.class);
      }
    });
  }

  private UsbDevice findSupportedAdapter() {
    UsbManager usbManager = audioBridge.getUsbManager();
    if (usbManager == null) {
      return null;
    }
    HashMap<String, UsbDevice> devices = usbManager.getDeviceList();
    if (devices == null) {
      return null;
    }
    for (UsbDevice device : devices.values()) {
      if (PsLinkReports.isSupportedAdapter(device.getVendorId(), device.getProductId())) {
        return device;
      }
    }
    return null;
  }

  private boolean isDeviceStillAttached(UsbDevice target) {
    UsbManager usbManager = audioBridge.getUsbManager();
    if (usbManager == null || target == null) {
      return false;
    }
    HashMap<String, UsbDevice> devices = usbManager.getDeviceList();
    return devices != null && devices.containsKey(target.getDeviceName());
  }

  private boolean isSystemAirplaneModeOn() {
    try {
      return Settings.Global.getInt(
              appContext.getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0)
          != 0;
    } catch (Throwable err) {
      return false;
    }
  }

  private boolean hasAudioInput(DeviceInfo info) {
    if (protocol != null && protocol.supportsExtendedDeviceInfo()) {
      return info.micAvailable && !info.forceMuted;
    }
    // HID v1 does not populate byte 57 mic-availability flags.
    return info.category != PsLinkReports.CATEGORY_COUPLED_SPEAKERS;
  }

  private static String readAdapterSerial(UsbDevice device, UsbDeviceConnection conn) {
    try {
      String serial = device.getSerialNumber();
      if (!TextUtils.isEmpty(serial)) {
        return serial;
      }
    } catch (Throwable err) {
      Log.w(TAG, "Failed reading UsbDevice serial: " + err.getMessage());
    }
    try {
      return conn.getSerial();
    } catch (Throwable err) {
      Log.w(TAG, "Failed reading UsbDeviceConnection serial: " + err.getMessage());
      return null;
    }
  }

  private static UsbDeviceConnection openUsbConnectionSafely(
      UsbManager usbManager, UsbDevice device) {
    try {
      return usbManager.openDevice(device);
    } catch (Throwable err) {
      Log.w(TAG, "openDevice failed: " + err.getMessage());
      return null;
    }
  }

  private void postResult(ResultCallback callback, boolean success) {
    if (callback != null) {
      mainHandler.post(() -> callback.onResult(success));
    }
  }

  /** Sleeps up to millis, waking immediately on screen-off without interrupting the looper. */
  private void sleepWhileInteractive(long millis) {
    long deadlineNs = System.nanoTime() + millis * 1_000_000L;
    synchronized (screenLock) {
      while (screenInteractive) {
        long remainingNs = deadlineNs - System.nanoTime();
        if (remainingNs <= 0L) {
          return;
        }
        long waitMs = remainingNs / 1_000_000L;
        int waitNs = (int) (remainingNs % 1_000_000L);
        try {
          screenLock.wait(waitMs, waitNs);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          return;
        }
      }
    }
  }

  private void handleSystemEvent(Intent intent) {
    if (intent == null) {
      return;
    }
    String action = intent.getAction();
    if (UsbManager.ACTION_USB_DEVICE_DETACHED.equals(action)) {
      if (adapterUpdateInProgress) {
        return;
      }
      UsbDevice detached = intent.getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice.class);
      if (detached != null
          && (detached.getDeviceName().equals(openDeviceName)
              || PsLinkReports.isSupportedAdapter(
                  detached.getVendorId(), detached.getProductId()))) {
        teardownAdapter(true);
      }
      evaluateAdapterState();
      if (!adapterPresent) {
        // Re-check external USB host state shortly after detach in case it flips after broadcast.
        workerHandler.sendEmptyMessageDelayed(MSG_EVALUATE, OTG_RECHECK_DELAY_MS);
      }
    } else if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(action)) {
      if (adapterUpdateInProgress) {
        return;
      }
      evaluateAdapterState();
      if (!adapterPresent) {
        workerHandler.sendEmptyMessageDelayed(MSG_EVALUATE, OTG_RECHECK_DELAY_MS);
      }
    } else if (Intent.ACTION_AIRPLANE_MODE_CHANGED.equals(action)) {
      evaluateAdapterState();
    } else if (ACTION_VOLUME_CHANGED.equals(action)) {
      handleVolumeChanged(intent);
    } else if (AudioManager.ACTION_MICROPHONE_MUTE_CHANGED.equals(action)) {
      handleSystemMicMuteChanged();
    }
  }

  private void handleAudioDevicesAdded(AudioDeviceInfo[] addedDevices) {
    boolean wasInitialized = audioCallbackInitialized;
    audioCallbackInitialized = true;
    if (addedDevices != null) {
      for (AudioDeviceInfo info : addedDevices) {
        if (audioBridge.isActivePsLinkOutput(info)) {
          configurePsLinkOutput(info);
        }
      }
    }
    refreshWiredHeadsetState(wasInitialized);
  }

  private void refreshWiredHeadsetState(boolean allowConnectToast) {
    boolean nowConnected = audioBridge.hasWiredAnalogHeadset();
    if (nowConnected == wiredHeadsetConnected) {
      return;
    }
    wiredHeadsetConnected = nowConnected;
    if (nowConnected && allowConnectToast && screenInteractive) {
      overlay.showToast(
          R.drawable.ic_pslink_wired, appContext.getString(R.string.pslink_toast_wired_headset));
    }
    publishState();
  }

  private static final class SystemEventReceiver extends BroadcastReceiver {
    private final QHenPsLinkController owner;

    SystemEventReceiver(QHenPsLinkController owner) {
      this.owner = owner;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
      owner.handleSystemEvent(intent);
    }
  }

  private static final class PsLinkAudioDeviceCallback extends AudioDeviceCallback {
    private final QHenPsLinkController owner;

    PsLinkAudioDeviceCallback(QHenPsLinkController owner) {
      this.owner = owner;
    }

    @Override
    public void onAudioDevicesAdded(AudioDeviceInfo[] addedDevices) {
      owner.handleAudioDevicesAdded(addedDevices);
    }

    @Override
    public void onAudioDevicesRemoved(AudioDeviceInfo[] removedDevices) {
      owner.refreshWiredHeadsetState(false);
    }
  }
}
