package com.qhen.pslink;

import android.content.Context;
import android.content.SharedPreferences;
import android.hardware.SensorPrivacyManager;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbManager;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.text.TextUtils;
import android.util.Log;
import com.qhen.QHenApplication;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Bridges PlayStation Link ALSA registration, absolute volume behavior, and USB permission grants
 * using cached reflection for hidden platform APIs, plus microphone privacy toggle checks.
 *
 * <p>All audio routing and volume operations are strictly scoped to the PS Link adapter's own
 * card=N;device=0 ALSA address so external USB-C headsets and DACs managed by UsbAlsaManager are
 * never disturbed.
 */
final class PsLinkAudioBridge {
  private static final String TAG = "PsLinkAudioBridge";

  static final String PREF_LAST_ALSA_ADDR = "last_pslink_alsa_addr";

  // Native AudioSystem device types for USB headsets.
  static final int AUDIO_DEVICE_OUT_USB_HEADSET = 0x04000000;
  static final int AUDIO_DEVICE_IN_USB_HEADSET = 0x82000000;

  // AudioManager.DEVICE_VOLUME_BEHAVIOR_ABSOLUTE and AudioManager.FLAG_ABSOLUTE_VOLUME.
  private static final int DEVICE_VOLUME_BEHAVIOR_ABSOLUTE = 3;
  private static final int FLAG_ABSOLUTE_VOLUME = 0x2000;

  // SensorPrivacyManager.Sensors.MICROPHONE.
  private static final int SENSOR_MICROPHONE = 1;

  private static final String PROC_ASOUND_DIR = "/proc/asound";
  private static final int ALSA_LOOKUP_MAX_ATTEMPTS = 8;
  private static final long ALSA_LOOKUP_RETRY_MS = 100L;

  private final Context appContext;
  private final AudioManager audioManager;
  private final UsbManager usbManager;
  private final SensorPrivacyManager sensorPrivacyManager;
  private final SharedPreferences prefs;
  private final AudioAttributes mediaAttributes;

  private final Method setWiredDeviceStateMethod;
  private final Method setDeviceVolumeBehaviorMethod;
  private final Method getDevicesForAttributesMethod;
  private final Constructor<?> audioDeviceAttrsCtor;
  private final Method audioDeviceAttrsGetTypeMethod;
  private final Method audioDeviceAttrsGetAddressMethod;
  private final Method grantPermissionPkgMethod;

  private String activeAlsaAddress;
  private String activeDeviceName;
  private boolean activeHasInput;

  PsLinkAudioBridge(Context context, SharedPreferences deviceProtectedPrefs) {
    this.appContext = context.getApplicationContext();
    this.audioManager = (AudioManager) appContext.getSystemService(Context.AUDIO_SERVICE);
    this.usbManager = (UsbManager) appContext.getSystemService(Context.USB_SERVICE);
    this.sensorPrivacyManager = appContext.getSystemService(SensorPrivacyManager.class);
    this.prefs = deviceProtectedPrefs;
    this.mediaAttributes =
        new AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_MEDIA)
            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
            .build();

    this.setWiredDeviceStateMethod =
        findMethod(
            AudioManager.class,
            "setWiredDeviceConnectionState",
            int.class,
            int.class,
            String.class,
            String.class);
    this.getDevicesForAttributesMethod =
        findMethod(AudioManager.class, "getDevicesForAttributes", AudioAttributes.class);

    Class<?> attrsClass = findClass("android.media.AudioDeviceAttributes");
    this.audioDeviceAttrsCtor =
        attrsClass != null ? findConstructor(attrsClass, AudioDeviceInfo.class) : null;
    this.audioDeviceAttrsGetTypeMethod =
        attrsClass != null ? findMethod(attrsClass, "getType") : null;
    this.audioDeviceAttrsGetAddressMethod =
        attrsClass != null ? findMethod(attrsClass, "getAddress") : null;
    this.setDeviceVolumeBehaviorMethod =
        attrsClass != null
            ? findMethod(AudioManager.class, "setDeviceVolumeBehavior", attrsClass, int.class)
            : null;

    this.grantPermissionPkgMethod =
        findMethod(UsbManager.class, "grantPermission", UsbDevice.class, String.class);
  }

  AudioManager getAudioManager() {
    return audioManager;
  }

  UsbManager getUsbManager() {
    return usbManager;
  }

  /** Returns true when a platform extension reports an active external USB-C host/OTG device. */
  boolean isUsbOtgActive() {
    return QHenApplication.isExternalUsbHostActive();
  }

  /**
   * Attempts to grant USB access to this package using MANAGE_USB. Returns true if the grant call
   * itself completed without throwing (the caller must still verify hasPermission).
   */
  boolean grantUsbPermission(UsbDevice device) {
    if (usbManager == null || device == null || grantPermissionPkgMethod == null) {
      return false;
    }
    try {
      grantPermissionPkgMethod.invoke(usbManager, device, appContext.getPackageName());
      return true;
    } catch (Throwable err) {
      Log.w(TAG, "grantPermission(device, pkg) failed: " + unwrapMessage(err));
      return false;
    }
  }

  boolean supportsMicPrivacyToggle() {
    if (sensorPrivacyManager == null) {
      return false;
    }
    try {
      return sensorPrivacyManager.supportsSensorToggle(SENSOR_MICROPHONE);
    } catch (Throwable err) {
      return false;
    }
  }

  /**
   * Removes any stale PS Link TYPE_USB_HEADSET registration left behind by a prior process crash or
   * restart, without ever touching external USB-C headsets or DACs.
   */
  void reconcileStaleDevices() {
    String lastAddress = prefs.getString(PREF_LAST_ALSA_ADDR, null);
    if (audioManager == null) {
      return;
    }
    // Bitmask per stale address: 1 = output sink seen, 2 = input source seen.
    Map<String, Integer> staleAddresses = new LinkedHashMap<>();
    AudioDeviceInfo[] devices = audioManager.getDevices(AudioManager.GET_DEVICES_ALL);
    if (devices != null) {
      for (AudioDeviceInfo info : devices) {
        if (info.getType() != AudioDeviceInfo.TYPE_USB_HEADSET) {
          continue;
        }
        String address = info.getAddress();
        if (TextUtils.isEmpty(address) || !isStalePsLinkAddress(address, lastAddress)) {
          continue;
        }
        int mask = staleAddresses.containsKey(address) ? staleAddresses.get(address) : 0;
        if (info.isSink()) {
          mask |= 1;
        }
        if (info.isSource()) {
          mask |= 2;
        }
        staleAddresses.put(address, mask);
      }
    }
    for (Map.Entry<String, Integer> entry : staleAddresses.entrySet()) {
      String address = entry.getKey();
      int mask = entry.getValue();
      Log.i(TAG, "Reconciling stale PS Link audio device " + address + " (mask " + mask + ")");
      if ((mask & 1) != 0) {
        invokeSetWiredDeviceState(AUDIO_DEVICE_OUT_USB_HEADSET, 0, address, "PS Link");
      }
      if ((mask & 2) != 0) {
        invokeSetWiredDeviceState(AUDIO_DEVICE_IN_USB_HEADSET, 0, address, "PS Link");
      }
    }
    if (lastAddress != null) {
      prefs.edit().remove(PREF_LAST_ALSA_ADDR).apply();
    }
  }

  private boolean isStalePsLinkAddress(String address, String lastAddress) {
    int cardNum = parseCardNumber(address);
    if (cardNum < 0) {
      return false;
    }
    File usbidFile = new File(PROC_ASOUND_DIR, "card" + cardNum + "/usbid");
    if (usbidFile.exists()) {
      return PsLinkReports.isSupportedAdapterUsbId(readFirstLine(usbidFile));
    }
    // Card is gone; only disconnect if it was the exact address we previously registered.
    return address.equals(lastAddress);
  }

  /**
   * Scans /proc/asound/cardN/usbid for a PS Link adapter with bounded retries while snd-usb-audio
   * finishes probing. Returns "card=N;device=0" or null if not found.
   */
  String findPsLinkAlsaAddress() {
    for (int attempt = 0; attempt < ALSA_LOOKUP_MAX_ATTEMPTS; attempt++) {
      String found = scanPsLinkAlsaAddressOnce();
      if (found != null) {
        return found;
      }
      if (attempt + 1 < ALSA_LOOKUP_MAX_ATTEMPTS) {
        try {
          Thread.sleep(ALSA_LOOKUP_RETRY_MS);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          return null;
        }
      }
    }
    return null;
  }

  private String scanPsLinkAlsaAddressOnce() {
    File asoundDir = new File(PROC_ASOUND_DIR);
    File[] entries = asoundDir.listFiles();
    if (entries == null) {
      return null;
    }
    for (File entry : entries) {
      String name = entry.getName();
      if (!name.startsWith("card") || !entry.isDirectory()) {
        continue;
      }
      int cardNum = parseUnsignedInt(name.substring(4));
      if (cardNum < 0) {
        continue;
      }
      String usbId = readFirstLine(new File(entry, "usbid"));
      if (PsLinkReports.isSupportedAdapterUsbId(usbId)) {
        return "card=" + cardNum + ";device=0";
      }
    }
    return null;
  }

  /**
   * Registers the PS Link ALSA card as a connected USB headset output, and also registers the input
   * endpoint when the connected device currently exposes an available microphone.
   */
  boolean registerHeadset(String deviceName, boolean hasInput) {
    String address = findPsLinkAlsaAddress();
    if (address == null) {
      Log.w(TAG, "No ALSA card found for PS Link adapter");
      return false;
    }
    if (activeAlsaAddress != null && !activeAlsaAddress.equals(address)) {
      unregisterHeadset();
    }
    String safeName = TextUtils.isEmpty(deviceName) ? "PS Link" : deviceName;
    if (activeAlsaAddress != null && activeHasInput && !hasInput) {
      invokeSetWiredDeviceState(AUDIO_DEVICE_IN_USB_HEADSET, 0, address, safeName);
      activeHasInput = false;
    }
    prefs.edit().putString(PREF_LAST_ALSA_ADDR, address).apply();
    activeAlsaAddress = address;
    activeDeviceName = safeName;
    boolean outOk = invokeSetWiredDeviceState(AUDIO_DEVICE_OUT_USB_HEADSET, 1, address, safeName);
    boolean inOk =
        hasInput && invokeSetWiredDeviceState(AUDIO_DEVICE_IN_USB_HEADSET, 1, address, safeName);
    activeHasInput = inOk;
    if (!outOk && !inOk) {
      activeAlsaAddress = null;
      activeDeviceName = null;
      activeHasInput = false;
      prefs.edit().remove(PREF_LAST_ALSA_ADDR).apply();
    }
    Log.i(
        TAG,
        "Registered PS Link audio "
            + address
            + " (out: "
            + outOk
            + ", in: "
            + inOk
            + ", hasInput: "
            + hasInput
            + ")");
    return outOk || inOk;
  }

  /**
   * Updates whether the PS Link input endpoint is registered without toggling the active output
   * sink, so dynamic microphone availability changes do not interrupt playback.
   */
  void setInputRegistered(boolean hasInput) {
    if (activeAlsaAddress == null || activeHasInput == hasInput) {
      return;
    }
    String safeName = TextUtils.isEmpty(activeDeviceName) ? "PS Link" : activeDeviceName;
    if (hasInput) {
      activeHasInput =
          invokeSetWiredDeviceState(AUDIO_DEVICE_IN_USB_HEADSET, 1, activeAlsaAddress, safeName);
    } else {
      invokeSetWiredDeviceState(AUDIO_DEVICE_IN_USB_HEADSET, 0, activeAlsaAddress, safeName);
      activeHasInput = false;
    }
    Log.i(
        TAG,
        "Updated PS Link audio input " + activeAlsaAddress + " (active: " + activeHasInput + ")");
  }

  /** Unregisters the active PS Link ALSA card and clears persisted state. */
  void unregisterHeadset() {
    String address = activeAlsaAddress;
    String name = TextUtils.isEmpty(activeDeviceName) ? "PS Link" : activeDeviceName;
    boolean hadInput = activeHasInput;
    activeAlsaAddress = null;
    activeDeviceName = null;
    activeHasInput = false;
    if (address == null) {
      return;
    }
    invokeSetWiredDeviceState(AUDIO_DEVICE_OUT_USB_HEADSET, 0, address, name);
    if (hadInput) {
      invokeSetWiredDeviceState(AUDIO_DEVICE_IN_USB_HEADSET, 0, address, name);
    }
    prefs.edit().remove(PREF_LAST_ALSA_ADDR).apply();
    Log.i(TAG, "Unregistered PS Link audio " + address);
  }

  /** Returns true if info is the output sink for our currently registered PS Link ALSA address. */
  boolean isActivePsLinkOutput(AudioDeviceInfo info) {
    return info != null
        && activeAlsaAddress != null
        && info.isSink()
        && info.getType() == AudioDeviceInfo.TYPE_USB_HEADSET
        && activeAlsaAddress.equals(info.getAddress());
  }

  /** Finds the output AudioDeviceInfo matching the active PS Link ALSA address, if already live. */
  AudioDeviceInfo findActivePsLinkOutput() {
    if (audioManager == null || activeAlsaAddress == null) {
      return null;
    }
    AudioDeviceInfo[] outputs = audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS);
    if (outputs == null) {
      return null;
    }
    for (AudioDeviceInfo info : outputs) {
      if (isActivePsLinkOutput(info)) {
        return info;
      }
    }
    return null;
  }

  /** Configures DEVICE_VOLUME_BEHAVIOR_ABSOLUTE strictly on the PS Link output device. */
  boolean setAbsoluteVolumeBehavior(AudioDeviceInfo deviceInfo) {
    if (audioManager == null
        || !isActivePsLinkOutput(deviceInfo)
        || audioDeviceAttrsCtor == null
        || setDeviceVolumeBehaviorMethod == null) {
      return false;
    }
    try {
      Object attrs = audioDeviceAttrsCtor.newInstance(deviceInfo);
      setDeviceVolumeBehaviorMethod.invoke(audioManager, attrs, DEVICE_VOLUME_BEHAVIOR_ABSOLUTE);
      return true;
    } catch (Throwable err) {
      Log.w(TAG, "Failed setting absolute volume behavior: " + unwrapMessage(err));
      return false;
    }
  }

  /** Checks whether USAGE_MEDIA is currently routed to the exact active PS Link ALSA address. */
  boolean isMediaRoutedToPsLink() {
    if (audioManager == null
        || activeAlsaAddress == null
        || getDevicesForAttributesMethod == null
        || audioDeviceAttrsGetTypeMethod == null
        || audioDeviceAttrsGetAddressMethod == null) {
      return false;
    }
    try {
      Object result = getDevicesForAttributesMethod.invoke(audioManager, mediaAttributes);
      if (!(result instanceof List<?>)) {
        return false;
      }
      for (Object item : (List<?>) result) {
        if (item == null) {
          continue;
        }
        Object typeObj = audioDeviceAttrsGetTypeMethod.invoke(item);
        Object addrObj = audioDeviceAttrsGetAddressMethod.invoke(item);
        if (typeObj instanceof Integer
            && (Integer) typeObj == AudioDeviceInfo.TYPE_USB_HEADSET
            && activeAlsaAddress.equals(addrObj)) {
          return true;
        }
      }
    } catch (Throwable err) {
      Log.w(TAG, "getDevicesForAttributes failed: " + unwrapMessage(err));
    }
    return false;
  }

  /**
   * Syncs STREAM_MUSIC to a PS Link speaker level (0..15) using FLAG_ABSOLUTE_VOLUME. Returns the
   * target stream index set, or -1 on failure.
   */
  int setMediaVolumeFromLevel(int level, boolean showUi) {
    if (audioManager == null) {
      return -1;
    }
    int maxVol = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
    if (maxVol <= 0) {
      return -1;
    }
    int target = PsLinkReports.levelToStreamVolume(level, maxVol);
    int flags = FLAG_ABSOLUTE_VOLUME | (showUi ? AudioManager.FLAG_SHOW_UI : 0);
    try {
      audioManager.setStreamVolume(AudioManager.STREAM_MUSIC, target, flags);
      return target;
    } catch (Throwable err) {
      Log.w(TAG, "setStreamVolume failed: " + unwrapMessage(err));
      return -1;
    }
  }

  int getMediaMaxVolume() {
    return audioManager != null ? audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC) : 0;
  }

  boolean hasWiredAnalogHeadset() {
    if (audioManager == null) {
      return false;
    }
    AudioDeviceInfo[] outputs = audioManager.getDevices(AudioManager.GET_DEVICES_OUTPUTS);
    if (outputs == null) {
      return false;
    }
    for (AudioDeviceInfo info : outputs) {
      if (isWiredAnalogHeadset(info)) {
        return true;
      }
    }
    return false;
  }

  static boolean isWiredAnalogHeadset(AudioDeviceInfo info) {
    if (info == null) {
      return false;
    }
    int type = info.getType();
    return type == AudioDeviceInfo.TYPE_WIRED_HEADSET
        || type == AudioDeviceInfo.TYPE_WIRED_HEADPHONES;
  }

  private boolean invokeSetWiredDeviceState(int type, int state, String address, String name) {
    if (audioManager == null || setWiredDeviceStateMethod == null) {
      return false;
    }
    try {
      setWiredDeviceStateMethod.invoke(audioManager, type, state, address, name);
      return true;
    } catch (Throwable err) {
      Log.w(TAG, "setWiredDeviceConnectionState failed: " + unwrapMessage(err));
      return false;
    }
  }

  static int parseCardNumber(String address) {
    if (address == null || !address.startsWith("card=")) {
      return -1;
    }
    int semicolon = address.indexOf(';', 5);
    String numPart = semicolon >= 0 ? address.substring(5, semicolon) : address.substring(5);
    return parseUnsignedInt(numPart);
  }

  private static int parseUnsignedInt(String text) {
    if (text == null || text.isEmpty()) {
      return -1;
    }
    for (int idx = 0; idx < text.length(); idx++) {
      char ch = text.charAt(idx);
      if (ch < '0' || ch > '9') {
        return -1;
      }
    }
    try {
      return Integer.parseInt(text);
    } catch (NumberFormatException err) {
      return -1;
    }
  }

  private static String readFirstLine(File file) {
    if (!file.exists()) {
      return null;
    }
    try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
      String line = reader.readLine();
      return line != null ? line.trim() : null;
    } catch (IOException err) {
      return null;
    }
  }

  private static Class<?> findClass(String name) {
    try {
      return Class.forName(name);
    } catch (Throwable err) {
      Log.w(TAG, "Missing class " + name);
      return null;
    }
  }

  private static Constructor<?> findConstructor(Class<?> owner, Class<?>... params) {
    try {
      return owner.getConstructor(params);
    } catch (Throwable err) {
      Log.w(TAG, "Missing constructor on " + owner.getSimpleName());
      return null;
    }
  }

  private static Method findMethod(Class<?> owner, String name, Class<?>... params) {
    try {
      return owner.getMethod(name, params);
    } catch (Throwable err) {
      Log.w(TAG, "Missing method " + owner.getSimpleName() + "." + name);
      return null;
    }
  }

  private static String unwrapMessage(Throwable err) {
    Throwable cause = err.getCause() != null ? err.getCause() : err;
    String msg = cause.getMessage();
    return msg != null ? msg : cause.getClass().getSimpleName();
  }
}
