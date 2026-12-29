package com.qhen.pslink;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Encoder, decoder, and protocol constants for PlayStation Link HID v1 Feature reports.
 *
 * <p>Multi-byte wire integers are little-endian and byte 0 of every report holds the report ID.
 * Slotted reports occupy baseId + slot for slot values 0..7.
 */
public final class PsLinkReports {
  static final int VENDOR_ID_SONY = 0x054c;
  static final int PID_ADAPTER_ARCHER_A = 0x0ecc;
  static final int PID_ADAPTER_ARCHER_B = 0x0fa3;
  static final int PID_PULSE_ELITE = 0x0ece;
  static final int PID_PULSE_EXPLORE = 0x0ecf;
  static final int PID_PULSE_ELEVATE_L = 0x0fa5;
  static final int PID_PULSE_ELEVATE_R = 0x0fa6;

  static final int MAX_SLOTS = 8;
  static final int MAX_IN_NETWORK_ENTRIES = 16;
  static final int MAX_LEVEL = 15;
  public static final int EQ_PRESET_COUNT = 6;
  public static final int EQ_USER_PRESET_FIRST = 3;
  public static final int EQ_BAND_COUNT = 5;
  static final int EQ_BAND_MIN = -6;
  static final int EQ_BAND_MAX = 6;
  static final int MAX_NAME_BYTES = 62;
  static final int MAX_LOCALE_BYTES = 35;

  // DeviceCategory values carried in report 0xb0 + slot bytes [29..30].
  public static final int CATEGORY_HEADSET = 0x0010;
  public static final int CATEGORY_EARBUDS = 0x0011;
  public static final int CATEGORY_COUPLED_SPEAKERS = 0x0012;
  static final int CATEGORY_GAMEPAD = 0x0013;

  // Feature report IDs shared by HID v1 and the CDC v2 report-emulation layer.
  static final int REPORT_LOCALE = 0x80;
  static final int REPORT_IN_NETWORK = 0x82;
  static final int REPORT_CONTROL = 0x84;
  static final int REPORT_NAME_BASE = 0xa0;
  static final int REPORT_DEVICE_INFO_BASE = 0xb0;
  static final int REPORT_PRODUCT_NAME_BASE = 0xc0;
  static final int REPORT_AUDIO_SETTINGS_BASE = 0xd0;
  static final int REPORT_EQ_NAME_BASE = 0xd8;

  // HID v1 Feature report sizes in bytes (including leading report ID byte).
  static final int SIZE_LOCALE = 36;
  static final int SIZE_IN_NETWORK = 34;
  static final int SIZE_CONTROL_GET = 64;
  static final int SIZE_CONTROL_SET = 35;
  static final int SIZE_NAME = 63;
  static final int SIZE_DEVICE_INFO = 64;
  static final int SIZE_PRODUCT_NAME = 63;
  static final int SIZE_AUDIO_SETTINGS = 64;
  static final int SIZE_EQ_NAME = 64;

  // Report 0x84 SET subcommands and target sentinel.
  static final int CONTROL_CMD_DISCONNECT = 0x00;
  static final int CONTROL_CMD_AIRPLANE_MODE = 0x01;
  static final int CONTROL_CMD_FACTORY_RESET = 0x02;
  static final int CONTROL_TARGET_ADAPTER = 0xff;

  // Report 0xd0 + slot validBits mask at byte [1].
  static final int VALID_CONSOLE_MUTE = 0x01;
  static final int VALID_SPEAKER_VOLUME = 0x02;
  static final int VALID_EQ_PRESET = 0x04;
  static final int VALID_EQ_USER_1 = 0x08;
  static final int VALID_EQ_USER_2 = 0x10;
  static final int VALID_EQ_USER_3 = 0x20;
  static final int VALID_SIDETONE_VOLUME = 0x40;
  static final int VALID_LR_BALANCE = 0x80;

  // Report 0xd8 + slot write flag in byte [1].
  private static final int EQ_NAME_WRITE_FLAG = 0x10;

  // Battery bar percentage thresholds (0..5% is 0 bars / almost empty).
  static final int BATTERY_THREE_BARS_PCT = 71;
  static final int BATTERY_TWO_BARS_PCT = 41;
  static final int BATTERY_ONE_BAR_PCT = 6;

  private static final int USB_DESC_BCD_DEVICE_MIN_LEN = 14;
  private static final int EQ_BANDS_OFFSET = 3;
  private static final int EQ_BYTES_PER_PRESET = 3;

  private PsLinkReports() {}

  /** Major/minor BCD firmware version (matches USB bcdDevice and report 0xb0). */
  static final class Version {
    final int major;
    final int minor;

    Version(int major, int minor) {
      this.major = major & 0xff;
      this.minor = minor & 0xff;
    }

    @Override
    public String toString() {
      return formatVersion(major, minor);
    }
  }

  /** Single device entry parsed from report 0x82. */
  static final class InNetworkEntry {
    final int slot;
    final boolean connected;
    final boolean wasConnected;
    final int batteryLevel;

    InNetworkEntry(int slot, boolean connected, boolean wasConnected, int batteryLevel) {
      this.slot = slot;
      this.connected = connected;
      this.wasConnected = wasConnected;
      this.batteryLevel = batteryLevel;
    }
  }

  /** Device identity, status flags, audio levels, and battery fields from report 0xb0 + slot. */
  static final class DeviceInfo {
    final int slot;
    final UUID uuid;
    final int productId;
    final int vendorId;
    final int firmwareMajor;
    final int firmwareMinor;
    final int category;
    final boolean connected;
    final boolean poweredExternally;
    final boolean charging;
    final boolean soundMenuShortcut;
    final boolean wasConnectedPreviously;
    final int batteryLevel;
    final int microphoneVolume;
    final int speakerVolume;
    final int leftBatteryLevel;
    final int rightBatteryLevel;
    final int caseBatteryLevel;
    final boolean leftPresent;
    final boolean rightPresent;
    final boolean leftCharging;
    final boolean rightCharging;
    final boolean forceMuted;
    final boolean micAvailable;

    DeviceInfo(
        int slot,
        UUID uuid,
        int productId,
        int vendorId,
        int firmwareMajor,
        int firmwareMinor,
        int category,
        boolean connected,
        boolean poweredExternally,
        boolean charging,
        boolean soundMenuShortcut,
        boolean wasConnectedPreviously,
        int batteryLevel,
        int microphoneVolume,
        int speakerVolume,
        int leftBatteryLevel,
        int rightBatteryLevel,
        int caseBatteryLevel,
        boolean leftPresent,
        boolean rightPresent,
        boolean leftCharging,
        boolean rightCharging,
        boolean forceMuted,
        boolean micAvailable) {
      this.slot = slot;
      this.uuid = uuid;
      this.productId = productId;
      this.vendorId = vendorId;
      this.firmwareMajor = firmwareMajor;
      this.firmwareMinor = firmwareMinor;
      this.category = category;
      this.connected = connected;
      this.poweredExternally = poweredExternally;
      this.charging = charging;
      this.soundMenuShortcut = soundMenuShortcut;
      this.wasConnectedPreviously = wasConnectedPreviously;
      this.batteryLevel = batteryLevel;
      this.microphoneVolume = microphoneVolume;
      this.speakerVolume = speakerVolume;
      this.leftBatteryLevel = leftBatteryLevel;
      this.rightBatteryLevel = rightBatteryLevel;
      this.caseBatteryLevel = caseBatteryLevel;
      this.leftPresent = leftPresent;
      this.rightPresent = rightPresent;
      this.leftCharging = leftCharging;
      this.rightCharging = rightCharging;
      this.forceMuted = forceMuted;
      this.micAvailable = micAvailable;
    }

    boolean isZeroUuid() {
      return uuid.getMostSignificantBits() == 0L && uuid.getLeastSignificantBits() == 0L;
    }

    /** Headset mute state is reported via microphoneVolume == 0, not the button flag bit. */
    boolean isMicMuted() {
      return microphoneVolume == 0;
    }

    String formatFirmwareVersion() {
      return formatVersion(firmwareMajor, firmwareMinor);
    }
  }

  /** Audio settings parsed from report 0xd0 + slot. Nullable fields are absent in validBits. */
  static final class AudioSettings {
    final int validBits;
    final Boolean consoleMuted;
    final Integer speakerVolume;
    final Integer eqPreset;
    final int[][] eqBands;
    final boolean[] eqPresetValid;
    final Integer sidetoneVolume;
    final Integer leftRightBalance;

    AudioSettings(
        int validBits,
        Boolean consoleMuted,
        Integer speakerVolume,
        Integer eqPreset,
        int[][] eqBands,
        boolean[] eqPresetValid,
        Integer sidetoneVolume,
        Integer leftRightBalance) {
      this.validBits = validBits;
      this.consoleMuted = consoleMuted;
      this.speakerVolume = speakerVolume;
      this.eqPreset = eqPreset;
      this.eqBands = eqBands;
      this.eqPresetValid = eqPresetValid;
      this.sidetoneVolume = sidetoneVolume;
      this.leftRightBalance = leftRightBalance;
    }
  }

  static boolean isSupportedAdapter(int vendorId, int productId) {
    return vendorId == VENDOR_ID_SONY
        && (productId == PID_ADAPTER_ARCHER_A || productId == PID_ADAPTER_ARCHER_B);
  }

  static boolean isSupportedAdapterUsbId(String usbId) {
    if (usbId == null) {
      return false;
    }
    String normalized = usbId.trim().toLowerCase(Locale.US);
    return "054c:0fa3".equals(normalized) || "054c:0ecc".equals(normalized);
  }

  /** Formats a BCD major/minor version as lowercase hex (e.g. 0x01, 0x43 -> "1.43"). */
  static String formatVersion(int major, int minor) {
    return String.format(Locale.US, "%x.%02x", major & 0xff, minor & 0xff);
  }

  /** Formats a 16-bit BCD version code (e.g. 0x0206 -> "2.06"), or null if out of range. */
  static String formatVersionCode(int versionCode) {
    if (versionCode < 0 || versionCode > 0xffff) {
      return null;
    }
    return formatVersion((versionCode >> 8) & 0xff, versionCode & 0xff);
  }

  /**
   * Parses a version string such as "1.43" or "0x0206" into a 16-bit BCD version code, or returns
   * -1 when invalid.
   */
  static int parseVersionCode(String versionText) {
    if (versionText == null) {
      return -1;
    }
    String trimmed = versionText.trim();
    if (trimmed.isEmpty()) {
      return -1;
    }
    if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
      try {
        int value = Integer.parseInt(trimmed.substring(2), 16);
        return (value >= 0 && value <= 0xffff) ? value : -1;
      } catch (NumberFormatException err) {
        return -1;
      }
    }
    int dot = trimmed.indexOf('.');
    if (dot <= 0 || dot + 1 >= trimmed.length()) {
      return -1;
    }
    try {
      int major = Integer.parseInt(trimmed.substring(0, dot), 16);
      int minor = Integer.parseInt(trimmed.substring(dot + 1), 16);
      if (major < 0 || major > 0xff || minor < 0 || minor > 0xff) {
        return -1;
      }
      return (major << 8) | minor;
    } catch (NumberFormatException err) {
      return -1;
    }
  }

  /** Extracts bcdDevice from a raw USB device descriptor (minor at [12], major at [13]). */
  static Version parseBcdDevice(byte[] rawDescriptors) {
    if (rawDescriptors == null || rawDescriptors.length < USB_DESC_BCD_DEVICE_MIN_LEN) {
      return null;
    }
    return new Version(rawDescriptors[13] & 0xff, rawDescriptors[12] & 0xff);
  }

  static boolean isValidSlot(int slot) {
    return slot >= 0 && slot < MAX_SLOTS;
  }

  static int clampLevel(int level) {
    return Math.max(0, Math.min(MAX_LEVEL, level));
  }

  public static int clampPreset(int preset) {
    return Math.max(0, Math.min(EQ_PRESET_COUNT - 1, preset));
  }

  static int clampEqBand(int dbLevel) {
    return Math.max(EQ_BAND_MIN, Math.min(EQ_BAND_MAX, dbLevel));
  }

  static int batteryLevelToPercent(int level) {
    return (clampLevel(level) * 100 + 7) / MAX_LEVEL;
  }

  public static int batteryPercentToBars(int percent) {
    if (percent >= BATTERY_THREE_BARS_PCT) {
      return 3;
    }
    if (percent >= BATTERY_TWO_BARS_PCT) {
      return 2;
    }
    if (percent >= BATTERY_ONE_BAR_PCT) {
      return 1;
    }
    return 0;
  }

  static int levelToStreamVolume(int level, int maxVolume) {
    if (maxVolume <= 0) {
      return 0;
    }
    return (clampLevel(level) * maxVolume + 7) / MAX_LEVEL;
  }

  static int streamVolumeToLevel(int volume, int maxVolume) {
    if (maxVolume <= 0) {
      return 0;
    }
    int clamped = Math.max(0, Math.min(maxVolume, volume));
    return clampLevel((clamped * MAX_LEVEL + maxVolume / 2) / maxVolume);
  }

  static boolean isAudioDeviceCategory(int category) {
    return category == CATEGORY_HEADSET
        || category == CATEGORY_EARBUDS
        || category == CATEGORY_COUPLED_SPEAKERS;
  }

  static boolean supportsSidetone(int category) {
    return category == CATEGORY_HEADSET || category == CATEGORY_EARBUDS;
  }

  /**
   * Returns true when a disconnected audio device may show a firmware-update-required notice.
   * Unlike {@link #isNearbyEligible(DeviceInfo)}, previously connected devices remain eligible so
   * an un-upgraded device still prompts after the adapter moves to CDC v2.
   */
  static boolean isUpdateNoticeEligible(DeviceInfo info) {
    return info != null
        && !info.connected
        && !info.isZeroUuid()
        && isAudioDeviceCategory(info.category);
  }

  static boolean isNearbyEligible(DeviceInfo info) {
    return isUpdateNoticeEligible(info) && !info.wasConnectedPreviously;
  }

  /**
   * Returns the untranslatable PlayStation product name for known Sony PIDs (or by category when
   * the product ID is absent), or null when callers should fall back to the localized generic
   * device name resource so third-party and newer models are not mislabeled.
   */
  static String defaultDeviceName(int category, int vendorId, int productId) {
    if (vendorId == VENDOR_ID_SONY) {
      if (productId == PID_PULSE_ELITE) {
        return "PULSE Elite";
      }
      if (productId == PID_PULSE_EXPLORE) {
        return "PULSE Explore";
      }
      if (productId == PID_PULSE_ELEVATE_L || productId == PID_PULSE_ELEVATE_R) {
        return "PULSE Elevate";
      }
    }
    if (vendorId != 0 && !(vendorId == VENDOR_ID_SONY && productId == 0)) {
      return null;
    }
    if (category == CATEGORY_HEADSET) {
      return "PULSE Elite";
    }
    if (category == CATEGORY_EARBUDS) {
      return "PULSE Explore";
    }
    if (category == CATEGORY_COUPLED_SPEAKERS) {
      return "PULSE Elevate";
    }
    return null;
  }

  /** Encodes report 0x80 (36 bytes): NUL-padded US-ASCII language tag at [1..35]. */
  static byte[] encodeLocale(String languageTag) {
    byte[] buffer = new byte[SIZE_LOCALE];
    buffer[0] = (byte) REPORT_LOCALE;
    if (languageTag == null || languageTag.isEmpty()) {
      return buffer;
    }
    byte[] ascii = languageTag.getBytes(StandardCharsets.US_ASCII);
    int copyLen = Math.min(ascii.length, MAX_LOCALE_BYTES);
    System.arraycopy(ascii, 0, buffer, 1, copyLen);
    return buffer;
  }

  /** Parses report 0x82 (34 bytes), clamping entry count to 0..16 and keeping slots 0..7. */
  static List<InNetworkEntry> parseInNetwork(byte[] buffer) {
    if (buffer == null || buffer.length < 2) {
      return Collections.emptyList();
    }
    int rawCount = buffer[1] & 0xff;
    int count = Math.max(0, Math.min(MAX_IN_NETWORK_ENTRIES, rawCount));
    if (count == 0) {
      return Collections.emptyList();
    }
    List<InNetworkEntry> entries = new ArrayList<>(count);
    for (int idx = 0; idx < count; idx++) {
      int offset = 2 + idx * 2;
      if (offset + 1 >= buffer.length) {
        break;
      }
      int byte0 = buffer[offset] & 0xff;
      int byte1 = buffer[offset + 1] & 0xff;
      int slot = byte0 & 0x0f;
      if (!isValidSlot(slot)) {
        continue;
      }
      boolean connected = (byte0 & 0x10) != 0;
      boolean wasConnected = (byte0 & 0x20) != 0;
      int batteryLevel = byte1 & 0x0f;
      entries.add(new InNetworkEntry(slot, connected, wasConnected, batteryLevel));
    }
    return entries;
  }

  /** Parses airplane mode state from report 0x84 GET (byte [1] bit 0). */
  static boolean parseAirplaneMode(byte[] buffer) {
    return buffer != null && buffer.length >= 2 && (buffer[1] & 0x01) != 0;
  }

  static byte[] encodeDisconnect(int slot) {
    requireValidSlot(slot);
    return encodeControl(CONTROL_CMD_DISCONNECT, slot, 0x00);
  }

  static byte[] encodeAirplaneMode(boolean enabled) {
    return encodeControl(CONTROL_CMD_AIRPLANE_MODE, CONTROL_TARGET_ADAPTER, enabled ? 0x01 : 0x00);
  }

  /** Encodes a settings-only device reset (keeps the device paired and connected). */
  static byte[] encodeDeviceFactoryReset(int slot) {
    requireValidSlot(slot);
    return encodeControl(CONTROL_CMD_FACTORY_RESET, slot, 0x00);
  }

  /** Encodes a full adapter factory reset that clears all stored pairings. */
  static byte[] encodeAdapterFactoryReset() {
    return encodeControl(CONTROL_CMD_FACTORY_RESET, CONTROL_TARGET_ADAPTER, 0xff);
  }

  private static byte[] encodeControl(int subcommand, int targetSlot, int argument) {
    byte[] buffer = new byte[SIZE_CONTROL_SET];
    buffer[0] = (byte) REPORT_CONTROL;
    buffer[1] = (byte) (subcommand & 0xff);
    buffer[2] = (byte) (targetSlot & 0xff);
    buffer[3] = (byte) (argument & 0xff);
    return buffer;
  }

  /** Parses a NUL-terminated UTF-8 name from report 0xa0 + slot or 0xc0 + slot ([1..62]). */
  static String parseName(byte[] buffer) {
    if (buffer == null || buffer.length <= 1) {
      return "";
    }
    return decodeNulTerminatedUtf8(buffer, 1, Math.min(buffer.length, SIZE_NAME));
  }

  /** Encodes report 0xa0 + slot (63 bytes) with UTF-8 boundary-safe truncation to 62 bytes. */
  static byte[] encodeName(int slot, String name) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_NAME];
    buffer[0] = (byte) (REPORT_NAME_BASE + slot);
    byte[] encoded = truncateUtf8(name, MAX_NAME_BYTES);
    System.arraycopy(encoded, 0, buffer, 1, encoded.length);
    return buffer;
  }

  /**
   * Parses report 0xb0 + slot (64 bytes). Returns null if the buffer is truncated.
   *
   * <p>Byte 57 carries per-side charging, force-mute, and mic-availability flags only on CDC v2;
   * HID v1 firmware leaves bytes 57..63 unused, so pass extendedFlags = false on HID v1.
   */
  static DeviceInfo parseDeviceInfo(int slot, byte[] buffer, boolean extendedFlags) {
    if (!isValidSlot(slot) || buffer == null || buffer.length < 58) {
      return null;
    }
    long uuidLsb = readU64Le(buffer, 1);
    long uuidMsb = readU64Le(buffer, 9);
    UUID uuid = new UUID(uuidMsb, uuidLsb);

    // Keep full 16-bit unsigned PID/VID so IDs >= 0x1000 are not truncated.
    int productId = readU16Le(buffer, 21);
    int vendorId = readU16Le(buffer, 23);
    int firmwareMinor = buffer[25] & 0xff;
    int firmwareMajor = buffer[26] & 0xff;
    int category = readU16Le(buffer, 29);

    int statusFlags = buffer[39] & 0xff;
    boolean connected = (statusFlags & 0x01) != 0;
    boolean poweredExternally = (statusFlags & 0x02) != 0;
    boolean charging = (statusFlags & 0x04) != 0;

    int extraFlags = buffer[40] & 0xff;
    boolean soundMenuShortcut = (extraFlags & 0x01) != 0;
    boolean wasConnectedPreviously = (extraFlags & 0x02) != 0;

    int batteryAndMic = buffer[43] & 0xff;
    int batteryLevel = batteryAndMic & 0x0f;
    int microphoneVolume = (batteryAndMic >> 4) & 0x0f;
    int speakerVolume = buffer[44] & 0x0f;

    int pairBattery = buffer[55] & 0xff;
    int leftBatteryLevel = pairBattery & 0x0f;
    int rightBatteryLevel = (pairBattery >> 4) & 0x0f;

    int caseAndPresence = buffer[56] & 0xff;
    int caseBatteryLevel = caseAndPresence & 0x0f;
    boolean leftPresent = (caseAndPresence & 0x10) != 0;
    boolean rightPresent = (caseAndPresence & 0x20) != 0;

    boolean leftCharging = false;
    boolean rightCharging = false;
    boolean forceMuted = false;
    boolean micAvailable = true;
    if (extendedFlags) {
      int pairFlags = buffer[57] & 0xff;
      leftCharging = (pairFlags & 0x01) != 0;
      rightCharging = (pairFlags & 0x02) != 0;
      forceMuted = (pairFlags & 0x04) != 0;
      micAvailable = (pairFlags & 0x08) != 0;
    }

    return new DeviceInfo(
        slot,
        uuid,
        productId,
        vendorId,
        firmwareMajor,
        firmwareMinor,
        category,
        connected,
        poweredExternally,
        charging,
        soundMenuShortcut,
        wasConnectedPreviously,
        batteryLevel,
        microphoneVolume,
        speakerVolume,
        leftBatteryLevel,
        rightBatteryLevel,
        caseBatteryLevel,
        leftPresent,
        rightPresent,
        leftCharging,
        rightCharging,
        forceMuted,
        micAvailable);
  }

  /** Parses report 0xd0 + slot (64 bytes). Returns null if the buffer is truncated. */
  static AudioSettings parseAudioSettings(byte[] buffer) {
    if (buffer == null || buffer.length < 22) {
      return null;
    }
    int validBits = buffer[1] & 0xff;
    int packed = buffer[2] & 0xff;

    Boolean consoleMuted =
        (validBits & VALID_CONSOLE_MUTE) != 0 ? Boolean.valueOf((packed & 0x01) != 0) : null;
    Integer speakerVolume =
        (validBits & VALID_SPEAKER_VOLUME) != 0 ? Integer.valueOf((packed & 0x1e) >> 1) : null;
    Integer eqPreset =
        (validBits & VALID_EQ_PRESET) != 0
            ? Integer.valueOf(clampPreset((packed & 0xe0) >> 5))
            : null;

    int[][] eqBands = new int[EQ_PRESET_COUNT][EQ_BAND_COUNT];
    boolean[] eqPresetValid = new boolean[EQ_PRESET_COUNT];
    for (int preset = 0; preset < EQ_PRESET_COUNT; preset++) {
      // Factory presets 0..2 are always readable; user presets 3..5 are gated by validBits.
      boolean isValid =
          preset < EQ_USER_PRESET_FIRST || (validBits & userPresetValidBit(preset)) != 0;
      eqPresetValid[preset] = isValid;
      if (!isValid) {
        continue;
      }
      for (int band = 0; band < EQ_BAND_COUNT; band++) {
        eqBands[preset][band] = decodeEqBand(buffer, preset, band);
      }
    }

    int sidetoneAndBalance = buffer[21] & 0xff;
    Integer sidetoneVolume =
        (validBits & VALID_SIDETONE_VOLUME) != 0
            ? Integer.valueOf(sidetoneAndBalance & 0x0f)
            : null;
    Integer leftRightBalance = null;
    if ((validBits & VALID_LR_BALANCE) != 0) {
      // Balance is 4-bit sign-magnitude: bit 3 is sign (1 = negative), bits [2:0] are 0..7.
      int nibble = (sidetoneAndBalance >> 4) & 0x0f;
      int magnitude = nibble & 0x07;
      leftRightBalance = Integer.valueOf((nibble & 0x08) != 0 ? -magnitude : magnitude);
    }

    return new AudioSettings(
        validBits,
        consoleMuted,
        speakerVolume,
        eqPreset,
        eqBands,
        eqPresetValid,
        sidetoneVolume,
        leftRightBalance);
  }

  /** Encodes a fresh 64-byte report 0xd0 + slot updating only console mute state. */
  static byte[] encodeConsoleMute(int slot, boolean muted) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_AUDIO_SETTINGS];
    buffer[0] = (byte) (REPORT_AUDIO_SETTINGS_BASE + slot);
    buffer[1] = (byte) VALID_CONSOLE_MUTE;
    setConsoleMuteBit(buffer, muted);
    return buffer;
  }

  /** Sets bit 0 of byte [2] while preserving speakerVolume and eqPreset bits [7:1]. */
  static void setConsoleMuteBit(byte[] buffer, boolean muted) {
    buffer[2] = (byte) ((buffer[2] & 0xfe) | (muted ? 0x01 : 0x00));
  }

  /** Encodes a fresh 64-byte report 0xd0 + slot updating only speaker volume (0..15). */
  static byte[] encodeSpeakerVolume(int slot, int level) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_AUDIO_SETTINGS];
    buffer[0] = (byte) (REPORT_AUDIO_SETTINGS_BASE + slot);
    buffer[1] = (byte) VALID_SPEAKER_VOLUME;
    buffer[2] = (byte) ((clampLevel(level) & 0x0f) << 1);
    return buffer;
  }

  /** Encodes a fresh 64-byte report 0xd0 + slot updating only the active EQ preset (0..5). */
  static byte[] encodeEqPreset(int slot, int preset) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_AUDIO_SETTINGS];
    buffer[0] = (byte) (REPORT_AUDIO_SETTINGS_BASE + slot);
    buffer[1] = (byte) VALID_EQ_PRESET;
    buffer[2] = (byte) ((clampPreset(preset) & 0x07) << 5);
    return buffer;
  }

  /**
   * Encodes a fresh 64-byte report 0xd0 + slot writing all 5 bands (-6..+6) of a user EQ preset
   * (3..5) as signed 4-bit two's complement nibbles.
   */
  static byte[] encodeEqUserBands(int slot, int preset, int[] bands) {
    requireValidSlot(slot);
    if (preset < EQ_USER_PRESET_FIRST || preset >= EQ_PRESET_COUNT) {
      throw new IllegalArgumentException("Not a user EQ preset: " + preset);
    }
    if (bands == null || bands.length != EQ_BAND_COUNT) {
      throw new IllegalArgumentException("Expected " + EQ_BAND_COUNT + " EQ bands");
    }
    byte[] buffer = new byte[SIZE_AUDIO_SETTINGS];
    buffer[0] = (byte) (REPORT_AUDIO_SETTINGS_BASE + slot);
    buffer[1] = (byte) userPresetValidBit(preset);
    for (int band = 0; band < EQ_BAND_COUNT; band++) {
      encodeEqBand(buffer, preset, band, bands[band]);
    }
    return buffer;
  }

  /** Encodes a fresh 64-byte report 0xd0 + slot updating only sidetone volume (0..15). */
  static byte[] encodeSidetoneVolume(int slot, int level) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_AUDIO_SETTINGS];
    buffer[0] = (byte) (REPORT_AUDIO_SETTINGS_BASE + slot);
    buffer[1] = (byte) VALID_SIDETONE_VOLUME;
    buffer[21] = (byte) (clampLevel(level) & 0x0f);
    return buffer;
  }

  /** Encodes report 0xd8 + slot to select a preset for a subsequent GET. */
  static byte[] encodeEqNameSelect(int slot, int preset) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_EQ_NAME];
    buffer[0] = (byte) (REPORT_EQ_NAME_BASE + slot);
    buffer[1] = (byte) (clampPreset(preset) & 0x0f);
    return buffer;
  }

  /** Encodes report 0xd8 + slot to write a preset name (UTF-8 truncated cleanly to 62 bytes). */
  static byte[] encodeEqNameWrite(int slot, int preset, String name) {
    requireValidSlot(slot);
    byte[] buffer = new byte[SIZE_EQ_NAME];
    buffer[0] = (byte) (REPORT_EQ_NAME_BASE + slot);
    buffer[1] = (byte) ((clampPreset(preset) & 0x0f) | EQ_NAME_WRITE_FLAG);
    byte[] encoded = truncateUtf8(name, MAX_NAME_BYTES);
    System.arraycopy(encoded, 0, buffer, 2, encoded.length);
    return buffer;
  }

  /** Parses a NUL-terminated UTF-8 EQ preset name from report 0xd8 + slot ([2..63]). */
  static String parseEqName(byte[] buffer) {
    if (buffer == null || buffer.length <= 2) {
      return "";
    }
    return decodeNulTerminatedUtf8(buffer, 2, Math.min(buffer.length, SIZE_EQ_NAME));
  }

  static int userPresetValidBit(int preset) {
    if (preset == 3) {
      return VALID_EQ_USER_1;
    }
    if (preset == 4) {
      return VALID_EQ_USER_2;
    }
    if (preset == 5) {
      return VALID_EQ_USER_3;
    }
    return 0;
  }

  /** Truncates text to at most maxBytes of UTF-8 without splitting a multi-byte code point. */
  static byte[] truncateUtf8(String text, int maxBytes) {
    if (text == null || text.isEmpty() || maxBytes <= 0) {
      return new byte[0];
    }
    byte[] raw = text.getBytes(StandardCharsets.UTF_8);
    if (raw.length <= maxBytes) {
      return raw;
    }
    // If raw[end] is a UTF-8 continuation byte (10xxxxxx), back up to the leading byte so the
    // entire split code point is excluded.
    int end = maxBytes;
    while (end > 0 && (raw[end] & 0xc0) == 0x80) {
      end--;
    }
    return Arrays.copyOf(raw, end);
  }

  static int decodeSignedNibble(int nibble) {
    int masked = nibble & 0x0f;
    // Convert signed 4-bit two's complement (0x8..0xf -> -8..-1) and clamp to -6..+6.
    int signed = (masked & 0x08) != 0 ? (masked & 0x07) - 8 : (masked & 0x07);
    return clampEqBand(signed);
  }

  private static int decodeEqBand(byte[] buffer, int preset, int band) {
    int byteIndex = EQ_BANDS_OFFSET + preset * EQ_BYTES_PER_PRESET + band / 2;
    int shift = (band & 1) == 0 ? 0 : 4;
    return decodeSignedNibble((buffer[byteIndex] >> shift) & 0x0f);
  }

  private static void encodeEqBand(byte[] buffer, int preset, int band, int dbLevel) {
    int byteIndex = EQ_BANDS_OFFSET + preset * EQ_BYTES_PER_PRESET + band / 2;
    int nibble = clampEqBand(dbLevel) & 0x0f;
    if ((band & 1) == 0) {
      buffer[byteIndex] = (byte) ((buffer[byteIndex] & 0xf0) | nibble);
    } else {
      buffer[byteIndex] = (byte) ((buffer[byteIndex] & 0x0f) | (nibble << 4));
    }
  }

  private static String decodeNulTerminatedUtf8(byte[] buffer, int start, int endExclusive) {
    return PsLinkCdcCodec.decodeNulTerminatedUtf8(buffer, start, endExclusive);
  }

  private static int readU16Le(byte[] buffer, int offset) {
    return PsLinkCdcCodec.readU16Le(buffer, offset);
  }

  private static long readU64Le(byte[] buffer, int offset) {
    long value = 0L;
    for (int idx = 0; idx < 8; idx++) {
      value |= ((long) (buffer[offset + idx] & 0xff)) << (idx * 8);
    }
    return value;
  }

  private static void requireValidSlot(int slot) {
    if (!isValidSlot(slot)) {
      throw new IllegalArgumentException("Invalid PS Link slot: " + slot);
    }
  }
}
