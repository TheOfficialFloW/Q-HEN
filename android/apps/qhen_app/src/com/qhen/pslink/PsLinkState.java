package com.qhen.pslink;

import java.util.Arrays;
import java.util.Objects;
import java.util.UUID;

/** Immutable snapshot of PlayStation Link adapter, nearby, and connected device state. */
public final class PsLinkState {
  /**
   * Typed adapter status constants. Defined as a final class instead of an enum because build-tools
   * 34.0.0 d8 fails on unnamed mandated MethodParameters emitted by newer javac for enums.
   */
  public static final class AdapterStatus {
    public static final AdapterStatus UNAVAILABLE_USB = new AdapterStatus("UNAVAILABLE_USB");
    public static final AdapterStatus UNAVAILABLE_OTG = new AdapterStatus("UNAVAILABLE_OTG");
    public static final AdapterStatus AIRPLANE_MODE = new AdapterStatus("AIRPLANE_MODE");
    public static final AdapterStatus DISABLED = new AdapterStatus("DISABLED");
    public static final AdapterStatus MIC_PRIVACY_BLOCKED =
        new AdapterStatus("MIC_PRIVACY_BLOCKED");
    public static final AdapterStatus ERROR = new AdapterStatus("ERROR");
    public static final AdapterStatus READY = new AdapterStatus("READY");
    public static final AdapterStatus CONNECTED = new AdapterStatus("CONNECTED");

    private final String label;

    private AdapterStatus(String label) {
      this.label = label;
    }

    @Override
    public String toString() {
      return label;
    }
  }

  /** Immutable snapshot of a detected, not-yet-connected nearby PS Link device. */
  public static final class NearbySnapshot {
    public final int slot;
    public final UUID uuid;
    public final String name;
    public final int category;
    public final boolean firmwareNeedsUpdate;

    NearbySnapshot(int slot, UUID uuid, String name, int category, boolean firmwareNeedsUpdate) {
      this.slot = slot;
      this.uuid = uuid;
      this.name = name;
      this.category = category;
      this.firmwareNeedsUpdate = firmwareNeedsUpdate;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof NearbySnapshot)) {
        return false;
      }
      NearbySnapshot that = (NearbySnapshot) other;
      return slot == that.slot
          && category == that.category
          && firmwareNeedsUpdate == that.firmwareNeedsUpdate
          && Objects.equals(uuid, that.uuid)
          && Objects.equals(name, that.name);
    }

    @Override
    public int hashCode() {
      return Objects.hash(slot, uuid, name, category, firmwareNeedsUpdate);
    }
  }

  /** Immutable snapshot of the currently connected PS Link audio device. */
  public static final class DeviceSnapshot {
    public final int slot;
    public final UUID uuid;
    public final String name;
    public final int category;
    public final int vendorId;
    public final int productId;
    public final String firmwareVersion;
    public final int batteryPercent;
    public final boolean charging;
    public final boolean poweredExternally;
    public final boolean leftPresent;
    public final boolean rightPresent;
    public final int leftBatteryPercent;
    public final int rightBatteryPercent;
    public final boolean leftCharging;
    public final boolean rightCharging;
    public final int caseBatteryLevel;
    public final int caseBatteryPercent;
    public final int speakerVolume;
    public final int sidetoneVolume;
    public final boolean sidetoneSupported;
    public final int eqPreset;
    private final String[] eqPresetNames;
    private final int[][] eqBands;

    DeviceSnapshot(
        int slot,
        UUID uuid,
        String name,
        int category,
        int vendorId,
        int productId,
        String firmwareVersion,
        int batteryPercent,
        boolean charging,
        boolean poweredExternally,
        boolean leftPresent,
        boolean rightPresent,
        int leftBatteryPercent,
        int rightBatteryPercent,
        boolean leftCharging,
        boolean rightCharging,
        int caseBatteryLevel,
        int caseBatteryPercent,
        int speakerVolume,
        int sidetoneVolume,
        boolean sidetoneSupported,
        int eqPreset,
        String[] eqPresetNames,
        int[][] eqBands) {
      this.slot = slot;
      this.uuid = uuid;
      this.name = name;
      this.category = category;
      this.vendorId = vendorId;
      this.productId = productId;
      this.firmwareVersion = firmwareVersion;
      this.batteryPercent = batteryPercent;
      this.charging = charging;
      this.poweredExternally = poweredExternally;
      this.leftPresent = leftPresent;
      this.rightPresent = rightPresent;
      this.leftBatteryPercent = leftBatteryPercent;
      this.rightBatteryPercent = rightBatteryPercent;
      this.leftCharging = leftCharging;
      this.rightCharging = rightCharging;
      this.caseBatteryLevel = caseBatteryLevel;
      this.caseBatteryPercent = caseBatteryPercent;
      this.speakerVolume = speakerVolume;
      this.sidetoneVolume = sidetoneVolume;
      this.sidetoneSupported = sidetoneSupported;
      this.eqPreset = eqPreset;
      this.eqPresetNames = Arrays.copyOf(eqPresetNames, PsLinkReports.EQ_PRESET_COUNT);
      this.eqBands = new int[PsLinkReports.EQ_PRESET_COUNT][PsLinkReports.EQ_BAND_COUNT];
      for (int idx = 0; idx < PsLinkReports.EQ_PRESET_COUNT; idx++) {
        this.eqBands[idx] = Arrays.copyOf(eqBands[idx], PsLinkReports.EQ_BAND_COUNT);
      }
    }

    public String getEqPresetName(int preset) {
      if (preset < 0 || preset >= eqPresetNames.length || eqPresetNames[preset] == null) {
        return "";
      }
      return eqPresetNames[preset];
    }

    public int[] getEqBands(int preset) {
      int clamped = PsLinkReports.clampPreset(preset);
      return Arrays.copyOf(eqBands[clamped], PsLinkReports.EQ_BAND_COUNT);
    }

    /**
     * Returns a single summary battery percentage for compact displays such as the QS tile. For
     * paired earbuds or speakers, returns the lowest present unit to match Android's Bluetooth
     * tile.
     */
    public int getSummaryBatteryPercent() {
      boolean isPaired =
          category == PsLinkReports.CATEGORY_EARBUDS
              || category == PsLinkReports.CATEGORY_COUPLED_SPEAKERS;
      if (isPaired && (leftPresent || rightPresent)) {
        if (leftPresent && rightPresent) {
          return Math.min(leftBatteryPercent, rightBatteryPercent);
        }
        return leftPresent ? leftBatteryPercent : rightBatteryPercent;
      }
      return batteryPercent;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof DeviceSnapshot)) {
        return false;
      }
      DeviceSnapshot that = (DeviceSnapshot) other;
      return slot == that.slot
          && category == that.category
          && vendorId == that.vendorId
          && productId == that.productId
          && batteryPercent == that.batteryPercent
          && charging == that.charging
          && poweredExternally == that.poweredExternally
          && leftPresent == that.leftPresent
          && rightPresent == that.rightPresent
          && leftBatteryPercent == that.leftBatteryPercent
          && rightBatteryPercent == that.rightBatteryPercent
          && leftCharging == that.leftCharging
          && rightCharging == that.rightCharging
          && caseBatteryLevel == that.caseBatteryLevel
          && caseBatteryPercent == that.caseBatteryPercent
          && speakerVolume == that.speakerVolume
          && sidetoneVolume == that.sidetoneVolume
          && sidetoneSupported == that.sidetoneSupported
          && eqPreset == that.eqPreset
          && Objects.equals(uuid, that.uuid)
          && Objects.equals(name, that.name)
          && Objects.equals(firmwareVersion, that.firmwareVersion)
          && Arrays.equals(eqPresetNames, that.eqPresetNames)
          && Arrays.deepEquals(eqBands, that.eqBands);
    }

    @Override
    public int hashCode() {
      int result =
          Objects.hash(
              slot,
              uuid,
              name,
              category,
              vendorId,
              productId,
              firmwareVersion,
              batteryPercent,
              charging,
              poweredExternally,
              leftPresent,
              rightPresent,
              leftBatteryPercent,
              rightBatteryPercent,
              leftCharging,
              rightCharging,
              caseBatteryLevel,
              caseBatteryPercent,
              speakerVolume,
              sidetoneVolume,
              sidetoneSupported,
              eqPreset);
      result = 31 * result + Arrays.hashCode(eqPresetNames);
      result = 31 * result + Arrays.deepHashCode(eqBands);
      return result;
    }
  }

  public final AdapterStatus status;
  public final boolean userEnabled;
  public final boolean adapterPresent;
  public final String adapterVersion;
  public final String availableAdapterUpdateVersion;
  public final boolean adapterUpdateInProgress;
  public final boolean wiredHeadsetConnected;
  public final boolean micMuted;
  public final DeviceSnapshot connectedDevice;
  public final NearbySnapshot nearbyDevice;
  // String resource ID for AdapterStatus.ERROR (0 when unset), resolved at render time so error
  // banners automatically follow system locale changes.
  public final int errorMessageRes;

  PsLinkState(
      AdapterStatus status,
      boolean userEnabled,
      boolean adapterPresent,
      String adapterVersion,
      String availableAdapterUpdateVersion,
      boolean adapterUpdateInProgress,
      boolean wiredHeadsetConnected,
      boolean micMuted,
      DeviceSnapshot connectedDevice,
      NearbySnapshot nearbyDevice,
      int errorMessageRes) {
    this.status = status;
    this.userEnabled = userEnabled;
    this.adapterPresent = adapterPresent;
    this.adapterVersion = adapterVersion;
    this.availableAdapterUpdateVersion = availableAdapterUpdateVersion;
    this.adapterUpdateInProgress = adapterUpdateInProgress;
    this.wiredHeadsetConnected = wiredHeadsetConnected;
    this.micMuted = micMuted;
    this.connectedDevice = connectedDevice;
    this.nearbyDevice = nearbyDevice;
    this.errorMessageRes = errorMessageRes;
  }

  public static PsLinkState initial(boolean userEnabled, boolean micMuted) {
    return new PsLinkState(
        AdapterStatus.UNAVAILABLE_USB,
        userEnabled,
        false,
        null,
        null,
        false,
        false,
        micMuted,
        null,
        null,
        0);
  }

  /** Returns true when both snapshots render identically on the Quick Settings tile. */
  boolean isTileEquivalent(PsLinkState other) {
    if (other == null || status != other.status) {
      return false;
    }
    String thisConnName = connectedDevice != null ? connectedDevice.name : null;
    String otherConnName = other.connectedDevice != null ? other.connectedDevice.name : null;
    int thisPct = connectedDevice != null ? connectedDevice.getSummaryBatteryPercent() : -1;
    int otherPct =
        other.connectedDevice != null ? other.connectedDevice.getSummaryBatteryPercent() : -1;
    String thisNearby = nearbyDevice != null ? nearbyDevice.name : null;
    String otherNearby = other.nearbyDevice != null ? other.nearbyDevice.name : null;
    boolean thisNearbyNeedsUpdate = nearbyDevice != null && nearbyDevice.firmwareNeedsUpdate;
    boolean otherNearbyNeedsUpdate =
        other.nearbyDevice != null && other.nearbyDevice.firmwareNeedsUpdate;
    return thisPct == otherPct
        && thisNearbyNeedsUpdate == otherNearbyNeedsUpdate
        && Objects.equals(thisConnName, otherConnName)
        && Objects.equals(thisNearby, otherNearby);
  }

  @Override
  public boolean equals(Object other) {
    if (this == other) {
      return true;
    }
    if (!(other instanceof PsLinkState)) {
      return false;
    }
    PsLinkState that = (PsLinkState) other;
    return status == that.status
        && userEnabled == that.userEnabled
        && adapterPresent == that.adapterPresent
        && wiredHeadsetConnected == that.wiredHeadsetConnected
        && micMuted == that.micMuted
        && Objects.equals(adapterVersion, that.adapterVersion)
        && Objects.equals(availableAdapterUpdateVersion, that.availableAdapterUpdateVersion)
        && adapterUpdateInProgress == that.adapterUpdateInProgress
        && Objects.equals(connectedDevice, that.connectedDevice)
        && Objects.equals(nearbyDevice, that.nearbyDevice)
        && errorMessageRes == that.errorMessageRes;
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        status,
        userEnabled,
        adapterPresent,
        adapterVersion,
        availableAdapterUpdateVersion,
        adapterUpdateInProgress,
        wiredHeadsetConnected,
        micMuted,
        connectedDevice,
        nearbyDevice,
        errorMessageRes);
  }
}
