package com.qhen.system;

/**
 * Decides when to turn Wi-Fi off for sleep and back on. Kept free of Android framework types so it
 * runs in host unit tests.
 */
final class SleepWifiPolicy {
  interface Device {
    boolean isFeatureEnabled();

    boolean isWifiOn();

    /** Returns false if the system refused the request (for example in airplane mode). */
    boolean setWifiOn(boolean on);

    /** True while Wi-Fi is off because of this feature; must survive process death and reboot. */
    boolean isRestorePending();

    /** Returns false if the marker could not be persisted. */
    boolean setRestorePending(boolean pending);
  }

  private final Device device;

  SleepWifiPolicy(Device device) {
    this.device = device;
  }

  /** Gives up the pending restore once Wi-Fi is on again, so a later manual off is respected. */
  void onWifiSettingChanged() {
    if (device.isRestorePending() && device.isWifiOn()) {
      device.setRestorePending(false);
    }
  }

  /** Moves Wi-Fi to the state wanted right now. Safe to call repeatedly. */
  void sync(boolean interactive, boolean pluggedIn) {
    onWifiSettingChanged();
    if (interactive || !device.isFeatureEnabled()) {
      // A refused restore keeps the marker so the next sync retries.
      if (device.isRestorePending() && device.setWifiOn(true)) {
        device.setRestorePending(false);
      }
      return;
    }
    if (pluggedIn || device.isRestorePending() || !device.isWifiOn()) {
      return;
    }
    // Persist the marker first so a crash or power loss in between cannot strand Wi-Fi off.
    if (device.setRestorePending(true) && !device.setWifiOn(false)) {
      device.setRestorePending(false);
    }
  }
}
