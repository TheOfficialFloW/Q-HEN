package com.qhen.system;

/** Optional per-platform runtime extension discovered at build time from src-* directories. */
public interface QHenExtension {
  void start();

  void onScreenStateChanged(boolean interactive);

  default boolean isExternalUsbHostActive() {
    return false;
  }
}
