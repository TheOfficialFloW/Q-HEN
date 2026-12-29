package com.qhen.pslink;

/** Transport abstraction for communicating with a PlayStation Link USB adapter. */
interface PsLinkProtocol {
  /** Claims the adapter transport and prepares it for report I/O. */
  boolean start();

  /** Reads a feature report into buffer (buffer[0] is populated with reportId). */
  boolean getReport(int reportId, byte[] buffer);

  /** Writes a feature report from buffer (buffer[0] is populated with reportId). */
  boolean setReport(int reportId, byte[] buffer);

  /** Returns true when report 0xb0 + slot populates the extended flags byte at offset 57. */
  default boolean supportsExtendedDeviceInfo() {
    return false;
  }

  /**
   * Returns true when a discovered device's firmware must be updated before this adapter transport
   * can connect to it.
   */
  boolean deviceNeedsUpgrade(int firmwareMajor, int firmwareMinor);

  /** Returns false once the protocol has been closed, cancelled, or suffered a fatal I/O exit. */
  default boolean isAlive() {
    return true;
  }

  /**
   * Requests a non-blocking abort of in-flight starts, waits, and claim retries ahead of close().
   * Callers must still invoke close() to release interfaces and close the USB connection.
   */
  default void cancel() {}

  /** Releases claimed interfaces and closes the underlying USB connection. */
  void close();
}
