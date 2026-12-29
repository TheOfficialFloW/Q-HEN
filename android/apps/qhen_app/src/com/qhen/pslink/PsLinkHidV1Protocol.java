package com.qhen.pslink;

import android.hardware.usb.UsbConfiguration;
import android.hardware.usb.UsbConstants;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.util.Log;

/**
 * PlayStation Link HID v1 transport using EP0 HID class Feature reports.
 *
 * <p>All reads and writes go through control transfers on endpoint 0; interrupt endpoints are not
 * required or used.
 */
final class PsLinkHidV1Protocol implements PsLinkProtocol {
  private static final String TAG = "PsLinkHidV1";

  // USB HID class-specific GET_REPORT / SET_REPORT request parameters on EP0.
  private static final int REQUEST_TYPE_GET_REPORT = 0xa1; // Device-to-host | Class | Interface
  private static final int REQUEST_TYPE_SET_REPORT = 0x21; // Host-to-device | Class | Interface
  private static final int HID_REQ_GET_REPORT = 0x01;
  private static final int HID_REQ_SET_REPORT = 0x09;
  private static final int HID_REPORT_TYPE_FEATURE = 0x0300; // High byte 0x03 = Feature report
  static final int TRANSFER_TIMEOUT_MS = 1000;

  private static final int CLAIM_MAX_ATTEMPTS = 10;
  private static final long CLAIM_RETRY_DELAY_MS = 100L;

  /** Result of scanning a USB adapter's interfaces without changing its active configuration. */
  static final class InterfaceProbe {
    final boolean hasCdcV2;
    final UsbInterface cdcInterface;
    final UsbEndpoint cdcInEndpoint;
    final UsbEndpoint cdcOutEndpoint;
    final UsbInterface hidInterface;

    InterfaceProbe(
        UsbInterface cdcInterface,
        UsbEndpoint cdcInEndpoint,
        UsbEndpoint cdcOutEndpoint,
        UsbInterface hidInterface) {
      this.hasCdcV2 = cdcInterface != null && cdcInEndpoint != null && cdcOutEndpoint != null;
      this.cdcInterface = cdcInterface;
      this.cdcInEndpoint = cdcInEndpoint;
      this.cdcOutEndpoint = cdcOutEndpoint;
      this.hidInterface = hidInterface;
    }
  }

  private final UsbDeviceConnection connection;
  private final UsbInterface hidInterface;
  private final int interfaceId;
  // Separate from this monitor so cancel() never blocks behind an in-flight controlTransfer().
  private final Object claimWaitLock = new Object();
  private boolean claimed;
  private volatile boolean cancelled;
  private volatile boolean closed;

  PsLinkHidV1Protocol(UsbDeviceConnection connection, UsbInterface hidInterface) {
    this.connection = connection;
    this.hidInterface = hidInterface;
    this.interfaceId = hidInterface.getId();
  }

  /**
   * Scans the last USB configuration of a PS Link adapter (falling back to the flat interface list
   * when no configuration descriptor is reported) to distinguish CDC v2 (bulk IN + OUT on CDC-Data)
   * from HID v1. Never inspects or claims CDC-ACM Comm and never calls setConfiguration.
   */
  static InterfaceProbe inspectInterfaces(UsbDevice device) {
    int configCount = device.getConfigurationCount();
    UsbConfiguration config = configCount > 0 ? device.getConfiguration(configCount - 1) : null;
    int count = config != null ? config.getInterfaceCount() : device.getInterfaceCount();

    UsbInterface cdcInterface = null;
    UsbEndpoint cdcIn = null;
    UsbEndpoint cdcOut = null;
    UsbInterface hidInterface = null;
    for (int idx = 0; idx < count; idx++) {
      UsbInterface intf = config != null ? config.getInterface(idx) : device.getInterface(idx);
      int intfClass = intf.getInterfaceClass();
      if (intfClass == UsbConstants.USB_CLASS_CDC_DATA) {
        UsbEndpoint[] bulkPair = findBulkInAndOut(intf);
        if (bulkPair != null) {
          cdcInterface = intf;
          cdcIn = bulkPair[0];
          cdcOut = bulkPair[1];
        }
      } else if (intfClass == UsbConstants.USB_CLASS_HID && hidInterface == null) {
        hidInterface = intf;
      }
    }
    return new InterfaceProbe(cdcInterface, cdcIn, cdcOut, hidInterface);
  }

  /** Returns [bulkIn, bulkOut] when the interface exposes both bulk endpoints, or null. */
  private static UsbEndpoint[] findBulkInAndOut(UsbInterface intf) {
    UsbEndpoint bulkIn = null;
    UsbEndpoint bulkOut = null;
    int endpointCount = intf.getEndpointCount();
    for (int idx = 0; idx < endpointCount; idx++) {
      UsbEndpoint endpoint = intf.getEndpoint(idx);
      if (endpoint.getType() != UsbConstants.USB_ENDPOINT_XFER_BULK) {
        continue;
      }
      if (endpoint.getDirection() == UsbConstants.USB_DIR_IN) {
        bulkIn = endpoint;
      } else if (endpoint.getDirection() == UsbConstants.USB_DIR_OUT) {
        bulkOut = endpoint;
      }
    }
    if (bulkIn == null || bulkOut == null) {
      return null;
    }
    return new UsbEndpoint[] {bulkIn, bulkOut};
  }

  @Override
  public boolean start() {
    for (int attempt = 0; attempt < CLAIM_MAX_ATTEMPTS; attempt++) {
      synchronized (this) {
        if (closed || cancelled) {
          return false;
        }
        if (connection.claimInterface(hidInterface, true)) {
          claimed = true;
          return true;
        }
      }
      if (attempt + 1 < CLAIM_MAX_ATTEMPTS && !awaitClaimRetry()) {
        return false;
      }
    }
    Log.w(TAG, "Failed to claim HID interface " + interfaceId);
    return false;
  }

  private boolean awaitClaimRetry() {
    synchronized (claimWaitLock) {
      if (closed || cancelled) {
        return false;
      }
      try {
        claimWaitLock.wait(CLAIM_RETRY_DELAY_MS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        return false;
      }
      return !closed && !cancelled;
    }
  }

  @Override
  public synchronized boolean getReport(int reportId, byte[] buffer) {
    if (closed || cancelled || !claimed || buffer == null || buffer.length == 0) {
      return false;
    }
    int maskedId = reportId & 0xff;
    buffer[0] = (byte) maskedId;
    int transferred =
        connection.controlTransfer(
            REQUEST_TYPE_GET_REPORT,
            HID_REQ_GET_REPORT,
            HID_REPORT_TYPE_FEATURE | maskedId,
            interfaceId,
            buffer,
            buffer.length,
            TRANSFER_TIMEOUT_MS);
    return transferred > 1;
  }

  @Override
  public synchronized boolean setReport(int reportId, byte[] buffer) {
    if (closed || cancelled || !claimed || buffer == null || buffer.length == 0) {
      return false;
    }
    int maskedId = reportId & 0xff;
    buffer[0] = (byte) maskedId;
    int transferred =
        connection.controlTransfer(
            REQUEST_TYPE_SET_REPORT,
            HID_REQ_SET_REPORT,
            HID_REPORT_TYPE_FEATURE | maskedId,
            interfaceId,
            buffer,
            buffer.length,
            TRANSFER_TIMEOUT_MS);
    return transferred > 1;
  }

  @Override
  public boolean deviceNeedsUpgrade(int firmwareMajor, int firmwareMinor) {
    // HID v1 adapters natively connect to v1 (< 2.00) device firmware, matching stock
    // UsbAdapterProtocolHid.deviceNeedsUpgrade.
    return false;
  }

  @Override
  public boolean isAlive() {
    return !closed && !cancelled;
  }

  @Override
  public void cancel() {
    cancelled = true;
    synchronized (claimWaitLock) {
      claimWaitLock.notifyAll();
    }
  }

  @Override
  public void close() {
    cancel();
    synchronized (this) {
      if (closed) {
        return;
      }
      closed = true;
      if (claimed) {
        try {
          connection.releaseInterface(hidInterface);
        } catch (Throwable err) {
          Log.w(TAG, "Failed releasing HID interface " + interfaceId, err);
        }
        claimed = false;
      }
      try {
        connection.close();
      } catch (Throwable err) {
        Log.w(TAG, "Failed closing USB connection", err);
      }
    }
  }
}
