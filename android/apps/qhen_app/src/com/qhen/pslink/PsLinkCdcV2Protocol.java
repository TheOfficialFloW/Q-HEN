package com.qhen.pslink;

import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbEndpoint;
import android.hardware.usb.UsbInterface;
import android.util.Log;

/**
 * PlayStation Link CDC v2 transport backed by the adapter's CDC-Data (class 0x0a) bulk IN and OUT
 * endpoints.
 *
 * <p>Claims only the CDC-Data interface (never CDC-ACM Comm or HID) and issues zero EP0 control
 * transfers. All framing, HCI/GDP state, and HID-compatible report emulation live in {@link
 * PsLinkCdcSession}.
 */
final class PsLinkCdcV2Protocol implements PsLinkProtocol {
  private static final String TAG = "PsLinkCdcV2";

  private static final int CLAIM_MAX_ATTEMPTS = 10;
  private static final long CLAIM_RETRY_DELAY_MS = 100L;

  private final PsLinkCdcSession session;

  static PsLinkCdcSession.Transport createTransport(
      UsbDeviceConnection connection,
      UsbInterface cdcInterface,
      UsbEndpoint inEndpoint,
      UsbEndpoint outEndpoint) {
    return new UsbBulkTransport(connection, cdcInterface, inEndpoint, outEndpoint);
  }

  PsLinkCdcV2Protocol(
      UsbDeviceConnection connection,
      UsbInterface cdcInterface,
      UsbEndpoint inEndpoint,
      UsbEndpoint outEndpoint,
      int adapterProductId,
      String serialUuid) {
    PsLinkCdcSession.Transport transport =
        createTransport(connection, cdcInterface, inEndpoint, outEndpoint);
    this.session =
        new PsLinkCdcSession(
            transport,
            adapterProductId,
            serialUuid,
            PsLinkCdcSession.SYSTEM_CLOCK,
            new AndroidLogger());
  }

  @Override
  public boolean start() {
    return session.start();
  }

  /**
   * Briefly claims the CDC-Data interface, disables discovery/search, resets the adapter to its
   * silent unconfigured state, and releases the interface without starting the event loop.
   */
  boolean silence() {
    return session.silence();
  }

  @Override
  public boolean getReport(int reportId, byte[] buffer) {
    return session.getReport(reportId, buffer);
  }

  @Override
  public boolean setReport(int reportId, byte[] buffer) {
    return session.setReport(reportId, buffer);
  }

  @Override
  public boolean supportsExtendedDeviceInfo() {
    return true;
  }

  @Override
  public boolean deviceNeedsUpgrade(int firmwareMajor, int firmwareMinor) {
    // CDC v2 adapters require device firmware 2.00 or newer, matching stock
    // UsbAdapterProtocolCdc.deviceNeedsUpgrade.
    return PsLinkCdcCodec.isLegacyFirmware(firmwareMajor, firmwareMinor);
  }

  @Override
  public boolean isAlive() {
    return session.isAlive();
  }

  @Override
  public void cancel() {
    session.cancel();
  }

  @Override
  public void close() {
    session.close();
  }

  private static final class AndroidLogger implements PsLinkCdcSession.Logger {
    @Override
    public void warn(String message) {
      Log.w(TAG, message);
    }

    @Override
    public void warn(String message, Throwable error) {
      Log.w(TAG, message, error);
    }
  }

  private static final class UsbBulkTransport implements PsLinkCdcSession.Transport {
    private final UsbDeviceConnection connection;
    private final UsbInterface cdcInterface;
    private final UsbEndpoint inEndpoint;
    private final UsbEndpoint outEndpoint;
    private final int interfaceId;
    private final Object claimWaitLock = new Object();
    private volatile boolean claimed;
    private volatile boolean cancelled;
    private volatile boolean closed;

    UsbBulkTransport(
        UsbDeviceConnection connection,
        UsbInterface cdcInterface,
        UsbEndpoint inEndpoint,
        UsbEndpoint outEndpoint) {
      this.connection = connection;
      this.cdcInterface = cdcInterface;
      this.inEndpoint = inEndpoint;
      this.outEndpoint = outEndpoint;
      this.interfaceId = cdcInterface.getId();
    }

    @Override
    public boolean claim() {
      for (int attempt = 0; attempt < CLAIM_MAX_ATTEMPTS; attempt++) {
        synchronized (this) {
          if (closed || cancelled || connection.getRawDescriptors() == null) {
            return false;
          }
          if (claimed || connection.claimInterface(cdcInterface, true)) {
            claimed = true;
            return true;
          }
        }
        if (attempt + 1 < CLAIM_MAX_ATTEMPTS && !awaitClaimRetry()) {
          return false;
        }
      }
      Log.w(TAG, "Failed to claim CDC-Data interface " + interfaceId);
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
    public void cancel() {
      cancelled = true;
      synchronized (claimWaitLock) {
        claimWaitLock.notifyAll();
      }
    }

    @Override
    public synchronized void release() {
      if (!claimed) {
        return;
      }
      claimed = false;
      try {
        connection.releaseInterface(cdcInterface);
      } catch (Throwable err) {
        Log.w(TAG, "Failed releasing CDC-Data interface " + interfaceId, err);
      }
    }

    @Override
    public boolean isAttached() {
      if (closed || cancelled) {
        return false;
      }
      try {
        return connection.getRawDescriptors() != null;
      } catch (Throwable err) {
        return false;
      }
    }

    @Override
    public int read(byte[] buffer, int length, int timeoutMs) {
      if (closed || cancelled || !claimed) {
        return -1;
      }
      try {
        return connection.bulkTransfer(inEndpoint, buffer, length, timeoutMs);
      } catch (Throwable err) {
        return -1;
      }
    }

    @Override
    public int write(byte[] buffer, int offset, int length, int timeoutMs) {
      if (closed || cancelled || !claimed) {
        return -1;
      }
      try {
        return connection.bulkTransfer(outEndpoint, buffer, offset, length, timeoutMs);
      } catch (Throwable err) {
        return -1;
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
        release();
        try {
          connection.close();
        } catch (Throwable err) {
          Log.w(TAG, "Failed closing USB connection", err);
        }
      }
    }
  }
}
