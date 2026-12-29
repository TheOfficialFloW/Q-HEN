package com.qhen.pslink;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.zip.CRC32;

/**
 * Stock signed firmware updater for PlayStation Link USB adapters.
 *
 * <p>Reads the bundled firmware package from /system_ext/priv-app/ota_package/psw and executes
 * either the HID v1 EP0 Feature report DFU protocol (0xf4/0xf5, used when upgrading 1.x firmware to
 * 2.x) or the CDC v2 COBS/GDP DFU protocol (0xf000/0xf001/0xf002, used when upgrading 2.x
 * firmware).
 */
final class PsLinkFirmwareUpdater {
  static final String DEFAULT_FIRMWARE_DIR = "/system_ext/priv-app/ota_package/psw";
  static final String FILE_FIRMWARE_INFO = "firmware_info.json";
  static final String FILE_ADAPTER_IMAGE = "psw_adapter.cfs.bin";
  static final String FILE_ADAPTER_AUTH = "psw_adapter.cfs.auth.der";

  static final int MAX_INFO_BYTES = 512_000;
  static final int MAX_IMAGE_BYTES = 512_000;
  static final int MAX_AUTH_BYTES = 1024;

  // HID v1 DFU Feature report constants (report 0xf4 commands, report 0xf5 status).
  private static final int REQUEST_TYPE_GET_REPORT = 0xa1;
  private static final int REQUEST_TYPE_SET_REPORT = 0x21;
  private static final int HID_REQ_GET_REPORT = 0x01;
  private static final int HID_REQ_SET_REPORT = 0x09;
  private static final int HID_REPORT_TYPE_FEATURE = 0x0300;
  private static final int HID_TRANSFER_TIMEOUT_MS = 5000;

  static final int HID_REPORT_CMD = 0xf4;
  static final int HID_REPORT_STATUS = 0xf5;
  static final int HID_CMD_LEN = 64;
  static final int HID_STATUS_LEN = 4;
  static final int HID_CHUNK_SIZE = 55;
  static final int HID_CMD_START = 0x00;
  static final int HID_CMD_WRITE = 0x01;
  static final int HID_CMD_VERIFY = 0x02;
  static final int HID_CMD_FINALIZE = 0x03;
  static final int HID_STATUS_OK = 0x00;
  static final int HID_STATUS_CRC_ERR = 0x01;
  static final int HID_STATUS_BUSY = 0x10;

  private static final long HID_START_ERASE_DELAY_MS = 2500L;
  private static final long HID_START_POLL_MS = 500L;
  private static final long HID_START_TIMEOUT_MS = 30_000L;
  private static final long HID_WRITE_POLL_MS = 10L;
  private static final long HID_WRITE_TIMEOUT_MS = 10_000L;
  private static final long HID_CRC_RETRY_DELAY_MS = 50L;
  private static final int HID_MAX_CHUNK_RETRIES = 5;
  private static final long HID_VERIFY_POLL_MS = 20L;
  private static final long HID_VERIFY_TIMEOUT_MS = 30_000L;
  private static final long HID_FINALIZE_POLL_MS = 250L;
  private static final long HID_FINALIZE_TIMEOUT_MS = 20_000L;
  private static final long POST_FINALIZE_REBOOT_MS = 2000L;

  // CDC v2 COBS/GDP DFU handles and framing constants.
  static final int GDP_HANDLE_DFU_CTRL = 0xf000;
  static final int GDP_HANDLE_DFU_XFER = 0xf001;
  static final int GDP_HANDLE_DFU_DATA = 0xf002;
  static final int CDC_PAGE_SIZE = 0x100;
  static final int CDC_MAX_CHUNK = 40;
  private static final int CDC_START_PACKET_LEN = 49;
  private static final int CDC_READ_SLICE_MS = 100;
  private static final long CDC_START_TIMEOUT_MS = 10_000L;
  private static final long CDC_PAGE_TIMEOUT_MS = 10_000L;
  private static final long CDC_CREDIT_TIMEOUT_MS = 2000L;
  private static final long CDC_VERIFY_TIMEOUT_MS = 15_000L;
  private static final long CDC_FINALIZE_TIMEOUT_MS = 10_000L;
  private static final int CDC_NOTIF_QUEUE_CAP = 64;

  /** Loaded firmware package metadata and payloads from /system_ext/priv-app/ota_package/psw. */
  static final class FirmwareBundle {
    final int versionCode;
    final String versionString;
    final byte[] image;
    final byte[] appendix;

    FirmwareBundle(int versionCode, String versionString, byte[] image, byte[] appendix) {
      this.versionCode = versionCode;
      this.versionString = versionString;
      this.image = image;
      this.appendix = appendix;
    }
  }

  /** Receives determinate firmware-flashing progress in percent (0..100). */
  interface ProgressListener {
    void onProgress(int percent);
  }

  /** Minimal EP0 HID Feature report transport for HID v1 adapter DFU. */
  interface HidControlTransport {
    int controlTransfer(
        int requestType,
        int request,
        int value,
        int index,
        byte[] buffer,
        int length,
        int timeoutMs);

    default boolean isConnected() {
      return true;
    }
  }

  /** Sleep hook overridable in host unit tests. */
  interface Sleeper {
    void sleep(long millis) throws InterruptedException;
  }

  static final Sleeper THREAD_SLEEPER = Thread::sleep;

  private static final class DfuNotification {
    final int handle;
    final int stage;
    final int status;
    final long availableToWrite;

    DfuNotification(int handle, int stage, int status, long availableToWrite) {
      this.handle = handle;
      this.stage = stage;
      this.status = status;
      this.availableToWrite = availableToWrite;
    }
  }

  private static final class CdcDfuConnection {
    final PsLinkCdcSession.Transport transport;
    final PsLinkCdcSession.Clock clock;
    final Sleeper sleeper;
    final PsLinkCdcCodec.CobsFrameBuffer frameBuffer = new PsLinkCdcCodec.CobsFrameBuffer();
    final PsLinkCdcCodec.LongMessageAssembler longAssembler =
        new PsLinkCdcCodec.LongMessageAssembler();
    final ArrayDeque<DfuNotification> notifications = new ArrayDeque<>();
    final byte[] rxScratch = new byte[PsLinkCdcCodec.INCOMING_BUFFER_SIZE];
    int creditsReceived;
    boolean disconnected;

    CdcDfuConnection(
        PsLinkCdcSession.Transport transport, PsLinkCdcSession.Clock clock, Sleeper sleeper) {
      this.transport = transport;
      this.clock = clock;
      this.sleeper = sleeper;
    }
  }

  private PsLinkFirmwareUpdater() {}

  /**
   * Reads and parses only firmware_info.json from dir to check the bundled version without loading
   * the 200+ KiB firmware image into memory. Returns -1 when absent or invalid.
   */
  static int readAvailableVersionCode(File dir) {
    if (dir == null) {
      return -1;
    }
    byte[] infoBytes = readBoundedFile(new File(dir, FILE_FIRMWARE_INFO), MAX_INFO_BYTES);
    if (infoBytes == null) {
      return -1;
    }
    return parseFirmwareInfoVersion(infoBytes);
  }

  /** Loads and validates firmware_info.json, psw_adapter.cfs.bin, and psw_adapter.cfs.auth.der. */
  static FirmwareBundle loadBundle(File dir) {
    if (dir == null || !dir.isDirectory()) {
      return null;
    }
    byte[] infoBytes = readBoundedFile(new File(dir, FILE_FIRMWARE_INFO), MAX_INFO_BYTES);
    if (infoBytes == null) {
      return null;
    }
    int versionCode = parseFirmwareInfoVersion(infoBytes);
    if (versionCode <= 0) {
      return null;
    }
    byte[] image = readBoundedFile(new File(dir, FILE_ADAPTER_IMAGE), MAX_IMAGE_BYTES);
    if (image == null || image.length == 0) {
      return null;
    }
    byte[] appendix = readBoundedFile(new File(dir, FILE_ADAPTER_AUTH), MAX_AUTH_BYTES);
    if (appendix == null || appendix.length == 0) {
      return null;
    }
    return new FirmwareBundle(
        versionCode, PsLinkReports.formatVersionCode(versionCode), image, appendix);
  }

  /** Extracts and parses the hex "Version" field from PSW firmware_info.json. */
  static int parseFirmwareInfoVersion(byte[] rawJson) {
    if (rawJson == null || rawJson.length == 0) {
      return -1;
    }
    String text = new String(rawJson, StandardCharsets.UTF_8).trim();
    if (!text.startsWith("{") || !text.endsWith("}")) {
      return -1;
    }
    int keyIndex = text.indexOf("\"Version\"");
    if (keyIndex < 0) {
      return -1;
    }
    int colonIndex = text.indexOf(':', keyIndex + "\"Version\"".length());
    if (colonIndex < 0) {
      return -1;
    }
    int openQuote = text.indexOf('"', colonIndex + 1);
    if (openQuote < 0) {
      return -1;
    }
    int closeQuote = text.indexOf('"', openQuote + 1);
    if (closeQuote < 0) {
      return -1;
    }
    return PsLinkReports.parseVersionCode(text.substring(openQuote + 1, closeQuote));
  }

  /** Runs stock signed HID v1 DFU (feature reports 0xf4/0xf5) over a claimed HID interface. */
  static boolean updateHid(
      HidControlTransport transport,
      int hidInterfaceId,
      int adapterProductId,
      FirmwareBundle bundle,
      ProgressListener progressListener,
      PsLinkCdcSession.Clock clock,
      Sleeper sleeper) {
    if (transport == null || bundle == null) {
      return false;
    }
    reportProgress(progressListener, 0);
    int imageChunks = (bundle.image.length + HID_CHUNK_SIZE - 1) / HID_CHUNK_SIZE;
    int appendixChunks = (bundle.appendix.length + HID_CHUNK_SIZE - 1) / HID_CHUNK_SIZE;
    int totalUnits = Math.max(1, 2 + imageChunks + appendixChunks);

    byte[] startReport =
        buildHidStartReport(adapterProductId, bundle.versionCode, bundle.image, bundle.appendix);
    if (!hidSetFeature(transport, hidInterfaceId, HID_REPORT_CMD, startReport)) {
      return false;
    }
    if (!sleepUninterrupted(sleeper, HID_START_ERASE_DELAY_MS)) {
      return false;
    }
    int[] statusOut = new int[2];
    if (!hidPollStatus(
        transport,
        hidInterfaceId,
        HID_START_POLL_MS,
        HID_START_TIMEOUT_MS,
        false,
        statusOut,
        clock,
        sleeper)) {
      return false;
    }
    if (statusOut[0] != HID_STATUS_OK) {
      return false;
    }
    reportProgress(progressListener, (100) / totalUnits);

    if (!hidStreamBlob(
        transport, hidInterfaceId, bundle.image, 1, totalUnits, progressListener, clock, sleeper)) {
      return false;
    }
    if (!hidStreamBlob(
        transport,
        hidInterfaceId,
        bundle.appendix,
        1 + imageChunks,
        totalUnits,
        progressListener,
        clock,
        sleeper)) {
      return false;
    }

    byte[] verifyReport = buildHidCommandReport(HID_CMD_VERIFY);
    if (!hidSetFeature(transport, hidInterfaceId, HID_REPORT_CMD, verifyReport)) {
      return false;
    }
    if (!hidPollStatus(
        transport,
        hidInterfaceId,
        HID_VERIFY_POLL_MS,
        HID_VERIFY_TIMEOUT_MS,
        false,
        statusOut,
        clock,
        sleeper)) {
      return false;
    }
    if (statusOut[0] != HID_STATUS_OK) {
      return false;
    }
    reportProgress(progressListener, ((1 + imageChunks + appendixChunks) * 100) / totalUnits);

    byte[] finalizeReport = buildHidCommandReport(HID_CMD_FINALIZE);
    if (!hidSetFeature(transport, hidInterfaceId, HID_REPORT_CMD, finalizeReport)) {
      return false;
    }
    statusOut[0] = 0xff;
    statusOut[1] = 0;
    if (!hidPollStatus(
        transport,
        hidInterfaceId,
        HID_FINALIZE_POLL_MS,
        HID_FINALIZE_TIMEOUT_MS,
        true,
        statusOut,
        clock,
        sleeper)) {
      return false;
    }
    if (transport.isConnected() && statusOut[0] != HID_STATUS_OK) {
      return false;
    }
    reportProgress(progressListener, 100);
    sleepUninterrupted(sleeper, POST_FINALIZE_REBOOT_MS);
    return true;
  }

  /** Runs stock signed CDC v2 DFU (handles 0xf000/0xf001/0xf002) over a claimed CDC-Data link. */
  static boolean updateCdc(
      PsLinkCdcSession.Transport transport,
      int adapterProductId,
      FirmwareBundle bundle,
      ProgressListener progressListener,
      PsLinkCdcSession.Clock clock,
      Sleeper sleeper) {
    if (transport == null || bundle == null) {
      return false;
    }
    reportProgress(progressListener, 0);
    CdcDfuConnection conn = new CdcDfuConnection(transport, clock, sleeper);

    if (!cdcSendFrame(conn, PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_RESET, null))) {
      return false;
    }
    cdcDrain(conn, 500L, 50L);

    byte[] bufferCfg = new byte[] {0x10, 0x10, 0x10, 0x10};
    if (!cdcSendFrame(
        conn,
        PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_CONF_DATA_BUFFERS, bufferCfg))) {
      return false;
    }
    cdcDrain(conn, 300L, 50L);

    byte[] features = new byte[] {(byte) PsLinkCdcCodec.SUPPORTED_FEATURES_DEFAULT};
    if (!cdcSendFrame(
        conn,
        PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_SET_SUPPORTED_FEATURES, features))) {
      return false;
    }
    cdcDrain(conn, 300L, 50L);

    byte[] pdCancel = new byte[] {(byte) 0xff, 0x00, 0x00};
    cdcSendFrame(
        conn, PsLinkCdcCodec.buildGdpLocalWrite(PsLinkCdcCodec.HANDLE_PD_CMD_CONTROL, pdCancel));
    cdcDrain(conn, 200L, 30L);

    int combinedCrc = computeCombinedCrc32(bundle.image, bundle.appendix);
    byte[] startFrame =
        buildCdcStartFrame(
            adapterProductId,
            bundle.image.length,
            bundle.appendix.length,
            combinedCrc,
            bundle.versionCode);
    int startCredits = conn.creditsReceived;
    if (!cdcSendFrame(conn, startFrame)) {
      return false;
    }

    DfuNotification startNotif = cdcWaitForNotification(conn, CDC_START_TIMEOUT_MS);
    if (startNotif == null
        || startNotif.handle != GDP_HANDLE_DFU_XFER
        || startNotif.stage != 0x00
        || startNotif.status != 0x00
        || startNotif.availableToWrite <= 0L) {
      cdcSendCancel(conn);
      return false;
    }
    cdcWaitForCredits(conn, startCredits + 2, 200L);
    reportProgress(progressListener, 5);

    long[] availIo = new long[] {startNotif.availableToWrite};
    if (!cdcStreamFirmwarePages(
        conn, bundle.image, bundle.appendix.length, availIo, progressListener)) {
      return false;
    }

    int appendixOffset = 0;
    while (appendixOffset < bundle.appendix.length) {
      int chunkLen = Math.min(CDC_MAX_CHUNK, bundle.appendix.length - appendixOffset);
      byte[] chunk = Arrays.copyOfRange(bundle.appendix, appendixOffset, appendixOffset + chunkLen);
      if (!cdcSendFrame(conn, PsLinkCdcCodec.buildGdpLocalWrite(GDP_HANDLE_DFU_DATA, chunk))) {
        return false;
      }
      appendixOffset += chunkLen;
    }
    reportProgress(progressListener, 88);

    boolean gotStage2 = false;
    boolean gotStage3 = false;
    long verifyDeadline = clock.nowMs() + CDC_VERIFY_TIMEOUT_MS;
    while (!(gotStage2 && gotStage3) && !conn.disconnected) {
      long remaining = verifyDeadline - clock.nowMs();
      if (remaining <= 0L) {
        break;
      }
      DfuNotification notif = cdcWaitForNotification(conn, remaining);
      if (notif == null) {
        break;
      }
      if (notif.status != 0x00) {
        return false;
      }
      if (notif.handle == GDP_HANDLE_DFU_XFER && notif.stage == 0x02) {
        gotStage2 = true;
      } else if (notif.handle == GDP_HANDLE_DFU_CTRL && notif.stage == 0x03) {
        gotStage3 = true;
      }
    }
    if (!gotStage2 || !gotStage3) {
      cdcSendCancel(conn);
      return false;
    }
    reportProgress(progressListener, 95);

    if (!cdcSendFrame(
        conn, PsLinkCdcCodec.buildGdpLocalWrite(GDP_HANDLE_DFU_CTRL, new byte[] {0x04}))) {
      return false;
    }
    DfuNotification finalNotif = cdcWaitForNotification(conn, CDC_FINALIZE_TIMEOUT_MS);
    if (finalNotif != null) {
      if (finalNotif.handle != GDP_HANDLE_DFU_CTRL
          || finalNotif.stage != 0x04
          || finalNotif.status != 0x00) {
        return false;
      }
    } else if (!conn.disconnected) {
      return false;
    }

    reportProgress(progressListener, 100);
    sleepUninterrupted(sleeper, POST_FINALIZE_REBOOT_MS);
    return true;
  }

  /** Builds the 64-byte HID v1 DFU start feature report (0xf4, command 0x01). */
  static byte[] buildHidStartReport(
      int productId, int targetVersion, byte[] image, byte[] appendix) {
    byte[] report = new byte[HID_CMD_LEN];
    report[0] = (byte) HID_REPORT_CMD;
    report[1] = (byte) HID_CMD_START;
    report[6] = 0x26;
    report[7] = 0x01;
    writeU16Le(report, 8, PsLinkReports.VENDOR_ID_SONY);
    writeU16Le(report, 10, productId);
    writeU16Le(report, 12, targetVersion);
    // Prefix length and CRC-32 at [14..21] remain 0.
    writeU32Le(report, 22, image.length);
    writeU32Le(report, 26, computeCrc32(image, 0, image.length));
    writeU32Le(report, 30, appendix.length);
    writeU32Le(report, 34, computeCrc32(appendix, 0, appendix.length));
    report[38] = 0x01;
    report[39] = 0x00;
    writeU32Le(report, 2, computeCrc32(report, 6, 34));
    return report;
  }

  /** Builds a 64-byte HID v1 DFU write-chunk feature report (0xf4, command 0x02). */
  static byte[] buildHidWriteReport(byte[] data, int offset, int length, int sequenceNumber) {
    byte[] report = new byte[HID_CMD_LEN];
    report[0] = (byte) HID_REPORT_CMD;
    report[1] = (byte) HID_CMD_WRITE;
    report[2] = (byte) length;
    System.arraycopy(data, offset, report, 3, length);
    writeU32Le(report, 58, computeCrc32(data, offset, length));
    writeU16Le(report, 62, sequenceNumber);
    return report;
  }

  /** Builds a 64-byte HID v1 DFU verify (0x03) or finalize (0x04) feature report. */
  static byte[] buildHidCommandReport(int command) {
    byte[] report = new byte[HID_CMD_LEN];
    report[0] = (byte) HID_REPORT_CMD;
    report[1] = (byte) command;
    return report;
  }

  /** Builds the pre-COBS CDC v2 DFU start packet combining 0xf000 and 0xf001 write TLVs. */
  static byte[] buildCdcStartFrame(
      int productId, int imageLen, int appendixLen, int combinedCrc32, int targetVersion) {
    byte[] frame = new byte[CDC_START_PACKET_LEN];
    frame[0] = (byte) PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK;
    frame[4] = (byte) PsLinkCdcCodec.GDP_OPC_MULTI_WRITE_CMD;
    writeU16Le(frame, 5, GDP_HANDLE_DFU_CTRL);
    frame[7] = 30;

    int hdr = 8;
    frame[hdr] = 0x00;
    frame[hdr + 1] = 0x02;
    writeU16Le(frame, hdr + 2, PsLinkReports.VENDOR_ID_SONY);
    writeU16Le(frame, hdr + 4, productId);
    writeU16Le(frame, hdr + 6, targetVersion);
    // Prefix length at hdr + 8..11 remains 0.
    writeU32Le(frame, hdr + 12, imageLen);
    writeU32Le(frame, hdr + 16, appendixLen);

    int xfer = hdr + 30;
    writeU16Le(frame, xfer, GDP_HANDLE_DFU_XFER);
    frame[xfer + 2] = 8;
    writeU32Le(frame, xfer + 3, imageLen + appendixLen);
    writeU32Le(frame, xfer + 7, combinedCrc32);
    return frame;
  }

  static int computeCrc32(byte[] data, int offset, int length) {
    CRC32 crc = new CRC32();
    crc.update(data, offset, length);
    return (int) crc.getValue();
  }

  static int computeCombinedCrc32(byte[] image, byte[] appendix) {
    CRC32 crc = new CRC32();
    if (image.length > 0) {
      crc.update(image, 0, image.length);
    }
    if (appendix.length > 0) {
      crc.update(appendix, 0, appendix.length);
    }
    return (int) crc.getValue();
  }

  // --- HID v1 helpers ---

  private static boolean hidSetFeature(
      HidControlTransport transport, int interfaceId, int reportId, byte[] report) {
    int transferred =
        transport.controlTransfer(
            REQUEST_TYPE_SET_REPORT,
            HID_REQ_SET_REPORT,
            HID_REPORT_TYPE_FEATURE | (reportId & 0xff),
            interfaceId,
            report,
            report.length,
            HID_TRANSFER_TIMEOUT_MS);
    return transferred > 1;
  }

  private static boolean hidPollStatus(
      HidControlTransport transport,
      int interfaceId,
      long busySleepMs,
      long timeoutMs,
      boolean allowDisconnect,
      int[] statusOut,
      PsLinkCdcSession.Clock clock,
      Sleeper sleeper) {
    long deadline = clock.nowMs() + timeoutMs;
    int ioErrors = 0;
    byte[] buf = new byte[HID_STATUS_LEN];
    while (clock.nowMs() < deadline) {
      Arrays.fill(buf, (byte) 0xff);
      buf[0] = (byte) HID_REPORT_STATUS;
      int transferred =
          transport.controlTransfer(
              REQUEST_TYPE_GET_REPORT,
              HID_REQ_GET_REPORT,
              HID_REPORT_TYPE_FEATURE | HID_REPORT_STATUS,
              interfaceId,
              buf,
              buf.length,
              HID_TRANSFER_TIMEOUT_MS);
      if (transferred < HID_STATUS_LEN) {
        if (!transport.isConnected()) {
          return allowDisconnect;
        }
        ioErrors++;
        if (ioErrors > 10) {
          return false;
        }
        if (!sleepUninterrupted(sleeper, Math.max(100L, busySleepMs))) {
          return false;
        }
        continue;
      }
      ioErrors = 0;
      int status = buf[2] & 0xff;
      int detail = buf[3] & 0xff;
      if (status == HID_STATUS_BUSY) {
        if (!sleepUninterrupted(sleeper, busySleepMs)) {
          return false;
        }
        continue;
      }
      statusOut[0] = status;
      statusOut[1] = detail;
      return true;
    }
    return false;
  }

  private static boolean hidStreamBlob(
      HidControlTransport transport,
      int interfaceId,
      byte[] data,
      int baseCompletedUnits,
      int totalUnits,
      ProgressListener progressListener,
      PsLinkCdcSession.Clock clock,
      Sleeper sleeper) {
    int totalChunks = (data.length + HID_CHUNK_SIZE - 1) / HID_CHUNK_SIZE;
    int[] statusOut = new int[2];
    for (int seq = 0; seq < totalChunks; seq++) {
      int offset = seq * HID_CHUNK_SIZE;
      int chunkLen = Math.min(HID_CHUNK_SIZE, data.length - offset);
      byte[] report = buildHidWriteReport(data, offset, chunkLen, seq);

      boolean chunkOk = false;
      for (int attempt = 0; attempt <= HID_MAX_CHUNK_RETRIES; attempt++) {
        if (!hidSetFeature(transport, interfaceId, HID_REPORT_CMD, report)) {
          return false;
        }
        if (!hidPollStatus(
            transport,
            interfaceId,
            HID_WRITE_POLL_MS,
            HID_WRITE_TIMEOUT_MS,
            false,
            statusOut,
            clock,
            sleeper)) {
          return false;
        }
        if (statusOut[0] == HID_STATUS_OK) {
          chunkOk = true;
          break;
        }
        if (statusOut[0] == HID_STATUS_CRC_ERR && attempt < HID_MAX_CHUNK_RETRIES) {
          if (!sleepUninterrupted(sleeper, HID_CRC_RETRY_DELAY_MS)) {
            return false;
          }
          continue;
        }
        return false;
      }
      if (!chunkOk) {
        return false;
      }
      int completed = baseCompletedUnits + seq + 1;
      reportProgress(progressListener, (completed * 100) / totalUnits);
    }
    return true;
  }

  // --- CDC v2 helpers ---

  private static boolean cdcStreamFirmwarePages(
      CdcDfuConnection conn,
      byte[] image,
      int appendixLen,
      long[] availIo,
      ProgressListener progressListener) {
    int totalPages = (image.length + CDC_PAGE_SIZE - 1) / CDC_PAGE_SIZE;
    int offset = 0;
    int pageIndex = 0;
    long available = availIo[0];

    while (offset < image.length) {
      int pageLen = Math.min(CDC_PAGE_SIZE, image.length - offset);
      while (available < (long) offset + pageLen) {
        DfuNotification notif = cdcWaitForNotification(conn, CDC_PAGE_TIMEOUT_MS);
        if (notif == null || notif.status != 0x00) {
          cdcSendCancel(conn);
          return false;
        }
        if (notif.handle == GDP_HANDLE_DFU_XFER && notif.availableToWrite > 0L) {
          available = notif.availableToWrite;
        }
      }

      int inPage = 0;
      int pagePackets = 0;
      int creditBase = conn.creditsReceived;
      while (inPage < pageLen) {
        int chunkLen = Math.min(CDC_MAX_CHUNK, pageLen - inPage);
        // On 0x0205 firmware, the DFU parser checks in-page offset == appendixLen without checking
        // the phase; decrement by 1 so an intermediate chunk boundary never lands on appendixLen.
        if (inPage + chunkLen == appendixLen && inPage + chunkLen < pageLen && chunkLen > 1) {
          chunkLen--;
        }
        byte[] chunk = Arrays.copyOfRange(image, offset + inPage, offset + inPage + chunkLen);
        if (!cdcSendFrame(conn, PsLinkCdcCodec.buildGdpLocalWrite(GDP_HANDLE_DFU_DATA, chunk))) {
          return false;
        }
        inPage += chunkLen;
        pagePackets++;
      }
      offset += pageLen;
      pageIndex++;

      DfuNotification ackNotif = cdcWaitForNotification(conn, CDC_PAGE_TIMEOUT_MS);
      if (ackNotif == null || ackNotif.status != 0x00) {
        cdcSendCancel(conn);
        return false;
      }
      if (ackNotif.handle == GDP_HANDLE_DFU_XFER && ackNotif.availableToWrite > 0L) {
        available = ackNotif.availableToWrite;
      }
      if (!cdcWaitForCredits(conn, creditBase + pagePackets, CDC_CREDIT_TIMEOUT_MS)) {
        cdcSendCancel(conn);
        return false;
      }
      int percent = 5 + (pageIndex * 80) / Math.max(1, totalPages);
      reportProgress(progressListener, percent);
    }

    availIo[0] = available;
    return true;
  }

  private static boolean cdcSendFrame(CdcDfuConnection conn, byte[] rawFrame) {
    byte[] encoded = PsLinkCdcCodec.cobsEncode(rawFrame);
    if (encoded == null) {
      return false;
    }
    int written =
        conn.transport.write(encoded, 0, encoded.length, PsLinkCdcSession.WRITE_TIMEOUT_MS);
    if (written != encoded.length) {
      if (!conn.transport.isAttached()) {
        conn.disconnected = true;
      }
      return false;
    }
    return true;
  }

  private static void cdcSendCancel(CdcDfuConnection conn) {
    if (conn.disconnected) {
      return;
    }
    if (cdcSendFrame(
        conn, PsLinkCdcCodec.buildGdpLocalWrite(GDP_HANDLE_DFU_XFER, new byte[] {(byte) 0xff}))) {
      cdcDrain(conn, 300L, 50L);
    }
  }

  private static int cdcPollOnce(CdcDfuConnection conn, int timeoutMs) {
    int read = conn.transport.read(conn.rxScratch, conn.rxScratch.length, timeoutMs);
    if (read < 0) {
      if (!conn.transport.isAttached()) {
        conn.disconnected = true;
      }
      return read;
    }
    if (read == 0) {
      return 0;
    }
    conn.frameBuffer.append(conn.rxScratch, 0, read);
    int frameCount = 0;
    while (true) {
      byte[] frame = conn.frameBuffer.nextFrame();
      if (frame == null) {
        break;
      }
      cdcHandleFrame(conn, frame);
      frameCount++;
    }
    return frameCount;
  }

  private static void cdcHandleFrame(CdcDfuConnection conn, byte[] frame) {
    if (frame.length == 0) {
      return;
    }
    int header = frame[0] & 0xff;
    int msgType = header & PsLinkCdcCodec.MSG_TYPE_MASK;
    boolean isLong = (header & PsLinkCdcCodec.MSG_FLAG_LONG) != 0;

    if (isLong) {
      byte[] assembled = conn.longAssembler.feed(frame);
      if (assembled != null) {
        cdcHandleFrame(conn, assembled);
      }
      return;
    }

    if (msgType == PsLinkCdcCodec.HCI_TYPE_EVENT && frame.length >= 2) {
      cdcSendFrame(conn, PsLinkCdcCodec.buildHciEventAck(frame[1] & 0xff));
    } else if (msgType == PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK_CREDIT && frame.length >= 2) {
      conn.creditsReceived += frame[1] & 0xff;
    } else if (msgType == PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK) {
      cdcSendFrame(conn, PsLinkCdcCodec.buildHostCredits(1));
      cdcParseGdpNotifications(conn, frame);
    }
  }

  private static void cdcParseGdpNotifications(CdcDfuConnection conn, byte[] frame) {
    if (frame.length < 7 || (frame[3] & 0xff) != 0x23) {
      return;
    }
    int pos = 4;
    while (pos + 3 <= frame.length) {
      int handle = PsLinkCdcCodec.readU16Le(frame, pos);
      int payloadLen = frame[pos + 2] & 0xff;
      pos += 3;
      if (pos + payloadLen > frame.length) {
        break;
      }
      if ((handle == GDP_HANDLE_DFU_CTRL || handle == GDP_HANDLE_DFU_XFER) && payloadLen >= 2) {
        int stage = frame[pos] & 0xff;
        int status = frame[pos + 1] & 0xff;
        long available = 0L;
        if (payloadLen >= 10) {
          available = PsLinkCdcCodec.readU32Le(frame, pos + 6) & 0xffffffffL;
        }
        if (conn.notifications.size() >= CDC_NOTIF_QUEUE_CAP) {
          conn.notifications.removeFirst();
        }
        conn.notifications.addLast(new DfuNotification(handle, stage, status, available));
      }
      pos += payloadLen;
    }
  }

  private static void cdcDrain(CdcDfuConnection conn, long firstTimeoutMs, long idleTimeoutMs) {
    int timeout = (int) Math.min(Integer.MAX_VALUE, firstTimeoutMs);
    while (!conn.disconnected) {
      int rc = cdcPollOnce(conn, timeout);
      if (rc <= 0) {
        break;
      }
      timeout = (int) Math.min(Integer.MAX_VALUE, idleTimeoutMs);
    }
  }

  private static DfuNotification cdcWaitForNotification(CdcDfuConnection conn, long timeoutMs) {
    long deadline = conn.clock.nowMs() + timeoutMs;
    while (!conn.disconnected) {
      if (!conn.notifications.isEmpty()) {
        return conn.notifications.removeFirst();
      }
      long remaining = deadline - conn.clock.nowMs();
      if (remaining <= 0L) {
        return null;
      }
      int slice = (int) Math.min(CDC_READ_SLICE_MS, remaining);
      cdcPollOnce(conn, slice);
    }
    return conn.notifications.isEmpty() ? null : conn.notifications.removeFirst();
  }

  private static boolean cdcWaitForCredits(
      CdcDfuConnection conn, int targetCredits, long timeoutMs) {
    long deadline = conn.clock.nowMs() + timeoutMs;
    while (conn.creditsReceived < targetCredits && !conn.disconnected) {
      long remaining = deadline - conn.clock.nowMs();
      if (remaining <= 0L) {
        return false;
      }
      int slice = (int) Math.min(CDC_READ_SLICE_MS, remaining);
      cdcPollOnce(conn, slice);
    }
    return conn.creditsReceived >= targetCredits;
  }

  // --- Utilities ---

  private static byte[] readBoundedFile(File file, int maxBytes) {
    if (!file.isFile()) {
      return null;
    }
    long length = file.length();
    if (length <= 0L || length > maxBytes) {
      return null;
    }
    byte[] data = new byte[(int) length];
    try (FileInputStream stream = new FileInputStream(file)) {
      int offset = 0;
      while (offset < data.length) {
        int read = stream.read(data, offset, data.length - offset);
        if (read < 0) {
          break;
        }
        offset += read;
      }
      return offset == data.length ? data : null;
    } catch (IOException err) {
      return null;
    }
  }

  private static void reportProgress(ProgressListener listener, int percent) {
    if (listener != null) {
      int clamped = Math.max(0, Math.min(100, percent));
      listener.onProgress(clamped);
    }
  }

  private static boolean sleepUninterrupted(Sleeper sleeper, long millis) {
    try {
      sleeper.sleep(millis);
      return true;
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      return false;
    }
  }

  private static void writeU16Le(byte[] dest, int offset, int value) {
    PsLinkCdcCodec.writeU16Le(dest, offset, value);
  }

  private static void writeU32Le(byte[] dest, int offset, int value) {
    PsLinkCdcCodec.writeU32Le(dest, offset, value);
  }
}
