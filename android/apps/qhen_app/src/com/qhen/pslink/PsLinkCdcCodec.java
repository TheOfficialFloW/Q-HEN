package com.qhen.pslink;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * Wire codec, framing helpers, and protocol constants for PlayStation Link CDC v2.
 *
 * <p>All frames returned by the builders are unencoded (pre-COBS) byte arrays. Callers wrap them
 * with {@link #cobsEncode(byte[])} before writing to the CDC-Data bulk OUT endpoint, and decode
 * incoming bulk IN bytes through {@link CobsFrameBuffer}.
 */
final class PsLinkCdcCodec {
  // COBS framing bounds.
  static final int COBS_MAX_SIZE = 512;
  static final int INCOMING_BUFFER_SIZE = 512;
  // Cap buffered undecoded bytes so a peer omitting 0x00 delimiters cannot grow memory unboundedly.
  static final int MAX_PENDING_READ_BYTES = 4096;

  // Frame header byte [0] masks and message types (bits 7:4 = type, bit 3 = fragmented).
  static final int MSG_TYPE_MASK = 0xf0;
  static final int MSG_FLAG_LONG = 0x08;
  static final int HCI_TYPE_COMMAND = 0x00;
  static final int HCI_TYPE_EVENT = 0x10;
  static final int HCI_TYPE_DATA_BLOCK = 0x20;
  static final int HCI_TYPE_DATA_BLOCK_CREDIT = 0x30;

  // Long-message fragment header byte [1] bit 7 (1 = first fragment, 0 = continuation).
  static final int LONG_MSG_FIRST_FLAG = 0x80;
  static final int LONG_MSG_COUNT_MASK = 0x7f;

  // HCI command opcodes (host -> adapter, echoed in 0x00 responses).
  static final int HCI_CMD_RESET = 0x01;
  static final int HCI_CMD_SET_DISC_DATA = 0x02;
  static final int HCI_CMD_ENABLE_DISC = 0x03;
  static final int HCI_CMD_DISABLE_DISC = 0x04;
  static final int HCI_CMD_SET_CONNECT_DATA = 0x05;
  static final int HCI_CMD_CONNECT = 0x06;
  static final int HCI_CMD_DISCONNECT = 0x07;
  static final int HCI_CMD_RESCHEDULE_TRANSACTION = 0x10;
  static final int HCI_CMD_CONF_DATA_BUFFERS = 0x18;
  static final int HCI_CMD_SET_MAC = 0x1a;
  static final int HCI_CMD_SET_SUPPORTED_FEATURES = 0x1f;
  static final int HCI_CMD_ALLOW_SEARCH = 0x20;
  static final int HCI_CMD_DISALLOW_SEARCH = 0x21;

  // HCI event IDs (adapter -> host, ACKed with [0x10, eventId, 0x00]).
  static final int HCI_EVT_RESET_COMPLETE = 0x00;
  static final int HCI_EVT_DEVICE_DISCOVERED = 0x01;
  static final int HCI_EVT_CONNECT_REQ = 0x02;
  static final int HCI_EVT_DEVICE_CONNECTED = 0x03;
  static final int HCI_EVT_CONNECT_FAILED = 0x04;
  static final int HCI_EVT_CONNECT_REQ_EXPIRED = 0x05;
  static final int HCI_EVT_DEVICE_DISCONNECTED = 0x06;
  static final int HCI_EVT_TRANSACTION_RESCHEDULED = 0x08;
  static final int HCI_EVT_LEGACY_DEVICE_DISCOVERED = 0x09;
  static final int HCI_EVT_SYSTEM_ERRORS = 0x11;

  // GDP opcodes and destination routing flags.
  static final int GDP_OPC_MULTI_WRITE_CMD = 0x52;
  static final int GDP_REMOTE_DEST_FLAG = 0x60;
  static final int GDP_REMOTE_DEST_MASK = 0x1f;
  static final int DATA_BLOCK_BUFF_COUNT = 0x10;
  static final int SUPPORTED_FEATURES_DEFAULT = 0x80;
  static final int DISCOVERY_BACKOFF_MS = 256;

  // Local adapter GDP handles (0xf0xx).
  static final int HANDLE_PD_CMD_CONTROL = 0xf00a;
  static final int HANDLE_PD_LD_WRITE = 0xf00b;
  static final int HANDLE_GPIO_CMD_CONTROL = 0xf00c;
  static final int HANDLE_LEGACY_PD_CMD_CONTROL = 0xf00e;
  static final int HANDLE_LEGACY_PD_LD_WRITE = 0xf00f;

  // Remote/configuration GDP handles (0xfexx).
  static final int HANDLE_GET_DATA = 0xfe00;
  static final int HANDLE_DEVICE_INFO = 0xfe01;
  static final int HANDLE_DEVICE_NAME = 0xfe02;
  static final int HANDLE_PRODUCT_NAME = 0xfe03;
  static final int HANDLE_RESET_SETTINGS = 0xfe04;
  static final int HANDLE_NETWORK_LOCALE = 0xfe05;
  static final int HANDLE_BATTERY_STATUS = 0xfe10;
  static final int HANDLE_MUTE_FEATURES = 0xfe11;
  static final int HANDLE_AUDIO_BUTTON_EVENT = 0xfe12;
  static final int HANDLE_SPEAKER_VOLUME = 0xfe14;
  static final int HANDLE_EQ_CTRL = 0xfe18;
  static final int HANDLE_CTLR_DATA_IN_OUT = 0xfe1d;
  static final int HANDLE_SIDETONE_VOLUME = 0xfe21;
  static final int HANDLE_COUPLE_CLIENT_INFO = 0xfe22;
  static final int HANDLE_CONFIG_CMD_CONTROL = 0xfeff;

  // Host identity advertised in HCI 0x02, HCI 0x05, and GDP 0xfe01.
  static final int HOST_CATEGORY_STANDARD = 0x0000;
  static final int HOST_VENDOR_ID = 0x054c;
  static final int HOST_PRODUCT_ID_Q = 0x0001;
  static final int HOST_PROTOCOL_VERSION = 0x0200;
  static final int HOST_DISCOVERY_DATA_LEN = 31;
  static final int HOST_DEVICE_INFO_LEN = 16;

  // NVRAM pairing data (v2 and legacy v1) constants.
  static final int PD_ENTRY_SIZE = 16;
  static final int PD_MAX_CHUNK_SIZE = 40;
  static final int PD_EVT_START_TRANSFER = 0x00;
  static final int PD_EVT_WRITE_PD = 0x01;
  static final int PD_EVT_REQUEST_REPORT = 0x02;
  static final int PD_EVT_REPORT_NTF = 0x03;
  static final int PD_STATUS_OK = 0x00;
  static final int PD_STATUS_PROCESSING = 0x10;

  static final int LEGACY_PD_HEAD_SIZE = 4;
  static final int LEGACY_PD_PEER_INFO_SIZE = 28;
  static final int LEGACY_PD_PEER_INFO_COUNT = 8;
  static final int LEGACY_PD_TAIL_SIZE = 168;
  static final int LEGACY_PD_MAX_PAIRED_CLIENTS = 32;
  static final int LEGACY_PD_MIN_SIZE = LEGACY_PD_HEAD_SIZE + LEGACY_PD_TAIL_SIZE;
  static final int LEGACY_PD_WIPE_SIZE =
      LEGACY_PD_HEAD_SIZE
          + LEGACY_PD_PEER_INFO_COUNT * LEGACY_PD_PEER_INFO_SIZE
          + LEGACY_PD_TAIL_SIZE;

  // GPIO notification constants (handle 0xf00c).
  static final int GPIO_EVT_GPIO_NOTIFICATION = 0x02;
  static final int GPIO_BUTTON_DEFAULT = 24;
  static final int GPIO_LED_ARCHER_A = 23;
  static final int GPIO_LED_ARCHER_B = 26;
  static final int GPIO_ARCHER_B_ALT_PRESS_VALUE = 2;

  // Coupled group member positions.
  static final int COUPLED_POS_LEFT = 1;
  static final int COUPLED_POS_RIGHT = 2;
  static final int COUPLED_COMPOSITE_BASE = 16;

  // Discovery and name framing constants.
  static final int UUID_BYTES = 16;
  static final int DEVICE_NAME_CHUNK_SIZE = 40;
  static final int LEGACY_DISC_PAYLOAD_SIZE = 192;
  static final int LEGACY_FW_VERSION_THRESHOLD = 0x0200;
  private static final int DISC_HEADER_LEN = 13;
  private static final int DISC_MIN_PAYLOAD_LEN = 28;
  private static final int CONNECTED_EVT_CONN_DATA_OFFSET = 14;
  private static final int CONNECTED_EVT_RT_PREFIX_LEN = 29;
  private static final int CONNECTED_EVT_RT_OFFSET =
      CONNECTED_EVT_CONN_DATA_OFFSET + CONNECTED_EVT_RT_PREFIX_LEN;

  // RTConfig bit widths (MSB-first packing, no byte alignment between fields or streams).
  static final int RT_MAX_STREAMS = 16;
  private static final int RT_BITS_SEARCH_CHOICES = 3;
  private static final int RT_BITS_ACK_ALL_SUBTRANS = 1;
  private static final int RT_BITS_NUM_STREAMS = 5;
  private static final int RT_BITS_SOURCE = 4;
  private static final int RT_BITS_DESTINATION = 5;
  private static final int RT_BITS_NUM_SUBTRANS = 4;
  private static final int RT_BITS_MIN_NUM_BLOCKS = 6;
  private static final int RT_BITS_MAX_NUM_BLOCKS = 6;
  private static final int RT_BITS_LOSSLESS_AUDIO = 1;
  private static final int RT_BITS_HOST_STREAM_ID = 5;
  private static final int RT_BITS_NUM_CHANNELS = 4;
  private static final int RT_BITS_AUDIO_RATE = 4;
  private static final int RT_BITS_SAMPLE_SIZE = 6;
  private static final int RT_BITS_NUM_RETRANSMITS = 4;
  private static final int RT_BITS_MONO_CHAN_ALLOC = 2;
  private static final int RT_BITS_PAIR_STREAM_ID = 5;
  private static final int RT_HEADER_BITS =
      RT_BITS_SEARCH_CHOICES + RT_BITS_ACK_ALL_SUBTRANS + RT_BITS_NUM_STREAMS;
  private static final int RT_STREAM_BASE_BITS =
      RT_BITS_SOURCE
          + RT_BITS_DESTINATION
          + RT_BITS_NUM_SUBTRANS
          + RT_BITS_MIN_NUM_BLOCKS
          + RT_BITS_MAX_NUM_BLOCKS
          + RT_BITS_LOSSLESS_AUDIO;
  private static final int RT_LOSSLESS_BITS =
      RT_BITS_HOST_STREAM_ID
          + RT_BITS_NUM_CHANNELS
          + RT_BITS_AUDIO_RATE
          + RT_BITS_SAMPLE_SIZE
          + RT_BITS_NUM_RETRANSMITS
          + RT_BITS_MONO_CHAN_ALLOC
          + RT_BITS_PAIR_STREAM_ID;

  // Supported PlayStation Link (vendorId, productId) pairs, including licensed third-party (OLP)
  // accessories. Note 0x054c:0x0ed0 is shared by both Nomad and Galileo charging cases.
  private static final int[][] SUPPORTED_PRODUCTS = {
    {0x054c, 0x0ecc}, // Archer A adapter
    {0x054c, 0x0fa3}, // Archer B adapter
    {0x054c, 0x0ece}, // PULSE Elite (Voyager)
    {0x054c, 0x0ecf}, // PULSE Explore (Nomad)
    {0x054c, 0x0ed0}, // Charging case (Nomad / Galileo)
    {0x054c, 0x0fa5}, // PULSE Elevate L (Antares L)
    {0x054c, 0x0fa6}, // PULSE Elevate R (Antares R)
    {0x054c, 0x101b}, // Vger
    {0x054c, 0x101c}, // Vger Pro
    {0x054c, 0x101d}, // Galileo
    {0x10f5, 0x22a2}, // OLP Atlas Air White
    {0x10f5, 0x22a3}, // OLP Atlas Air Black
    {0x3285, 0x0abe}, // OLP Beskar
    {0x3329, 0x2510}, // OLP Euclid Case
    {0x3329, 0x2511}, // OLP Euclid
    {0x0ecb, 0x2197}, // OLP Quantum 640
    {0x1532, 0x1042}, // OLP Manta T2
    {0x1532, 0x1045}, // OLP Manta T3
  };

  private PsLinkCdcCodec() {}

  /** Single 16-byte v2 NVRAM pairing record. */
  static final class PairingEntry {
    final int macAddress;
    final int pairingId;
    final int deviceCategory;

    PairingEntry(int macAddress, int pairingId, int deviceCategory) {
      this.macAddress = macAddress;
      this.pairingId = pairingId;
      this.deviceCategory = deviceCategory & 0xffff;
    }

    @Override
    public boolean equals(Object other) {
      if (this == other) {
        return true;
      }
      if (!(other instanceof PairingEntry)) {
        return false;
      }
      PairingEntry that = (PairingEntry) other;
      return macAddress == that.macAddress
          && pairingId == that.pairingId
          && deviceCategory == that.deviceCategory;
    }

    @Override
    public int hashCode() {
      return Objects.hash(macAddress, pairingId, deviceCategory);
    }
  }

  /** Parsed v2 (0x01) or legacy v1 (0x09) discovery advertisement. */
  static final class DiscoveryInfo {
    final int macAddress;
    final int coupledGroupAddress;
    final int coupledGroupPosition;
    final byte[] uuidBe;
    final int productId;
    final int vendorId;
    final int fwVersion;
    final int deviceCategory;
    final int hwVersion;
    final int pslProtocolVer;
    final boolean pairingEnabled;
    final int lastConnectedMac;
    final String deviceName;
    final String productName;

    DiscoveryInfo(
        int macAddress,
        int coupledGroupAddress,
        int coupledGroupPosition,
        byte[] uuidBe,
        int productId,
        int vendorId,
        int fwVersion,
        int deviceCategory,
        int hwVersion,
        int pslProtocolVer,
        boolean pairingEnabled,
        int lastConnectedMac,
        String deviceName,
        String productName) {
      this.macAddress = macAddress;
      this.coupledGroupAddress = coupledGroupAddress;
      this.coupledGroupPosition = coupledGroupPosition & 0x0f;
      this.uuidBe = uuidBe;
      this.productId = productId & 0xffff;
      this.vendorId = vendorId & 0xffff;
      this.fwVersion = fwVersion & 0xffff;
      this.deviceCategory = deviceCategory & 0xffff;
      this.hwVersion = hwVersion & 0xffff;
      this.pslProtocolVer = pslProtocolVer & 0xffff;
      this.pairingEnabled = pairingEnabled;
      this.lastConnectedMac = lastConnectedMac;
      this.deviceName = deviceName != null ? deviceName : "";
      this.productName = productName != null ? productName : "";
    }
  }

  /** Optional 30-bit lossless audio descriptor attached to an RTConfig stream. */
  static final class LosslessCaps {
    final int hostStreamId;
    final int numChannels;
    final int audioRate;
    final int sampleSize;
    final int numRetransmits;
    final int monoChannelAllocation;
    final int pairStreamId;

    LosslessCaps(
        int hostStreamId,
        int numChannels,
        int audioRate,
        int sampleSize,
        int numRetransmits,
        int monoChannelAllocation,
        int pairStreamId) {
      this.hostStreamId = hostStreamId & 0x1f;
      this.numChannels = numChannels & 0x0f;
      this.audioRate = audioRate & 0x0f;
      this.sampleSize = sampleSize & 0x3f;
      this.numRetransmits = numRetransmits & 0x0f;
      this.monoChannelAllocation = monoChannelAllocation & 0x03;
      this.pairStreamId = pairStreamId & 0x1f;
    }
  }

  /** Single scheduled stream inside an HCI 0x10 RTConfig payload. */
  static final class RtStream {
    final int source;
    final int destination;
    final int numSubtransactions;
    final int minNumBlocks;
    final int maxNumBlocks;
    final int losslessAudio;
    final LosslessCaps losslessCaps;

    RtStream(
        int source,
        int destination,
        int numSubtransactions,
        int minNumBlocks,
        int maxNumBlocks,
        int losslessAudio,
        LosslessCaps losslessCaps) {
      this.source = source & 0x0f;
      this.destination = destination & 0x1f;
      this.numSubtransactions = numSubtransactions & 0x0f;
      this.minNumBlocks = minNumBlocks & 0x3f;
      this.maxNumBlocks = maxNumBlocks & 0x3f;
      // Never emit losslessAudio=1 without a 30-bit extension to keep the bitstream aligned.
      this.losslessAudio = (losslessAudio != 0 && losslessCaps != null) ? 1 : 0;
      this.losslessCaps = this.losslessAudio != 0 ? losslessCaps : null;
    }
  }

  /** Bit-packed stream schedule carried in HCI_EVT 0x03 and HCI_CMD 0x10. */
  static final class RtConfig {
    final int searchChoices;
    final int ackAllSubtransactions;
    final List<RtStream> streams;

    RtConfig(int searchChoices, int ackAllSubtransactions, List<RtStream> streams) {
      this.searchChoices = searchChoices & 0x07;
      this.ackAllSubtransactions = ackAllSubtransactions & 0x01;
      int count = Math.min(streams.size(), RT_MAX_STREAMS);
      this.streams = Collections.unmodifiableList(new ArrayList<>(streams.subList(0, count)));
    }
  }

  /**
   * Bounded incremental accumulator that splits incoming bulk IN bytes on 0x00 COBS delimiters.
   *
   * <p>Not thread-safe; owned exclusively by the single CDC I/O thread.
   */
  static final class CobsFrameBuffer {
    private byte[] buffer = new byte[INCOMING_BUFFER_SIZE];
    private int length;
    private boolean discardingUntilZero;

    void clear() {
      length = 0;
      discardingUntilZero = false;
    }

    /** Appends raw bytes read from the bulk IN endpoint, dropping oversized unterminated frames. */
    void append(byte[] data, int offset, int count) {
      if (data == null || count <= 0) {
        return;
      }
      int cursor = offset;
      int remaining = count;
      if (discardingUntilZero) {
        int zeroPos = indexOfZero(data, cursor, remaining);
        if (zeroPos < 0) {
          return;
        }
        int skip = zeroPos - cursor + 1;
        cursor += skip;
        remaining -= skip;
        discardingUntilZero = false;
        if (remaining <= 0) {
          return;
        }
      }
      if (length + remaining > MAX_PENDING_READ_BYTES) {
        // Retain only bytes after the last delimiter if one arrived in this chunk; otherwise drop
        // the unterminated run until the next 0x00 resynchronizes framing.
        int lastZero = lastIndexOfZero(data, cursor, remaining);
        length = 0;
        if (lastZero < 0) {
          discardingUntilZero = true;
          return;
        }
        int tailStart = lastZero + 1;
        int tailLen = cursor + remaining - tailStart;
        if (tailLen <= 0 || tailLen > MAX_PENDING_READ_BYTES) {
          discardingUntilZero = tailLen > MAX_PENDING_READ_BYTES;
          return;
        }
        ensureCapacity(tailLen);
        System.arraycopy(data, tailStart, buffer, 0, tailLen);
        length = tailLen;
        return;
      }
      ensureCapacity(length + remaining);
      System.arraycopy(data, cursor, buffer, length, remaining);
      length += remaining;
    }

    /**
     * Extracts and decodes the next valid non-empty COBS frame, skipping leading 0x00 delimiters
     * and discarding malformed or empty frames iteratively. Returns null when no complete frame is
     * buffered yet.
     */
    byte[] nextFrame() {
      while (length > 0) {
        int start = 0;
        while (start < length && buffer[start] == 0) {
          start++;
        }
        if (start > 0) {
          consume(start);
          if (length == 0) {
            return null;
          }
        }
        int zeroIndex = indexOfZero(buffer, 0, length);
        if (zeroIndex < 0) {
          return null;
        }
        byte[] decoded = cobsDecode(buffer, 0, zeroIndex);
        consume(zeroIndex + 1);
        if (decoded != null && decoded.length > 0) {
          return decoded;
        }
      }
      return null;
    }

    private void consume(int count) {
      int remaining = length - count;
      if (remaining > 0) {
        System.arraycopy(buffer, count, buffer, 0, remaining);
      }
      length = remaining;
    }

    private void ensureCapacity(int needed) {
      if (needed <= buffer.length) {
        return;
      }
      int nextCap = Math.min(MAX_PENDING_READ_BYTES, Math.max(needed, buffer.length * 2));
      buffer = Arrays.copyOf(buffer, nextCap);
    }

    private static int indexOfZero(byte[] data, int offset, int count) {
      int end = offset + count;
      for (int idx = offset; idx < end; idx++) {
        if (data[idx] == 0) {
          return idx;
        }
      }
      return -1;
    }

    private static int lastIndexOfZero(byte[] data, int offset, int count) {
      for (int idx = offset + count - 1; idx >= offset; idx--) {
        if (data[idx] == 0) {
          return idx;
        }
      }
      return -1;
    }
  }

  /**
   * Encodes data with canonical COBS (no leading 0x00, single trailing 0x00 delimiter). Returns
   * null when data is null, empty, or exceeds COBS_MAX_SIZE.
   */
  static byte[] cobsEncode(byte[] data) {
    if (data == null || data.length == 0 || data.length > COBS_MAX_SIZE) {
      return null;
    }
    // Every 254-byte non-zero run inserts one overhead byte, plus the initial code byte and the
    // trailing 0x00 frame delimiter.
    byte[] out = new byte[data.length + (data.length / 254) + 2];
    int codeIndex = 0;
    int writeIndex = 1;
    int code = 1;
    boolean hasOpenBlock = true;
    for (int readIndex = 0; readIndex < data.length; readIndex++) {
      byte value = data[readIndex];
      if (value == 0) {
        out[codeIndex] = (byte) code;
        codeIndex = writeIndex++;
        code = 1;
        hasOpenBlock = true;
        continue;
      }
      out[writeIndex++] = value;
      code++;
      if (code == 0xff) {
        out[codeIndex] = (byte) 0xff;
        code = 1;
        if (readIndex + 1 < data.length) {
          codeIndex = writeIndex++;
          hasOpenBlock = true;
        } else {
          hasOpenBlock = false;
        }
      }
    }
    if (hasOpenBlock) {
      out[codeIndex] = (byte) code;
    }
    out[writeIndex++] = 0;
    return Arrays.copyOf(out, writeIndex);
  }

  /**
   * Decodes a single COBS frame slice without its trailing 0x00 delimiter. Returns null on empty,
   * truncated, or malformed input containing embedded 0x00 bytes.
   */
  static byte[] cobsDecode(byte[] encoded, int offset, int length) {
    if (encoded == null || offset < 0 || length <= 0 || offset + length > encoded.length) {
      return null;
    }
    int end = offset + length;
    byte[] out = new byte[length];
    int readIndex = offset;
    int writeIndex = 0;
    while (readIndex < end) {
      int code = encoded[readIndex++] & 0xff;
      if (code == 0) {
        return null;
      }
      int copyLen = code - 1;
      if (readIndex + copyLen > end) {
        return null;
      }
      for (int idx = 0; idx < copyLen; idx++) {
        byte value = encoded[readIndex++];
        if (value == 0) {
          return null;
        }
        out[writeIndex++] = value;
      }
      if (code < 0xff && readIndex < end) {
        out[writeIndex++] = 0;
      }
    }
    return Arrays.copyOf(out, writeIndex);
  }

  /** Returns true when the (vendorId, productId) pair is a supported PS Link product. */
  static boolean isProductSupported(int vendorId, int productId) {
    int maskedVid = vendorId & 0xffff;
    int maskedPid = productId & 0xffff;
    for (int[] pair : SUPPORTED_PRODUCTS) {
      if (pair[0] == maskedVid && pair[1] == maskedPid) {
        return true;
      }
    }
    return false;
  }

  /**
   * Parses a 36-character RFC 4122 (8-4-4-4-12) UUID string into 16 big-endian bytes, or returns
   * null when malformed.
   */
  static byte[] parseUuidBe128(String text) {
    if (text == null) {
      return null;
    }
    String trimmed = text.trim();
    if (trimmed.length() != 36) {
      return null;
    }
    if (trimmed.charAt(8) != '-'
        || trimmed.charAt(13) != '-'
        || trimmed.charAt(18) != '-'
        || trimmed.charAt(23) != '-') {
      return null;
    }
    byte[] out = new byte[UUID_BYTES];
    int outIndex = 0;
    int charIndex = 0;
    while (charIndex < 36) {
      if (charIndex == 8 || charIndex == 13 || charIndex == 18 || charIndex == 23) {
        charIndex++;
        continue;
      }
      int high = Character.digit(trimmed.charAt(charIndex), 16);
      int low = Character.digit(trimmed.charAt(charIndex + 1), 16);
      if (high < 0 || low < 0) {
        return null;
      }
      out[outIndex++] = (byte) ((high << 4) | low);
      charIndex += 2;
    }
    return outIndex == UUID_BYTES ? out : null;
  }

  /** Returns a reversed 16-byte copy converting between BE128 and LE128 UUID wire order. */
  static byte[] reverseUuid(byte[] source, int offset) {
    byte[] out = new byte[UUID_BYTES];
    for (int idx = 0; idx < UUID_BYTES; idx++) {
      out[idx] = source[offset + UUID_BYTES - 1 - idx];
    }
    return out;
  }

  static boolean isAllZero(byte[] data) {
    if (data == null) {
      return true;
    }
    for (byte value : data) {
      if (value != 0) {
        return false;
      }
    }
    return true;
  }

  /**
   * Derives the 32-bit adapter MAC address as LE32(hostUuidBe[4..7]), matching the LE32
   * lastConnectedMac field advertised in HCI_EVT 0x01.
   */
  static int deriveAdapterMac(byte[] hostUuidBe) {
    return readU32Le(hostUuidBe, 4);
  }

  static int adapterLedGpioId(int adapterProductId) {
    int maskedPid = adapterProductId & 0xffff;
    if (maskedPid == PsLinkReports.PID_ADAPTER_ARCHER_A) {
      return GPIO_LED_ARCHER_A;
    }
    if (maskedPid == PsLinkReports.PID_ADAPTER_ARCHER_B) {
      return GPIO_LED_ARCHER_B;
    }
    throw new IllegalArgumentException(
        "Unsupported PS Link adapter PID: 0x" + Integer.toHexString(maskedPid));
  }

  static boolean isPairingButtonPress(int adapterProductId, int ledGpioId, int gpioId, int value) {
    if (value == 0) {
      return false;
    }
    if (gpioId == GPIO_BUTTON_DEFAULT) {
      return true;
    }
    // Archer B (0x0fa3) also reports pairing-button press on GPIO 26 specifically with value 2.
    return (adapterProductId & 0xffff) == PsLinkReports.PID_ADAPTER_ARCHER_B
        && gpioId == ledGpioId
        && value == GPIO_ARCHER_B_ALT_PRESS_VALUE;
  }

  static boolean isPairingButtonRelease(
      int adapterProductId, int ledGpioId, int gpioId, int value) {
    if (value != 0) {
      return false;
    }
    if (gpioId == GPIO_BUTTON_DEFAULT) {
      return true;
    }
    return (adapterProductId & 0xffff) == PsLinkReports.PID_ADAPTER_ARCHER_B && gpioId == ledGpioId;
  }

  // --- HCI & GDP frame builders ---

  static byte[] buildHciCommand(int opcode, byte[] payload) {
    int payloadLen = payload != null ? payload.length : 0;
    byte[] frame = new byte[2 + payloadLen];
    frame[0] = (byte) HCI_TYPE_COMMAND;
    frame[1] = (byte) (opcode & 0xff);
    if (payloadLen > 0) {
      System.arraycopy(payload, 0, frame, 2, payloadLen);
    }
    return frame;
  }

  static byte[] buildHciEventAck(int eventId) {
    return new byte[] {(byte) HCI_TYPE_EVENT, (byte) (eventId & 0xff), 0x00};
  }

  static byte[] buildHostCredits(int count) {
    return new byte[] {(byte) HCI_TYPE_DATA_BLOCK_CREDIT, (byte) (count & 0xff)};
  }

  static byte[] buildGdpLocalWrite(int handle, byte[] payload) {
    return buildGdpWrite(0x00, handle, payload);
  }

  static byte[] buildGdpRemoteWrite(int remoteDevId, int handle, byte[] payload) {
    int dest = GDP_REMOTE_DEST_FLAG | (remoteDevId & GDP_REMOTE_DEST_MASK);
    return buildGdpWrite(dest, handle, payload);
  }

  private static byte[] buildGdpWrite(int destByte, int handle, byte[] payload) {
    int payloadLen = payload != null ? payload.length : 0;
    if (payloadLen > 0xff) {
      throw new IllegalArgumentException("GDP TLV payload exceeds 255 bytes: " + payloadLen);
    }
    // TX data block header is 4 bytes [0x20, dest, 0, 0], opcode 0x52, LE16 handle, u8 length.
    byte[] frame = new byte[8 + payloadLen];
    frame[0] = (byte) HCI_TYPE_DATA_BLOCK;
    frame[1] = (byte) (destByte & 0xff);
    frame[4] = (byte) GDP_OPC_MULTI_WRITE_CMD;
    writeU16Le(frame, 5, handle);
    frame[7] = (byte) payloadLen;
    if (payloadLen > 0) {
      System.arraycopy(payload, 0, frame, 8, payloadLen);
    }
    return frame;
  }

  /** Builds the 3-byte HANDLE_GET_DATA (0xfe00) payload requesting targetHandle. */
  static byte[] buildGetDataPayload(int targetHandle) {
    return buildGetDataPayload(targetHandle, null);
  }

  /** Builds a HANDLE_GET_DATA (0xfe00) inner TLV requesting targetHandle with optional params. */
  static byte[] buildGetDataPayload(int targetHandle, byte[] params) {
    int paramLen = params != null ? params.length : 0;
    if (paramLen > 0xff) {
      throw new IllegalArgumentException("GET_DATA params exceed 255 bytes: " + paramLen);
    }
    byte[] payload = new byte[3 + paramLen];
    writeU16Le(payload, 0, targetHandle);
    payload[2] = (byte) paramLen;
    if (paramLen > 0) {
      System.arraycopy(params, 0, payload, 3, paramLen);
    }
    return payload;
  }

  /**
   * Builds HCI 0x1a SET_MAC: BE32(adapterMac), which equals [uuid[7], uuid[6], uuid[5], uuid[4]].
   */
  static byte[] buildSetMacCommand(int adapterMac) {
    byte[] payload = new byte[4];
    writeU32Be(payload, 0, adapterMac);
    return buildHciCommand(HCI_CMD_SET_MAC, payload);
  }

  /**
   * Builds HCI 0x02 SET_DISC_DATA carrying BE16(31) followed by the 31-byte host discovery block.
   */
  static byte[] buildSetDiscoveryDataCommand(
      byte[] hostUuidBe, int sessionId, boolean pairingEnabled) {
    byte[] payload = new byte[2 + HOST_DISCOVERY_DATA_LEN];
    writeU16Be(payload, 0, HOST_DISCOVERY_DATA_LEN);
    writeHostDiscoveryData(payload, 2, hostUuidBe, sessionId, pairingEnabled);
    return buildHciCommand(HCI_CMD_SET_DISC_DATA, payload);
  }

  /**
   * Builds HCI 0x05 SET_CONNECT_DATA carrying BE16(35), LE32(pairingId), and the 31-byte host
   * discovery block.
   */
  static byte[] buildSetConnectionDataCommand(
      byte[] hostUuidBe, int sessionId, boolean pairingEnabled, int pairingId) {
    int bodyLen = 4 + HOST_DISCOVERY_DATA_LEN;
    byte[] payload = new byte[2 + bodyLen];
    writeU16Be(payload, 0, bodyLen);
    writeU32Le(payload, 2, pairingId);
    writeHostDiscoveryData(payload, 6, hostUuidBe, sessionId, pairingEnabled);
    return buildHciCommand(HCI_CMD_SET_CONNECT_DATA, payload);
  }

  private static void writeHostDiscoveryData(
      byte[] dest, int offset, byte[] hostUuidBe, int sessionId, boolean pairingEnabled) {
    byte[] uuidLe = reverseUuid(hostUuidBe, 0);
    System.arraycopy(uuidLe, 0, dest, offset, UUID_BYTES);
    writeU32Le(dest, offset + 16, sessionId);
    writeU16Le(dest, offset + 20, HOST_CATEGORY_STANDARD);
    writeU16Le(dest, offset + 22, HOST_VENDOR_ID);
    writeU16Le(dest, offset + 24, HOST_PRODUCT_ID_Q);
    writeU16Le(dest, offset + 26, 0x0000); // Reserved / HW version.
    writeU16Le(dest, offset + 28, HOST_PROTOCOL_VERSION);
    dest[offset + 30] = (byte) (pairingEnabled ? 0x01 : 0x00);
  }

  /** Builds HCI 0x03 ENABLE_DISC with BE16(backoffMs). */
  static byte[] buildEnableDiscoveryCommand(int backoffMs) {
    byte[] payload = new byte[2];
    writeU16Be(payload, 0, backoffMs);
    return buildHciCommand(HCI_CMD_ENABLE_DISC, payload);
  }

  /** Builds HCI 0x06 CONNECT with BE32(macAddress) and accept flag (0 = initiate, 1 = accept). */
  static byte[] buildConnectCommand(int macAddress, boolean acceptIncoming) {
    byte[] payload = new byte[5];
    writeU32Be(payload, 0, macAddress);
    payload[4] = (byte) (acceptIncoming ? 0x01 : 0x00);
    return buildHciCommand(HCI_CMD_CONNECT, payload);
  }

  /** Builds HCI 0x07 DISCONNECT with the 5-bit compositeId packed into bits 7:3. */
  static byte[] buildDisconnectCommand(int compositeId) {
    return buildHciCommand(HCI_CMD_DISCONNECT, new byte[] {(byte) ((compositeId & 0x1f) << 3)});
  }

  /** Builds the 16-byte host device-info payload written to remote GDP handle 0xfe01. */
  static byte[] buildHostDeviceInfoPayload(int pairingId) {
    byte[] payload = new byte[HOST_DEVICE_INFO_LEN];
    writeU32Le(payload, 0, pairingId);
    writeU16Le(payload, 4, HOST_VENDOR_ID);
    writeU16Le(payload, 6, HOST_PRODUCT_ID_Q);
    writeU16Le(payload, 8, HOST_PROTOCOL_VERSION);
    // Bytes [10..13] stay zero (reserved / category / HW).
    writeU16Le(payload, 14, HOST_PROTOCOL_VERSION);
    return payload;
  }

  static byte[] buildPdControlPayload(int command, int totalLength) {
    byte[] payload = new byte[3];
    payload[0] = (byte) (command & 0xff);
    writeU16Le(payload, 1, totalLength);
    return payload;
  }

  /**
   * Splits data into countdown-prefixed chunks of at most maxChunkSize payload bytes, with byte 0
   * counting down from numChunks - 1 to 0. Empty data produces a single [0x00] commit chunk.
   */
  static List<byte[]> chunkWithCountdown(byte[] data, int maxChunkSize) {
    if (data == null || data.length == 0) {
      return Collections.singletonList(new byte[] {0x00});
    }
    int numChunks = (data.length + maxChunkSize - 1) / maxChunkSize;
    List<byte[]> chunks = new ArrayList<>(numChunks);
    for (int idx = 0; idx < numChunks; idx++) {
      int start = idx * maxChunkSize;
      int chunkLen = Math.min(maxChunkSize, data.length - start);
      byte[] chunk = new byte[1 + chunkLen];
      chunk[0] = (byte) ((numChunks - 1 - idx) & 0xff);
      System.arraycopy(data, start, chunk, 1, chunkLen);
      chunks.add(chunk);
    }
    return chunks;
  }

  // --- NVRAM pairing data (v2 & legacy v1) ---

  /** Parses flat 16-byte v2 pairing records, skipping 0x00000000 and 0xffffffff sentinel MACs. */
  static List<PairingEntry> parsePairingData(byte[] buffer) {
    if (buffer == null || buffer.length < PD_ENTRY_SIZE) {
      return new ArrayList<>();
    }
    List<PairingEntry> entries = new ArrayList<>(buffer.length / PD_ENTRY_SIZE);
    for (int offset = 0; offset + PD_ENTRY_SIZE <= buffer.length; offset += PD_ENTRY_SIZE) {
      int mac = readU32Le(buffer, offset);
      if (mac == 0 || mac == -1) {
        continue;
      }
      int pairingId = readU32Le(buffer, offset + 4);
      int category = readU16Le(buffer, offset + 8);
      entries.add(new PairingEntry(mac, pairingId, category));
    }
    return entries;
  }

  /** Serializes v2 pairing records into flat 16-byte entries with bytes [10..15] zeroed. */
  static byte[] encodePairingData(List<PairingEntry> entries, boolean keepZeroPairingId) {
    if (entries == null || entries.isEmpty()) {
      return new byte[0];
    }
    int kept = 0;
    for (PairingEntry entry : entries) {
      if (entry.macAddress == 0 || entry.macAddress == -1) {
        continue;
      }
      if (!keepZeroPairingId && entry.pairingId == 0) {
        continue;
      }
      kept++;
    }
    byte[] out = new byte[kept * PD_ENTRY_SIZE];
    int offset = 0;
    for (PairingEntry entry : entries) {
      if (entry.macAddress == 0 || entry.macAddress == -1) {
        continue;
      }
      if (!keepZeroPairingId && entry.pairingId == 0) {
        continue;
      }
      writeU32Le(out, offset, entry.macAddress);
      writeU32Le(out, offset + 4, entry.pairingId);
      writeU16Le(out, offset + 8, entry.deviceCategory);
      offset += PD_ENTRY_SIZE;
    }
    return out;
  }

  /**
   * Parses active paired MAC addresses from a legacy v1 pairing-data buffer, or returns null when
   * the buffer is shorter than LEGACY_PD_MIN_SIZE (172 bytes).
   */
  static List<Integer> parseLegacyPairingData(byte[] buffer) {
    if (buffer == null || buffer.length < LEGACY_PD_MIN_SIZE) {
      return null;
    }
    int len = buffer.length;
    int count = Math.min(buffer[len - 8] & 0xff, LEGACY_PD_MAX_PAIRED_CLIENTS);
    int tableOffset = len - LEGACY_PD_TAIL_SIZE;
    List<Integer> macs = new ArrayList<>(count);
    for (int idx = 0; idx < count; idx++) {
      int mac = readU32Le(buffer, tableOffset + idx * 4);
      if (mac != 0 && mac != -1) {
        macs.add(Integer.valueOf(mac));
      }
    }
    return macs;
  }

  /** Builds the 396-byte legacy v1 pairing-data wipe image (all zero except LE16(1) at len - 2). */
  static byte[] buildLegacyPairingWipeBuffer() {
    byte[] out = new byte[LEGACY_PD_WIPE_SIZE];
    writeU16Le(out, LEGACY_PD_WIPE_SIZE - 2, 0x0001);
    return out;
  }

  // --- Discovery & connected-event parsing ---

  /** Returns true when a packed 16-bit (major << 8 | minor) firmware version predates 2.00. */
  static boolean isLegacyFirmware(int fwVersion) {
    return (fwVersion & 0xffff) < LEGACY_FW_VERSION_THRESHOLD;
  }

  /** Returns true when a device's major/minor firmware version predates CDC v2 (2.00). */
  static boolean isLegacyFirmware(int firmwareMajor, int firmwareMinor) {
    return isLegacyFirmware(((firmwareMajor & 0xff) << 8) | (firmwareMinor & 0xff));
  }

  /** Parses HCI_EVT_DEVICE_DISCOVERED (0x01). Returns null if truncated or unsupported VID:PID. */
  static DiscoveryInfo parseDiscoveryEvent(byte[] frame) {
    if (frame == null || frame.length < DISC_HEADER_LEN) {
      return null;
    }
    int mac = readU32Be(frame, 2);
    int groupAddr = readU32Be(frame, 6);
    int groupPos = (frame[10] & 0xff) >>> 4;
    int declaredLen = readU16Be(frame, 11);
    int payloadLen = Math.min(declaredLen, frame.length - DISC_HEADER_LEN);
    if (payloadLen < DISC_MIN_PAYLOAD_LEN) {
      return null;
    }
    int end = DISC_HEADER_LEN + payloadLen;

    byte[] uuidBe = reverseUuid(frame, 13);
    int productId = readU16Le(frame, 29);
    int vendorId = readU16Le(frame, 31);
    if (!isProductSupported(vendorId, productId)) {
      return null;
    }
    int fwVersion = readU16Le(frame, 33);
    int category = readU16Le(frame, 35);
    int hwVersion = readU16Le(frame, 37);
    int protocolVer = readU16Le(frame, 39);

    boolean pairingEnabled = 41 < end && (frame[41] & 0x01) != 0;
    int lastConnectedMac = 0;
    String deviceName = "";
    if (46 <= end) {
      lastConnectedMac = readU32Le(frame, 42);
      int nameEnd = Math.min(end, 46 + PsLinkReports.MAX_NAME_BYTES);
      deviceName = decodeNulTerminatedUtf8(frame, 46, nameEnd);
    }
    return new DiscoveryInfo(
        mac,
        groupAddr,
        groupPos,
        uuidBe,
        productId,
        vendorId,
        fwVersion,
        category,
        hwVersion,
        protocolVer,
        pairingEnabled,
        lastConnectedMac,
        deviceName,
        "");
  }

  /**
   * Parses HCI_EVT_LEGACY_DEVICE_DISCOVERED (0x09). Returns null if truncated or unsupported
   * VID:PID.
   */
  static DiscoveryInfo parseLegacyDiscoveryEvent(byte[] frame) {
    if (frame == null || frame.length < 12) {
      return null;
    }
    int mac = readU32Be(frame, 2);
    int groupAddr = readU32Be(frame, 6);
    int posByte = frame[10] & 0xff;
    int groupPos = posByte >>> 4;
    int payloadOffset;
    int declaredLen;
    if (posByte == 0) {
      declaredLen = readU16Be(frame, 10);
      payloadOffset = 12;
    } else {
      // Coupled legacy advertisements carry a position byte at [10] and BE16 length at [11..12].
      if (frame.length < 13) {
        return null;
      }
      declaredLen = readU16Be(frame, 11);
      payloadOffset = 13;
    }
    int payloadLen = Math.min(declaredLen, frame.length - payloadOffset);
    if (payloadLen < LEGACY_DISC_PAYLOAD_SIZE) {
      return null;
    }

    // Embedded v1 DeviceInformationReport sits at payload[1..64], followed by two 1+62 name blocks.
    int infoOffset = payloadOffset + 1;
    byte[] uuidBe = reverseUuid(frame, infoOffset + 1);
    int protocolVer = readU16Le(frame, infoOffset + 17);
    int productId = readU16Le(frame, infoOffset + 21);
    int vendorId = readU16Le(frame, infoOffset + 23);
    if (!isProductSupported(vendorId, productId)) {
      return null;
    }
    int fwVersion = readU16Le(frame, infoOffset + 25);
    int hwVersion = readU16Le(frame, infoOffset + 27);
    int category = readU16Le(frame, infoOffset + 29);

    int nameStart = payloadOffset + 66;
    String deviceName =
        decodeNulTerminatedUtf8(frame, nameStart, nameStart + PsLinkReports.MAX_NAME_BYTES);
    int productStart = payloadOffset + 129;
    String productName =
        decodeNulTerminatedUtf8(frame, productStart, productStart + PsLinkReports.MAX_NAME_BYTES);

    return new DiscoveryInfo(
        mac,
        groupAddr,
        groupPos,
        uuidBe,
        productId,
        vendorId,
        fwVersion,
        category,
        hwVersion,
        protocolVer,
        false,
        0,
        deviceName,
        productName);
  }

  /**
   * Extracts the raw RTConfig bitstream from HCI_EVT_DEVICE_CONNECTED (0x03), or null if absent.
   */
  static byte[] extractRtInfo(byte[] frame) {
    if (frame == null || frame.length < CONNECTED_EVT_CONN_DATA_OFFSET) {
      return null;
    }
    int connDataLen = readU16Be(frame, 12);
    if (connDataLen <= CONNECTED_EVT_RT_PREFIX_LEN || frame.length <= CONNECTED_EVT_RT_OFFSET) {
      return null;
    }
    int rtLen =
        Math.min(connDataLen - CONNECTED_EVT_RT_PREFIX_LEN, frame.length - CONNECTED_EVT_RT_OFFSET);
    return Arrays.copyOfRange(frame, CONNECTED_EVT_RT_OFFSET, CONNECTED_EVT_RT_OFFSET + rtLen);
  }

  // --- RTConfig bit-packed codec ---

  /**
   * Parses an RTConfig bitstream and remaps placeholder endpoint IDs: source 1 becomes srcRemap,
   * and destination 1 or 16 becomes dstRemap. Returns null if the 9-bit header is truncated.
   */
  static RtConfig parseRtConfig(byte[] data, int srcRemap, int dstRemap) {
    if (data == null || data.length * 8 < RT_HEADER_BITS) {
      return null;
    }
    int totalBits = data.length * 8;
    int bitPos = 0;
    int searchChoices = readBits(data, bitPos, RT_BITS_SEARCH_CHOICES);
    bitPos += RT_BITS_SEARCH_CHOICES;
    int ackAll = readBits(data, bitPos, RT_BITS_ACK_ALL_SUBTRANS);
    bitPos += RT_BITS_ACK_ALL_SUBTRANS;
    int numStreams = Math.min(readBits(data, bitPos, RT_BITS_NUM_STREAMS), RT_MAX_STREAMS);
    bitPos += RT_BITS_NUM_STREAMS;

    List<RtStream> streams = new ArrayList<>(numStreams);
    for (int idx = 0; idx < numStreams; idx++) {
      if (bitPos + RT_STREAM_BASE_BITS > totalBits) {
        break;
      }
      int source = readBits(data, bitPos, RT_BITS_SOURCE);
      bitPos += RT_BITS_SOURCE;
      int destination = readBits(data, bitPos, RT_BITS_DESTINATION);
      bitPos += RT_BITS_DESTINATION;
      if (source == 1) {
        source = srcRemap & 0x0f;
      }
      if (destination == 1 || destination == COUPLED_COMPOSITE_BASE) {
        destination = dstRemap & 0x1f;
      }
      int numSub = readBits(data, bitPos, RT_BITS_NUM_SUBTRANS);
      bitPos += RT_BITS_NUM_SUBTRANS;
      int minBlocks = readBits(data, bitPos, RT_BITS_MIN_NUM_BLOCKS);
      bitPos += RT_BITS_MIN_NUM_BLOCKS;
      int maxBlocks = readBits(data, bitPos, RT_BITS_MAX_NUM_BLOCKS);
      bitPos += RT_BITS_MAX_NUM_BLOCKS;
      int lossless = readBits(data, bitPos, RT_BITS_LOSSLESS_AUDIO);
      bitPos += RT_BITS_LOSSLESS_AUDIO;

      LosslessCaps caps = null;
      if (lossless != 0) {
        if (bitPos + RT_LOSSLESS_BITS > totalBits) {
          break;
        }
        int hostStreamId = readBits(data, bitPos, RT_BITS_HOST_STREAM_ID);
        bitPos += RT_BITS_HOST_STREAM_ID;
        int numChannels = readBits(data, bitPos, RT_BITS_NUM_CHANNELS);
        bitPos += RT_BITS_NUM_CHANNELS;
        int audioRate = readBits(data, bitPos, RT_BITS_AUDIO_RATE);
        bitPos += RT_BITS_AUDIO_RATE;
        int sampleSize = readBits(data, bitPos, RT_BITS_SAMPLE_SIZE);
        bitPos += RT_BITS_SAMPLE_SIZE;
        int numRetransmits = readBits(data, bitPos, RT_BITS_NUM_RETRANSMITS);
        bitPos += RT_BITS_NUM_RETRANSMITS;
        int monoAlloc = readBits(data, bitPos, RT_BITS_MONO_CHAN_ALLOC);
        bitPos += RT_BITS_MONO_CHAN_ALLOC;
        int pairStreamId = readBits(data, bitPos, RT_BITS_PAIR_STREAM_ID);
        bitPos += RT_BITS_PAIR_STREAM_ID;
        caps =
            new LosslessCaps(
                hostStreamId,
                numChannels,
                audioRate,
                sampleSize,
                numRetransmits,
                monoAlloc,
                pairStreamId);
      }
      streams.add(new RtStream(source, destination, numSub, minBlocks, maxBlocks, lossless, caps));
    }
    return new RtConfig(searchChoices, ackAll, streams);
  }

  /**
   * Merges RTConfigs using the first config's header fields, deduplicating streams on (source,
   * destination, losslessAudio) in first-seen order and capping at RT_MAX_STREAMS (16).
   */
  static RtConfig combineRtConfigs(List<RtConfig> configs) {
    if (configs == null || configs.isEmpty()) {
      return new RtConfig(0, 0, Collections.<RtStream>emptyList());
    }
    RtConfig first = configs.get(0);
    List<RtStream> merged = new ArrayList<>();
    for (RtConfig config : configs) {
      for (RtStream candidate : config.streams) {
        if (merged.size() >= RT_MAX_STREAMS) {
          break;
        }
        if (!containsStreamKey(merged, candidate)) {
          merged.add(candidate);
        }
      }
    }
    return new RtConfig(first.searchChoices, first.ackAllSubtransactions, merged);
  }

  private static boolean containsStreamKey(List<RtStream> streams, RtStream candidate) {
    for (RtStream existing : streams) {
      if (existing.source == candidate.source
          && existing.destination == candidate.destination
          && existing.losslessAudio == candidate.losslessAudio) {
        return true;
      }
    }
    return false;
  }

  /** Encodes an RTConfig into an MSB-first bitstream with zero-padded trailing bits. */
  static byte[] encodeRtConfig(RtConfig config) {
    int maxBits = RT_HEADER_BITS + config.streams.size() * (RT_STREAM_BASE_BITS + RT_LOSSLESS_BITS);
    byte[] out = new byte[(maxBits + 7) / 8];
    int bitPos = 0;
    bitPos = writeBits(out, bitPos, config.searchChoices, RT_BITS_SEARCH_CHOICES);
    bitPos = writeBits(out, bitPos, config.ackAllSubtransactions, RT_BITS_ACK_ALL_SUBTRANS);
    bitPos = writeBits(out, bitPos, config.streams.size(), RT_BITS_NUM_STREAMS);
    for (RtStream stream : config.streams) {
      bitPos = writeBits(out, bitPos, stream.source, RT_BITS_SOURCE);
      bitPos = writeBits(out, bitPos, stream.destination, RT_BITS_DESTINATION);
      bitPos = writeBits(out, bitPos, stream.numSubtransactions, RT_BITS_NUM_SUBTRANS);
      bitPos = writeBits(out, bitPos, stream.minNumBlocks, RT_BITS_MIN_NUM_BLOCKS);
      bitPos = writeBits(out, bitPos, stream.maxNumBlocks, RT_BITS_MAX_NUM_BLOCKS);
      bitPos = writeBits(out, bitPos, stream.losslessAudio, RT_BITS_LOSSLESS_AUDIO);
      if (stream.losslessAudio != 0 && stream.losslessCaps != null) {
        LosslessCaps caps = stream.losslessCaps;
        bitPos = writeBits(out, bitPos, caps.hostStreamId, RT_BITS_HOST_STREAM_ID);
        bitPos = writeBits(out, bitPos, caps.numChannels, RT_BITS_NUM_CHANNELS);
        bitPos = writeBits(out, bitPos, caps.audioRate, RT_BITS_AUDIO_RATE);
        bitPos = writeBits(out, bitPos, caps.sampleSize, RT_BITS_SAMPLE_SIZE);
        bitPos = writeBits(out, bitPos, caps.numRetransmits, RT_BITS_NUM_RETRANSMITS);
        bitPos = writeBits(out, bitPos, caps.monoChannelAllocation, RT_BITS_MONO_CHAN_ALLOC);
        bitPos = writeBits(out, bitPos, caps.pairStreamId, RT_BITS_PAIR_STREAM_ID);
      }
    }
    return Arrays.copyOf(out, (bitPos + 7) / 8);
  }

  static int writeBits(byte[] buffer, int bitPos, int value, int numBits) {
    int cursor = bitPos;
    for (int idx = 0; idx < numBits; idx++) {
      int byteIndex = cursor / 8;
      int bitInByte = 7 - (cursor % 8);
      if (byteIndex < buffer.length) {
        int bit = (value >>> (numBits - 1 - idx)) & 1;
        int mask = 1 << bitInByte;
        buffer[byteIndex] =
            (byte) (bit != 0 ? (buffer[byteIndex] | mask) : (buffer[byteIndex] & ~mask));
      }
      cursor++;
    }
    return cursor;
  }

  static int readBits(byte[] buffer, int bitPos, int numBits) {
    int value = 0;
    int cursor = bitPos;
    for (int idx = 0; idx < numBits; idx++) {
      int byteIndex = cursor / 8;
      int bitInByte = 7 - (cursor % 8);
      if (byteIndex < buffer.length) {
        int bit = ((buffer[byteIndex] & 0xff) >>> bitInByte) & 1;
        value = (value << 1) | bit;
      }
      cursor++;
    }
    return value;
  }

  // --- Integer and UTF-8 helpers ---

  static String decodeNulTerminatedUtf8(byte[] buffer, int start, int endExclusive) {
    int clampedEnd = Math.min(endExclusive, buffer.length);
    int end = start;
    while (end < clampedEnd && buffer[end] != 0) {
      end++;
    }
    if (end <= start) {
      return "";
    }
    return new String(buffer, start, end - start, StandardCharsets.UTF_8);
  }

  static int readU16Le(byte[] buffer, int offset) {
    return (buffer[offset] & 0xff) | ((buffer[offset + 1] & 0xff) << 8);
  }

  static int readU16Be(byte[] buffer, int offset) {
    return ((buffer[offset] & 0xff) << 8) | (buffer[offset + 1] & 0xff);
  }

  static int readU32Le(byte[] buffer, int offset) {
    return (buffer[offset] & 0xff)
        | ((buffer[offset + 1] & 0xff) << 8)
        | ((buffer[offset + 2] & 0xff) << 16)
        | ((buffer[offset + 3] & 0xff) << 24);
  }

  static int readU32Be(byte[] buffer, int offset) {
    return ((buffer[offset] & 0xff) << 24)
        | ((buffer[offset + 1] & 0xff) << 16)
        | ((buffer[offset + 2] & 0xff) << 8)
        | (buffer[offset + 3] & 0xff);
  }

  static void writeU16Le(byte[] buffer, int offset, int value) {
    buffer[offset] = (byte) (value & 0xff);
    buffer[offset + 1] = (byte) ((value >>> 8) & 0xff);
  }

  static void writeU16Be(byte[] buffer, int offset, int value) {
    buffer[offset] = (byte) ((value >>> 8) & 0xff);
    buffer[offset + 1] = (byte) (value & 0xff);
  }

  static void writeU32Le(byte[] buffer, int offset, int value) {
    buffer[offset] = (byte) (value & 0xff);
    buffer[offset + 1] = (byte) ((value >>> 8) & 0xff);
    buffer[offset + 2] = (byte) ((value >>> 16) & 0xff);
    buffer[offset + 3] = (byte) ((value >>> 24) & 0xff);
  }

  static void writeU32Be(byte[] buffer, int offset, int value) {
    buffer[offset] = (byte) ((value >>> 24) & 0xff);
    buffer[offset + 1] = (byte) ((value >>> 16) & 0xff);
    buffer[offset + 2] = (byte) ((value >>> 8) & 0xff);
    buffer[offset + 3] = (byte) (value & 0xff);
  }

  /** Stateful assembler for multi-fragment CDC long messages (MSG_FLAG_LONG). */
  static final class LongMessageAssembler {
    private java.io.ByteArrayOutputStream buffer;
    private int activeType;
    private int expectedTotalFrags;
    private int nextSeq;

    void reset() {
      buffer = null;
      activeType = 0;
      expectedTotalFrags = 0;
      nextSeq = 0;
    }

    /**
     * Feeds one fragment frame (with MSG_FLAG_LONG set). Returns the complete reassembled frame
     * once the final fragment arrives, or null while awaiting more fragments or on sequence error.
     */
    byte[] feed(byte[] frame) {
      if (frame.length < 3) {
        reset();
        return null;
      }
      int type = frame[0] & MSG_TYPE_MASK;
      int fragByte = frame[1] & 0xff;
      boolean isFirst = (fragByte & LONG_MSG_FIRST_FLAG) != 0;
      int countOrSeq = fragByte & LONG_MSG_COUNT_MASK;
      if (isFirst) {
        if (countOrSeq < 1) {
          reset();
          return null;
        }
        int subId = frame[2] & 0xff;
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        out.write(type);
        out.write(subId);
        if (frame.length > 3) {
          out.write(frame, 3, frame.length - 3);
        }
        if (countOrSeq == 1) {
          reset();
          return out.toByteArray();
        }
        buffer = out;
        activeType = type;
        expectedTotalFrags = countOrSeq;
        nextSeq = 1;
        return null;
      }
      if (buffer == null || type != activeType || countOrSeq != nextSeq) {
        reset();
        return null;
      }
      if (frame.length > 2) {
        buffer.write(frame, 2, frame.length - 2);
      }
      nextSeq++;
      if (nextSeq >= expectedTotalFrags) {
        byte[] assembled = buffer.toByteArray();
        reset();
        return assembled;
      }
      return null;
    }
  }
}
