package com.qhen.pslink;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;

/**
 * PlayStation Link CDC v2 session and HID-compatible Feature report emulator.
 *
 * <p>Owns COBS framing, iterative long-message reassembly, HCI command/event flow, GDP TLV routing,
 * safe legacy-to-v2 NVRAM pairing migration, RTConfig stream scheduling, and report emulation for
 * 0x80..0xdf. All transport reads and writes run on a single owner thread: the caller holding
 * lifecycleLock while the event loop is stopped, or the dedicated QHenPsLinkCdc daemon thread while
 * running.
 */
final class PsLinkCdcSession {
  /** Monotonic millisecond clock backed by System.nanoTime(). */
  static final Clock SYSTEM_CLOCK = () -> System.nanoTime() / 1_000_000L;

  // Host state constants (plain ints to avoid Java enum MethodParameters issues in d8 34.0.0).
  static final int STATE_IDLE = 0;
  static final int STATE_INITIALIZING = 1;
  static final int STATE_SEARCHING = 2;
  static final int STATE_PAIRING = 3;
  static final int STATE_CONNECTING = 4;
  static final int STATE_CONNECTED = 5;

  // Vger Pro carries a detachable boom microphone whose removal forces mute.
  private static final int PID_VGER_PRO = 0x101c;

  // Report 0xd8 + slot write flag in byte [1].
  private static final int EQ_NAME_WRITE_FLAG = 0x10;
  // Report 0xd0 + slot EQ band layout.
  private static final int EQ_BANDS_OFFSET = 3;
  private static final int EQ_BYTES_PER_PRESET = 3;

  // EQ control (0xfe18) subcommands.
  private static final int EQ_SUB_PRESET = 0x00;
  private static final int EQ_SUB_BANDS = 0x01;
  private static final int EQ_SUB_NAME = 0x02;

  // I/O and lifecycle timeouts in milliseconds. Bulk IN reads are sliced to at most READ_SLICE_MS
  // so close() exits well within QHenPsLinkController's screen-off wait budget.
  private static final int READ_SLICE_MS = 100;
  private static final int IDLE_POLL_MS = 50;
  private static final int BRIEF_QUIET_MS = 10;
  static final int WRITE_TIMEOUT_MS = 1000;
  private static final int FLUSH_READ_MS = 50;
  private static final int FLUSH_MAX_FRAMES = 2000;
  private static final int ACK_RETRY_DELAY_MS = 10;
  private static final int ORPHAN_DRAIN_MAX_FRAMES = 8;
  private static final int ORPHAN_DRAIN_READ_MS = 50;
  private static final int MAX_INLINE_DISPATCH = 64;
  private static final int MAX_COUNTDOWN_BYTES = 512;
  private static final int CAPABILITIES_LEN = 32;
  private static final int COUPLE_INFO_MIN_LEN = 34;

  // Must exceed the longest single blocking transport call (WRITE_TIMEOUT_MS) with scheduling slack
  // so stopEventLoopLocked() lets an in-flight bulk OUT write return before declaring a timeout.
  static final long JOIN_TIMEOUT_MS = Math.max(WRITE_TIMEOUT_MS, READ_SLICE_MS) + 250L;
  private static final long RESET_TIMEOUT_MS = 2000L;
  private static final long LONG_MSG_FRAG_TIMEOUT_MS = 2000L;
  private static final long CMD_RESP_TIMEOUT_MS = 500L;
  private static final long ALLOW_SEARCH_TIMEOUT_MS = 200L;
  private static final long PD_READ_TIMEOUT_MS = 2000L;
  private static final long PD_WRITE_TIMEOUT_MS = 1000L;
  private static final long GDP_QUERY_TIMEOUT_MS = 500L;
  private static final long DEVICE_INFO_TIMEOUT_MS = 1000L;
  private static final long COUPLE_INFO_TIMEOUT_MS = 1200L;
  private static final long LOCALE_QUERY_TIMEOUT_MS = 1000L;
  private static final long NAME_QUERY_TIMEOUT_MS = 1000L;
  private static final long COMMAND_WAIT_TIMEOUT_MS = 1500L;
  private static final long DEVICE_RESET_SETTLE_MS = 1000L;
  private static final long DEVICE_RESET_WAIT_MS = 8000L;
  private static final long ADAPTER_RESET_WAIT_MS = 30000L;
  private static final long DISCONNECT_SETTLE_MS = 250L;
  private static final long DISCONNECT_DRAIN_MS = 500L;
  private static final long PREEMPT_DRAIN_MS = 1000L;
  private static final long NEARBY_TTL_MS = 5000L;
  private static final long RECONNECT_COOLDOWN_MS = 2000L;
  private static final long BATTERY_STALE_MS = 5000L;
  private static final long PAIRING_TIMEOUT_MS = 120_000L;
  private static final long BUTTON_HOLD_DISCONNECT_MS = 8000L;
  private static final long BUTTON_HOLD_RESET_MS = 30_000L;
  private static final long MUTE_ECHO_RETRY_WINDOW_MS = 300L;
  private static final long SIDETONE_ECHO_SUPPRESS_MS = 500L;

  // Pending event-loop command types.
  private static final int CMD_QUERY_LOCALE = 1;
  private static final int CMD_WRITE_LOCALE = 2;
  private static final int CMD_DISCONNECT_IDS = 5;
  private static final int CMD_ADAPTER_RESET = 6;
  private static final int CMD_DEVICE_RESET = 7;
  private static final int CMD_QUERY_HANDLE = 8;
  private static final int CMD_QUERY_BATTERY = 9;
  private static final int CMD_WRITE_NAME = 10;
  private static final int CMD_WRITE_EQ_BANDS = 11;
  private static final int CMD_WRITE_EQ_NAME = 12;

  // Auto-connect decision actions computed under stateLock and executed outside it.
  private static final int ACTION_NONE = 0;
  private static final int ACTION_CONNECT = 1;
  private static final int ACTION_SEND_CONNECT_ONLY = 2;
  private static final int ACTION_PREEMPT_AND_CONNECT = 3;

  /** Abstract bulk IN/OUT transport (USB CDC-Data in production, fake transport in host tests). */
  interface Transport {
    boolean claim();

    void release();

    boolean isAttached();

    int read(byte[] buffer, int length, int timeoutMs);

    int write(byte[] buffer, int offset, int length, int timeoutMs);

    /** Non-blocking hook to abort in-flight claim retries or future I/O before close(). */
    default void cancel() {}

    void close();
  }

  /** Millisecond time source used for protocol timers, TTLs, and I/O deadlines. */
  interface Clock {
    long nowMs();
  }

  /** Minimal logging sink so this class stays independent of the Android framework. */
  interface Logger {
    void warn(String message);

    void warn(String message, Throwable error);
  }

  private interface WaitCondition {
    boolean isSatisfied();
  }

  private static final class HciWaiter {
    final int opcode;
    boolean received;

    HciWaiter(int opcode) {
      this.opcode = opcode;
    }
  }

  private static final class GdpWaiter {
    final int srcSlot;
    final int handle;
    final int subcmd;
    final int preset;
    boolean received;

    GdpWaiter(int srcSlot, int handle, int subcmd, int preset) {
      this.srcSlot = srcSlot;
      this.handle = handle;
      this.subcmd = subcmd;
      this.preset = preset;
    }

    boolean matches(int slot, int targetHandle, int targetSubcmd, int targetPreset) {
      if (srcSlot != slot || handle != targetHandle) {
        return false;
      }
      if (subcmd >= 0 && subcmd != targetSubcmd) {
        return false;
      }
      return preset < 0 || preset == targetPreset;
    }
  }

  private static final class DiscoveredClient {
    byte[] uuidBe;
    boolean uuidFromCoupleInfo;
    final int productId;
    final int vendorId;
    final int fwVersion;
    final int deviceCategory;
    final int hwVersion;
    final int pslProtocolVer;
    final int coupledGroupAddress;
    int coupledGroupPosition;
    final boolean isCoupled;
    final boolean isLegacy;
    final int macAddress;
    String deviceName;
    String productName;
    boolean pairingEnabled;
    int lastConnectedMac;
    long lastSeenMs;

    DiscoveredClient(PsLinkCdcCodec.DiscoveryInfo info, long nowMs) {
      this.uuidBe = info.uuidBe.clone();
      this.productId = info.productId;
      this.vendorId = info.vendorId;
      this.fwVersion = info.fwVersion;
      this.deviceCategory = info.deviceCategory;
      this.hwVersion = info.hwVersion;
      this.pslProtocolVer = info.pslProtocolVer;
      this.coupledGroupAddress = info.coupledGroupAddress;
      this.coupledGroupPosition = info.coupledGroupPosition;
      this.isCoupled = info.coupledGroupAddress != 0;
      this.isLegacy = PsLinkCdcCodec.isLegacyFirmware(info.fwVersion);
      this.macAddress = info.macAddress;
      this.deviceName = info.deviceName;
      this.productName = info.productName;
      this.pairingEnabled = info.pairingEnabled;
      this.lastConnectedMac = info.lastConnectedMac;
      this.lastSeenMs = nowMs;
    }

    boolean hasDetachableBoom() {
      return vendorId == PsLinkReports.VENDOR_ID_SONY && productId == PID_VGER_PRO;
    }

    boolean matches(DiscoveredClient other) {
      if (other == null || isCoupled != other.isCoupled) {
        return false;
      }
      if (isCoupled) {
        return coupledGroupAddress == other.coupledGroupAddress;
      }
      return Arrays.equals(uuidBe, other.uuidBe);
    }
  }

  private static final class ConnectedDevice {
    DiscoveredClient client;
    final int remoteDevId;
    final int compositeId;
    final int macAddress;
    final int coupledGroupAddress;
    int coupledGroupPosition;
    final byte[] rtInfo;
    boolean hasBattery;
    int batteryPercent;
    boolean batteryCharging;
    long lastBatteryUpdateTimeMs;
    long lastBatteryQueryTimeMs;
    boolean hasSidetone;
    boolean muteRequired;
    String productName;

    ConnectedDevice(
        DiscoveredClient client,
        int remoteDevId,
        int compositeId,
        int macAddress,
        int coupledGroupAddress,
        int coupledGroupPosition,
        byte[] rtInfo) {
      this.client = client;
      this.remoteDevId = remoteDevId;
      this.compositeId = compositeId;
      this.macAddress = macAddress;
      this.coupledGroupAddress = coupledGroupAddress;
      this.coupledGroupPosition = coupledGroupPosition;
      this.rtInfo = rtInfo;
    }
  }

  private static final class PdTransferState {
    final ByteArrayOutputStream readBuffer = new ByteArrayOutputStream();
    boolean readDone;
    boolean readOk;
    int readStatus;
    byte[] readData;
    boolean startDone;
    int startStatus = -1;
    boolean writeDone;
    int writeStatus = -1;

    void resetRead() {
      readBuffer.reset();
      readDone = false;
      readOk = false;
      readStatus = -1;
      readData = null;
    }

    void resetWrite() {
      startDone = false;
      startStatus = -1;
      writeDone = false;
      writeStatus = -1;
    }
  }

  private static final class PdReadResult {
    final boolean ok;
    final boolean timedOut;
    final int status;
    final byte[] data;

    PdReadResult(boolean ok, boolean timedOut, int status, byte[] data) {
      this.ok = ok;
      this.timedOut = timedOut;
      this.status = status;
      this.data = data;
    }
  }

  private static final class PendingCommand {
    final int type;
    final int targetDevId;
    final int intArg;
    final int[] intArrayArg;
    final byte[] bytesArg;
    final String stringArg;
    private boolean done;
    private boolean success;

    PendingCommand(
        int type,
        int targetDevId,
        int intArg,
        int[] intArrayArg,
        byte[] bytesArg,
        String stringArg) {
      this.type = type;
      this.targetDevId = targetDevId;
      this.intArg = intArg;
      this.intArrayArg = intArrayArg;
      this.bytesArg = bytesArg;
      this.stringArg = stringArg;
    }

    synchronized void complete(boolean result) {
      if (done) {
        return;
      }
      done = true;
      success = result;
      notifyAll();
    }

    /** Waits using real monotonic time so a paused test clock cannot deadlock callers. */
    synchronized boolean await(long timeoutMs) {
      long deadlineNs = System.nanoTime() + timeoutMs * 1_000_000L;
      while (!done) {
        long remainingNs = deadlineNs - System.nanoTime();
        if (remainingNs <= 0L) {
          return false;
        }
        long waitMs = remainingNs / 1_000_000L;
        int waitNs = (int) (remainingNs % 1_000_000L);
        try {
          wait(waitMs, waitNs);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          return false;
        }
      }
      return success;
    }
  }

  private static final class AutoConnectDecision {
    final int action;
    final int[] preemptCompositeIds;

    AutoConnectDecision(int action, int[] preemptCompositeIds) {
      this.action = action;
      this.preemptCompositeIds = preemptCompositeIds;
    }
  }

  private static final AutoConnectDecision NO_ACTION = new AutoConnectDecision(ACTION_NONE, null);

  private final Transport transport;
  private final int adapterProductId;
  private final int ledGpioId;
  private final String serialUuid;
  private final Clock clock;
  private final Logger logger;
  private final int hostSessionId;

  // Lock ordering: lifecycleLock -> stateLock. The event loop never acquires lifecycleLock, and
  // stateLock is never held across transport I/O or PendingCommand.await().
  private final Object lifecycleLock = new Object();
  private final Object stateLock = new Object();

  private volatile boolean closed;
  private volatile boolean stopEventLoopRequested;
  private volatile boolean eventLoopRunning;
  private volatile boolean eventLoopFailed;
  private volatile Thread eventLoopThread;
  // Sole thread currently permitted to perform transport I/O and touch I/O-thread-only buffers.
  // Cleared when stopping so a lingering event-loop thread never resumes I/O after a join timeout.
  private volatile Thread ioOwnerThread;

  // Parsed on start(); immutable once populated for the lifetime of the session.
  private byte[] hostUuidBe;
  private int adapterMac;

  // I/O-thread-only framing, reassembly, and synchronous wait state.
  private final PsLinkCdcCodec.CobsFrameBuffer frameBuffer = new PsLinkCdcCodec.CobsFrameBuffer();
  private final ArrayDeque<byte[]> deferredFrames = new ArrayDeque<>();
  private final byte[] rxScratch = new byte[PsLinkCdcCodec.INCOMING_BUFFER_SIZE];
  private final Map<Integer, ByteArrayOutputStream> countdownBuffers = new HashMap<>();
  private final PdTransferState v2PdState = new PdTransferState();
  private final PdTransferState legacyPdState = new PdTransferState();
  private int lastLongMsgEventId;
  private boolean suppressEventDispatch;
  private boolean sawResetResp;
  private boolean sawResetComplete;
  // Per-call waiter lists so inline dispatch inside waitUntil() cannot clobber an outer wait.
  private final List<HciWaiter> hciWaiters = new ArrayList<>();
  private final List<GdpWaiter> gdpWaiters = new ArrayList<>();
  private final List<HciWaiter> rescheduleWaiters = new ArrayList<>();
  private boolean inDisconnectSettle;
  private boolean legacyPdPresent;
  private boolean legacyPdReadUncertain;

  // Shared session state guarded by stateLock.
  private int hostState = STATE_IDLE;
  private boolean pairingEnabled;
  private long pairingDeadlineMs;
  private boolean processingPostConnection;
  private boolean writingPairingData;
  private boolean needsPdWriteBack;
  // True only after v2 NVRAM pairing data was read cleanly (including an empty table), so a
  // failed or timed-out read can never cause a later connect to overwrite persisted pairings.
  private boolean pairingDataLoaded;
  private List<PsLinkCdcCodec.PairingEntry> pairingData = new ArrayList<>();
  private final List<DiscoveredClient> discoveredClients = new ArrayList<>();
  private final DiscoveredClient[] hidSlots = new DiscoveredClient[PsLinkReports.MAX_SLOTS];
  private final TreeMap<Integer, ConnectedDevice> connectedDevices = new TreeMap<>();
  private DiscoveredClient connectedClient;
  private final Set<Integer> pendingConnectMacs = new HashSet<>();
  private final Set<Integer> lastMacsConnected = new LinkedHashSet<>();
  private final Set<Integer> userDisconnectedAddrs = new HashSet<>();
  private long lastDisconnectTimeMs;
  private long lastHidDisconnectTimeMs;
  private final List<DiscoveredClient> lastHidDisconnectClients = new ArrayList<>();
  private boolean hadFirstAudioState;
  private String currentLocale = "en-US";

  private boolean currentMute;
  private boolean currentMuteRequired;
  private boolean currentMicAvailable = true;
  private int currentSpeakerVolume;
  private int currentSidetoneVolume;
  private int currentEqPreset;
  private int[][] eqBands = new int[PsLinkReports.EQ_PRESET_COUNT][];
  private String[] eqPresetNames = createEmptyPresetNames();
  private final int[] selectedEqNamePreset = new int[PsLinkReports.MAX_SLOTS];

  private Boolean pendingMute;
  private int pendingMuteTarget;
  private boolean pendingMuteIsRetry;
  private Integer pendingSpeakerVolume;
  private int pendingSpeakerTarget;
  private Integer pendingSidetoneVolume;
  private int pendingSidetoneTarget;
  private Integer pendingEqPreset;
  private int pendingEqPresetTarget;

  private boolean volUpPressed;
  private boolean volDownPressed;
  private boolean mutePressed;
  private boolean shortcutPressed;

  private long sidetoneSuppressUntilMs;
  private Boolean lastSentMute;
  private int lastSentMuteSlot;
  private long lastSentMuteDeadlineMs;
  private boolean muteRetryUsed;

  private boolean pairingButtonHeld;
  private long pairingButtonHoldStartMs;
  private boolean pairingButtonDisconnected;

  private final ArrayDeque<PendingCommand> commandQueue = new ArrayDeque<>();
  private PendingCommand activeCommand;

  PsLinkCdcSession(
      Transport transport, int adapterProductId, String serialUuid, Clock clock, Logger logger) {
    this(transport, adapterProductId, serialUuid, clock, logger, new Random().nextInt());
  }

  PsLinkCdcSession(
      Transport transport,
      int adapterProductId,
      String serialUuid,
      Clock clock,
      Logger logger,
      int hostSessionId) {
    this.transport = transport;
    this.adapterProductId = adapterProductId & 0xffff;
    this.ledGpioId = PsLinkCdcCodec.adapterLedGpioId(this.adapterProductId);
    this.serialUuid = serialUuid;
    this.clock = clock;
    this.logger = logger;
    this.hostSessionId = hostSessionId;
  }

  /** Claims the CDC-Data interface, resets and configures the adapter, and starts the I/O loop. */
  boolean start() {
    synchronized (lifecycleLock) {
      return startLocked();
    }
  }

  private boolean startLocked() {
    if (closed) {
      return false;
    }
    if (eventLoopRunning) {
      return true;
    }
    if (hasLiveEventLoopThread()) {
      logger.warn("Cannot start CDC v2 session while previous event loop thread is still exiting");
      return false;
    }
    byte[] parsedUuid = PsLinkCdcCodec.parseUuidBe128(serialUuid);
    if (parsedUuid == null) {
      logger.warn("Invalid or missing CDC v2 adapter serial UUID");
      return false;
    }
    hostUuidBe = parsedUuid;
    adapterMac = PsLinkCdcCodec.deriveAdapterMac(parsedUuid);
    stopEventLoopRequested = false;

    if (!transport.claim()) {
      return false;
    }

    Thread caller = Thread.currentThread();
    boolean started = false;
    try {
      if (!acquireIoOwner(caller)) {
        return false;
      }
      frameBuffer.clear();
      deferredFrames.clear();
      countdownBuffers.clear();
      hciWaiters.clear();
      gdpWaiters.clear();
      rescheduleWaiters.clear();
      lastLongMsgEventId = 0;

      if (!flushStaleRx()) {
        return false;
      }
      synchronized (stateLock) {
        eventLoopFailed = false;
        hostState = STATE_INITIALIZING;
      }
      if (!sendResetAndWait()) {
        logger.warn("CDC v2 adapter reset timed out or failed");
        return false;
      }
      if (!configureAdapterPostReset()) {
        logger.warn("CDC v2 post-reset configuration failed");
        return false;
      }
      if (closed || !transport.isAttached()) {
        return false;
      }

      Thread loopThread = new Thread(this::runEventLoop, "QHenPsLinkCdc");
      loopThread.setDaemon(true);
      synchronized (stateLock) {
        if (closed) {
          return false;
        }
        hostState = STATE_SEARCHING;
        eventLoopFailed = false;
        eventLoopThread = loopThread;
        ioOwnerThread = loopThread;
        eventLoopRunning = true;
      }
      loopThread.start();
      if (closed || !transport.isAttached()) {
        stopEventLoopLocked();
        return false;
      }
      started = true;
      return true;
    } finally {
      if (!started) {
        synchronized (stateLock) {
          hostState = STATE_IDLE;
          eventLoopRunning = false;
          if (eventLoopThread != null && !eventLoopThread.isAlive()) {
            eventLoopThread = null;
          }
          ioOwnerThread = null;
          wakeAllCommandsLocked(true);
        }
        transport.release();
      }
    }
  }

  /**
   * Silences the adapter into its unconfigured post-reset state without requiring a valid serial
   * UUID or starting the event loop.
   */
  boolean silence() {
    synchronized (lifecycleLock) {
      if (closed) {
        return false;
      }
      if (eventLoopRunning) {
        return enterAirplaneModeLocked();
      }
      if (hasLiveEventLoopThread()) {
        logger.warn(
            "Cannot silence CDC v2 session while previous event loop thread is still exiting");
        return false;
      }
      if (!transport.claim()) {
        return false;
      }
      Thread caller = Thread.currentThread();
      try {
        if (!acquireIoOwner(caller)) {
          return false;
        }
        frameBuffer.clear();
        deferredFrames.clear();
        hciWaiters.clear();
        gdpWaiters.clear();
        rescheduleWaiters.clear();
        if (!flushStaleRx()) {
          return false;
        }
        boolean silenced = sendSilenceSequence();
        if (silenced) {
          synchronized (stateLock) {
            eventLoopFailed = false;
          }
        }
        return silenced;
      } finally {
        clearIoOwner(caller);
        transport.release();
      }
    }
  }

  /**
   * Non-blocking abort that stops in-flight starts, silences, event-loop I/O, and pending command
   * waiters without acquiring lifecycleLock or closing the transport. Callers must still call
   * close() to join the event loop and release the transport.
   */
  void cancel() {
    closed = true;
    stopEventLoopRequested = true;
    Thread running;
    synchronized (stateLock) {
      ioOwnerThread = null;
      wakeAllCommandsLocked(true);
      running = eventLoopThread;
    }
    transport.cancel();
    if (running != null && running != Thread.currentThread()) {
      running.interrupt();
    }
  }

  /** Stops the event loop, wakes all pending callers, and closes the underlying transport. */
  void close() {
    // Flip abort flags before acquiring lifecycleLock so an in-flight start/silence exits early.
    cancel();
    synchronized (lifecycleLock) {
      stopEventLoopLocked();
      synchronized (stateLock) {
        resetRuntimeStateLocked(true);
        discoveredClients.clear();
        Arrays.fill(hidSlots, null);
        hostState = STATE_IDLE;
      }
      transport.close();
    }
  }

  /** Returns false once the session is closed, cancelled, or its event loop exited unexpectedly. */
  boolean isAlive() {
    if (closed) {
      return false;
    }
    synchronized (stateLock) {
      return !eventLoopFailed;
    }
  }

  int getHostState() {
    synchronized (stateLock) {
      return hostState;
    }
  }

  // --- HID-compatible Feature report emulation ---

  boolean getReport(int reportId, byte[] buffer) {
    if (closed || buffer == null || buffer.length == 0) {
      return false;
    }
    int id = reportId & 0xff;
    Arrays.fill(buffer, (byte) 0);
    buffer[0] = (byte) id;
    synchronized (stateLock) {
      if (eventLoopFailed) {
        return false;
      }
    }

    if (id == PsLinkReports.REPORT_LOCALE) {
      return buffer.length >= 2 && getLocaleReport(buffer);
    }
    if (id == PsLinkReports.REPORT_IN_NETWORK) {
      return buffer.length >= 2 && getInNetworkReport(buffer);
    }
    if (id == PsLinkReports.REPORT_CONTROL) {
      return buffer.length >= 2 && getControlReport(buffer);
    }
    if (id >= PsLinkReports.REPORT_NAME_BASE
        && id < PsLinkReports.REPORT_NAME_BASE + PsLinkReports.MAX_SLOTS) {
      return buffer.length >= 2 && getNameReport(id - PsLinkReports.REPORT_NAME_BASE, buffer);
    }
    if (id >= PsLinkReports.REPORT_DEVICE_INFO_BASE
        && id < PsLinkReports.REPORT_DEVICE_INFO_BASE + PsLinkReports.MAX_SLOTS) {
      return buffer.length >= 58
          && getDeviceInfoReport(id - PsLinkReports.REPORT_DEVICE_INFO_BASE, buffer);
    }
    if (id >= PsLinkReports.REPORT_PRODUCT_NAME_BASE
        && id < PsLinkReports.REPORT_PRODUCT_NAME_BASE + PsLinkReports.MAX_SLOTS) {
      return buffer.length >= 2
          && getProductNameReport(id - PsLinkReports.REPORT_PRODUCT_NAME_BASE, buffer);
    }
    if (id >= PsLinkReports.REPORT_AUDIO_SETTINGS_BASE
        && id < PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + PsLinkReports.MAX_SLOTS) {
      return buffer.length >= 22
          && getAudioSettingsReport(id - PsLinkReports.REPORT_AUDIO_SETTINGS_BASE, buffer);
    }
    if (id >= PsLinkReports.REPORT_EQ_NAME_BASE
        && id < PsLinkReports.REPORT_EQ_NAME_BASE + PsLinkReports.MAX_SLOTS) {
      return buffer.length >= 3 && getEqNameReport(id - PsLinkReports.REPORT_EQ_NAME_BASE, buffer);
    }
    return false;
  }

  boolean setReport(int reportId, byte[] buffer) {
    if (closed || buffer == null || buffer.length == 0) {
      return false;
    }
    int id = reportId & 0xff;
    if (id == PsLinkReports.REPORT_LOCALE) {
      return setLocaleReport(buffer);
    }
    if (id == PsLinkReports.REPORT_CONTROL) {
      return setControlReport(buffer);
    }
    if (id >= PsLinkReports.REPORT_NAME_BASE
        && id < PsLinkReports.REPORT_NAME_BASE + PsLinkReports.MAX_SLOTS) {
      return setNameReport(id - PsLinkReports.REPORT_NAME_BASE, buffer);
    }
    if (id >= PsLinkReports.REPORT_AUDIO_SETTINGS_BASE
        && id < PsLinkReports.REPORT_AUDIO_SETTINGS_BASE + PsLinkReports.MAX_SLOTS) {
      return setAudioSettingsReport(id - PsLinkReports.REPORT_AUDIO_SETTINGS_BASE, buffer);
    }
    if (id >= PsLinkReports.REPORT_EQ_NAME_BASE
        && id < PsLinkReports.REPORT_EQ_NAME_BASE + PsLinkReports.MAX_SLOTS) {
      return setEqNameReport(id - PsLinkReports.REPORT_EQ_NAME_BASE, buffer);
    }
    return false;
  }

  private boolean getLocaleReport(byte[] buffer) {
    PendingCommand cmd = new PendingCommand(CMD_QUERY_LOCALE, 0, 0, null, null, null);
    if (enqueueCommand(cmd)) {
      cmd.await(COMMAND_WAIT_TIMEOUT_MS);
    }
    String locale;
    synchronized (stateLock) {
      if (closed || eventLoopFailed) {
        return false;
      }
      locale = currentLocale;
    }
    byte[] ascii = locale.getBytes(StandardCharsets.US_ASCII);
    int copyLen =
        Math.min(ascii.length, Math.min(PsLinkReports.MAX_LOCALE_BYTES, buffer.length - 1));
    System.arraycopy(ascii, 0, buffer, 1, copyLen);
    return true;
  }

  private boolean setLocaleReport(byte[] buffer) {
    byte[] payload = new byte[PsLinkReports.MAX_LOCALE_BYTES];
    int copyLen = Math.min(PsLinkReports.MAX_LOCALE_BYTES, Math.max(0, buffer.length - 1));
    if (copyLen > 0) {
      System.arraycopy(buffer, 1, payload, 0, copyLen);
    }
    PendingCommand cmd = new PendingCommand(CMD_WRITE_LOCALE, 0, 0, null, payload, null);
    return enqueueAndAwait(cmd, COMMAND_WAIT_TIMEOUT_MS);
  }

  private boolean getInNetworkReport(byte[] buffer) {
    long now = clock.nowMs();
    synchronized (stateLock) {
      if (eventLoopFailed) {
        buffer[1] = 0;
        return false;
      }
      if (hostState == STATE_IDLE) {
        buffer[1] = 0;
        return true;
      }
      if (!eventLoopRunning) {
        buffer[1] = 0;
        return false;
      }
      boolean recentHidDisc = updateHidDisconnectWindowLocked(now);
      boolean recentAnyDisc =
          lastDisconnectTimeMs != 0L && now - lastDisconnectTimeMs < NEARBY_TTL_MS;
      boolean recentDisc = recentAnyDisc || recentHidDisc;
      boolean anyConnected = !connectedDevices.isEmpty();

      int count = 0;
      for (int slot = 0; slot < PsLinkReports.MAX_SLOTS; slot++) {
        DiscoveredClient client = hidSlots[slot];
        // Keep legacy v1 devices (FW < 2.00) visible so callers can prompt for a firmware update;
        // all connection paths still reject them because CDC v2 cannot connect to them.
        if (client == null) {
          continue;
        }
        List<ConnectedDevice> matched = findConnectedForClientLocked(client);
        boolean isConnected = !matched.isEmpty();
        if (!isInNetworkEligibleLocked(client, isConnected, recentHidDisc)) {
          continue;
        }
        int connBit = (isConnected && hadFirstAudioState) ? 0x10 : 0;
        // Hide nearby devices while connected, and hide a newly connected device until its
        // capabilities and initial audio state have been fetched.
        if (anyConnected && connBit == 0) {
          continue;
        }
        if (!anyConnected && now - client.lastSeenMs > NEARBY_TTL_MS) {
          continue;
        }
        int offset = 2 + count * 2;
        if (offset + 1 >= buffer.length) {
          break;
        }
        int battery = isConnected ? aggregateMainBattery(matched) : PsLinkReports.MAX_LEVEL;
        int wasBit = (recentDisc || wasPreviouslyConnectedLocked(client)) ? 0x20 : 0;
        buffer[offset] = (byte) ((slot & 0x07) | connBit | wasBit);
        buffer[offset + 1] = (byte) (battery & 0x0f);
        count++;
      }
      buffer[1] = (byte) count;
      return true;
    }
  }

  private boolean isInNetworkEligibleLocked(
      DiscoveredClient client, boolean isConnected, boolean recentHidDisc) {
    if (recentHidDisc && !lastHidDisconnectClients.isEmpty()) {
      for (DiscoveredClient candidate : lastHidDisconnectClients) {
        if (candidate.matches(client)) {
          return true;
        }
      }
      return false;
    }
    return isConnected || client.pairingEnabled || client.isLegacy || havePairingIdLocked(client);
  }

  private boolean getControlReport(byte[] buffer) {
    synchronized (stateLock) {
      if (eventLoopFailed) {
        return false;
      }
      buffer[1] = (byte) (hostState == STATE_IDLE ? 1 : 0);
      return true;
    }
  }

  private boolean setControlReport(byte[] buffer) {
    if (buffer.length < 4) {
      return false;
    }
    int subcommand = buffer[1] & 0xff;
    int slot = buffer[2] & 0xff;
    int param = buffer[3] & 0xff;

    if (subcommand == PsLinkReports.CONTROL_CMD_DISCONNECT) {
      return requestSlotDisconnect(slot);
    }
    if (subcommand == PsLinkReports.CONTROL_CMD_AIRPLANE_MODE) {
      synchronized (lifecycleLock) {
        if (closed) {
          return false;
        }
        if (param == 1) {
          boolean alreadyIdle;
          synchronized (stateLock) {
            alreadyIdle = hostState == STATE_IDLE && !eventLoopFailed && !eventLoopRunning;
          }
          if (alreadyIdle) {
            return !hasLiveEventLoopThread();
          }
          return enterAirplaneModeLocked();
        }
        boolean alreadyRunning;
        synchronized (stateLock) {
          alreadyRunning = eventLoopRunning && !eventLoopFailed && hostState != STATE_IDLE;
        }
        return alreadyRunning || startLocked();
      }
    }
    if (subcommand == PsLinkReports.CONTROL_CMD_FACTORY_RESET) {
      if (slot == PsLinkReports.CONTROL_TARGET_ADAPTER) {
        PendingCommand cmd = new PendingCommand(CMD_ADAPTER_RESET, 0, 0, null, null, null);
        return enqueueAndAwait(cmd, ADAPTER_RESET_WAIT_MS);
      }
      int targetDevId = findPrimaryConnectedDevId(slot);
      if (targetDevId <= 0) {
        return false;
      }
      PendingCommand cmd =
          new PendingCommand(CMD_DEVICE_RESET, targetDevId, param, null, null, null);
      return enqueueAndAwait(cmd, DEVICE_RESET_WAIT_MS);
    }
    return false;
  }

  private boolean requestSlotDisconnect(int slot) {
    if (!PsLinkReports.isValidSlot(slot)) {
      return false;
    }
    long now = clock.nowMs();
    int[] compositeIds;
    synchronized (stateLock) {
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      if (matched.isEmpty()) {
        return false;
      }
      compositeIds = uniqueCompositeIds(matched);
      userDisconnectedAddrs.add(Integer.valueOf(pairingAddress(client)));
      lastHidDisconnectTimeMs = now;
      lastHidDisconnectClients.clear();
      for (ConnectedDevice dev : matched) {
        if (dev.client != null) {
          dev.client.lastConnectedMac = adapterMac;
          lastHidDisconnectClients.add(dev.client);
          userDisconnectedAddrs.add(Integer.valueOf(pairingAddress(dev.client)));
        }
      }
    }
    PendingCommand cmd = new PendingCommand(CMD_DISCONNECT_IDS, 0, 0, compositeIds, null, null);
    return enqueueCommand(cmd);
  }

  private boolean getNameReport(int slot, byte[] buffer) {
    int targetDevId;
    synchronized (stateLock) {
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      targetDevId = matched.isEmpty() ? 0 : matched.get(0).remoteDevId;
    }
    if (targetDevId > 0) {
      PendingCommand cmd =
          new PendingCommand(
              CMD_QUERY_HANDLE, targetDevId, PsLinkCdcCodec.HANDLE_DEVICE_NAME, null, null, null);
      if (enqueueCommand(cmd)) {
        cmd.await(COMMAND_WAIT_TIMEOUT_MS);
      }
    }
    String name;
    synchronized (stateLock) {
      if (closed || !eventLoopRunning || eventLoopFailed) {
        return false;
      }
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      name = client.deviceName;
      for (ConnectedDevice dev : matched) {
        if (dev.client != null && dev.client.deviceName != null) {
          name = dev.client.deviceName;
          break;
        }
      }
    }
    writeTruncatedUtf8(buffer, 1, Math.min(PsLinkReports.MAX_NAME_BYTES, buffer.length - 1), name);
    return true;
  }

  private boolean setNameReport(int slot, byte[] buffer) {
    int targetDevId = findPrimaryConnectedDevId(slot);
    if (targetDevId <= 0) {
      return false;
    }
    String name = PsLinkReports.parseName(buffer);
    PendingCommand cmd = new PendingCommand(CMD_WRITE_NAME, targetDevId, slot, null, null, name);
    return enqueueAndAwait(cmd, COMMAND_WAIT_TIMEOUT_MS);
  }

  private boolean getDeviceInfoReport(int slot, byte[] buffer) {
    long now = clock.nowMs();
    synchronized (stateLock) {
      if (!eventLoopRunning || eventLoopFailed) {
        return false;
      }
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      boolean connected = !matched.isEmpty();

      byte[] uuidLe = PsLinkCdcCodec.reverseUuid(client.uuidBe, 0);
      System.arraycopy(uuidLe, 0, buffer, 1, PsLinkCdcCodec.UUID_BYTES);
      PsLinkCdcCodec.writeU16Le(buffer, 17, client.pslProtocolVer);
      // Bytes [19..20] are networkFirmwareVersion (not advertised in CDC v2); leave zero.
      PsLinkCdcCodec.writeU16Le(buffer, 21, client.productId);
      PsLinkCdcCodec.writeU16Le(buffer, 23, client.vendorId);
      PsLinkCdcCodec.writeU16Le(buffer, 25, client.fwVersion);
      PsLinkCdcCodec.writeU16Le(buffer, 27, client.hwVersion);
      PsLinkCdcCodec.writeU16Le(buffer, 29, client.deviceCategory);

      int mainBat = 0;
      boolean hasMainBat = false;
      int leftBat = 0;
      int rightBat = 0;
      boolean leftPresent = false;
      boolean rightPresent = false;
      boolean leftCharging = false;
      boolean rightCharging = false;
      boolean anyCharging = false;

      for (ConnectedDevice dev : matched) {
        if (now - dev.lastBatteryUpdateTimeMs > BATTERY_STALE_MS
            && now - dev.lastBatteryQueryTimeMs > BATTERY_STALE_MS
            && canEnqueueLocked()) {
          dev.lastBatteryQueryTimeMs = now;
          commandQueue.addLast(
              new PendingCommand(CMD_QUERY_BATTERY, dev.remoteDevId, 0, null, null, null));
        }
        int level = scaleBatteryToNibble(dev.batteryPercent);
        if (dev.coupledGroupPosition == PsLinkCdcCodec.COUPLED_POS_LEFT) {
          leftBat = level;
          leftPresent = true;
          leftCharging = dev.batteryCharging;
        } else if (dev.coupledGroupPosition == PsLinkCdcCodec.COUPLED_POS_RIGHT) {
          rightBat = level;
          rightPresent = true;
          rightCharging = dev.batteryCharging;
        } else {
          mainBat = level;
          hasMainBat = true;
        }
        anyCharging |= dev.batteryCharging;
      }
      if (!hasMainBat) {
        mainBat = combineCoupledBattery(leftPresent, leftBat, rightPresent, rightBat);
      }

      int statusFlags = 0;
      if (connected) {
        statusFlags |= 0x01;
        if (volUpPressed) {
          statusFlags |= 0x08;
        }
        if (volDownPressed) {
          statusFlags |= 0x10;
        }
        if (mutePressed) {
          statusFlags |= 0x20;
        }
      }
      if (anyCharging) {
        statusFlags |= 0x04;
      }
      buffer[39] = (byte) statusFlags;

      boolean recentHidDisc = updateHidDisconnectWindowLocked(now);
      boolean recentAnyDisc =
          lastDisconnectTimeMs != 0L && now - lastDisconnectTimeMs < NEARBY_TTL_MS;
      boolean prevConn = recentAnyDisc || recentHidDisc || wasPreviouslyConnectedLocked(client);
      int extraFlags = 0;
      if (connected && shortcutPressed) {
        extraFlags |= 0x01;
      }
      if (prevConn) {
        extraFlags |= 0x02;
      }
      buffer[40] = (byte) extraFlags;

      boolean muted = pendingMute != null ? pendingMute.booleanValue() : currentMute;
      int speakerVol =
          pendingSpeakerVolume != null ? pendingSpeakerVolume.intValue() : currentSpeakerVolume;
      int micVol = muted ? 0 : PsLinkReports.MAX_LEVEL;
      buffer[43] = (byte) ((mainBat & 0x0f) | ((micVol & 0x0f) << 4));
      buffer[44] = (byte) (speakerVol & 0x0f);
      buffer[55] = (byte) ((leftBat & 0x0f) | ((rightBat & 0x0f) << 4));
      buffer[56] = (byte) ((leftPresent ? 0x10 : 0) | (rightPresent ? 0x20 : 0));

      // Coupled speakers (PULSE Elevate) house their built-in mic in the right speaker; compute
      // locally so reading a speaker slot never overwrites global audio state for another slot.
      boolean muteRequired;
      boolean micAvailable;
      if (client.deviceCategory == PsLinkReports.CATEGORY_COUPLED_SPEAKERS) {
        muteRequired = false;
        micAvailable = connected && rightPresent;
      } else {
        muteRequired = connected && currentMuteRequired;
        micAvailable = !connected || currentMicAvailable;
      }
      buffer[57] =
          (byte)
              ((leftCharging ? 0x01 : 0)
                  | (rightCharging ? 0x02 : 0)
                  | (muteRequired ? 0x04 : 0)
                  | (micAvailable ? 0x08 : 0));
      return true;
    }
  }

  private boolean getProductNameReport(int slot, byte[] buffer) {
    int targetDevId;
    synchronized (stateLock) {
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      targetDevId = matched.isEmpty() ? 0 : matched.get(0).remoteDevId;
    }
    if (targetDevId > 0) {
      PendingCommand cmd =
          new PendingCommand(
              CMD_QUERY_HANDLE, targetDevId, PsLinkCdcCodec.HANDLE_PRODUCT_NAME, null, null, null);
      if (enqueueCommand(cmd)) {
        cmd.await(COMMAND_WAIT_TIMEOUT_MS);
      }
    }
    String productName = "";
    synchronized (stateLock) {
      if (closed || !eventLoopRunning || eventLoopFailed) {
        return false;
      }
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      for (ConnectedDevice dev : findConnectedForClientLocked(client)) {
        if (dev.productName != null && !dev.productName.isEmpty()) {
          productName = dev.productName;
          break;
        }
      }
      if (productName.isEmpty() && client.productName != null) {
        productName = client.productName;
      }
    }
    writeTruncatedUtf8(
        buffer, 1, Math.min(PsLinkReports.MAX_NAME_BYTES, buffer.length - 1), productName);
    return true;
  }

  private boolean getAudioSettingsReport(int slot, byte[] buffer) {
    synchronized (stateLock) {
      if (!eventLoopRunning || eventLoopFailed) {
        return false;
      }
      DiscoveredClient client = hidSlots[slot];
      if (client == null || !hadFirstAudioState || findConnectedForClientLocked(client).isEmpty()) {
        return false;
      }
      boolean muted = pendingMute != null ? pendingMute.booleanValue() : currentMute;
      int speakerVol =
          pendingSpeakerVolume != null ? pendingSpeakerVolume.intValue() : currentSpeakerVolume;
      int preset = pendingEqPreset != null ? pendingEqPreset.intValue() : currentEqPreset;
      int sidetone =
          pendingSidetoneVolume != null ? pendingSidetoneVolume.intValue() : currentSidetoneVolume;

      int validBits =
          PsLinkReports.VALID_CONSOLE_MUTE
              | PsLinkReports.VALID_SPEAKER_VOLUME
              | PsLinkReports.VALID_EQ_PRESET
              | PsLinkReports.VALID_SIDETONE_VOLUME;
      buffer[2] =
          (byte) ((muted ? 0x01 : 0x00) | ((speakerVol & 0x0f) << 1) | ((preset & 0x07) << 5));

      for (int idx = 0; idx < PsLinkReports.EQ_PRESET_COUNT; idx++) {
        int[] bands = eqBands[idx];
        if (bands == null) {
          continue;
        }
        packEqBands(buffer, EQ_BANDS_OFFSET + idx * EQ_BYTES_PER_PRESET, bands);
        if (idx >= PsLinkReports.EQ_USER_PRESET_FIRST) {
          validBits |= PsLinkReports.userPresetValidBit(idx);
        }
      }
      buffer[1] = (byte) validBits;
      buffer[21] = (byte) (sidetone & 0x0f);
      return true;
    }
  }

  private boolean setAudioSettingsReport(int slot, byte[] buffer) {
    PsLinkReports.AudioSettings settings = PsLinkReports.parseAudioSettings(buffer);
    if (settings == null) {
      return false;
    }
    synchronized (stateLock) {
      if (!canEnqueueLocked()) {
        return false;
      }
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      if (matched.isEmpty()) {
        return false;
      }
      int targetDevId = matched.get(0).remoteDevId;
      if (settings.consoleMuted != null) {
        pendingMute = settings.consoleMuted;
        pendingMuteTarget = targetDevId;
        pendingMuteIsRetry = false;
      }
      if (settings.speakerVolume != null) {
        pendingSpeakerVolume = Integer.valueOf(PsLinkReports.clampLevel(settings.speakerVolume));
        pendingSpeakerTarget = targetDevId;
      }
      if (settings.eqPreset != null) {
        pendingEqPreset = Integer.valueOf(PsLinkReports.clampPreset(settings.eqPreset));
        pendingEqPresetTarget = targetDevId;
      }
      if (settings.sidetoneVolume != null) {
        pendingSidetoneVolume = Integer.valueOf(PsLinkReports.clampLevel(settings.sidetoneVolume));
        pendingSidetoneTarget = targetDevId;
      }
      // Only user presets 3..5 are writable; factory presets 0..2 are never transmitted.
      for (int preset = PsLinkReports.EQ_USER_PRESET_FIRST;
          preset < PsLinkReports.EQ_PRESET_COUNT;
          preset++) {
        if (!settings.eqPresetValid[preset]) {
          continue;
        }
        int[] copy = settings.eqBands[preset].clone();
        eqBands[preset] = copy;
        commandQueue.addLast(
            new PendingCommand(CMD_WRITE_EQ_BANDS, targetDevId, preset, copy.clone(), null, null));
      }
      return true;
    }
  }

  private boolean getEqNameReport(int slot, byte[] buffer) {
    int preset;
    String name;
    synchronized (stateLock) {
      if (!eventLoopRunning || eventLoopFailed || hidSlots[slot] == null) {
        return false;
      }
      preset = selectedEqNamePreset[slot];
      name = eqPresetNames[preset];
    }
    buffer[1] = (byte) (preset & 0x0f);
    writeTruncatedUtf8(buffer, 2, Math.min(PsLinkReports.MAX_NAME_BYTES, buffer.length - 2), name);
    return true;
  }

  private boolean setEqNameReport(int slot, byte[] buffer) {
    if (buffer.length < 2) {
      return false;
    }
    int preset = buffer[1] & 0x0f;
    boolean isWrite = (buffer[1] & EQ_NAME_WRITE_FLAG) != 0;
    int targetDevId;
    synchronized (stateLock) {
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return false;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      if (matched.isEmpty()) {
        return false;
      }
      if (!isWrite) {
        if (preset >= PsLinkReports.EQ_PRESET_COUNT) {
          return false;
        }
        selectedEqNamePreset[slot] = preset;
        return true;
      }
      targetDevId = matched.get(0).remoteDevId;
    }
    if (preset < PsLinkReports.EQ_USER_PRESET_FIRST || preset >= PsLinkReports.EQ_PRESET_COUNT) {
      return false;
    }
    String name = PsLinkReports.parseEqName(buffer);
    PendingCommand cmd =
        new PendingCommand(CMD_WRITE_EQ_NAME, targetDevId, preset, new int[] {slot}, null, name);
    return enqueueAndAwait(cmd, COMMAND_WAIT_TIMEOUT_MS);
  }

  // --- Lifecycle & event loop ---

  private boolean enterAirplaneModeLocked() {
    boolean loopStopped = stopEventLoopLocked();
    boolean silenced = false;
    Thread caller = Thread.currentThread();
    try {
      if (!loopStopped) {
        // Never touch shared I/O buffers while the previous event loop thread is still alive.
        logger.warn("Skipping CDC v2 silence sequence: event loop did not exit in time");
      } else if (!closed && transport.isAttached() && acquireIoOwner(caller)) {
        try {
          silenced = sendSilenceSequence();
        } finally {
          clearIoOwner(caller);
        }
      }
    } finally {
      transport.release();
    }
    synchronized (stateLock) {
      resetRuntimeStateLocked(true);
      discoveredClients.clear();
      Arrays.fill(hidSlots, null);
      pairingEnabled = false;
      pairingDeadlineMs = 0L;
      pairingButtonHeld = false;
      pairingButtonHoldStartMs = 0L;
      pairingButtonDisconnected = false;
      eventLoopFailed = false;
      hostState = STATE_IDLE;
    }
    return silenced;
  }

  private boolean sendSilenceSequence() {
    boolean prevSuppress = suppressEventDispatch;
    suppressEventDispatch = true;
    try {
      boolean ok =
          sendHciFrameAndWait(
              PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_DISABLE_DISC, null),
              PsLinkCdcCodec.HCI_CMD_DISABLE_DISC,
              CMD_RESP_TIMEOUT_MS);
      ok =
          sendHciFrameAndWait(
                  PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_DISALLOW_SEARCH, null),
                  PsLinkCdcCodec.HCI_CMD_DISALLOW_SEARCH,
                  CMD_RESP_TIMEOUT_MS)
              && ok;
      int[] compositeIds;
      synchronized (stateLock) {
        compositeIds = uniqueCompositeIds(new ArrayList<>(connectedDevices.values()));
      }
      for (int compositeId : compositeIds) {
        sendHciFrameAndWait(
            PsLinkCdcCodec.buildDisconnectCommand(compositeId),
            PsLinkCdcCodec.HCI_CMD_DISCONNECT,
            DISCONNECT_DRAIN_MS);
      }
      boolean resetOk = sendResetAndWait();
      return ok && resetOk;
    } finally {
      suppressEventDispatch = prevSuppress;
    }
  }

  /**
   * Requests the event loop to stop, revokes its I/O ownership, and joins up to JOIN_TIMEOUT_MS.
   * Returns true only when no event loop thread remains alive.
   */
  private boolean stopEventLoopLocked() {
    stopEventLoopRequested = true;
    Thread thread;
    synchronized (stateLock) {
      thread = eventLoopThread;
      eventLoopRunning = false;
      if (ioOwnerThread == thread) {
        ioOwnerThread = null;
      }
      wakeAllCommandsLocked(true);
    }
    if (thread != null && thread != Thread.currentThread()) {
      thread.interrupt();
      try {
        thread.join(JOIN_TIMEOUT_MS);
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
      }
    }
    boolean stopped = thread == null || !thread.isAlive();
    synchronized (stateLock) {
      eventLoopRunning = false;
      // Keep eventLoopThread populated while still alive so callers can reject concurrent I/O and
      // the exiting thread clears its own reference in runEventLoop().
      if (stopped && eventLoopThread == thread) {
        eventLoopThread = null;
      }
      if (ioOwnerThread == thread) {
        ioOwnerThread = null;
      }
      wakeAllCommandsLocked(true);
    }
    return stopped;
  }

  private boolean hasLiveEventLoopThread() {
    synchronized (stateLock) {
      Thread existing = eventLoopThread;
      if (existing == null) {
        return false;
      }
      if (!existing.isAlive()) {
        eventLoopThread = null;
        return false;
      }
      return true;
    }
  }

  private boolean acquireIoOwner(Thread owner) {
    synchronized (stateLock) {
      if (closed) {
        return false;
      }
      ioOwnerThread = owner;
      return true;
    }
  }

  private void clearIoOwner(Thread owner) {
    synchronized (stateLock) {
      if (ioOwnerThread == owner) {
        ioOwnerThread = null;
      }
    }
  }

  private void runEventLoop() {
    try {
      while (!isIoStopped()) {
        checkPairingButtonHold();
        if (isIoStopped()) {
          break;
        }
        checkPairingTimeout();
        if (isIoStopped()) {
          break;
        }
        drainPendingCommands();
        if (isIoStopped()) {
          break;
        }
        flushPendingAudioWrites();
        if (isIoStopped()) {
          break;
        }
        byte[] frame = readRawFrame(IDLE_POLL_MS);
        if (frame != null && frame.length > 0) {
          processIncomingFrame(frame);
        }
        if (!isIoStopped()) {
          flushPairingDataWriteBack();
        }
      }
    } catch (Throwable err) {
      logger.warn("CDC v2 event loop terminated unexpectedly", err);
    } finally {
      Thread current = Thread.currentThread();
      synchronized (stateLock) {
        if (eventLoopThread == current) {
          eventLoopThread = null;
          eventLoopRunning = false;
          if (ioOwnerThread == current) {
            ioOwnerThread = null;
          }
          boolean unexpectedExit = !stopEventLoopRequested && !closed;
          // Preserve connectedDevices across a requested stop so enterAirplaneModeLocked() can
          // disconnect active devices in sendSilenceSequence() before transitioning to STATE_IDLE.
          if (unexpectedExit || hostState == STATE_IDLE) {
            if (unexpectedExit) {
              eventLoopFailed = true;
            }
            resetRuntimeStateLocked(true);
            discoveredClients.clear();
            Arrays.fill(hidSlots, null);
            pairingEnabled = false;
            pairingDeadlineMs = 0L;
            pairingButtonHeld = false;
            pairingButtonHoldStartMs = 0L;
            pairingButtonDisconnected = false;
            hostState = STATE_IDLE;
          } else {
            wakeAllCommandsLocked(true);
          }
        }
      }
    }
  }

  private void checkPairingButtonHold() {
    long now = clock.nowMs();
    boolean doReset = false;
    boolean doDisconnect = false;
    synchronized (stateLock) {
      if (!pairingButtonHeld || pairingButtonHoldStartMs == 0L) {
        return;
      }
      long heldMs = now - pairingButtonHoldStartMs;
      if (heldMs > BUTTON_HOLD_RESET_MS) {
        pairingButtonHeld = false;
        pairingButtonHoldStartMs = 0L;
        pairingButtonDisconnected = false;
        doReset = true;
      } else if (heldMs > BUTTON_HOLD_DISCONNECT_MS
          && !pairingButtonDisconnected
          && !connectedDevices.isEmpty()) {
        pairingButtonDisconnected = true;
        doDisconnect = true;
      }
    }
    if (doReset) {
      performWipeAndReinitialize();
      return;
    }
    if (doDisconnect) {
      disconnectAllDevicesOnIoThread(true);
      drainForDuration(DISCONNECT_DRAIN_MS);
      synchronized (stateLock) {
        resetRuntimeStateLocked(false);
        if (hostState != STATE_IDLE) {
          hostState = pairingEnabled ? STATE_PAIRING : STATE_SEARCHING;
        }
      }
    }
  }

  private void checkPairingTimeout() {
    long now = clock.nowMs();
    boolean expired = false;
    synchronized (stateLock) {
      if (pairingEnabled && pairingDeadlineMs != 0L && now >= pairingDeadlineMs) {
        pairingEnabled = false;
        pairingDeadlineMs = 0L;
        if (hostState == STATE_PAIRING) {
          hostState =
              (!connectedDevices.isEmpty() && connectedClient != null)
                  ? STATE_CONNECTED
                  : STATE_SEARCHING;
        }
        expired = true;
      }
    }
    if (expired) {
      sendHciFrameAndWait(
          PsLinkCdcCodec.buildSetDiscoveryDataCommand(hostUuidBe, hostSessionId, false),
          PsLinkCdcCodec.HCI_CMD_SET_DISC_DATA,
          CMD_RESP_TIMEOUT_MS);
    }
  }

  private void drainPendingCommands() {
    while (!isIoStopped()) {
      PendingCommand cmd;
      synchronized (stateLock) {
        cmd = commandQueue.pollFirst();
        if (cmd == null) {
          return;
        }
        activeCommand = cmd;
      }
      boolean result = false;
      try {
        result = executeCommand(cmd);
      } finally {
        synchronized (stateLock) {
          if (activeCommand == cmd) {
            activeCommand = null;
          }
        }
        cmd.complete(result);
      }
    }
  }

  private boolean executeCommand(PendingCommand cmd) {
    switch (cmd.type) {
      case CMD_QUERY_LOCALE:
        return queryLocalHandleAndWait(
            PsLinkCdcCodec.HANDLE_NETWORK_LOCALE, LOCALE_QUERY_TIMEOUT_MS);
      case CMD_WRITE_LOCALE:
        if (!writeFrame(
            PsLinkCdcCodec.buildGdpLocalWrite(
                PsLinkCdcCodec.HANDLE_NETWORK_LOCALE, cmd.bytesArg))) {
          return false;
        }
        drainBrief(100L);
        String decoded =
            PsLinkCdcCodec.decodeNulTerminatedUtf8(cmd.bytesArg, 0, cmd.bytesArg.length);
        synchronized (stateLock) {
          currentLocale = decoded;
        }
        return true;
      case CMD_DISCONNECT_IDS:
        return disconnectCompositeIdsOnIoThread(cmd.intArrayArg);
      case CMD_ADAPTER_RESET:
        return performWipeAndReinitialize();
      case CMD_DEVICE_RESET:
        return performDeviceResetOnIoThread(cmd.targetDevId, cmd.intArg);
      case CMD_QUERY_HANDLE:
        if (!isDeviceConnected(cmd.targetDevId)) {
          return false;
        }
        return queryRemoteHandleAndWait(cmd.targetDevId, cmd.intArg, null, NAME_QUERY_TIMEOUT_MS);
      case CMD_QUERY_BATTERY:
        if (!isDeviceConnected(cmd.targetDevId)) {
          return false;
        }
        return queryRemoteHandleAndWait(
            cmd.targetDevId, PsLinkCdcCodec.HANDLE_BATTERY_STATUS, null, GDP_QUERY_TIMEOUT_MS);
      case CMD_WRITE_NAME:
        return writeDeviceNameOnIoThread(cmd.targetDevId, cmd.intArg, cmd.stringArg);
      case CMD_WRITE_EQ_BANDS:
        return writeEqBandsOnIoThread(cmd.targetDevId, cmd.intArg, cmd.intArrayArg);
      case CMD_WRITE_EQ_NAME:
        return writeEqNameOnIoThread(
            cmd.targetDevId, cmd.intArg, cmd.intArrayArg[0], cmd.stringArg);
      default:
        return false;
    }
  }

  private void flushPendingAudioWrites() {
    Boolean mute;
    int muteTarget;
    boolean muteIsRetry;
    Integer speaker;
    int speakerTarget;
    Integer sidetone;
    int sidetoneTarget;
    Integer eqPreset;
    int eqPresetTarget;

    synchronized (stateLock) {
      speaker = pendingSpeakerVolume;
      speakerTarget = pendingSpeakerTarget;
      pendingSpeakerVolume = null;
      if (speaker != null && !connectedTargetsForDevIdLocked(speakerTarget).isEmpty()) {
        currentSpeakerVolume = PsLinkReports.clampLevel(speaker.intValue());
      }

      sidetone = pendingSidetoneVolume;
      sidetoneTarget = pendingSidetoneTarget;
      pendingSidetoneVolume = null;
      if (sidetone != null && !connectedTargetsForDevIdLocked(sidetoneTarget).isEmpty()) {
        currentSidetoneVolume = PsLinkReports.clampLevel(sidetone.intValue());
        sidetoneSuppressUntilMs = clock.nowMs() + SIDETONE_ECHO_SUPPRESS_MS;
      }

      eqPreset = pendingEqPreset;
      eqPresetTarget = pendingEqPresetTarget;
      pendingEqPreset = null;
      if (eqPreset != null && !connectedTargetsForDevIdLocked(eqPresetTarget).isEmpty()) {
        currentEqPreset = PsLinkReports.clampPreset(eqPreset.intValue());
      }

      mute = pendingMute;
      muteTarget = pendingMuteTarget;
      muteIsRetry = pendingMuteIsRetry;
      pendingMute = null;
      pendingMuteIsRetry = false;
      if (mute != null) {
        boolean wanted = mute.booleanValue();
        for (ConnectedDevice dev : connectedTargetsForDevIdLocked(muteTarget)) {
          if (!(dev.muteRequired && !wanted)) {
            currentMute = wanted;
            break;
          }
        }
      }
    }

    if (speaker != null && !isIoStopped()) {
      applySpeakerVolume(speaker.intValue(), speakerTarget);
    }
    if (sidetone != null && !isIoStopped()) {
      applySidetoneVolume(sidetone.intValue(), sidetoneTarget);
    }
    if (eqPreset != null && !isIoStopped()) {
      applyEqPreset(eqPreset.intValue(), eqPresetTarget);
    }
    if (mute != null && !isIoStopped()) {
      applyMuteState(mute.booleanValue(), muteTarget, muteIsRetry);
    }
  }

  private void applySpeakerVolume(int level, int targetDevId) {
    int clamped = PsLinkReports.clampLevel(level);
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return;
    }
    byte[] payload = new byte[] {(byte) clamped};
    for (ConnectedDevice dev : targets) {
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              dev.remoteDevId, PsLinkCdcCodec.HANDLE_SPEAKER_VOLUME, payload))) {
        drainBrief(200L);
      }
    }
  }

  private void applySidetoneVolume(int level, int targetDevId) {
    int clamped = PsLinkReports.clampLevel(level);
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return;
    }
    synchronized (stateLock) {
      sidetoneSuppressUntilMs = clock.nowMs() + SIDETONE_ECHO_SUPPRESS_MS;
    }
    byte[] payload = new byte[] {(byte) clamped};
    for (ConnectedDevice dev : targets) {
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              dev.remoteDevId, PsLinkCdcCodec.HANDLE_SIDETONE_VOLUME, payload))) {
        drainBrief(200L);
      }
    }
  }

  private void applyEqPreset(int preset, int targetDevId) {
    int clamped = PsLinkReports.clampPreset(preset);
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return;
    }
    byte[] payload = new byte[] {(byte) EQ_SUB_PRESET, (byte) clamped};
    for (ConnectedDevice dev : targets) {
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              dev.remoteDevId, PsLinkCdcCodec.HANDLE_EQ_CTRL, payload))) {
        drainBrief(200L);
      }
    }
    int firstDevId = targets.get(0).remoteDevId;
    if (isDeviceConnected(firstDevId)) {
      queryRemoteHandleAndWait(
          firstDevId,
          PsLinkCdcCodec.HANDLE_EQ_CTRL,
          new byte[] {(byte) EQ_SUB_BANDS, (byte) clamped},
          GDP_QUERY_TIMEOUT_MS);
    }
  }

  private void applyMuteState(boolean muted, int targetDevId, boolean isRetry) {
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return;
    }
    byte[] payload = new byte[] {(byte) (muted ? 0x01 : 0x00)};
    for (ConnectedDevice dev : targets) {
      boolean skip;
      synchronized (stateLock) {
        skip = dev.muteRequired && !muted;
        if (!skip && !isRetry) {
          lastSentMute = Boolean.valueOf(muted);
          lastSentMuteSlot = targetDevId;
          lastSentMuteDeadlineMs = clock.nowMs() + MUTE_ECHO_RETRY_WINDOW_MS;
          muteRetryUsed = false;
        }
      }
      if (skip) {
        continue;
      }
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              dev.remoteDevId, PsLinkCdcCodec.HANDLE_MUTE_FEATURES, payload))) {
        drainBrief(200L);
      }
    }
  }

  private boolean writeDeviceNameOnIoThread(int targetDevId, int slot, String name) {
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return false;
    }
    // Truncate to 61 UTF-8 bytes so the trailing NUL fits within the 62-byte wire name limit.
    byte[] nameBytes = PsLinkReports.truncateUtf8(name, PsLinkReports.MAX_NAME_BYTES - 1);
    byte[] raw = Arrays.copyOf(nameBytes, nameBytes.length + 1);
    List<byte[]> chunks =
        PsLinkCdcCodec.chunkWithCountdown(raw, PsLinkCdcCodec.DEVICE_NAME_CHUNK_SIZE);
    boolean allSent = true;
    for (ConnectedDevice dev : targets) {
      for (byte[] chunk : chunks) {
        if (!writeFrame(
            PsLinkCdcCodec.buildGdpRemoteWrite(
                dev.remoteDevId, PsLinkCdcCodec.HANDLE_DEVICE_NAME, chunk))) {
          allSent = false;
          break;
        }
      }
      if (allSent) {
        drainBrief(100L);
      }
    }
    if (allSent) {
      String storedName = new String(nameBytes, StandardCharsets.UTF_8);
      synchronized (stateLock) {
        DiscoveredClient slotClient = PsLinkReports.isValidSlot(slot) ? hidSlots[slot] : null;
        if (slotClient != null) {
          slotClient.deviceName = storedName;
        }
        for (ConnectedDevice dev : targets) {
          if (dev.client != null) {
            dev.client.deviceName = storedName;
          }
        }
      }
    }
    return allSent;
  }

  private boolean writeEqBandsOnIoThread(int targetDevId, int preset, int[] bands) {
    if (preset < PsLinkReports.EQ_USER_PRESET_FIRST || preset >= PsLinkReports.EQ_PRESET_COUNT) {
      return false;
    }
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return false;
    }
    byte[] payload = new byte[5];
    payload[0] = (byte) EQ_SUB_BANDS;
    payload[1] = (byte) preset;
    packEqBands(payload, 2, bands);
    boolean allSent = true;
    for (ConnectedDevice dev : targets) {
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              dev.remoteDevId, PsLinkCdcCodec.HANDLE_EQ_CTRL, payload))) {
        drainBrief(200L);
      } else {
        allSent = false;
      }
    }
    return allSent;
  }

  private boolean writeEqNameOnIoThread(int targetDevId, int preset, int slot, String name) {
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return false;
    }
    byte[] utf8 = PsLinkReports.truncateUtf8(name, PsLinkReports.MAX_NAME_BYTES);
    // Wire format is N + 4 bytes: [0x02, preset, 0x00, utf8..., 0x00].
    byte[] payload = new byte[utf8.length + 4];
    payload[0] = (byte) EQ_SUB_NAME;
    payload[1] = (byte) preset;
    payload[2] = 0x00;
    System.arraycopy(utf8, 0, payload, 3, utf8.length);
    payload[3 + utf8.length] = 0x00;

    boolean allSent = true;
    boolean anySent = false;
    for (ConnectedDevice dev : targets) {
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              dev.remoteDevId, PsLinkCdcCodec.HANDLE_EQ_CTRL, payload))) {
        anySent = true;
        drainBrief(200L);
      } else {
        allSent = false;
      }
    }
    if (anySent) {
      String stored = new String(utf8, StandardCharsets.UTF_8);
      synchronized (stateLock) {
        eqPresetNames[preset] = stored;
        if (PsLinkReports.isValidSlot(slot)) {
          selectedEqNamePreset[slot] = preset;
        }
      }
    }
    return allSent;
  }

  private boolean performDeviceResetOnIoThread(int targetDevId, int param) {
    List<ConnectedDevice> targets = connectedTargetsForDevId(targetDevId);
    if (targets.isEmpty()) {
      return false;
    }
    byte[] payload = new byte[] {(byte) (param & 0xff)};
    boolean anySent = false;
    boolean allSent = true;
    for (ConnectedDevice dev : targets) {
      GdpWaiter waiter =
          new GdpWaiter(dev.remoteDevId, PsLinkCdcCodec.HANDLE_RESET_SETTINGS, -1, -1);
      gdpWaiters.add(waiter);
      try {
        if (!writeFrame(
            PsLinkCdcCodec.buildGdpRemoteWrite(
                dev.remoteDevId, PsLinkCdcCodec.HANDLE_RESET_SETTINGS, payload))) {
          allSent = false;
          continue;
        }
        anySent = true;
        waitUntil(() -> waiter.received, DEVICE_INFO_TIMEOUT_MS);
      } finally {
        gdpWaiters.remove(waiter);
      }
    }
    if (anySent && param == 0x00) {
      boolean isAudio;
      int queryDevId = 0;
      synchronized (stateLock) {
        ConnectedDevice first = targets.get(0);
        isAudio =
            first.client != null
                && PsLinkReports.isAudioDeviceCategory(first.client.deviceCategory);
        if (isAudio) {
          eqBands = new int[PsLinkReports.EQ_PRESET_COUNT][];
          eqPresetNames = createEmptyPresetNames();
          queryDevId = first.remoteDevId;
        }
      }
      if (isAudio) {
        drainForDuration(DEVICE_RESET_SETTLE_MS);
        if (isDeviceConnected(queryDevId)) {
          queryAudioState(queryDevId);
        }
      }
    }
    return allSent;
  }

  private boolean performWipeAndReinitialize() {
    if (hasAnyConnectedDevice()) {
      disconnectAllDevicesOnIoThread(false);
      drainForDuration(DISCONNECT_DRAIN_MS);
    }
    synchronized (stateLock) {
      resetRuntimeStateLocked(false);
      pairingData = new ArrayList<>();
      pairingDataLoaded = false;
      needsPdWriteBack = false;
    }
    boolean v2Wiped = writePairingRegion(false, new byte[0], PD_WRITE_TIMEOUT_MS);
    boolean legacyWiped = true;
    if (legacyPdPresent || legacyPdReadUncertain) {
      legacyWiped = wipeLegacyPairingRegion();
      if (legacyWiped) {
        legacyPdPresent = false;
        legacyPdReadUncertain = false;
      } else if (!legacyPdPresent) {
        // An adapter without a legacy PD region may reject 0xf00e writes after an uncertain read.
        logger.warn("Legacy pairing-data wipe returned failure after uncertain read");
      }
    }
    if (!sendResetAndWait()) {
      logger.warn("Adapter reset failed during factory wipe");
      return false;
    }
    boolean configured = configureAdapterPostReset();
    synchronized (stateLock) {
      discoveredClients.clear();
      Arrays.fill(hidSlots, null);
      lastMacsConnected.clear();
      userDisconnectedAddrs.clear();
      lastDisconnectTimeMs = 0L;
      lastHidDisconnectTimeMs = 0L;
      lastHidDisconnectClients.clear();
      pairingButtonHeld = false;
      pairingButtonHoldStartMs = 0L;
      pairingButtonDisconnected = false;
      if (configured && !closed && !stopEventLoopRequested) {
        hostState = STATE_SEARCHING;
      }
    }
    return v2Wiped && legacyWiped && configured;
  }

  // --- Adapter init, reset, and NVRAM pairing data ---

  private boolean flushStaleRx() {
    for (int idx = 0; idx < FLUSH_MAX_FRAMES; idx++) {
      if (isIoStopped()) {
        return false;
      }
      byte[] frame = readRawFrame(FLUSH_READ_MS);
      if (frame == null || frame.length == 0) {
        return !isIoStopped();
      }
    }
    return !isIoStopped();
  }

  private boolean sendResetAndWait() {
    boolean prevSuppress = suppressEventDispatch;
    suppressEventDispatch = true;
    sawResetResp = false;
    sawResetComplete = false;
    try {
      if (!writeFrame(PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_RESET, null))) {
        return false;
      }
      waitUntil(() -> sawResetResp, RESET_TIMEOUT_MS);
      if (!sawResetResp) {
        return false;
      }
      if (!sawResetComplete) {
        waitUntil(() -> sawResetComplete, RESET_TIMEOUT_MS);
      }
      return sawResetComplete;
    } finally {
      suppressEventDispatch = prevSuppress;
    }
  }

  private boolean configureAdapterPostReset() {
    synchronized (stateLock) {
      pairingEnabled = false;
      pairingDeadlineMs = 0L;
      pairingData = new ArrayList<>();
      pairingDataLoaded = false;
      needsPdWriteBack = false;
    }
    byte bufCount = (byte) PsLinkCdcCodec.DATA_BLOCK_BUFF_COUNT;
    if (!sendHciFrameAndWait(
        PsLinkCdcCodec.buildHciCommand(
            PsLinkCdcCodec.HCI_CMD_CONF_DATA_BUFFERS,
            new byte[] {bufCount, bufCount, bufCount, bufCount}),
        PsLinkCdcCodec.HCI_CMD_CONF_DATA_BUFFERS,
        CMD_RESP_TIMEOUT_MS)) {
      return false;
    }
    if (!sendHciFrameAndWait(
        PsLinkCdcCodec.buildHciCommand(
            PsLinkCdcCodec.HCI_CMD_SET_SUPPORTED_FEATURES,
            new byte[] {(byte) PsLinkCdcCodec.SUPPORTED_FEATURES_DEFAULT}),
        PsLinkCdcCodec.HCI_CMD_SET_SUPPORTED_FEATURES,
        CMD_RESP_TIMEOUT_MS)) {
      return false;
    }

    boolean v2AlreadyRead = readAndMigrateLegacyPairingData();
    if (isIoStopped()) {
      return false;
    }
    if (!v2AlreadyRead) {
      PdReadResult v2 = readPairingRegion(false, PD_READ_TIMEOUT_MS);
      if (v2.ok) {
        List<PsLinkCdcCodec.PairingEntry> parsed = PsLinkCdcCodec.parsePairingData(v2.data);
        synchronized (stateLock) {
          pairingData = parsed;
          pairingDataLoaded = true;
        }
      } else {
        logger.warn("v2 pairing-data read did not complete (status: " + v2.status + ")");
      }
      if (isIoStopped()) {
        return false;
      }
    }

    if (!sendHciFrameAndWait(
        PsLinkCdcCodec.buildSetMacCommand(adapterMac),
        PsLinkCdcCodec.HCI_CMD_SET_MAC,
        CMD_RESP_TIMEOUT_MS)) {
      return false;
    }
    if (!sendHciFrameAndWait(
        PsLinkCdcCodec.buildSetDiscoveryDataCommand(hostUuidBe, hostSessionId, false),
        PsLinkCdcCodec.HCI_CMD_SET_DISC_DATA,
        CMD_RESP_TIMEOUT_MS)) {
      return false;
    }
    if (!sendHciFrameAndWait(
        PsLinkCdcCodec.buildSetConnectionDataCommand(hostUuidBe, hostSessionId, false, 0),
        PsLinkCdcCodec.HCI_CMD_SET_CONNECT_DATA,
        CMD_RESP_TIMEOUT_MS)) {
      return false;
    }
    if (!sendHciFrameAndWait(
        PsLinkCdcCodec.buildEnableDiscoveryCommand(PsLinkCdcCodec.DISCOVERY_BACKOFF_MS),
        PsLinkCdcCodec.HCI_CMD_ENABLE_DISC,
        CMD_RESP_TIMEOUT_MS)) {
      return false;
    }
    return sendHciFrameAndWait(
        PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH, null),
        PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH,
        ALLOW_SEARCH_TIMEOUT_MS);
  }

  /**
   * Reads legacy v1 pairing data and safely migrates missing MACs into v2 NVRAM. Never wipes the
   * legacy region on any read/write timeout, non-OK status, or read-back mismatch. Returns true if
   * v2 pairing data was already freshly read into memory.
   */
  private boolean readAndMigrateLegacyPairingData() {
    PdReadResult legacy = readPairingRegion(true, PD_READ_TIMEOUT_MS);
    if (!legacy.ok) {
      legacyPdPresent = false;
      legacyPdReadUncertain = legacy.timedOut;
      return false;
    }
    legacyPdReadUncertain = false;
    List<Integer> legacyMacs = PsLinkCdcCodec.parseLegacyPairingData(legacy.data);
    if (legacyMacs == null || legacyMacs.isEmpty()) {
      legacyPdPresent = false;
      return false;
    }
    legacyPdPresent = true;

    PdReadResult v2 = readPairingRegion(false, PD_READ_TIMEOUT_MS);
    if (!v2.ok) {
      logger.warn("Aborting legacy pairing migration: v2 read failed (status: " + v2.status + ")");
      return false;
    }
    List<PsLinkCdcCodec.PairingEntry> existing = PsLinkCdcCodec.parsePairingData(v2.data);
    synchronized (stateLock) {
      pairingData = existing;
      pairingDataLoaded = true;
    }

    List<PsLinkCdcCodec.PairingEntry> merged = new ArrayList<>(existing.size() + legacyMacs.size());
    Set<Integer> seen = new HashSet<>();
    for (PsLinkCdcCodec.PairingEntry entry : existing) {
      if (entry.macAddress == 0 || entry.macAddress == -1) {
        continue;
      }
      merged.add(entry);
      seen.add(Integer.valueOf(entry.macAddress));
    }
    int added = 0;
    for (Integer macObj : legacyMacs) {
      int mac = macObj.intValue();
      if (mac == 0 || mac == -1 || seen.contains(macObj)) {
        continue;
      }
      merged.add(new PsLinkCdcCodec.PairingEntry(mac, mac, 0));
      seen.add(macObj);
      added++;
    }

    if (added == 0) {
      if (wipeLegacyPairingRegion()) {
        legacyPdPresent = false;
      }
      return true;
    }

    byte[] encoded = PsLinkCdcCodec.encodePairingData(merged, true);
    if (!writePairingRegion(false, encoded, PD_WRITE_TIMEOUT_MS)) {
      logger.warn("Aborting legacy pairing wipe: v2 write failed");
      synchronized (stateLock) {
        // NVRAM state is uncertain after a failed write; force a re-read before future write-back.
        pairingDataLoaded = false;
      }
      return true;
    }
    PdReadResult verify = readPairingRegion(false, PD_READ_TIMEOUT_MS);
    if (!verify.ok) {
      logger.warn("Aborting legacy pairing wipe: v2 read-back failed");
      synchronized (stateLock) {
        // NVRAM may already contain merged entries while pairingData still holds existing.
        pairingDataLoaded = false;
      }
      return true;
    }
    List<PsLinkCdcCodec.PairingEntry> persisted = PsLinkCdcCodec.parsePairingData(verify.data);
    synchronized (stateLock) {
      pairingData = persisted;
      pairingDataLoaded = true;
    }
    if (!containsAllMacs(persisted, seen)) {
      logger.warn("Aborting legacy pairing wipe: v2 read-back missing migrated entries");
      return true;
    }
    if (wipeLegacyPairingRegion()) {
      legacyPdPresent = false;
    }
    return true;
  }

  private boolean wipeLegacyPairingRegion() {
    byte[] wipe = PsLinkCdcCodec.buildLegacyPairingWipeBuffer();
    return writePairingRegion(true, wipe, PD_WRITE_TIMEOUT_MS);
  }

  private PdReadResult readPairingRegion(boolean legacy, long timeoutMs) {
    final PdTransferState state = legacy ? legacyPdState : v2PdState;
    int ctrlHandle =
        legacy ? PsLinkCdcCodec.HANDLE_LEGACY_PD_CMD_CONTROL : PsLinkCdcCodec.HANDLE_PD_CMD_CONTROL;
    state.resetRead();
    byte[] req = PsLinkCdcCodec.buildPdControlPayload(PsLinkCdcCodec.PD_EVT_REQUEST_REPORT, 0);
    if (!writeFrame(PsLinkCdcCodec.buildGdpLocalWrite(ctrlHandle, req))) {
      return new PdReadResult(false, false, -1, null);
    }
    waitUntil(() -> state.readDone, timeoutMs);
    if (!state.readDone) {
      return new PdReadResult(false, true, -1, null);
    }
    return new PdReadResult(state.readOk, false, state.readStatus, state.readData);
  }

  private boolean writePairingRegion(boolean legacy, byte[] data, long timeoutMs) {
    final PdTransferState state = legacy ? legacyPdState : v2PdState;
    int ctrlHandle =
        legacy ? PsLinkCdcCodec.HANDLE_LEGACY_PD_CMD_CONTROL : PsLinkCdcCodec.HANDLE_PD_CMD_CONTROL;
    int dataHandle =
        legacy ? PsLinkCdcCodec.HANDLE_LEGACY_PD_LD_WRITE : PsLinkCdcCodec.HANDLE_PD_LD_WRITE;
    synchronized (stateLock) {
      writingPairingData = true;
    }
    try {
      state.resetWrite();
      byte[] startPayload =
          PsLinkCdcCodec.buildPdControlPayload(PsLinkCdcCodec.PD_EVT_START_TRANSFER, data.length);
      if (!writeFrame(PsLinkCdcCodec.buildGdpLocalWrite(ctrlHandle, startPayload))) {
        return false;
      }
      waitUntil(() -> state.startDone, timeoutMs);
      if (!state.startDone || state.startStatus != PsLinkCdcCodec.PD_STATUS_OK) {
        return false;
      }
      List<byte[]> chunks =
          PsLinkCdcCodec.chunkWithCountdown(data, PsLinkCdcCodec.PD_MAX_CHUNK_SIZE);
      for (byte[] chunk : chunks) {
        if (!writeFrame(PsLinkCdcCodec.buildGdpLocalWrite(dataHandle, chunk))) {
          return false;
        }
      }
      waitUntil(() -> state.writeDone, timeoutMs);
      return state.writeDone && state.writeStatus == PsLinkCdcCodec.PD_STATUS_OK;
    } finally {
      synchronized (stateLock) {
        writingPairingData = false;
      }
    }
  }

  private void flushPairingDataWriteBack() {
    boolean loaded;
    List<PsLinkCdcCodec.PairingEntry> snapshot;
    synchronized (stateLock) {
      if (!needsPdWriteBack) {
        return;
      }
      needsPdWriteBack = false;
      loaded = pairingDataLoaded;
      snapshot = new ArrayList<>(pairingData);
    }
    if (!loaded) {
      // Retry reading v2 NVRAM once before writing so a failed startup read never overwrites
      // existing pairings with an incomplete in-memory table.
      PdReadResult reload = readPairingRegion(false, PD_READ_TIMEOUT_MS);
      if (isIoStopped()) {
        return;
      }
      if (!reload.ok) {
        logger.warn(
            "Skipping v2 pairing-data write-back: NVRAM read failed (status: "
                + reload.status
                + ")");
        return;
      }
      List<PsLinkCdcCodec.PairingEntry> persisted = PsLinkCdcCodec.parsePairingData(reload.data);
      synchronized (stateLock) {
        List<PsLinkCdcCodec.PairingEntry> merged = mergePairingEntries(pairingData, persisted);
        pairingData = merged;
        pairingDataLoaded = true;
        needsPdWriteBack = false;
        if (merged.equals(persisted)) {
          return;
        }
        snapshot = new ArrayList<>(merged);
      }
    }
    byte[] encoded = PsLinkCdcCodec.encodePairingData(snapshot, false);
    if (encoded.length == 0) {
      return;
    }
    if (!writePairingRegion(false, encoded, PD_WRITE_TIMEOUT_MS)) {
      logger.warn("Failed to persist v2 pairing data to adapter NVRAM");
    }
  }

  private void storePairingIdLocked(int macAddress, int pairingId, int category) {
    if (macAddress == 0 || macAddress == -1 || pairingId == 0) {
      return;
    }
    PsLinkCdcCodec.PairingEntry head =
        new PsLinkCdcCodec.PairingEntry(macAddress, pairingId, category);
    List<PsLinkCdcCodec.PairingEntry> updated = new ArrayList<>(pairingData.size() + 1);
    updated.add(head);
    for (PsLinkCdcCodec.PairingEntry existing : pairingData) {
      if (existing.macAddress != macAddress) {
        updated.add(existing);
      }
    }
    // Skip NVRAM rewrite when the MRU list matches a cleanly loaded table to avoid flash wear on
    // every reconnect; if NVRAM was never loaded, allow one reload-and-merge attempt on reconnect.
    if (pairingDataLoaded && updated.equals(pairingData)) {
      return;
    }
    pairingData = updated;
    needsPdWriteBack = true;
  }

  // --- Pairing, connect, disconnect, and post-connect ---

  private boolean enterPairingModeOnIoThread() {
    long now = clock.nowMs();
    synchronized (stateLock) {
      if (hostState == STATE_IDLE || hostState == STATE_INITIALIZING) {
        return false;
      }
      if (hostState == STATE_PAIRING) {
        pairingDeadlineMs = now + PAIRING_TIMEOUT_MS;
        userDisconnectedAddrs.clear();
        return true;
      }
      pairingEnabled = true;
      pairingDeadlineMs = now + PAIRING_TIMEOUT_MS;
      hostState = STATE_PAIRING;
      userDisconnectedAddrs.clear();
    }
    boolean discOk =
        sendHciFrameAndWait(
            PsLinkCdcCodec.buildSetDiscoveryDataCommand(hostUuidBe, hostSessionId, true),
            PsLinkCdcCodec.HCI_CMD_SET_DISC_DATA,
            CMD_RESP_TIMEOUT_MS);
    boolean searchOk =
        sendHciFrameAndWait(
            PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH, null),
            PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH,
            ALLOW_SEARCH_TIMEOUT_MS);
    return discOk && searchOk;
  }

  private boolean connectToClientOnIoThread(DiscoveredClient client) {
    if (client == null || client.isLegacy || isIoStopped()) {
      return false;
    }
    synchronized (stateLock) {
      if (hostState == STATE_IDLE) {
        return false;
      }
      hostState = STATE_CONNECTING;
    }
    boolean sent = false;
    try {
      sent = sendConnectToClient(client, false);
      return sent;
    } finally {
      if (!sent) {
        synchronized (stateLock) {
          pendingConnectMacs.remove(Integer.valueOf(client.macAddress));
          exitConnectingStateLocked();
        }
      }
    }
  }

  private boolean sendConnectToClient(DiscoveredClient client, boolean acceptIncoming) {
    int pairingId;
    boolean pairing;
    Integer macKey = Integer.valueOf(client.macAddress);
    synchronized (stateLock) {
      pendingConnectMacs.add(macKey);
      pairingId = storedPairingIdLocked(client);
      pairing = pairingEnabled;
    }
    boolean sent = false;
    try {
      if (!writeFrame(
          PsLinkCdcCodec.buildSetConnectionDataCommand(
              hostUuidBe, hostSessionId, pairing, pairingId))) {
        return false;
      }
      if (!writeFrame(PsLinkCdcCodec.buildConnectCommand(client.macAddress, acceptIncoming))) {
        return false;
      }
      sent = true;
      return true;
    } finally {
      if (!sent) {
        synchronized (stateLock) {
          pendingConnectMacs.remove(macKey);
        }
      }
    }
  }

  private boolean disconnectCompositeIdsOnIoThread(int[] compositeIds) {
    if (compositeIds == null || compositeIds.length == 0) {
      return false;
    }
    boolean allSent = true;
    for (int compositeId : compositeIds) {
      if (writeFrame(PsLinkCdcCodec.buildDisconnectCommand(compositeId))) {
        drainForDuration(DISCONNECT_DRAIN_MS);
      } else {
        allSent = false;
      }
    }
    return allSent;
  }

  private void disconnectAllDevicesOnIoThread(boolean recordLastMacs) {
    int[] compositeIds;
    synchronized (stateLock) {
      List<ConnectedDevice> snapshot = new ArrayList<>(connectedDevices.values());
      if (recordLastMacs) {
        lastMacsConnected.clear();
        for (ConnectedDevice dev : snapshot) {
          if (dev.client != null) {
            lastMacsConnected.add(Integer.valueOf(dev.client.macAddress));
          }
        }
      }
      compositeIds = uniqueCompositeIds(snapshot);
    }
    for (int compositeId : compositeIds) {
      if (writeFrame(PsLinkCdcCodec.buildDisconnectCommand(compositeId))) {
        drainBrief(DISCONNECT_DRAIN_MS);
      }
    }
  }

  private void sendCombinedRescheduleAndWait(long timeoutMs) {
    List<PsLinkCdcCodec.RtConfig> configs = new ArrayList<>();
    synchronized (stateLock) {
      if (connectedDevices.isEmpty()) {
        return;
      }
      // connectedDevices is a TreeMap keyed by remoteDevId, so merge order is deterministic.
      for (ConnectedDevice dev : connectedDevices.values()) {
        if (dev.rtInfo == null || dev.rtInfo.length == 0) {
          continue;
        }
        int dstRemap = dev.coupledGroupAddress != 0 ? dev.compositeId : dev.remoteDevId;
        PsLinkCdcCodec.RtConfig parsed =
            PsLinkCdcCodec.parseRtConfig(dev.rtInfo, dev.remoteDevId, dstRemap);
        if (parsed != null) {
          configs.add(parsed);
        }
      }
    }
    if (configs.isEmpty()) {
      return;
    }
    byte[] encoded = PsLinkCdcCodec.encodeRtConfig(PsLinkCdcCodec.combineRtConfigs(configs));
    HciWaiter waiter = new HciWaiter(PsLinkCdcCodec.HCI_EVT_TRANSACTION_RESCHEDULED);
    rescheduleWaiters.add(waiter);
    try {
      if (writeFrame(
          PsLinkCdcCodec.buildHciCommand(PsLinkCdcCodec.HCI_CMD_RESCHEDULE_TRANSACTION, encoded))) {
        waitUntil(() -> waiter.received, timeoutMs);
      }
    } finally {
      rescheduleWaiters.remove(waiter);
    }
  }

  private void runSinglePostConnect(
      int remoteDevId, DiscoveredClient client, boolean isCoupled, boolean isGamepad) {
    long rtTimeout = isCoupled ? 500L : 200L;
    sendCombinedRescheduleAndWait(rtTimeout);
    if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
      return;
    }
    int pairingId = storedPairingId(client);
    if (writeFrame(
        PsLinkCdcCodec.buildGdpRemoteWrite(
            remoteDevId,
            PsLinkCdcCodec.HANDLE_DEVICE_INFO,
            PsLinkCdcCodec.buildHostDeviceInfoPayload(pairingId)))) {
      drainBrief(rtTimeout);
    }
    if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
      return;
    }
    queryRemoteHandleAndWait(
        remoteDevId, PsLinkCdcCodec.HANDLE_DEVICE_INFO, null, DEVICE_INFO_TIMEOUT_MS);
    if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
      return;
    }
    queryRemoteHandleAndWait(
        remoteDevId, PsLinkCdcCodec.HANDLE_BATTERY_STATUS, null, GDP_QUERY_TIMEOUT_MS);
    if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
      return;
    }
    // Fetch 0xfe00 capabilities before queryAudioState so dev.hasSidetone is populated.
    queryRemoteHandleAndWait(
        remoteDevId, PsLinkCdcCodec.HANDLE_GET_DATA, null, GDP_QUERY_TIMEOUT_MS);
    if (!isGamepad && isDeviceConnected(remoteDevId) && !isIoStopped()) {
      queryAudioState(remoteDevId);
    }
  }

  private void runCoupledGroupPostConnect(int groupAddr) {
    sendCombinedRescheduleAndWait(1000L);
    List<ConnectedDevice> group = connectedGroupSorted(groupAddr);
    if (group.isEmpty() || isIoStopped()) {
      return;
    }
    // Exchange host/device info (0xfe01) with every member first.
    for (ConnectedDevice member : group) {
      if (!isDeviceConnected(member.remoteDevId) || isIoStopped()) {
        continue;
      }
      int pairingId = storedPairingId(member.client);
      if (writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(
              member.remoteDevId,
              PsLinkCdcCodec.HANDLE_DEVICE_INFO,
              PsLinkCdcCodec.buildHostDeviceInfoPayload(pairingId)))) {
        drainBrief(200L);
      }
      if (isDeviceConnected(member.remoteDevId) && !isIoStopped()) {
        queryRemoteHandleAndWait(
            member.remoteDevId, PsLinkCdcCodec.HANDLE_DEVICE_INFO, null, DEVICE_INFO_TIMEOUT_MS);
      }
    }
    // Query battery and capabilities for every member before marking audio ready.
    for (ConnectedDevice member : group) {
      if (!isDeviceConnected(member.remoteDevId) || isIoStopped()) {
        continue;
      }
      queryRemoteHandleAndWait(
          member.remoteDevId, PsLinkCdcCodec.HANDLE_BATTERY_STATUS, null, GDP_QUERY_TIMEOUT_MS);
      if (isDeviceConnected(member.remoteDevId) && !isIoStopped()) {
        queryRemoteHandleAndWait(
            member.remoteDevId, PsLinkCdcCodec.HANDLE_GET_DATA, null, GDP_QUERY_TIMEOUT_MS);
      }
    }
    int primaryDevId = group.get(0).remoteDevId;
    if (isDeviceConnected(primaryDevId) && !isIoStopped()) {
      queryAudioState(primaryDevId);
    }
    if (group.size() >= 2
        && anyCoupledAudioCategory(group)
        && isDeviceConnected(primaryDevId)
        && !isIoStopped()) {
      queryRemoteHandleAndWait(
          primaryDevId, PsLinkCdcCodec.HANDLE_COUPLE_CLIENT_INFO, null, COUPLE_INFO_TIMEOUT_MS);
    }
  }

  private void queryAudioState(int remoteDevId) {
    boolean wantSidetone;
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(remoteDevId));
      if (dev == null) {
        return;
      }
      int category = dev.client != null ? dev.client.deviceCategory : 0;
      if (category == PsLinkReports.CATEGORY_GAMEPAD) {
        return;
      }
      wantSidetone = PsLinkReports.supportsSidetone(category) || dev.hasSidetone;
    }

    queryRemoteHandleAndWait(
        remoteDevId, PsLinkCdcCodec.HANDLE_SPEAKER_VOLUME, null, GDP_QUERY_TIMEOUT_MS);
    if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
      return;
    }
    queryRemoteHandleAndWait(
        remoteDevId,
        PsLinkCdcCodec.HANDLE_EQ_CTRL,
        new byte[] {(byte) EQ_SUB_PRESET},
        GDP_QUERY_TIMEOUT_MS);
    for (int preset = 0; preset < PsLinkReports.EQ_PRESET_COUNT; preset++) {
      if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
        return;
      }
      queryRemoteHandleAndWait(
          remoteDevId,
          PsLinkCdcCodec.HANDLE_EQ_CTRL,
          new byte[] {(byte) EQ_SUB_BANDS, (byte) preset},
          GDP_QUERY_TIMEOUT_MS);
    }
    for (int preset = PsLinkReports.EQ_USER_PRESET_FIRST;
        preset < PsLinkReports.EQ_PRESET_COUNT;
        preset++) {
      if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
        return;
      }
      queryRemoteHandleAndWait(
          remoteDevId,
          PsLinkCdcCodec.HANDLE_EQ_CTRL,
          new byte[] {(byte) EQ_SUB_NAME, (byte) preset},
          GDP_QUERY_TIMEOUT_MS);
    }
    if (!isDeviceConnected(remoteDevId) || isIoStopped()) {
      return;
    }
    queryRemoteHandleAndWait(
        remoteDevId, PsLinkCdcCodec.HANDLE_MUTE_FEATURES, null, GDP_QUERY_TIMEOUT_MS);
    if (wantSidetone && isDeviceConnected(remoteDevId) && !isIoStopped()) {
      queryRemoteHandleAndWait(
          remoteDevId, PsLinkCdcCodec.HANDLE_SIDETONE_VOLUME, null, GDP_QUERY_TIMEOUT_MS);
    }
    synchronized (stateLock) {
      if (connectedDevices.containsKey(Integer.valueOf(remoteDevId))) {
        hadFirstAudioState = true;
      }
    }
  }

  // --- RX framing, long-message reassembly, and dispatch ---

  private void processIncomingFrame(byte[] initialFrame) {
    ArrayDeque<byte[]> work = new ArrayDeque<>();
    work.addLast(initialFrame);
    int dispatched = 0;
    while (!work.isEmpty() && !isIoStopped()) {
      if (dispatched >= MAX_INLINE_DISPATCH) {
        while (!work.isEmpty()) {
          deferredFrames.addFirst(work.pollLast());
        }
        return;
      }
      byte[] frame = work.pollFirst();
      if (frame == null || frame.length == 0) {
        continue;
      }
      dispatched++;
      if ((frame[0] & PsLinkCdcCodec.MSG_FLAG_LONG) != 0) {
        frame = reassembleLongMessage(frame, work);
        if (frame == null || frame.length == 0) {
          continue;
        }
      }
      int type = frame[0] & PsLinkCdcCodec.MSG_TYPE_MASK;
      if (type == PsLinkCdcCodec.HCI_TYPE_COMMAND) {
        handleHciCommandResponse(frame);
      } else if (type == PsLinkCdcCodec.HCI_TYPE_EVENT) {
        handleHciEvent(frame);
      } else if (type == PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK) {
        handleDataBlock(frame);
      } else if (type == PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK_CREDIT) {
        handleDataBlockCredit(frame, work);
      }
    }
  }

  private byte[] reassembleLongMessage(byte[] first, ArrayDeque<byte[]> work) {
    int type = first[0] & PsLinkCdcCodec.MSG_TYPE_MASK;
    if (first.length < 3) {
      ackFailedLongEvent(type, false, 0);
      return null;
    }
    boolean isFirst = (first[1] & PsLinkCdcCodec.LONG_MSG_FIRST_FLAG) != 0;
    if (!isFirst) {
      for (int idx = 0; idx < ORPHAN_DRAIN_MAX_FRAMES && !isIoStopped(); idx++) {
        byte[] next = readRawFrame(ORPHAN_DRAIN_READ_MS);
        if (next == null || next.length < 2) {
          break;
        }
        if ((next[0] & PsLinkCdcCodec.MSG_FLAG_LONG) == 0
            || (next[1] & PsLinkCdcCodec.LONG_MSG_FIRST_FLAG) != 0) {
          work.addFirst(next);
          break;
        }
      }
      ackFailedLongEvent(type, false, 0);
      return null;
    }
    int totalFrags = first[1] & PsLinkCdcCodec.LONG_MSG_COUNT_MASK;
    int subId = first[2] & 0xff;
    ByteArrayOutputStream assembled = new ByteArrayOutputStream();
    assembled.write(type);
    assembled.write(subId);
    if (first.length > 3) {
      assembled.write(first, 3, first.length - 3);
    }
    for (int seq = 1; seq < totalFrags; seq++) {
      byte[] next = readRawFrame(LONG_MSG_FRAG_TIMEOUT_MS);
      if (next == null || next.length < 2) {
        ackFailedLongEvent(type, true, subId);
        return null;
      }
      boolean validContinuation =
          (next[0] & PsLinkCdcCodec.MSG_FLAG_LONG) != 0
              && (next[0] & PsLinkCdcCodec.MSG_TYPE_MASK) == type
              && (next[1] & PsLinkCdcCodec.LONG_MSG_FIRST_FLAG) == 0
              && (next[1] & PsLinkCdcCodec.LONG_MSG_COUNT_MASK) == seq;
      if (!validContinuation) {
        work.addFirst(next);
        ackFailedLongEvent(type, true, subId);
        return null;
      }
      if (next.length > 2) {
        assembled.write(next, 2, next.length - 2);
      }
    }
    if (type == PsLinkCdcCodec.HCI_TYPE_EVENT) {
      lastLongMsgEventId = subId;
    }
    return assembled.toByteArray();
  }

  private void ackFailedLongEvent(int type, boolean isFirst, int firstSubId) {
    if (type != PsLinkCdcCodec.HCI_TYPE_EVENT || isIoStopped()) {
      return;
    }
    int eventId;
    if (isFirst && firstSubId != 0) {
      eventId = firstSubId;
    } else if (lastLongMsgEventId != 0) {
      eventId = lastLongMsgEventId;
    } else {
      eventId = PsLinkCdcCodec.HCI_EVT_DEVICE_DISCOVERED;
    }
    sendHciEventAck(eventId);
  }

  private void handleHciCommandResponse(byte[] frame) {
    if (frame.length < 2) {
      return;
    }
    int opcode = frame[1] & 0xff;
    int status = frame.length >= 3 ? (frame[2] & 0xff) : 0;
    if (status != 0) {
      logger.warn(String.format("HCI command 0x%02x returned status 0x%02x", opcode, status));
    }
    if (opcode == PsLinkCdcCodec.HCI_CMD_RESET) {
      sawResetResp = true;
    }
    markFirstHciWaiter(hciWaiters, opcode);
    if (opcode == PsLinkCdcCodec.HCI_CMD_CONNECT && status != 0 && !suppressEventDispatch) {
      handleConnectFailed();
    }
  }

  private void handleHciEvent(byte[] frame) {
    if (frame.length < 2) {
      return;
    }
    int eventId = frame[1] & 0xff;
    // Always ACK HCI events immediately before dispatching so the adapter never stalls.
    sendHciEventAck(eventId);
    if (eventId == PsLinkCdcCodec.HCI_EVT_RESET_COMPLETE) {
      sawResetComplete = true;
      return;
    }
    if (suppressEventDispatch) {
      return;
    }
    switch (eventId) {
      case PsLinkCdcCodec.HCI_EVT_DEVICE_DISCOVERED:
        handleDiscoveryEvent(frame);
        break;
      case PsLinkCdcCodec.HCI_EVT_CONNECT_REQ:
        handleConnectRequest(frame);
        break;
      case PsLinkCdcCodec.HCI_EVT_DEVICE_CONNECTED:
        handleDeviceConnected(frame);
        break;
      case PsLinkCdcCodec.HCI_EVT_CONNECT_FAILED:
      case PsLinkCdcCodec.HCI_EVT_CONNECT_REQ_EXPIRED:
        handleConnectFailed();
        break;
      case PsLinkCdcCodec.HCI_EVT_DEVICE_DISCONNECTED:
        handleDeviceDisconnected(frame);
        break;
      case PsLinkCdcCodec.HCI_EVT_TRANSACTION_RESCHEDULED:
        markFirstHciWaiter(rescheduleWaiters, PsLinkCdcCodec.HCI_EVT_TRANSACTION_RESCHEDULED);
        break;
      case PsLinkCdcCodec.HCI_EVT_LEGACY_DEVICE_DISCOVERED:
        handleLegacyDiscoveryEvent(frame);
        break;
      case PsLinkCdcCodec.HCI_EVT_SYSTEM_ERRORS:
        if (frame.length >= 6) {
          logger.warn(
              String.format(
                  "CDC v2 system error flags: 0x%08x", PsLinkCdcCodec.readU32Le(frame, 2)));
        }
        break;
      default:
        break;
    }
  }

  private void handleDataBlockCredit(byte[] frame, ArrayDeque<byte[]> work) {
    if (frame.length <= 2) {
      return;
    }
    // Preserve guard for adapter firmware coalescing a trailing 0x20 or 0x10 frame onto a 0x30
    // credit packet without an intervening 0x00 delimiter.
    for (int idx = 2; idx < frame.length; idx++) {
      int candidateType = frame[idx] & PsLinkCdcCodec.MSG_TYPE_MASK;
      if ((candidateType == PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK && idx + 6 < frame.length)
          || (candidateType == PsLinkCdcCodec.HCI_TYPE_EVENT && idx + 1 < frame.length)) {
        work.addLast(Arrays.copyOfRange(frame, idx, frame.length));
        return;
      }
    }
  }

  private void handleDataBlock(byte[] frame) {
    if (frame.length < 5) {
      return;
    }
    int srcSlot = ((frame[2] & 0xff) >>> 3) & 0x0f;
    try {
      int offset = 4;
      while (offset + 3 <= frame.length) {
        int handle = PsLinkCdcCodec.readU16Le(frame, offset);
        int tlvLen = frame[offset + 2] & 0xff;
        offset += 3;
        if (offset + tlvLen > frame.length) {
          break;
        }
        if (!suppressEventDispatch) {
          dispatchGdpTlv(srcSlot, handle, frame, offset, tlvLen);
        }
        offset += tlvLen;
      }
    } finally {
      // Return one host credit for every complete 0x20 frame, including truncated-TLV exits.
      writeFrame(PsLinkCdcCodec.buildHostCredits(1));
    }
  }

  private void dispatchGdpTlv(int srcSlot, int handle, byte[] data, int offset, int len) {
    if (handle == PsLinkCdcCodec.HANDLE_PD_CMD_CONTROL) {
      handlePdControl(v2PdState, data, offset, len);
    } else if (handle == PsLinkCdcCodec.HANDLE_PD_LD_WRITE) {
      handlePdData(v2PdState, data, offset, len);
    } else if (handle == PsLinkCdcCodec.HANDLE_LEGACY_PD_CMD_CONTROL) {
      handlePdControl(legacyPdState, data, offset, len);
    } else if (handle == PsLinkCdcCodec.HANDLE_LEGACY_PD_LD_WRITE) {
      handlePdData(legacyPdState, data, offset, len);
    } else if (handle == PsLinkCdcCodec.HANDLE_GPIO_CMD_CONTROL) {
      handleGpioNotification(data, offset, len);
    } else if (handle == PsLinkCdcCodec.HANDLE_GET_DATA) {
      handleGetDataWrapper(srcSlot, data, offset, len);
    } else if (handle >= PsLinkCdcCodec.HANDLE_DEVICE_INFO
        && handle <= PsLinkCdcCodec.HANDLE_CONFIG_CMD_CONTROL
        && handle != PsLinkCdcCodec.HANDLE_CTLR_DATA_IN_OUT) {
      dispatchConfigHandle(srcSlot, handle, data, offset, len);
    }
  }

  private void handlePdControl(PdTransferState state, byte[] data, int offset, int len) {
    if (len < 2) {
      return;
    }
    int cmd = data[offset] & 0xff;
    int status = data[offset + 1] & 0xff;
    if (cmd == PsLinkCdcCodec.PD_EVT_START_TRANSFER) {
      if (status != PsLinkCdcCodec.PD_STATUS_PROCESSING) {
        state.startStatus = status;
        state.startDone = true;
      }
    } else if (cmd == PsLinkCdcCodec.PD_EVT_WRITE_PD) {
      if (status != PsLinkCdcCodec.PD_STATUS_PROCESSING) {
        state.writeStatus = status;
        state.writeDone = true;
      }
    } else if (cmd == PsLinkCdcCodec.PD_EVT_REPORT_NTF) {
      if (status == PsLinkCdcCodec.PD_STATUS_OK) {
        state.readBuffer.reset();
      } else if (status != PsLinkCdcCodec.PD_STATUS_PROCESSING) {
        state.readBuffer.reset();
        state.readStatus = status;
        state.readOk = false;
        state.readDone = true;
      }
    }
  }

  private void handlePdData(PdTransferState state, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int countdown = data[offset] & 0xff;
    if (len > 1) {
      state.readBuffer.write(data, offset + 1, len - 1);
    }
    if (countdown == 0) {
      state.readData = state.readBuffer.toByteArray();
      state.readBuffer.reset();
      state.readStatus = PsLinkCdcCodec.PD_STATUS_OK;
      state.readOk = true;
      state.readDone = true;
    }
  }

  private void handleGpioNotification(byte[] data, int offset, int len) {
    if (len < 3 || (data[offset] & 0xff) != PsLinkCdcCodec.GPIO_EVT_GPIO_NOTIFICATION) {
      return;
    }
    int gpioId = data[offset + 1] & 0xff;
    int value = data[offset + 2] & 0xff;
    if (PsLinkCdcCodec.isPairingButtonPress(adapterProductId, ledGpioId, gpioId, value)) {
      long now = clock.nowMs();
      synchronized (stateLock) {
        if (!pairingButtonHeld) {
          pairingButtonHoldStartMs = now;
          pairingButtonDisconnected = false;
        }
        pairingButtonHeld = true;
      }
      enterPairingModeOnIoThread();
    } else if (PsLinkCdcCodec.isPairingButtonRelease(adapterProductId, ledGpioId, gpioId, value)) {
      synchronized (stateLock) {
        pairingButtonHeld = false;
        pairingButtonHoldStartMs = 0L;
        pairingButtonDisconnected = false;
      }
    }
  }

  private void handleGetDataWrapper(int srcSlot, byte[] data, int offset, int len) {
    int end = offset + len;
    int cursor = offset;
    while (cursor + 3 <= end) {
      int innerHandle = PsLinkCdcCodec.readU16Le(data, cursor);
      int innerLen = data[cursor + 2] & 0xff;
      // Raw 32-byte capabilities bitmask arrives directly inside 0xfe00 without an inner TLV
      // header; its first two bytes are always < 0xfe00.
      if (cursor == offset
          && innerHandle < PsLinkCdcCodec.HANDLE_GET_DATA
          && len == CAPABILITIES_LEN) {
        parseCapabilities(srcSlot, data, offset, CAPABILITIES_LEN);
        return;
      }
      cursor += 3;
      if (cursor + innerLen > end) {
        return;
      }
      if (innerHandle == PsLinkCdcCodec.HANDLE_GET_DATA) {
        parseCapabilities(srcSlot, data, cursor, innerLen);
      } else {
        dispatchConfigHandle(srcSlot, innerHandle, data, cursor, innerLen);
      }
      cursor += innerLen;
    }
  }

  private void dispatchConfigHandle(int srcSlot, int handle, byte[] data, int offset, int len) {
    switch (handle) {
      case PsLinkCdcCodec.HANDLE_DEVICE_INFO:
        parseDeviceInfo(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_DEVICE_NAME:
      case PsLinkCdcCodec.HANDLE_PRODUCT_NAME:
        parseCountdownName(srcSlot, handle, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_RESET_SETTINGS:
        markGdpReceived(srcSlot, handle, -1, -1);
        break;
      case PsLinkCdcCodec.HANDLE_NETWORK_LOCALE:
        parseNetworkLocale(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_BATTERY_STATUS:
        parseBatteryStatus(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_MUTE_FEATURES:
        parseMuteFeatures(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_AUDIO_BUTTON_EVENT:
        parseAudioButtonEvent(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_SPEAKER_VOLUME:
        parseSpeakerVolume(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_EQ_CTRL:
        parseEqCtrl(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_SIDETONE_VOLUME:
        parseSidetoneVolume(srcSlot, data, offset, len);
        break;
      case PsLinkCdcCodec.HANDLE_COUPLE_CLIENT_INFO:
        parseCoupleClientInfo(srcSlot, data, offset, len);
        break;
      default:
        break;
    }
  }

  private void parseCapabilities(int srcSlot, byte[] data, int offset, int len) {
    if (len < CAPABILITIES_LEN) {
      return;
    }
    // Bit 33 (byte 4 bit 1) = sidetone (0xfe21).
    boolean hasSidetone = (data[offset + 4] & 0x02) != 0;
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(srcSlot));
      if (dev != null) {
        dev.hasSidetone = hasSidetone;
      }
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_GET_DATA, -1, -1);
  }

  private void parseDeviceInfo(int srcSlot, byte[] data, int offset, int len) {
    if (len < 4) {
      return;
    }
    int pairingId = PsLinkCdcCodec.readU32Le(data, offset);
    int cursor = len >= 32 ? offset + 20 : offset + 4;
    int category = (cursor + 12 <= offset + len) ? PsLinkCdcCodec.readU16Le(data, cursor + 6) : 0;
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(srcSlot));
      DiscoveredClient client = dev != null ? dev.client : connectedClient;
      if (pairingId != 0 && client != null) {
        int effectiveCat = category != 0 ? category : client.deviceCategory;
        storePairingIdLocked(pairingAddress(client), pairingId, effectiveCat);
      }
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_DEVICE_INFO, -1, -1);
  }

  private void parseCountdownName(int srcSlot, int handle, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int countdown = data[offset] & 0xff;
    Integer key = Integer.valueOf((srcSlot << 16) | (handle & 0xffff));
    ByteArrayOutputStream acc = countdownBuffers.get(key);
    if (acc == null) {
      acc = new ByteArrayOutputStream();
      countdownBuffers.put(key, acc);
    }
    int payloadLen = len - 1;
    if (payloadLen > 0 && acc.size() < MAX_COUNTDOWN_BYTES) {
      int copyLen = Math.min(payloadLen, MAX_COUNTDOWN_BYTES - acc.size());
      acc.write(data, offset + 1, copyLen);
    }
    if (countdown != 0) {
      return;
    }
    countdownBuffers.remove(key);
    byte[] raw = acc.toByteArray();
    String text = PsLinkCdcCodec.decodeNulTerminatedUtf8(raw, 0, raw.length);
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(srcSlot));
      if (handle == PsLinkCdcCodec.HANDLE_DEVICE_NAME) {
        DiscoveredClient client =
            (dev != null && dev.client != null) ? dev.client : connectedClient;
        if (client != null) {
          client.deviceName = text;
        }
      } else if (dev != null) {
        dev.productName = text;
      }
    }
    markGdpReceived(srcSlot, handle, -1, -1);
  }

  private void parseNetworkLocale(int srcSlot, byte[] data, int offset, int len) {
    int maxLen = Math.min(len, PsLinkReports.MAX_LOCALE_BYTES);
    String locale = PsLinkCdcCodec.decodeNulTerminatedUtf8(data, offset, offset + maxLen);
    synchronized (stateLock) {
      currentLocale = locale;
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_NETWORK_LOCALE, -1, -1);
  }

  private void parseBatteryStatus(int srcSlot, byte[] data, int offset, int len) {
    if (len < 3) {
      return;
    }
    int rawPercent = data[offset] & 0xff;
    boolean charging = (((data[offset + 2] & 0xff) >>> 1) & 0x01) != 0;
    long now = clock.nowMs();
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(srcSlot));
      if (dev != null) {
        if (rawPercent != 0xff || !dev.hasBattery) {
          dev.batteryPercent = Math.max(0, Math.min(100, rawPercent));
          dev.hasBattery = rawPercent != 0xff;
        }
        dev.batteryCharging = charging;
        dev.lastBatteryUpdateTimeMs = now;
      }
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_BATTERY_STATUS, -1, -1);
  }

  private void parseMuteFeatures(int srcSlot, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int bits = data[offset] & 0xff;
    boolean muted = (bits & 0x01) != 0;
    boolean muteRequired = (bits & 0x02) != 0;
    boolean micAvailable = (bits & 0x04) != 0;
    long now = clock.nowMs();
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(srcSlot));
      if (dev != null) {
        dev.muteRequired = muteRequired;
        if (dev.client != null && dev.client.hasDetachableBoom() && muteRequired) {
          mutePressed = false;
        }
      }
      currentMute = muted;
      currentMuteRequired = muteRequired;
      currentMicAvailable = micAvailable;

      if (lastSentMute != null) {
        boolean wanted = lastSentMute.booleanValue();
        if (now <= lastSentMuteDeadlineMs
            && !muteRetryUsed
            && muted != wanted
            && !(muteRequired && !wanted)) {
          muteRetryUsed = true;
          pendingMute = lastSentMute;
          pendingMuteTarget = lastSentMuteSlot;
          pendingMuteIsRetry = true;
        }
        lastSentMute = null;
        lastSentMuteSlot = 0;
        lastSentMuteDeadlineMs = 0L;
      }
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_MUTE_FEATURES, -1, -1);
  }

  private void parseAudioButtonEvent(int srcSlot, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int bits = data[offset] & 0xff;
    boolean down = (bits & 0x01) != 0;
    boolean up = (bits & 0x02) != 0;
    boolean muteBtn = (bits & 0x04) != 0;
    boolean shortcut = (bits & 0x08) != 0;
    if (up && down) {
      up = false;
      down = false;
    }
    synchronized (stateLock) {
      ConnectedDevice dev = connectedDevices.get(Integer.valueOf(srcSlot));
      if (dev == null) {
        return;
      }
      if (dev.client != null
          && dev.client.hasDetachableBoom()
          && (dev.muteRequired || currentMuteRequired)) {
        muteBtn = false;
      }
      volUpPressed = up;
      volDownPressed = down;
      mutePressed = muteBtn;
      shortcutPressed = shortcut;
    }
  }

  private void parseSpeakerVolume(int srcSlot, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int level = PsLinkReports.clampLevel(data[offset] & 0xff);
    synchronized (stateLock) {
      currentSpeakerVolume = level;
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_SPEAKER_VOLUME, -1, -1);
  }

  private void parseSidetoneVolume(int srcSlot, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int level = PsLinkReports.clampLevel(data[offset] & 0xff);
    long now = clock.nowMs();
    synchronized (stateLock) {
      if (now >= sidetoneSuppressUntilMs) {
        currentSidetoneVolume = level;
      }
    }
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_SIDETONE_VOLUME, -1, -1);
  }

  private void parseEqCtrl(int srcSlot, byte[] data, int offset, int len) {
    if (len < 1) {
      return;
    }
    int subcmd = data[offset] & 0xff;
    if (subcmd == EQ_SUB_PRESET) {
      if (len < 2) {
        return;
      }
      int preset = PsLinkReports.clampPreset(data[offset + 1] & 0xff);
      synchronized (stateLock) {
        currentEqPreset = preset;
      }
      markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_EQ_CTRL, EQ_SUB_PRESET, -1);
      return;
    }
    if (subcmd == EQ_SUB_BANDS) {
      if (len < 5) {
        return;
      }
      int presetByte = data[offset + 1] & 0xff;
      int count = Math.min((len - 2) / EQ_BYTES_PER_PRESET, PsLinkReports.EQ_PRESET_COUNT);
      for (int idx = 0; idx < count; idx++) {
        int preset = count == 1 ? presetByte : idx;
        if (preset >= PsLinkReports.EQ_PRESET_COUNT) {
          continue;
        }
        int base = offset + 2 + idx * EQ_BYTES_PER_PRESET;
        int byte0 = data[base] & 0xff;
        int byte1 = data[base + 1] & 0xff;
        int byte2 = data[base + 2] & 0xff;
        int[] bands =
            new int[] {
              decodeSignedNibble(byte0 & 0x0f),
              decodeSignedNibble((byte0 >>> 4) & 0x0f),
              decodeSignedNibble(byte1 & 0x0f),
              decodeSignedNibble((byte1 >>> 4) & 0x0f),
              decodeSignedNibble(byte2 & 0x0f),
            };
        synchronized (stateLock) {
          eqBands[preset] = bands;
        }
        markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_EQ_CTRL, EQ_SUB_BANDS, preset);
      }
      return;
    }
    if (subcmd == EQ_SUB_NAME && len >= 3) {
      int preset = data[offset + 1] & 0xff;
      int status = data[offset + 2] & 0xff;
      if (status == 0 && preset < PsLinkReports.EQ_PRESET_COUNT) {
        String name = PsLinkCdcCodec.decodeNulTerminatedUtf8(data, offset + 3, offset + len);
        synchronized (stateLock) {
          eqPresetNames[preset] = name;
        }
        markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_EQ_CTRL, EQ_SUB_NAME, preset);
      }
    }
  }

  private void parseCoupleClientInfo(int srcSlot, byte[] data, int offset, int len) {
    if (len < COUPLE_INFO_MIN_LEN) {
      return;
    }
    // Wire order puts RIGHT first ([0..15] LE128) and LEFT second ([16..31] LE128).
    byte[] rightBe = PsLinkCdcCodec.reverseUuid(data, offset);
    byte[] leftBe = PsLinkCdcCodec.reverseUuid(data, offset + PsLinkCdcCodec.UUID_BYTES);
    markGdpReceived(srcSlot, PsLinkCdcCodec.HANDLE_COUPLE_CLIENT_INFO, -1, -1);
    if (Arrays.equals(leftBe, rightBe)) {
      return;
    }
    boolean hasLeft = !PsLinkCdcCodec.isAllZero(leftBe);
    boolean hasRight = !PsLinkCdcCodec.isAllZero(rightBe);
    if (!hasLeft && !hasRight) {
      return;
    }
    synchronized (stateLock) {
      ConnectedDevice source = connectedDevices.get(Integer.valueOf(srcSlot));
      if (source == null || source.coupledGroupAddress == 0) {
        return;
      }
      int groupAddr = source.coupledGroupAddress;
      for (ConnectedDevice dev : connectedDevices.values()) {
        if (dev.coupledGroupAddress == groupAddr && dev.client != null) {
          applyCoupledUuid(
              dev.client, dev.coupledGroupPosition, leftBe, hasLeft, rightBe, hasRight);
        }
      }
      for (DiscoveredClient client : discoveredClients) {
        if (client.isCoupled && client.coupledGroupAddress == groupAddr) {
          applyCoupledUuid(client, client.coupledGroupPosition, leftBe, hasLeft, rightBe, hasRight);
        }
      }
      for (DiscoveredClient slotClient : hidSlots) {
        if (slotClient != null
            && slotClient.isCoupled
            && slotClient.coupledGroupAddress == groupAddr) {
          applyCoupledUuid(
              slotClient, slotClient.coupledGroupPosition, leftBe, hasLeft, rightBe, hasRight);
        }
      }
    }
  }

  private static void applyCoupledUuid(
      DiscoveredClient client,
      int position,
      byte[] leftBe,
      boolean hasLeft,
      byte[] rightBe,
      boolean hasRight) {
    if (position == PsLinkCdcCodec.COUPLED_POS_LEFT && hasLeft) {
      client.uuidBe = leftBe.clone();
      client.uuidFromCoupleInfo = true;
    } else if (position == PsLinkCdcCodec.COUPLED_POS_RIGHT && hasRight) {
      client.uuidBe = rightBe.clone();
      client.uuidFromCoupleInfo = true;
    }
  }

  // --- HCI event handlers ---

  private void handleDiscoveryEvent(byte[] frame) {
    PsLinkCdcCodec.DiscoveryInfo info = PsLinkCdcCodec.parseDiscoveryEvent(frame);
    if (info == null) {
      return;
    }
    long now = clock.nowMs();
    DiscoveredClient client = new DiscoveredClient(info, now);
    AutoConnectDecision decision;
    boolean newlySeenLegacy;
    synchronized (stateLock) {
      if (client.lastConnectedMac == 0
          && lastMacsConnected.contains(Integer.valueOf(client.macAddress))) {
        client.lastConnectedMac = adapterMac;
      }
      if (client.lastConnectedMac == adapterMac && !havePairingIdLocked(client)) {
        client.lastConnectedMac = 0;
      }
      newlySeenLegacy = upsertDiscoveredClientLocked(client, now);
      decision = evaluateAutoConnectLocked(client, now);
    }
    if (newlySeenLegacy) {
      logLegacyDeviceDiscovered(client);
    }

    if (decision.action == ACTION_CONNECT) {
      connectToClientOnIoThread(client);
    } else if (decision.action == ACTION_SEND_CONNECT_ONLY) {
      sendConnectToClient(client, false);
    } else if (decision.action == ACTION_PREEMPT_AND_CONNECT) {
      for (int compositeId : decision.preemptCompositeIds) {
        writeFrame(PsLinkCdcCodec.buildDisconnectCommand(compositeId));
      }
      drainForDuration(PREEMPT_DRAIN_MS);
      connectToClientOnIoThread(client);
    }
  }

  private void handleLegacyDiscoveryEvent(byte[] frame) {
    PsLinkCdcCodec.DiscoveryInfo info = PsLinkCdcCodec.parseLegacyDiscoveryEvent(frame);
    if (info == null) {
      return;
    }
    long now = clock.nowMs();
    DiscoveredClient client = new DiscoveredClient(info, now);
    boolean newlySeenLegacy;
    synchronized (stateLock) {
      newlySeenLegacy = upsertDiscoveredClientLocked(client, now);
    }
    if (newlySeenLegacy) {
      logLegacyDeviceDiscovered(client);
    }
  }

  private void logLegacyDeviceDiscovered(DiscoveredClient client) {
    String label = client.deviceName;
    if (label == null || label.isEmpty()) {
      label = client.productName;
    }
    if (label == null || label.isEmpty()) {
      label = "unknown";
    }
    String version =
        PsLinkReports.formatVersion((client.fwVersion >>> 8) & 0xff, client.fwVersion & 0xff);
    logger.warn(
        String.format(
            Locale.US,
            "Discovered legacy PS Link device '%s' (%04x:%04x, mac 0x%08x, fw %s);"
                + " CDC v2 requires firmware 2.00 or newer",
            label,
            client.vendorId & 0xffff,
            client.productId & 0xffff,
            client.macAddress,
            version));
  }

  private AutoConnectDecision evaluateAutoConnectLocked(DiscoveredClient client, long now) {
    if (client.isLegacy || !PsLinkReports.isAudioDeviceCategory(client.deviceCategory)) {
      return NO_ACTION;
    }
    if (processingPostConnection || writingPairingData) {
      return NO_ACTION;
    }
    if (lastDisconnectTimeMs != 0L && now - lastDisconnectTimeMs < RECONNECT_COOLDOWN_MS) {
      return NO_ACTION;
    }
    if (pendingConnectMacs.contains(Integer.valueOf(client.macAddress))
        || isMacConnectedLocked(client.macAddress)) {
      return NO_ACTION;
    }
    if (userDisconnectedAddrs.contains(Integer.valueOf(pairingAddress(client)))) {
      return NO_ACTION;
    }

    boolean havePd = havePairingIdLocked(client);
    boolean hasSibling = client.isCoupled && hasConnectedGroupLocked(client.coupledGroupAddress);
    if (client.lastConnectedMac == 0 && !client.pairingEnabled) {
      boolean allowInPairing = hostState == STATE_PAIRING && havePd;
      boolean allowSibling = hostState == STATE_CONNECTED && hasSibling && havePd;
      if (!allowInPairing && !allowSibling) {
        return NO_ACTION;
      }
    }

    if (hostState == STATE_PAIRING) {
      ConnectedDevice existingAudio = firstConnectedAudioLocked();
      if (!hasSibling && existingAudio != null && (client.pairingEnabled || havePd)) {
        List<ConnectedDevice> group = connectedTargetsForDevIdLocked(existingAudio.remoteDevId);
        return new AutoConnectDecision(ACTION_PREEMPT_AND_CONNECT, uniqueCompositeIds(group));
      }
      if (client.pairingEnabled || havePd) {
        return new AutoConnectDecision(ACTION_CONNECT, null);
      }
      return NO_ACTION;
    }
    if (hostState == STATE_SEARCHING) {
      // Only auto-reconnect when this adapter was the last connected host so paired coupled
      // devices actively owned by another host are not stolen.
      if (havePd && client.lastConnectedMac == adapterMac) {
        return new AutoConnectDecision(ACTION_CONNECT, null);
      }
      return NO_ACTION;
    }
    if (hostState == STATE_CONNECTED) {
      if (hasSibling
          && (havePd || client.lastConnectedMac == adapterMac || client.pairingEnabled)) {
        return new AutoConnectDecision(ACTION_SEND_CONNECT_ONLY, null);
      }
      if (firstConnectedAudioLocked() == null && havePd && client.lastConnectedMac == adapterMac) {
        return new AutoConnectDecision(ACTION_SEND_CONNECT_ONLY, null);
      }
    }
    return NO_ACTION;
  }

  private void handleConnectRequest(byte[] frame) {
    if (frame.length < 6) {
      return;
    }
    int mac = PsLinkCdcCodec.readU32Be(frame, 2);
    DiscoveredClient client;
    synchronized (stateLock) {
      client = findDiscoveredByMacLocked(mac);
      if (client == null || client.isLegacy) {
        return;
      }
      if (!pairingEnabled && !havePairingIdLocked(client)) {
        return;
      }
      userDisconnectedAddrs.remove(Integer.valueOf(pairingAddress(client)));
    }
    sendConnectToClient(client, true);
  }

  private void handleDeviceConnected(byte[] frame) {
    if (frame.length < 6) {
      return;
    }
    int mac = PsLinkCdcCodec.readU32Be(frame, 2);
    int remoteDevId = frame.length >= 7 ? ((frame[6] & 0xff) >>> 4) & 0x0f : 0;
    int groupAddr = frame.length >= 12 ? PsLinkCdcCodec.readU32Be(frame, 7) : 0;
    // Low nibble holds position in HCI_EVT 0x03 (opposite of HCI_EVT 0x01's high nibble).
    int groupPos = frame.length >= 12 ? (frame[11] & 0x0f) : 0;
    int groupIdx = frame.length >= 12 ? ((frame[11] & 0xff) >>> 5) & 0x07 : 0;
    byte[] rtInfo = PsLinkCdcCodec.extractRtInfo(frame);
    long now = clock.nowMs();

    DiscoveredClient client;
    int effectiveGroup;
    boolean isCoupled;
    boolean isSecondCoupled;
    boolean isGamepad;
    boolean clearedPairing = false;
    boolean prevProcessing;

    synchronized (stateLock) {
      pendingConnectMacs.remove(Integer.valueOf(mac));
      client = findDiscoveredByMacLocked(mac);
      effectiveGroup =
          groupAddr != 0 ? groupAddr : (client != null ? client.coupledGroupAddress : 0);
      isCoupled = effectiveGroup != 0;
      int compositeId =
          isCoupled ? ((groupIdx + PsLinkCdcCodec.COUPLED_COMPOSITE_BASE) & 0x1f) : remoteDevId;
      isSecondCoupled = isCoupled && hasConnectedGroupLocked(effectiveGroup);
      int effectivePos = groupPos;
      if (client != null) {
        if (groupPos != 0) {
          client.coupledGroupPosition = groupPos;
        } else {
          effectivePos = client.coupledGroupPosition;
        }
        userDisconnectedAddrs.remove(Integer.valueOf(pairingAddress(client)));
        assignHidSlotLocked(client, now);
      }
      ConnectedDevice dev =
          new ConnectedDevice(
              client, remoteDevId, compositeId, mac, effectiveGroup, effectivePos, rtInfo);
      connectedDevices.put(Integer.valueOf(remoteDevId), dev);

      isGamepad = client != null && client.deviceCategory == PsLinkReports.CATEGORY_GAMEPAD;
      boolean preserveAudio =
          isGamepad && connectedClient != null && connectedClient.macAddress != client.macAddress;
      if (client != null && !preserveAudio) {
        connectedClient = client;
      }
      if (pairingEnabled) {
        pairingEnabled = false;
        pairingDeadlineMs = 0L;
        clearedPairing = true;
      }
      prevProcessing = processingPostConnection;
      processingPostConnection = true;
    }

    try {
      if (clearedPairing) {
        sendHciFrameAndWait(
            PsLinkCdcCodec.buildSetDiscoveryDataCommand(hostUuidBe, hostSessionId, false),
            PsLinkCdcCodec.HCI_CMD_SET_DISC_DATA,
            ALLOW_SEARCH_TIMEOUT_MS);
      }
      if (isSecondCoupled) {
        runCoupledGroupPostConnect(effectiveGroup);
      } else {
        runSinglePostConnect(remoteDevId, client, isCoupled, isGamepad);
      }
    } finally {
      synchronized (stateLock) {
        processingPostConnection = prevProcessing;
      }
    }

    List<DiscoveredClient> siblingsToConnect = Collections.emptyList();
    synchronized (stateLock) {
      if (!connectedDevices.isEmpty() && connectedClient != null && hostState != STATE_IDLE) {
        hostState = STATE_CONNECTED;
      } else if (hostState == STATE_CONNECTING && pendingConnectMacs.isEmpty()) {
        exitConnectingStateLocked();
      }
      if (isCoupled && !isSecondCoupled) {
        siblingsToConnect = new ArrayList<>();
        for (DiscoveredClient candidate : discoveredClients) {
          if (candidate.isCoupled
              && !candidate.isLegacy
              && candidate.coupledGroupAddress == effectiveGroup
              && !pendingConnectMacs.contains(Integer.valueOf(candidate.macAddress))
              && !isMacConnectedLocked(candidate.macAddress)) {
            siblingsToConnect.add(candidate);
          }
        }
      }
    }
    for (DiscoveredClient sibling : siblingsToConnect) {
      if (isIoStopped()) {
        break;
      }
      sendConnectToClient(sibling, false);
    }
  }

  private void handleConnectFailed() {
    synchronized (stateLock) {
      pendingConnectMacs.clear();
      exitConnectingStateLocked();
    }
  }

  private void exitConnectingStateLocked() {
    if (hostState != STATE_CONNECTING) {
      return;
    }
    if (!connectedDevices.isEmpty() && connectedClient != null) {
      hostState = STATE_CONNECTED;
    } else if (pairingEnabled) {
      hostState = STATE_PAIRING;
    } else {
      hostState = STATE_SEARCHING;
    }
  }

  private void handleDeviceDisconnected(byte[] frame) {
    if (frame.length < 3) {
      return;
    }
    int discId = ((frame[2] & 0xff) >>> 3) & 0x1f;
    long now = clock.nowMs();
    List<Integer> removedDevIds = new ArrayList<>();
    boolean anyRemaining;
    synchronized (stateLock) {
      Iterator<Map.Entry<Integer, ConnectedDevice>> iter = connectedDevices.entrySet().iterator();
      while (iter.hasNext()) {
        ConnectedDevice dev = iter.next().getValue();
        if (dev.remoteDevId == discId || dev.compositeId == discId) {
          iter.remove();
          removedDevIds.add(Integer.valueOf(dev.remoteDevId));
          if (dev.client != null) {
            dev.client.lastSeenMs = now;
            dev.client.lastConnectedMac = adapterMac;
          }
        }
      }
      if (removedDevIds.isEmpty()) {
        return;
      }
      lastDisconnectTimeMs = now;
      anyRemaining = !connectedDevices.isEmpty();
      if (anyRemaining) {
        ConnectedDevice nextAudio = firstConnectedAudioLocked();
        ConnectedDevice next =
            nextAudio != null ? nextAudio : connectedDevices.firstEntry().getValue();
        connectedClient = next.client;
        if (nextAudio == null) {
          clearAudioStateLocked();
        }
      } else {
        clearActiveConnectionStateLocked();
        if (!closed && !stopEventLoopRequested && hostState != STATE_IDLE) {
          hostState = pairingEnabled ? STATE_PAIRING : STATE_SEARCHING;
        }
      }
    }
    for (Integer devId : removedDevIds) {
      removeCountdownBuffersForSlot(devId.intValue());
    }
    if (!anyRemaining) {
      countdownBuffers.clear();
      return;
    }
    if (!inDisconnectSettle) {
      inDisconnectSettle = true;
      try {
        drainForDuration(DISCONNECT_SETTLE_MS);
        if (hasAnyConnectedDevice() && !isIoStopped()) {
          sendCombinedRescheduleAndWait(300L);
        }
      } finally {
        inDisconnectSettle = false;
      }
    }
  }

  // --- Low-level I/O and wait helpers ---

  private boolean isIoStopped() {
    if (closed || !transport.isAttached()) {
      return true;
    }
    Thread current = Thread.currentThread();
    if (current != ioOwnerThread) {
      return true;
    }
    return stopEventLoopRequested && current == eventLoopThread;
  }

  private boolean writeFrame(byte[] raw) {
    if (isIoStopped()) {
      return false;
    }
    byte[] encoded = PsLinkCdcCodec.cobsEncode(raw);
    if (encoded == null) {
      return false;
    }
    int offset = 0;
    while (offset < encoded.length) {
      if (isIoStopped()) {
        return false;
      }
      int written = transport.write(encoded, offset, encoded.length - offset, WRITE_TIMEOUT_MS);
      if (written <= 0) {
        return false;
      }
      offset += written;
    }
    return true;
  }

  private void sendHciEventAck(int eventId) {
    byte[] ack = PsLinkCdcCodec.buildHciEventAck(eventId);
    if (writeFrame(ack) || isIoStopped()) {
      return;
    }
    try {
      Thread.sleep(ACK_RETRY_DELAY_MS);
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      return;
    }
    writeFrame(ack);
  }

  private byte[] readRawFrame(long timeoutMs) {
    if (isIoStopped()) {
      return null;
    }
    byte[] deferred = deferredFrames.pollFirst();
    if (deferred != null) {
      return deferred;
    }
    byte[] buffered = frameBuffer.nextFrame();
    if (buffered != null) {
      return buffered;
    }
    long deadline = clock.nowMs() + Math.max(0L, timeoutMs);
    while (!isIoStopped()) {
      long beforeMs = clock.nowMs();
      long remaining = deadline - beforeMs;
      if (remaining <= 0L) {
        return null;
      }
      int sliceMs = (int) Math.min(remaining, READ_SLICE_MS);
      int count = transport.read(rxScratch, rxScratch.length, sliceMs);
      if (isIoStopped()) {
        return null;
      }
      if (count > 0) {
        frameBuffer.append(rxScratch, 0, count);
        byte[] frame = frameBuffer.nextFrame();
        if (frame != null) {
          return frame;
        }
      } else if (count < 0 && clock.nowMs() == beforeMs && !isIoStopped()) {
        // Avoid a tight CPU spin if bulkTransfer fails immediately (e.g. ENODEV before detach).
        try {
          Thread.sleep(5L);
        } catch (InterruptedException interrupted) {
          Thread.currentThread().interrupt();
          return null;
        }
      }
    }
    return null;
  }

  private void waitUntil(WaitCondition condition, long timeoutMs) {
    long deadline = clock.nowMs() + Math.max(0L, timeoutMs);
    while (!condition.isSatisfied() && !isIoStopped()) {
      long remaining = deadline - clock.nowMs();
      if (remaining <= 0L) {
        return;
      }
      byte[] frame = readRawFrame(Math.min(remaining, READ_SLICE_MS));
      if (frame != null && frame.length > 0) {
        processIncomingFrame(frame);
      }
    }
  }

  private void drainBrief(long timeoutMs) {
    long deadline = clock.nowMs() + Math.max(0L, timeoutMs);
    boolean sawAny = false;
    while (!isIoStopped()) {
      long remaining = deadline - clock.nowMs();
      if (remaining <= 0L) {
        return;
      }
      long slice =
          sawAny ? Math.min(remaining, BRIEF_QUIET_MS) : Math.min(remaining, READ_SLICE_MS);
      byte[] frame = readRawFrame(slice);
      if (frame != null && frame.length > 0) {
        sawAny = true;
        processIncomingFrame(frame);
      } else if (sawAny) {
        return;
      }
    }
  }

  private void drainForDuration(long durationMs) {
    long deadline = clock.nowMs() + Math.max(0L, durationMs);
    while (!isIoStopped()) {
      long remaining = deadline - clock.nowMs();
      if (remaining <= 0L) {
        return;
      }
      byte[] frame = readRawFrame(Math.min(remaining, 50L));
      if (frame != null && frame.length > 0) {
        processIncomingFrame(frame);
      }
    }
  }

  private boolean sendHciFrameAndWait(byte[] frame, int opcode, long timeoutMs) {
    HciWaiter waiter = new HciWaiter(opcode);
    hciWaiters.add(waiter);
    try {
      if (!writeFrame(frame)) {
        return false;
      }
      waitUntil(() -> waiter.received, timeoutMs);
      if (!waiter.received && !isIoStopped()) {
        logger.warn(String.format("Timed out waiting for HCI 0x%02x response", opcode));
      }
      return waiter.received && !isIoStopped();
    } finally {
      hciWaiters.remove(waiter);
    }
  }

  private boolean queryLocalHandleAndWait(int handle, long timeoutMs) {
    GdpWaiter waiter = new GdpWaiter(0, handle, -1, -1);
    gdpWaiters.add(waiter);
    try {
      byte[] req = PsLinkCdcCodec.buildGetDataPayload(handle);
      if (!writeFrame(PsLinkCdcCodec.buildGdpLocalWrite(PsLinkCdcCodec.HANDLE_GET_DATA, req))) {
        return false;
      }
      waitUntil(() -> waiter.received, timeoutMs);
      return waiter.received;
    } finally {
      gdpWaiters.remove(waiter);
    }
  }

  private boolean queryRemoteHandleAndWait(
      int remoteDevId, int handle, byte[] params, long timeoutMs) {
    if (handle == PsLinkCdcCodec.HANDLE_DEVICE_NAME
        || handle == PsLinkCdcCodec.HANDLE_PRODUCT_NAME) {
      countdownBuffers.remove(Integer.valueOf((remoteDevId << 16) | (handle & 0xffff)));
    }
    int subcmd = (params != null && params.length >= 1) ? (params[0] & 0xff) : -1;
    int preset = (params != null && params.length >= 2) ? (params[1] & 0xff) : -1;
    GdpWaiter waiter = new GdpWaiter(remoteDevId, handle, subcmd, preset);
    gdpWaiters.add(waiter);
    try {
      byte[] req = PsLinkCdcCodec.buildGetDataPayload(handle, params);
      if (!writeFrame(
          PsLinkCdcCodec.buildGdpRemoteWrite(remoteDevId, PsLinkCdcCodec.HANDLE_GET_DATA, req))) {
        return false;
      }
      final int awaitedId = remoteDevId;
      waitUntil(() -> waiter.received || !isDeviceConnected(awaitedId), timeoutMs);
      return waiter.received;
    } finally {
      gdpWaiters.remove(waiter);
    }
  }

  private static void markFirstHciWaiter(List<HciWaiter> waiters, int opcode) {
    // Satisfy the oldest matching waiter so nested calls for the same opcode pair in FIFO order.
    for (int idx = 0; idx < waiters.size(); idx++) {
      HciWaiter waiter = waiters.get(idx);
      if (!waiter.received && waiter.opcode == opcode) {
        waiter.received = true;
        return;
      }
    }
  }

  private void markGdpReceived(int srcSlot, int handle, int subcmd, int preset) {
    for (int idx = 0; idx < gdpWaiters.size(); idx++) {
      GdpWaiter waiter = gdpWaiters.get(idx);
      if (!waiter.received && waiter.matches(srcSlot, handle, subcmd, preset)) {
        waiter.received = true;
        return;
      }
    }
  }

  private void removeCountdownBuffersForSlot(int srcSlot) {
    Iterator<Integer> iter = countdownBuffers.keySet().iterator();
    while (iter.hasNext()) {
      if ((iter.next().intValue() >>> 16) == srcSlot) {
        iter.remove();
      }
    }
  }

  // --- State lookup and mutation helpers (stateLock) ---

  private boolean canEnqueueLocked() {
    return !closed && !stopEventLoopRequested && eventLoopRunning && hostState != STATE_IDLE;
  }

  private boolean enqueueCommand(PendingCommand cmd) {
    synchronized (stateLock) {
      if (!canEnqueueLocked()) {
        return false;
      }
      commandQueue.addLast(cmd);
      return true;
    }
  }

  private boolean enqueueAndAwait(PendingCommand cmd, long timeoutMs) {
    if (!enqueueCommand(cmd)) {
      return false;
    }
    return cmd.await(timeoutMs);
  }

  private void wakeAllCommandsLocked(boolean includeActive) {
    PendingCommand cmd;
    while ((cmd = commandQueue.pollFirst()) != null) {
      cmd.complete(false);
    }
    if (includeActive && activeCommand != null) {
      activeCommand.complete(false);
      activeCommand = null;
    }
  }

  private void resetRuntimeStateLocked(boolean includeActiveCommand) {
    connectedDevices.clear();
    clearActiveConnectionStateLocked();
    processingPostConnection = false;
    writingPairingData = false;
    wakeAllCommandsLocked(includeActiveCommand);
  }

  private void clearActiveConnectionStateLocked() {
    connectedClient = null;
    pendingConnectMacs.clear();
    clearAudioStateLocked();
  }

  private void clearAudioStateLocked() {
    hadFirstAudioState = false;
    currentMute = false;
    currentMuteRequired = false;
    currentMicAvailable = true;
    currentSpeakerVolume = 0;
    currentSidetoneVolume = 0;
    currentEqPreset = 0;
    eqBands = new int[PsLinkReports.EQ_PRESET_COUNT][];
    eqPresetNames = createEmptyPresetNames();
    Arrays.fill(selectedEqNamePreset, 0);
    pendingMute = null;
    pendingMuteIsRetry = false;
    pendingSpeakerVolume = null;
    pendingSidetoneVolume = null;
    pendingEqPreset = null;
    volUpPressed = false;
    volDownPressed = false;
    mutePressed = false;
    shortcutPressed = false;
    sidetoneSuppressUntilMs = 0L;
    lastSentMute = null;
    lastSentMuteSlot = 0;
    lastSentMuteDeadlineMs = 0L;
    muteRetryUsed = false;
  }

  /**
   * Inserts or updates a discovered client and its HID slot mapping. Returns true when incoming is
   * a legacy device not already recorded as legacy so callers can log once outside stateLock.
   */
  private boolean upsertDiscoveredClientLocked(DiscoveredClient incoming, long now) {
    boolean replaced = false;
    boolean wasLegacy = false;
    for (int idx = 0; idx < discoveredClients.size(); idx++) {
      DiscoveredClient existing = discoveredClients.get(idx);
      if (shouldReplaceEntry(existing, incoming)) {
        wasLegacy = existing.isLegacy;
        // Preserve per-side UUID learned from 0xfe22 if a later beacon still sends a shared UUID.
        if (existing.uuidFromCoupleInfo
            && incoming.isCoupled
            && existing.coupledGroupAddress == incoming.coupledGroupAddress) {
          incoming.uuidBe = existing.uuidBe.clone();
          incoming.uuidFromCoupleInfo = true;
        }
        discoveredClients.set(idx, incoming);
        replaced = true;
        break;
      }
    }
    if (!replaced) {
      discoveredClients.add(incoming);
    }
    if (connectedClient != null && shouldReplaceEntry(connectedClient, incoming)) {
      connectedClient = incoming;
    }
    for (ConnectedDevice dev : connectedDevices.values()) {
      if (dev.client != null && shouldReplaceEntry(dev.client, incoming)) {
        dev.client = incoming;
      }
    }
    boolean matchedSlot = false;
    for (int slot = 0; slot < PsLinkReports.MAX_SLOTS; slot++) {
      DiscoveredClient slotClient = hidSlots[slot];
      if (slotClient == null) {
        continue;
      }
      if (shouldReplaceEntry(slotClient, incoming)) {
        hidSlots[slot] = incoming;
        matchedSlot = true;
        break;
      }
      if (incoming.matches(slotClient)) {
        // Replace a stale legacy sibling entry once an upgraded member of the group advertises.
        if (slotClient.isLegacy && !incoming.isLegacy) {
          hidSlots[slot] = incoming;
        } else {
          slotClient.lastSeenMs = incoming.lastSeenMs;
        }
        matchedSlot = true;
      }
    }
    if (!matchedSlot) {
      assignHidSlotLocked(incoming, now);
    }
    return incoming.isLegacy && !wasLegacy;
  }

  private void assignHidSlotLocked(DiscoveredClient client, long now) {
    if (client == null) {
      return;
    }
    int firstEmpty = -1;
    for (int slot = 0; slot < PsLinkReports.MAX_SLOTS; slot++) {
      DiscoveredClient existing = hidSlots[slot];
      if (existing == null) {
        if (firstEmpty < 0) {
          firstEmpty = slot;
        }
      } else if (existing.matches(client)) {
        return;
      }
    }
    if (firstEmpty >= 0) {
      hidSlots[firstEmpty] = client;
      return;
    }
    int victim = findEvictableSlotLocked(now);
    if (victim >= 0) {
      hidSlots[victim] = client;
    }
  }

  private int findEvictableSlotLocked(long now) {
    int staleUnpaired = -1;
    int stalePaired = -1;
    int anyLegacy = -1;
    int anyUnpaired = -1;
    for (int slot = 0; slot < PsLinkReports.MAX_SLOTS; slot++) {
      DiscoveredClient candidate = hidSlots[slot];
      if (candidate == null || !findConnectedForClientLocked(candidate).isEmpty()) {
        continue;
      }
      boolean stale = now - candidate.lastSeenMs > NEARBY_TTL_MS;
      boolean paired = havePairingIdLocked(candidate);
      if (stale && !paired) {
        staleUnpaired = pickOlderSlotLocked(staleUnpaired, slot);
      } else if (stale) {
        stalePaired = pickOlderSlotLocked(stalePaired, slot);
      } else if (!paired && candidate.isLegacy) {
        anyLegacy = pickOlderSlotLocked(anyLegacy, slot);
      } else if (!paired) {
        anyUnpaired = pickOlderSlotLocked(anyUnpaired, slot);
      }
    }
    if (staleUnpaired >= 0) {
      return staleUnpaired;
    }
    if (stalePaired >= 0) {
      return stalePaired;
    }
    if (anyLegacy >= 0) {
      return anyLegacy;
    }
    return anyUnpaired;
  }

  private int pickOlderSlotLocked(int current, int candidate) {
    if (current < 0 || hidSlots[candidate].lastSeenMs < hidSlots[current].lastSeenMs) {
      return candidate;
    }
    return current;
  }

  private boolean updateHidDisconnectWindowLocked(long now) {
    if (lastHidDisconnectTimeMs == 0L) {
      return false;
    }
    if (now - lastHidDisconnectTimeMs < NEARBY_TTL_MS) {
      return true;
    }
    lastHidDisconnectTimeMs = 0L;
    lastHidDisconnectClients.clear();
    return false;
  }

  private int storedPairingId(DiscoveredClient client) {
    synchronized (stateLock) {
      return storedPairingIdLocked(client);
    }
  }

  private int storedPairingIdLocked(DiscoveredClient client) {
    if (client == null) {
      return 0;
    }
    int primary = pairingAddress(client);
    for (PsLinkCdcCodec.PairingEntry entry : pairingData) {
      if (entry.macAddress == primary) {
        return entry.pairingId;
      }
    }
    if (client.isCoupled && client.macAddress != 0) {
      for (PsLinkCdcCodec.PairingEntry entry : pairingData) {
        if (entry.macAddress == client.macAddress) {
          return entry.pairingId;
        }
      }
    }
    return 0;
  }

  private boolean havePairingIdLocked(DiscoveredClient client) {
    return storedPairingIdLocked(client) != 0;
  }

  private boolean wasPreviouslyConnectedLocked(DiscoveredClient client) {
    return !client.pairingEnabled
        && client.lastConnectedMac == adapterMac
        && havePairingIdLocked(client);
  }

  private DiscoveredClient findDiscoveredByMacLocked(int mac) {
    for (DiscoveredClient client : discoveredClients) {
      if (client.macAddress == mac) {
        return client;
      }
    }
    return null;
  }

  private boolean isMacConnectedLocked(int mac) {
    for (ConnectedDevice dev : connectedDevices.values()) {
      if (dev.macAddress == mac) {
        return true;
      }
    }
    return false;
  }

  private boolean hasConnectedGroupLocked(int groupAddr) {
    if (groupAddr == 0) {
      return false;
    }
    for (ConnectedDevice dev : connectedDevices.values()) {
      if (dev.coupledGroupAddress == groupAddr) {
        return true;
      }
    }
    return false;
  }

  private ConnectedDevice firstConnectedAudioLocked() {
    for (ConnectedDevice dev : connectedDevices.values()) {
      if (dev.client != null && PsLinkReports.isAudioDeviceCategory(dev.client.deviceCategory)) {
        return dev;
      }
    }
    return null;
  }

  private List<ConnectedDevice> findConnectedForClientLocked(DiscoveredClient client) {
    List<ConnectedDevice> matched = new ArrayList<>();
    for (ConnectedDevice dev : connectedDevices.values()) {
      if (client.isCoupled && dev.coupledGroupAddress == client.coupledGroupAddress) {
        matched.add(dev);
      } else if (dev.client != null && dev.client.matches(client)) {
        matched.add(dev);
      }
    }
    return matched;
  }

  private int findPrimaryConnectedDevId(int slot) {
    if (!PsLinkReports.isValidSlot(slot)) {
      return 0;
    }
    synchronized (stateLock) {
      DiscoveredClient client = hidSlots[slot];
      if (client == null) {
        return 0;
      }
      List<ConnectedDevice> matched = findConnectedForClientLocked(client);
      return matched.isEmpty() ? 0 : matched.get(0).remoteDevId;
    }
  }

  private List<ConnectedDevice> connectedTargetsForDevId(int remoteDevId) {
    synchronized (stateLock) {
      return connectedTargetsForDevIdLocked(remoteDevId);
    }
  }

  private List<ConnectedDevice> connectedTargetsForDevIdLocked(int remoteDevId) {
    ConnectedDevice target = connectedDevices.get(Integer.valueOf(remoteDevId));
    if (target == null) {
      return Collections.emptyList();
    }
    if (target.coupledGroupAddress == 0) {
      return Collections.singletonList(target);
    }
    List<ConnectedDevice> group = new ArrayList<>();
    for (ConnectedDevice dev : connectedDevices.values()) {
      if (dev.coupledGroupAddress == target.coupledGroupAddress) {
        group.add(dev);
      }
    }
    return group;
  }

  private List<ConnectedDevice> connectedGroupSorted(int groupAddr) {
    synchronized (stateLock) {
      List<ConnectedDevice> group = new ArrayList<>();
      for (ConnectedDevice dev : connectedDevices.values()) {
        if (dev.coupledGroupAddress == groupAddr) {
          group.add(dev);
        }
      }
      return group;
    }
  }

  private boolean isDeviceConnected(int remoteDevId) {
    synchronized (stateLock) {
      return connectedDevices.containsKey(Integer.valueOf(remoteDevId));
    }
  }

  private boolean hasAnyConnectedDevice() {
    synchronized (stateLock) {
      return !connectedDevices.isEmpty();
    }
  }

  // --- Pure static helpers ---

  private static int pairingAddress(DiscoveredClient client) {
    return client.isCoupled ? client.coupledGroupAddress : client.macAddress;
  }

  private static boolean shouldReplaceEntry(DiscoveredClient existing, DiscoveredClient incoming) {
    if (existing == null || incoming == null) {
      return false;
    }
    // Match by MAC first so post-0xfe22 beacons carrying a shared UUID do not create duplicates.
    if (existing.macAddress != 0 && existing.macAddress == incoming.macAddress) {
      return true;
    }
    if (!Arrays.equals(existing.uuidBe, incoming.uuidBe)) {
      return false;
    }
    if (existing.isCoupled || incoming.isCoupled) {
      return false;
    }
    return !isCoupledCategory(existing.deviceCategory)
        && !isCoupledCategory(incoming.deviceCategory);
  }

  private static boolean isCoupledCategory(int category) {
    return category == PsLinkReports.CATEGORY_EARBUDS
        || category == PsLinkReports.CATEGORY_COUPLED_SPEAKERS;
  }

  private static boolean anyCoupledAudioCategory(List<ConnectedDevice> group) {
    for (ConnectedDevice dev : group) {
      if (dev.client != null && isCoupledCategory(dev.client.deviceCategory)) {
        return true;
      }
    }
    return false;
  }

  private static int[] uniqueCompositeIds(List<ConnectedDevice> devices) {
    Set<Integer> unique = new LinkedHashSet<>();
    for (ConnectedDevice dev : devices) {
      unique.add(Integer.valueOf(dev.compositeId));
    }
    int[] result = new int[unique.size()];
    int idx = 0;
    for (Integer id : unique) {
      result[idx++] = id.intValue();
    }
    return result;
  }

  private static List<PsLinkCdcCodec.PairingEntry> mergePairingEntries(
      List<PsLinkCdcCodec.PairingEntry> primary, List<PsLinkCdcCodec.PairingEntry> secondary) {
    List<PsLinkCdcCodec.PairingEntry> merged = new ArrayList<>(primary.size() + secondary.size());
    Set<Integer> seen = new HashSet<>();
    for (PsLinkCdcCodec.PairingEntry entry : primary) {
      if (entry.macAddress != 0
          && entry.macAddress != -1
          && seen.add(Integer.valueOf(entry.macAddress))) {
        merged.add(entry);
      }
    }
    for (PsLinkCdcCodec.PairingEntry entry : secondary) {
      if (entry.macAddress != 0
          && entry.macAddress != -1
          && seen.add(Integer.valueOf(entry.macAddress))) {
        merged.add(entry);
      }
    }
    return merged;
  }

  private static boolean containsAllMacs(
      List<PsLinkCdcCodec.PairingEntry> entries, Set<Integer> expectedMacs) {
    Set<Integer> present = new HashSet<>(entries.size());
    for (PsLinkCdcCodec.PairingEntry entry : entries) {
      present.add(Integer.valueOf(entry.macAddress));
    }
    return present.containsAll(expectedMacs);
  }

  private static int scaleBatteryToNibble(int percent) {
    int clamped = Math.max(0, Math.min(100, percent));
    return PsLinkReports.clampLevel((clamped * PsLinkReports.MAX_LEVEL + 50) / 100);
  }

  private static int combineCoupledBattery(
      boolean leftPresent, int leftBat, boolean rightPresent, int rightBat) {
    if (leftPresent && rightPresent) {
      return (leftBat + rightBat) / 2;
    }
    if (leftPresent) {
      return leftBat;
    }
    if (rightPresent) {
      return rightBat;
    }
    return 0;
  }

  private static int aggregateMainBattery(List<ConnectedDevice> matched) {
    boolean leftPresent = false;
    boolean rightPresent = false;
    int leftBat = 0;
    int rightBat = 0;
    for (ConnectedDevice dev : matched) {
      int level = scaleBatteryToNibble(dev.batteryPercent);
      if (dev.coupledGroupPosition == PsLinkCdcCodec.COUPLED_POS_LEFT) {
        leftPresent = true;
        leftBat = level;
      } else if (dev.coupledGroupPosition == PsLinkCdcCodec.COUPLED_POS_RIGHT) {
        rightPresent = true;
        rightBat = level;
      } else {
        return level;
      }
    }
    return combineCoupledBattery(leftPresent, leftBat, rightPresent, rightBat);
  }

  private static int decodeSignedNibble(int nibble) {
    return PsLinkReports.decodeSignedNibble(nibble);
  }

  private static void packEqBands(byte[] dest, int offset, int[] bands) {
    int bass = PsLinkReports.clampEqBand(bands[0]) & 0x0f;
    int low = PsLinkReports.clampEqBand(bands[1]) & 0x0f;
    int mid = PsLinkReports.clampEqBand(bands[2]) & 0x0f;
    int high = PsLinkReports.clampEqBand(bands[3]) & 0x0f;
    int treble = PsLinkReports.clampEqBand(bands[4]) & 0x0f;
    dest[offset] = (byte) (bass | (low << 4));
    dest[offset + 1] = (byte) (mid | (high << 4));
    dest[offset + 2] = (byte) treble;
  }

  private static void writeTruncatedUtf8(byte[] dest, int offset, int maxBytes, String text) {
    byte[] encoded = PsLinkReports.truncateUtf8(text, maxBytes);
    if (encoded.length > 0) {
      System.arraycopy(encoded, 0, dest, offset, encoded.length);
    }
  }

  private static String[] createEmptyPresetNames() {
    String[] names = new String[PsLinkReports.EQ_PRESET_COUNT];
    Arrays.fill(names, "");
    return names;
  }
}
