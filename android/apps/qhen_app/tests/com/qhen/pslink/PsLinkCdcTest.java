package com.qhen.pslink;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Host unit tests for PsLinkReports, PsLinkCdcCodec, and PsLinkCdcSession.
 *
 * <p>Uses a scripted in-memory CDC-Data transport and an offsettable monotonic clock so protocol
 * sequences, NVRAM migration safety, coupled-device behavior, and long timers execute quickly with
 * no Android framework or USB hardware required.
 */
public final class PsLinkCdcTest {
  private static final String HOST_UUID_STR = "00112233-4455-6677-8899-aabbccddeeff";
  // LE32 of hostUuidBe[4..7] = [0x44, 0x55, 0x66, 0x77].
  private static final int HOST_MAC = 0x77665544;
  private static final int TEST_SESSION_ID = 0x12345678;

  private static final PsLinkCdcSession.Logger NOOP_LOGGER =
      new PsLinkCdcSession.Logger() {
        @Override
        public void warn(String message) {}

        @Override
        public void warn(String message, Throwable error) {}
      };

  private static int passedCount;

  private PsLinkCdcTest() {}

  public static void main(String[] args) throws Exception {
    run("reports_categories_and_names", PsLinkCdcTest::testReportsCategoriesAndNames);
    run("reports_extended_flags_gating", PsLinkCdcTest::testReportsExtendedFlagsGating);
    run("codec_cobs_vectors_and_boundaries", PsLinkCdcTest::testCobsVectorsAndBoundaries);
    run("codec_cobs_frame_buffer", PsLinkCdcTest::testCobsFrameBuffer);
    run("codec_uuid_mac_and_builders", PsLinkCdcTest::testUuidMacAndBuilders);
    run("codec_gpio_and_chunking", PsLinkCdcTest::testGpioAndChunking);
    run("codec_pairing_data_and_legacy", PsLinkCdcTest::testPairingDataAndLegacy);
    run("codec_discovery_v2_and_legacy", PsLinkCdcTest::testDiscoveryV2AndLegacy);
    run("codec_rtconfig_vectors_and_merge", PsLinkCdcTest::testRtConfigVectorsAndMerge);
    run("session_invalid_uuid_and_silence", PsLinkCdcTest::testInvalidUuidAndSilence);
    run("session_start_and_locale_without_client", PsLinkCdcTest::testStartAndLocaleWithoutClient);
    run("session_legacy_migration_happy_path", PsLinkCdcTest::testLegacyMigrationHappyPath);
    run("session_legacy_migration_safety", PsLinkCdcTest::testLegacyMigrationSafety);
    run("session_framing_long_msg_and_coalesced", PsLinkCdcTest::testFramingLongMsgAndCoalesced);
    run("session_pairing_connect_and_fail_states", PsLinkCdcTest::testPairingConnectAndFailStates);
    run("session_headset_reports_eq_and_rename", PsLinkCdcTest::testHeadsetReportsEqAndRename);
    run("session_mute_retry_and_vger_pro", PsLinkCdcTest::testMuteRetryAndVgerPro);
    run("session_sidetone_echo_window", PsLinkCdcTest::testSidetoneEchoWindow);
    run("session_coupled_speakers_and_rtconfig", PsLinkCdcTest::testCoupledSpeakersAndRtConfig);
    run("session_no_host_steal_and_user_disconnect", PsLinkCdcTest::testNoHostStealAndDisconnect);
    run(
        "session_legacy_discovery_surfaced_not_connected",
        PsLinkCdcTest::testLegacyDiscoverySurfacedNotConnected);
    run(
        "session_slot_eviction_and_legacy_surfaced",
        PsLinkCdcTest::testSlotEvictionAndLegacySurfaced);
    run("session_airplane_and_resets", PsLinkCdcTest::testAirplaneAndResets);
    run("session_gpio_button_hold", PsLinkCdcTest::testGpioButtonHold);
    run("session_hci_wait_timeout_returns_false", PsLinkCdcTest::testHciWaitTimeoutReturnsFalse);
    run(
        "session_failed_v2_pd_read_preserves_nvram",
        PsLinkCdcTest::testFailedV2PdReadPreservesNvram);
    run(
        "session_failed_connect_clears_connecting",
        PsLinkCdcTest::testFailedConnectClearsConnecting);
    run("session_dead_loop_clears_stale_slots", PsLinkCdcTest::testDeadLoopClearsStaleSlots);
    run(
        "session_join_timeout_does_not_race_silence",
        PsLinkCdcTest::testJoinTimeoutDoesNotRaceSilence);
    run(
        "session_nested_wait_until_preserves_waiters",
        PsLinkCdcTest::testNestedWaitUntilPreservesWaiters);
    run("session_cancel_unblocks_in_flight_calls", PsLinkCdcTest::testCancelUnblocksInFlightCalls);
    run(
        "firmware_updater_versions_and_bundle_loading",
        PsLinkCdcTest::testFirmwareUpdaterVersionsAndBundleLoading);
    run(
        "firmware_updater_hid_v1_packets_and_dfu",
        PsLinkCdcTest::testFirmwareUpdaterHidV1PacketsAndDfu);
    run(
        "firmware_updater_cdc_v2_packets_and_dfu",
        PsLinkCdcTest::testFirmwareUpdaterCdcV2PacketsAndDfu);
    System.out.println("[+] All " + passedCount + " PS Link CDC tests passed");
  }

  private interface TestCase {
    void run() throws Exception;
  }

  private static void run(String name, TestCase testCase) throws Exception {
    try {
      testCase.run();
      passedCount++;
      System.out.println("[PASS] " + name);
    } catch (Throwable err) {
      System.err.println("[FAIL] " + name + ": " + err);
      throw err;
    }
  }

  // --- PsLinkReports tests ---

  private static void testReportsCategoriesAndNames() {
    assertTrue(PsLinkReports.isAudioDeviceCategory(PsLinkReports.CATEGORY_HEADSET), "headset");
    assertTrue(PsLinkReports.isAudioDeviceCategory(PsLinkReports.CATEGORY_EARBUDS), "earbuds");
    assertTrue(
        PsLinkReports.isAudioDeviceCategory(PsLinkReports.CATEGORY_COUPLED_SPEAKERS), "speakers");
    assertFalse(PsLinkReports.isAudioDeviceCategory(0x0000), "undef"); // Undefined.
    assertFalse(PsLinkReports.isAudioDeviceCategory(PsLinkReports.CATEGORY_GAMEPAD), "gamepad");
    assertFalse(
        PsLinkReports.isAudioDeviceCategory(0x0014), "non-coupled"); // Non-coupled speakers.
    assertFalse(PsLinkReports.isAudioDeviceCategory(0x0015), "mic"); // Standalone mic.
    assertFalse(PsLinkReports.isAudioDeviceCategory(0x0111), "case"); // Charging case.

    assertEquals(
        "PULSE Elite",
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_HEADSET, 0x054c, 0x0ece),
        "elite");
    assertEquals(
        "PULSE Explore",
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_EARBUDS, 0x054c, 0x0ecf),
        "explore");
    assertEquals(
        "PULSE Elevate",
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_COUPLED_SPEAKERS, 0x054c, 0x0fa6),
        "elevate");
    assertEquals(
        "PULSE Elite",
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_HEADSET, 0, 0),
        "zero vid/pid fallback");
    assertEquals(
        "PULSE Explore",
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_EARBUDS, 0x054c, 0),
        "sony zero pid fallback");
    assertNull(
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_HEADSET, 0x054c, 0x101c),
        "vger pro must not be mislabeled");
    assertNull(
        PsLinkReports.defaultDeviceName(PsLinkReports.CATEGORY_HEADSET, 0x10f5, 0x22a2),
        "OLP must not be mislabeled");

    byte[] buf = new byte[PsLinkReports.SIZE_DEVICE_INFO];
    buf[1] = 0x01; // Non-zero UUID.
    PsLinkCdcCodec.writeU16Le(buf, 29, PsLinkReports.CATEGORY_HEADSET);
    assertTrue(
        PsLinkReports.isNearbyEligible(PsLinkReports.parseDeviceInfo(0, buf, false)),
        "nearby headset");
    PsLinkCdcCodec.writeU16Le(buf, 29, PsLinkReports.CATEGORY_GAMEPAD);
    assertFalse(
        PsLinkReports.isNearbyEligible(PsLinkReports.parseDeviceInfo(0, buf, false)),
        "nearby gamepad rejected");
    PsLinkCdcCodec.writeU16Le(buf, 29, 0x0015); // Standalone mic.
    assertFalse(
        PsLinkReports.isNearbyEligible(PsLinkReports.parseDeviceInfo(0, buf, false)),
        "nearby mic rejected");
  }

  private static void testReportsExtendedFlagsGating() {
    byte[] buf = new byte[PsLinkReports.SIZE_DEVICE_INFO];
    buf[1] = 0x42;
    PsLinkCdcCodec.writeU16Le(buf, 21, 0x2511); // OLP Euclid PID >= 0x1000.
    PsLinkCdcCodec.writeU16Le(buf, 23, 0x3329); // OLP Euclid VID >= 0x1000.
    PsLinkCdcCodec.writeU16Le(buf, 29, PsLinkReports.CATEGORY_EARBUDS);
    buf[57] = 0x07; // leftChg | rightChg | forceMuted, micAvailable = 0.

    PsLinkReports.DeviceInfo hid = PsLinkReports.parseDeviceInfo(2, buf, false);
    assertEquals(0x2511, hid.productId, "full 16-bit pid");
    assertEquals(0x3329, hid.vendorId, "full 16-bit vid");
    assertFalse(hid.leftCharging, "hid leftCharging");
    assertFalse(hid.rightCharging, "hid rightCharging");
    assertFalse(hid.forceMuted, "hid forceMuted");
    assertTrue(hid.micAvailable, "hid micAvailable defaults true");

    PsLinkReports.DeviceInfo cdc = PsLinkReports.parseDeviceInfo(2, buf, true);
    assertTrue(cdc.leftCharging, "cdc leftCharging");
    assertTrue(cdc.rightCharging, "cdc rightCharging");
    assertTrue(cdc.forceMuted, "cdc forceMuted");
    assertFalse(cdc.micAvailable, "cdc micAvailable");

    buf[57] = 0x08;
    PsLinkReports.DeviceInfo cdcMic = PsLinkReports.parseDeviceInfo(2, buf, true);
    assertFalse(cdcMic.forceMuted, "cdc not forceMuted");
    assertTrue(cdcMic.micAvailable, "cdc micAvailable true");
  }

  // --- PsLinkCdcCodec tests ---

  private static void testCobsVectorsAndBoundaries() {
    assertNull(PsLinkCdcCodec.cobsEncode(null), "null");
    assertNull(PsLinkCdcCodec.cobsEncode(new byte[0]), "empty");
    assertNull(PsLinkCdcCodec.cobsEncode(new byte[513]), "over max");

    assertHex("01 01 00", PsLinkCdcCodec.cobsEncode(hex("00")), "single zero");
    assertHex("01 01 01 00", PsLinkCdcCodec.cobsEncode(hex("00 00")), "two zeros");
    assertHex("01 02 01 00", PsLinkCdcCodec.cobsEncode(hex("00 01")), "HCI reset");
    assertHex("02 01 01 00", PsLinkCdcCodec.cobsEncode(hex("01 00")), "01 00");
    assertHex("04 01 02 03 00", PsLinkCdcCodec.cobsEncode(hex("01 02 03")), "01 02 03");
    assertHex("01 03 03 01 01 00", PsLinkCdcCodec.cobsEncode(hex("00 03 01 00")), "enable disc");
    assertHex(
        "01 06 18 10 10 10 10 00",
        PsLinkCdcCodec.cobsEncode(hex("00 18 10 10 10 10")),
        "conf buffers");
    assertHex("01 03 1f 80 00", PsLinkCdcCodec.cobsEncode(hex("00 1f 80")), "features");
    assertHex("02 10 01 01 00", PsLinkCdcCodec.cobsEncode(hex("10 00 00")), "ack 0");
    assertHex("03 10 01 01 00", PsLinkCdcCodec.cobsEncode(hex("10 01 00")), "ack 1");
    assertHex("03 30 01 00", PsLinkCdcCodec.cobsEncode(hex("30 01")), "credit");

    // Exact 254-byte non-zero run uses canonical COBS (256 bytes, no trailing 0x01).
    byte[] nz254 = filled(254, (byte) 0x41);
    byte[] enc254 = PsLinkCdcCodec.cobsEncode(nz254);
    assertEquals(256, enc254.length, "canonical 254 nz length");
    assertEquals(0xff, enc254[0] & 0xff, "254 nz code");
    assertEquals(0x00, enc254[255] & 0xff, "254 nz delimiter");
    assertBytes(nz254, PsLinkCdcCodec.cobsDecode(enc254, 0, enc254.length - 1), "decode 254");

    // Decoder also accepts non-canonical trailing 0x01 after an exact 254-byte run.
    byte[] withTrailingOne = new byte[256];
    System.arraycopy(enc254, 0, withTrailingOne, 0, 255);
    withTrailingOne[255] = 0x01;
    assertBytes(
        nz254, PsLinkCdcCodec.cobsDecode(withTrailingOne, 0, 256), "decode 254 + trailing 01");

    int[] lengths = {253, 254, 255, 508, 512};
    for (int len : lengths) {
      byte[] sample = filled(len, (byte) 0x5a);
      byte[] encoded = PsLinkCdcCodec.cobsEncode(sample);
      assertNotNull(encoded, "encoded len " + len);
      assertBytes(sample, PsLinkCdcCodec.cobsDecode(encoded, 0, encoded.length - 1), "rt " + len);
    }

    byte[] nz254Zero = Arrays.copyOf(nz254, 255);
    byte[] encNz254Zero = PsLinkCdcCodec.cobsEncode(nz254Zero);
    assertEquals(258, encNz254Zero.length, "254 nz + 00 len");
    assertBytes(
        nz254Zero,
        PsLinkCdcCodec.cobsDecode(encNz254Zero, 0, encNz254Zero.length - 1),
        "254 nz + 00 rt");

    byte[] zeroNz254 = new byte[255];
    System.arraycopy(nz254, 0, zeroNz254, 1, 254);
    byte[] encZeroNz254 = PsLinkCdcCodec.cobsEncode(zeroNz254);
    assertEquals(257, encZeroNz254.length, "00 + 254 nz len");
    assertBytes(
        zeroNz254,
        PsLinkCdcCodec.cobsDecode(encZeroNz254, 0, encZeroNz254.length - 1),
        "00 + 254 nz rt");

    byte[] zeros512 = new byte[512];
    byte[] encZeros512 = PsLinkCdcCodec.cobsEncode(zeros512);
    assertEquals(514, encZeros512.length, "512 zeros len");
    assertBytes(
        zeros512,
        PsLinkCdcCodec.cobsDecode(encZeros512, 0, encZeros512.length - 1),
        "512 zeros rt");

    // Strict rejection of truncated and embedded-zero frames.
    assertNull(PsLinkCdcCodec.cobsDecode(hex("05 41"), 0, 2), "truncated");
    assertNull(PsLinkCdcCodec.cobsDecode(hex("03 41 00"), 0, 3), "embedded zero");
    assertNull(PsLinkCdcCodec.cobsDecode(hex("00 02 41"), 0, 3), "leading zero code");
  }

  private static void testCobsFrameBuffer() {
    PsLinkCdcCodec.CobsFrameBuffer buf = new PsLinkCdcCodec.CobsFrameBuffer();
    // Leading zeros, malformed frame [05 41], empty frame [01], and two valid frames split.
    byte[] part1 = hex("00 00 05 41 00 01 00 03 30");
    byte[] part2 = hex("01 00 00 01 02 01 00");
    buf.append(part1, 0, part1.length);
    assertNull(buf.nextFrame(), "incomplete first valid frame");
    buf.append(part2, 0, part2.length);
    assertHex("30 01", buf.nextFrame(), "first valid");
    assertHex("00 01", buf.nextFrame(), "second valid");
    assertNull(buf.nextFrame(), "drained");

    // Overflow beyond MAX_PENDING_READ_BYTES without 0x00 resynchronizes on the next delimiter.
    byte[] junk = filled(PsLinkCdcCodec.MAX_PENDING_READ_BYTES + 100, (byte) 0x42);
    buf.append(junk, 0, junk.length);
    assertNull(buf.nextFrame(), "overflow dropped");
    byte[] resync = hex("42 42 00 03 30 01 00");
    buf.append(resync, 0, resync.length);
    assertHex("30 01", buf.nextFrame(), "resynced frame");
    assertNull(buf.nextFrame(), "empty after resync");
  }

  private static void testUuidMacAndBuilders() {
    byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("  " + HOST_UUID_STR.toUpperCase() + " ");
    assertHex("00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff", uuidBe, "uuid be");
    assertNull(PsLinkCdcCodec.parseUuidBe128(null), "null uuid");
    assertNull(PsLinkCdcCodec.parseUuidBe128("00112233-4455-6677-8899-aabbccddeef"), "short");
    assertNull(PsLinkCdcCodec.parseUuidBe128("00112233-4455-6677-8899-aabb-cddeeff"), "extra dash");
    assertNull(PsLinkCdcCodec.parseUuidBe128("00112233-4455-6677-8899-aabbccddeefg"), "non-hex");

    assertEquals(HOST_MAC, PsLinkCdcCodec.deriveAdapterMac(uuidBe), "adapter mac");
    assertHex("00 1a 77 66 55 44", PsLinkCdcCodec.buildSetMacCommand(HOST_MAC), "set mac");
    assertHex(
        "00 00 00 00 4c 05 01 00 00 02 00 00 00 00 00 02",
        PsLinkCdcCodec.buildHostDeviceInfoPayload(0),
        "host device info");
    assertHex("18 fe 02 01 05", PsLinkCdcCodec.buildGetDataPayload(0xfe18, hex("01 05")), "get eq");
    assertHex("00 07 08", PsLinkCdcCodec.buildDisconnectCommand(1), "disc 1");
    assertHex("00 07 80", PsLinkCdcCodec.buildDisconnectCommand(16), "disc group 16");
    assertHex("00 06 11 22 33 44 01", PsLinkCdcCodec.buildConnectCommand(0x11223344, true), "conn");

    byte[] disc = PsLinkCdcCodec.buildSetDiscoveryDataCommand(uuidBe, TEST_SESSION_ID, true);
    assertEquals(35, disc.length, "disc cmd len");
    assertEquals(0x1f, PsLinkCdcCodec.readU16Be(disc, 2), "disc body len");
    assertEquals(0xff, disc[4] & 0xff, "disc uuid le[0]");
    assertEquals(0x00, disc[19] & 0xff, "disc uuid le[15]");
    assertEquals(TEST_SESSION_ID, PsLinkCdcCodec.readU32Le(disc, 20), "session id");
    assertEquals(1, disc[34] & 0xff, "pairing flag");

    byte[] connData =
        PsLinkCdcCodec.buildSetConnectionDataCommand(uuidBe, TEST_SESSION_ID, false, 0xdeadbeef);
    assertEquals(39, connData.length, "conn data len");
    assertEquals(0x23, PsLinkCdcCodec.readU16Be(connData, 2), "conn body len");
    assertEquals(0xdeadbeef, PsLinkCdcCodec.readU32Le(connData, 4), "pairing id");
    assertEquals(0, connData[38] & 0xff, "conn pairing flag");
  }

  private static void testGpioAndChunking() {
    assertEquals(23, PsLinkCdcCodec.adapterLedGpioId(0x0ecc), "archer a led");
    assertEquals(26, PsLinkCdcCodec.adapterLedGpioId(0x0fa3), "archer b led");
    boolean rejectedUnknownPid = false;
    try {
      PsLinkCdcCodec.adapterLedGpioId(0x9999);
    } catch (IllegalArgumentException expected) {
      rejectedUnknownPid = true;
    }
    assertTrue(rejectedUnknownPid, "unknown adapter pid rejected");

    assertTrue(PsLinkCdcCodec.isPairingButtonPress(0x0ecc, 23, 24, 1), "gpio 24 press");
    assertFalse(PsLinkCdcCodec.isPairingButtonPress(0x0ecc, 23, 23, 2), "archer a led ignored");
    assertTrue(PsLinkCdcCodec.isPairingButtonPress(0x0fa3, 26, 26, 2), "archer b alt press");
    assertFalse(PsLinkCdcCodec.isPairingButtonPress(0x0fa3, 26, 26, 1), "archer b val 1 ignored");
    assertTrue(PsLinkCdcCodec.isPairingButtonRelease(0x0fa3, 26, 26, 0), "archer b alt release");
    assertFalse(PsLinkCdcCodec.isPairingButtonRelease(0x0ecc, 23, 23, 0), "archer a led release");

    List<byte[]> empty = PsLinkCdcCodec.chunkWithCountdown(new byte[0], 40);
    assertEquals(1, empty.size(), "empty chunks");
    assertHex("00", empty.get(0), "empty commit chunk");

    List<byte[]> exact40 = PsLinkCdcCodec.chunkWithCountdown(filled(40, (byte) 7), 40);
    assertEquals(1, exact40.size(), "40B single chunk");
    assertEquals(0, exact40.get(0)[0] & 0xff, "40B countdown 0");
    assertEquals(41, exact40.get(0).length, "40B chunk len");

    List<byte[]> wipeChunks =
        PsLinkCdcCodec.chunkWithCountdown(PsLinkCdcCodec.buildLegacyPairingWipeBuffer(), 40);
    assertEquals(10, wipeChunks.size(), "396B -> 10 chunks");
    assertEquals(9, wipeChunks.get(0)[0] & 0xff, "first countdown 9");
    assertEquals(0, wipeChunks.get(9)[0] & 0xff, "last countdown 0");
    assertEquals(37, wipeChunks.get(9).length, "last chunk 1 + 36");
  }

  private static void testPairingDataAndLegacy() {
    byte[] raw = new byte[64];
    // Entry 0: sentinel 0. Entry 1: valid with pairingId=0. Entry 2: sentinel -1. Entry 3: valid.
    PsLinkCdcCodec.writeU32Le(raw, 16, 0x11111111);
    PsLinkCdcCodec.writeU32Le(raw, 20, 0);
    PsLinkCdcCodec.writeU16Le(raw, 24, 0x0010);
    PsLinkCdcCodec.writeU32Le(raw, 32, -1);
    PsLinkCdcCodec.writeU32Le(raw, 48, 0x22222222);
    PsLinkCdcCodec.writeU32Le(raw, 52, 0xabcdef01);
    PsLinkCdcCodec.writeU16Le(raw, 56, 0x0012);

    List<PsLinkCdcCodec.PairingEntry> parsed = PsLinkCdcCodec.parsePairingData(raw);
    assertEquals(2, parsed.size(), "parsed count");
    assertEquals(16, PsLinkCdcCodec.encodePairingData(parsed, false).length, "drop zero id");
    assertEquals(32, PsLinkCdcCodec.encodePairingData(parsed, true).length, "keep zero id");

    assertNull(PsLinkCdcCodec.parseLegacyPairingData(new byte[171]), "legacy too short");
    byte[] legacy = buildLegacyPd(new int[] {0x0a0b0c0d, 0, -1, 0x01020304});
    List<Integer> macs = PsLinkCdcCodec.parseLegacyPairingData(legacy);
    assertEquals(Arrays.asList(0x0a0b0c0d, 0x01020304), macs, "legacy macs");

    byte[] wipe = PsLinkCdcCodec.buildLegacyPairingWipeBuffer();
    assertEquals(396, wipe.length, "wipe len");
    assertEquals(1, wipe[394] & 0xff, "wipe flag lo");
    assertEquals(0, wipe[395] & 0xff, "wipe flag hi");
    assertTrue(PsLinkCdcCodec.parseLegacyPairingData(wipe).isEmpty(), "wipe has no macs");
  }

  private static void testDiscoveryV2AndLegacy() {
    byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("11223344-5566-7788-99aa-bbccddeeff00");
    byte[] evt =
        buildDiscoveryEvent(
            0x01020304,
            0x0a0b0c0d,
            2,
            uuidBe,
            0x054c,
            0x101c,
            0x0206,
            PsLinkReports.CATEGORY_HEADSET,
            true,
            HOST_MAC,
            "My Headset");
    PsLinkCdcCodec.DiscoveryInfo info = PsLinkCdcCodec.parseDiscoveryEvent(evt);
    assertNotNull(info, "v2 parsed");
    assertEquals(0x01020304, info.macAddress, "mac");
    assertEquals(0x0a0b0c0d, info.coupledGroupAddress, "group");
    assertEquals(2, info.coupledGroupPosition, "pos");
    assertBytes(uuidBe, info.uuidBe, "uuid");
    assertEquals(0x101c, info.productId, "pid");
    assertEquals(0x054c, info.vendorId, "vid");
    assertTrue(info.pairingEnabled, "pairing");
    assertEquals(HOST_MAC, info.lastConnectedMac, "lastConnectedMac");
    assertEquals("My Headset", info.deviceName, "name");

    // Unsupported VID:PID is dropped.
    byte[] bad =
        buildDiscoveryEvent(
            1, 0, 0, uuidBe, 0x1234, 0x5678, 0x0200, PsLinkReports.CATEGORY_HEADSET, true, 0, "X");
    assertNull(PsLinkCdcCodec.parseDiscoveryEvent(bad), "unsupported dropped");

    // Legacy coupled discovery (frame[10] != 0) must not drop or throw on 12-byte truncation.
    byte[] shortLegacy = new byte[12];
    shortLegacy[10] = 0x20;
    assertNull(PsLinkCdcCodec.parseLegacyDiscoveryEvent(shortLegacy), "short coupled legacy");

    byte[] legacyCoupled = buildLegacyDiscoveryEvent(0x55667788, 0x11110000, 2, uuidBe, 0x0143);
    PsLinkCdcCodec.DiscoveryInfo leg = PsLinkCdcCodec.parseLegacyDiscoveryEvent(legacyCoupled);
    assertNotNull(leg, "coupled legacy parsed");
    assertEquals(2, leg.coupledGroupPosition, "legacy pos");
    assertEquals(0x0143, leg.fwVersion, "legacy fw");
    assertEquals("Old Buds", leg.deviceName, "legacy dev name trimmed");
    assertEquals("PULSE Explore", leg.productName, "legacy prod name trimmed");

    // Legacy discovery with groupPos == 0 uses a 12-byte header (204 bytes total on the wire).
    byte[] legacyZeroPos = buildLegacyDiscoveryEvent(0x11223344, 0x55667788, 0, uuidBe, 0x0134);
    assertEquals(204, legacyZeroPos.length, "legacy pos 0 wire len");
    PsLinkCdcCodec.DiscoveryInfo legZero = PsLinkCdcCodec.parseLegacyDiscoveryEvent(legacyZeroPos);
    assertNotNull(legZero, "pos 0 legacy parsed");
    assertEquals(0, legZero.coupledGroupPosition, "legacy pos 0");
    assertEquals(0x55667788, legZero.coupledGroupAddress, "legacy pos 0 group");
    assertEquals(0x0134, legZero.fwVersion, "legacy pos 0 fw");
    assertFalse(legZero.pairingEnabled, "legacy pos 0 pairing false");

    // Firmware threshold boundaries: < 0x0200 is legacy, >= 0x0200 is CDC v2.
    assertTrue(PsLinkCdcCodec.isLegacyFirmware(0x0000), "0.00 legacy");
    assertTrue(PsLinkCdcCodec.isLegacyFirmware(0x0134), "1.34 legacy");
    assertTrue(PsLinkCdcCodec.isLegacyFirmware(0x01ff), "1.ff legacy");
    assertFalse(PsLinkCdcCodec.isLegacyFirmware(0x0200), "2.00 v2");
    assertFalse(PsLinkCdcCodec.isLegacyFirmware(0x0205), "2.05 v2");
    assertTrue(PsLinkCdcCodec.isLegacyFirmware(0, 0), "(0, 0) legacy");
    assertTrue(PsLinkCdcCodec.isLegacyFirmware(1, 0x34), "(1, 0x34) legacy");
    assertTrue(PsLinkCdcCodec.isLegacyFirmware(1, 0xff), "(1, 0xff) legacy");
    assertFalse(PsLinkCdcCodec.isLegacyFirmware(2, 0), "(2, 0) v2");
    assertFalse(PsLinkCdcCodec.isLegacyFirmware(2, 5), "(2, 5) v2");
  }

  private static void testRtConfigVectorsAndMerge() {
    // Verified vector 1.
    PsLinkCdcCodec.RtConfig vec1 =
        new PsLinkCdcCodec.RtConfig(
            2, 1, Collections.singletonList(new PsLinkCdcCodec.RtStream(0, 1, 2, 4, 8, 0, null)));
    assertHex("50 80 48 42 00", PsLinkCdcCodec.encodeRtConfig(vec1), "rt vec 1");

    // Verified vector 2.
    PsLinkCdcCodec.RtConfig vec2 =
        new PsLinkCdcCodec.RtConfig(
            1,
            0,
            Arrays.asList(
                new PsLinkCdcCodec.RtStream(
                    0, 16, 4, 10, 20, 1, new PsLinkCdcCodec.LosslessCaps(1, 2, 3, 16, 2, 0, 0)),
                new PsLinkCdcCodec.RtStream(2, 0, 1, 1, 2, 0, null)));
    assertHex(
        "21 04 10 a5 21 23 40 80 10 04 10 80", PsLinkCdcCodec.encodeRtConfig(vec2), "rt vec 2");

    // Verified vector 3.
    PsLinkCdcCodec.RtConfig vec3 =
        new PsLinkCdcCodec.RtConfig(
            5,
            1,
            Collections.singletonList(
                new PsLinkCdcCodec.RtStream(
                    0, 16, 3, 12, 24, 1, new PsLinkCdcCodec.LosslessCaps(2, 2, 4, 24, 3, 1, 7))));
    assertHex("b0 84 0c c6 22 24 60 d3 80", PsLinkCdcCodec.encodeRtConfig(vec3), "rt vec 3");

    // Round-trip vector 2 and remap destination 16 -> 17 (coupled groupIdx = 1).
    PsLinkCdcCodec.RtConfig remapped =
        PsLinkCdcCodec.parseRtConfig(PsLinkCdcCodec.encodeRtConfig(vec2), 3, 17);
    assertEquals(17, remapped.streams.get(0).destination, "dst 16 -> 17");
    assertEquals(2, remapped.streams.get(1).source, "src 2 preserved");
    assertEquals(16, remapped.streams.get(0).losslessCaps.sampleSize, "sampleSize");

    // Merge coupled L (dev 1) and R (dev 2): shared downlink (0, 17, 1) deduplicates, uplinks stay.
    byte[] memberTemplate =
        PsLinkCdcCodec.encodeRtConfig(
            new PsLinkCdcCodec.RtConfig(
                1,
                0,
                Arrays.asList(
                    new PsLinkCdcCodec.RtStream(
                        0, 16, 4, 10, 20, 1, new PsLinkCdcCodec.LosslessCaps(1, 2, 3, 16, 2, 0, 0)),
                    new PsLinkCdcCodec.RtStream(1, 0, 1, 1, 2, 0, null))));
    PsLinkCdcCodec.RtConfig left = PsLinkCdcCodec.parseRtConfig(memberTemplate, 1, 17);
    PsLinkCdcCodec.RtConfig right = PsLinkCdcCodec.parseRtConfig(memberTemplate, 2, 17);
    PsLinkCdcCodec.RtConfig merged = PsLinkCdcCodec.combineRtConfigs(Arrays.asList(left, right));
    assertEquals(3, merged.streams.size(), "1 downlink + 2 uplinks");
    assertEquals(17, merged.streams.get(0).destination, "downlink dst");
    assertEquals(1, merged.streams.get(1).source, "left uplink");
    assertEquals(2, merged.streams.get(2).source, "right uplink");
  }

  // --- PsLinkCdcSession tests ---

  private static void testInvalidUuidAndSilence() {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    PsLinkCdcSession bad =
        new PsLinkCdcSession(adapter, 0x0fa3, "not-a-uuid", clock, NOOP_LOGGER, TEST_SESSION_ID);
    assertFalse(bad.start(), "invalid uuid fails start");
    assertEquals(0, adapter.claimCount, "no claim on invalid uuid");
    bad.close();

    FakeAdapter silenceAdapter = new FakeAdapter();
    PsLinkCdcSession silencer =
        new PsLinkCdcSession(silenceAdapter, 0x0fa3, null, clock, NOOP_LOGGER, TEST_SESSION_ID);
    assertTrue(silencer.silence(), "silence without uuid succeeds");
    assertFalse(silenceAdapter.claimed, "released after silence");
    assertEquals(
        Arrays.asList(0x04, 0x21, 0x01), silenceAdapter.hciOpcodes(), "silence opcode order");
    assertTrue(silenceAdapter.sawEventAck(0x00), "reset complete acked");
    silencer.close();
  }

  private static void testStartAndLocaleWithoutClient() {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    // Pre-queue a stale frame that start() must flush before RESET.
    adapter.enqueueRawFrame(hex("30 01"));
    PsLinkCdcSession session = newSession(adapter, 0x0ecc, clock);
    try {
      assertTrue(session.start(), "start ok");
      assertEquals(PsLinkCdcSession.STATE_SEARCHING, session.getHostState(), "searching");
      assertEquals(
          Arrays.asList(0x01, 0x18, 0x1f, 0x1a, 0x02, 0x05, 0x03, 0x20),
          adapter.hciOpcodes(),
          "init sequence");
      assertTrue(adapter.sawEventAck(0x00), "acked reset complete");

      // Locale SET/GET must work with zero connected clients and send a 35-byte payload.
      assertTrue(
          session.setReport(PsLinkReports.REPORT_LOCALE, PsLinkReports.encodeLocale("de-DE")),
          "set locale");
      assertEquals(35, adapter.lastLocalePayloadLen, "locale payload 35B");
      byte[] locBuf = new byte[PsLinkReports.SIZE_LOCALE];
      assertTrue(session.getReport(PsLinkReports.REPORT_LOCALE, locBuf), "get locale");
      assertEquals(0x80, locBuf[0] & 0xff, "locale report id");
      assertEquals("de-DE", PsLinkCdcCodec.decodeNulTerminatedUtf8(locBuf, 1, 36), "locale text");
    } finally {
      session.close();
    }
  }

  private static void testLegacyMigrationHappyPath() {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    adapter.legacyPd = buildLegacyPd(new int[] {0x11111111, 0x33333333});
    adapter.v2Pd =
        PsLinkCdcCodec.encodePairingData(
            Arrays.asList(
                new PsLinkCdcCodec.PairingEntry(0x11111111, 0xaaaa0001, 0x0010),
                new PsLinkCdcCodec.PairingEntry(0x22222222, 0, 0x0011)),
            true);
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start ok");
      List<PsLinkCdcCodec.PairingEntry> migrated = PsLinkCdcCodec.parsePairingData(adapter.v2Pd);
      assertEquals(3, migrated.size(), "merged 3 entries");
      assertEquals(0xaaaa0001, migrated.get(0).pairingId, "existing v2 preserved");
      assertEquals(0, migrated.get(1).pairingId, "zero pairingId preserved");
      assertEquals(0x33333333, migrated.get(2).macAddress, "legacy appended");
      assertEquals(0x33333333, migrated.get(2).pairingId, "legacy pairingId == mac");
      assertEquals(1, adapter.legacyWriteCount, "legacy wiped once");
      assertBytes(
          PsLinkCdcCodec.buildLegacyPairingWipeBuffer(), adapter.legacyPd, "legacy wipe image");
    } finally {
      session.close();
    }
  }

  private static void testLegacyMigrationSafety() {
    // Terminal [0x03, 0xff] on v2 read must abort quickly without writing v2 or wiping legacy.
    TestClock clock = new TestClock();
    FakeAdapter failRead = new FakeAdapter();
    failRead.legacyPd = buildLegacyPd(new int[] {0x44444444});
    failRead.v2ReadFailStatus = 0xff;
    long before = System.nanoTime();
    PsLinkCdcSession readFailSession = newSession(failRead, 0x0fa3, clock);
    try {
      assertTrue(readFailSession.start(), "start continues on v2 read error");
      long elapsedMs = (System.nanoTime() - before) / 1_000_000L;
      assertTrue(elapsedMs < 1500L, "terminal 0x03/0xff did not stall 2s: " + elapsedMs);
      assertEquals(0, failRead.v2WriteCount, "no v2 write");
      assertEquals(0, failRead.legacyWriteCount, "no legacy wipe");
    } finally {
      readFailSession.close();
    }

    // CHUNK_WRITE_FAIL (0x20) on v2 write must leave legacy pairing data intact.
    FakeAdapter failWrite = new FakeAdapter();
    failWrite.legacyPd = buildLegacyPd(new int[] {0x44444444});
    failWrite.v2WriteStatus = 0x20; // PD_STATUS_CHUNK_WRITE_FAIL
    PsLinkCdcSession writeFailSession = newSession(failWrite, 0x0fa3, clock);
    try {
      assertTrue(writeFailSession.start(), "start continues on v2 write error");
      assertEquals(0, failWrite.legacyWriteCount, "no legacy wipe on write fail");
    } finally {
      writeFailSession.close();
    }

    // Missing migrated MAC in v2 read-back must leave legacy pairing data intact.
    FakeAdapter dropReadback = new FakeAdapter();
    dropReadback.legacyPd = buildLegacyPd(new int[] {0x44444444});
    dropReadback.dropV2WritesOnPersist = true;
    PsLinkCdcSession dropSession = newSession(dropReadback, 0x0fa3, clock);
    try {
      assertTrue(dropSession.start(), "start continues on read-back mismatch");
      assertEquals(0, dropReadback.legacyWriteCount, "no legacy wipe on read-back mismatch");
    } finally {
      dropSession.close();
    }
  }

  private static void testFramingLongMsgAndCoalesced() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
      byte[] fullDisc =
          buildDiscoveryEvent(
              0x01010101,
              0,
              0,
              uuidBe,
              0x054c,
              0x0ece,
              0x0205,
              PsLinkReports.CATEGORY_HEADSET,
              true,
              0,
              "Fragmented Elite");

      // Send an aborted 2-fragment event (subId = 0x09) immediately interrupted by a valid
      // 2-fragment discovery event (subId = 0x01).
      adapter.enqueueRawFrame(new byte[] {0x18, (byte) 0x82, 0x09, 0x00});
      int split = 25;
      byte[] frag0 = new byte[3 + (split - 2)];
      frag0[0] = 0x18;
      frag0[1] = (byte) 0x82;
      frag0[2] = fullDisc[1];
      System.arraycopy(fullDisc, 2, frag0, 3, split - 2);
      byte[] frag1 = new byte[2 + (fullDisc.length - split)];
      frag1[0] = 0x18;
      frag1[1] = 0x01;
      System.arraycopy(fullDisc, split, frag1, 2, fullDisc.length - split);
      adapter.enqueueRawFrame(frag0);
      adapter.enqueueRawFrame(frag1);

      waitFor(
          () -> {
            byte[] net = new byte[PsLinkReports.SIZE_IN_NETWORK];
            return session.getReport(0x82, net) && net[1] == 1;
          },
          1000L,
          "fragmented discovery visible");
      assertTrue(adapter.sawEventAck(0x09), "aborted long event 0x09 acked");
      assertTrue(adapter.sawEventAck(0x01), "reassembled event 0x01 acked");

      // Coalesced 0x30 credit + 0x20 GDP locale notification and truncated 0x20 TLV both return
      // host credits (30 01).
      int creditsBefore = adapter.hostCreditsSent();
      byte[] localeGdp =
          buildGdpRx(
              0, PsLinkCdcCodec.HANDLE_NETWORK_LOCALE, "fr-FR\0".getBytes(StandardCharsets.UTF_8));
      byte[] coalesced = new byte[2 + localeGdp.length];
      coalesced[0] = 0x30;
      coalesced[1] = 0x01;
      System.arraycopy(localeGdp, 0, coalesced, 2, localeGdp.length);
      adapter.enqueueRawFrame(coalesced);
      // Truncated TLV (declares len 50, only 2 bytes present).
      adapter.enqueueRawFrame(hex("20 00 00 23 05 fe 32 41 42"));
      waitFor(() -> adapter.hostCreditsSent() >= creditsBefore + 2, 1000L, "credits returned");
    } finally {
      session.close();
    }
  }

  private static void testPairingConnectAndFailStates() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    adapter.v2Pd =
        PsLinkCdcCodec.encodePairingData(
            Collections.singletonList(
                new PsLinkCdcCodec.PairingEntry(0x12340001, 0x11110001, 0x0010)),
            false);
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      // Auto-reconnect from SEARCHING; connect failure returns to SEARCHING.
      byte[] pairedUuidBe = PsLinkCdcCodec.parseUuidBe128("10203040-5060-7080-90a0-b0c0d0e0f001");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x12340001,
              0,
              0,
              pairedUuidBe,
              0x054c,
              0x0ece,
              0x0205,
              PsLinkReports.CATEGORY_HEADSET,
              false,
              HOST_MAC,
              "Elite"));
      waitFor(() -> adapter.lastConnectMac == 0x12340001, 1000L, "auto-reconnect");
      adapter.enqueueRawFrame(hex("10 04"));
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_SEARCHING,
          1000L,
          "connect fail returns to searching");

      // Advance past the 2 s reconnect cooldown, then tap Archer B GPIO 26 (press + release so
      // hold timers do not trigger) to enter pairing mode and advertise pairingEnabled = 1.
      clock.advanceMs(3_000L);
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 2}));
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 0}));
      waitFor(
          () ->
              session.getHostState() == PsLinkCdcSession.STATE_PAIRING
                  && adapter.lastDiscPairingEnabled,
          1000L,
          "gpio enters pairing");

      // Auto-connect to an unpaired headset while pairing; failure returns to PAIRING.
      byte[] unpairedUuidBe = PsLinkCdcCodec.parseUuidBe128("10203040-5060-7080-90a0-b0c0d0e0f002");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x12340002,
              0,
              0,
              unpairedUuidBe,
              0x054c,
              0x0ece,
              0x0205,
              PsLinkReports.CATEGORY_HEADSET,
              true,
              0,
              "Elite 2"));
      waitFor(() -> adapter.lastConnectMac == 0x12340002, 1000L, "pairing connect");
      adapter.enqueueRawFrame(hex("10 05"));
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_PAIRING,
          1000L,
          "connect fail stays pairing");

      // Pairing timeout (120 s) returns to SEARCHING and clears pairingEnabled in HCI 0x02.
      clock.advanceMs(121_000L);
      waitFor(
          () ->
              session.getHostState() == PsLinkCdcSession.STATE_SEARCHING
                  && !adapter.lastDiscPairingEnabled,
          1000L,
          "pairing timeout clears flag");
    } finally {
      session.close();
    }
  }

  private static void testHeadsetReportsEqAndRename() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    // Pre-populate identical pairing entry to verify no redundant NVRAM write-back on reconnect.
    adapter.v2Pd =
        PsLinkCdcCodec.encodePairingData(
            Collections.singletonList(
                new PsLinkCdcCodec.PairingEntry(0x00aa0001, 0x55551111, 0x0010)),
            false);
    FakeDevice headset = new FakeDevice(1, 0x55551111, 0x0010);
    headset.batteryPercent = 99; // Rounds to 15 (not truncated to 14).
    headset.charging = true;
    headset.hasEq = true;
    headset.hasSidetone = true;
    headset.rawCaps = true; // Unwrapped 32-byte 0xfe00 bitmask.
    headset.speakerVolume = 11;
    headset.sidetoneVolume = 6;
    headset.eqPreset = 2;
    headset.eqBands[2] = new int[] {-2, 3, 0, -4, 5}; // Shooter (tests low/high nibbles).
    headset.eqBands[5] = new int[] {-6, 6, -1, 4, -3}; // UserMode3.
    headset.eqNames[3] = "Custom One";
    headset.eqNames[4] = "";
    headset.eqNames[5] = "Bass Max";
    headset.productName = "PULSE Elite";
    headset.deviceName = "Initial Name";
    adapter.devices.put(1, headset);

    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("11112222-3333-4444-5555-666677778888");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00aa0001,
              0,
              0,
              uuidBe,
              0x054c,
              0x0ece,
              0x0206,
              PsLinkReports.CATEGORY_HEADSET,
              false,
              HOST_MAC,
              "Initial Name"));
      waitFor(() -> adapter.lastConnectMac == 0x00aa0001, 1000L, "auto-reconnect");
      adapter.enqueueRawFrame(buildConnectedEvent(0x00aa0001, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "headset ready");

      // Capabilities (0xfe00) must be fetched before audio state (0xfe14) so sidetone is known.
      assertTrue(adapter.capsQueriedBeforeAudio, "0xfe00 queried before 0xfe14");

      // No redundant NVRAM rewrite when MRU list did not change.
      assertEquals(0, adapter.v2WriteCount, "no redundant PD write");

      // Dirty buffer passed to 0xb0 must be zeroed and preserve report ID, [19..20]=0, rounded bat.
      byte[] infoBuf = filled(PsLinkReports.SIZE_DEVICE_INFO, (byte) 0xff);
      assertTrue(session.getReport(0xb0, infoBuf), "get 0xb0");
      assertEquals(0xb0, infoBuf[0] & 0xff, "0xb0 report id");
      assertEquals(0, PsLinkCdcCodec.readU16Le(infoBuf, 19), "net fw zeroed");
      PsLinkReports.DeviceInfo info = PsLinkReports.parseDeviceInfo(0, infoBuf, true);
      assertEquals(UUID.fromString("11112222-3333-4444-5555-666677778888"), info.uuid, "uuid");
      assertEquals(15, info.batteryLevel, "99% rounds to 15");
      assertTrue(info.charging, "charging");
      assertFalse(info.leftCharging, "buf[57] cleared");
      assertFalse(info.forceMuted, "not forceMuted");
      assertTrue(info.micAvailable, "micAvailable");
      assertEquals(15, info.microphoneVolume, "unmuted = 15");
      assertEquals(11, info.speakerVolume, "speaker vol");

      // 0xff battery sentinel must not overwrite populated 99%.
      adapter.enqueueRawFrame(buildGdpRx(1, 0xfe10, new byte[] {(byte) 0xff, 0, 0}));
      // 0xfe12: shortcut bit 0x08 set, plus simultaneous Vol+ and Vol- cleared atomically.
      adapter.enqueueRawFrame(buildGdpRx(1, 0xfe12, new byte[] {0x0b}));
      waitFor(
          () -> {
            byte[] tmp = new byte[64];
            return session.getReport(0xb0, tmp) && (tmp[40] & 0x01) != 0;
          },
          1000L,
          "shortcut propagated");
      assertTrue(session.getReport(0xb0, infoBuf), "get 0xb0 after btn");
      assertEquals(15, infoBuf[43] & 0x0f, "0xff sentinel ignored");
      assertEquals(0, infoBuf[39] & 0x18, "vol+ and vol- both cleared");

      // 0xd0 GET returns all 6 presets including preset 5 and high-nibble bands.
      byte[] audioBuf = new byte[PsLinkReports.SIZE_AUDIO_SETTINGS];
      assertTrue(session.getReport(0xd0, audioBuf), "get 0xd0");
      PsLinkReports.AudioSettings audio = PsLinkReports.parseAudioSettings(audioBuf);
      assertEquals(2, audio.eqPreset.intValue(), "active preset");
      assertEquals(6, audio.sidetoneVolume.intValue(), "sidetone");
      assertTrue(audio.eqPresetValid[5], "preset 5 valid");
      assertInts(new int[] {-2, 3, 0, -4, 5}, audio.eqBands[2], "shooter bands");
      assertInts(new int[] {-6, 6, -1, 4, -3}, audio.eqBands[5], "user3 bands");

      // Volume-only 0xd0 SET must NOT touch preset 2 (Shooter).
      int eqWritesBefore = adapter.eqBandWritePresets.size();
      assertTrue(session.setReport(0xd0, PsLinkReports.encodeSpeakerVolume(0, 7)), "set vol");
      assertTrue(
          session.setReport(
              0xd0, PsLinkReports.encodeEqUserBands(0, 5, new int[] {1, -2, 3, -4, 5})),
          "set eq 5");
      waitFor(
          () -> headset.speakerVolume == 7 && adapter.eqBandWritePresets.size() > eqWritesBefore,
          1000L,
          "vol + eq5 sent");
      assertEquals(Collections.singletonList(5), adapter.eqBandWritePresets, "only preset 5 sent");
      // Disconnected slot 3 must reject 0xd0 SET.
      assertFalse(session.setReport(0xd3, PsLinkReports.encodeSpeakerVolume(3, 4)), "bad slot");

      // 0xd8 select-only, N+4 write, and empty-name reset.
      assertTrue(session.setReport(0xd8, PsLinkReports.encodeEqNameSelect(0, 5)), "select 5");
      byte[] eqNameBuf = new byte[PsLinkReports.SIZE_EQ_NAME];
      assertTrue(session.getReport(0xd8, eqNameBuf), "get eq name 5");
      assertEquals(5, eqNameBuf[1] & 0x0f, "selected preset 5");
      assertEquals("Bass Max", PsLinkReports.parseEqName(eqNameBuf), "eq name 5");

      assertTrue(session.setReport(0xd8, PsLinkReports.encodeEqNameWrite(0, 3, "FPS")), "write eq");
      assertHex("02 03 00 46 50 53 00", adapter.lastEqNamePayload, "N+4 bytes");

      assertTrue(session.setReport(0xd8, PsLinkReports.encodeEqNameWrite(0, 3, "")), "clear eq");
      assertHex("02 03 00 00", adapter.lastEqNamePayload, "empty eq name");
      assertTrue(session.getReport(0xd8, eqNameBuf), "get cleared eq name");
      assertEquals("", PsLinkReports.parseEqName(eqNameBuf), "cleared to empty");

      // 0xa0 blocking rename (>40B multi-chunk, truncated to 61 UTF-8 bytes + NUL) + immediate GET.
      String longName = "012345678901234567890123456789012345678901234567890123456789AB"; // 62 B
      assertTrue(session.setReport(0xa0, PsLinkReports.encodeName(0, longName)), "rename");
      headset.shortFirstNameChunk = true; // Verify RX sequential append with 10-byte first chunk.
      byte[] nameBuf = new byte[PsLinkReports.SIZE_NAME];
      assertTrue(session.getReport(0xa0, nameBuf), "get name");
      assertEquals(longName.substring(0, 61), PsLinkReports.parseName(nameBuf), "61B name");

      // 0xc0 product name returns productName, not custom deviceName.
      byte[] prodBuf = new byte[PsLinkReports.SIZE_PRODUCT_NAME];
      assertTrue(session.getReport(0xc0, prodBuf), "get product name");
      assertEquals("PULSE Elite", PsLinkReports.parseName(prodBuf), "product name");
    } finally {
      session.close();
    }
  }

  private static void testMuteRetryAndVgerPro() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    FakeDevice vger = new FakeDevice(1, 0x7777, 0x0010);
    vger.muted = false;
    vger.micAvailable = true;
    adapter.devices.put(1, vger);

    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("22222222-3333-4444-5555-666677778888");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00bb0001,
              0,
              0,
              uuidBe,
              0x054c,
              0x101c,
              0x0206,
              PsLinkReports.CATEGORY_HEADSET,
              true,
              0,
              "Vger Pro"));
      adapter.enqueueRawFrame(buildConnectedEvent(0x00bb0001, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "vger ready");

      // Refuse mute echo: must retry at most once (2 writes total), never loop forever.
      vger.refuseMuteWrites = true;
      assertTrue(session.setReport(0xd0, PsLinkReports.encodeConsoleMute(0, true)), "mute");
      waitFor(() -> adapter.muteWriteCount >= 2, 1000L, "single retry sent");
      Thread.sleep(120L);
      assertEquals(2, adapter.muteWriteCount, "bounded to 1 retry");

      // Detach boom via 0xfe11 (0x03 = muted | muteRequired, micAvailable=0) after a 0xfe12 mute
      // press; verify 0xb0 byte 57 reflects muteRequired (0x04) without micAvailable (0x08) and
      // clears mutePressed (byte 39 bit 0x20).
      vger.refuseMuteWrites = false;
      adapter.enqueueRawFrame(buildGdpRx(1, 0xfe12, new byte[] {0x04})); // Mute button pressed.
      vger.muted = true;
      vger.muteRequired = true;
      vger.micAvailable = false;
      adapter.enqueueRawFrame(buildGdpRx(1, 0xfe11, new byte[] {0x03}));

      byte[] infoBuf = new byte[64];
      waitFor(
          () -> session.getReport(0xb0, infoBuf) && (infoBuf[57] & 0x0c) == 0x04,
          1000L,
          "0xb0 reflects boom detach");
      assertEquals(0, infoBuf[39] & 0x20, "mutePressed cleared on boom detach");

      // Attempting to unmute while muteRequired must skip TX and keep currentMute = true.
      int before = adapter.muteWriteCount;
      assertTrue(session.setReport(0xd0, PsLinkReports.encodeConsoleMute(0, false)), "unmute");
      Thread.sleep(120L);
      assertEquals(before, adapter.muteWriteCount, "unmute skipped");
      assertTrue(session.getReport(0xb0, infoBuf), "get 0xb0 still muted");
      assertEquals(0, (infoBuf[43] >>> 4) & 0x0f, "still muted");
    } finally {
      session.close();
    }
  }

  private static void testSidetoneEchoWindow() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    FakeDevice dev = new FakeDevice(1, 0x8888, 0x0010);
    dev.sidetoneVolume = 4;
    dev.echoStaleSidetone = true;
    adapter.devices.put(1, dev);

    PsLinkCdcSession session = newSession(adapter, 0x0ecc, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("33333333-3333-4444-5555-666677778888");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00cc0001, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0205, 0x0010, true, 0, "Elite"));
      adapter.enqueueRawFrame(buildConnectedEvent(0x00cc0001, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "ready");

      assertTrue(session.setReport(0xd0, PsLinkReports.encodeSidetoneVolume(0, 12)), "set st");
      waitFor(() -> adapter.sidetoneWriteCount == 1, 1000L, "st written");
      Thread.sleep(50L);
      byte[] audioBuf = new byte[64];
      assertTrue(session.getReport(0xd0, audioBuf), "get 0xd0");
      assertEquals(12, audioBuf[21] & 0x0f, "stale echo suppressed");

      // After 500 ms window, device-initiated sidetone updates are accepted again.
      clock.advanceMs(600L);
      adapter.enqueueRawFrame(buildGdpRx(1, 0xfe21, new byte[] {9}));
      waitFor(
          () -> {
            byte[] tmp = new byte[64];
            return session.getReport(0xd0, tmp) && (tmp[21] & 0x0f) == 9;
          },
          1000L,
          "sidetone accepted after window");
    } finally {
      session.close();
    }
  }

  private static void testCoupledSpeakersAndRtConfig() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    int groupAddr = 0x55aa0001;
    byte[] sharedUuid = PsLinkCdcCodec.parseUuidBe128("44444444-0000-0000-0000-000000000000");
    byte[] leftUuid = PsLinkCdcCodec.parseUuidBe128("44444444-1111-1111-1111-111111111111");
    byte[] rightUuid = PsLinkCdcCodec.parseUuidBe128("44444444-2222-2222-2222-222222222222");

    FakeDevice left = new FakeDevice(1, 0x9999, PsLinkReports.CATEGORY_COUPLED_SPEAKERS);
    left.batteryPercent = 93; // 14/15
    left.coupleLeftUuidBe = leftUuid;
    left.coupleRightUuidBe = rightUuid;
    FakeDevice right = new FakeDevice(2, 0x9999, PsLinkReports.CATEGORY_COUPLED_SPEAKERS);
    right.batteryPercent = 53; // 8/15
    right.charging = true;
    adapter.devices.put(1, left);
    adapter.devices.put(2, right);

    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00dd0001, groupAddr, 1, sharedUuid, 0x054c, 0x0fa5, 0x0206, 0x0012, true, 0, "L"));
      // Connect Left only with groupIdx = 1 -> compositeId = 17.
      adapter.enqueueRawFrame(
          buildConnectedEvent(0x00dd0001, 1, groupAddr, 1, 1, sampleCoupledRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "left ready");

      byte[] infoBuf = new byte[64];
      assertTrue(session.getReport(0xb0, infoBuf), "get 0xb0 left only");
      PsLinkReports.DeviceInfo leftOnly = PsLinkReports.parseDeviceInfo(0, infoBuf, true);
      assertEquals(14, leftOnly.batteryLevel, "single member not halved");
      assertTrue(leftOnly.leftPresent, "left present");
      assertFalse(leftOnly.rightPresent, "right absent");
      assertFalse(leftOnly.micAvailable, "no mic without right speaker");

      // Discover and connect Right speaker (auto-connects as sibling).
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00dd0002, groupAddr, 2, sharedUuid, 0x054c, 0x0fa6, 0x0206, 0x0012, false, 0, "R"));
      waitFor(() -> adapter.lastConnectMac == 0x00dd0002, 1000L, "sibling auto-connect");
      adapter.enqueueRawFrame(
          buildConnectedEvent(0x00dd0002, 2, groupAddr, 2, 1, sampleCoupledRtBytes()));
      waitFor(
          () -> {
            byte[] tmp = new byte[64];
            if (!session.getReport(0xb0, tmp)) {
              return false;
            }
            PsLinkReports.DeviceInfo parsed = PsLinkReports.parseDeviceInfo(0, tmp, true);
            return parsed.rightPresent
                && parsed.uuid.equals(UUID.fromString("44444444-1111-1111-1111-111111111111"));
          },
          2000L,
          "right connected + 0xfe22 applied");

      // Verify RTConfig used compositeId 17 and deduplicated downlink (3 streams total).
      PsLinkCdcCodec.RtConfig lastRt = PsLinkCdcCodec.parseRtConfig(adapter.lastRtPayload, 1, 1);
      assertEquals(3, lastRt.streams.size(), "merged 3 streams");
      assertEquals(17, lastRt.streams.get(0).destination, "compositeId 17");

      assertTrue(session.getReport(0xb0, infoBuf), "get 0xb0 both");
      PsLinkReports.DeviceInfo both = PsLinkReports.parseDeviceInfo(0, infoBuf, true);
      assertEquals(11, both.batteryLevel, "avg (14+8)/2 = 11");
      assertTrue(both.rightCharging, "right charging");
      assertTrue(both.micAvailable, "mic available with right speaker");

      // All-zero left side in a later 0xfe22 must NOT wipe Left's UUID.
      byte[] partialCouple = new byte[34];
      System.arraycopy(PsLinkCdcCodec.reverseUuid(rightUuid, 0), 0, partialCouple, 0, 16);
      adapter.enqueueRawFrame(buildGdpRx(1, 0xfe22, partialCouple));
      // Subsequent beacon carrying old shared UUID must keep Left's 0xfe22 UUID and single slot.
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00dd0001, groupAddr, 1, sharedUuid, 0x054c, 0x0fa5, 0x0206, 0x0012, false, 0, "L"));
      Thread.sleep(100L);
      assertTrue(session.getReport(0xb0, infoBuf), "get 0xb0 after partial 0xfe22");
      assertEquals(
          UUID.fromString("44444444-1111-1111-1111-111111111111"),
          PsLinkReports.parseDeviceInfo(0, infoBuf, true).uuid,
          "left uuid preserved");
      assertEquals(1, inNetworkCount(session), "no duplicate slot");

      // Stale battery refresh after 5 s queries each member once (2, not N^2 = 4).
      int batBefore = adapter.batteryQueryCount;
      clock.advanceMs(6000L);
      assertTrue(session.getReport(0xb0, infoBuf), "trigger stale refresh");
      assertTrue(session.getReport(0xb0, infoBuf), "second poll deduped");
      waitFor(() -> adapter.batteryQueryCount >= batBefore + 2, 1000L, "2 battery queries");
      Thread.sleep(100L);
      assertEquals(batBefore + 2, adapter.batteryQueryCount, "no N^2 battery queries");

      // Disconnect Left (devId 1): Right stays connected and 0xd0/0x84 still match via groupAddr.
      adapter.enqueueRawFrame(new byte[] {0x10, 0x06, (byte) (1 << 3)});
      waitFor(
          () -> {
            byte[] tmp = new byte[64];
            return session.getReport(0xb0, tmp)
                && !PsLinkReports.parseDeviceInfo(0, tmp, true).leftPresent;
          },
          1000L,
          "left removed");
      assertTrue(session.setReport(0xd0, PsLinkReports.encodeSpeakerVolume(0, 9)), "vol to right");
      waitFor(() -> right.speakerVolume == 9, 1000L, "right received vol");
      assertTrue(session.setReport(0x84, PsLinkReports.encodeDisconnect(0)), "disc via slot 0");
      waitFor(() -> adapter.lastDisconnectCompositeId == 17, 1000L, "disc compositeId 17");
    } finally {
      session.close();
    }
  }

  private static void testNoHostStealAndDisconnect() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    int groupAddr = 0x66000001;
    adapter.v2Pd =
        PsLinkCdcCodec.encodePairingData(
            Arrays.asList(
                new PsLinkCdcCodec.PairingEntry(groupAddr, 0x1111, 0x0011),
                new PsLinkCdcCodec.PairingEntry(0x00ee0001, 0x2222, 0x0010)),
            false);
    adapter.devices.put(1, new FakeDevice(1, 0x2222, 0x0010));
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] budUuid = PsLinkCdcCodec.parseUuidBe128("55555555-0000-0000-0000-000000000001");
      // Paired coupled device owned by another host (0x99887766) must NOT be stolen.
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ee0099,
              groupAddr,
              1,
              budUuid,
              0x054c,
              0x0ecf,
              0x0206,
              0x0011,
              false,
              0x99887766,
              "Other Host Buds"));
      Thread.sleep(150L);
      assertEquals(0, adapter.connectCount, "did not steal paired coupled device");

      // Connect headset, user-disconnect it, advance past 2 s cooldown: must NOT auto-reconnect.
      byte[] hsUuid = PsLinkCdcCodec.parseUuidBe128("66666666-0000-0000-0000-000000000001");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ee0001, 0, 0, hsUuid, 0x054c, 0x0ece, 0x0206, 0x0010, false, HOST_MAC, "HS"));
      waitFor(() -> adapter.connectCount == 1, 1000L, "initial connect");
      adapter.enqueueRawFrame(buildConnectedEvent(0x00ee0001, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 1), 2000L, "hs connected on slot 1");

      assertTrue(session.setReport(0x84, PsLinkReports.encodeDisconnect(1)), "user disconnect");
      waitFor(() -> adapter.lastDisconnectCompositeId == 1, 1000L, "disc sent");
      adapter.enqueueRawFrame(new byte[] {0x10, 0x06, (byte) (1 << 3)});
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_SEARCHING, 1000L, "disconnected");

      clock.advanceMs(3000L);
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ee0001, 0, 0, hsUuid, 0x054c, 0x0ece, 0x0206, 0x0010, false, HOST_MAC, "HS"));
      Thread.sleep(150L);
      assertEquals(1, adapter.connectCount, "suppressed after user disconnect");

      // Incoming HCI_EVT_CONNECT_REQ (0x02) clears suppression and accepts (flag = 1).
      byte[] req = new byte[6];
      req[0] = 0x10;
      req[1] = 0x02;
      PsLinkCdcCodec.writeU32Be(req, 2, 0x00ee0001);
      adapter.enqueueRawFrame(req);
      waitFor(() -> adapter.connectCount == 2 && adapter.lastConnectAccept, 1000L, "accepted 0x02");
    } finally {
      session.close();
    }
  }

  private static void testLegacyDiscoverySurfacedNotConnected() throws Exception {
    // Eligibility: update notices still apply when wasConnectedPreviously is set, unlike nearby.
    assertFalse(PsLinkReports.isUpdateNoticeEligible(null), "null ineligible");
    byte[] rawInfo = new byte[PsLinkReports.SIZE_DEVICE_INFO];
    rawInfo[1] = 0x42;
    PsLinkCdcCodec.writeU16Le(rawInfo, 29, PsLinkReports.CATEGORY_EARBUDS);
    PsLinkReports.DeviceInfo fresh = PsLinkReports.parseDeviceInfo(0, rawInfo, true);
    assertTrue(PsLinkReports.isUpdateNoticeEligible(fresh), "fresh update eligible");
    assertTrue(PsLinkReports.isNearbyEligible(fresh), "fresh nearby eligible");

    rawInfo[40] = 0x02; // wasConnectedPreviously
    PsLinkReports.DeviceInfo prevConn = PsLinkReports.parseDeviceInfo(0, rawInfo, true);
    assertTrue(PsLinkReports.isUpdateNoticeEligible(prevConn), "prev connected update eligible");
    assertFalse(PsLinkReports.isNearbyEligible(prevConn), "prev connected nearby ineligible");

    rawInfo[40] = 0x00;
    rawInfo[39] = 0x01; // connected
    assertFalse(
        PsLinkReports.isUpdateNoticeEligible(PsLinkReports.parseDeviceInfo(0, rawInfo, true)),
        "connected ineligible");

    rawInfo[39] = 0x00;
    PsLinkCdcCodec.writeU16Le(rawInfo, 29, PsLinkReports.CATEGORY_GAMEPAD);
    assertFalse(
        PsLinkReports.isUpdateNoticeEligible(PsLinkReports.parseDeviceInfo(0, rawInfo, true)),
        "non-audio ineligible");

    PsLinkCdcCodec.writeU16Le(rawInfo, 29, PsLinkReports.CATEGORY_HEADSET);
    rawInfo[1] = 0x00; // zero UUID
    assertFalse(
        PsLinkReports.isUpdateNoticeEligible(PsLinkReports.parseDeviceInfo(0, rawInfo, true)),
        "zero uuid ineligible");

    // NearbySnapshot and QS tile equivalence distinguish update-required from connectable.
    UUID sampleUuid = UUID.fromString("77777777-0000-0000-0000-000000000001");
    PsLinkState.NearbySnapshot connectable =
        new PsLinkState.NearbySnapshot(
            0, sampleUuid, "PULSE Explore", PsLinkReports.CATEGORY_EARBUDS, false);
    PsLinkState.NearbySnapshot needsUpdate =
        new PsLinkState.NearbySnapshot(
            0, sampleUuid, "PULSE Explore", PsLinkReports.CATEGORY_EARBUDS, true);
    assertFalse(connectable.equals(needsUpdate), "snapshot distinguishes update flag");
    PsLinkState readyConnectable =
        new PsLinkState(
            PsLinkState.AdapterStatus.READY,
            true, // userEnabled
            true, // adapterPresent
            "2.05", // adapterVersion
            null, // availableAdapterUpdateVersion
            false, // adapterUpdateInProgress
            false, // wiredHeadsetConnected
            false, // micMuted
            null, // connectedDevice
            connectable,
            0); // errorMessageRes
    PsLinkState readyNeedsUpdate =
        new PsLinkState(
            PsLinkState.AdapterStatus.READY,
            true, // userEnabled
            true, // adapterPresent
            "2.05", // adapterVersion
            null, // availableAdapterUpdateVersion
            false, // adapterUpdateInProgress
            false, // wiredHeadsetConnected
            false, // micMuted
            null, // connectedDevice
            needsUpdate,
            0); // errorMessageRes
    assertFalse(
        readyConnectable.isTileEquivalent(readyNeedsUpdate), "tile refreshes on update flag");
    assertTrue(readyNeedsUpdate.isTileEquivalent(readyNeedsUpdate), "tile equivalent to self");

    // Session surfaces 0x09 (pos 0, fw 1.34, unpaired, pairing=false) and 0x01 (fw 1.43) without
    // connecting or issuing remote GDP queries, and logs one warning per legacy device.
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    List<String> warnings = Collections.synchronizedList(new ArrayList<>());
    PsLinkCdcSession.Logger captureLogger =
        new PsLinkCdcSession.Logger() {
          @Override
          public void warn(String message) {
            warnings.add(message);
          }

          @Override
          public void warn(String message, Throwable error) {
            warnings.add(message);
          }
        };
    PsLinkCdcSession session =
        new PsLinkCdcSession(adapter, 0x0ecc, HOST_UUID_STR, clock, captureLogger, TEST_SESSION_ID);
    try {
      assertTrue(session.start(), "start");
      byte[] budsUuid = PsLinkCdcCodec.parseUuidBe128("77777777-0000-0000-0000-000000000099");
      byte[] legacyBeacon = buildLegacyDiscoveryEvent(0x11223344, 0x55667788, 0, budsUuid, 0x0134);
      adapter.enqueueRawFrame(legacyBeacon);
      waitFor(() -> inNetworkCount(session) == 1, 1000L, "legacy 0x09 surfaced");

      byte[] infoBuf = new byte[PsLinkReports.SIZE_DEVICE_INFO];
      assertTrue(session.getReport(PsLinkReports.REPORT_DEVICE_INFO_BASE, infoBuf), "0xb0 legacy");
      PsLinkReports.DeviceInfo info = PsLinkReports.parseDeviceInfo(0, infoBuf, true);
      assertEquals(1, info.firmwareMajor, "legacy fw major");
      assertEquals(0x34, info.firmwareMinor, "legacy fw minor");
      assertEquals(PsLinkReports.PID_PULSE_EXPLORE, info.productId, "legacy pid");
      assertEquals(PsLinkReports.CATEGORY_EARBUDS, info.category, "legacy category");
      assertFalse(info.connected, "legacy disconnected");

      byte[] nameBuf = new byte[PsLinkReports.SIZE_NAME];
      byte[] prodBuf = new byte[PsLinkReports.SIZE_PRODUCT_NAME];
      assertTrue(session.getReport(PsLinkReports.REPORT_NAME_BASE, nameBuf), "0xa0 legacy");
      assertTrue(session.getReport(PsLinkReports.REPORT_PRODUCT_NAME_BASE, prodBuf), "0xc0 legacy");
      assertEquals("Old Buds", PsLinkReports.parseName(nameBuf), "legacy device name");
      assertEquals("PULSE Explore", PsLinkReports.parseName(prodBuf), "legacy product name");
      assertEquals(0, adapter.remoteGdpCount, "no remote GDP query for disconnected legacy");

      // Repeated 0x09 beacons for the same legacy MAC must not spam warnings. A locale query
      // synchronizes with the event loop because HCI event ACKs are sent before handlers finish.
      byte[] localeBuf = new byte[PsLinkReports.SIZE_LOCALE];
      adapter.enqueueRawFrame(legacyBeacon);
      adapter.enqueueRawFrame(legacyBeacon);
      waitFor(() -> countAcked(adapter, 0x09) >= 3, 1000L, "3 legacy beacons acked");
      assertTrue(session.getReport(PsLinkReports.REPORT_LOCALE, localeBuf), "drain after 0x09");
      assertEquals(1, countWarningsContaining(warnings, "0x11223344"), "single warning per MAC");
      assertEquals(1, countWarningsContaining(warnings, "fw 1.34"), "warning includes version");

      // Enter STATE_PAIRING via GPIO 24 press/release and verify legacy devices never connect.
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 24, 0x01}));
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 24, 0x00}));
      waitFor(() -> adapter.lastDiscPairingEnabled, 1000L, "entered pairing state");

      byte[] legV1Uuid = PsLinkCdcCodec.parseUuidBe128("77777777-0000-0000-0000-000000000000");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ff0000, 0, 0, legV1Uuid, 0x054c, 0x0ece, 0x0143, 0x0010, true, 0, "Legacy"));
      adapter.enqueueRawFrame(legacyBeacon);
      // Incoming HCI_EVT 0x02 CONNECT_REQ for the legacy MAC must also be ignored.
      adapter.enqueueRawFrame(new byte[] {0x10, 0x02, 0x11, 0x22, 0x33, 0x44});
      waitFor(() -> inNetworkCount(session) == 2, 1000L, "both legacy devices surfaced");
      waitFor(() -> countAcked(adapter, 0x02) >= 1, 1000L, "connect req acked");
      assertTrue(session.getReport(PsLinkReports.REPORT_LOCALE, localeBuf), "drain after 0x02");
      assertEquals(0, adapter.connectCount, "legacy never connected in pairing mode");
      assertEquals(1, countWarningsContaining(warnings, "0x00ff0000"), "second legacy warned once");
      assertEquals(1, countWarningsContaining(warnings, "0x11223344"), "first legacy still once");

      // Legacy slots expire from 0x82 after NEARBY_TTL_MS (5000 ms).
      clock.advanceMs(6000L);
      assertEquals(0, inNetworkCount(session), "legacy slots expired after TTL");
    } finally {
      session.close();
    }
  }

  private static void testSlotEvictionAndLegacySurfaced() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      // An upgraded coupled sibling (same groupAddr, different MAC) replaces a legacy slot entry.
      byte[] oldBudUuid = PsLinkCdcCodec.parseUuidBe128("77777777-0000-0000-0000-000000000010");
      byte[] newBudUuid = PsLinkCdcCodec.parseUuidBe128("77777777-0000-0000-0000-000000000011");
      adapter.enqueueRawFrame(
          buildLegacyDiscoveryEvent(0x00ff0001, 0x22220000, 1, oldBudUuid, 0x0134));
      waitFor(() -> inNetworkCount(session) == 1, 1000L, "legacy sibling in slot 0");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ff0002,
              0x22220000,
              2,
              newBudUuid,
              0x054c,
              0x0ecf,
              0x0205,
              PsLinkReports.CATEGORY_EARBUDS,
              true,
              0,
              "New Buds"));
      UUID expectedNewBud = UUID.fromString("77777777-0000-0000-0000-000000000011");
      waitFor(() -> expectedNewBud.equals(readSlotUuid(session, 0)), 1000L, "sibling upgraded");
      assertEquals(1, inNetworkCount(session), "coupled group shares slot 0");
      byte[] infoBuf = new byte[PsLinkReports.SIZE_DEVICE_INFO];
      assertTrue(session.getReport(0xb0, infoBuf), "slot 0 upgraded info");
      assertEquals(2, PsLinkReports.parseDeviceInfo(0, infoBuf, true).firmwareMajor, "fw 2.05");

      // Age slot 0 out, fill slots 1..6 with fresh v2 devices, then slot 7 with a newer legacy
      // device so eviction priority is tested for both stale and fresh-legacy victims.
      clock.advanceMs(6000L);
      for (int idx = 1; idx <= 6; idx++) {
        byte[] uuid =
            PsLinkCdcCodec.parseUuidBe128(
                String.format("88888888-0000-0000-0000-0000000000%02x", idx));
        adapter.enqueueRawFrame(
            buildDiscoveryEvent(
                0x00ff0100 + idx, 0, 0, uuid, 0x054c, 0x0ece, 0x0205, 0x0010, true, 0, "D" + idx));
      }
      waitFor(() -> inNetworkCount(session) == 6, 1000L, "slots 1..6 fresh");
      clock.advanceMs(500L);
      byte[] legUuid = PsLinkCdcCodec.parseUuidBe128("88888888-0000-0000-0000-000000000007");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ff0107, 0, 0, legUuid, 0x054c, 0x0ece, 0x0143, 0x0010, true, 0, "L7"));
      waitFor(() -> inNetworkCount(session) == 7, 1000L, "slot 7 fresh legacy");

      // Stale slot 0 is evicted before the fresh legacy slot 7.
      byte[] eighth = PsLinkCdcCodec.parseUuidBe128("88888888-0000-0000-0000-000000000008");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ff0108, 0, 0, eighth, 0x054c, 0x0ece, 0x0205, 0x0010, true, 0, "D8"));
      waitFor(() -> inNetworkCount(session) == 8, 1000L, "D8 evicted stale slot 0");
      assertEquals(
          UUID.fromString("88888888-0000-0000-0000-000000000008"),
          readSlotUuid(session, 0),
          "slot 0 holds D8");
      assertEquals(
          UUID.fromString("88888888-0000-0000-0000-000000000007"),
          readSlotUuid(session, 7),
          "slot 7 still holds L7");

      // With all 8 slots fresh, newer legacy slot 7 is evicted before older connectable slot 1.
      byte[] ninth = PsLinkCdcCodec.parseUuidBe128("88888888-0000-0000-0000-000000000009");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00ff0109, 0, 0, ninth, 0x054c, 0x0ece, 0x0205, 0x0010, true, 0, "D9"));
      UUID expectedNinth = UUID.fromString("88888888-0000-0000-0000-000000000009");
      waitFor(() -> expectedNinth.equals(readSlotUuid(session, 7)), 1000L, "D9 evicted legacy");
      assertEquals(
          UUID.fromString("88888888-0000-0000-0000-000000000001"),
          readSlotUuid(session, 1),
          "slot 1 connectable kept");
      assertEquals(0, adapter.connectCount, "no auto-connect in searching");
    } finally {
      session.close();
    }
  }

  private static void testAirplaneAndResets() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    FakeDevice dev = new FakeDevice(1, 0x3333, 0x0010);
    dev.eqNames[3] = "Before Reset";
    adapter.devices.put(1, dev);
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      // Unknown 0x84 subcommand returns false.
      byte[] badCtrl = new byte[PsLinkReports.SIZE_CONTROL_SET];
      badCtrl[0] = (byte) 0x84;
      badCtrl[1] = 0x7f;
      assertFalse(session.setReport(0x84, badCtrl), "unknown 0x84 cmd rejected");

      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("99999999-0000-0000-0000-000000000001");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00112233, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "HS"));
      adapter.enqueueRawFrame(buildConnectedEvent(0x00112233, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "connected");

      // Device settings reset (param 0x00) clears EQ names without aliasing and re-queries.
      assertTrue(session.setReport(0x84, PsLinkReports.encodeDeviceFactoryReset(0)), "dev reset");
      assertTrue(session.setReport(0xd8, PsLinkReports.encodeEqNameSelect(0, 3)), "select 3");
      byte[] eqName = new byte[64];
      assertTrue(session.getReport(0xd8, eqName), "get 3");
      assertEquals("", PsLinkReports.parseEqName(eqName), "eq name reset to empty");

      // Adapter factory reset wipes v2 PD and clears HID slots.
      assertTrue(session.setReport(0x84, PsLinkReports.encodeAdapterFactoryReset()), "wipe ok");
      assertEquals(0, adapter.v2Pd.length, "v2 pd wiped");
      assertEquals(0, inNetworkCount(session), "slots cleared");
      assertEquals(PsLinkCdcSession.STATE_SEARCHING, session.getHostState(), "searching");

      // Failed v2 wipe reports false (not unconditional true).
      adapter.v2WriteStatus = 0xff; // PD_STATUS_FAILED
      assertFalse(session.setReport(0x84, PsLinkReports.encodeAdapterFactoryReset()), "wipe fail");
      adapter.v2WriteStatus = PsLinkCdcCodec.PD_STATUS_OK;

      // Airplane mode on -> IDLE, 0x84 GET = 1, adapter reset rejected immediately (no 30 s hang).
      assertTrue(session.setReport(0x84, PsLinkReports.encodeAirplaneMode(true)), "airplane on");
      byte[] ctrl = new byte[PsLinkReports.SIZE_CONTROL_GET];
      assertTrue(session.getReport(0x84, ctrl), "get 0x84");
      assertTrue(PsLinkReports.parseAirplaneMode(ctrl), "airplane bit set");
      long before = System.nanoTime();
      assertFalse(session.setReport(0x84, PsLinkReports.encodeAdapterFactoryReset()), "idle reset");
      assertTrue((System.nanoTime() - before) / 1_000_000L < 500L, "no 30s hang in idle");

      // Airplane mode off restarts cleanly.
      assertTrue(session.setReport(0x84, PsLinkReports.encodeAirplaneMode(false)), "airplane off");
      assertTrue(session.getReport(0x84, ctrl), "get 0x84 off");
      assertFalse(PsLinkReports.parseAirplaneMode(ctrl), "airplane bit cleared");
    } finally {
      session.close();
    }
  }

  private static void testGpioButtonHold() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    adapter.devices.put(1, new FakeDevice(1, 0x4444, 0x0010));
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("aaaaaaaa-0000-0000-0000-000000000001");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00223344, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "HS"));
      adapter.enqueueRawFrame(buildConnectedEvent(0x00223344, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "connected");

      // Archer B GPIO 26 value 2 triggers pairing mode.
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 2}));
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_PAIRING, 1000L, "gpio pairing");

      // Holding > 8 s disconnects connected devices.
      clock.advanceMs(9000L);
      waitFor(() -> adapter.lastDisconnectCompositeId == 1, 1000L, "8s hold disconnects");

      // Holding > 30 s wipes and resets adapter (and clears held so it does not repeat).
      int resetsBefore = adapter.resetCount;
      clock.advanceMs(22_000L);
      waitFor(() -> adapter.resetCount == resetsBefore + 1, 2000L, "30s hold resets");
      clock.advanceMs(35_000L);
      Thread.sleep(150L);
      assertEquals(resetsBefore + 1, adapter.resetCount, "held cleared after reset");
    } finally {
      session.close();
    }
  }

  private static void testHciWaitTimeoutReturnsFalse() {
    // Dropped HCI command response during init must fail start() and release the transport.
    TestClock clock = new TestClock();
    FakeAdapter initAdapter = new FakeAdapter();
    initAdapter.dropHciResponseOpcode = PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH;
    PsLinkCdcSession initSession = newSession(initAdapter, 0x0fa3, clock);
    try {
      assertFalse(initSession.start(), "start fails when HCI 0x20 response times out");
      assertFalse(initAdapter.claimed, "transport released after failed start");
      assertEquals(PsLinkCdcSession.STATE_IDLE, initSession.getHostState(), "idle after failure");
    } finally {
      initSession.close();
    }

    // Dropped HCI command response during silence() must report false while still issuing reset.
    FakeAdapter silenceAdapter = new FakeAdapter();
    silenceAdapter.dropHciResponseOpcode = PsLinkCdcCodec.HCI_CMD_DISABLE_DISC;
    PsLinkCdcSession silenceSession =
        new PsLinkCdcSession(silenceAdapter, 0x0fa3, null, clock, NOOP_LOGGER, TEST_SESSION_ID);
    try {
      assertFalse(silenceSession.silence(), "silence fails when HCI 0x04 response times out");
      assertFalse(silenceAdapter.claimed, "transport released after failed silence");
      assertEquals(
          Arrays.asList(0x04, 0x21, 0x01),
          silenceAdapter.hciOpcodes(),
          "silence still sends disallow search and reset");
    } finally {
      silenceSession.close();
    }
  }

  private static void testFailedV2PdReadPreservesNvram() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    byte[] originalPd =
        PsLinkCdcCodec.encodePairingData(
            Collections.singletonList(
                new PsLinkCdcCodec.PairingEntry(0x11110001, 0xaaaa0001, 0x0010)),
            false);
    adapter.v2Pd = originalPd.clone();
    adapter.v2ReadFailStatus = 0xff;
    adapter.devices.put(1, new FakeDevice(1, 0xbbbb0002, 0x0010));

    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start continues on failed v2 PD read");
      int readsAfterStart = adapter.v2ReadCount;
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("bbbbbbbb-0000-0000-0000-000000000002");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x22220002, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "New HS"));
      adapter.enqueueRawFrame(buildConnectedEvent(0x22220002, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "new headset connected");
      waitFor(() -> adapter.v2ReadCount > readsAfterStart, 1000L, "write-back retried v2 read");
      Thread.sleep(100L);
      assertEquals(0, adapter.v2WriteCount, "must not overwrite NVRAM when v2 read fails");
      assertBytes(originalPd, adapter.v2Pd, "existing NVRAM pairing preserved");
      // Must not spin retrying v2 reads on every idle loop tick.
      assertEquals(readsAfterStart + 1, adapter.v2ReadCount, "single reload retry per update");

      // Once v2 reads recover, the next 0xfe01 merges the new pairing ahead of persisted entries.
      adapter.v2ReadFailStatus = -1;
      byte[] devInfo = new byte[16];
      PsLinkCdcCodec.writeU32Le(devInfo, 0, 0xbbbb0002);
      PsLinkCdcCodec.writeU16Le(devInfo, 10, 0x0010);
      adapter.enqueueRawFrame(buildWrappedGdpRx(1, 0xfe01, devInfo));
      waitFor(() -> adapter.v2WriteCount == 1, 1000L, "merged write-back persisted");
      List<PsLinkCdcCodec.PairingEntry> persisted = PsLinkCdcCodec.parsePairingData(adapter.v2Pd);
      assertEquals(2, persisted.size(), "both new and original pairings kept");
      assertEquals(0x22220002, persisted.get(0).macAddress, "new pairing MRU first");
      assertEquals(0x11110001, persisted.get(1).macAddress, "original pairing preserved");
    } finally {
      session.close();
    }

    // Failed read-back after legacy migration must also prevent overwriting migrated NVRAM with
    // the pre-migration in-memory table on a later connect.
    FakeAdapter migrateAdapter = new FakeAdapter();
    migrateAdapter.legacyPd = buildLegacyPd(new int[] {0x33330003});
    migrateAdapter.v2Pd = originalPd.clone();
    migrateAdapter.failV2ReadFromAttempt = 2; // Allow initial read, fail verify read-back onward.
    migrateAdapter.devices.put(1, new FakeDevice(1, 0xcccc0004, 0x0010));
    PsLinkCdcSession migrateSession = newSession(migrateAdapter, 0x0fa3, clock);
    try {
      assertTrue(migrateSession.start(), "start continues on failed verify read-back");
      assertEquals(1, migrateAdapter.v2WriteCount, "migration wrote merged table");
      assertEquals(0, migrateAdapter.legacyWriteCount, "legacy kept on failed verify");
      byte[] migratedSnapshot = migrateAdapter.v2Pd.clone();
      int readsAfterStart = migrateAdapter.v2ReadCount;
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("bbbbbbbb-0000-0000-0000-000000000004");
      migrateAdapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x44440004, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "HS 4"));
      migrateAdapter.enqueueRawFrame(buildConnectedEvent(0x44440004, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(migrateSession, 0), 2000L, "hs 4 connected");
      waitFor(() -> migrateAdapter.v2ReadCount > readsAfterStart, 1000L, "reload attempted");
      Thread.sleep(80L);
      assertEquals(1, migrateAdapter.v2WriteCount, "no overwrite after failed verify");
      assertBytes(migratedSnapshot, migrateAdapter.v2Pd, "migrated NVRAM untouched");
    } finally {
      migrateSession.close();
    }
  }

  private static void testFailedConnectClearsConnecting() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    adapter.v2Pd =
        PsLinkCdcCodec.encodePairingData(
            Collections.singletonList(
                new PsLinkCdcCodec.PairingEntry(0x12340010, 0x11110010, 0x0010)),
            false);
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      byte[] pairedUuid = PsLinkCdcCodec.parseUuidBe128("cccccccc-0000-0000-0000-000000000010");
      byte[] pairedDisc =
          buildDiscoveryEvent(
              0x12340010, 0, 0, pairedUuid, 0x054c, 0x0ece, 0x0206, 0x0010, false, HOST_MAC, "P");

      // Failing HCI_CMD_SET_CONNECT_DATA write must exit STATE_CONNECTING back to STATE_SEARCHING.
      adapter.failWriteHciOpcode = PsLinkCdcCodec.HCI_CMD_SET_CONNECT_DATA;
      adapter.enqueueRawFrame(pairedDisc);
      waitFor(() -> adapter.failedWriteCount.get() == 1, 1000L, "0x05 write failed");
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_SEARCHING,
          1000L,
          "returned to searching after 0x05 write failure");
      assertEquals(0, adapter.connectCount, "0x06 not sent after 0x05 failure");

      // Failing HCI_CMD_CONNECT write must also exit STATE_CONNECTING and allow a later retry.
      adapter.failWriteHciOpcode = PsLinkCdcCodec.HCI_CMD_CONNECT;
      adapter.enqueueRawFrame(pairedDisc);
      waitFor(() -> adapter.failedWriteCount.get() == 2, 1000L, "0x06 write failed");
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_SEARCHING,
          1000L,
          "returned to searching after 0x06 write failure");

      // Non-zero HCI_CMD_CONNECT response status must also clear STATE_CONNECTING and pending MAC.
      adapter.failWriteHciOpcode = -1;
      adapter.connectResponseStatus = 0x01;
      adapter.enqueueRawFrame(pairedDisc);
      waitFor(() -> adapter.connectCount == 1, 1000L, "0x06 sent and rejected");
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_SEARCHING,
          1000L,
          "returned to searching after rejected 0x06");

      // Enter pairing mode and verify a failed 0x06 write returns to STATE_PAIRING, then succeeds.
      adapter.connectResponseStatus = 0x00;
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 2}));
      adapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 0}));
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_PAIRING, 1000L, "pairing active");
      byte[] newUuid = PsLinkCdcCodec.parseUuidBe128("cccccccc-0000-0000-0000-000000000011");
      byte[] newDisc =
          buildDiscoveryEvent(
              0x12340011, 0, 0, newUuid, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "New");
      adapter.failWriteHciOpcode = PsLinkCdcCodec.HCI_CMD_CONNECT;
      adapter.enqueueRawFrame(newDisc);
      waitFor(() -> adapter.failedWriteCount.get() == 3, 1000L, "pairing 0x06 write failed");
      waitFor(
          () -> session.getHostState() == PsLinkCdcSession.STATE_PAIRING,
          1000L,
          "returned to pairing after 0x06 write failure");

      adapter.failWriteHciOpcode = -1;
      adapter.enqueueRawFrame(newDisc);
      waitFor(
          () -> adapter.connectCount == 2 && adapter.lastConnectMac == 0x12340011,
          1000L,
          "retry connect succeeded");
    } finally {
      session.close();
    }
  }

  private static void testDeadLoopClearsStaleSlots() throws Exception {
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    adapter.devices.put(1, new FakeDevice(1, 0x6666, 0x0010));
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      assertTrue(session.isAlive(), "alive after start");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("dddddddd-0000-0000-0000-000000000001");
      adapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00334455, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "HS"));
      adapter.enqueueRawFrame(buildConnectedEvent(0x00334455, 1, 0, 0, 0, sampleRtBytes()));
      waitFor(() -> isSlotConnectedIn0x82(session, 0), 2000L, "connected");

      // Crash the event loop via an uncaught exception from transport.read().
      adapter.throwOnRead = true;
      waitFor(() -> !session.isAlive(), 1000L, "session marked dead after loop crash");
      assertEquals(PsLinkCdcSession.STATE_IDLE, session.getHostState(), "idle after crash");

      byte[] netBuf = filled(PsLinkReports.SIZE_IN_NETWORK, (byte) 0xff);
      assertFalse(session.getReport(0x82, netBuf), "0x82 fails on dead loop");
      assertEquals(0, netBuf[1] & 0xff, "0x82 count zeroed on dead loop");
      assertFalse(session.getReport(0xb0, new byte[64]), "0xb0 fails on dead loop");
      assertFalse(session.getReport(0x84, new byte[PsLinkReports.SIZE_CONTROL_GET]), "0x84 fails");
      assertFalse(session.getReport(0x80, new byte[PsLinkReports.SIZE_LOCALE]), "0x80 fails");

      // Restarting via airplane-mode-off recovers cleanly with no stale slots.
      adapter.throwOnRead = false;
      assertTrue(
          session.setReport(0x84, PsLinkReports.encodeAirplaneMode(false)), "restart after crash");
      assertTrue(session.isAlive(), "alive after restart");
      assertTrue(session.getReport(0x82, netBuf), "0x82 ok after restart");
      assertEquals(0, netBuf[1] & 0xff, "no stale slots after restart");

      // Unexpected detach also terminates the loop and stops returning 0x82 success.
      adapter.attached = false;
      waitFor(() -> !session.isAlive(), 1000L, "session marked dead after detach");
      assertFalse(session.getReport(0x82, netBuf), "0x82 fails after detach");
      assertEquals(0, netBuf[1] & 0xff, "0x82 count zeroed after detach");
    } finally {
      session.close();
    }
  }

  private static void testJoinTimeoutDoesNotRaceSilence() throws Exception {
    assertTrue(
        PsLinkCdcSession.JOIN_TIMEOUT_MS > PsLinkCdcSession.WRITE_TIMEOUT_MS,
        "JOIN_TIMEOUT_MS must exceed WRITE_TIMEOUT_MS");

    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    CountDownLatch readEntered = new CountDownLatch(1);
    CountDownLatch releaseRead = new CountDownLatch(1);
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      // Simulate an uninterruptible bulkTransfer stuck past JOIN_TIMEOUT_MS.
      adapter.blockReadEntered = readEntered;
      adapter.blockReadRelease = releaseRead;
      assertTrue(readEntered.await(1000L, TimeUnit.MILLISECONDS), "loop blocked in read");

      int opcodesBefore = adapter.hciOpcodes().size();
      int readsBefore = adapter.readCount.get();
      int writesBefore = adapter.writeCount.get();

      assertFalse(
          session.setReport(0x84, PsLinkReports.encodeAirplaneMode(true)),
          "airplane mode returns false when join expires");
      assertEquals(
          opcodesBefore,
          adapter.hciOpcodes().size(),
          "sendSilenceSequence skipped while old loop thread is alive");
      assertEquals(readsBefore, adapter.readCount.get(), "no concurrent read during silence");
      assertEquals(writesBefore, adapter.writeCount.get(), "no concurrent write during silence");
      assertFalse(session.start(), "start refused while old loop thread is alive");
      assertFalse(session.silence(), "silence refused while old loop thread is alive");

      // Enqueue a frame and unblock the lingering thread while attached=true and closed=false.
      // It must observe isIoStopped() == true and exit without issuing further reads or writes.
      adapter.enqueueRawFrame(hex("10 04"));
      adapter.blockReadRelease = null;
      adapter.blockReadEntered = null;
      releaseRead.countDown();
      Thread.sleep(150L);
      assertEquals(readsBefore, adapter.readCount.get(), "lingering loop did not read again");
      assertEquals(writesBefore, adapter.writeCount.get(), "lingering loop did not ACK/write");

      // Once the old thread has exited, silencing and restarting work again.
      assertTrue(session.silence(), "silence succeeds after old loop exits");
      assertTrue(session.start(), "start succeeds after old loop exits");
    } finally {
      adapter.blockReadRelease = null;
      adapter.blockReadEntered = null;
      releaseRead.countDown();
      session.close();
    }
  }

  private static void testNestedWaitUntilPreservesWaiters() throws Exception {
    // Nested GDP waits: a DEVICE_CONNECTED event dispatched inline during a locale GET_DATA runs
    // post-connect GDP queries and must not clobber the outer 0xfe05 waiter.
    TestClock clock = new TestClock();
    FakeAdapter gdpAdapter = new FakeAdapter();
    gdpAdapter.locale = "ja-JP";
    gdpAdapter.devices.put(1, new FakeDevice(1, 0x7771, 0x0010));
    PsLinkCdcSession gdpSession = newSession(gdpAdapter, 0x0fa3, clock);
    try {
      assertTrue(gdpSession.start(), "start gdp");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("eeeeeeee-0000-0000-0000-000000000001");
      gdpAdapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00770001, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, true, 0, "HS"));
      waitFor(() -> inNetworkCount(gdpSession) == 1, 1000L, "discovered");

      gdpAdapter.injectBeforeLocaleReply =
          buildConnectedEvent(0x00770001, 1, 0, 0, 0, sampleRtBytes());
      gdpAdapter.deferLocaleReplyUntilBatteryQuery = true;
      byte[] locBuf = new byte[PsLinkReports.SIZE_LOCALE];
      long beforeNs = System.nanoTime();
      assertTrue(gdpSession.getReport(PsLinkReports.REPORT_LOCALE, locBuf), "get locale");
      long elapsedMs = (System.nanoTime() - beforeNs) / 1_000_000L;
      assertEquals("ja-JP", PsLinkCdcCodec.decodeNulTerminatedUtf8(locBuf, 1, 36), "locale value");
      assertTrue(isSlotConnectedIn0x82(gdpSession, 0), "inline connect completed");
      assertTrue(
          elapsedMs < 800L,
          "outer GDP waiter completed without stalling to 1000 ms timeout: " + elapsedMs);
    } finally {
      gdpSession.close();
    }

    // Nested HCI waits (same opcode 0x02): a DEVICE_CONNECTED event arriving while
    // enterPairingModeOnIoThread() awaits SET_DISC_DATA(true) sends SET_DISC_DATA(false) inline;
    // both waiters must resolve in FIFO order with zero HCI timeout warnings.
    FakeAdapter hciAdapter = new FakeAdapter();
    hciAdapter.devices.put(1, new FakeDevice(1, 0x7772, 0x0010));
    List<String> warnings = Collections.synchronizedList(new ArrayList<>());
    PsLinkCdcSession.Logger recordingLogger =
        new PsLinkCdcSession.Logger() {
          @Override
          public void warn(String message) {
            warnings.add(message);
          }

          @Override
          public void warn(String message, Throwable error) {
            warnings.add(message);
          }
        };
    PsLinkCdcSession hciSession =
        new PsLinkCdcSession(
            hciAdapter, 0x0fa3, HOST_UUID_STR, clock, recordingLogger, TEST_SESSION_ID);
    try {
      assertTrue(hciSession.start(), "start hci");
      byte[] uuidBe = PsLinkCdcCodec.parseUuidBe128("eeeeeeee-0000-0000-0000-000000000002");
      hciAdapter.enqueueRawFrame(
          buildDiscoveryEvent(
              0x00770002, 0, 0, uuidBe, 0x054c, 0x0ece, 0x0206, 0x0010, false, 0, "HS2"));
      waitFor(() -> hciAdapter.sawEventAck(0x01), 1000L, "discovery acked");

      hciAdapter.injectBeforePairingDiscReply =
          buildConnectedEvent(0x00770002, 1, 0, 0, 0, sampleRtBytes());
      int allowSearchBefore =
          Collections.frequency(hciAdapter.hciOpcodes(), PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH);
      hciAdapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 2}));
      hciAdapter.enqueueRawFrame(buildGdpRx(0, 0xf00c, new byte[] {0x02, 26, 0}));
      waitFor(
          () ->
              isSlotConnectedIn0x82(hciSession, 0)
                  && Collections.frequency(
                          hciAdapter.hciOpcodes(), PsLinkCdcCodec.HCI_CMD_ALLOW_SEARCH)
                      > allowSearchBefore,
          2000L,
          "nested connect and outer pairing sequence finished");
      synchronized (warnings) {
        for (String warning : warnings) {
          assertFalse(
              warning.contains("Timed out waiting for HCI"),
              "unexpected HCI timeout warning: " + warning);
        }
      }
    } finally {
      hciSession.close();
    }
  }

  private static void testCancelUnblocksInFlightCalls() throws Exception {
    // cancel() must immediately wake a 30 s adapter-reset command without closing the transport.
    TestClock clock = new TestClock();
    FakeAdapter adapter = new FakeAdapter();
    PsLinkCdcSession session = newSession(adapter, 0x0fa3, clock);
    try {
      assertTrue(session.start(), "start");
      adapter.dropV2StartResponse = true;
      adapter.dropHciResponseOpcode = PsLinkCdcCodec.HCI_CMD_RESET;
      AtomicBoolean resetResult = new AtomicBoolean(true);
      CountDownLatch resetDone = new CountDownLatch(1);
      Thread caller =
          new Thread(() -> {
            resetResult.set(session.setReport(0x84, PsLinkReports.encodeAdapterFactoryReset()));
            resetDone.countDown();
          });
      caller.start();
      waitFor(() -> adapter.v2StartCount > 0, 1000L, "adapter reset started");

      long cancelStartNs = System.nanoTime();
      session.cancel();
      long cancelMs = (System.nanoTime() - cancelStartNs) / 1_000_000L;
      assertTrue(cancelMs < 200L, "cancel() is non-blocking: " + cancelMs);
      assertTrue(resetDone.await(500L, TimeUnit.MILLISECONDS), "30 s reset unblocked promptly");
      assertFalse(resetResult.get(), "cancelled reset returns false");
      assertFalse(session.isAlive(), "session not alive after cancel");
      assertTrue(adapter.cancelCount.get() >= 1, "transport.cancel() invoked");
      assertTrue(adapter.claimed, "cancel() leaves transport release to close()");
      session.close();
      assertFalse(adapter.claimed, "close() releases transport");
    } finally {
      session.close();
    }

    // cancel() must also abort an in-flight start() blocked in sendResetAndWait() (up to 4 s).
    FakeAdapter startAdapter = new FakeAdapter();
    startAdapter.dropHciResponseOpcode = PsLinkCdcCodec.HCI_CMD_RESET;
    PsLinkCdcSession startSession = newSession(startAdapter, 0x0fa3, clock);
    try {
      AtomicBoolean startResult = new AtomicBoolean(true);
      CountDownLatch startDone = new CountDownLatch(1);
      Thread starter =
          new Thread(() -> {
            startResult.set(startSession.start());
            startDone.countDown();
          });
      starter.start();
      waitFor(() -> startAdapter.resetCount > 0, 1000L, "start sent HCI reset");

      startSession.cancel();
      assertTrue(startDone.await(500L, TimeUnit.MILLISECONDS), "start() aborted within read slice");
      assertFalse(startResult.get(), "cancelled start() returns false");
      assertFalse(startAdapter.claimed, "start() released transport on cancel");
      assertTrue(startAdapter.cancelCount.get() >= 1, "transport.cancel() invoked during start");
    } finally {
      startSession.close();
    }
  }

  // --- Fake clock, device, and CDC-Data adapter ---

  private static final class TestClock implements PsLinkCdcSession.Clock {
    private final long baseNs = System.nanoTime();
    private final AtomicLong offsetMs = new AtomicLong(1_000_000L);

    @Override
    public long nowMs() {
      return offsetMs.get() + (System.nanoTime() - baseNs) / 1_000_000L;
    }

    void advanceMs(long deltaMs) {
      offsetMs.addAndGet(deltaMs);
    }
  }

  private static final class FakeDevice {
    final int devId;
    final int pairingId;
    final int category;
    int batteryPercent = 80;
    boolean charging;
    boolean hasEq = true;
    boolean hasSidetone = true;
    boolean rawCaps;
    volatile int speakerVolume = 10;
    volatile int sidetoneVolume = 3;
    volatile int eqPreset;
    volatile boolean muted;
    volatile boolean muteRequired;
    volatile boolean micAvailable = true;
    volatile boolean refuseMuteWrites;
    volatile boolean echoStaleSidetone;
    volatile boolean shortFirstNameChunk;
    final int[][] eqBands = new int[6][5];
    final String[] eqNames = new String[] {"", "", "", "", "", ""};
    String deviceName = "Device";
    String productName = "Product";
    byte[] coupleLeftUuidBe;
    byte[] coupleRightUuidBe;
    final ByteArrayOutputStream nameWriteBuf = new ByteArrayOutputStream();

    FakeDevice(int devId, int pairingId, int category) {
      this.devId = devId;
      this.pairingId = pairingId;
      this.category = category;
    }
  }

  private static final class FakeAdapter implements PsLinkCdcSession.Transport {
    private final LinkedBlockingQueue<byte[]> rxQueue = new LinkedBlockingQueue<>();
    private final PsLinkCdcCodec.CobsFrameBuffer txDecoder = new PsLinkCdcCodec.CobsFrameBuffer();
    private final List<Integer> opcodes = Collections.synchronizedList(new ArrayList<>());
    private final List<Integer> ackedEvents = Collections.synchronizedList(new ArrayList<>());
    final List<Integer> eqBandWritePresets = Collections.synchronizedList(new ArrayList<>());
    final Map<Integer, FakeDevice> devices = new HashMap<>();

    volatile boolean claimed;
    volatile boolean attached = true;
    volatile int claimCount;
    volatile int resetCount;
    volatile int connectCount;
    volatile int remoteGdpCount;
    volatile int lastConnectMac;
    volatile boolean lastConnectAccept;
    volatile int lastDisconnectCompositeId = -1;
    volatile boolean lastDiscPairingEnabled;
    volatile int lastLocalePayloadLen;
    volatile String locale = "en-US";
    volatile byte[] lastRtPayload;
    volatile byte[] lastEqNamePayload;
    volatile int muteWriteCount;
    volatile int sidetoneWriteCount;
    volatile int batteryQueryCount;
    volatile int v2ReadCount;
    volatile int v2StartCount;
    volatile int v2WriteCount;
    volatile int legacyWriteCount;
    volatile int v2ReadFailStatus = -1;
    volatile int failV2ReadFromAttempt = -1;
    volatile int v2WriteStatus = PsLinkCdcCodec.PD_STATUS_OK;
    volatile boolean dropV2StartResponse;
    volatile boolean dropV2WritesOnPersist;
    volatile int dropHciResponseOpcode = -1;
    volatile int failWriteHciOpcode = -1;
    volatile int connectResponseStatus;
    volatile boolean throwOnRead;
    volatile CountDownLatch blockReadEntered;
    volatile CountDownLatch blockReadRelease;
    volatile byte[] injectBeforeLocaleReply;
    volatile boolean deferLocaleReplyUntilBatteryQuery;
    private volatile byte[] deferredLocaleReply;
    volatile byte[] injectBeforePairingDiscReply;
    volatile boolean capsQueried;
    volatile boolean capsQueriedBeforeAudio;
    final AtomicInteger readCount = new AtomicInteger();
    final AtomicInteger writeCount = new AtomicInteger();
    final AtomicInteger failedWriteCount = new AtomicInteger();
    final AtomicInteger cancelCount = new AtomicInteger();
    private volatile int creditsSent;

    byte[] v2Pd = new byte[0];
    byte[] legacyPd = PsLinkCdcCodec.buildLegacyPairingWipeBuffer();
    private final ByteArrayOutputStream pendingV2Write = new ByteArrayOutputStream();
    private final ByteArrayOutputStream pendingLegacyWrite = new ByteArrayOutputStream();

    void enqueueRawFrame(byte[] preCobs) {
      byte[] encoded = PsLinkCdcCodec.cobsEncode(preCobs);
      if (encoded != null) {
        rxQueue.add(encoded);
      }
    }

    List<Integer> hciOpcodes() {
      synchronized (opcodes) {
        return new ArrayList<>(opcodes);
      }
    }

    boolean sawEventAck(int eventId) {
      return ackedEvents.contains(Integer.valueOf(eventId));
    }

    int hostCreditsSent() {
      return creditsSent;
    }

    @Override
    public boolean claim() {
      claimCount++;
      claimed = true;
      return true;
    }

    @Override
    public void release() {
      claimed = false;
    }

    @Override
    public boolean isAttached() {
      return attached;
    }

    @Override
    public int read(byte[] buffer, int length, int timeoutMs) {
      readCount.incrementAndGet();
      if (throwOnRead) {
        throw new RuntimeException("simulated read failure");
      }
      CountDownLatch releaseLatch = blockReadRelease;
      if (releaseLatch != null) {
        CountDownLatch enteredLatch = blockReadEntered;
        if (enteredLatch != null) {
          enteredLatch.countDown();
        }
        // Ignore interrupts just like a blocking UsbDeviceConnection.bulkTransfer() call.
        while (true) {
          try {
            releaseLatch.await();
            break;
          } catch (InterruptedException ignored) {
            // Keep blocking until the test explicitly releases the transfer.
          }
        }
        return -1;
      }
      try {
        byte[] chunk = rxQueue.poll(Math.max(1, timeoutMs), TimeUnit.MILLISECONDS);
        if (chunk == null) {
          return -1;
        }
        int copyLen = Math.min(chunk.length, length);
        System.arraycopy(chunk, 0, buffer, 0, copyLen);
        return copyLen;
      } catch (InterruptedException interrupted) {
        Thread.currentThread().interrupt();
        return -1;
      }
    }

    @Override
    public synchronized int write(byte[] buffer, int offset, int length, int timeoutMs) {
      writeCount.incrementAndGet();
      txDecoder.append(buffer, offset, length);
      byte[] frame;
      while ((frame = txDecoder.nextFrame()) != null) {
        if ((frame[0] & 0xf0) == 0x00
            && frame.length >= 2
            && (frame[1] & 0xff) == failWriteHciOpcode) {
          failedWriteCount.incrementAndGet();
          return -1;
        }
        onHostFrame(frame);
      }
      return length;
    }

    @Override
    public void cancel() {
      cancelCount.incrementAndGet();
    }

    @Override
    public void close() {
      claimed = false;
      attached = false;
    }

    private void onHostFrame(byte[] frame) {
      int type = frame[0] & 0xf0;
      if (type == 0x00) {
        int op = frame[1] & 0xff;
        opcodes.add(Integer.valueOf(op));
        if (op == PsLinkCdcCodec.HCI_CMD_SET_DISC_DATA
            && frame.length >= 35
            && (frame[34] & 0x01) != 0
            && injectBeforePairingDiscReply != null) {
          byte[] injected = injectBeforePairingDiscReply;
          injectBeforePairingDiscReply = null;
          enqueueRawFrame(injected);
        }
        boolean dropResp = op == dropHciResponseOpcode;
        if (!dropResp) {
          int status = op == PsLinkCdcCodec.HCI_CMD_CONNECT ? connectResponseStatus : 0x00;
          enqueueRawFrame(new byte[] {0x00, (byte) op, (byte) status});
        }
        if (op == PsLinkCdcCodec.HCI_CMD_RESET) {
          resetCount++;
          if (!dropResp) {
            enqueueRawFrame(new byte[] {0x10, 0x00});
          }
        } else if (op == PsLinkCdcCodec.HCI_CMD_SET_DISC_DATA && frame.length >= 35) {
          lastDiscPairingEnabled = (frame[34] & 0x01) != 0;
        } else if (op == PsLinkCdcCodec.HCI_CMD_CONNECT && frame.length >= 7) {
          lastConnectMac = PsLinkCdcCodec.readU32Be(frame, 2);
          lastConnectAccept = frame[6] != 0;
          connectCount++;
        } else if (op == PsLinkCdcCodec.HCI_CMD_DISCONNECT && frame.length >= 3) {
          lastDisconnectCompositeId = ((frame[2] & 0xff) >>> 3) & 0x1f;
        } else if (op == PsLinkCdcCodec.HCI_CMD_RESCHEDULE_TRANSACTION) {
          lastRtPayload = Arrays.copyOfRange(frame, 2, frame.length);
          enqueueRawFrame(new byte[] {0x10, 0x08});
        }
      } else if (type == 0x10 && frame.length >= 2) {
        ackedEvents.add(Integer.valueOf(frame[1] & 0xff));
      } else if (type == 0x30 && frame.length >= 2) {
        creditsSent += frame[1] & 0xff;
      } else if (type == 0x20 && frame.length >= 8) {
        int dest = frame[1] & 0xff;
        int handle = PsLinkCdcCodec.readU16Le(frame, 5);
        int len = frame[7] & 0xff;
        byte[] payload = Arrays.copyOfRange(frame, 8, 8 + len);
        if (dest == 0) {
          onLocalGdp(handle, payload);
        } else {
          onRemoteGdp(dest & 0x1f, handle, payload);
        }
      }
    }

    private void onLocalGdp(int handle, byte[] payload) {
      if (handle == 0xf00a || handle == 0xf00e) {
        boolean legacy = handle == 0xf00e;
        int dataHandle = legacy ? 0xf00f : 0xf00b;
        int cmd = payload[0] & 0xff;
        if (cmd == 0x02) {
          if (!legacy) {
            v2ReadCount++;
            if (v2ReadFailStatus >= 0
                || (failV2ReadFromAttempt > 0 && v2ReadCount >= failV2ReadFromAttempt)) {
              int failStatus = v2ReadFailStatus >= 0 ? v2ReadFailStatus : 0xff;
              enqueueRawFrame(buildGdpRx(0, handle, new byte[] {0x03, (byte) failStatus}));
              return;
            }
          }
          enqueueRawFrame(buildGdpRx(0, handle, new byte[] {0x03, 0x00}));
          byte[] src = legacy ? legacyPd : v2Pd;
          for (byte[] chunk : PsLinkCdcCodec.chunkWithCountdown(src, 40)) {
            enqueueRawFrame(buildGdpRx(0, dataHandle, chunk));
          }
        } else if (cmd == 0x00) {
          if (!legacy) {
            v2StartCount++;
            if (dropV2StartResponse) {
              return;
            }
          }
          (legacy ? pendingLegacyWrite : pendingV2Write).reset();
          enqueueRawFrame(buildGdpRx(0, handle, new byte[] {0x00, 0x00, 0x00, 0x04}));
        }
      } else if (handle == 0xf00b || handle == 0xf00f) {
        boolean legacy = handle == 0xf00f;
        ByteArrayOutputStream acc = legacy ? pendingLegacyWrite : pendingV2Write;
        if (payload.length > 1) {
          acc.write(payload, 1, payload.length - 1);
        }
        if ((payload[0] & 0xff) == 0) {
          if (legacy) {
            legacyPd = acc.toByteArray();
            legacyWriteCount++;
            enqueueRawFrame(buildGdpRx(0, 0xf00e, new byte[] {0x01, 0x00}));
          } else {
            v2WriteCount++;
            if (v2WriteStatus == 0 && !dropV2WritesOnPersist) {
              v2Pd = acc.toByteArray();
            }
            enqueueRawFrame(buildGdpRx(0, 0xf00a, new byte[] {0x01, (byte) v2WriteStatus}));
          }
        }
      } else if (handle == 0xfe05) {
        lastLocalePayloadLen = payload.length;
        locale = PsLinkCdcCodec.decodeNulTerminatedUtf8(payload, 0, payload.length);
        enqueueRawFrame(new byte[] {0x30, 0x01});
      } else if (handle == 0xfe00 && payload.length >= 3) {
        int target = PsLinkCdcCodec.readU16Le(payload, 0);
        if (target == 0xfe05) {
          if (injectBeforeLocaleReply != null) {
            byte[] injected = injectBeforeLocaleReply;
            injectBeforeLocaleReply = null;
            enqueueRawFrame(injected);
          }
          byte[] bytes = (locale + "\0").getBytes(StandardCharsets.UTF_8);
          byte[] reply = buildWrappedGdpRx(0, 0xfe05, bytes);
          if (deferLocaleReplyUntilBatteryQuery) {
            deferLocaleReplyUntilBatteryQuery = false;
            deferredLocaleReply = reply;
          } else {
            enqueueRawFrame(reply);
          }
        }
      }
    }

    private void onRemoteGdp(int devId, int handle, byte[] payload) {
      remoteGdpCount++;
      FakeDevice dev = devices.get(Integer.valueOf(devId));
      if (dev == null) {
        return;
      }
      if (handle == 0xfe00 && payload.length >= 3) {
        onRemoteGet(dev, PsLinkCdcCodec.readU16Le(payload, 0), payload);
        return;
      }
      if (handle == 0xfe01) {
        enqueueRawFrame(new byte[] {0x30, 0x01});
      } else if (handle == 0xfe02) {
        if (payload.length > 1) {
          dev.nameWriteBuf.write(payload, 1, payload.length - 1);
        }
        if ((payload[0] & 0xff) == 0) {
          byte[] raw = dev.nameWriteBuf.toByteArray();
          dev.nameWriteBuf.reset();
          dev.deviceName = PsLinkCdcCodec.decodeNulTerminatedUtf8(raw, 0, raw.length);
          enqueueRawFrame(new byte[] {0x30, 0x01});
        }
      } else if (handle == 0xfe04) {
        if ((payload[0] & 0xff) == 0x00) {
          Arrays.fill(dev.eqNames, "");
          for (int idx = 0; idx < 6; idx++) {
            Arrays.fill(dev.eqBands[idx], 0);
          }
          dev.eqPreset = 0;
        }
        enqueueRawFrame(buildGdpRx(devId, 0xfe04, new byte[] {0x00}));
      } else if (handle == 0xfe11) {
        muteWriteCount++;
        if (!dev.refuseMuteWrites) {
          dev.muted = payload[0] != 0;
        }
        enqueueRawFrame(buildGdpRx(devId, 0xfe11, new byte[] {muteBits(dev)}));
      } else if (handle == 0xfe14) {
        dev.speakerVolume = payload[0] & 0xff;
        enqueueRawFrame(new byte[] {0x30, 0x01});
      } else if (handle == 0xfe21) {
        sidetoneWriteCount++;
        int old = dev.sidetoneVolume;
        dev.sidetoneVolume = payload[0] & 0xff;
        if (dev.echoStaleSidetone) {
          enqueueRawFrame(buildGdpRx(devId, 0xfe21, new byte[] {(byte) old}));
        } else {
          enqueueRawFrame(new byte[] {0x30, 0x01});
        }
      } else if (handle == 0xfe18) {
        int sub = payload[0] & 0xff;
        if (sub == 0x00) {
          dev.eqPreset = payload[1] & 0xff;
        } else if (sub == 0x01) {
          eqBandWritePresets.add(Integer.valueOf(payload[1] & 0xff));
        } else if (sub == 0x02) {
          lastEqNamePayload = payload.clone();
          int preset = payload[1] & 0xff;
          dev.eqNames[preset] = PsLinkCdcCodec.decodeNulTerminatedUtf8(payload, 3, payload.length);
        }
        enqueueRawFrame(new byte[] {0x30, 0x01});
      }
    }

    private void onRemoteGet(FakeDevice dev, int target, byte[] req) {
      int devId = dev.devId;
      if (target == 0xfe00) {
        capsQueried = true;
        byte[] caps = new byte[32];
        if (dev.hasEq) {
          caps[3] |= 0x01;
        }
        if (dev.hasSidetone) {
          caps[4] |= 0x02;
        }
        enqueueRawFrame(
            dev.rawCaps ? buildGdpRx(devId, 0xfe00, caps) : buildWrappedGdpRx(devId, 0xfe00, caps));
      } else if (target == 0xfe01) {
        byte[] info = new byte[16];
        PsLinkCdcCodec.writeU32Le(info, 0, dev.pairingId);
        PsLinkCdcCodec.writeU16Le(info, 10, dev.category);
        enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe01, info));
      } else if (target == 0xfe02 || target == 0xfe03) {
        String text = target == 0xfe02 ? dev.deviceName : dev.productName;
        byte[] raw = (text + "\0").getBytes(StandardCharsets.UTF_8);
        if (target == 0xfe02 && dev.shortFirstNameChunk && raw.length > 10) {
          byte[] firstChunk = new byte[11];
          firstChunk[0] = 1;
          System.arraycopy(raw, 0, firstChunk, 1, 10);
          byte[] secondChunk = new byte[1 + raw.length - 10];
          secondChunk[0] = 0;
          System.arraycopy(raw, 10, secondChunk, 1, raw.length - 10);
          enqueueRawFrame(buildWrappedGdpRx(devId, target, firstChunk));
          enqueueRawFrame(buildWrappedGdpRx(devId, target, secondChunk));
        } else {
          for (byte[] chunk : PsLinkCdcCodec.chunkWithCountdown(raw, 40)) {
            enqueueRawFrame(buildWrappedGdpRx(devId, target, chunk));
          }
        }
      } else if (target == 0xfe10) {
        batteryQueryCount++;
        if (deferredLocaleReply != null) {
          byte[] pendingLocale = deferredLocaleReply;
          deferredLocaleReply = null;
          enqueueRawFrame(pendingLocale);
        }
        byte flags = (byte) (dev.charging ? 0x02 : 0x00);
        enqueueRawFrame(
            buildWrappedGdpRx(devId, 0xfe10, new byte[] {(byte) dev.batteryPercent, 0, flags}));
      } else if (target == 0xfe11) {
        enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe11, new byte[] {muteBits(dev)}));
      } else if (target == 0xfe14) {
        if (capsQueried) {
          capsQueriedBeforeAudio = true;
        }
        enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe14, new byte[] {(byte) dev.speakerVolume}));
      } else if (target == 0xfe21) {
        enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe21, new byte[] {(byte) dev.sidetoneVolume}));
      } else if (target == 0xfe18) {
        int sub = req[3] & 0xff;
        if (sub == 0x00) {
          enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe18, new byte[] {0x00, (byte) dev.eqPreset}));
        } else if (sub == 0x01) {
          int preset = req[4] & 0xff;
          int[] bands = dev.eqBands[preset];
          byte[] resp =
              new byte[] {
                0x01,
                (byte) preset,
                (byte) ((bands[0] & 0x0f) | ((bands[1] & 0x0f) << 4)),
                (byte) ((bands[2] & 0x0f) | ((bands[3] & 0x0f) << 4)),
                (byte) (bands[4] & 0x0f),
              };
          enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe18, resp));
        } else if (sub == 0x02) {
          int preset = req[4] & 0xff;
          byte[] utf8 = dev.eqNames[preset].getBytes(StandardCharsets.UTF_8);
          byte[] resp = new byte[utf8.length + 4];
          resp[0] = 0x02;
          resp[1] = (byte) preset;
          resp[2] = 0x00;
          System.arraycopy(utf8, 0, resp, 3, utf8.length);
          enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe18, resp));
        }
      } else if (target == 0xfe22) {
        byte[] resp = new byte[34];
        if (dev.coupleRightUuidBe != null) {
          System.arraycopy(PsLinkCdcCodec.reverseUuid(dev.coupleRightUuidBe, 0), 0, resp, 0, 16);
        }
        if (dev.coupleLeftUuidBe != null) {
          System.arraycopy(PsLinkCdcCodec.reverseUuid(dev.coupleLeftUuidBe, 0), 0, resp, 16, 16);
        }
        enqueueRawFrame(buildWrappedGdpRx(devId, 0xfe22, resp));
      }
    }

    private static byte muteBits(FakeDevice dev) {
      return (byte)
          ((dev.muted ? 0x01 : 0) | (dev.muteRequired ? 0x02 : 0) | (dev.micAvailable ? 0x04 : 0));
    }
  }

  // --- Frame & assertion helpers ---

  private static PsLinkCdcSession newSession(FakeAdapter adapter, int pid, TestClock clock) {
    return new PsLinkCdcSession(adapter, pid, HOST_UUID_STR, clock, NOOP_LOGGER, TEST_SESSION_ID);
  }

  private static byte[] buildGdpRx(int srcSlot, int handle, byte[] payload) {
    byte[] frame = new byte[7 + payload.length];
    frame[0] = 0x20;
    frame[2] = (byte) ((srcSlot & 0x0f) << 3);
    frame[3] = 0x23;
    PsLinkCdcCodec.writeU16Le(frame, 4, handle);
    frame[6] = (byte) payload.length;
    System.arraycopy(payload, 0, frame, 7, payload.length);
    return frame;
  }

  private static byte[] buildWrappedGdpRx(int srcSlot, int innerHandle, byte[] payload) {
    byte[] inner = new byte[3 + payload.length];
    PsLinkCdcCodec.writeU16Le(inner, 0, innerHandle);
    inner[2] = (byte) payload.length;
    System.arraycopy(payload, 0, inner, 3, payload.length);
    return buildGdpRx(srcSlot, 0xfe00, inner);
  }

  private static byte[] buildDiscoveryEvent(
      int mac,
      int groupAddr,
      int groupPos,
      byte[] uuidBe,
      int vid,
      int pid,
      int fw,
      int category,
      boolean pairing,
      int lastMac,
      String name) {
    byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
    int payloadLen = 33 + nameBytes.length + 1;
    byte[] frame = new byte[13 + payloadLen];
    frame[0] = 0x10;
    frame[1] = 0x01;
    PsLinkCdcCodec.writeU32Be(frame, 2, mac);
    PsLinkCdcCodec.writeU32Be(frame, 6, groupAddr);
    frame[10] = (byte) ((groupPos & 0x0f) << 4);
    PsLinkCdcCodec.writeU16Be(frame, 11, payloadLen);
    System.arraycopy(PsLinkCdcCodec.reverseUuid(uuidBe, 0), 0, frame, 13, 16);
    PsLinkCdcCodec.writeU16Le(frame, 29, pid);
    PsLinkCdcCodec.writeU16Le(frame, 31, vid);
    PsLinkCdcCodec.writeU16Le(frame, 33, fw);
    PsLinkCdcCodec.writeU16Le(frame, 35, category);
    PsLinkCdcCodec.writeU16Le(frame, 37, 0x0100);
    PsLinkCdcCodec.writeU16Le(frame, 39, 0x0200);
    frame[41] = (byte) (pairing ? 0x01 : 0x00);
    PsLinkCdcCodec.writeU32Le(frame, 42, lastMac);
    System.arraycopy(nameBytes, 0, frame, 46, nameBytes.length);
    return frame;
  }

  private static UUID readSlotUuid(PsLinkCdcSession session, int slot) {
    byte[] infoBuf = new byte[PsLinkReports.SIZE_DEVICE_INFO];
    if (!session.getReport(PsLinkReports.REPORT_DEVICE_INFO_BASE + slot, infoBuf)) {
      return null;
    }
    PsLinkReports.DeviceInfo info = PsLinkReports.parseDeviceInfo(slot, infoBuf, true);
    return info != null ? info.uuid : null;
  }

  private static int countAcked(FakeAdapter adapter, int eventId) {
    int matches = 0;
    synchronized (adapter.ackedEvents) {
      for (Integer acked : adapter.ackedEvents) {
        if (acked.intValue() == eventId) {
          matches++;
        }
      }
    }
    return matches;
  }

  private static int countWarningsContaining(List<String> warnings, String needle) {
    int matches = 0;
    synchronized (warnings) {
      for (String message : warnings) {
        if (message != null && message.contains(needle)) {
          matches++;
        }
      }
    }
    return matches;
  }

  private static byte[] buildLegacyDiscoveryEvent(
      int mac, int groupAddr, int groupPos, byte[] uuidBe, int fw) {
    int payloadOffset = groupPos == 0 ? 12 : 13;
    byte[] frame = new byte[payloadOffset + PsLinkCdcCodec.LEGACY_DISC_PAYLOAD_SIZE];
    frame[0] = 0x10;
    frame[1] = 0x09;
    PsLinkCdcCodec.writeU32Be(frame, 2, mac);
    PsLinkCdcCodec.writeU32Be(frame, 6, groupAddr);
    if (groupPos == 0) {
      PsLinkCdcCodec.writeU16Be(frame, 10, PsLinkCdcCodec.LEGACY_DISC_PAYLOAD_SIZE);
    } else {
      frame[10] = (byte) ((groupPos & 0x0f) << 4);
      PsLinkCdcCodec.writeU16Be(frame, 11, PsLinkCdcCodec.LEGACY_DISC_PAYLOAD_SIZE);
    }
    int info = payloadOffset + 1;
    System.arraycopy(PsLinkCdcCodec.reverseUuid(uuidBe, 0), 0, frame, info + 1, 16);
    PsLinkCdcCodec.writeU16Le(frame, info + 17, 0x0100);
    PsLinkCdcCodec.writeU16Le(frame, info + 21, 0x0ecf);
    PsLinkCdcCodec.writeU16Le(frame, info + 23, 0x054c);
    PsLinkCdcCodec.writeU16Le(frame, info + 25, fw);
    PsLinkCdcCodec.writeU16Le(frame, info + 29, PsLinkReports.CATEGORY_EARBUDS);
    byte[] devName = "Old Buds".getBytes(StandardCharsets.UTF_8);
    System.arraycopy(devName, 0, frame, payloadOffset + 66, devName.length);
    byte[] prodName = "PULSE Explore".getBytes(StandardCharsets.UTF_8);
    System.arraycopy(prodName, 0, frame, payloadOffset + 129, prodName.length);
    return frame;
  }

  private static byte[] buildConnectedEvent(
      int mac, int devId, int groupAddr, int groupPos, int groupIdx, byte[] rtInfo) {
    int connDataLen = 29 + rtInfo.length;
    byte[] frame = new byte[14 + connDataLen];
    frame[0] = 0x10;
    frame[1] = 0x03;
    PsLinkCdcCodec.writeU32Be(frame, 2, mac);
    frame[6] = (byte) ((devId & 0x0f) << 4);
    PsLinkCdcCodec.writeU32Be(frame, 7, groupAddr);
    frame[11] = (byte) (((groupIdx & 0x07) << 5) | (groupPos & 0x0f));
    PsLinkCdcCodec.writeU16Be(frame, 12, connDataLen);
    System.arraycopy(rtInfo, 0, frame, 43, rtInfo.length);
    return frame;
  }

  private static byte[] buildLegacyPd(int[] macs) {
    byte[] buf = new byte[PsLinkCdcCodec.LEGACY_PD_WIPE_SIZE];
    int tableOff = buf.length - PsLinkCdcCodec.LEGACY_PD_TAIL_SIZE;
    for (int idx = 0; idx < macs.length; idx++) {
      PsLinkCdcCodec.writeU32Le(buf, tableOff + idx * 4, macs[idx]);
    }
    buf[buf.length - 8] = (byte) macs.length;
    return buf;
  }

  private static byte[] sampleRtBytes() {
    return hex("50 80 48 42 00");
  }

  private static byte[] sampleCoupledRtBytes() {
    return PsLinkCdcCodec.encodeRtConfig(
        new PsLinkCdcCodec.RtConfig(
            1,
            0,
            Arrays.asList(
                new PsLinkCdcCodec.RtStream(
                    0, 16, 4, 10, 20, 1, new PsLinkCdcCodec.LosslessCaps(1, 2, 3, 16, 2, 0, 0)),
                new PsLinkCdcCodec.RtStream(1, 0, 1, 1, 2, 0, null))));
  }

  private static int inNetworkCount(PsLinkCdcSession session) {
    byte[] buf = new byte[PsLinkReports.SIZE_IN_NETWORK];
    return session.getReport(0x82, buf) ? (buf[1] & 0xff) : -1;
  }

  private static boolean isSlotConnectedIn0x82(PsLinkCdcSession session, int slot) {
    byte[] buf = new byte[PsLinkReports.SIZE_IN_NETWORK];
    if (!session.getReport(0x82, buf)) {
      return false;
    }
    for (PsLinkReports.InNetworkEntry entry : PsLinkReports.parseInNetwork(buf)) {
      if (entry.slot == slot && entry.connected) {
        return true;
      }
    }
    return false;
  }

  private interface Condition {
    boolean get();
  }

  private static void waitFor(Condition condition, long timeoutMs, String label) throws Exception {
    long deadline = System.nanoTime() + timeoutMs * 1_000_000L;
    while (System.nanoTime() < deadline) {
      if (condition.get()) {
        return;
      }
      Thread.sleep(10L);
    }
    if (!condition.get()) {
      throw new AssertionError("Timed out waiting for: " + label);
    }
  }

  private static byte[] filled(int length, byte value) {
    byte[] out = new byte[length];
    Arrays.fill(out, value);
    return out;
  }

  private static byte[] hex(String text) {
    String[] parts = text.trim().split("\\s+");
    byte[] out = new byte[parts.length];
    for (int idx = 0; idx < parts.length; idx++) {
      out[idx] = (byte) Integer.parseInt(parts[idx], 16);
    }
    return out;
  }

  private static String toHex(byte[] data) {
    if (data == null) {
      return "null";
    }
    StringBuilder builder = new StringBuilder();
    for (int idx = 0; idx < data.length; idx++) {
      if (idx > 0) {
        builder.append(' ');
      }
      builder.append(String.format("%02x", data[idx] & 0xff));
    }
    return builder.toString();
  }

  private static void assertTrue(boolean cond, String msg) {
    if (!cond) {
      throw new AssertionError("Expected true: " + msg);
    }
  }

  private static void assertFalse(boolean cond, String msg) {
    if (cond) {
      throw new AssertionError("Expected false: " + msg);
    }
  }

  private static void assertNull(Object value, String msg) {
    if (value != null) {
      throw new AssertionError("Expected null (" + msg + "), got: " + value);
    }
  }

  private static void assertNotNull(Object value, String msg) {
    if (value == null) {
      throw new AssertionError("Expected non-null: " + msg);
    }
  }

  private static void assertEquals(Object expected, Object actual, String msg) {
    if (expected == null ? actual != null : !expected.equals(actual)) {
      throw new AssertionError(msg + ": expected <" + expected + "> but got <" + actual + ">");
    }
  }

  // --- PsLinkFirmwareUpdater tests ---

  private static void testFirmwareUpdaterVersionsAndBundleLoading() throws Exception {
    assertEquals(0x0143, PsLinkReports.parseVersionCode("1.43"), "parse dotted 1.43");
    assertEquals(0x0206, PsLinkReports.parseVersionCode("2.06"), "parse dotted 2.06");
    assertEquals(0x0206, PsLinkReports.parseVersionCode("0x0206"), "parse hex 0x0206");
    assertEquals(0x0206, PsLinkReports.parseVersionCode("  0X0206 "), "parse upper hex");
    assertEquals(-1, PsLinkReports.parseVersionCode(""), "parse empty");
    assertEquals(-1, PsLinkReports.parseVersionCode("bad"), "parse invalid");
    assertEquals("1.43", PsLinkReports.formatVersionCode(0x0143), "format 1.43");
    assertEquals("2.06", PsLinkReports.formatVersionCode(0x0206), "format 2.06");
    assertNull(PsLinkReports.formatVersionCode(-1), "format negative");

    assertEquals(
        0x0206,
        PsLinkFirmwareUpdater.parseFirmwareInfoVersion(
            "{\n  \"Version\": \"0x0206\",\n  \"Product\": \"PSW\"\n}\n"
                .getBytes(StandardCharsets.UTF_8)),
        "parse firmware_info.json");
    assertEquals(
        -1,
        PsLinkFirmwareUpdater.parseFirmwareInfoVersion(
            "{\"Other\": \"0x0206\"}".getBytes(StandardCharsets.UTF_8)),
        "missing Version key");

    File tempDir = Files.createTempDirectory("pslink_fw_test").toFile();
    try {
      assertEquals(-1, PsLinkFirmwareUpdater.readAvailableVersionCode(tempDir), "empty dir");
      assertNull(PsLinkFirmwareUpdater.loadBundle(tempDir), "missing files");

      writeTempFile(
          new File(tempDir, PsLinkFirmwareUpdater.FILE_FIRMWARE_INFO),
          "{\"Version\":\"0x0206\"}".getBytes(StandardCharsets.UTF_8));
      assertEquals(
          0x0206, PsLinkFirmwareUpdater.readAvailableVersionCode(tempDir), "version without image");
      assertNull(PsLinkFirmwareUpdater.loadBundle(tempDir), "missing image/auth");

      byte[] sampleImage = new byte[128];
      for (int idx = 0; idx < sampleImage.length; idx++) {
        sampleImage[idx] = (byte) (idx ^ 0x5a);
      }
      byte[] sampleAuth = new byte[] {0x30, (byte) 0x82, 0x01, 0x10};
      writeTempFile(new File(tempDir, PsLinkFirmwareUpdater.FILE_ADAPTER_IMAGE), sampleImage);
      writeTempFile(new File(tempDir, PsLinkFirmwareUpdater.FILE_ADAPTER_AUTH), sampleAuth);

      PsLinkFirmwareUpdater.FirmwareBundle bundle = PsLinkFirmwareUpdater.loadBundle(tempDir);
      assertNotNull(bundle, "loaded valid bundle");
      assertEquals(0x0206, bundle.versionCode, "bundle versionCode");
      assertEquals("2.06", bundle.versionString, "bundle versionString");
      assertBytes(sampleImage, bundle.image, "bundle image");
      assertBytes(sampleAuth, bundle.appendix, "bundle appendix");
    } finally {
      for (String name :
          new String[] {
            PsLinkFirmwareUpdater.FILE_FIRMWARE_INFO,
            PsLinkFirmwareUpdater.FILE_ADAPTER_IMAGE,
            PsLinkFirmwareUpdater.FILE_ADAPTER_AUTH,
          }) {
        new File(tempDir, name).delete();
      }
      tempDir.delete();
    }
  }

  private static void testFirmwareUpdaterHidV1PacketsAndDfu() {
    byte[] image = new byte[120]; // 3 HID chunks: 55 + 55 + 10.
    for (int idx = 0; idx < image.length; idx++) {
      image[idx] = (byte) (idx + 1);
    }
    byte[] appendix = new byte[60]; // 2 HID chunks: 55 + 5 (seq resets to 0).
    for (int idx = 0; idx < appendix.length; idx++) {
      appendix[idx] = (byte) (0xa0 + idx);
    }

    byte[] start = PsLinkFirmwareUpdater.buildHidStartReport(0x0fa3, 0x0206, image, appendix);
    assertEquals(64, start.length, "hid start len");
    assertEquals(0xf4, start[0] & 0xff, "hid start rpt");
    assertEquals(0x00, start[1] & 0xff, "hid start cmd");
    assertEquals(
        PsLinkFirmwareUpdater.computeCrc32(start, 6, 34),
        PsLinkCdcCodec.readU32Le(start, 2),
        "hid start header crc");
    assertEquals(0x054c, PsLinkCdcCodec.readU16Le(start, 8), "hid start vid");
    assertEquals(0x0fa3, PsLinkCdcCodec.readU16Le(start, 10), "hid start pid");
    assertEquals(0x0206, PsLinkCdcCodec.readU16Le(start, 12), "hid start target ver");
    assertEquals(120, PsLinkCdcCodec.readU32Le(start, 22), "hid start fw len");
    assertEquals(
        PsLinkFirmwareUpdater.computeCrc32(image, 0, image.length),
        PsLinkCdcCodec.readU32Le(start, 26),
        "hid start fw crc");
    assertEquals(60, PsLinkCdcCodec.readU32Le(start, 30), "hid start app len");
    assertEquals(
        PsLinkFirmwareUpdater.computeCrc32(appendix, 0, appendix.length),
        PsLinkCdcCodec.readU32Le(start, 34),
        "hid start app crc");

    TestClock clock = new TestClock();
    List<Integer> observedSeqs = new ArrayList<>();
    List<Integer> observedCmds = new ArrayList<>();
    ByteArrayOutputStream receivedStream = new ByteArrayOutputStream();
    AtomicInteger busyRemaining = new AtomicInteger(1);
    AtomicBoolean injectCrcRetry = new AtomicBoolean(true);
    AtomicBoolean connected = new AtomicBoolean(true);
    final int[] lastCmd = new int[] {0};

    PsLinkFirmwareUpdater.HidControlTransport hidTransport =
        new PsLinkFirmwareUpdater.HidControlTransport() {
          @Override
          public int controlTransfer(
              int requestType,
              int request,
              int value,
              int index,
              byte[] buffer,
              int length,
              int timeoutMs) {
            int reportId = value & 0xff;
            if (reportId == PsLinkFirmwareUpdater.HID_REPORT_CMD) {
              int cmd = buffer[1] & 0xff;
              observedCmds.add(cmd);
              lastCmd[0] = cmd;
              if (cmd == PsLinkFirmwareUpdater.HID_CMD_WRITE) {
                int chunkLen = buffer[2] & 0xff;
                int seq = PsLinkCdcCodec.readU16Le(buffer, 62);
                int expectedCrc = PsLinkFirmwareUpdater.computeCrc32(buffer, 3, chunkLen);
                assertEquals(expectedCrc, PsLinkCdcCodec.readU32Le(buffer, 58), "hid chunk crc");
                if (seq == 1 && injectCrcRetry.getAndSet(false)) {
                  // Simulate one CRC mismatch before recording the retried chunk.
                  return length;
                }
                observedSeqs.add(seq);
                receivedStream.write(buffer, 3, chunkLen);
              }
              return length;
            }
            if (reportId == PsLinkFirmwareUpdater.HID_REPORT_STATUS) {
              if (lastCmd[0] == PsLinkFirmwareUpdater.HID_CMD_FINALIZE) {
                // Simulate adapter rebooting immediately upon finalize.
                connected.set(false);
                return -1;
              }
              buffer[0] = (byte) PsLinkFirmwareUpdater.HID_REPORT_STATUS;
              buffer[1] = (byte) lastCmd[0];
              if (lastCmd[0] == PsLinkFirmwareUpdater.HID_CMD_START
                  && busyRemaining.getAndDecrement() > 0) {
                buffer[2] = (byte) PsLinkFirmwareUpdater.HID_STATUS_BUSY;
              } else if (lastCmd[0] == PsLinkFirmwareUpdater.HID_CMD_WRITE
                  && !injectCrcRetry.get()
                  && observedSeqs.size() == 1) {
                // First attempt of seq 1 returns CRC_ERR; second attempt succeeds.
                buffer[2] = (byte) PsLinkFirmwareUpdater.HID_STATUS_CRC_ERR;
                observedSeqs.add(-1);
              } else {
                buffer[2] = (byte) PsLinkFirmwareUpdater.HID_STATUS_OK;
              }
              buffer[3] = 0;
              return length;
            }
            return -1;
          }

          @Override
          public boolean isConnected() {
            return connected.get();
          }
        };

    List<Integer> progressEvents = new ArrayList<>();
    PsLinkFirmwareUpdater.FirmwareBundle bundle =
        new PsLinkFirmwareUpdater.FirmwareBundle(0x0206, "2.06", image, appendix);
    boolean ok =
        PsLinkFirmwareUpdater.updateHid(
            hidTransport, 2, 0x0fa3, bundle, progressEvents::add, clock, clock::advanceMs);
    assertTrue(ok, "hid dfu succeeded");
    assertEquals(Arrays.asList(0, -1, 1, 2, 0, 1), observedSeqs, "hid seq numbers & reset");
    assertEquals(
        PsLinkFirmwareUpdater.HID_CMD_FINALIZE,
        observedCmds.get(observedCmds.size() - 1).intValue(),
        "ended with finalize");
    assertEquals(0, progressEvents.get(0).intValue(), "started at 0%");
    assertEquals(100, progressEvents.get(progressEvents.size() - 1).intValue(), "finished at 100%");

    byte[] expectedCombined = new byte[image.length + appendix.length];
    System.arraycopy(image, 0, expectedCombined, 0, image.length);
    System.arraycopy(appendix, 0, expectedCombined, image.length, appendix.length);
    assertBytes(expectedCombined, receivedStream.toByteArray(), "hid streamed payload");
  }

  private static void testFirmwareUpdaterCdcV2PacketsAndDfu() {
    byte[] image = new byte[300]; // 256-byte page 0 + 44-byte page 1.
    for (int idx = 0; idx < image.length; idx++) {
      image[idx] = (byte) ((idx * 7) ^ 0x33);
    }
    // Use appendixLen = 80 so page 0's second 40-byte chunk hits inPage + 40 == 80 and tests the
    // 0x0205 mid-page boundary decrement (40 -> 39).
    byte[] appendix = new byte[80];
    for (int idx = 0; idx < appendix.length; idx++) {
      appendix[idx] = (byte) (0x90 + idx);
    }

    int combinedCrc = PsLinkFirmwareUpdater.computeCombinedCrc32(image, appendix);
    byte[] startFrame =
        PsLinkFirmwareUpdater.buildCdcStartFrame(
            0x0fa3, image.length, appendix.length, combinedCrc, 0x0206);
    assertEquals(49, startFrame.length, "cdc start frame len");
    assertEquals(0x20, startFrame[0] & 0xff, "cdc start data block");
    assertEquals(
        PsLinkCdcCodec.GDP_OPC_MULTI_WRITE_CMD, startFrame[4] & 0xff, "cdc start multi-write");
    assertEquals(0xf000, PsLinkCdcCodec.readU16Le(startFrame, 5), "cdc start handle 0xf000");
    assertEquals(30, startFrame[7] & 0xff, "cdc start 0xf000 len");
    assertEquals(0x054c, PsLinkCdcCodec.readU16Le(startFrame, 10), "cdc start vid");
    assertEquals(0x0fa3, PsLinkCdcCodec.readU16Le(startFrame, 12), "cdc start pid");
    assertEquals(0x0206, PsLinkCdcCodec.readU16Le(startFrame, 14), "cdc start version");
    assertEquals(300, PsLinkCdcCodec.readU32Le(startFrame, 20), "cdc start fw len");
    assertEquals(80, PsLinkCdcCodec.readU32Le(startFrame, 24), "cdc start app len");
    assertEquals(0xf001, PsLinkCdcCodec.readU16Le(startFrame, 38), "cdc start handle 0xf001");
    assertEquals(8, startFrame[40] & 0xff, "cdc start 0xf001 len");
    assertEquals(380, PsLinkCdcCodec.readU32Le(startFrame, 41), "cdc start total len");
    assertEquals(combinedCrc, PsLinkCdcCodec.readU32Le(startFrame, 45), "cdc start crc32");

    TestClock clock = new TestClock();
    LinkedBlockingQueue<byte[]> rxQueue = new LinkedBlockingQueue<>();
    PsLinkCdcCodec.CobsFrameBuffer txDecoder = new PsLinkCdcCodec.CobsFrameBuffer();
    ByteArrayOutputStream streamedData = new ByteArrayOutputStream();
    List<Integer> dataChunkSizes = new ArrayList<>();
    AtomicInteger pageBytesInFlight = new AtomicInteger();
    AtomicInteger totalFirmwareAccepted = new AtomicInteger();
    AtomicBoolean finalized = new AtomicBoolean(false);

    PsLinkCdcSession.Transport cdcTransport =
        new PsLinkCdcSession.Transport() {
          @Override
          public boolean claim() {
            return true;
          }

          @Override
          public void release() {}

          @Override
          public void close() {}

          @Override
          public boolean isAttached() {
            return true;
          }

          @Override
          public int read(byte[] buffer, int length, int timeoutMs) {
            byte[] next = rxQueue.poll();
            if (next == null) {
              clock.advanceMs(Math.max(1, timeoutMs));
              return 0;
            }
            int copy = Math.min(length, next.length);
            System.arraycopy(next, 0, buffer, 0, copy);
            return copy;
          }

          @Override
          public int write(byte[] buffer, int offset, int length, int timeoutMs) {
            txDecoder.append(buffer, offset, length);
            while (true) {
              byte[] frame = txDecoder.nextFrame();
              if (frame == null) {
                break;
              }
              if (frame.length >= 2 && (frame[0] & 0xff) == PsLinkCdcCodec.HCI_TYPE_COMMAND) {
                int opcode = frame[1] & 0xff;
                if (opcode == PsLinkCdcCodec.HCI_CMD_RESET) {
                  rxQueue.add(PsLinkCdcCodec.cobsEncode(new byte[] {0x10, 0x00}));
                } else {
                  rxQueue.add(PsLinkCdcCodec.cobsEncode(new byte[] {0x10, 0x01, 0x00}));
                }
              } else if (frame.length >= 8
                  && (frame[0] & 0xff) == PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK) {
                int handle = PsLinkCdcCodec.readU16Le(frame, 5);
                int len = frame[7] & 0xff;
                if (handle == PsLinkFirmwareUpdater.GDP_HANDLE_DFU_CTRL && len == 30) {
                  // Start packet -> grant 2 credits + 0xf001 stage 0x00 with available = 512.
                  rxQueue.add(PsLinkCdcCodec.cobsEncode(new byte[] {0x30, 0x02}));
                  rxQueue.add(
                      PsLinkCdcCodec.cobsEncode(
                          buildCdcDfuNotification(
                              PsLinkFirmwareUpdater.GDP_HANDLE_DFU_XFER, 0x00, 0x00, 512)));
                } else if (handle == PsLinkFirmwareUpdater.GDP_HANDLE_DFU_DATA) {
                  dataChunkSizes.add(len);
                  streamedData.write(frame, 8, len);
                  rxQueue.add(PsLinkCdcCodec.cobsEncode(new byte[] {0x30, 0x01}));
                  if (totalFirmwareAccepted.get() < image.length) {
                    int inPage = pageBytesInFlight.addAndGet(len);
                    int expectedPage =
                        Math.min(
                            PsLinkFirmwareUpdater.CDC_PAGE_SIZE,
                            image.length - totalFirmwareAccepted.get());
                    if (inPage == expectedPage) {
                      int accepted = totalFirmwareAccepted.addAndGet(inPage);
                      pageBytesInFlight.set(0);
                      rxQueue.add(
                          PsLinkCdcCodec.cobsEncode(
                              buildCdcDfuNotification(
                                  PsLinkFirmwareUpdater.GDP_HANDLE_DFU_XFER,
                                  0x01,
                                  0x00,
                                  accepted + 512)));
                    }
                  } else if (streamedData.size() == image.length + appendix.length) {
                    rxQueue.add(
                        PsLinkCdcCodec.cobsEncode(
                            buildCdcDfuNotification(
                                PsLinkFirmwareUpdater.GDP_HANDLE_DFU_XFER, 0x02, 0x00, 0)));
                    rxQueue.add(
                        PsLinkCdcCodec.cobsEncode(
                            buildCdcDfuNotification(
                                PsLinkFirmwareUpdater.GDP_HANDLE_DFU_CTRL, 0x03, 0x00, 0)));
                  }
                } else if (handle == PsLinkFirmwareUpdater.GDP_HANDLE_DFU_CTRL
                    && len == 1
                    && (frame[8] & 0xff) == 0x04) {
                  finalized.set(true);
                  rxQueue.add(
                      PsLinkCdcCodec.cobsEncode(
                          buildCdcDfuNotification(
                              PsLinkFirmwareUpdater.GDP_HANDLE_DFU_CTRL, 0x04, 0x00, 0)));
                }
              }
            }
            return length;
          }
        };

    List<Integer> progressEvents = new ArrayList<>();
    PsLinkFirmwareUpdater.FirmwareBundle bundle =
        new PsLinkFirmwareUpdater.FirmwareBundle(0x0206, "2.06", image, appendix);
    boolean ok =
        PsLinkFirmwareUpdater.updateCdc(
            cdcTransport, 0x0fa3, bundle, progressEvents::add, clock, clock::advanceMs);
    assertTrue(ok, "cdc dfu succeeded");
    assertTrue(finalized.get(), "cdc dfu finalized");
    // Page 0 (256 B) with appendixLen=80: chunks must be 40, 39 (avoids 80), 40, 40, 40, 40, 17.
    assertEquals(
        Arrays.asList(40, 39, 40, 40, 40, 40, 17, 40, 4, 40, 40),
        dataChunkSizes,
        "cdc chunk sizes with 0x0205 guard");
    assertEquals(0, progressEvents.get(0).intValue(), "cdc started at 0%");
    assertEquals(
        100, progressEvents.get(progressEvents.size() - 1).intValue(), "cdc finished at 100%");

    byte[] expectedCombined = new byte[image.length + appendix.length];
    System.arraycopy(image, 0, expectedCombined, 0, image.length);
    System.arraycopy(appendix, 0, expectedCombined, image.length, appendix.length);
    assertBytes(expectedCombined, streamedData.toByteArray(), "cdc streamed payload");
  }

  private static byte[] buildCdcDfuNotification(
      int handle, int stage, int status, int availableToWrite) {
    byte[] frame = new byte[17];
    frame[0] = (byte) PsLinkCdcCodec.HCI_TYPE_DATA_BLOCK;
    frame[3] = 0x23;
    PsLinkCdcCodec.writeU16Le(frame, 4, handle);
    frame[6] = 10;
    frame[7] = (byte) stage;
    frame[8] = (byte) status;
    PsLinkCdcCodec.writeU32Le(frame, 13, availableToWrite);
    return frame;
  }

  private static void writeTempFile(File file, byte[] data) throws Exception {
    try (FileOutputStream out = new FileOutputStream(file)) {
      out.write(data);
    }
  }

  private static void assertBytes(byte[] expected, byte[] actual, String msg) {
    if (!Arrays.equals(expected, actual)) {
      throw new AssertionError(
          msg + ": expected [" + toHex(expected) + "] but got [" + toHex(actual) + "]");
    }
  }

  private static void assertInts(int[] expected, int[] actual, String msg) {
    if (!Arrays.equals(expected, actual)) {
      throw new AssertionError(
          msg + ": expected " + Arrays.toString(expected) + " but got " + Arrays.toString(actual));
    }
  }

  private static void assertHex(String expectedHex, byte[] actual, String msg) {
    assertBytes(hex(expectedHex), actual, msg);
  }
}
