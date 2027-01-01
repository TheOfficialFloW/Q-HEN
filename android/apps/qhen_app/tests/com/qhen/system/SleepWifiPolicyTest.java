package com.qhen.system;

/** Host unit tests for SleepWifiPolicy using an in-memory device. */
public final class SleepWifiPolicyTest {
  private static final boolean AWAKE = true;
  private static final boolean ASLEEP = false;
  private static final boolean PLUGGED = true;
  private static final boolean BATTERY = false;

  private static int passedCount;

  private SleepWifiPolicyTest() {}

  private static final class FakeDevice implements SleepWifiPolicy.Device {
    boolean enabled = true;
    boolean wifiOn = true;
    boolean airplane;
    boolean pending;
    boolean persistFails;
    boolean dieBeforeWifiOff;
    int wifiCalls;

    @Override
    public boolean isFeatureEnabled() {
      return enabled;
    }

    @Override
    public boolean isWifiOn() {
      return wifiOn;
    }

    @Override
    public boolean setWifiOn(boolean on) {
      if (!on && dieBeforeWifiOff) {
        throw new IllegalStateException("process died");
      }
      wifiCalls++;
      if (airplane) {
        return false;
      }
      check(on || pending, "marker must be persisted before Wi-Fi goes off");
      wifiOn = on;
      return true;
    }

    @Override
    public boolean isRestorePending() {
      return pending;
    }

    @Override
    public boolean setRestorePending(boolean next) {
      if (persistFails) {
        return false;
      }
      pending = next;
      return true;
    }
  }

  public static void main(String[] args) {
    run("sleep_wifi_disabled_never_touches_wifi", SleepWifiPolicyTest::testDisabled);
    run("sleep_wifi_off_then_restored", SleepWifiPolicyTest::testSleepAndWake);
    run("sleep_wifi_user_off_stays_off", SleepWifiPolicyTest::testUserOffStaysOff);
    run("sleep_wifi_quick_toggles", SleepWifiPolicyTest::testQuickToggles);
    run("sleep_wifi_process_restart", SleepWifiPolicyTest::testProcessRestart);
    run("sleep_wifi_setting_turned_off", SleepWifiPolicyTest::testSettingTurnedOff);
    run("sleep_wifi_airplane_mode", SleepWifiPolicyTest::testAirplaneMode);
    run("sleep_wifi_charging", SleepWifiPolicyTest::testCharging);
    run("sleep_wifi_turned_on_while_asleep", SleepWifiPolicyTest::testTurnedOnWhileAsleep);
    run("sleep_wifi_marker_persist_failure", SleepWifiPolicyTest::testPersistFailure);
    System.out.println("All " + passedCount + " SleepWifiPolicy tests passed.");
  }

  private static void testDisabled() {
    FakeDevice device = new FakeDevice();
    device.enabled = false;
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, BATTERY);
    policy.sync(AWAKE, BATTERY);
    check(device.wifiCalls == 0 && !device.pending, "untouched");
  }

  private static void testSleepAndWake() {
    FakeDevice device = new FakeDevice();
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, BATTERY);
    check(!device.wifiOn && device.pending, "off while asleep");
    policy.sync(AWAKE, BATTERY);
    check(device.wifiOn && !device.pending, "restored on wake");
  }

  private static void testUserOffStaysOff() {
    FakeDevice device = new FakeDevice();
    device.wifiOn = false;
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, BATTERY);
    policy.sync(AWAKE, BATTERY);
    check(!device.wifiOn && device.wifiCalls == 0, "user choice kept");
  }

  private static void testQuickToggles() {
    FakeDevice device = new FakeDevice();
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, BATTERY);
    policy.sync(AWAKE, BATTERY);
    policy.sync(ASLEEP, BATTERY);
    policy.sync(ASLEEP, BATTERY);
    check(!device.wifiOn && device.pending && device.wifiCalls == 3, "ends off");
    policy.sync(AWAKE, BATTERY);
    policy.sync(AWAKE, BATTERY);
    check(device.wifiOn && !device.pending && device.wifiCalls == 4, "ends on");
  }

  private static void testProcessRestart() {
    FakeDevice device = new FakeDevice();
    new SleepWifiPolicy(device).sync(ASLEEP, BATTERY);
    new SleepWifiPolicy(device).sync(AWAKE, BATTERY);
    check(device.wifiOn && !device.pending, "restored by the next process");

    // Killed between persisting the marker and turning Wi-Fi off.
    device.dieBeforeWifiOff = true;
    try {
      new SleepWifiPolicy(device).sync(ASLEEP, BATTERY);
      check(false, "expected simulated process death");
    } catch (IllegalStateException expected) {
      check(device.wifiOn && device.pending, "marker written first");
    }
    new SleepWifiPolicy(device).sync(AWAKE, BATTERY);
    device.wifiOn = false; // User turns Wi-Fi off.
    new SleepWifiPolicy(device).sync(AWAKE, BATTERY);
    check(!device.wifiOn && !device.pending, "stale marker dropped");
  }

  private static void testSettingTurnedOff() {
    FakeDevice device = new FakeDevice();
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, BATTERY);
    device.enabled = false;
    policy.sync(ASLEEP, BATTERY);
    check(device.wifiOn && !device.pending, "not stranded off");
  }

  private static void testAirplaneMode() {
    FakeDevice device = new FakeDevice();
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    device.airplane = true;
    policy.sync(ASLEEP, BATTERY);
    check(device.wifiOn && !device.pending, "refused off leaves no marker");

    device.airplane = false;
    policy.sync(ASLEEP, BATTERY);
    device.airplane = true;
    policy.sync(AWAKE, BATTERY);
    check(!device.wifiOn && device.pending, "restore waits for airplane mode");
    device.airplane = false;
    policy.sync(AWAKE, BATTERY);
    check(device.wifiOn && !device.pending, "restored after airplane mode");
  }

  private static void testCharging() {
    FakeDevice device = new FakeDevice();
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, PLUGGED);
    check(device.wifiOn && !device.pending, "stays on while plugged in");
    policy.sync(ASLEEP, BATTERY);
    check(!device.wifiOn && device.pending, "off once unplugged");
    policy.sync(AWAKE, PLUGGED);
    check(device.wifiOn && !device.pending, "restored while plugged in");
  }

  private static void testTurnedOnWhileAsleep() {
    FakeDevice device = new FakeDevice();
    SleepWifiPolicy policy = new SleepWifiPolicy(device);
    policy.sync(ASLEEP, BATTERY);
    policy.onWifiSettingChanged();
    check(device.pending, "own change keeps the marker");
    device.wifiOn = true;
    policy.onWifiSettingChanged();
    check(device.wifiOn && !device.pending, "marker dropped");
    device.wifiOn = false;
    policy.sync(AWAKE, BATTERY);
    check(!device.wifiOn, "later manual off is respected");
  }

  private static void testPersistFailure() {
    FakeDevice device = new FakeDevice();
    device.persistFails = true;
    new SleepWifiPolicy(device).sync(ASLEEP, BATTERY);
    check(device.wifiOn && device.wifiCalls == 0, "no marker, no change");
  }

  private static void run(String name, Runnable testCase) {
    testCase.run();
    passedCount++;
    System.out.println("[PASS] " + name);
  }

  private static void check(boolean condition, String message) {
    if (!condition) {
      throw new AssertionError(message);
    }
  }
}
