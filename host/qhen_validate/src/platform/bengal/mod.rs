//! Validation profile for the bengal (bengal_515, eMMC, USB DualSense, HIDL HALs) platform.

pub mod checks;

use qhen_sys::Platform;

use crate::platform::{
    BindMountSpec, BluetoothProfile, DeviceProfile, DisplayProfile, DualSenseProfile,
    GatekeeperHal, PowerProfileSpec, RuntimeTuningProfile, SHARED_DISPLAY_PANEL_CHECK_TITLE,
    ThermalProfile,
};

// Bengal adds sensors multihal and fingerprint (21 total masked fragments).
const EXTRA_MASKED_VINTF_FRAGMENTS: &[&str] = &[
    "android.hardware.sensors@2.1-multihal.xml",
    "qfp-daemon.xml",
];

const EXTRA_STOPPED_SERVICES: &[&str] = &[
    "dpmQmiMgr",
    "nqnfc_2_0_hal_service",
    "qfp-daemon",
    "qti_esepowermanager_service_1_1",
    "secureelement-hal_1_2",
    "sensorscal-hal-1-0",
    "soter-1-0",
    "tui_comm-1-0",
    "vendor.qcc-trd",
    "vendor.sensors-hal-2-1-multihal",
    "vendor.tlocd",
    "vendor.trustedui-1-0",
];

const EXTRA_CRITICAL_CRASH_PROCS: &[&str] = &[
    "bluetooth@1.0",
    "thermal@2.0",
    "audio.service_64",
    "sensors@2.1",
];

const EXTRA_BIND_MOUNTS: &[BindMountSpec] = &[
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_vendor_vintf_manifest.xml",
        "/vendor/etc/vintf/manifest.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_audio_policy_configuration.xml",
        "/vendor/etc/audio_policy_configuration.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_resourcemanager_bengal_qrd.xml",
        "/vendor/etc/resourcemanager_bengal_qrd.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_usecaseKvManager.xml",
        "/vendor/etc/usecaseKvManager.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_usb_audio_policy_configuration.xml",
        "/vendor/etc/usb_audio_policy_configuration.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_targetsysnodesconfigs.xml",
        "/vendor/etc/perf/targetsysnodesconfigs.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_WCNSS_qcom_cfg.ini",
        "/vendor/etc/wifi/WCNSS_qcom_cfg.ini",
    ),
];

const EXTRA_RUNTIME_TUNING: &[(&str, &str)] = &[
    ("dalvik.vm.heapstartsize", "8m"),
    ("dalvik.vm.heapgrowthlimit", "192m"),
    ("dalvik.vm.heaptargetutilization", "0.6"),
    ("dalvik.vm.heapmaxfree", "16m"),
];

/// Validation profile for the bengal (bengal_515, eMMC, USB DualSense, HIDL HALs) platform.
pub const PROFILE: DeviceProfile = DeviceProfile {
    platform: Platform::Bengal,
    // Attrs: lightbar, mic_muted, qmaster_fg, screen_on, sleep.
    qhen_sysfs_attr_count: 5,
    extra_readonly_sysfs_attrs: &[],
    extra_boot_probe_cmd: "",
    is_external_usb_host_active: None,
    forbidden_display_id_tokens: &[],
    extra_bind_mounts: EXTRA_BIND_MOUNTS,
    vendor_vintf_manifest: "/vendor/etc/vintf/manifest.xml",
    stripped_vintf_regex: "wfdhdcp|wifidisplaysession|camera\\.provider|postproc|nqnfc|android\\.hardware\\.nfc|secure_element|tetheroffload|dsi\\.ant|dpm\\.api|dpmservice|imscmservice|uceservice|data\\.factory|esepowermanager|cacert|data\\.connection|data\\.iwlan|data\\.latency|embmssl|hardware\\.fm|qccvndhal|radio\\.lpa|radio\\.uim|sensorscalibrate|soter|trustedui|tui_comm|ims\\.callinfo|ims\\.factory|imsrtpservice",
    extra_masked_vintf_fragments: EXTRA_MASKED_VINTF_FRAGMENTS,
    extra_absent_aidl_hals: &[],
    gatekeeper_hal: GatekeeperHal::Hidl,
    extra_critical_crash_procs: EXTRA_CRITICAL_CRASH_PROCS,
    extra_avc_regex: "",
    extra_mounton_types: &[],
    ssusb_device: "4e00000.ssusb",
    wcnss_cfg_path: "/vendor/etc/wifi/WCNSS_qcom_cfg.ini",
    display: DisplayProfile {
        extra_props: &[],
        extra_info_tokens: &[],
        panel_check_title: SHARED_DISPLAY_PANEL_CHECK_TITLE,
        collect_unrooted_probe: None,
        extra_checks: None,
    },
    dualsense: DualSenseProfile {
        bus_hex: "0003",
        hid_bus_upper: "0003",
        bus_label: "USB",
        behind_usb_hub: true,
        idc_internal_pids: &["0ce6", "0e45"],
        kl_idc_check_title: "DualSense 054c:0ce6/0df2/0e45 .kl (no flat/CONFIG gate, KEY_MUTE) & .idc (device.internal=1 on 0ce6/0e45, omitted on 0df2)",
        extra_checks: None,
        imu_check_title: "DualSense IMU live events, 1g gravity norm & no sensor wakelock",
        extra_imu_probe_cmd: "",
        eval_imu_extra: None,
    },
    check_audio_stack: checks::check_hidl_audio_stack,
    audio_hal_service: "vendor.audio-hal",
    bluetooth: BluetoothProfile {
        stack_title: "Bluetooth HIDL HCI/audio HALs, SELinux domain, profile props & software A2DP",
        stack_probe_cmd: checks::HIDL_BT_STACK_PROBE_CMD,
        eval_stack_mode: checks::eval_hidl_bt_stack_mode,
        hal_service: "vendor.bluetooth-1-0-qti",
        uart_meta: "660|bluetooth:net_bt",
        fdsan_proc_regex: "bluetooth",
        extra_log_error: None,
        // Mounted from the bluetooth vfat partition with fmask=337 (0440).
        // Comanche 1.3 (SoC 0x40075130, ROM 0x0103) loads cmbtfw13.tlv and cmnv13s.bin.
        firmware_file_mode: "440",
        patch_file: "/vendor/bt_firmware/image/cmbtfw13.tlv",
        nvm_file: "/vendor/bt_firmware/image/cmnv13s.bin",
        patch_log_regex: r"File open /vendor/bt_firmware/image/cmbtfw13\.tlv succeeded",
        nvm_log_regex: r"File open /vendor/bt_firmware/image/cmnv13s\.bin succeeded",
        chip_label: "WCN3990",
    },
    expected_qhen_workers: &["QHenPowerThread", "QHenPsLinkThrea"],
    power_profile: PowerProfileSpec {
        battery_capacity_mah: 4464,
        cluster0_max_khz: 1_900_800,
        cluster1_max_khz: 2_400_000,
        summary_label: "bengal power_profile.xml active (4464 mAh, 1.90/2.40 GHz, fuel gauge online)",
    },
    runtime_tuning: RuntimeTuningProfile {
        extra_kv: EXTRA_RUNTIME_TUNING,
        extra_probe_cmd: "",
        summary_label: "Runtime tuning (4 GiB Dalvik heap, dex2oat, LMKD, persist replays, cgroups, VM)",
    },
    check_perf_overrides: checks::check_perf_overrides,
    extra_stopped_services: EXTRA_STOPPED_SERVICES,
    thermal: ThermalProfile {
        hal_service: "android.thermal-hal",
        hal_label: "ThermalHAL 2.0",
        hal_connection_token: "ThermalHAL 2.0 ",
        zones_title: "Kernel thermal zones active (pm7250b-vbat-lvl0 -> vbat; xo-therm/pa-therm0/emmc-ufs-therm -> quiet-therm-usr)",
        hal_title: "ThermalHAL 2.0 (SKIN valid, BCL_VOLTAGE active, headroom)",
        quiet_zone: "quiet-therm-usr",
        quiet_proxied_zones: &["xo-therm", "pa-therm0", "emmc-ufs-therm"],
        vbat_proxy: Some(("vbat", "pm7250b-vbat-lvl0")),
        skin_tracking_zone: None,
        require_full_aidl_sensors: false,
        require_bcl_voltage: true,
    },
};
