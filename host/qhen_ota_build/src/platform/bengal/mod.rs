//! DeviceProfile for PlayStation Portal (bengal_515, eMMC, Linux 5.15, Android 13 vendor, VINTF
//! target-level 7, HIDL audio and Bluetooth).

pub mod config;
pub mod text_patches;

use qhen_patch::RecoveryUsbMode;
use qhen_sys::Platform;

use crate::firmware::FwPartition;
use crate::gsi::config::{
    AID_ROOT, EMBEDDED_FW_OVERLAY_BENGAL, EMBEDDED_QHEN_KMOD_BENGAL, VENDOR_CFG_CTX,
};

pub use self::config::*;
use self::text_patches::{
    patch_audio_policy_configuration_gaming_xml, patch_bengal_display_boot_sh,
    patch_bengal_perfboostsconfig_xml, patch_bengal_targetsysnodesconfigs_xml,
    patch_resourcemanager_bengal_qrd_xml, patch_usecase_kv_manager_xml,
};

use super::{
    BluetoothStrategy, DeviceProfile, MountPhase, PERF_CONFIG_OVERRIDE, PatchFn,
    VendorOverrideSpec, display_boot_sh_override, perf_boosts_override, usb_audio_policy_override,
    wcnss_cfg_override,
};

const BENGAL_VENDOR_OVERRIDES: &[VendorOverrideSpec] = &[
    // Drop absent FM Tuner, Earpiece, BT SCO, and USB Headset ports/routes from primary, clamp
    // primary input and record_24 to one open/active stream, and replace primary BT A2DP offload
    // sinks with the software A2DP bluetooth HAL module. Kept as raw bytes to preserve ISO-8859-1.
    VendorOverrideSpec {
        partition: FwPartition::Vendor,
        src_rel_path: "etc/audio/audio_policy_configuration_gaming.xml",
        staged_path: PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH,
        target_path: TARGET_BENGAL_AUDIO_POLICY_CONFIG_PATH,
        phase: MountPhase::PostFs,
        mode: 0o644,
        gid: AID_ROOT,
        selinux_ctx: VENDOR_CFG_CTX,
        patch: PatchFn::Bytes(patch_audio_policy_configuration_gaming_xml),
    },
    // Configure PAL for single-mic capture (handset-mic and Fluence SMECNS for VoIP TX) and
    // decouple speaker protection from mic inputs by dropping PAL_DEVICE_OUT_SPEAKER from
    // ec_rx_device. Kept as raw bytes to preserve ISO-8859-1.
    VendorOverrideSpec {
        partition: FwPartition::Vendor,
        src_rel_path: "etc/resourcemanager_bengal_qrd.xml",
        staged_path: PATCHED_BENGAL_RESOURCE_MANAGER_PATH,
        target_path: TARGET_BENGAL_RESOURCE_MANAGER_PATH,
        phase: MountPhase::PostFs,
        mode: 0o644,
        gid: AID_ROOT,
        selinux_ctx: VENDOR_CFG_CTX,
        patch: PatchFn::Bytes(patch_resourcemanager_bengal_qrd_xml),
    },
    // Route VoIP TX and voice recognition through the single-mic PCM record graph and Fluence
    // SMECNS (remapping speaker-mic to handset-mic) to match resourcemanager_bengal_qrd.xml.
    // Kept as raw bytes to preserve ISO-8859-1.
    VendorOverrideSpec {
        partition: FwPartition::Vendor,
        src_rel_path: "etc/usecaseKvManager.xml",
        staged_path: PATCHED_BENGAL_USECASE_KV_MANAGER_PATH,
        target_path: TARGET_BENGAL_USECASE_KV_MANAGER_PATH,
        phase: MountPhase::PostFs,
        mode: 0o644,
        gid: AID_ROOT,
        selinux_ctx: VENDOR_CFG_CTX,
        patch: PatchFn::Bytes(patch_usecase_kv_manager_xml),
    },
    // Expose USB Headset Out/In with AUDIO_OUTPUT_FLAG_FAST on the USB audio module.
    usb_audio_policy_override(TARGET_BENGAL_USB_AUDIO_POLICY_CONFIG_PATH),
    PERF_CONFIG_OVERRIDE,
    // Fix the Node="no" typo on SysNode Idx="0x6" in targetsysnodesconfigs.xml to Supported="no".
    VendorOverrideSpec::vendor_cfg_utf8(
        "etc/perf/targetsysnodesconfigs.xml",
        PATCHED_BENGAL_PERF_SYSNODES_CONFIG_PATH,
        TARGET_BENGAL_PERF_SYSNODES_CONFIG_PATH,
        patch_bengal_targetsysnodesconfigs_xml,
    ),
    // Uncap big and little CPU max frequencies (0xFFF) in bengal's animation boost (0x00001083).
    perf_boosts_override(patch_bengal_perfboostsconfig_xml),
    // Disable IPA offload and WLAN firmware logging because there is no modem/IPA data path
    // (vendor.ipacm stopped) and no firmware-log consumer (vendor.cnss_diag stopped).
    wcnss_cfg_override(
        "etc/wifi/WCNSS_qcom_cfg.ini",
        TARGET_BENGAL_WCNSS_QCOM_CFG_PATH,
    ),
    // Keep vendor.display.enable_rounded_corner=0 for the rectangular LCD panel before
    // qti_display_boot runs in post-fs-data instead of resetting it after a transient 1.
    display_boot_sh_override(patch_bengal_display_boot_sh),
];

/// Declarative profile for bengal_515.
pub const PROFILE: DeviceProfile = DeviceProfile {
    platform: Platform::Bengal,
    recovery_usb_mode: RecoveryUsbMode::HubOnly,
    bluetooth: BluetoothStrategy::StockHidl {
        system_vintf_fragment: BLUETOOTH_HIDL_VINTF_HALS_XML,
    },
    vendor_vintf_manifest_rel: "etc/vintf/manifest.xml",
    vendor_vintf_manifest_target: TARGET_BENGAL_VENDOR_VINTF_MANIFEST_PATH,
    // Drop inline vendor HIDL HALs for absent hardware (camera, NFC, eSE/SIM secure element,
    // ANT+, FM, sensor calibration) and stopped daemons (modem/radio/IMS/data, DPM, IPA tether
    // offload, QCC telemetry, Soter, TrustedUI) in addition to the shared dropped HALs.
    extra_dropped_vendor_vintf_hals: &[
        "android.hardware.camera.provider",
        "android.hardware.nfc",
        "android.hardware.secure_element",
        "android.hardware.tetheroffload.config",
        "android.hardware.tetheroffload.control",
        "com.dsi.ant",
        "com.qualcomm.qti.dpm.api",
        "com.qualcomm.qti.imscmservice",
        "com.qualcomm.qti.uceservice",
        "vendor.nxp.hardware.nfc",
        "vendor.qti.data.factory",
        "vendor.qti.esepowermanager",
        "vendor.qti.hardware.cacert",
        "vendor.qti.hardware.camera.postproc",
        "vendor.qti.hardware.data.connection",
        "vendor.qti.hardware.data.iwlan",
        "vendor.qti.hardware.data.latency",
        "vendor.qti.hardware.dpmservice",
        "vendor.qti.hardware.embmssl",
        "vendor.qti.hardware.fm",
        "vendor.qti.hardware.qccvndhal",
        "vendor.qti.hardware.radio.lpa",
        "vendor.qti.hardware.radio.uim",
        "vendor.qti.hardware.radio.uim_remote_client",
        "vendor.qti.hardware.radio.uim_remote_server",
        "vendor.qti.hardware.sensorscalibrate",
        "vendor.qti.hardware.soter",
        "vendor.qti.hardware.trustedui",
        "vendor.qti.hardware.tui_comm",
        "vendor.qti.ims.callinfo",
        "vendor.qti.ims.factory",
        "vendor.qti.imsrtpservice",
    ],
    // Mask VINTF fragments for absent fingerprint and unused SSC sensor HALs.
    extra_masked_vendor_vintf_fragments: &[
        "android.hardware.sensors@2.1-multihal.xml",
        "qfp-daemon.xml",
    ],
    extra_qmaster_stripped_components: &[],
    system_text_patches: &[],
    // Stop vendor daemons for absent hardware and unused services (modem DPM/QMI, NFC,
    // fingerprint, eSE/secure element, SSC/SLPI sensors, sensor calibration, Soter, TrustedUI,
    // QCC telemetry, and location).
    extra_stopped_boot_services: &[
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
    ],
    vendor_overrides: BENGAL_VENDOR_OVERRIDES,
    extra_build_props: &[
        // Activate the gaming audio mode on the primary audio module.
        ("vendor.audio.gaming.enabled", "true"),
        // AOSP frameworks/native/build/phone-xhdpi-4096-dalvik-heap.mk values for 4 GiB devices.
        // Written to /system/product/etc/build.prop, which loads after /vendor/build.prop.
        ("dalvik.vm.heapstartsize", "8m"),
        ("dalvik.vm.heapgrowthlimit", "192m"),
        ("dalvik.vm.heaptargetutilization", "0.6"),
        ("dalvik.vm.heapmaxfree", "16m"),
    ],
    extra_persistent_prop_overrides: &[],
    extra_vendor_post_boot_writes: &[],
    wake_hub_on_post_fs_data: true,
    // USB port 1-1 is always the dedicated internal hub on bengal.
    internal_hub_vid_pid: None,
    external_host_flag_path: "",
    // Built-in DualSense (0ce6/0e45) attaches over BUS_USB so EventHub needs device.internal = 1;
    // DualSense Edge (0df2) is always external.
    internal_dualsense_product_ids: &["0ce6", "0e45"],
    extra_sepolicy_cil: "",
    embedded_kmod: EMBEDDED_QHEN_KMOD_BENGAL,
    embedded_fw_overlay: EMBEDDED_FW_OVERLAY_BENGAL,
    // Omit embedded product and system_ext partitions because the GSI embeds both and drops them
    // from vbmeta_system.
    ab_ota_partitions: "system,vbmeta_system",
};

pub use PROFILE as BENGAL;
