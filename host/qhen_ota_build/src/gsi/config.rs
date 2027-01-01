//! Shared GSI source definition, staged paths, pruning lists, property overrides, embedded
//! assets, and helper renderers for DualSense IDC and qhen.sh.

use anyhow::{Result, bail};
pub use qhen_ext4::{EXT4_MAGIC_OFFSET, EXT4_SUPER_MAGIC};

use crate::platform::{BluetoothStrategy, DeviceProfile};

include!(concat!(env!("OUT_DIR"), "/embedded_assets.rs"));

/// Android sparse image header magic (sparse_header_t.magic, little-endian).
pub const SPARSE_HEADER_MAGIC: u32 = 0xED26_FF3A;

/// Required Android major release for both the GSI image and stock firmware inputs.
pub const SUPPORTED_GSI_ANDROID_RELEASE: &str = "15";

/// Fallback AVB0 release string used only when an input vbmeta header carries an empty string.
pub const DEFAULT_AVB_RELEASE_STRING: &str = "avbtool 1.3.0";

/// Compacted raw ext4 size target (2816 MiB / 2.75 GiB), leaving headroom for the AVB Merkle
/// hashtree and FEC (~2%) inside the super partition.
pub const MAX_SAFE_EXT4_BYTES: u64 = 2816 * 1024 * 1024;

/// Volume label written to the finalized GSI ext4 superblock.
pub const EXT4_VOLUME_LABEL: &str = "QHEN";

/// Common Android UID/GID values used when staging files into ext4.
pub const AID_ROOT: u32 = 0;
pub const AID_SHELL: u32 = 2000;

/// NUL-terminated SELinux file contexts written to staged ext4 inodes.
pub const SYSTEM_FILE_CTX: &[u8] = b"u:object_r:system_file:s0\0";
pub const SYSTEM_LIB_CTX: &[u8] = b"u:object_r:system_lib_file:s0\0";
pub const ROOTFS_CTX: &[u8] = b"u:object_r:rootfs:s0\0";
pub const SEPOLICY_CTX: &[u8] = b"u:object_r:sepolicy_file:s0\0";
pub const PROPERTY_CONTEXTS_CTX: &[u8] = b"u:object_r:property_contexts_file:s0\0";
pub const SERVICE_CONTEXTS_CTX: &[u8] = b"u:object_r:service_contexts_file:s0\0";
pub const MAC_PERMS_CTX: &[u8] = b"u:object_r:mac_perms_file:s0\0";
pub const VENDOR_CFG_CTX: &[u8] = b"u:object_r:vendor_configs_file:s0\0";
pub const VENDOR_APP_CTX: &[u8] = b"u:object_r:vendor_app_file:s0\0";
pub const VENDOR_FILE_CTX: &[u8] = b"u:object_r:vendor_file:s0\0";
pub const WIDEVINE_EXEC_CTX: &[u8] = b"u:object_r:vendor_hal_drm_widevine_exec:s0\0";
pub const QTI_DISPLAY_BOOT_EXEC_CTX: &[u8] = b"u:object_r:qti_display_boot_exec:s0\0";

/// Marker line anchoring idempotent replacement of the appended plat_sepolicy.cil section.
pub const QHEN_SEPOLICY_MARKER: &str = "; QHEN_SEPOLICY_MARKER";

/// Minimal SELinux rules appended to /system/etc/selinux/plat_sepolicy.cil.
pub const QHEN_SEPOLICY_CIL: &str = include_str!("../../data/qhen_sepolicy.cil");

/// Marker line anchoring idempotent replacement of the appended plat_property_contexts section.
pub const QHEN_PROPERTY_CONTEXTS_MARKER: &str = "# QHEN_PROPERTY_CONTEXTS";

/// Property context labels appended to /system/etc/selinux/plat_property_contexts.
pub const QHEN_PROPERTY_CONTEXTS: &str = include_str!("../../data/qhen_property_contexts");

/// Marker line anchoring idempotent replacement of the appended plat_service_contexts section.
pub const QHEN_SERVICE_CONTEXTS_MARKER: &str = "# QHEN_SERVICE_CONTEXTS";

/// Service context labels appended to /system/etc/selinux/plat_service_contexts.
pub const QHEN_SERVICE_CONTEXTS: &str = include_str!("../../data/qhen_service_contexts");

/// Sony SST / PSColorEmoji font family snippet appended to /system/etc/fonts.xml.
pub const SONY_FONTS_SNIPPET_XML: &str = include_str!("../../data/sony_fonts_snippet.xml");

/// Package name granted seinfo=platform in plat_mac_permissions.xml for its embedded APK cert so
/// com.qhen (signed with the embedded testkey rather than the GSI platform key) runs in
/// platform_app and can use qhen_ctrl_prop, /sys/kernel/qhen, and /proc/asound.
pub const QHEN_APP_PACKAGE: &str = "com.qhen";

/// On-device destination for the embedded Q-HEN helper app.
pub const QHEN_APK_PATH: &str = "/system/priv-app/QHen/QHen.apk";

/// Stock PS Link adapter firmware directory staged inside the GSI system image so QHen.apk
/// can update the internal PlayStation Link adapter via /system_ext/priv-app/ota_package/psw.
pub const STAGED_PSW_FIRMWARE_DIR: &str = "/system/system_ext/priv-app/ota_package/psw";
pub const STAGED_PSW_FIRMWARE_INFO_PATH: &str =
    "/system/system_ext/priv-app/ota_package/psw/firmware_info.json";
pub const STAGED_PSW_ADAPTER_BIN_PATH: &str =
    "/system/system_ext/priv-app/ota_package/psw/psw_adapter.cfs.bin";
pub const STAGED_PSW_ADAPTER_AUTH_PATH: &str =
    "/system/system_ext/priv-app/ota_package/psw/psw_adapter.cfs.auth.der";

/// Stock /system/lib64 shared libraries bundled into GSI so qhen_pup_decrypt can talk to
/// vendor.sie.hardware.sectrace@2.0-service directly from GSI.
pub const STOCK_SECTRACE_SYSTEM_LIBS: &[&str] = &[
    "lib64/libSecSrvWrapper.so",
    "lib64/vendor.sie.hardware.sectrace@2.0.so",
];

/// On-device destination for the per-platform QHenFrameworksOverlay APK.
pub const QHEN_FW_OVERLAY_NAME: &str = "QHenFrameworksOverlay.apk";

/// On-device destination for the Q-HEN kernel module loaded during post-fs. Stored under
/// /system/etc rather than /system/lib/modules so the /system/lib/modules ->
/// /system_dlkm/lib/modules symlink holding GKI modules stays intact.
pub const QHEN_KMOD_PATH: &str = "/system/etc/qhen.ko";

/// Runtime helper template invoked by qhen.rc for USB hub power/standby transitions, sysfs
/// tuning, charge-limit permissions, and post-boot dexopt.
pub const QHEN_SH: &str = include_str!("../../data/qhen.sh");

/// On-device path for the Q-HEN runtime helper script.
pub const QHEN_SH_PATH: &str = "/system/etc/qhen.sh";

/// Privileged-permission allowlist for com.qhen, required because
/// ro.control_privapp_permissions=enforce rejects un-allowlisted privileged permissions.
pub const PRIVAPP_PERMISSIONS_QHEN_XML: &str =
    include_str!("../../data/privapp-permissions-qhen.xml");

/// On-device path for the com.qhen privileged-permission allowlist.
pub const PRIVAPP_PERMISSIONS_QHEN_PATH: &str =
    "/system/etc/permissions/privapp-permissions-qhen.xml";

/// Empty device VINTF manifest bind-mounted over unused vendor HAL fragment manifests so
/// servicemanager does not advertise HALs for absent hardware or stopped daemons while leaving
/// /vendor unmodified.
pub const QHEN_EMPTY_VINTF_MANIFEST_XML: &str =
    include_str!("../../data/qhen_empty_vintf_manifest.xml");

/// Sysconfig drop-in granting com.qhen hidden-API access (SystemProperties,
/// UsbManager.grantPermission, AudioManager routing/volume, and StatusBarManager icons).
pub const QHEN_SYSCONFIG_XML: &str = include_str!("../../data/qhen_sysconfig.xml");

/// Feature-declaration XML advertising hardware capabilities present on PlayStation Portal that
/// stock vendor/GSI permissions omit (Bluetooth Low Energy alongside vendor's
/// android.hardware.bluetooth, USB Ethernet, and built-in gamepad).
pub const QHEN_FEATURES_XML: &str = include_str!("../../data/qhen_features.xml");

/// Feature-exclusion XML hiding hardware capabilities absent on PlayStation Portal so leftover
/// GSI or QRD vendor declarations are not exposed to PackageManager, Settings, or apps.
pub const QHEN_UNAVAILABLE_FEATURES_XML: &str =
    include_str!("../../data/qhen_unavailable_features.xml");

/// DisplayWindowSettingsProvider base config locking the built-in portrait LCD panel to
/// landscape (Surface.ROTATION_90, fixedToUserRotation=2) while leaving external displays stock.
pub const DISPLAY_SETTINGS_XML: &str = include_str!("../../data/display_settings.xml");

/// Init script for the optional user-supplied Widevine L3 DRM HAL (--widevine).
pub const QHEN_WIDEVINE_RC: &str = include_str!("../../data/qhen_widevine.rc");
pub const QHEN_WIDEVINE_RC_PATH: &str = "/system/etc/init/qhen_widevine.rc";
/// Staged Widevine service, bind-mounted over WIDEVINE_MOUNT_TARGETS[0].
pub const QHEN_WIDEVINE_SERVICE_PATH: &str = "/system/etc/qhen_widevine_service";
/// Empty file masking WIDEVINE_MOUNT_TARGETS[1] so the CDM stays in L3.
pub const QHEN_WIDEVINE_NO_L1_PATH: &str = "/system/etc/qhen_widevine_no_l1.so";
/// Stock vendor files (relative to /vendor) that qhen_widevine.rc bind-mounts over.
pub const WIDEVINE_MOUNT_TARGETS: &[&str] = &["bin/TrustedUISampleTest", "lib64/liboemcrypto.so"];

/// On-device path for the empty VINTF manifest fragment used by early-init bind-mounts.
pub const EMPTY_VINTF_MANIFEST_PATH: &str = "/system/etc/qhen_empty_vintf_manifest.xml";

/// On-device path for the filtered vendor VINTF manifest bind-mounted in early-init.
pub const PATCHED_VENDOR_VINTF_MANIFEST_PATH: &str = "/system/etc/qhen_vendor_vintf_manifest.xml";

/// On-device path for the HIDL Bluetooth HAL framework VINTF manifest fragment (used by
/// BluetoothStrategy::StockHidl and removed as stale when re-patching for other strategies).
pub const SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH: &str =
    "/system/etc/vintf/manifest/qhen_bluetooth.xml";

/// On-device path for the patched Qualcomm perfconfigstore.xml with vendor.debug.enable.memperfd
/// disabled so the perf HAL stops polling the missing vendor.qti.qhcp.IQHDC/default service.
pub const PATCHED_PERF_CONFIG_PATH: &str = "/system/etc/qhen_perfconfigstore.xml";

/// Target vendor perfconfigstore.xml overridden with PATCHED_PERF_CONFIG_PATH.
pub const TARGET_PERF_CONFIG_PATH: &str = "/vendor/etc/perf/perfconfigstore.xml";

/// On-device path for the patched vendor targetresourceconfigs.xml.
pub const PATCHED_PERF_RESOURCE_CONFIG_PATH: &str = "/system/etc/qhen_targetresourceconfigs.xml";

/// On-device path for the patched vendor perfboostsconfig.xml.
pub const PATCHED_PERF_BOOSTS_CONFIG_PATH: &str = "/system/etc/qhen_perfboostsconfig.xml";

/// Target vendor perfboostsconfig.xml overridden with PATCHED_PERF_BOOSTS_CONFIG_PATH.
pub const TARGET_PERF_BOOSTS_CONFIG_PATH: &str = "/vendor/etc/perf/perfboostsconfig.xml";

/// On-device path for the patched USB audio policy configuration restoring
/// AUDIO_OUTPUT_FLAG_FAST on usb_device output.
pub const PATCHED_USB_AUDIO_POLICY_CONFIG_PATH: &str =
    "/system/etc/qhen_usb_audio_policy_configuration.xml";

/// On-device path for the patched WCNSS_qcom_cfg.ini (gIPAConfig=0, gEnablefwlog=0) so the WLAN
/// driver skips IPA offload (no modem/IPA, vendor.ipacm stopped) and stops emitting firmware logs
/// while vendor.cnss_diag is stopped.
pub const PATCHED_WCNSS_QCOM_CFG_PATH: &str = "/system/etc/qhen_WCNSS_qcom_cfg.ini";

/// On-device path for the patched init.qti.display_boot.sh bind-mounted in post-fs before
/// qti_display_boot runs in post-fs-data, clearing unsupported panel display properties without a
/// transient 1 -> 0 property race.
pub const PATCHED_DISPLAY_BOOT_SH_PATH: &str = "/system/etc/qhen_init.qti.display_boot.sh";

/// Target vendor init.qti.display_boot.sh overridden with PATCHED_DISPLAY_BOOT_SH_PATH.
pub const TARGET_DISPLAY_BOOT_SH_PATH: &str = "/vendor/bin/init.qti.display_boot.sh";

/// System VINTF manifest path.
pub const SYSTEM_VINTF_MANIFEST_PATH: &str = "/system/etc/vintf/manifest.xml";

/// Empty directory (labeled vendor_app_file to match /vendor/app) bind-mounted over unused vendor
/// APKs so PackageManager skips them without modifying /vendor.
pub const EMPTY_VENDOR_APP_DIR: &str = "/system/etc/qhen_empty_app";

/// Mount points (/oem, /product, /system_ext) excluded by first-stage init so empty or unused
/// partitions do not mask the GSI's embedded /system/product and /system/system_ext symlinks.
/// Kept comment-free in data/skip_mount.cfg because Android init reads it as raw mountpoint lines.
pub const SKIP_MOUNT_CFG: &str = include_str!("../../data/skip_mount.cfg");

/// Shared static resource overlay APKs expected to be embedded by the host Makefile.
pub const EXPECTED_SHARED_OVERLAY_APKS: &[&str] = &[
    "QHenSettingsProviderOverlay.apk",
    "QHenSystemUIOverlay.apk",
    "QHenWifiOverlay.apk",
];

/// Base DualSense keylayout read from the GSI and normalized for each supported product ID.
pub const DUALSENSE_KEYLAYOUT_FILENAME: &str = "Vendor_054c_Product_0ce6.kl";

/// Base DualSense IDC combining AOSP touchpad gesture tuning with IMU reporting bounds without
/// forcing device.internal (used for external controllers and controllers classified by EventHub).
pub const DUALSENSE_IDC: &str = include_str!("../../data/dualsense.idc");

/// DualSense IDC marking a BUS_USB built-in controller as internal while keeping touchpad gesture
/// tuning and IMU reporting bounds.
pub const DUALSENSE_INTERNAL_IDC: &str = concat!(
    include_str!("../../data/dualsense.idc"),
    "\ndevice.internal = 1\n"
);

/// Returns the DualSense IDC text for an internal (BUS_USB) or non-forced controller.
pub const fn dualsense_idc_text(internal: bool) -> &'static str {
    if internal {
        DUALSENSE_INTERNAL_IDC
    } else {
        DUALSENSE_IDC
    }
}

/// Exact plat_property_contexts keys commented out so vendor_property_contexts takes precedence,
/// letting stock's vendor_psn_prop label apply instead of exported_default_prop.
pub const COMMENTED_PLAT_PROPERTY_KEYS: &[&str] = &["ro.boot.hardware.revision"];

/// Vendor VINTF manifest HALs dropped across all platforms for stopped Wi-Fi Display services
/// so clients do not stall waiting on still-declared HALs.
pub const SHARED_DROPPED_VENDOR_VINTF_HALS: &[&str] = &[
    "vendor.qti.hardware.wifidisplaysession_aidl",
    "vendor.qti.hardware.wifidisplaysession",
];

/// Vendor VINTF manifest fragments for disabled or absent hardware (GNSS, modem/radio/IMS/data,
/// diag, QTI vibrator).
pub const SHARED_MASKED_VENDOR_VINTF_MANIFESTS: &[&str] = &[
    "android.hardware.gnss-aidl-service-qti.xml",
    "vendor.qti.gnss-service.xml",
    "android.hardware.radio.config.xml",
    "android.hardware.radio.data.xml",
    "android.hardware.radio.messaging.xml",
    "android.hardware.radio.modem.xml",
    "android.hardware.radio.network.xml",
    "android.hardware.radio.sim.xml",
    "android.hardware.radio.voice.xml",
    "dataconnection-saidl.xml",
    "deviceinfo-saidl.xml",
    "qcrilhook-saidl.xml",
    "qms-saidl.xml",
    "qtiradio-saidl.xml",
    "vendor.qti.diag.hal.service.xml",
    "vendor.qti.hardware.radio.am.xml",
    "vendor.qti.hardware.radio.ims.xml",
    "vendor.qti.hardware.radio.qtiradioconfig.xml",
    "vendor.qti.hardware.vibrator.service.xml",
];

/// Unused modem and QCC telemetry vendor app directories masked with an empty vendor_app_file
/// directory.
pub const MASKED_VENDOR_APPS: &[&str] = &["CneApp", "IWlanService", "QCC-TR-UI"];

/// Vendor/system services kept stopped during boot for absent hardware and unused diagnostics.
pub const SHARED_STOPPED_BOOT_SERVICES: &[&str] = &[
    // Keep the serial console off under ro.debuggable=1 to suppress SystemUI's console warning.
    "console",
    // /vendor/bin/init.qcom.class_core.sh only runs start console when ro.debuggable=1; all other
    // branches target legacy MSM platforms.
    "qcom-c_core-sh",
    // WLAN firmware diagnostic logger (paired with gEnablefwlog=0).
    "vendor.cnss_diag",
    // GNSS/location daemons (no GPS hardware).
    "gnss_service",
    "loc_launcher",
    "mlid",
    // Modem, QMI, IMS, DPM, and IPA data-path daemons (Wi-Fi-only; no cellular modem or IPA).
    "ssgqmigd",
    "vendor.cnd",
    "vendor.dpmd",
    "vendor.imsdaemon",
    "vendor.ims_rtp_daemon",
    "vendor.ipacm",
    "vendor.ipacm-diag",
    "vendor.qmipriod",
    "vendor.qms",
    "vendor.shsusrd",
    // QCC telemetry vendor daemon.
    "vendor.qcc-vendor",
    // QTI PMIC vibrator HAL (no PMIC LRA; haptics are driven by DualSense/audio).
    "vendor.qti.vibrator",
    // Unused SSC/SLPI sensor daemons (DualSense IMU uses evdev/InputDevice or ODM sub-HAL).
    "vendor.sensors",
    "vendor.sensors.qti",
];

/// Services stopped only when the main vendor VINTF manifest is also masked without their HAL
/// entries (wfdhdcp and wifidisplaysession), avoiding stalls waiting on still-declared HALs.
/// QTI Wi-Fi Display lacks its stock system_ext stack on GSI.
pub const STOPPED_MANIFEST_SERVICES: &[&str] = &[
    "wfdhdcphalservice",
    "wifidisplayhalservice",
    "wfdvndservice",
];

/// Metadata describing a downloadable official GSI archive.
#[derive(Clone, Copy, Debug)]
pub struct GsiSource {
    pub name: &'static str,
    pub url: &'static str,
    pub filename: &'static str,
}

/// Default downloadable GSI archive used when --system-img is omitted.
pub const DEFAULT_GSI: GsiSource = GsiSource {
    name: "Official Google Android 15 GSI with GMS",
    url: "https://dl.google.com/developers/android/vic/images/gsi/\
          gsi_gms_arm64-exp-BP1A.250405.005.C1-13151952-48d6db2a.zip",
    filename: "gsi_gms_arm64-BP1A.250405.005.C1.zip",
};

/// GSI packages, companion permission XMLs, and init files pruned on PlayStation Portal:
/// absent-hardware components (telephony/SIM/IMS, NFC, secure element, camera), unused
/// phone/assistant packages (also reclaiming space toward MAX_SAFE_EXT4_BYTES), and AOSP Calendar.
pub const PRUNED_GSI_PATHS: &[&str] = &[
    "/system/app/CameraExtensionsProxy",
    "/system/app/CarrierDefaultApp",
    "/system/app/SecureElement",
    "/system/app/SimAppDialog",
    "/system/app/Stk",
    // Prevent init from starting cameraserver with no camera hardware (paired with
    // config.disable_cameraservice=true).
    "/system/etc/init/cameraserver.rc",
    "/system/priv-app/BlockedNumberProvider",
    "/system/priv-app/CallLogBackup",
    "/system/priv-app/CellBroadcastLegacyApp",
    "/system/priv-app/DeviceAsWebcam",
    "/system/priv-app/DeviceDiagnostics",
    "/system/priv-app/MmsService",
    "/system/priv-app/ONS",
    "/system/priv-app/TagGoogle",
    "/system/priv-app/TeleService",
    "/system/priv-app/TelephonyProvider",
    // AOSP Calendar in the Android 15 GSI crashes with NPE on NULL rrule/rdate columns in
    // Event.kt; keep CalendarProvider and GoogleCalendarSyncAdapter for other calendar apps.
    "/system/product/app/Calendar",
    "/system/product/app/Camera2",
    "/system/product/app/messaging",
    "/system/product/etc/permissions/com.android.contacts.xml",
    "/system/product/etc/permissions/com.android.dialer.xml",
    "/system/product/priv-app/AndroidAutoStubPrebuilt",
    "/system/product/priv-app/Contacts",
    "/system/product/priv-app/Dialer",
    "/system/product/priv-app/ImsServiceEntitlement",
    "/system/product/priv-app/Velvet",
    "/system/product/priv-app/WellbeingPrebuilt",
    "/system/system_ext/etc/permissions/com.android.carrierconfig.xml",
    "/system/system_ext/etc/permissions/com.android.emergency.xml",
    "/system/system_ext/priv-app/CarrierConfig",
    "/system/system_ext/priv-app/EmergencyInfo",
];

/// Optional standalone consumer apps pruned from GSI builds by default and preserved with --full.
/// AOSP Calendar stays in PRUNED_GSI_PATHS because it crashes with an NPE on the Android 15 GSI,
/// DocumentsUIGoogle provides the SAF file picker, and Chrome / Chrome-Stub provide Custom Tabs
/// and browser intents while sharing TrichromeLibrary with WebViewGoogle.
pub const SLIM_GSI_PRUNE_PATHS: &[&str] = &[
    "/system/product/app/DeskClock",
    "/system/product/app/Drive",
    "/system/product/app/Duo",
    "/system/product/app/Maps",
    "/system/product/app/Photos",
    "/system/product/app/PrebuiltGmail",
    "/system/product/app/Videos",
    "/system/product/app/YouTube",
    "/system/product/app/YouTubeMusicPrebuilt",
];

/// Returns the GSI paths to prune for a build: PRUNED_GSI_PATHS only when full is true, plus
/// SLIM_GSI_PRUNE_PATHS by default.
pub fn gsi_prune_paths(full: bool) -> Vec<&'static str> {
    let extra = if full { 0 } else { SLIM_GSI_PRUNE_PATHS.len() };
    let mut paths = Vec::with_capacity(PRUNED_GSI_PATHS.len() + extra);
    paths.extend_from_slice(PRUNED_GSI_PATHS);
    if !full {
        paths.extend_from_slice(SLIM_GSI_PRUNE_PATHS);
    }
    paths
}

/// Shared boot, ADB, display, audio, Bluetooth, ART, LMK, and OTA property overrides applied to
/// /system/build.prop and /system/product/etc/build.prop. Because /system/product/etc/build.prop
/// is loaded last by init's PropertyLoadBootDefaults, it overrides /system_ext and
/// /vendor/build.prop, including ro.* keys.
pub const BUILD_PROP_OVERRIDES: &[(&str, &str)] = &[
    // Enable opt-in adb root and debugging on the user GSI while keeping ro.secure/ro.adb.secure.
    ("ro.debuggable", "1"),
    // Keep JDWP disabled despite ro.debuggable=1 so ART does not load the debugger agent in every
    // app process.
    ("persist.debug.dalvik.vm.jdwp.enabled", "0"),
    // Default USB gadget configuration to ADB and clear system/vendor ADB-disable gates.
    ("persist.sys.usb.config", "adb"),
    ("persist.vendor.usb.config", "adb"),
    ("sys.usb.adb.disabled", "0"),
    ("vendor.sys.usb.adb.disabled", "0"),
    // Disable the unsupported OEM unlocking toggle in Developer Options.
    ("ro.oem_unlock_supported", "0"),
    // Enforce priv-app permission allowlists (paired with privapp-permissions-qhen.xml).
    ("ro.control_privapp_permissions", "enforce"),
    // Set PlayStation Portal as Build.MODEL and default Settings.Global.DEVICE_NAME.
    ("ro.product.model", "PlayStation Portal"),
    // Allow installing older or rebuilt full OTA packages across build timestamps.
    ("ro.ota.allow_downgrade", "1"),
    // Wi-Fi-only device with no modem or SIM; overrides leftover QRD roaming and DSDS defaults.
    ("ro.radio.noril", "yes"),
    ("ro.carrier", "wifi-only"),
    ("ro.com.android.dataroaming", "false"),
    ("persist.radio.multisim.config", "none"),
    // Disable camera service, USB webcam (UVC), and Qualcomm fingerprint for absent hardware.
    ("config.disable_cameraservice", "true"),
    ("ro.usb.uvc.enabled", "false"),
    ("persist.vendor.qfp", "false"),
    // Clear leftover QRD modem/data feature flags so vendor init does not trigger stopped daemons.
    ("persist.vendor.dpm.vndr.feature", "0"),
    ("persist.vendor.data.qmipriod_load", "0"),
    ("persist.vendor.data.shsusr_load", "0"),
    // Match the ~8-inch 1080x1920 (~277 PPI) native-portrait panel mounted in landscape: let
    // SetupWizard follow landscape rotation and rotate the boot animation to match display_settings.xml.
    ("ro.setupwizard.rotation_locked", "false"),
    ("ro.sf.lcd_density", "280"),
    ("ro.bootanim.set_orientation_logical_0", "ORIENTATION_90"),
    // Correct false QRD display declarations for the fixed 60 Hz, rectangular SDR LCD panel.
    ("ro.surface_flinger.has_HDR_display", "false"),
    ("persist.sys.sf.color_mode", "0"),
    ("vendor.display.enable_hdr10_gpu_target", "0"),
    ("vendor.display.enable_rounded_corner", "0"),
    ("vendor.display.enable_qsync_idle", "0"),
    (
        "ro.surface_flinger.use_content_detection_for_refresh_rate",
        "false",
    ),
    // Force software A2DP encoding to match the stripped primary-module offload A2DP sinks.
    ("persist.bluetooth.a2dp_offload.disabled", "true"),
    // Restore stock /product/etc/build.prop FastTrack multiplier to halve AudioFlinger's minimum
    // low-latency fast-track buffer size.
    ("af.fast_track_multiplier", "1"),
    // Bypass the safe-media-volume warning and cap (paired with QHenFrameworksOverlay).
    ("audio.safemedia.bypass", "true"),
    // Enable standard Bluetooth profiles on the GSI; disable HFP AG because neither platform
    // has a working BT SCO audio path (empty SCO mixer paths / absent bt_fm_slim).
    ("bluetooth.profile.a2dp.source.enabled", "true"),
    ("bluetooth.profile.avrcp.target.enabled", "true"),
    ("bluetooth.profile.hfp.ag.enabled", "false"),
    ("bluetooth.profile.hid.device.enabled", "true"),
    ("bluetooth.profile.hid.host.enabled", "true"),
    ("bluetooth.profile.opp.enabled", "true"),
    ("bluetooth.profile.pan.nap.enabled", "true"),
    ("bluetooth.profile.pan.panu.enabled", "true"),
    ("bluetooth.profile.bas.client.enabled", "true"),
    // Pin ART Service background compilation to the four LITTLE cores (0-3) so it stays off the
    // big cores while leaving foreground installs unrestricted.
    ("dalvik.vm.background-dex2oat-cpu-set", "0,1,2,3"),
    ("dalvik.vm.background-dex2oat-threads", "4"),
    // Shared Dalvik heap ceiling and minimum free target across 4 GiB and 6 GiB devices.
    ("dalvik.vm.heapsize", "512m"),
    ("dalvik.vm.heapminfree", "8m"),
    // Non-default AOSP lmkd overrides matching Qualcomm's perfconfigstore.xml tuning;
    // psi_complete_stall_ms stays at AOSP's 700 ms default to avoid premature foreground kills.
    ("ro.lmk.kill_heaviest_task", "true"),
    ("ro.lmk.thrashing_limit", "30"),
    ("ro.lmk.thrashing_limit_decay", "5"),
];

/// Shared persistent property overrides replayed on ro.persistent_properties.ready=true so stale
/// values stored in /data/property from earlier boots cannot override build.prop.
pub const SHARED_PERSISTENT_PROP_OVERRIDES: &[(&str, &str)] = &[
    ("persist.debug.dalvik.vm.jdwp.enabled", "0"),
    ("persist.sys.sf.color_mode", "0"),
    ("persist.radio.multisim.config", "none"),
    ("persist.vendor.qfp", "false"),
    ("persist.vendor.dpm.vndr.feature", "0"),
    ("persist.vendor.data.qmipriod_load", "0"),
    ("persist.vendor.data.shsusr_load", "0"),
    ("persist.bluetooth.a2dp_offload.disabled", "true"),
];

/// Post-boot CFS weight and restricted-cpuset tuning. Lowers background, system-background, and
/// dex2oat cpu.shares instead of raising foreground/top-app above 1024 so root-cgroup CFS workers
/// (including display composer helpers) keep parity; cgroup v1 isolates nice values within each
/// group, so lower shares are needed even for nice 10 workers. Confines restricted tasks to the
/// four LITTLE cores (0-3) to match the other background cpusets.
pub const SHARED_POST_BOOT_CGROUP_WRITES: &[(&str, &str)] = &[
    ("/dev/cpuctl/system-background/cpu.shares", "512"),
    ("/dev/cpuctl/dex2oat/cpu.shares", "256"),
    ("/dev/cpuctl/background/cpu.shares", "128"),
    ("/dev/cpuset/restricted/cpus", "0-3"),
];

/// Overrides applied exclusively to /system/build.prop so hardware-owned partitions determine
/// ro.product.device and siblings (matching stock).
pub const SYSTEM_ONLY_BUILD_PROP_OVERRIDES: &[(&str, &str)] = &[(
    "ro.product.property_source_order",
    "odm,vendor,product,system_ext,system",
)];

/// Normalizes CRLF (and any stray CR) line endings to LF so embedded Android text assets stay
/// valid even when compiled from a Windows checkout with `core.autocrlf=true`.
pub fn normalize_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "")
}

/// Renders /system/etc/qhen.sh from an arbitrary template string by normalizing line endings to LF
/// and substituting the profile's USB-hub configuration knobs.
pub fn render_qhen_sh_from_template(template: &str, profile: &DeviceProfile) -> String {
    const HUB_VID_LINE: &str = "\nINTERNAL_HUB_VID=\"\"\n";
    const HUB_PID_LINE: &str = "\nINTERNAL_HUB_PID=\"\"\n";
    const HOST_FLAG_LINE: &str = "\nEXTERNAL_HOST_FLAG=\"\"\n";
    let normalized = normalize_lf(template);
    assert!(
        normalized.contains(HUB_VID_LINE),
        "qhen.sh template missing INTERNAL_HUB_VID assignment"
    );
    assert!(
        normalized.contains(HUB_PID_LINE),
        "qhen.sh template missing INTERNAL_HUB_PID assignment"
    );
    assert!(
        normalized.contains(HOST_FLAG_LINE),
        "qhen.sh template missing EXTERNAL_HOST_FLAG assignment"
    );
    let (hub_vid, hub_pid) = profile.internal_hub_vid_pid.unwrap_or(("", ""));
    let hub_vid_replacement = format!("\nINTERNAL_HUB_VID=\"{hub_vid}\"\n");
    let hub_pid_replacement = format!("\nINTERNAL_HUB_PID=\"{hub_pid}\"\n");
    let host_flag_replacement = format!(
        "\nEXTERNAL_HOST_FLAG=\"{}\"\n",
        profile.external_host_flag_path
    );
    normalized
        .replacen(HUB_VID_LINE, &hub_vid_replacement, 1)
        .replacen(HUB_PID_LINE, &hub_pid_replacement, 1)
        .replacen(HOST_FLAG_LINE, &host_flag_replacement, 1)
}

/// Renders /system/etc/qhen.sh for profile by substituting its USB-hub configuration knobs.
pub fn render_qhen_sh(profile: &DeviceProfile) -> String {
    render_qhen_sh_from_template(QHEN_SH, profile)
}

/// Verifies that all device assets required for a full GSI OTA build of profile are embedded.
pub fn verify_required_gsi_assets(profile: &DeviceProfile) -> Result<()> {
    let mut missing = Vec::new();
    if EMBEDDED_QHEN_APK.is_none() {
        missing.push("QHen.apk".to_owned());
    }
    if profile.embedded_fw_overlay.is_none() {
        missing.push(format!("QHenFrameworksOverlay_{}.apk", profile.platform));
    }
    for &expected_name in EXPECTED_SHARED_OVERLAY_APKS {
        let present = EMBEDDED_OVERLAY_APKS
            .iter()
            .any(|&(apk_name, _)| apk_name == expected_name);
        if !present {
            missing.push(expected_name.to_owned());
        }
    }
    if profile.embedded_kmod.is_none() {
        missing.push(format!("qhen.ko ({})", profile.platform));
    }
    if let BluetoothStrategy::Custom(spec) = profile.bluetooth
        && !(spec.has_required_asset)()
    {
        missing.push(spec.required_asset_name.to_owned());
    }
    if !missing.is_empty() {
        bail!(
            "Required GSI asset(s) for target '{}' are not embedded in qhen_ota_build: {} \
             (rebuild via make)",
            profile.platform,
            missing.join(", ")
        );
    }
    Ok(())
}
