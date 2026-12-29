//! Declarative per-platform hardware profiles and ADB target auto-detection for qhen_validate.

use std::collections::BTreeMap;

use anyhow::{Result, bail};
use qhen_sys::Platform;

use crate::adb::ADB_ERROR_PREFIX;
use crate::validator::{Validator, parse_kv_lines};

pub(crate) const VENDOR_CFG_CTX: &str = "u:object_r:vendor_configs_file:s0";
pub(crate) const VENDOR_FILE_CTX: &str = "u:object_r:vendor_file:s0";
pub(crate) const QTI_DISPLAY_BOOT_EXEC_CTX: &str = "u:object_r:qti_display_boot_exec:s0";
pub(crate) const MASKED_VENDOR_APPS: &[&str] = &["CneApp", "IWlanService", "QCC-TR-UI"];

include!(concat!(env!("OUT_DIR"), "/platforms.rs"));

/// Expected staged source, bind-mount target, octal mode, and SELinux context for one vendor or
/// ODM override installed by qhen.rc.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindMountSpec {
    pub source: &'static str,
    pub target: &'static str,
    pub mode: &'static str,
    pub context: &'static str,
    /// When true, an absent staged source with no bind-mount passes because newer stock firmware
    /// already matches the patched file and qhen_ota_build skips the redundant self-mount.
    pub optional_if_unstaged: bool,
}

impl BindMountSpec {
    /// Builds a required 0644 vendor_configs_file bind-mount expectation.
    pub const fn vendor_cfg(source: &'static str, target: &'static str) -> Self {
        Self {
            source,
            target,
            mode: "644",
            context: VENDOR_CFG_CTX,
            optional_if_unstaged: false,
        }
    }

    /// Shared expectation for /vendor/bin/init.qti.display_boot.sh.
    pub const fn display_boot_sh() -> Self {
        Self {
            source: "/system/etc/qhen_init.qti.display_boot.sh",
            target: "/vendor/bin/init.qti.display_boot.sh",
            mode: "755",
            context: QTI_DISPLAY_BOOT_EXEC_CTX,
            optional_if_unstaged: false,
        }
    }
}

/// Transport used to query the live Gatekeeper HAL instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatekeeperHal {
    /// AIDL android.hardware.gatekeeper.IGatekeeper/default in servicemanager.
    Aidl,
    /// HIDL android.hardware.gatekeeper@1.0::IGatekeeper/default in hwservicemanager.
    Hidl,
}

/// Display properties enforced across all supported platforms.
pub const SHARED_DISPLAY_PROPS: &[(&str, &str)] = &[
    ("ro.surface_flinger.has_HDR_display", "false"),
    ("vendor.display.enable_hdr10_gpu_target", "0"),
    ("persist.sys.sf.color_mode", "0"),
    ("vendor.display.enable_rounded_corner", "0"),
    ("vendor.display.enable_qsync_idle", "0"),
    (
        "ro.surface_flinger.use_content_detection_for_refresh_rate",
        "false",
    ),
];

/// DisplayDeviceInfo tokens verified across all supported platforms.
pub const SHARED_DISPLAY_INFO_TOKENS: &[&str] = &[
    "1080 x 1920",
    "fps=60.0",
    "supportedHdrTypes=[]",
    "mSupportedHdrTypes=[]",
    "colorMode 0",
    "supportedColorModes [0]",
    "density 280",
    "brightnessMinimum 0.001",
    "brightnessMaximum 1.0",
    "brightnessDefault 0.4",
];

pub const SHARED_DISPLAY_PANEL_CHECK_TITLE: &str =
    "DisplayDeviceInfo (60 Hz SDR, colorMode 0, brightness bounds) & display override props";

/// Display panel and SurfaceFlinger expectations for a target platform.
#[derive(Clone, Copy, Debug)]
pub struct DisplayProfile {
    pub extra_props: &'static [(&'static str, &'static str)],
    pub extra_info_tokens: &'static [&'static str],
    pub panel_check_title: &'static str,
    /// Optional display probe captured while adbd is still unrooted (u:r:shell:s0).
    pub collect_unrooted_probe: Option<fn(&Validator) -> String>,
    /// Optional extra display checks receiving the output of collect_unrooted_probe.
    pub extra_checks: Option<fn(&mut Validator, &str)>,
}

impl DisplayProfile {
    /// Iterates every expected display property (shared plus platform-specific).
    pub fn expected_props(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        SHARED_DISPLAY_PROPS
            .iter()
            .chain(self.extra_props.iter())
            .copied()
    }

    /// Iterates every required DisplayDeviceInfo token (shared plus platform-specific).
    pub fn required_info_tokens(&self) -> impl Iterator<Item = &'static str> + '_ {
        SHARED_DISPLAY_INFO_TOKENS
            .iter()
            .chain(self.extra_info_tokens.iter())
            .copied()
    }
}

/// Built-in DualSense controller bus, input config, force-feedback, and IMU wiring.
#[derive(Clone, Copy, Debug)]
pub struct DualSenseProfile {
    /// Lowercase 4-digit hex Linux input bustype (e.g. 0003 for BUS_USB).
    pub bus_hex: &'static str,
    /// Uppercase 4-digit hex HID bus prefix in /sys/bus/hid/devices and LED class paths.
    pub hid_bus_upper: &'static str,
    /// Human-readable bus label for check titles and diagnostics.
    pub bus_label: &'static str,
    /// True when the controller sits behind the internal USB hub and disconnects in wired ADB mode
    /// (hubPowerCtrl=1).
    pub behind_usb_hub: bool,
    /// DualSense product IDs whose .idc file must set device.internal = 1; all other IDs omit it.
    pub idc_internal_pids: &'static [&'static str],
    pub kl_idc_check_title: &'static str,
    /// Optional platform-specific DualSense checks run when the internal controller is attached.
    pub extra_checks: Option<fn(&mut Validator)>,
    pub imu_check_title: &'static str,
    /// Additional shell commands appended to the live IMU probe.
    pub extra_imu_probe_cmd: &'static str,
    /// Optional validator returning (ok, detail_suffix) for extra IMU probe keys.
    pub eval_imu_extra: Option<fn(&BTreeMap<String, String>) -> (bool, String)>,
}

/// Fixed-string logcat error marker verified to have zero matches during a live probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogErrorSpec {
    pub pattern: &'static str,
    pub kv_key: &'static str,
    pub label: &'static str,
}

/// Bluetooth HAL, UART, firmware, and live-cycle expectations.
#[derive(Clone, Copy, Debug)]
pub struct BluetoothProfile {
    pub stack_title: &'static str,
    pub stack_probe_cmd: &'static str,
    pub eval_stack_mode: fn(&BTreeMap<String, String>) -> (bool, String),
    pub hal_service: &'static str,
    pub uart_meta: &'static str,
    /// Regex alternation of process names matched against fdsan errors during live enable.
    pub fdsan_proc_regex: &'static str,
    /// Optional fixed-string logcat error marker checked during live enable.
    pub extra_log_error: Option<LogErrorSpec>,
    pub firmware_file_mode: &'static str,
    pub patch_file: &'static str,
    pub nvm_file: &'static str,
    pub patch_log_regex: &'static str,
    pub nvm_log_regex: &'static str,
    pub chip_label: &'static str,
}

/// Expected power_profile.xml capacity and peak CPU cluster frequencies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerProfileSpec {
    pub battery_capacity_mah: u32,
    pub cluster0_max_khz: u32,
    pub cluster1_max_khz: u32,
    pub summary_label: &'static str,
}

/// Shared dex2oat, Dalvik heap ceiling/minfree, LMKD, persistent replay, cgroup, and VM runtime
/// tuning expectations.
pub const SHARED_RUNTIME_TUNING_KV: &[(&str, &str)] = &[
    ("dalvik.vm.background-dex2oat-cpu-set", "0,1,2,3"),
    ("dalvik.vm.background-dex2oat-threads", "4"),
    ("dalvik.vm.heapsize", "512m"),
    ("dalvik.vm.heapminfree", "8m"),
    ("ro.lmk.kill_heaviest_task", "true"),
    ("ro.lmk.thrashing_limit", "30"),
    ("ro.lmk.thrashing_limit_decay", "5"),
    ("persist.radio.multisim.config", "none"),
    ("persist.vendor.qfp", "false"),
    ("persist.vendor.dpm.vndr.feature", "0"),
    ("persist.vendor.data.qmipriod_load", "0"),
    ("persist.vendor.data.shsusr_load", "0"),
    ("vendor.post_boot.parsed", "1"),
    ("tune_svc", "stopped"),
    ("cg_sysbg", "512"),
    ("cg_dex2oat", "256"),
    ("cg_bg", "128"),
    ("cpuset_restricted", "0-3"),
    ("watermark_scale", "100"),
];

/// Expected runtime property, cgroup, and VM tuning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeTuningProfile {
    pub extra_kv: &'static [(&'static str, &'static str)],
    /// Additional shell commands emitting platform-specific tuning key=value lines.
    pub extra_probe_cmd: &'static str,
    pub summary_label: &'static str,
}

impl RuntimeTuningProfile {
    /// Iterates every expected runtime tuning entry (shared plus platform-specific).
    pub fn expected_entries(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        SHARED_RUNTIME_TUNING_KV
            .iter()
            .chain(self.extra_kv.iter())
            .copied()
    }

    /// Total number of expected runtime tuning key/value entries.
    pub const fn expected_count(&self) -> usize {
        SHARED_RUNTIME_TUNING_KV.len() + self.extra_kv.len()
    }
}

/// Kernel thermal zone proxy and ThermalHAL expectations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThermalProfile {
    pub hal_service: &'static str,
    pub hal_label: &'static str,
    /// Substring identifying this platform's ThermalHAL transport in dumpsys thermalservice.
    pub hal_connection_token: &'static str,
    pub zones_title: &'static str,
    pub hal_title: &'static str,
    /// Reference quiet-thermistor zone name and proxied zones that must match within 5 C.
    pub quiet_zone: &'static str,
    pub quiet_proxied_zones: &'static [&'static str],
    /// Optional (reference_zone, proxy_zone) battery voltage pair in mV matching within 300 mV.
    pub vbat_proxy: Option<(&'static str, &'static str)>,
    /// Optional sysfs zone that ThermalHAL TYPE_SKIN must track within 5 C.
    pub skin_tracking_zone: Option<&'static str>,
    /// Require battery, CPU/GPU, and TYPE_SKIN static hot-throttling thresholds from ThermalHAL.
    pub require_full_aidl_sensors: bool,
    /// Require an active BCL_VOLTAGE (mType=6) reading from ThermalHAL.
    pub require_bcl_voltage: bool,
}

/// Declarative validation contract for a single supported PlayStation Portal hardware platform.
#[derive(Clone, Copy, Debug)]
pub struct DeviceProfile {
    pub platform: Platform,
    /// Expected number of attribute files directly inside /sys/kernel/qhen (excluding the dir).
    pub qhen_sysfs_attr_count: i64,
    /// Platform-specific /sys/kernel/qhen attribute names expected to have mode 0444.
    pub extra_readonly_sysfs_attrs: &'static [&'static str],
    /// Additional shell commands emitting platform-specific boot-state key=value lines.
    pub extra_boot_probe_cmd: &'static str,
    /// Optional predicate reporting whether external USB host mode is currently active.
    pub is_external_usb_host_active: Option<fn(&BTreeMap<String, String>) -> bool>,
    /// Lowercase substrings rejected from ro.build.display.id (in addition to vendor_device).
    pub forbidden_display_id_tokens: &'static [&'static str],
    /// Platform-specific vendor and ODM override bind-mounts added to SHARED_BIND_MOUNTS.
    pub(crate) extra_bind_mounts: &'static [BindMountSpec],
    /// Target vendor VINTF manifest path and regex of HALs stripped from it.
    pub vendor_vintf_manifest: &'static str,
    pub stripped_vintf_regex: &'static str,
    /// Platform-specific masked /vendor/etc/vintf/manifest filenames added to the shared set.
    pub(crate) extra_masked_vintf_fragments: &'static [&'static str],
    /// Platform-specific AIDL HAL service names expected absent from servicemanager.
    pub(crate) extra_absent_aidl_hals: &'static [&'static str],
    pub gatekeeper_hal: GatekeeperHal,
    /// Platform-specific critical process substrings added to the shared crash-buffer list.
    pub(crate) extra_critical_crash_procs: &'static [&'static str],
    /// Optional extra extended-regex branch appended to the managed-domain AVC denial filter.
    pub extra_avc_regex: &'static str,
    /// Platform-specific SELinux target types included in init mounton AVC monitoring.
    pub extra_mounton_types: &'static [&'static str],
    /// DWC3 ssusb platform directory under /sys/devices/platform/soc/.
    pub ssusb_device: &'static str,
    /// On-device path to WCNSS_qcom_cfg.ini.
    pub wcnss_cfg_path: &'static str,
    pub display: DisplayProfile,
    pub dualsense: DualSenseProfile,
    /// Platform-specific audio HAL, policy, and USB audio validation entrypoint.
    pub check_audio_stack:
        fn(&mut Validator, &DeviceProfile, &BTreeMap<String, String>, &str, bool),
    pub audio_hal_service: &'static str,
    pub bluetooth: BluetoothProfile,
    /// Expected 15-byte truncated /proc/<pid>/task/*/comm worker thread names inside com.qhen.
    pub expected_qhen_workers: &'static [&'static str],
    pub power_profile: PowerProfileSpec,
    pub runtime_tuning: RuntimeTuningProfile,
    /// Platform-specific vendor perf configuration and HAL validation entrypoint.
    pub check_perf_overrides: fn(&mut Validator),
    /// Platform-specific stopped init services added to the shared boot and manifest-gated sets.
    pub(crate) extra_stopped_services: &'static [&'static str],
    pub thermal: ThermalProfile,
}

impl DeviceProfile {
    /// Returns true when the platform reports active external USB host mode in the boot probe map.
    pub fn external_usb_host_active(&self, kv: &BTreeMap<String, String>) -> bool {
        self.is_external_usb_host_active
            .is_some_and(|check| check(kv))
    }

    /// Iterates every vendor/ODM override bind-mount verified for this platform.
    pub fn bind_mounts(&self) -> impl Iterator<Item = &'static BindMountSpec> + '_ {
        SHARED_BIND_MOUNTS
            .iter()
            .chain(self.extra_bind_mounts.iter())
    }

    /// Total number of vendor/ODM override bind-mounts verified for this platform.
    pub const fn bind_mount_count(&self) -> usize {
        SHARED_BIND_MOUNTS.len() + self.extra_bind_mounts.len()
    }

    /// Masked /vendor/app directory names verified across all supported platforms.
    pub const fn masked_vendor_apps(&self) -> &'static [&'static str] {
        MASKED_VENDOR_APPS
    }

    /// Iterates every masked /vendor/etc/vintf/manifest fragment filename for this platform.
    pub fn masked_vintf_fragments(&self) -> impl Iterator<Item = &'static str> {
        SHARED_MASKED_VINTF_FRAGMENTS
            .iter()
            .chain(self.extra_masked_vintf_fragments.iter())
            .copied()
    }

    /// Total number of masked /vendor/etc/vintf/manifest fragments for this platform.
    pub const fn masked_vintf_fragment_count(&self) -> usize {
        SHARED_MASKED_VINTF_FRAGMENTS.len() + self.extra_masked_vintf_fragments.len()
    }

    /// Iterates every AIDL HAL service expected to be absent from servicemanager for this platform.
    pub fn absent_aidl_hals(&self) -> impl Iterator<Item = &'static str> {
        SHARED_ABSENT_AIDL_HALS
            .iter()
            .chain(self.extra_absent_aidl_hals.iter())
            .copied()
    }

    /// Total number of AIDL HAL services checked for absence in servicemanager.
    pub const fn absent_aidl_hal_count(&self) -> usize {
        SHARED_ABSENT_AIDL_HALS.len() + self.extra_absent_aidl_hals.len()
    }

    /// Iterates every init service expected to remain stopped (or absent) for this platform.
    pub fn stopped_services(&self) -> impl Iterator<Item = &'static str> {
        SHARED_STOPPED_BOOT_SERVICES
            .iter()
            .chain(SHARED_STOPPED_MANIFEST_SERVICES.iter())
            .chain(self.extra_stopped_services.iter())
            .copied()
    }

    /// Total number of init services checked by the stopped-services validation.
    pub const fn stopped_service_count(&self) -> usize {
        SHARED_STOPPED_BOOT_SERVICES.len()
            + SHARED_STOPPED_MANIFEST_SERVICES.len()
            + self.extra_stopped_services.len()
    }

    /// Platform-specific stopped services beyond the shared boot and manifest-gated sets.
    pub const fn extra_stopped_services(&self) -> &'static [&'static str] {
        self.extra_stopped_services
    }

    /// Platform-specific bind-mounts beyond SHARED_BIND_MOUNTS.
    pub const fn extra_bind_mounts(&self) -> &'static [BindMountSpec] {
        self.extra_bind_mounts
    }

    /// Iterates every critical process substring whose crash-buffer entry fails validation.
    pub fn critical_crash_procs(&self) -> impl Iterator<Item = &'static str> {
        SHARED_CRITICAL_CRASH_PROCS
            .iter()
            .chain(self.extra_critical_crash_procs.iter())
            .copied()
    }
}

/// Resolves the target platform from ro.product.vendor.device.
pub fn resolve_target(vendor_device: &str) -> Result<Platform> {
    let dev_trimmed = vendor_device.trim();
    Platform::from_vendor_device(dev_trimmed).ok_or_else(|| {
        anyhow::anyhow!(
            "Unsupported or incomplete device identity: ro.product.vendor.device='{dev_trimmed}' \
             (expected {})",
            Platform::format_supported_vendor_devices()
        )
    })
}

/// Parses a "vendor_device=..." probe output and returns its DeviceProfile.
pub fn detect_profile_from_probe(raw: &str) -> Result<&'static DeviceProfile> {
    if raw.contains(ADB_ERROR_PREFIX) {
        bail!(
            "Failed reading device identity properties over ADB: {}",
            raw.trim()
        );
    }
    let kv = parse_kv_lines(raw);
    let vendor_device = kv.get("vendor_device").map(String::as_str).unwrap_or("");
    let platform = resolve_target(vendor_device)?;
    Ok(DeviceProfile::for_platform(platform))
}

// Vendor/ODM override bind-mounts installed by qhen.rc across all supported platforms.
const SHARED_BIND_MOUNTS: &[BindMountSpec] = &[
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_perfconfigstore.xml",
        "/vendor/etc/perf/perfconfigstore.xml",
    ),
    BindMountSpec::vendor_cfg(
        "/system/etc/qhen_perfboostsconfig.xml",
        "/vendor/etc/perf/perfboostsconfig.xml",
    ),
    BindMountSpec::display_boot_sh(),
];

// Vendor VINTF manifest fragments masked across supported platforms (19 entries: the 17 shared
// GNSS/radio/data fragments plus diag and QTI vibrator).
const SHARED_MASKED_VINTF_FRAGMENTS: &[&str] = &[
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

const SHARED_ABSENT_AIDL_HALS: &[&str] = &[
    "android.hardware.gnss.IGnss/default",
    "android.hardware.radio.modem.IRadioModem/slot1",
    "android.hardware.radio.config.IRadioConfig/default",
    "android.hardware.secure_element.ISecureElement/SIM1",
    "android.hardware.vibrator.IVibrator/default",
    "android.hardware.camera.provider.ICameraProvider/internal/0",
    "android.hardware.drm.IDrmFactory/wfdhdcp",
    "android.hardware.drm.ICryptoFactory/wfdhdcp",
    "vendor.qti.hardware.wifidisplaysession_aidl.IWifiDisplaySession/default",
    "vendor.sie.hardware.sectrace.ISecTrace/default",
    "vendor.qti.hardware.soter.ISoter/default",
    "vendor.qti.hardware.sensorscalibrate.ISensorsCalibrate/default",
    "vendor.qti.diaghal.IDiag/default",
    "android.hardware.tetheroffload.IOffload/default",
];

const SHARED_STOPPED_BOOT_SERVICES: &[&str] = &[
    "cameraserver",
    "console",
    "gnss_service",
    "loc_launcher",
    "mlid",
    "qcom-c_core-sh",
    "ssgqmigd",
    "vendor.cnd",
    "vendor.cnss_diag",
    "vendor.dpmd",
    "vendor.ims_rtp_daemon",
    "vendor.imsdaemon",
    "vendor.ipacm",
    "vendor.ipacm-diag",
    "vendor.qcc-vendor",
    "vendor.qmipriod",
    "vendor.qms",
    "vendor.qti.vibrator",
    "vendor.sensors",
    "vendor.sensors.qti",
    "vendor.shsusrd",
];

const SHARED_STOPPED_MANIFEST_SERVICES: &[&str] = &[
    "vendor.sie.hardware.sectrace-2-0",
    "wfdhdcphalservice",
    "wfdvndservice",
    "wifidisplayhalservice",
];

const SHARED_CRITICAL_CRASH_PROCS: &[&str] = &[
    "com.qhen",
    "system_server",
    "audioserver",
    "surfaceflinger",
    "com.android.systemui",
    "com.android.launcher3",
    "com.android.settings",
    "com.android.bluetooth",
];
