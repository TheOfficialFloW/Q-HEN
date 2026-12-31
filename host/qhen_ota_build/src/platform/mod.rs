//! Declarative per-platform device profiles and target auto-detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use anyhow::{Context, Result, bail};
use qhen_patch::RecoveryUsbMode;
use qhen_sys::Platform;

use crate::firmware::{FirmwareSource, FwPartition};
use crate::gsi::config::{
    AID_ROOT, AID_SHELL, PATCHED_DISPLAY_BOOT_SH_PATH, PATCHED_PERF_BOOSTS_CONFIG_PATH,
    PATCHED_PERF_CONFIG_PATH, PATCHED_USB_AUDIO_POLICY_CONFIG_PATH,
    PATCHED_VENDOR_VINTF_MANIFEST_PATH, PATCHED_WCNSS_QCOM_CFG_PATH, QTI_DISPLAY_BOOT_EXEC_CTX,
    TARGET_DISPLAY_BOOT_SH_PATH, TARGET_PERF_BOOSTS_CONFIG_PATH, TARGET_PERF_CONFIG_PATH,
    VENDOR_CFG_CTX,
};
use crate::gsi::ext4_builder::{BluetoothFirmware, RecordingExt4};
use crate::gsi::text_patches::{
    patch_perfconfigstore_xml, patch_usb_audio_policy_config_xml, patch_wcnss_qcom_cfg_ini_text,
};
use crate::ota::build::metadata::ota_meta_proto::OtaMetadata;

include!(concat!(env!("OUT_DIR"), "/platforms.rs"));

/// Init action phase in which a staged vendor/ODM override is bind-mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountPhase {
    /// Mounted in /system/etc/init/hw/init.rc immediately before start ueventd, because qhen.rc's
    /// on early-init block executes after init.rc has already started ueventd.
    PreUeventd,
    EarlyInit,
    PostFs,
}

/// Patch callback stored in VendorOverrideSpec for either raw binary or UTF-8 text overrides.
#[derive(Clone, Copy)]
pub enum PatchFn {
    Bytes(fn(&[u8]) -> Result<Vec<u8>>),
    Utf8(fn(&str) -> Result<String>),
}

impl PatchFn {
    /// Applies the patch callback to raw stock bytes, using the basename of src_rel_path in
    /// UTF-8 error context for text overrides.
    pub fn apply(self, raw: &[u8], src_rel_path: &str) -> Result<Vec<u8>> {
        match self {
            Self::Bytes(patch_fn) => patch_fn(raw),
            Self::Utf8(patch_fn) => {
                let source_name = src_rel_path.rsplit('/').next().unwrap_or(src_rel_path);
                let text = std::str::from_utf8(raw)
                    .with_context(|| format!("Stock {source_name} is not valid UTF-8"))?;
                patch_fn(text)
                    .with_context(|| format!("Failed patching stock {source_name}"))
                    .map(String::into_bytes)
            }
        }
    }
}

/// Declarative rule for reading, patching, staging, bind-mounting, and verifying one stock
/// vendor or ODM file override.
#[derive(Clone, Copy)]
pub struct VendorOverrideSpec {
    pub partition: FwPartition,
    pub src_rel_path: &'static str,
    pub staged_path: &'static str,
    pub target_path: &'static str,
    pub phase: MountPhase,
    pub mode: u16,
    pub gid: u32,
    pub selinux_ctx: &'static [u8],
    pub patch: PatchFn,
}

impl VendorOverrideSpec {
    /// Builds a PostFs vendor_configs_file (0644 root:root) UTF-8 override on /vendor.
    pub(crate) const fn vendor_cfg_utf8(
        src_rel_path: &'static str,
        staged_path: &'static str,
        target_path: &'static str,
        patch: fn(&str) -> Result<String>,
    ) -> Self {
        Self {
            partition: FwPartition::Vendor,
            src_rel_path,
            staged_path,
            target_path,
            phase: MountPhase::PostFs,
            mode: 0o644,
            gid: AID_ROOT,
            selinux_ctx: VENDOR_CFG_CTX,
            patch: PatchFn::Utf8(patch),
        }
    }
}

/// Shared vendor override disabling libmemperfd.so so the perf HAL stops polling the missing
/// vendor.qti.qhcp.IQHDC/default telemetry service while awake.
pub(crate) const PERF_CONFIG_OVERRIDE: VendorOverrideSpec = VendorOverrideSpec::vendor_cfg_utf8(
    "etc/perf/perfconfigstore.xml",
    PATCHED_PERF_CONFIG_PATH,
    TARGET_PERF_CONFIG_PATH,
    patch_perfconfigstore_xml,
);

/// Shared vendor override patching /vendor/etc/perf/perfboostsconfig.xml in PostFs.
pub(crate) const fn perf_boosts_override(patch: fn(&str) -> Result<String>) -> VendorOverrideSpec {
    VendorOverrideSpec::vendor_cfg_utf8(
        "etc/perf/perfboostsconfig.xml",
        PATCHED_PERF_BOOSTS_CONFIG_PATH,
        TARGET_PERF_BOOSTS_CONFIG_PATH,
        patch,
    )
}

/// Shared vendor override patching /vendor/etc/usb_audio_policy_configuration.xml in PostFs.
pub(crate) const fn usb_audio_policy_override(target_path: &'static str) -> VendorOverrideSpec {
    VendorOverrideSpec::vendor_cfg_utf8(
        "etc/usb_audio_policy_configuration.xml",
        PATCHED_USB_AUDIO_POLICY_CONFIG_PATH,
        target_path,
        patch_usb_audio_policy_config_xml,
    )
}

/// Shared vendor override disabling IPA offload and WLAN firmware logging in WCNSS_qcom_cfg.ini.
pub(crate) const fn wcnss_cfg_override(
    src_rel_path: &'static str,
    target_path: &'static str,
) -> VendorOverrideSpec {
    VendorOverrideSpec::vendor_cfg_utf8(
        src_rel_path,
        PATCHED_WCNSS_QCOM_CFG_PATH,
        target_path,
        patch_wcnss_qcom_cfg_ini_text,
    )
}

/// Shared vendor override patching /vendor/bin/init.qti.display_boot.sh in PostFs.
pub(crate) const fn display_boot_sh_override(
    patch: fn(&str) -> Result<String>,
) -> VendorOverrideSpec {
    VendorOverrideSpec {
        partition: FwPartition::Vendor,
        src_rel_path: "bin/init.qti.display_boot.sh",
        staged_path: PATCHED_DISPLAY_BOOT_SH_PATH,
        target_path: TARGET_DISPLAY_BOOT_SH_PATH,
        phase: MountPhase::PostFs,
        mode: 0o755,
        gid: AID_SHELL,
        selinux_ctx: QTI_DISPLAY_BOOT_EXEC_CTX,
        patch: PatchFn::Utf8(patch),
    }
}

/// Declarative rule for patching a required UTF-8 file in place inside the GSI system image.
#[derive(Clone, Copy)]
pub struct SystemTextPatchSpec {
    pub path: &'static str,
    pub patch: fn(&str) -> Result<String>,
}

/// A patched vendor/ODM override written into the GSI ext4 image, used to render qhen.rc and
/// init.rc pre-ueventd bind-mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedOverride {
    pub staged_path: &'static str,
    pub target_path: &'static str,
    pub phase: MountPhase,
}

/// Hooks for a platform that stages a custom Bluetooth HAL and external firmware blobs.
#[derive(Clone, Copy)]
pub struct CustomBluetoothSpec {
    pub required_asset_name: &'static str,
    pub has_required_asset: fn() -> bool,
    pub staged_paths: &'static [&'static str],
    pub resolve_firmware: fn(Option<&Path>) -> Result<BluetoothFirmware>,
    pub validate_preflight: fn(Option<&BluetoothFirmware>) -> Result<()>,
    pub(crate) install: fn(&mut RecordingExt4, &BluetoothFirmware) -> Result<()>,
    pub render_rc_services: fn(&mut String),
    pub render_rc_early_init: fn(&mut String),
    pub render_rc_post_fs: fn(&mut String),
    pub render_rc_post_fs_data: fn(&mut String),
}

impl fmt::Debug for CustomBluetoothSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CustomBluetoothSpec")
            .field("required_asset_name", &self.required_asset_name)
            .field("staged_paths", &self.staged_paths)
            .finish_non_exhaustive()
    }
}

impl PartialEq for CustomBluetoothSpec {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for CustomBluetoothSpec {}

/// Per-platform Bluetooth HAL integration strategy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BluetoothStrategy {
    /// Stock vendor HIDL HAL and /vendor/bt_firmware partition; installs a framework VINTF
    /// manifest fragment at /system/etc/vintf/manifest/qhen_bluetooth.xml.
    StockHidl { system_vintf_fragment: &'static str },
    /// Platform-supplied custom Bluetooth HAL and staged external firmware blobs.
    Custom(&'static CustomBluetoothSpec),
}

/// Supported DualSense product IDs (054c:0ce6, 054c:0df2, 054c:0e45) staged across platforms.
pub const DUALSENSE_PRODUCT_IDS: &[&str] = &["0ce6", "0df2", "0e45"];

/// Per-product-ID DualSense IDC classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualSenseIdcSpec {
    pub product_id: &'static str,
    pub internal: bool,
}

/// Complete declarative build and runtime profile for one PlayStation Portal hardware platform.
pub struct DeviceProfile {
    pub platform: Platform,
    pub recovery_usb_mode: RecoveryUsbMode,
    pub bluetooth: BluetoothStrategy,
    pub vendor_vintf_manifest_rel: &'static str,
    pub vendor_vintf_manifest_target: &'static str,
    pub extra_dropped_vendor_vintf_hals: &'static [&'static str],
    pub extra_masked_vendor_vintf_fragments: &'static [&'static str],
    pub extra_qmaster_stripped_components: &'static [&'static str],
    pub system_text_patches: &'static [SystemTextPatchSpec],
    pub extra_stopped_boot_services: &'static [&'static str],
    pub vendor_overrides: &'static [VendorOverrideSpec],
    pub extra_build_props: &'static [(&'static str, &'static str)],
    pub extra_persistent_prop_overrides: &'static [(&'static str, &'static str)],
    pub extra_vendor_post_boot_writes: &'static [(&'static str, &'static str)],
    pub wake_hub_on_post_fs_data: bool,
    pub internal_hub_vid_pid: Option<(&'static str, &'static str)>,
    pub external_host_flag_path: &'static str,
    /// Product IDs marked device.internal = 1 (required for BUS_USB built-in controllers).
    pub internal_dualsense_product_ids: &'static [&'static str],
    pub extra_sepolicy_cil: &'static str,
    pub embedded_kmod: Option<&'static [u8]>,
    pub embedded_fw_overlay: Option<&'static [u8]>,
    /// Value written to ro.product.ab_ota_partitions in the GSI build.prop files.
    pub ab_ota_partitions: &'static str,
}

impl DeviceProfile {
    /// Iterates the DualSense IDC specs for all supported product IDs on this platform.
    pub fn dualsense_idcs(&self) -> impl Iterator<Item = DualSenseIdcSpec> + '_ {
        DUALSENSE_PRODUCT_IDS
            .iter()
            .map(|&product_id| DualSenseIdcSpec {
                product_id,
                internal: self.internal_dualsense_product_ids.contains(&product_id),
            })
    }
}

/// Returns true if any compiled-in profile uses a custom Bluetooth strategy requiring external
/// firmware blobs.
pub fn any_profile_uses_external_bt_firmware() -> bool {
    ALL_PROFILES
        .iter()
        .any(|profile| matches!(profile.bluetooth, BluetoothStrategy::Custom(_)))
}

/// Returns every staged path owned by any compiled-in custom Bluetooth strategy so re-patching an
/// image across platforms removes stale Bluetooth artifacts.
pub fn all_known_custom_bluetooth_paths() -> BTreeSet<&'static str> {
    let mut paths = BTreeSet::new();
    for profile in ALL_PROFILES {
        if let BluetoothStrategy::Custom(spec) = profile.bluetooth {
            for &staged_path in spec.staged_paths {
                paths.insert(staged_path);
            }
        }
    }
    paths
}

/// Returns every staged vendor/ODM override path across all compiled-in profiles so re-patching an
/// image removes stale files left over from unchanged inputs or another platform.
pub fn all_known_staged_override_paths() -> BTreeSet<&'static str> {
    let mut paths = BTreeSet::new();
    paths.insert(PATCHED_VENDOR_VINTF_MANIFEST_PATH);
    for profile in ALL_PROFILES {
        for spec in profile.vendor_overrides {
            paths.insert(spec.staged_path);
        }
    }
    paths
}

/// Detects a Platform from parsed vendor/build.prop entries using ro.product.vendor.device.
/// Returns Ok(None) when ro.product.vendor.device is absent or empty.
pub fn detect_platform_from_vendor_props(
    props: &BTreeMap<String, String>,
) -> Result<Option<Platform>> {
    let Some(value) = props
        .get("ro.product.vendor.device")
        .map(|val| val.trim())
        .filter(|val| !val.is_empty())
    else {
        return Ok(None);
    };
    let platform = Platform::from_vendor_device(value).ok_or_else(|| {
        anyhow::anyhow!(
            "Unsupported ro.product.vendor.device '{value}' (expected {})",
            Platform::format_supported_vendor_devices()
        )
    })?;
    Ok(Some(platform))
}

/// Detects a Platform from a FirmwareSource's vendor/build.prop. Returns Ok(None) if
/// vendor/build.prop is missing or lacks both identity keys.
pub fn detect_platform_from_firmware(source: &FirmwareSource) -> Result<Option<Platform>> {
    let vendor_props = source.read_vendor_build_props();
    if vendor_props.is_empty() {
        return Ok(None);
    }
    detect_platform_from_vendor_props(&vendor_props)
}

/// Verifies that extracted OTA firmware carries a vendor/build.prop matching expected.
pub fn verify_firmware_matches_target(source: &FirmwareSource, expected: Platform) -> Result<()> {
    match detect_platform_from_firmware(source)? {
        Some(found) if found == expected => Ok(()),
        Some(found) => bail!(
            "Extracted OTA vendor/build.prop identifies '{found}', which does not match target \
             '{expected}'"
        ),
        None => bail!(
            "Extracted OTA vendor partition in {} is missing ro.product.vendor.device and \
             ro.board.platform in vendor/build.prop",
            source.root().display()
        ),
    }
}

/// Detects a single consistent Platform from OTA metadata.pb device fields and legacy
/// pre-device metadata. Returns Ok(None) when no device tokens are present.
pub fn detect_platform_from_ota_metadata(
    metadata: &OtaMetadata,
    legacy_pre_device: Option<&str>,
) -> Result<Option<Platform>> {
    let mut raw_tokens: Vec<&str> = Vec::new();
    if let Some(ref pre) = metadata.precondition {
        for dev in &pre.device {
            raw_tokens.extend(dev.split(['|', ',']));
        }
    }
    if let Some(ref post) = metadata.postcondition {
        for dev in &post.device {
            raw_tokens.extend(dev.split(['|', ',']));
        }
    }
    if let Some(pre_dev) = legacy_pre_device {
        raw_tokens.extend(pre_dev.split(['|', ',']));
    }

    let mut matched: Option<(Platform, &str)> = None;
    for token in raw_tokens
        .into_iter()
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
    {
        let Some(platform) = Platform::from_vendor_device(token) else {
            bail!(
                "Unsupported OTA metadata device '{token}' (expected {})",
                Platform::format_supported_vendor_devices()
            );
        };
        if let Some((prev_platform, prev_token)) = matched
            && prev_platform != platform
        {
            bail!(
                "Conflicting OTA metadata device entries: '{prev_token}' ({prev_platform}) vs \
                 '{token}' ({platform})"
            );
        }
        matched = Some((platform, token));
    }
    Ok(matched.map(|(platform, _)| platform))
}

/// Resolves the target platform for an OTA build from metadata.pb device fields and pre-device.
pub fn resolve_target_for_ota(
    metadata: &OtaMetadata,
    legacy_pre_device: Option<&str>,
) -> Result<Platform> {
    detect_platform_from_ota_metadata(metadata, legacy_pre_device)?.with_context(|| {
        format!(
            "Could not auto-detect target from input OTA metadata \
             (missing pre-device; expected {})",
            Platform::format_supported_vendor_devices()
        )
    })
}
