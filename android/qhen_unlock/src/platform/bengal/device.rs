//! Android runtime safety checks and system property queries for bengal_515.

use std::path::Path;

use qhen_avb::{KmtbDeviceInfo, rpmb_read_device_info};
use qhen_emmc::{DEFAULT_EMMC_DEV, DEFAULT_EMMC_RPMB_DEV, EmmcRpmb};
use qhen_sys::{BootSlot, Platform, is_qhen_installed};

use crate::common::{
    check_live_battery_safe, check_live_vab_snapshots_absent, is_block_device, non_empty_prop,
    require_running_slot, validate_vendor_device,
};

pub const DEFAULT_DEVICE_PATH: &str = DEFAULT_EMMC_DEV;
pub const EXPECTED_DEVICE: &str = Platform::Bengal.vendor_device();

const DISPLAY_ID_PROP: &str = "ro.build.display.id";
const MIN_UNSUPPORTED_FW: (u64, u64, u64) = (8, 0, 0);

/// Install strategy selected for bengal_515 from RPMB state and firmware version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BengalInstallMode {
    /// Device is already unlocked with testkey_rsa4096 and zeroed RPMB rollback slots; flash
    /// qhen_init and switch slots without renaming vbmeta_a.
    Direct,
    /// Device is locked or lacks testkey_rsa4096 on firmware below 8.0.0; flash qhen_unlock_init
    /// and rename vbmeta_a -> vbmeta_x to trigger NO_AVB provisioning.
    NoAvbRename,
}

/// Validated live running slot and install mode for bengal_515.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BengalInstallPlan {
    pub slot: BootSlot,
    pub mode: BengalInstallMode,
}

pub fn require_android_block_device(path: &Path) -> Result<(), String> {
    if !is_block_device(path) {
        return Err(format!(
            "qhen_unlock must run on Android against block device {} (not a block device)",
            path.display()
        ));
    }
    Ok(())
}

/// Validates that ro.product.vendor.device identifies bengal_515 so qhen_unlock never runs on an
/// unsupported or unknown device.
pub fn validate_device_identity(vendor_device: Option<&str>) -> Result<(), String> {
    validate_vendor_device(vendor_device, EXPECTED_DEVICE)
}

/// Parses PlayStation Portal ro.build.display.id (e.g. "7.3.0-20261002.r1-rel") into
/// (major, minor, patch).
pub fn parse_portal_display_version(display_id: &str) -> Option<(u64, u64, u64)> {
    let trimmed = display_id.trim();
    let ver = trimmed
        .strip_prefix("sp_")
        .unwrap_or(trimmed)
        .split('-')
        .next()?;
    let mut parts = ver.split('.').map(|seg| seg.parse::<u64>().ok());
    let major = parts.next()??;
    let minor = parts.next()??;
    let patch = parts.next().unwrap_or(Some(0))?;
    Some((major, minor, patch))
}

pub fn validate_display_id(display_id: &str) -> Result<(), String> {
    let version = parse_portal_display_version(display_id).ok_or_else(|| {
        format!(
            "Unrecognized firmware ({DISPLAY_ID_PROP}: {display_id}): expected PlayStation Portal version string"
        )
    })?;
    if version >= MIN_UNSUPPORTED_FW {
        return Err(format!(
            "Unsupported firmware ({DISPLAY_ID_PROP}: {display_id}): 8.0.0+ ABL removed the NO_AVB vbmeta rename unlock; unlock, provision testkey_rsa4096, and reset RPMB rollback indices to 0 first"
        ));
    }
    Ok(())
}

/// Selects Direct vs NoAvbRename install mode for bengal_515 from RPMB KMTB DeviceInfo,
/// ro.build.display.id, and whether the device is currently running Q-HEN.
pub fn select_bengal_install_mode(
    dev_info: &KmtbDeviceInfo,
    display_id: Option<&str>,
    running_qhen: bool,
) -> Result<BengalInstallMode, String> {
    if dev_info.is_unlocked != 0 && dev_info.is_unlocked_with_testkey_rsa4096() {
        if let Err(rb_err) = dev_info.check_unlocked_testkey_and_zero_rollback() {
            let fw_ok = !running_qhen
                && display_id
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .is_some_and(|fw_id| validate_display_id(fw_id).is_ok());
            if fw_ok {
                return Ok(BengalInstallMode::NoAvbRename);
            }
            return Err(rb_err);
        }
        return Ok(BengalInstallMode::Direct);
    }
    if running_qhen {
        return Err(
            "Refusing to run NO_AVB unlock from Q-HEN; reboot into stock PlayStation Portal OS first"
                .to_owned(),
        );
    }
    let fw_id = display_id
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| format!("Cannot verify firmware version: {DISPLAY_ID_PROP} is empty"))?;
    validate_display_id(fw_id)?;
    Ok(BengalInstallMode::NoAvbRename)
}

/// Reads live eMMC RPMB KMTB DeviceInfo once, validates device safety invariants, and chooses
/// the bengal_515 install mode.
pub fn check_live_install_plan(target_path: &Path) -> Result<BengalInstallPlan, String> {
    let slot = check_live_device_safety(target_path)?;
    let rpmb_path = Path::new(DEFAULT_EMMC_RPMB_DEV);
    let reader = EmmcRpmb::open(rpmb_path).map_err(|err| {
        format!(
            "Failed opening eMMC RPMB device {}: {err}",
            rpmb_path.display()
        )
    })?;
    let dev_info = rpmb_read_device_info(&reader).map_err(|err| {
        format!(
            "Failed reading KMTB DeviceInfo from {}: {err}",
            rpmb_path.display()
        )
    })?;
    let fw_id = non_empty_prop(DISPLAY_ID_PROP);
    let mode = select_bengal_install_mode(&dev_info, fw_id.as_deref(), is_qhen_installed())?;
    match mode {
        BengalInstallMode::Direct => {
            println!(
                "[+] RPMB Verified: is_unlocked: {}, user_key: testkey_rsa4096 ({} B), rollback[0..31]: 0 (direct install)",
                dev_info.is_unlocked,
                dev_info.user_public_key.len(),
            );
        }
        BengalInstallMode::NoAvbRename => {
            println!(
                "[*] RPMB not yet unlocked with testkey_rsa4096; using NO_AVB vbmeta rename unlock"
            );
        }
    }
    Ok(BengalInstallPlan { slot, mode })
}

pub fn check_live_device_safety(target_path: &Path) -> Result<BootSlot, String> {
    require_android_block_device(target_path)?;
    check_live_vab_snapshots_absent()?;
    check_live_battery_safe("install")?;
    require_running_slot()
}
