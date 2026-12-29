//! Recovery ramdisk unlock, SELinux permissive stub, and USB setup orchestration.
//!
//! Kept separate from recovery_patch so early-boot qhen_init can reuse these in-memory patchers
//! without pulling in the zip crate or AVB signing dependencies.

use qhen_bootimg::{CpioEntry, find_cpio_entry, find_cpio_entry_mut};

pub use crate::elf64::{
    patch_recovery_init_aa_bytes, patch_recovery_init_force_normal_boot,
    patch_recovery_init_selinux_bytes, verify_recovery_init_aa_bytes,
    verify_recovery_init_selinux_bytes,
};
use crate::error::{PatchError, PatchResult};
pub use crate::props_rc::{
    RECOVERY_USB_HUB_POWER_CTRL_PATH, RecoveryUsbMode, patch_recovery_init_qcom_rc_bytes,
    patch_recovery_init_rc_show_text_bytes, patch_recovery_prop_default_bytes,
    verify_recovery_init_qcom_rc_bytes, verify_recovery_prop_default_bytes,
};

pub const RECOVERY_INIT_CPIO_PATH: &str = "system/bin/init";
pub const RECOVERY_PROP_DEFAULT_CPIO_PATH: &str = "prop.default";
pub const RECOVERY_INIT_QCOM_RC_CPIO_PATH: &str = "init.recovery.qcom.rc";
pub const RECOVERY_INIT_RC_CPIO_PATH: &str = "system/etc/init/hw/init.rc";

const CPIO_TYPE_MASK: u32 = 0o170_000;
const CPIO_TYPE_REG: u32 = 0o100_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryUnlockOutcome {
    pub init_aa_changed: bool,
    pub prop_default_changed: bool,
    pub init_selinux_changed: bool,
}

pub(crate) fn require_cpio_entry<'a>(
    entries: &'a [CpioEntry],
    path: &str,
) -> PatchResult<&'a CpioEntry> {
    find_cpio_entry(entries, path)
        .ok_or_else(|| PatchError::NotFound(format!("recovery ramdisk missing {path}")))
}

pub(crate) fn require_cpio_entry_mut<'a>(
    entries: &'a mut [CpioEntry],
    path: &str,
) -> PatchResult<&'a mut CpioEntry> {
    find_cpio_entry_mut(entries, path)
        .ok_or_else(|| PatchError::NotFound(format!("recovery ramdisk missing {path}")))
}

fn ensure_regular_prop_entry(entry: &CpioEntry) -> PatchResult<()> {
    let ftype = entry.mode & CPIO_TYPE_MASK;
    if ftype != CPIO_TYPE_REG {
        return Err(PatchError::InvalidArg(format!(
            "recovery {RECOVERY_PROP_DEFAULT_CPIO_PATH} is not a regular file (mode {:#o})",
            entry.mode
        )));
    }
    Ok(())
}

/// Applies unlock, ADB root, and permissive SELinux patches across system/bin/init and prop.default.
pub fn patch_recovery_unlock_entries(
    entries: &mut [CpioEntry],
) -> PatchResult<RecoveryUnlockOutcome> {
    let init_ent = require_cpio_entry_mut(entries, RECOVERY_INIT_CPIO_PATH)?;
    let init_aa_changed = patch_recovery_init_aa_bytes(&mut init_ent.data)?;
    let init_selinux_changed = patch_recovery_init_selinux_bytes(&mut init_ent.data)?;

    let prop_ent = require_cpio_entry_mut(entries, RECOVERY_PROP_DEFAULT_CPIO_PATH)?;
    ensure_regular_prop_entry(prop_ent)?;
    let prop_default_changed = patch_recovery_prop_default_bytes(&mut prop_ent.data)?;

    Ok(RecoveryUnlockOutcome {
        init_aa_changed,
        prop_default_changed,
        init_selinux_changed,
    })
}

/// Verifies system/bin/init and prop.default unlock/SELinux patches without mutation.
pub fn verify_recovery_unlocked_entries(entries: &[CpioEntry]) -> PatchResult<()> {
    let init_ent = require_cpio_entry(entries, RECOVERY_INIT_CPIO_PATH)?;
    verify_recovery_init_aa_bytes(&init_ent.data)?;
    verify_recovery_init_selinux_bytes(&init_ent.data)?;

    let prop_ent = require_cpio_entry(entries, RECOVERY_PROP_DEFAULT_CPIO_PATH)?;
    ensure_regular_prop_entry(prop_ent)?;
    verify_recovery_prop_default_bytes(&prop_ent.data)
}

pub fn patch_recovery_usb_entries(
    entries: &mut [CpioEntry],
    usb_mode: RecoveryUsbMode,
) -> PatchResult<bool> {
    let rc_ent = require_cpio_entry_mut(entries, RECOVERY_INIT_QCOM_RC_CPIO_PATH)?;
    patch_recovery_init_qcom_rc_bytes(&mut rc_ent.data, usb_mode)
}

pub fn verify_recovery_usb_entries(
    entries: &[CpioEntry],
    usb_mode: RecoveryUsbMode,
) -> PatchResult<()> {
    let rc_ent = require_cpio_entry(entries, RECOVERY_INIT_QCOM_RC_CPIO_PATH)?;
    verify_recovery_init_qcom_rc_bytes(&rc_ent.data, usb_mode)
}
