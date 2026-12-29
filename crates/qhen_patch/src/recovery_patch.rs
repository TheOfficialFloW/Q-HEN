//! Recovery ramdisk otacerts.zip, unlock/SELinux/USB patching, and AVBf footer signing.

use qhen_avb::{AvbHashDescInfo, sha256_mem};
#[cfg(feature = "recovery")]
use qhen_bootimg::{BootV4FooterSpec, decode_init_boot_for_repack, repack_boot_v4_ramdisk};
use qhen_bootimg::{CpioEntry, decode_init_boot_cpio, find_cpio_entry, verify_boot_v4_avbf_footer};

use crate::error::{PatchError, PatchResult};
use crate::otacerts::{
    RECOVERY_OTACERTS_CPIO_PATH, merge_otacerts_zip, normalize_cert_pem, zip_contains_cert_sha256,
};
use crate::recovery_unlock::{
    RecoveryUnlockOutcome, RecoveryUsbMode, patch_recovery_unlock_entries,
    patch_recovery_usb_entries, require_cpio_entry_mut, verify_recovery_unlocked_entries,
    verify_recovery_usb_entries,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryPatchOutcome {
    pub orig_zip_len: usize,
    pub new_zip_len: usize,
    pub already_had_cert: bool,
    pub unlock: RecoveryUnlockOutcome,
    pub usb_rc_changed: bool,
}

/// Patches otacerts.zip (so recovery sideload trusts custom-signed OTA packages) together with
/// system/bin/init, prop.default, and init.recovery.qcom.rc (unlock state, permissive SELinux,
/// root ADB, and wired USB device mode) inside a decoded recovery CPIO list.
pub fn patch_recovery_cpio_entries(
    entries: &mut [CpioEntry],
    custom_cert_pem: &[u8],
    custom_cert_name: &str,
    keep_existing_otacerts: bool,
    usb_mode: RecoveryUsbMode,
) -> PatchResult<RecoveryPatchOutcome> {
    let ota_ent = require_cpio_entry_mut(entries, RECOVERY_OTACERTS_CPIO_PATH)?;
    let orig_zip_len = ota_ent.data.len();
    let (merged_zip, already_had_cert) = merge_otacerts_zip(
        Some(&ota_ent.data),
        custom_cert_pem,
        custom_cert_name,
        keep_existing_otacerts,
    )?;
    let new_zip_len = merged_zip.len();
    ota_ent.data = merged_zip;

    let unlock = patch_recovery_unlock_entries(entries)?;
    let usb_rc_changed = patch_recovery_usb_entries(entries, usb_mode)?;
    Ok(RecoveryPatchOutcome {
        orig_zip_len,
        new_zip_len,
        already_had_cert,
        unlock,
        usb_rc_changed,
    })
}

/// Re-parses a finalized recovery image buffer from scratch to verify Boot Header v4, CPIO patches,
/// otacerts.zip membership, and AVBf hash digest integrity.
pub fn verify_recovery_payload_and_footer(
    rec_buf: &[u8],
    expected_cert_pem: &[u8],
    expected_salt: Option<&[u8]>,
    usb_mode: RecoveryUsbMode,
    label: &str,
) -> PatchResult<(u32, AvbHashDescInfo)> {
    let target_sha = sha256_mem(&normalize_cert_pem(expected_cert_pem)?);
    let (ramdisk_sz, has_avbf, entries) = decode_init_boot_cpio(rec_buf, label)?;
    if !has_avbf {
        return Err(PatchError::NotFound(format!(
            "{label}: image is missing an AVBf footer"
        )));
    }

    let ota_entry = find_cpio_entry(&entries, RECOVERY_OTACERTS_CPIO_PATH).ok_or_else(|| {
        PatchError::NotFound(format!(
            "{label}: ramdisk missing {RECOVERY_OTACERTS_CPIO_PATH}"
        ))
    })?;
    if !zip_contains_cert_sha256(&ota_entry.data, &target_sha)? {
        return Err(PatchError::BadMessage(format!(
            "{label}: {RECOVERY_OTACERTS_CPIO_PATH} missing expected OTA certificate"
        )));
    }
    verify_recovery_unlocked_entries(&entries)?;
    verify_recovery_usb_entries(&entries, usb_mode)?;

    let desc = verify_boot_v4_avbf_footer(rec_buf, ramdisk_sz, label)?.ok_or_else(|| {
        PatchError::NotFound(format!("{label}: missing HASH descriptor in AVBf footer"))
    })?;
    if let Some(salt) = expected_salt
        && desc.salt != salt
    {
        return Err(PatchError::BadMessage(format!(
            "{label}: AVBf salt changed unexpectedly"
        )));
    }
    Ok((ramdisk_sz, desc))
}

#[cfg(feature = "recovery")]
#[derive(Clone, Copy, Debug)]
pub struct RecoveryPatchOpts<'a> {
    pub custom_cert_pem: &'a [u8],
    pub custom_cert_name: &'a str,
    pub keep_existing_otacerts: bool,
    pub fixed_partition: bool,
    /// Sign the AVBf footer with AOSP testkey_rsa4096 when true; otherwise leave it unsigned.
    pub sign_with_testkey: bool,
    pub rollback_index: u64,
    pub usb_mode: RecoveryUsbMode,
}

/// Patches a recovery Boot Header v4 image in memory and rebuilds its AVBf hash footer (re-signing
/// with AOSP testkey_rsa4096 when recovery is a chained AVB partition, or leaving it unsigned when
/// top-level vbmeta holds an inline HASH descriptor).
#[cfg(feature = "recovery")]
pub fn patch_recovery_buf(
    buf: &mut Vec<u8>,
    opts: RecoveryPatchOpts<'_>,
    label: &str,
) -> PatchResult<(RecoveryPatchOutcome, AvbHashDescInfo)> {
    let mut decoded = decode_init_boot_for_repack(buf, label)?;
    let desc_template = decoded.existing_hash.ok_or_else(|| {
        PatchError::NotFound(format!(
            "{label}: AVBf footer lacks readable HASH descriptor"
        ))
    })?;

    let outcome = patch_recovery_cpio_entries(
        &mut decoded.entries,
        opts.custom_cert_pem,
        opts.custom_cert_name,
        opts.keep_existing_otacerts,
        opts.usb_mode,
    )?;

    let footer = BootV4FooterSpec {
        template: &desc_template,
        extra_descs: &decoded.extra_descs,
        orig_container_end: decoded.orig_container_end,
        sign_with_testkey: opts.sign_with_testkey,
        rollback_index: opts.rollback_index,
    };
    let (ramdisk_sz, updated_desc) = repack_boot_v4_ramdisk(
        buf,
        decoded.entries,
        opts.fixed_partition,
        Some(&footer),
        label,
    )?;
    let updated_desc = updated_desc.ok_or_else(|| {
        PatchError::BadMessage(format!("{label}: AVBf footer missing after repack"))
    })?;

    let (verified_ram_sz, verified_desc) = verify_recovery_payload_and_footer(
        buf,
        opts.custom_cert_pem,
        Some(&desc_template.salt),
        opts.usb_mode,
        label,
    )?;
    if verified_ram_sz != ramdisk_sz || verified_desc != updated_desc {
        return Err(PatchError::BadMessage(format!(
            "{label}: AVBf recovery descriptor mismatch after repack"
        )));
    }
    Ok((outcome, verified_desc))
}
