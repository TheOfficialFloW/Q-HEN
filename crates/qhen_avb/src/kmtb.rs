//! Qualcomm Keymaster/RPMB kmtb (ANDROID-BOOT!) device state parser and reader.

use qhen_sys::{RPMB_DATA_BYTES, RpmbReader, read_u16_le, read_u32_le, read_u64_le};

use crate::error::{AvbError, AvbResult};
use crate::testkeys::{TESTKEY_RSA4096_AVB_PUBKEY, describe_avb_pubkey};
use crate::{
    KMTB_DEVINFO_MAGIC, KMTB_HALF_SECTOR_COUNT, KMTB_IS_UNLOCK_CRITICAL_OFF, KMTB_IS_UNLOCKED_OFF,
    KMTB_MAX_USER_PUBKEY_LEN, KMTB_ROLLBACK_INDEX_OFF, KMTB_ROLLBACK_SLOTS, KMTB_STATE_BYTES,
    KMTB_USER_PUBKEY_LEN_OFF, KMTB_USER_PUBKEY_OFF, ct_eq, hex_encode, sha256_mem,
};

const RPMB_DEFAULT_KMTB_HALF_SECTOR: u16 = 0x03a8;
const PTBL_HEADER_BYTES: usize = 16;
const PTBL_ENTRY_BYTES: usize = 16;
// QSEE PTBL v0x00010200 spans 8 half-sectors (2048 B): 16-byte header plus up to 127 entries.
const PTBL_MAX_HALF_SECTORS: usize = 8;
const PTBL_MAX_ENTRIES: usize =
    (PTBL_MAX_HALF_SECTORS * RPMB_DATA_BYTES - PTBL_HEADER_BYTES) / PTBL_ENTRY_BYTES;
const PTBL_FIRST_SECTOR_ENTRIES: usize = (RPMB_DATA_BYTES - PTBL_HEADER_BYTES) / PTBL_ENTRY_BYTES;

#[derive(Clone, Debug)]
pub struct KmtbDeviceInfo {
    pub is_unlocked: u8,
    pub is_unlock_critical: u8,
    pub user_public_key: Vec<u8>,
    pub rollback_index: [u64; KMTB_ROLLBACK_SLOTS],
}

impl KmtbDeviceInfo {
    pub fn user_pubkey_sha256_hex(&self) -> Option<String> {
        if self.user_public_key.is_empty() || self.user_public_key.iter().all(|&b| b == 0) {
            return None;
        }
        Some(hex_encode(&sha256_mem(&self.user_public_key)))
    }

    pub fn is_unlocked_with_testkey_rsa4096(&self) -> bool {
        self.is_unlocked != 0
            && self.user_public_key.len() == TESTKEY_RSA4096_AVB_PUBKEY.len()
            && ct_eq(&self.user_public_key, &TESTKEY_RSA4096_AVB_PUBKEY)
    }

    /// Verifies the device is unlocked in RPMB and provisioned with AOSP testkey_rsa4096,
    /// without restricting rollback_index slots to zero.
    pub fn check_unlocked_with_testkey(&self) -> Result<(), String> {
        if self.is_unlocked == 0 {
            return Err(
                "device is LOCKED in RPMB (is_unlocked: 0); unlock and provision \
                 testkey_rsa4096 first"
                    .to_owned(),
            );
        }
        if !self.is_unlocked_with_testkey_rsa4096() {
            let got_sha = self.user_pubkey_sha256_hex();
            let got_desc = got_sha
                .as_deref()
                .map(describe_avb_pubkey)
                .unwrap_or("unset");
            return Err(format!(
                "RPMB user_public_key is NOT testkey_rsa4096 (got: {got_desc}, length: {} B; \
                 expected: {})",
                self.user_public_key.len(),
                TESTKEY_RSA4096_AVB_PUBKEY.len()
            ));
        }
        Ok(())
    }

    pub fn check_unlocked_testkey_and_zero_rollback(&self) -> Result<(), String> {
        self.check_unlocked_with_testkey()?;
        if let Some((slot_idx, &rb_val)) = self
            .rollback_index
            .iter()
            .enumerate()
            .find(|&(_, &val)| val != 0)
        {
            return Err(format!(
                "RPMB rollback_index[{slot_idx}] is {rb_val} (expected 0)"
            ));
        }
        Ok(())
    }
}

pub fn parse_kmtb_device_info(kmtb: &[u8]) -> AvbResult<KmtbDeviceInfo> {
    if kmtb.len() < KMTB_ROLLBACK_INDEX_OFF + KMTB_ROLLBACK_SLOTS * 8
        || &kmtb[..13] != KMTB_DEVINFO_MAGIC
    {
        return Err(AvbError::CorruptData);
    }

    let pk_len = read_u32_le(kmtb, KMTB_USER_PUBKEY_LEN_OFF) as usize;
    if pk_len > KMTB_MAX_USER_PUBKEY_LEN {
        return Err(AvbError::CorruptData);
    }

    let mut rollback_index = [0_u64; KMTB_ROLLBACK_SLOTS];
    for (idx, slot) in rollback_index.iter_mut().enumerate() {
        *slot = read_u64_le(kmtb, KMTB_ROLLBACK_INDEX_OFF + idx * 8);
    }

    Ok(KmtbDeviceInfo {
        is_unlocked: kmtb[KMTB_IS_UNLOCKED_OFF],
        is_unlock_critical: kmtb[KMTB_IS_UNLOCK_CRITICAL_OFF],
        user_public_key: kmtb[KMTB_USER_PUBKEY_OFF..KMTB_USER_PUBKEY_OFF + pk_len].to_vec(),
        rollback_index,
    })
}

fn find_btmk_half_sector(ptbl: &[u8], start_idx: usize, end_idx: usize) -> Option<u16> {
    for idx in start_idx..end_idx {
        let off = PTBL_HEADER_BYTES + idx * PTBL_ENTRY_BYTES;
        if off + 6 > ptbl.len() {
            break;
        }
        if &ptbl[off..off + 4] == b"BTMK" {
            let start_sec_512 = read_u16_le(ptbl, off + 4);
            let half_sec = if start_sec_512 != 0 {
                start_sec_512.saturating_mul(2)
            } else {
                RPMB_DEFAULT_KMTB_HALF_SECTOR
            };
            return Some(half_sec);
        }
    }
    None
}

fn lookup_kmtb_half_sector(reader: &dyn RpmbReader) -> u16 {
    let Ok(mut ptbl) = reader.read_half_sectors(0, 1) else {
        return RPMB_DEFAULT_KMTB_HALF_SECTOR;
    };
    if ptbl.len() < PTBL_HEADER_BYTES || &ptbl[..4] != b"PTBL" {
        return RPMB_DEFAULT_KMTB_HALF_SECTOR;
    }

    let num_parts = (read_u32_le(&ptbl, 12) as usize).min(PTBL_MAX_ENTRIES);
    let first_end = num_parts.min(PTBL_FIRST_SECTOR_ENTRIES);
    if let Some(half_sec) = find_btmk_half_sector(&ptbl, 0, first_end) {
        return half_sec;
    }
    if num_parts <= PTBL_FIRST_SECTOR_ENTRIES || ptbl.len() < RPMB_DATA_BYTES {
        return RPMB_DEFAULT_KMTB_HALF_SECTOR;
    }

    // Read only the remaining PTBL half-sectors needed to cover num_parts (up to 7 more).
    let needed_bytes = PTBL_HEADER_BYTES + num_parts * PTBL_ENTRY_BYTES;
    let total_half_secs = needed_bytes
        .div_ceil(RPMB_DATA_BYTES)
        .min(PTBL_MAX_HALF_SECTORS);
    let extra_half_secs = (total_half_secs - 1) as u16;
    let Ok(extra) = reader.read_half_sectors(1, extra_half_secs) else {
        return RPMB_DEFAULT_KMTB_HALF_SECTOR;
    };
    ptbl.truncate(RPMB_DATA_BYTES);
    ptbl.extend_from_slice(&extra);
    find_btmk_half_sector(&ptbl, PTBL_FIRST_SECTOR_ENTRIES, num_parts)
        .unwrap_or(RPMB_DEFAULT_KMTB_HALF_SECTOR)
}

pub fn rpmb_read_kmtb_raw(reader: &dyn RpmbReader) -> AvbResult<[u8; KMTB_STATE_BYTES]> {
    let kmtb_half_sec = lookup_kmtb_half_sector(reader);

    let kmtb = reader.read_half_sectors(kmtb_half_sec, KMTB_HALF_SECTOR_COUNT)?;
    if kmtb.len() < KMTB_STATE_BYTES {
        return Err(AvbError::Io(libc::EIO));
    }
    let mut raw = [0_u8; KMTB_STATE_BYTES];
    raw.copy_from_slice(&kmtb[..KMTB_STATE_BYTES]);
    Ok(raw)
}

pub fn rpmb_read_device_info(reader: &dyn RpmbReader) -> AvbResult<KmtbDeviceInfo> {
    parse_kmtb_device_info(&rpmb_read_kmtb_raw(reader)?)
}
