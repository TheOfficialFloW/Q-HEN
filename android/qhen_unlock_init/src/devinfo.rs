//! Qualcomm KMTB DeviceInfo binary wrapper and RPMB provisioning helper.

use qhen_avb::{
    KMTB_DEVINFO_MAGIC, KMTB_IS_UNLOCKED_OFF, KMTB_MAX_USER_PUBKEY_LEN, KMTB_ROLLBACK_INDEX_OFF,
    KMTB_ROLLBACK_SLOTS, KMTB_STATE_BYTES, KMTB_USER_PUBKEY_LEN_OFF, KMTB_USER_PUBKEY_OFF,
    TESTKEY_RSA4096_AVB_PUBKEY,
};
use qhen_sys::{read_u32_le, read_u64_le, write_u32_le, write_u64_le};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawDeviceInfo {
    bytes: [u8; KMTB_STATE_BYTES],
}

impl RawDeviceInfo {
    pub fn from_bytes(bytes: [u8; KMTB_STATE_BYTES]) -> Result<Self, String> {
        if &bytes[..KMTB_DEVINFO_MAGIC.len()] != KMTB_DEVINFO_MAGIC {
            return Err("invalid KMTB ANDROID-BOOT! magic".to_owned());
        }
        let pk_len = read_u32_le(&bytes, KMTB_USER_PUBKEY_LEN_OFF) as usize;
        if pk_len > KMTB_MAX_USER_PUBKEY_LEN {
            return Err("corrupt user_public_key_length in KMTB".to_owned());
        }
        Ok(Self { bytes })
    }

    pub fn into_bytes(self) -> [u8; KMTB_STATE_BYTES] {
        self.bytes
    }

    pub fn is_unlocked(&self) -> bool {
        self.bytes[KMTB_IS_UNLOCKED_OFF] != 0
    }

    pub fn set_unlocked(&mut self, unlocked: bool) {
        self.bytes[KMTB_IS_UNLOCKED_OFF] = u8::from(unlocked);
    }

    pub fn user_public_key(&self) -> &[u8] {
        let len = (read_u32_le(&self.bytes, KMTB_USER_PUBKEY_LEN_OFF) as usize)
            .min(KMTB_MAX_USER_PUBKEY_LEN);
        &self.bytes[KMTB_USER_PUBKEY_OFF..KMTB_USER_PUBKEY_OFF + len]
    }

    pub fn set_user_public_key(&mut self, key: &[u8]) -> Result<(), String> {
        if key.is_empty() || key.len() > KMTB_MAX_USER_PUBKEY_LEN {
            return Err(format!(
                "user key size invalid ({} B; max {KMTB_MAX_USER_PUBKEY_LEN} B)",
                key.len()
            ));
        }
        write_u32_le(&mut self.bytes, KMTB_USER_PUBKEY_LEN_OFF, key.len() as u32);
        let pub_end = KMTB_USER_PUBKEY_OFF + KMTB_MAX_USER_PUBKEY_LEN;
        self.bytes[KMTB_USER_PUBKEY_OFF..pub_end].fill(0);
        self.bytes[KMTB_USER_PUBKEY_OFF..KMTB_USER_PUBKEY_OFF + key.len()].copy_from_slice(key);
        Ok(())
    }

    pub fn rollback_index(&self, loc: usize) -> Result<u64, String> {
        if loc >= KMTB_ROLLBACK_SLOTS {
            return Err("rollback index location out of range".to_owned());
        }
        Ok(read_u64_le(&self.bytes, KMTB_ROLLBACK_INDEX_OFF + loc * 8))
    }

    pub fn set_rollback_index(&mut self, loc: usize, val: u64) -> Result<(), String> {
        if loc >= KMTB_ROLLBACK_SLOTS {
            return Err("rollback index location out of range".to_owned());
        }
        write_u64_le(&mut self.bytes, KMTB_ROLLBACK_INDEX_OFF + loc * 8, val);
        Ok(())
    }
}

pub type RawKmtbMutator<'a> = dyn FnMut(&mut [u8; KMTB_STATE_BYTES]) -> Result<bool, String> + 'a;
pub type RawKmtbTransport<'a> =
    dyn FnMut(&mut RawKmtbMutator<'_>) -> Result<[u8; KMTB_STATE_BYTES], String> + 'a;

/// Sets is_unlocked = 1, installs TESTKEY_RSA4096_AVB_PUBKEY, and clears all 32 rollback slots
/// through the provided raw KMTB read-modify-write transport closure.
pub fn provision_unlock_and_testkey_with(
    mutate_raw: &mut RawKmtbTransport<'_>,
) -> Result<(), String> {
    let updated = mutate_raw(&mut |raw| {
        let mut info = RawDeviceInfo::from_bytes(*raw)?;
        info.set_unlocked(true);
        info.set_user_public_key(&TESTKEY_RSA4096_AVB_PUBKEY)?;
        for loc in 0..KMTB_ROLLBACK_SLOTS {
            info.set_rollback_index(loc, 0)?;
        }
        *raw = info.into_bytes();
        Ok(true)
    })?;
    let _ = RawDeviceInfo::from_bytes(updated)?;
    Ok(())
}
