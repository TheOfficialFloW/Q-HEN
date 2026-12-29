//! AVB 1.x header inspection, descriptor parsing, RPMB Keymaster state, and optional signing.

pub mod desc;
pub mod error;
#[cfg(feature = "sign")]
mod fec;
pub mod header;
pub mod kmtb;
#[cfg(feature = "sign")]
pub mod sign;
pub mod storage;
pub mod testkeys;

pub use desc::*;
pub use error::{AvbError, AvbResult};
pub use header::*;
pub use kmtb::*;
#[cfg(feature = "sign")]
pub use sign::*;
pub use storage::*;
pub use testkeys::stock_keys::*;
pub use testkeys::{
    AOSP_TESTKEY_RSA4096_SHA256, AOSP_TESTKEY_X509_SHA256, TESTKEY_RSA4096_AVB_PUBKEY,
    TESTKEY_X509_PEM, describe_avb_pubkey,
};

pub use qhen_sys::{
    hex_encode, sha256_bytes as sha256_mem, sha256_fd_range, sha256_fd_range_salted, sha256_pair,
};
use subtle::ConstantTimeEq;

pub const AVB_IMAGE_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_FOOTER_MAGIC: &[u8; 4] = b"AVBf";

pub const AVB_BLOCK_SIZE: u64 = 4096;
pub const AVB_HEADER_SIZE: usize = 256;
pub const AVB_FOOTER_SIZE: usize = 64;
pub const AVB_DESC_HEADER_SIZE: usize = 16;
pub const AVB_TAG_PROPERTY_DESC: u64 = 0;
pub const AVB_TAG_HASHTREE_DESC: u64 = 1;
pub const AVB_TAG_HASH_DESC: u64 = 2;
pub const AVB_TAG_CHAIN_PARTITION_DESC: u64 = 4;
pub const AVB_PROP_DESC_FIXED_SIZE: usize = 32;
pub const AVB_HASHTREE_DESC_FIXED_SIZE: usize = 180;
pub const AVB_HASH_DESC_FIXED_SIZE: usize = 132;
pub const AVB_CHAIN_DESC_FIXED_SIZE: usize = 92;

pub const KMTB_HALF_SECTOR_COUNT: u16 = 16;
pub const KMTB_DEVINFO_MAGIC: &[u8; 13] = b"ANDROID-BOOT!";
pub const KMTB_STATE_BYTES: usize = 4096;
pub const KMTB_IS_UNLOCKED_OFF: usize = 0x0d;
pub const KMTB_IS_UNLOCK_CRITICAL_OFF: usize = 0x0e;
pub const KMTB_USER_PUBKEY_LEN_OFF: usize = 0x94;
pub const KMTB_USER_PUBKEY_OFF: usize = 0x98;
pub const KMTB_MAX_USER_PUBKEY_LEN: usize = 2048;
pub const KMTB_ROLLBACK_INDEX_OFF: usize = 2200;
pub const KMTB_ROLLBACK_SLOTS: usize = 32;

const _: () = {
    assert!((KMTB_HALF_SECTOR_COUNT as usize) * 256 >= KMTB_STATE_BYTES);
    assert!(KMTB_STATE_BYTES >= KMTB_ROLLBACK_INDEX_OFF + KMTB_ROLLBACK_SLOTS * 8);
    assert!(KMTB_HALF_SECTOR_COUNT <= 16);
};

/// Constant-time slice equality check.
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}
