//! Ext4 Castagnoli CRC-32C checksums, sparse-super checks, and volume label inspection.

use crate::error::{Ext4Error, Ext4Result};
use crate::{
    EXT4_RO_COMPAT_METADATA_CSUM, EXT4_SUPER_MAGIC, EXT4_SUPERBLOCK_OFF, EXT4_SUPERBLOCK_SIZE,
    EXT4_VOLUME_NAME_LEN, Ext4Read, read_u16_le, read_u32_le, write_u32_le,
};

const CRC32C_CASTAGNOLI_POLY: u32 = 0x82f6_3b78;

const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0_u32; 256];
    let mut i = 0_usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg() & CRC32C_CASTAGNOLI_POLY;
            crc = (crc >> 1) ^ mask;
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Compute uninverted Castagnoli CRC-32C starting from initial.
pub fn crc32c_raw(initial: u32, data: &[u8]) -> u32 {
    let mut crc = initial;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    crc
}

pub fn update_superblock_checksum(sb: &mut [u8; EXT4_SUPERBLOCK_SIZE]) {
    if (read_u32_le(sb, 0x64) & EXT4_RO_COMPAT_METADATA_CSUM) != 0 {
        let crc_val = crc32c_raw(u32::MAX, &sb[..0x3fc]);
        write_u32_le(sb, 0x3fc, crc_val);
    }
}

pub fn is_sparse_super_backup_group(group_idx: u32) -> bool {
    if group_idx <= 1 {
        return group_idx == 1;
    }
    [3_u32, 5, 7].into_iter().any(|prime| {
        let mut v = group_idx;
        while v.is_multiple_of(prime) {
            v /= prime;
        }
        v == 1
    })
}

pub fn read_volume_label(reader: &dyn Ext4Read) -> Ext4Result<String> {
    let mut sb = [0_u8; 256];
    reader.read_at(EXT4_SUPERBLOCK_OFF, &mut sb)?;
    if read_u16_le(&sb, 0x38) != EXT4_SUPER_MAGIC {
        return Err(Ext4Error::InvalidArg);
    }
    let vol = &sb[0x78..0x78 + EXT4_VOLUME_NAME_LEN];
    let end = vol.iter().position(|&b| b == 0).unwrap_or(vol.len());
    Ok(String::from_utf8_lossy(&vol[..end]).into_owned())
}
