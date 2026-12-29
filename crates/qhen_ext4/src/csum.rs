//! Ext4 superblock field helpers and CRC16/CRC32C metadata checksum updaters.

use crate::superblock::{crc32c_raw, is_sparse_super_backup_group};
use crate::{EXT4_INCOMPAT_64BIT, EXT4_INCOMPAT_CSUM_SEED, EXT4_RO_COMPAT_METADATA_CSUM};
pub use qhen_sys::{
    read_u16_le as read_le16, read_u32_le as read_le32, write_u16_le as write_le16,
    write_u32_le as write_le32,
};

pub const EXT4_COMPAT_RESIZE_INODE: u32 = 0x0010;

pub const EXT4_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const EXT4_RO_COMPAT_GDT_CSUM: u32 = 0x0010;
pub const EXT4_RO_COMPAT_EXTRA_ISIZE: u32 = 0x0040;
pub const EXT4_RO_COMPAT_SPARSE_SUPER2: u32 = 0x0200;

pub const EXT4_BG_INODE_UNINIT: u16 = 0x0001;
pub const EXT4_BG_BLOCK_UNINIT: u16 = 0x0002;
pub const EXT4_BG_INODE_ZEROED: u16 = 0x0004;

pub const EXT4_INDEX_FL: u32 = 0x0000_1000;
pub const EXT4_HUGE_FILE_FL: u32 = 0x0004_0000;

pub const EXT4_VALID_FS: u16 = 0x0001;
pub const EXT4_ERROR_FS: u16 = 0x0002;

pub const EXT4_LINK_MAX: u16 = 65000;

pub const EXT4_FT_UNKNOWN: u8 = 0;
pub const EXT4_FT_REG_FILE: u8 = 1;
pub const EXT4_FT_DIR: u8 = 2;
pub const EXT4_FT_SYMLINK: u8 = 7;
pub const EXT4_FT_DIR_CSUM: u8 = 0xde;

pub const EXT4_S_IFLNK: u16 = 0xa000;

pub fn split_u64_lo_hi_32(val: u64) -> (u32, u32) {
    (val as u32, (val >> 32) as u32)
}

pub fn join_u32_lo_hi_64(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

pub fn sb_compat(sb: &[u8; 1024]) -> u32 {
    read_le32(sb, 0x5c)
}

pub fn sb_incompat(sb: &[u8; 1024]) -> u32 {
    read_le32(sb, 0x60)
}

pub fn sb_ro_compat(sb: &[u8; 1024]) -> u32 {
    read_le32(sb, 0x64)
}

pub fn sb_has_64bit(sb: &[u8; 1024]) -> bool {
    (sb_incompat(sb) & EXT4_INCOMPAT_64BIT) != 0
}

pub fn sb_has_metadata_csum(sb: &[u8; 1024]) -> bool {
    (sb_ro_compat(sb) & EXT4_RO_COMPAT_METADATA_CSUM) != 0
}

pub fn sb_has_gdt_csum(sb: &[u8; 1024]) -> bool {
    (sb_ro_compat(sb) & EXT4_RO_COMPAT_GDT_CSUM) != 0
}

pub fn sb_desc_size(sb: &[u8; 1024]) -> usize {
    if !sb_has_64bit(sb) {
        return 32;
    }
    (read_le16(sb, 0xfe) as usize).max(64)
}

pub fn sb_block_size(sb: &[u8; 1024]) -> usize {
    1024_usize << read_le32(sb, 0x18)
}

pub fn sb_blocks_count(sb: &[u8; 1024]) -> u64 {
    let low = read_le32(sb, 0x04);
    let high = if sb_has_64bit(sb) {
        read_le32(sb, 0x150)
    } else {
        0
    };
    join_u32_lo_hi_64(low, high)
}

pub fn sb_set_free_blocks_count(sb: &mut [u8; 1024], count: u64) {
    let (low, high) = split_u64_lo_hi_32(count);
    write_le32(sb, 0x0c, low);
    if sb_has_64bit(sb) {
        write_le32(sb, 0x158, high);
    }
}

pub fn sb_is_backup_group(sb: &[u8; 1024], group_idx: u32) -> bool {
    if group_idx == 0 {
        return false;
    }
    let ro_compat = sb_ro_compat(sb);
    if (ro_compat & EXT4_RO_COMPAT_SPARSE_SUPER2) != 0 {
        return group_idx == read_le32(sb, 0x200) || group_idx == read_le32(sb, 0x204);
    }
    if (ro_compat & EXT4_RO_COMPAT_SPARSE_SUPER) != 0 {
        return is_sparse_super_backup_group(group_idx);
    }
    true
}

/// Compute CRC-16/IBM (reflected poly 0xa001) for legacy uninit_bg group descriptors.
pub fn crc16_ibm(mut crc: u16, data: &[u8]) -> u16 {
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

pub fn csum_seed(sb: &[u8; 1024]) -> u32 {
    if (sb_incompat(sb) & EXT4_INCOMPAT_CSUM_SEED) != 0 {
        read_le32(sb, 0x270)
    } else {
        crc32c_raw(!0_u32, &sb[0x68..0x78])
    }
}

pub fn compute_bitmap_csum(sb: &[u8; 1024], valid_bytes: &[u8]) -> u32 {
    if sb_has_metadata_csum(sb) {
        crc32c_raw(csum_seed(sb), valid_bytes)
    } else {
        0
    }
}

pub fn update_group_desc_checksum(sb: &[u8; 1024], group_idx: u32, desc: &mut [u8]) {
    let dsize = sb_desc_size(sb);
    if sb_has_metadata_csum(sb) {
        let mut crc = crc32c_raw(csum_seed(sb), &group_idx.to_le_bytes());
        crc = crc32c_raw(crc, &desc[0..0x1e]);
        crc = crc32c_raw(crc, &[0_u8; 2]);
        if dsize > 0x20 {
            crc = crc32c_raw(crc, &desc[0x20..dsize]);
        }
        write_le16(desc, 0x1e, (crc & 0xffff) as u16);
    } else if sb_has_gdt_csum(sb) {
        let mut crc = crc16_ibm(0xffff, &sb[0x68..0x78]);
        crc = crc16_ibm(crc, &group_idx.to_le_bytes());
        crc = crc16_ibm(crc, &desc[0..0x1e]);
        if dsize > 0x20 {
            crc = crc16_ibm(crc, &desc[0x20..dsize]);
        }
        write_le16(desc, 0x1e, crc);
    }
}

pub fn update_inode_checksum(sb: &[u8; 1024], ino: u32, inode_buf: &mut [u8]) {
    if !sb_has_metadata_csum(sb) {
        return;
    }
    let inode_size = read_le16(sb, 0x58) as usize;
    let zero2 = [0_u8; 2];
    let mut crc = crc32c_raw(csum_seed(sb), &ino.to_le_bytes());
    crc = crc32c_raw(crc, &inode_buf[0x64..0x68]);
    crc = crc32c_raw(crc, &inode_buf[0..0x7c]);
    crc = crc32c_raw(crc, &zero2);
    if inode_size > 128 {
        crc = crc32c_raw(crc, &inode_buf[0x7e..0x82]);
        crc = crc32c_raw(crc, &zero2);
        crc = crc32c_raw(crc, &inode_buf[0x84..inode_size]);
    } else {
        crc = crc32c_raw(crc, &inode_buf[0x7e..128]);
    }
    write_le16(inode_buf, 0x7c, (crc & 0xffff) as u16);
    if inode_size > 128 && read_le16(inode_buf, 0x80) >= 4 {
        write_le16(inode_buf, 0x82, ((crc >> 16) & 0xffff) as u16);
    }
}

pub fn update_extent_block_checksum(
    sb: &[u8; 1024],
    ino: u32,
    generation: u32,
    blk: &mut [u8],
    max_entries: u16,
) {
    if !sb_has_metadata_csum(sb) {
        return;
    }
    let tail_off = 12_usize + (max_entries as usize) * 12;
    if tail_off + 4 > blk.len() {
        return;
    }
    let mut crc = crc32c_raw(csum_seed(sb), &ino.to_le_bytes());
    crc = crc32c_raw(crc, &generation.to_le_bytes());
    crc = crc32c_raw(crc, &blk[0..tail_off]);
    write_le32(blk, tail_off, crc);
}

pub fn update_dir_block_checksum(sb: &[u8; 1024], dir_ino: u32, dir_gen: u32, blk: &mut [u8]) {
    if !sb_has_metadata_csum(sb) {
        return;
    }
    let tail_off = blk.len() - 12;
    write_le32(blk, tail_off, 0);
    write_le16(blk, tail_off + 4, 12);
    blk[tail_off + 6] = 0;
    blk[tail_off + 7] = EXT4_FT_DIR_CSUM;
    let mut crc = crc32c_raw(csum_seed(sb), &dir_ino.to_le_bytes());
    crc = crc32c_raw(crc, &dir_gen.to_le_bytes());
    crc = crc32c_raw(crc, &blk[0..tail_off]);
    write_le32(blk, tail_off + 8, crc);
}

pub fn update_xattr_block_checksum(sb: &[u8; 1024], phys_block: u64, blk: &mut [u8]) {
    if !sb_has_metadata_csum(sb) {
        return;
    }
    write_le32(blk, 0x10, 0);
    let mut crc = crc32c_raw(csum_seed(sb), &phys_block.to_le_bytes());
    crc = crc32c_raw(crc, blk);
    write_le32(blk, 0x10, crc);
}
