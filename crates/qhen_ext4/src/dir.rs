//! Ext4 linear directory entry iteration, insertion, removal, and block packing.

use crate::EXT4_INCOMPAT_FILETYPE;
use crate::csum::{
    EXT4_FT_DIR, EXT4_FT_DIR_CSUM, EXT4_FT_UNKNOWN, EXT4_INDEX_FL, read_le16, read_le32,
    sb_has_metadata_csum, sb_incompat, update_dir_block_checksum, write_le16, write_le32,
};
use crate::error::{Ext4Error, Ext4Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntryInfo {
    pub inode: u32,
    pub file_type: u8,
    pub name: Vec<u8>,
}

fn align4(val: usize) -> usize {
    (val + 3) & !3
}

pub fn dir_entry_needed_len(name_len: usize) -> usize {
    align4(8 + name_len)
}

fn usable_block_end(sb: &[u8; 1024], bsize: usize) -> usize {
    if sb_has_metadata_csum(sb) && bsize >= 12 {
        bsize - 12
    } else {
        bsize
    }
}

fn stored_file_type(sb: &[u8; 1024], ft: u8) -> u8 {
    if (sb_incompat(sb) & EXT4_INCOMPAT_FILETYPE) != 0 {
        ft
    } else {
        EXT4_FT_UNKNOWN
    }
}

pub fn dir_uses_htree(inode: &[u8]) -> bool {
    (read_le32(inode, 0x20) & EXT4_INDEX_FL) != 0
}

fn write_dir_entry_fields(
    slot: &mut [u8],
    child_ino: u32,
    rec_len: u16,
    file_type: u8,
    name: &[u8],
) {
    write_le32(slot, 0, child_ino);
    write_le16(slot, 4, rec_len);
    slot[6] = name.len() as u8;
    slot[7] = file_type;
    slot[8..8 + name.len()].copy_from_slice(name);
    if slot.len() > 8 + name.len() {
        slot[8 + name.len()..].fill(0);
    }
}

pub fn parse_dir_block_entries(
    sb: &[u8; 1024],
    blk: &[u8],
    out: &mut Vec<DirEntryInfo>,
) -> Ext4Result<()> {
    let limit = usable_block_end(sb, blk.len());
    let mut off = 0_usize;
    while off + 8 <= limit {
        let ino = read_le32(blk, off);
        let rec_len = read_le16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        let file_type = blk[off + 7];
        if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > blk.len() {
            return Err(Ext4Error::Io(libc::EIO));
        }
        if ino != 0 && file_type != EXT4_FT_DIR_CSUM {
            if off + 8 + name_len > off + rec_len {
                return Err(Ext4Error::Io(libc::EIO));
            }
            out.push(DirEntryInfo {
                inode: ino,
                file_type,
                name: blk[off + 8..off + 8 + name_len].to_vec(),
            });
        }
        off += rec_len;
        if off >= limit {
            break;
        }
    }
    Ok(())
}

pub fn init_empty_dir_block(
    sb: &[u8; 1024],
    dir_ino: u32,
    dir_gen: u32,
    parent_ino: u32,
    blk: &mut [u8],
) {
    blk.fill(0);
    let limit = usable_block_end(sb, blk.len());
    let ft_dir = stored_file_type(sb, EXT4_FT_DIR);

    write_dir_entry_fields(&mut blk[..12], dir_ino, 12, ft_dir, b".");
    write_dir_entry_fields(
        &mut blk[12..limit],
        parent_ino,
        (limit - 12) as u16,
        ft_dir,
        b"..",
    );
    update_dir_block_checksum(sb, dir_ino, dir_gen, blk);
}

pub fn try_insert_into_dir_block(
    sb: &[u8; 1024],
    dir_ino: u32,
    dir_gen: u32,
    blk: &mut [u8],
    child_ino: u32,
    file_type: u8,
    name: &[u8],
) -> Ext4Result<bool> {
    let needed = dir_entry_needed_len(name.len());
    let limit = usable_block_end(sb, blk.len());
    let ft = stored_file_type(sb, file_type);

    let mut off = 0_usize;
    while off + 8 <= limit {
        let cur_ino = read_le32(blk, off);
        let rec_len = read_le16(blk, off + 4) as usize;
        let cur_name_len = blk[off + 6] as usize;
        if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > blk.len() {
            return Err(Ext4Error::Io(libc::EIO));
        }
        let effective_rec = rec_len.min(limit.saturating_sub(off));
        if cur_ino == 0 && effective_rec >= needed {
            write_dir_entry_fields(
                &mut blk[off..off + effective_rec],
                child_ino,
                effective_rec as u16,
                ft,
                name,
            );
            update_dir_block_checksum(sb, dir_ino, dir_gen, blk);
            return Ok(true);
        }
        if cur_ino != 0 {
            let actual = align4(8 + cur_name_len);
            if effective_rec >= actual + needed {
                write_le16(blk, off + 4, actual as u16);
                let new_rec = effective_rec - actual;
                write_dir_entry_fields(
                    &mut blk[off + actual..off + actual + new_rec],
                    child_ino,
                    new_rec as u16,
                    ft,
                    name,
                );
                update_dir_block_checksum(sb, dir_ino, dir_gen, blk);
                return Ok(true);
            }
        }
        off += rec_len;
    }
    Ok(false)
}

pub fn init_dir_block_with_entry(
    sb: &[u8; 1024],
    dir_ino: u32,
    dir_gen: u32,
    child_ino: u32,
    file_type: u8,
    name: &[u8],
    blk: &mut [u8],
) {
    blk.fill(0);
    let limit = usable_block_end(sb, blk.len());
    let ft = stored_file_type(sb, file_type);
    write_dir_entry_fields(&mut blk[..limit], child_ino, limit as u16, ft, name);
    update_dir_block_checksum(sb, dir_ino, dir_gen, blk);
}

pub fn remove_from_dir_block(
    sb: &[u8; 1024],
    dir_ino: u32,
    dir_gen: u32,
    blk: &mut [u8],
    target_name: &[u8],
) -> Ext4Result<Option<u32>> {
    let limit = usable_block_end(sb, blk.len());
    let mut off = 0_usize;
    let mut prev_off: Option<usize> = None;

    while off + 8 <= limit {
        let cur_ino = read_le32(blk, off);
        let rec_len = read_le16(blk, off + 4) as usize;
        let name_len = blk[off + 6] as usize;
        if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > blk.len() {
            return Err(Ext4Error::Io(libc::EIO));
        }
        if cur_ino != 0
            && off + 8 + name_len <= off + rec_len
            && &blk[off + 8..off + 8 + name_len] == target_name
        {
            if let Some(prev) = prev_off {
                let prev_rec = read_le16(blk, prev + 4) as usize;
                write_le16(blk, prev + 4, (prev_rec + rec_len) as u16);
                blk[off..off + rec_len].fill(0);
            } else {
                write_le32(blk, off, 0);
                blk[off + 6] = 0;
                blk[off + 7] = 0;
                if rec_len > 8 {
                    blk[off + 8..off + rec_len].fill(0);
                }
            }
            update_dir_block_checksum(sb, dir_ino, dir_gen, blk);
            return Ok(Some(cur_ino));
        }
        prev_off = Some(off);
        off += rec_len;
    }
    Ok(None)
}

pub fn pack_linear_dir_blocks(
    sb: &[u8; 1024],
    dir_ino: u32,
    dir_gen: u32,
    block_size: usize,
    entries: &[DirEntryInfo],
) -> Vec<Vec<u8>> {
    let limit = usable_block_end(sb, block_size);
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut cur = vec![0_u8; block_size];
    let mut cur_used = 0_usize;
    let mut last_entry_off: Option<usize> = None;

    let finalize_block = |blk: &mut [u8], last_off: usize| {
        write_le16(blk, last_off + 4, (limit - last_off) as u16);
        update_dir_block_checksum(sb, dir_ino, dir_gen, blk);
    };

    for entry in entries {
        let needed = dir_entry_needed_len(entry.name.len());
        if cur_used + needed > limit
            && let Some(last_off) = last_entry_off
        {
            finalize_block(&mut cur, last_off);
            blocks.push(cur);
            cur = vec![0_u8; block_size];
            cur_used = 0;
        }
        let ft = stored_file_type(sb, entry.file_type);
        write_dir_entry_fields(
            &mut cur[cur_used..cur_used + needed],
            entry.inode,
            needed as u16,
            ft,
            &entry.name,
        );
        last_entry_off = Some(cur_used);
        cur_used += needed;
    }

    if let Some(last_off) = last_entry_off {
        finalize_block(&mut cur, last_off);
        blocks.push(cur);
    }
    blocks
}
