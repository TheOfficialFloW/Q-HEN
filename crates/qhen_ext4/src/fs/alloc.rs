//! Block/inode bitmaps, group descriptor accessors, and shared_blocks refcounting.

use std::collections::HashMap;

use crate::Ext4Storage;
use crate::csum::{
    EXT4_BG_BLOCK_UNINIT, EXT4_BG_INODE_UNINIT, EXT4_BG_INODE_ZEROED, compute_bitmap_csum,
    join_u32_lo_hi_64, read_le16, read_le32, sb_has_64bit, sb_has_metadata_csum,
    sb_is_backup_group, write_le16,
};
use crate::error::{Ext4Error, Ext4Result};
use crate::extent::{ExtentRun, read_inode_all_blocks};
use crate::fs::Ext4Fs;

impl<S: Ext4Storage> Ext4Fs<S> {
    pub(crate) fn gd_slice(&self, grp: u32) -> &[u8] {
        let off = (grp as usize) * self.desc_size;
        &self.gdt[off..off + self.desc_size]
    }

    pub(crate) fn gd_slice_mut(&mut self, grp: u32) -> &mut [u8] {
        let off = (grp as usize) * self.desc_size;
        &mut self.gdt[off..off + self.desc_size]
    }

    pub(crate) fn gd_u64(&self, grp: u32, lo_off: usize, hi_off: usize) -> u64 {
        let desc = self.gd_slice(grp);
        let low = read_le32(desc, lo_off);
        let high = if sb_has_64bit(&self.sb) {
            read_le32(desc, hi_off)
        } else {
            0
        };
        join_u32_lo_hi_64(low, high)
    }

    pub(crate) fn gd_count_u32(&self, grp: u32, lo_off: usize, hi_off: usize) -> u32 {
        let desc = self.gd_slice(grp);
        let low = u32::from(read_le16(desc, lo_off));
        let high = if sb_has_64bit(&self.sb) {
            u32::from(read_le16(desc, hi_off))
        } else {
            0
        };
        low | (high << 16)
    }

    pub(crate) fn gd_set_count_u32(&mut self, grp: u32, lo_off: usize, hi_off: usize, val: u32) {
        let is_64 = sb_has_64bit(&self.sb);
        let desc = self.gd_slice_mut(grp);
        write_le16(desc, lo_off, val as u16);
        if is_64 {
            write_le16(desc, hi_off, (val >> 16) as u16);
        }
    }

    pub(crate) fn gd_flags(&self, grp: u32) -> u16 {
        read_le16(self.gd_slice(grp), 0x12)
    }

    pub(crate) fn gd_set_flags(&mut self, grp: u32, flags: u16) {
        write_le16(self.gd_slice_mut(grp), 0x12, flags);
    }

    pub(crate) fn bg_block_bitmap(&self, grp: u32) -> u64 {
        self.gd_u64(grp, 0x00, 0x20)
    }

    pub(crate) fn bg_inode_bitmap(&self, grp: u32) -> u64 {
        self.gd_u64(grp, 0x04, 0x24)
    }

    pub(crate) fn bg_inode_table(&self, grp: u32) -> u64 {
        self.gd_u64(grp, 0x08, 0x28)
    }

    pub(crate) fn bg_free_blocks(&self, grp: u32) -> u32 {
        self.gd_count_u32(grp, 0x0c, 0x2c)
    }

    pub(crate) fn bg_set_free_blocks(&mut self, grp: u32, val: u32) {
        self.gd_set_count_u32(grp, 0x0c, 0x2c, val);
    }

    pub(crate) fn bg_free_inodes(&self, grp: u32) -> u32 {
        self.gd_count_u32(grp, 0x0e, 0x2e)
    }

    pub(crate) fn bg_set_free_inodes(&mut self, grp: u32, val: u32) {
        self.gd_set_count_u32(grp, 0x0e, 0x2e, val);
    }

    pub(crate) fn bg_used_dirs(&self, grp: u32) -> u32 {
        self.gd_count_u32(grp, 0x10, 0x30)
    }

    pub(crate) fn bg_set_used_dirs(&mut self, grp: u32, val: u32) {
        self.gd_set_count_u32(grp, 0x10, 0x30, val);
    }

    pub(crate) fn bg_itable_unused(&self, grp: u32) -> u32 {
        self.gd_count_u32(grp, 0x1c, 0x3c)
    }

    pub(crate) fn bg_set_itable_unused(&mut self, grp: u32, val: u32) {
        self.gd_set_count_u32(grp, 0x1c, 0x3c, val);
    }

    pub(crate) fn ensure_block_bitmap(&mut self, grp: u32) -> Ext4Result<&[u8]> {
        let gidx = grp as usize;
        if self.block_bitmaps[gidx].is_none() {
            let bm = if (self.gd_flags(grp) & EXT4_BG_BLOCK_UNINIT) != 0 {
                let mut bm = vec![0xff_u8; self.block_size];
                let glen = self.group_blocks_len(grp) as usize;
                for bit in 0..glen {
                    bm[bit >> 3] &= !(1_u8 << (bit & 7));
                }
                self.mark_group_own_metadata_in_bitmap(grp, &mut bm);
                bm
            } else {
                let blk = self.bg_block_bitmap(grp);
                self.read_block(blk)?
            };
            self.block_bitmaps[gidx] = Some(bm);
        }
        Ok(self.block_bitmaps[gidx].as_ref().unwrap())
    }

    fn mark_group_own_metadata_in_bitmap(&self, grp: u32, bm: &mut [u8]) {
        let gstart = self.group_start_block(grp);
        let glen = u64::from(self.group_blocks_len(grp));
        let mut mark = |phys: u64| {
            if phys >= gstart && phys < gstart + glen {
                let local = (phys - gstart) as usize;
                bm[local >> 3] |= 1_u8 << (local & 7);
            }
        };

        let gdt_blks = self.gdt_blocks_for_groups(self.num_groups);
        let res_blks = if self.has_resize_inode() {
            u64::from(read_le16(&self.sb, 0xce))
        } else {
            0
        };
        if grp == 0 || sb_is_backup_group(&self.sb, grp) {
            for off in 0..(1 + gdt_blks + res_blks) {
                mark(gstart + off);
            }
        }
        // Scan all groups because FLEX_BG can place another group's metadata in this group.
        let itable_len = self.inode_table_blocks_per_group();
        for other in 0..self.num_groups {
            mark(self.bg_block_bitmap(other));
            mark(self.bg_inode_bitmap(other));
            let it_start = self.bg_inode_table(other);
            for off in 0..itable_len {
                mark(it_start + off);
            }
        }
    }

    pub(crate) fn ensure_block_bitmap_mut(&mut self, grp: u32) -> Ext4Result<&mut Vec<u8>> {
        self.ensure_block_bitmap(grp)?;
        let flags = self.gd_flags(grp);
        if (flags & EXT4_BG_BLOCK_UNINIT) != 0 {
            self.gd_set_flags(grp, flags & !EXT4_BG_BLOCK_UNINIT);
        }
        let gidx = grp as usize;
        self.dirty_block_bitmaps[gidx] = true;
        Ok(self.block_bitmaps[gidx].as_mut().unwrap())
    }

    pub(crate) fn ensure_inode_bitmap(&mut self, grp: u32) -> Ext4Result<&[u8]> {
        let gidx = grp as usize;
        if self.inode_bitmaps[gidx].is_none() {
            let bm = if (self.gd_flags(grp) & EXT4_BG_INODE_UNINIT) != 0 {
                let mut bm = vec![0xff_u8; self.block_size];
                for bit in 0..(self.inodes_per_group as usize) {
                    bm[bit >> 3] &= !(1_u8 << (bit & 7));
                }
                bm
            } else {
                let blk = self.bg_inode_bitmap(grp);
                self.read_block(blk)?
            };
            self.inode_bitmaps[gidx] = Some(bm);
        }
        Ok(self.inode_bitmaps[gidx].as_ref().unwrap())
    }

    pub(crate) fn ensure_inode_bitmap_mut(&mut self, grp: u32) -> Ext4Result<&mut Vec<u8>> {
        self.ensure_inode_bitmap(grp)?;
        let flags = self.gd_flags(grp);
        if (flags & EXT4_BG_INODE_UNINIT) != 0 {
            if (flags & EXT4_BG_INODE_ZEROED) == 0 {
                let it_start = self.bg_inode_table(grp);
                let it_blks = self.inode_table_blocks_per_group();
                let zero_blk = vec![0_u8; self.block_size];
                for off in 0..it_blks {
                    self.write_block(it_start + off, &zero_blk)?;
                }
            }
            self.gd_set_flags(grp, (flags & !EXT4_BG_INODE_UNINIT) | EXT4_BG_INODE_ZEROED);
        }
        let gidx = grp as usize;
        self.dirty_inode_bitmaps[gidx] = true;
        Ok(self.inode_bitmaps[gidx].as_mut().unwrap())
    }

    pub(crate) fn is_inode_used(&mut self, ino: u32) -> Ext4Result<bool> {
        let (grp, bit) = self.inode_to_group(ino)?;
        let bm = self.ensure_inode_bitmap(grp)?;
        Ok(((bm[bit >> 3] >> (bit & 7)) & 1) != 0)
    }

    pub(crate) fn mark_block_used(&mut self, phys_blk: u64) -> Ext4Result<()> {
        let (grp, bit) = self.block_to_group(phys_blk)?;
        let bm = self.ensure_block_bitmap_mut(grp)?;
        if ((bm[bit >> 3] >> (bit & 7)) & 1) == 0 {
            bm[bit >> 3] |= 1_u8 << (bit & 7);
            let free_bg = self.bg_free_blocks(grp).saturating_sub(1);
            self.bg_set_free_blocks(grp, free_bg);
            if let Some(ref mut counts) = self.shared_refcounts {
                *counts.entry(phys_blk).or_insert(0) += 1;
            }
        }
        Ok(())
    }

    pub(crate) fn free_block_raw(&mut self, phys_blk: u64) -> Ext4Result<()> {
        let (grp, bit) = self.block_to_group(phys_blk)?;
        let bm = self.ensure_block_bitmap_mut(grp)?;
        if ((bm[bit >> 3] >> (bit & 7)) & 1) != 0 {
            bm[bit >> 3] &= !(1_u8 << (bit & 7));
            let free_bg = self.bg_free_blocks(grp) + 1;
            self.bg_set_free_blocks(grp, free_bg);
        }
        Ok(())
    }

    pub(crate) fn release_data_block(&mut self, phys_blk: u64) -> Ext4Result<()> {
        if let Some(ref mut counts) = self.shared_refcounts
            && let Some(cnt) = counts.get_mut(&phys_blk)
        {
            if *cnt > 1 {
                *cnt -= 1;
                return Ok(());
            }
            counts.remove(&phys_blk);
        }
        self.free_block_raw(phys_blk)
    }

    pub fn alloc_block(&mut self) -> Ext4Result<u64> {
        Ok(self.alloc_blocks(1)?[0].physical)
    }

    pub fn alloc_blocks(&mut self, needed: usize) -> Ext4Result<Vec<ExtentRun>> {
        let mut runs: Vec<ExtentRun> = Vec::new();
        let mut logical = 0_u32;
        while (logical as usize) < needed {
            let mut allocated = false;
            for grp in 0..self.num_groups {
                if self.bg_free_blocks(grp) == 0 {
                    continue;
                }
                let glen = self.group_blocks_len(grp) as usize;
                let bm = self.ensure_block_bitmap(grp)?;
                if let Some((start_bit, run_len)) =
                    find_zero_run(bm, glen, needed - (logical as usize))
                {
                    let start_phys = self.group_start_block(grp) + (start_bit as u64);
                    for off in 0..run_len {
                        self.mark_block_used(start_phys + (off as u64))?;
                    }
                    runs.push(ExtentRun {
                        logical,
                        physical: start_phys,
                        len: run_len as u32,
                        unwritten: false,
                    });
                    logical += run_len as u32;
                    allocated = true;
                    break;
                }
            }
            if !allocated {
                for run in &runs {
                    for off in 0..run.len {
                        let _ = self.release_data_block(run.physical + u64::from(off));
                    }
                }
                return Err(Ext4Error::NoSpace);
            }
        }
        Ok(runs)
    }

    pub(crate) fn alloc_inode(&mut self, is_dir: bool) -> Ext4Result<u32> {
        let first_non_res = read_le32(&self.sb, 0x54).saturating_sub(1) as usize;
        for grp in 0..self.num_groups {
            if self.bg_free_inodes(grp) == 0 {
                continue;
            }
            let ipg = self.inodes_per_group as usize;
            let first_ok = if grp == 0 { first_non_res } else { 0 };
            let bm = self.ensure_inode_bitmap(grp)?;
            if let Some(bit) = find_first_zero_bit_from(bm, first_ok, ipg) {
                let ino = grp * self.inodes_per_group + (bit as u32) + 1;
                self.mark_inode_used(ino, is_dir)?;
                return Ok(ino);
            }
        }
        Err(Ext4Error::NoSpace)
    }

    pub(crate) fn mark_inode_used(&mut self, ino: u32, is_dir: bool) -> Ext4Result<()> {
        let (grp, bit) = self.inode_to_group(ino)?;
        let ipg = self.inodes_per_group as usize;
        let bm = self.ensure_inode_bitmap_mut(grp)?;
        if ((bm[bit >> 3] >> (bit & 7)) & 1) == 0 {
            bm[bit >> 3] |= 1_u8 << (bit & 7);
            let free_bg = self.bg_free_inodes(grp).saturating_sub(1);
            self.bg_set_free_inodes(grp, free_bg);
            if is_dir {
                let used_dirs = self.bg_used_dirs(grp) + 1;
                self.bg_set_used_dirs(grp, used_dirs);
            }
            let min_unused_limit = (ipg - 1 - bit) as u32;
            if self.bg_itable_unused(grp) > min_unused_limit {
                self.bg_set_itable_unused(grp, min_unused_limit);
            }
        }
        Ok(())
    }

    pub(crate) fn free_inode_bit(&mut self, ino: u32, was_dir: bool) -> Ext4Result<()> {
        let (grp, bit) = self.inode_to_group(ino)?;
        let bm = self.ensure_inode_bitmap_mut(grp)?;
        if ((bm[bit >> 3] >> (bit & 7)) & 1) != 0 {
            bm[bit >> 3] &= !(1_u8 << (bit & 7));
            let free_bg = self.bg_free_inodes(grp) + 1;
            self.bg_set_free_inodes(grp, free_bg);
            if was_dir {
                let used_dirs = self.bg_used_dirs(grp).saturating_sub(1);
                self.bg_set_used_dirs(grp, used_dirs);
            }
        }
        Ok(())
    }

    pub(crate) fn scan_all_data_block_refcounts(&mut self) -> Ext4Result<HashMap<u64, u32>> {
        let mut counts: HashMap<u64, u32> = HashMap::new();
        let total_inodes = read_le32(&self.sb, 0x00);
        let bsize = self.block_size;
        for ino in 1..=total_inodes {
            if !self.is_inode_used(ino)? {
                continue;
            }
            let inode = self.read_inode(ino)?;
            if read_le16(&inode, 0x00) == 0 || read_le16(&inode, 0x1a) == 0 {
                continue;
            }
            let mapped = read_inode_all_blocks(&inode, bsize, &mut |blk| self.read_block(blk))?;
            for phys_blk in mapped.iter_phys_blocks() {
                *counts.entry(phys_blk).or_insert(0) += 1;
            }
        }
        Ok(counts)
    }

    pub(crate) fn write_bitmap_and_csum(
        &mut self,
        grp: u32,
        blk_nr: u64,
        bm: &[u8],
        csum_bits: u32,
        csum_lo_off: usize,
        csum_hi_off: usize,
    ) -> Ext4Result<()> {
        self.write_block(blk_nr, bm)?;
        if sb_has_metadata_csum(&self.sb) {
            let valid_len = ((csum_bits as usize) / 8).min(bm.len());
            let csum = compute_bitmap_csum(&self.sb, &bm[..valid_len]);
            let is_64 = sb_has_64bit(&self.sb);
            let desc = self.gd_slice_mut(grp);
            write_le16(desc, csum_lo_off, csum as u16);
            if is_64 {
                write_le16(desc, csum_hi_off, (csum >> 16) as u16);
            }
        }
        Ok(())
    }
}

pub(crate) fn find_first_zero_bit_from(
    bm: &[u8],
    start_bit: usize,
    bit_limit: usize,
) -> Option<usize> {
    let mut bit = start_bit;
    while bit < bit_limit && (bit & 7) != 0 {
        if ((bm[bit >> 3] >> (bit & 7)) & 1) == 0 {
            return Some(bit);
        }
        bit += 1;
    }
    while bit + 8 <= bit_limit {
        let byte = bm[bit >> 3];
        if byte != 0xff {
            return Some(bit + (!byte).trailing_zeros() as usize);
        }
        bit += 8;
    }
    while bit < bit_limit {
        if ((bm[bit >> 3] >> (bit & 7)) & 1) == 0 {
            return Some(bit);
        }
        bit += 1;
    }
    None
}

fn find_zero_run(bm: &[u8], bit_limit: usize, max_len: usize) -> Option<(usize, usize)> {
    let start = find_first_zero_bit_from(bm, 0, bit_limit)?;
    let mut len = 1_usize;
    while len < max_len && start + len < bit_limit {
        let bit = start + len;
        if ((bm[bit >> 3] >> (bit & 7)) & 1) != 0 {
            break;
        }
        len += 1;
    }
    Some((start, len))
}

pub(crate) fn count_free_bits(bm: &[u8], bit_limit: usize) -> u32 {
    let full_bytes = bit_limit / 8;
    let rem_bits = bit_limit % 8;
    let mut free: u32 = bm[..full_bytes].iter().map(|b| b.count_zeros()).sum();
    if rem_bits > 0 {
        let tail = bm[full_bytes];
        for idx in 0..rem_bits {
            if ((tail >> idx) & 1) == 0 {
                free += 1;
            }
        }
    }
    free
}

pub(crate) fn find_highest_one_bit(bm: &[u8], bit_limit: usize) -> Option<usize> {
    (0..bit_limit)
        .rev()
        .find(|&bit| ((bm[bit >> 3] >> (bit & 7)) & 1) != 0)
}
