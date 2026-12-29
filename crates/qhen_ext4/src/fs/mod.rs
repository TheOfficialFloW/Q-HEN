//! Core Ext4Fs image handle, read-only storage adapter, and metadata flushing.

mod alloc;
mod ops;

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::csum::{
    EXT4_BG_INODE_UNINIT, EXT4_COMPAT_RESIZE_INODE, EXT4_ERROR_FS, EXT4_HUGE_FILE_FL,
    EXT4_VALID_FS, join_u32_lo_hi_64, read_le16, read_le32, sb_block_size, sb_blocks_count,
    sb_compat, sb_desc_size, sb_has_gdt_csum, sb_has_metadata_csum, sb_incompat,
    sb_is_backup_group, sb_ro_compat, sb_set_free_blocks_count, split_u64_lo_hi_32,
    update_group_desc_checksum, update_inode_checksum, write_le16, write_le32,
};
use crate::error::{Ext4Error, Ext4Result};
use crate::superblock::update_superblock_checksum;
use crate::{
    EXT4_INCOMPAT_META_BG, EXT4_RO_COMPAT_SHARED_BLOCKS, EXT4_S_IFMT, EXT4_S_IFREG,
    EXT4_SUPER_MAGIC, EXT4_SUPERBLOCK_OFF, Ext4Read, Ext4Storage,
};
use alloc::{count_free_bits, find_highest_one_bit};

pub(crate) const EXT4_ENCRYPT_FL: u32 = 0x0000_0800;
/// Maximum contiguous byte span issued per read_at/write_at call (4 MiB, a multiple of every
/// supported ext4 block size up to 64 KiB).
pub(crate) const EXT4_IO_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct ReadOnlyExt4Storage<R> {
    reader: R,
    max_bytes: Option<u64>,
}

pub type ReadOnlyExt4File = ReadOnlyExt4Storage<File>;
pub type ReadOnlyExt4Region<'a> = ReadOnlyExt4Storage<&'a dyn Ext4Read>;

impl<R: Ext4Read> Ext4Read for ReadOnlyExt4Storage<R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Ext4Result<()> {
        if let Some(limit) = self.max_bytes {
            let end = offset
                .checked_add(buf.len() as u64)
                .ok_or(Ext4Error::Overflow)?;
            if end > limit {
                return Err(Ext4Error::Io(libc::EIO));
            }
        }
        self.reader.read_at(offset, buf)
    }
}

impl<R: Ext4Read> Ext4Storage for ReadOnlyExt4Storage<R> {
    fn write_at(&self, _offset: u64, _buf: &[u8]) -> Ext4Result<()> {
        Err(Ext4Error::ReadOnly)
    }
}

#[derive(Debug)]
pub struct Ext4Fs<S = File> {
    pub(crate) file: S,
    #[doc(hidden)]
    pub sb: [u8; 1024],
    pub(crate) gdt: Vec<u8>,
    #[doc(hidden)]
    pub block_size: usize,
    pub(crate) first_data_block: u64,
    #[doc(hidden)]
    pub blocks_per_group: u32,
    pub(crate) clusters_per_group: u32,
    pub(crate) inodes_per_group: u32,
    pub(crate) inode_size: usize,
    #[doc(hidden)]
    pub desc_size: usize,
    pub(crate) num_groups: u32,
    pub(crate) block_bitmaps: Vec<Option<Vec<u8>>>,
    pub(crate) inode_bitmaps: Vec<Option<Vec<u8>>>,
    pub(crate) dirty_block_bitmaps: Vec<bool>,
    pub(crate) dirty_inode_bitmaps: Vec<bool>,
    pub(crate) shared_refcounts: Option<HashMap<u64, u32>>,
}

#[derive(Clone, Debug)]
pub struct FsEntryStat {
    pub ino: u32,
    pub mode: u16,
    pub size: u64,
    pub links: u16,
}

impl Ext4Fs<File> {
    pub fn open(path: impl AsRef<Path>) -> Ext4Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.as_ref())
            .map_err(|e| Ext4Error::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
        Self::from_file(file)
    }

    pub fn from_file(file: File) -> Ext4Result<Self> {
        Self::from_storage_opts(file, false, None)
    }
}

impl Ext4Fs<ReadOnlyExt4File> {
    pub fn open_read_only(path: impl AsRef<Path>) -> Ext4Result<Self> {
        let file = File::open(path.as_ref())
            .map_err(|e| Ext4Error::Io(e.raw_os_error().unwrap_or(libc::EIO)))?;
        Self::from_storage_opts(
            ReadOnlyExt4Storage {
                reader: file,
                max_bytes: None,
            },
            true,
            None,
        )
    }
}

impl<'a> Ext4Fs<ReadOnlyExt4Region<'a>> {
    pub fn open_read_only_region(reader: &'a dyn Ext4Read, region_bytes: u64) -> Ext4Result<Self> {
        Self::from_storage_opts(
            ReadOnlyExt4Storage {
                reader,
                max_bytes: Some(region_bytes),
            },
            true,
            Some(region_bytes),
        )
    }
}

impl<S: Ext4Storage> Ext4Fs<S> {
    pub fn from_storage(file: S) -> Ext4Result<Self> {
        Self::from_storage_opts(file, false, None)
    }

    fn from_storage_opts(file: S, read_only: bool, max_bytes: Option<u64>) -> Ext4Result<Self> {
        let mut sb = [0_u8; 1024];
        file.read_at(EXT4_SUPERBLOCK_OFF, &mut sb)?;
        if read_le16(&sb, 0x38) != EXT4_SUPER_MAGIC {
            return Err(Ext4Error::InvalidArg);
        }
        if (sb_incompat(&sb) & EXT4_INCOMPAT_META_BG) != 0 {
            return Err(Ext4Error::Unsupported);
        }
        if read_le32(&sb, 0x18) > 6 {
            return Err(Ext4Error::InvalidArg);
        }
        let block_size = sb_block_size(&sb);
        let first_data_block = u64::from(read_le32(&sb, 0x14));
        let blocks_per_group = read_le32(&sb, 0x20);
        let raw_cpg = read_le32(&sb, 0x24);
        let clusters_per_group = if raw_cpg == 0 {
            blocks_per_group
        } else {
            raw_cpg
        };
        let inodes_per_group = read_le32(&sb, 0x28);
        let inode_size = read_le16(&sb, 0x58) as usize;
        let desc_size = sb_desc_size(&sb);
        let blocks_count = sb_blocks_count(&sb);

        if blocks_per_group == 0
            || inodes_per_group == 0
            || inode_size < 128
            || inode_size > block_size
            || blocks_count <= first_data_block
        {
            return Err(Ext4Error::InvalidArg);
        }
        let fs_bytes = blocks_count
            .checked_mul(block_size as u64)
            .ok_or(Ext4Error::Overflow)?;
        if let Some(limit) = max_bytes
            && fs_bytes > limit
        {
            return Err(Ext4Error::InvalidArg);
        }

        let num_groups_u64 =
            (blocks_count - first_data_block).div_ceil(u64::from(blocks_per_group));
        let num_groups = u32::try_from(num_groups_u64).map_err(|_| Ext4Error::Overflow)?;
        let gdt_bytes = (num_groups as usize)
            .checked_mul(desc_size)
            .ok_or(Ext4Error::Overflow)?;
        let mut gdt = vec![0_u8; gdt_bytes];
        file.read_at((first_data_block + 1) * (block_size as u64), &mut gdt)?;

        let has_shared = !read_only && (sb_ro_compat(&sb) & EXT4_RO_COMPAT_SHARED_BLOCKS) != 0;
        let mut fs = Self {
            file,
            sb,
            gdt,
            block_size,
            first_data_block,
            blocks_per_group,
            clusters_per_group,
            inodes_per_group,
            inode_size,
            desc_size,
            num_groups,
            block_bitmaps: vec![None; num_groups as usize],
            inode_bitmaps: vec![None; num_groups as usize],
            dirty_block_bitmaps: vec![false; num_groups as usize],
            dirty_inode_bitmaps: vec![false; num_groups as usize],
            shared_refcounts: None,
        };
        if has_shared {
            fs.shared_refcounts = Some(fs.scan_all_data_block_refcounts()?);
        }
        Ok(fs)
    }

    pub fn into_storage(self) -> S {
        self.file
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn blocks_count(&self) -> u64 {
        sb_blocks_count(&self.sb)
    }

    pub fn has_shared_blocks(&self) -> bool {
        (sb_ro_compat(&self.sb) & EXT4_RO_COMPAT_SHARED_BLOCKS) != 0
    }

    pub fn total_free_blocks(&self) -> u64 {
        (0..self.num_groups)
            .map(|g| u64::from(self.bg_free_blocks(g)))
            .sum()
    }

    pub fn free_inodes_count(&self) -> u32 {
        (0..self.num_groups).map(|g| self.bg_free_inodes(g)).sum()
    }

    pub fn inodes_per_group(&self) -> u32 {
        self.inodes_per_group
    }

    pub fn gdt_blocks_for_groups(&self, groups: u32) -> u64 {
        ((groups as usize) * self.desc_size).div_ceil(self.block_size) as u64
    }

    pub fn inode_table_blocks_per_group(&self) -> u64 {
        ((self.inodes_per_group as usize) * self.inode_size).div_ceil(self.block_size) as u64
    }

    pub(crate) fn group_start_block(&self, grp: u32) -> u64 {
        self.first_data_block + u64::from(grp) * u64::from(self.blocks_per_group)
    }

    pub(crate) fn group_blocks_len(&self, grp: u32) -> u32 {
        let start = self.group_start_block(grp);
        let total = self.blocks_count();
        if start >= total {
            0
        } else {
            (total - start).min(u64::from(self.blocks_per_group)) as u32
        }
    }

    pub(crate) fn block_to_group(&self, phys_blk: u64) -> Ext4Result<(u32, usize)> {
        if phys_blk < self.first_data_block || phys_blk >= self.blocks_count() {
            return Err(Ext4Error::InvalidArg);
        }
        let rel = phys_blk - self.first_data_block;
        let bpg = u64::from(self.blocks_per_group);
        Ok(((rel / bpg) as u32, (rel % bpg) as usize))
    }

    pub(crate) fn inode_to_group(&self, ino: u32) -> Ext4Result<(u32, usize)> {
        let inodes_count = read_le32(&self.sb, 0x00);
        if ino == 0 || ino > inodes_count {
            return Err(Ext4Error::InvalidArg);
        }
        let zero_based = ino - 1;
        Ok((
            zero_based / self.inodes_per_group,
            (zero_based % self.inodes_per_group) as usize,
        ))
    }

    #[doc(hidden)]
    pub fn read_block(&self, phys_blk: u64) -> Ext4Result<Vec<u8>> {
        if phys_blk >= self.blocks_count() {
            return Err(Ext4Error::Io(libc::EIO));
        }
        let mut buf = vec![0_u8; self.block_size];
        self.file
            .read_at(phys_blk * (self.block_size as u64), &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn write_block(&self, phys_blk: u64, data: &[u8]) -> Ext4Result<()> {
        if data.len() != self.block_size || phys_blk >= self.blocks_count() {
            return Err(Ext4Error::InvalidArg);
        }
        self.file
            .write_at(phys_blk * (self.block_size as u64), data)
    }

    /// Reads contiguous whole filesystem blocks starting at phys_blk into dst in bounded chunks.
    pub(crate) fn read_blocks_into(&self, phys_blk: u64, dst: &mut [u8]) -> Ext4Result<()> {
        if dst.is_empty() {
            return Ok(());
        }
        if !dst.len().is_multiple_of(self.block_size) {
            return Err(Ext4Error::InvalidArg);
        }
        let num_blocks = (dst.len() / self.block_size) as u64;
        let end_blk = phys_blk
            .checked_add(num_blocks)
            .ok_or(Ext4Error::Overflow)?;
        if end_blk > self.blocks_count() {
            return Err(Ext4Error::Io(libc::EIO));
        }
        let base_off = phys_blk
            .checked_mul(self.block_size as u64)
            .ok_or(Ext4Error::Overflow)?;
        let mut done = 0_usize;
        while done < dst.len() {
            let take = (dst.len() - done).min(EXT4_IO_CHUNK_BYTES);
            self.file
                .read_at(base_off + done as u64, &mut dst[done..done + take])?;
            done += take;
        }
        Ok(())
    }

    /// Writes contiguous whole filesystem blocks starting at phys_blk from data in bounded chunks.
    pub(crate) fn write_blocks(&self, phys_blk: u64, data: &[u8]) -> Ext4Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !data.len().is_multiple_of(self.block_size) {
            return Err(Ext4Error::InvalidArg);
        }
        let num_blocks = (data.len() / self.block_size) as u64;
        let end_blk = phys_blk
            .checked_add(num_blocks)
            .ok_or(Ext4Error::Overflow)?;
        if end_blk > self.blocks_count() {
            return Err(Ext4Error::InvalidArg);
        }
        let base_off = phys_blk
            .checked_mul(self.block_size as u64)
            .ok_or(Ext4Error::Overflow)?;
        let mut done = 0_usize;
        while done < data.len() {
            let take = (data.len() - done).min(EXT4_IO_CHUNK_BYTES);
            self.file
                .write_at(base_off + done as u64, &data[done..done + take])?;
            done += take;
        }
        Ok(())
    }

    pub fn read_inode(&self, ino: u32) -> Ext4Result<Vec<u8>> {
        let (grp, local_idx) = self.inode_to_group(ino)?;
        let it_start = self.bg_inode_table(grp);
        let byte_off = it_start * (self.block_size as u64) + (local_idx * self.inode_size) as u64;
        let mut buf = vec![0_u8; self.inode_size];
        self.file.read_at(byte_off, &mut buf)?;
        Ok(buf)
    }

    pub fn write_inode(&mut self, ino: u32, inode_buf: &mut [u8]) -> Ext4Result<()> {
        if inode_buf.len() != self.inode_size {
            return Err(Ext4Error::InvalidArg);
        }
        let (grp, local_idx) = self.inode_to_group(ino)?;
        if (self.gd_flags(grp) & EXT4_BG_INODE_UNINIT) != 0 {
            self.ensure_inode_bitmap_mut(grp)?;
        }
        update_inode_checksum(&self.sb, ino, inode_buf);
        let it_start = self.bg_inode_table(grp);
        let byte_off = it_start * (self.block_size as u64) + (local_idx * self.inode_size) as u64;
        self.file.write_at(byte_off, inode_buf)
    }

    pub fn flush(&mut self) -> Ext4Result<()> {
        let mut total_free_blocks = 0_u64;
        let mut total_free_inodes = 0_u32;

        for grp in 0..self.num_groups {
            let gidx = grp as usize;
            if self.dirty_block_bitmaps[gidx] {
                let bm = self.block_bitmaps[gidx].as_ref().unwrap().clone();
                let blk_nr = self.bg_block_bitmap(grp);
                self.write_bitmap_and_csum(grp, blk_nr, &bm, self.clusters_per_group, 0x18, 0x38)?;
                self.bg_set_free_blocks(
                    grp,
                    count_free_bits(&bm, self.group_blocks_len(grp) as usize),
                );
                self.dirty_block_bitmaps[gidx] = false;
            }
            total_free_blocks += u64::from(self.bg_free_blocks(grp));

            if self.dirty_inode_bitmaps[gidx] {
                let bm = self.inode_bitmaps[gidx].as_ref().unwrap().clone();
                let blk_nr = self.bg_inode_bitmap(grp);
                let ipg = self.inodes_per_group as usize;
                self.write_bitmap_and_csum(grp, blk_nr, &bm, self.inodes_per_group, 0x1a, 0x3a)?;
                self.bg_set_free_inodes(grp, count_free_bits(&bm, ipg));
                if (sb_has_gdt_csum(&self.sb) || sb_has_metadata_csum(&self.sb))
                    && (self.gd_flags(grp) & EXT4_BG_INODE_UNINIT) == 0
                {
                    let unused = match find_highest_one_bit(&bm, ipg) {
                        Some(hi) => (ipg - 1 - hi) as u32,
                        None => self.inodes_per_group,
                    };
                    self.bg_set_itable_unused(grp, unused);
                }
                self.dirty_inode_bitmaps[gidx] = false;
            }
            total_free_inodes += self.bg_free_inodes(grp);
        }

        for grp in 0..self.num_groups {
            let off = (grp as usize) * self.desc_size;
            let mut desc = self.gdt[off..off + self.desc_size].to_vec();
            update_group_desc_checksum(&self.sb, grp, &mut desc);
            self.gdt[off..off + self.desc_size].copy_from_slice(&desc);
        }

        sb_set_free_blocks_count(&mut self.sb, total_free_blocks);
        write_le32(&mut self.sb, 0x10, total_free_inodes);
        let state = (read_le16(&self.sb, 0x3a) & !EXT4_ERROR_FS) | EXT4_VALID_FS;
        write_le16(&mut self.sb, 0x3a, state);
        write_le32(&mut self.sb, 0x30, current_unix_secs());
        write_le16(&mut self.sb, 0x5a, 0);
        update_superblock_checksum(&mut self.sb);

        self.file.write_at(EXT4_SUPERBLOCK_OFF, &self.sb)?;
        let gdt_off = (self.first_data_block + 1) * (self.block_size as u64);
        self.file.write_at(gdt_off, &self.gdt)?;

        let mut backup_sb = self.sb;
        for grp in 1..self.num_groups {
            if !sb_is_backup_group(&self.sb, grp) {
                continue;
            }
            let gstart = self.group_start_block(grp);
            write_le16(&mut backup_sb, 0x5a, grp as u16);
            update_superblock_checksum(&mut backup_sb);
            self.file
                .write_at(gstart * (self.block_size as u64), &backup_sb)?;
            self.file
                .write_at((gstart + 1) * (self.block_size as u64), &self.gdt)?;
        }

        self.file.sync_data()
    }

    pub(crate) fn has_resize_inode(&self) -> bool {
        (sb_compat(&self.sb) & EXT4_COMPAT_RESIZE_INODE) != 0
    }
}

pub(crate) fn inode_size_u64(inode: &[u8]) -> u64 {
    let low = read_le32(inode, 0x04);
    let high = if (read_le16(inode, 0x00) & EXT4_S_IFMT) == EXT4_S_IFREG {
        read_le32(inode, 0x6c)
    } else {
        0
    };
    join_u32_lo_hi_64(low, high)
}

pub(crate) fn set_inode_size_u64(inode: &mut [u8], size: u64) {
    let (low, high) = split_u64_lo_hi_32(size);
    write_le32(inode, 0x04, low);
    if (read_le16(inode, 0x00) & EXT4_S_IFMT) == EXT4_S_IFREG {
        write_le32(inode, 0x6c, high);
    }
}

pub(crate) fn inode_file_acl(inode: &[u8]) -> u64 {
    join_u32_lo_hi_64(read_le32(inode, 0x68), u32::from(read_le16(inode, 0x76)))
}

pub(crate) fn set_inode_file_acl(inode: &mut [u8], phys: u64) {
    let (low, high) = split_u64_lo_hi_32(phys);
    write_le32(inode, 0x68, low);
    write_le16(inode, 0x76, high as u16);
}

pub(crate) fn inode_blocks_count(inode: &[u8], block_size: usize) -> u64 {
    let raw = join_u32_lo_hi_64(read_le32(inode, 0x1c), u32::from(read_le16(inode, 0x74)));
    if (read_le32(inode, 0x20) & EXT4_HUGE_FILE_FL) != 0 {
        raw
    } else {
        raw / ((block_size / 512) as u64)
    }
}

pub(crate) fn set_inode_blocks_count(inode: &mut [u8], fs_blocks: u64, block_size: usize) {
    let sectors = fs_blocks * ((block_size / 512) as u64);
    let flags = read_le32(inode, 0x20) & !EXT4_HUGE_FILE_FL;
    write_le32(inode, 0x20, flags);
    write_le32(inode, 0x1c, sectors as u32);
    write_le16(inode, 0x74, (sectors >> 32) as u16);
}

pub(crate) fn current_unix_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs() as u32)
        .unwrap_or(0)
}
