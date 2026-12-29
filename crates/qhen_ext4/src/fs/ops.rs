//! High-level ext4 path, directory, file, symlink, and xattr operations.

use std::collections::{HashMap, VecDeque};

use crate::csum::{
    EXT4_FT_DIR, EXT4_FT_REG_FILE, EXT4_FT_SYMLINK, EXT4_HUGE_FILE_FL, EXT4_INDEX_FL,
    EXT4_LINK_MAX, EXT4_RO_COMPAT_EXTRA_ISIZE, EXT4_S_IFLNK, read_le16, read_le32,
    sb_has_metadata_csum, sb_incompat, sb_ro_compat, update_xattr_block_checksum, write_le16,
    write_le32,
};
use crate::dir::{
    DirEntryInfo, dir_uses_htree, init_dir_block_with_entry, init_empty_dir_block,
    pack_linear_dir_blocks, parse_dir_block_entries, remove_from_dir_block,
    try_insert_into_dir_block,
};
use crate::error::{Ext4Error, Ext4Result};
use crate::extent::{
    ExtentRun, InodeBlocks, build_extent_tree, is_fast_symlink, normalize_extent_runs,
    read_inode_all_blocks,
};
use crate::fs::{
    EXT4_ENCRYPT_FL, Ext4Fs, FsEntryStat, current_unix_secs, inode_blocks_count, inode_file_acl,
    inode_size_u64, set_inode_blocks_count, set_inode_file_acl, set_inode_size_u64,
};
use crate::xattr::{
    Ext4Xattr, parse_xattr_name, read_block_xattrs, read_inline_xattrs, try_encode_block_xattrs,
    try_encode_inline_xattrs,
};
use crate::{
    EXT4_EXTENTS_FL, EXT4_INCOMPAT_EXTENTS, EXT4_INLINE_DATA_FL, EXT4_ROOT_INO, EXT4_S_IFDIR,
    EXT4_S_IFMT, EXT4_S_IFREG, EXT4_VOLUME_NAME_LEN, Ext4Storage,
};

#[derive(Clone, Copy)]
enum BlockPatchPlan {
    Hole,
    Keep(u64),
    Overwrite(u64),
    Alloc,
}

impl<S: Ext4Storage> Ext4Fs<S> {
    pub fn resolve_path(&self, path: &str) -> Ext4Result<u32> {
        let parts = split_ext4_path(path)?;
        self.walk_components(&parts)
    }

    fn resolve_parent(&self, path: &str) -> Ext4Result<(u32, Vec<u8>)> {
        let parts = split_ext4_path(path)?;
        if parts.is_empty() {
            return Err(Ext4Error::InvalidArg);
        }
        let parent_ino = self.walk_components(&parts[..parts.len() - 1])?;
        Ok((parent_ino, parts[parts.len() - 1].as_bytes().to_vec()))
    }

    fn walk_components(&self, parts: &[&str]) -> Ext4Result<u32> {
        let mut cur_ino = EXT4_ROOT_INO;
        for part in parts {
            let inode = self.read_inode(cur_ino)?;
            if (read_le16(&inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
                return Err(Ext4Error::NotDir);
            }
            let entries = self.read_dir_entries_from_inode(&inode)?;
            cur_ino = entries
                .into_iter()
                .find(|entry| entry.name == part.as_bytes())
                .map(|entry| entry.inode)
                .ok_or(Ext4Error::NotFound)?;
        }
        Ok(cur_ino)
    }

    pub(crate) fn read_dir_entries_from_inode(
        &self,
        inode: &[u8],
    ) -> Ext4Result<Vec<DirEntryInfo>> {
        let bsize = self.block_size;
        let mapped = read_inode_all_blocks(inode, bsize, &mut |blk| self.read_block(blk))?;
        let mut out = Vec::new();
        for phys in mapped.iter_data_blocks() {
            let blk = self.read_block(phys)?;
            parse_dir_block_entries(&self.sb, &blk, &mut out)?;
        }
        Ok(out)
    }

    pub fn read_dir(&self, path: &str) -> Ext4Result<Vec<DirEntryInfo>> {
        let ino = self.resolve_path(path)?;
        self.read_dir_by_ino(ino)
    }

    pub fn read_dir_by_ino(&self, ino: u32) -> Ext4Result<Vec<DirEntryInfo>> {
        let inode = self.read_inode(ino)?;
        if (read_le16(&inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
            return Err(Ext4Error::NotDir);
        }
        self.read_dir_entries_from_inode(&inode)
    }

    pub fn stat(&self, path: &str) -> Ext4Result<FsEntryStat> {
        let ino = self.resolve_path(path)?;
        self.stat_by_ino(ino)
    }

    pub fn stat_by_ino(&self, ino: u32) -> Ext4Result<FsEntryStat> {
        let inode = self.read_inode(ino)?;
        Ok(FsEntryStat {
            ino,
            mode: read_le16(&inode, 0x00),
            size: inode_size_u64(&inode),
            links: read_le16(&inode, 0x1a),
        })
    }

    pub fn read_inode_uid_gid(&self, ino: u32) -> Ext4Result<(u32, u32)> {
        let inode = self.read_inode(ino)?;
        let uid = (u32::from(read_le16(&inode, 0x78)) << 16) | u32::from(read_le16(&inode, 0x02));
        let gid = (u32::from(read_le16(&inode, 0x7a)) << 16) | u32::from(read_le16(&inode, 0x18));
        Ok((uid, gid))
    }

    pub fn read_inode_xattrs(&self, ino: u32) -> Ext4Result<Vec<Ext4Xattr>> {
        let inode = self.read_inode(ino)?;
        let mut entries = read_inline_xattrs(&inode)?;
        let facl = inode_file_acl(&inode);
        if facl != 0 {
            let blk = self.read_block(facl)?;
            entries.extend(read_block_xattrs(&blk)?);
        }
        Ok(entries)
    }

    pub fn exists(&self, path: &str) -> bool {
        self.resolve_path(path).is_ok()
    }

    pub fn read_file(&self, path: &str) -> Ext4Result<Vec<u8>> {
        let ino = self.resolve_path(path)?;
        let inode = self.read_inode(ino)?;
        if (read_le16(&inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFREG {
            return Err(Ext4Error::InvalidArg);
        }
        if (read_le32(&inode, 0x20) & (EXT4_INLINE_DATA_FL | EXT4_ENCRYPT_FL)) != 0 {
            return Err(Ext4Error::Unsupported);
        }
        let size = usize::try_from(inode_size_u64(&inode)).map_err(|_| Ext4Error::TooBig)?;
        let mapped =
            read_inode_all_blocks(&inode, self.block_size, &mut |blk| self.read_block(blk))?;
        self.read_runs_exact_bytes(&mapped.runs, size)
    }

    pub fn read_symlink(&self, path: &str) -> Ext4Result<String> {
        let ino = self.resolve_path(path)?;
        self.read_symlink_by_ino(ino)
    }

    pub fn read_symlink_by_ino(&self, ino: u32) -> Ext4Result<String> {
        let inode = self.read_inode(ino)?;
        if (read_le16(&inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFLNK {
            return Err(Ext4Error::InvalidArg);
        }
        let size = usize::try_from(inode_size_u64(&inode)).map_err(|_| Ext4Error::Overflow)?;
        let target_bytes = if is_fast_symlink(&inode) {
            if size >= 60 {
                return Err(Ext4Error::Io(libc::EIO));
            }
            inode[0x28..0x28 + size].to_vec()
        } else {
            let mapped =
                read_inode_all_blocks(&inode, self.block_size, &mut |blk| self.read_block(blk))?;
            self.read_runs_exact_bytes(&mapped.runs, size)?
        };
        String::from_utf8(target_bytes).map_err(|_| Ext4Error::BadUtf8)
    }

    pub fn patch_regular_file<F>(&mut self, path: &str, transform: F) -> Ext4Result<()>
    where
        F: FnOnce(&[u8]) -> Ext4Result<Vec<u8>>,
    {
        let ino = self.resolve_path(path)?;
        let mut inode = self.read_inode(ino)?;
        if (read_le16(&inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFREG {
            return Err(Ext4Error::InvalidArg);
        }
        let inode_flags = read_le32(&inode, 0x20);
        if (inode_flags & (EXT4_INLINE_DATA_FL | EXT4_ENCRYPT_FL)) != 0
            || (sb_incompat(&self.sb) & EXT4_INCOMPAT_EXTENTS) == 0
        {
            return Err(Ext4Error::Unsupported);
        }

        let bsize = self.block_size;
        let orig_usize = usize::try_from(inode_size_u64(&inode)).map_err(|_| Ext4Error::TooBig)?;
        let mut old_mapped = read_inode_all_blocks(&inode, bsize, &mut |blk| self.read_block(blk))?;
        old_mapped.runs.sort_by_key(|run| run.logical);
        self.validate_inode_block_bounds(&old_mapped)?;

        let orig_data = self.read_runs_exact_bytes(&old_mapped.runs, orig_usize)?;
        let new_data = transform(&orig_data)?;
        let needed_blks = new_data.len().div_ceil(bsize);
        let needed_blks_u32 = u32::try_from(needed_blks).map_err(|_| Ext4Error::TooBig)?;

        let has_unwritten = old_mapped.runs.iter().any(|run| run.unwritten);
        let has_trailing = old_mapped
            .runs
            .iter()
            .any(|run| run.logical.saturating_add(run.len) > needed_blks_u32);
        if !has_unwritten && !has_trailing && new_data == orig_data {
            return Ok(());
        }

        let mut trailing_to_release = Vec::new();
        for run in &old_mapped.runs {
            let run_end = run.logical.saturating_add(run.len);
            if run_end > needed_blks_u32 {
                let start_off = needed_blks_u32.saturating_sub(run.logical);
                for off in start_off..run.len {
                    trailing_to_release.push(run.physical + u64::from(off));
                }
            }
        }

        let mut vref_overrides: HashMap<u64, u32> = HashMap::new();
        for &phys in &trailing_to_release {
            if let Some(ref counts) = self.shared_refcounts {
                let cnt = vref_overrides
                    .entry(phys)
                    .or_insert_with(|| counts.get(&phys).copied().unwrap_or(1));
                *cnt = cnt.saturating_sub(1);
            }
        }

        let mut plan = Vec::with_capacity(needed_blks);
        let mut replaced_shared_to_release = Vec::new();
        let mut alloc_needed = 0_usize;
        let mut run_cursor = 0_usize;
        let mut target_blk = vec![0_u8; bsize];

        for lblk_idx in 0..needed_blks {
            let old_entry =
                lookup_sorted_run_block(&old_mapped.runs, &mut run_cursor, lblk_idx as u32);
            fill_padded_block(&new_data, lblk_idx, bsize, &mut target_blk);

            let Some((old_phys, old_unwritten)) = old_entry else {
                if target_blk.iter().all(|&b| b == 0) {
                    plan.push(BlockPatchPlan::Hole);
                } else {
                    plan.push(BlockPatchPlan::Alloc);
                    alloc_needed += 1;
                }
                continue;
            };

            if !old_unwritten {
                let blk_start = lblk_idx * bsize;
                let unchanged = if blk_start + bsize <= orig_usize {
                    orig_data[blk_start..blk_start + bsize] == target_blk[..]
                } else {
                    self.read_block(old_phys)? == target_blk
                };
                if unchanged {
                    plan.push(BlockPatchPlan::Keep(old_phys));
                    continue;
                }
            }

            let cur_ref = if let Some(ref counts) = self.shared_refcounts {
                *vref_overrides
                    .entry(old_phys)
                    .or_insert_with(|| counts.get(&old_phys).copied().unwrap_or(1))
            } else {
                1
            };
            if cur_ref <= 1 {
                plan.push(BlockPatchPlan::Overwrite(old_phys));
            } else {
                *vref_overrides.get_mut(&old_phys).unwrap() = cur_ref - 1;
                replaced_shared_to_release.push(old_phys);
                plan.push(BlockPatchPlan::Alloc);
                alloc_needed += 1;
            }
        }

        if alloc_needed == 0
            && trailing_to_release.is_empty()
            && replaced_shared_to_release.is_empty()
            && !has_unwritten
            && new_data.len() == orig_usize
        {
            for (lblk_idx, action) in plan.iter().enumerate() {
                if let BlockPatchPlan::Overwrite(existing_phys) = *action {
                    fill_padded_block(&new_data, lblk_idx, bsize, &mut target_blk);
                    self.write_block(existing_phys, &target_blk)?;
                }
            }
            return Ok(());
        }

        let mut release_all = Vec::with_capacity(
            trailing_to_release.len()
                + replaced_shared_to_release.len()
                + old_mapped.tree_blocks.len(),
        );
        release_all.extend_from_slice(&trailing_to_release);
        release_all.extend_from_slice(&replaced_shared_to_release);
        release_all.extend_from_slice(&old_mapped.tree_blocks);
        let freeable_total =
            count_blocks_reaching_zero(self.shared_refcounts.as_ref(), &release_all) as u64;

        let cur_free = self.total_free_blocks();
        let alloc_runs = if (alloc_needed as u64) <= cur_free {
            let runs = self.alloc_blocks(alloc_needed)?;
            let normalized = normalize_extent_runs(build_runs_from_plan(&plan, &runs)?);
            let est_tree = estimate_extent_tree_blocks(
                normalized.len(),
                bsize,
                sb_has_metadata_csum(&self.sb),
            )?;
            if self.total_free_blocks() + freeable_total < (est_tree as u64) {
                for run in &runs {
                    for off in 0..run.len {
                        let _ = self.release_data_block(run.physical + u64::from(off));
                    }
                }
                return Err(Ext4Error::NoSpace);
            }
            for &old_phys in &release_all {
                self.release_data_block(old_phys)?;
            }
            runs
        } else {
            if cur_free + freeable_total < (alloc_needed as u64) {
                return Err(Ext4Error::NoSpace);
            }
            for &old_phys in &release_all {
                self.release_data_block(old_phys)?;
            }
            self.alloc_blocks(alloc_needed)?
        };

        let normalized = normalize_extent_runs(build_runs_from_plan(&plan, &alloc_runs)?);
        self.assign_inode_data_runs(ino, &mut inode, normalized, new_data.len() as u64)?;

        let mut alloc_iter = alloc_runs
            .iter()
            .flat_map(|run| (0..run.len).map(move |off| run.physical + u64::from(off)));

        for (lblk_idx, action) in plan.iter().enumerate() {
            let phys = match *action {
                BlockPatchPlan::Hole | BlockPatchPlan::Keep(_) => continue,
                BlockPatchPlan::Overwrite(existing_phys) => existing_phys,
                BlockPatchPlan::Alloc => alloc_iter.next().ok_or(Ext4Error::Io(libc::EIO))?,
            };
            fill_padded_block(&new_data, lblk_idx, bsize, &mut target_blk);
            self.write_block(phys, &target_blk)?;
        }

        self.write_inode(ino, &mut inode)
    }

    fn validate_inode_block_bounds(&self, mapped: &InodeBlocks) -> Ext4Result<()> {
        let bcount = self.blocks_count();
        let mut expected_next_lblk = 0_u32;
        for run in &mapped.runs {
            if run.logical < expected_next_lblk || run.physical == 0 {
                return Err(Ext4Error::InvalidArg);
            }
            expected_next_lblk = run
                .logical
                .checked_add(run.len)
                .ok_or(Ext4Error::Overflow)?;
            let phys_end = run
                .physical
                .checked_add(u64::from(run.len))
                .ok_or(Ext4Error::Overflow)?;
            if phys_end > bcount {
                return Err(Ext4Error::InvalidArg);
            }
        }
        for &meta_blk in &mapped.tree_blocks {
            if meta_blk == 0 || meta_blk >= bcount {
                return Err(Ext4Error::InvalidArg);
            }
        }
        Ok(())
    }

    fn read_runs_exact_bytes(&self, runs: &[ExtentRun], total_size: usize) -> Ext4Result<Vec<u8>> {
        let mut out = vec![0_u8; total_size];
        let bsize = self.block_size;
        for run in runs {
            if run.unwritten || run.len == 0 {
                continue;
            }
            let byte_start = (run.logical as usize)
                .checked_mul(bsize)
                .ok_or(Ext4Error::Overflow)?;
            if byte_start >= total_size {
                continue;
            }
            let run_bytes = (run.len as usize)
                .checked_mul(bsize)
                .ok_or(Ext4Error::Overflow)?;
            let copy_len = (total_size - byte_start).min(run_bytes);
            let full_blocks = copy_len / bsize;
            let full_bytes = full_blocks * bsize;
            if full_bytes > 0 {
                self.read_blocks_into(run.physical, &mut out[byte_start..byte_start + full_bytes])?;
            }
            let tail_bytes = copy_len - full_bytes;
            if tail_bytes > 0 {
                let blk = self.read_block(run.physical + full_blocks as u64)?;
                let tail_start = byte_start + full_bytes;
                out[tail_start..tail_start + tail_bytes].copy_from_slice(&blk[..tail_bytes]);
            }
        }
        Ok(out)
    }

    pub fn set_volume_label(&mut self, label: &str) -> Ext4Result<()> {
        let bytes = label.as_bytes();
        if bytes.len() > EXT4_VOLUME_NAME_LEN {
            return Err(Ext4Error::InvalidArg);
        }
        self.sb[0x78..0x78 + EXT4_VOLUME_NAME_LEN].fill(0);
        self.sb[0x78..0x78 + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }

    fn ensure_linear_dir(&mut self, dir_ino: u32) -> Ext4Result<()> {
        let mut inode = self.read_inode(dir_ino)?;
        if !dir_uses_htree(&inode) {
            return Ok(());
        }
        let entries = self.read_dir_entries_from_inode(&inode)?;
        let bsize = self.block_size;
        let mapped = read_inode_all_blocks(&inode, bsize, &mut |blk| self.read_block(blk))?;
        self.free_inode_mapped_blocks(&mapped)?;

        let dir_gen = read_le32(&inode, 0x64);
        let packed = pack_linear_dir_blocks(&self.sb, dir_ino, dir_gen, bsize, &entries);
        let new_blks = self.alloc_blocks(packed.len())?;
        let mut blk_cursor = 0_usize;
        for run in &new_blks {
            for off in 0..run.len {
                self.write_block(run.physical + u64::from(off), &packed[blk_cursor])?;
                blk_cursor += 1;
            }
        }
        let flags = read_le32(&inode, 0x20) & !EXT4_INDEX_FL;
        write_le32(&mut inode, 0x20, flags);
        self.assign_inode_data_runs(dir_ino, &mut inode, new_blks, (packed.len() * bsize) as u64)?;
        self.write_inode(dir_ino, &mut inode)
    }

    fn insert_dir_entry(
        &mut self,
        dir_ino: u32,
        child_ino: u32,
        file_type: u8,
        name: &[u8],
    ) -> Ext4Result<()> {
        self.ensure_linear_dir(dir_ino)?;
        let mut dir_inode = self.read_inode(dir_ino)?;
        let dir_gen = read_le32(&dir_inode, 0x64);
        let bsize = self.block_size;
        let mapped = read_inode_all_blocks(&dir_inode, bsize, &mut |blk| self.read_block(blk))?;

        // Scan from the last block backward so sequential directory population hits the
        // most recently allocated non-full block immediately instead of scanning full ones.
        for run in mapped.runs.iter().rev() {
            for off in (0..run.len).rev() {
                let phys = run.physical + u64::from(off);
                let mut blk = self.read_block(phys)?;
                if try_insert_into_dir_block(
                    &self.sb, dir_ino, dir_gen, &mut blk, child_ino, file_type, name,
                )? {
                    return self.write_block(phys, &blk);
                }
            }
        }

        let new_phys = self.alloc_block()?;
        let mut new_blk = vec![0_u8; bsize];
        init_dir_block_with_entry(
            &self.sb,
            dir_ino,
            dir_gen,
            child_ino,
            file_type,
            name,
            &mut new_blk,
        );
        self.write_block(new_phys, &new_blk)?;

        let old_dir_blocks = inode_size_u64(&dir_inode).div_ceil(bsize as u64) as u32;
        let mut new_runs = mapped.runs;
        new_runs.push(ExtentRun {
            logical: old_dir_blocks,
            physical: new_phys,
            len: 1,
            unwritten: false,
        });
        for old_meta in mapped.tree_blocks {
            self.release_data_block(old_meta)?;
        }
        let new_size = (u64::from(old_dir_blocks) + 1) * (bsize as u64);
        self.assign_inode_data_runs(dir_ino, &mut dir_inode, new_runs, new_size)?;
        self.write_inode(dir_ino, &mut dir_inode)
    }

    fn remove_dir_entry(&mut self, dir_ino: u32, name: &[u8]) -> Ext4Result<u32> {
        let dir_inode = self.read_inode(dir_ino)?;
        let dir_gen = read_le32(&dir_inode, 0x64);
        let bsize = self.block_size;
        let mapped = read_inode_all_blocks(&dir_inode, bsize, &mut |blk| self.read_block(blk))?;
        let is_htree = dir_uses_htree(&dir_inode);

        for run in &mapped.runs {
            for off in 0..run.len {
                let logical = run.logical + off;
                if is_htree && logical == 0 {
                    continue;
                }
                let phys = run.physical + u64::from(off);
                let mut blk = self.read_block(phys)?;
                if is_htree && read_le32(&blk, 0) == 0 && (read_le16(&blk, 4) as usize) == bsize {
                    continue;
                }
                if let Some(removed_ino) =
                    remove_from_dir_block(&self.sb, dir_ino, dir_gen, &mut blk, name)?
                {
                    self.write_block(phys, &blk)?;
                    return Ok(removed_ino);
                }
            }
        }
        Err(Ext4Error::NotFound)
    }

    pub(crate) fn free_inode_mapped_blocks(&mut self, mapped: &InodeBlocks) -> Ext4Result<()> {
        for phys_blk in mapped.iter_phys_blocks() {
            self.release_data_block(phys_blk)?;
        }
        Ok(())
    }

    pub(crate) fn decref_or_free_file_acl(&mut self, inode: &[u8]) -> Ext4Result<()> {
        let facl = inode_file_acl(inode);
        if facl == 0 {
            return Ok(());
        }
        let mut blk = self.read_block(facl)?;
        if read_le32(&blk, 0) != crate::xattr::EXT4_XATTR_MAGIC {
            return Err(Ext4Error::Io(libc::EIO));
        }
        let refcnt = read_le32(&blk, 4);
        if refcnt > 1 {
            write_le32(&mut blk, 4, refcnt - 1);
            update_xattr_block_checksum(&self.sb, facl, &mut blk);
            return self.write_block(facl, &blk);
        }
        self.free_block_raw(facl)
    }

    pub(crate) fn assign_inode_data_runs(
        &mut self,
        ino: u32,
        inode: &mut [u8],
        runs: Vec<ExtentRun>,
        logical_size: u64,
    ) -> Ext4Result<()> {
        if (sb_incompat(&self.sb) & EXT4_INCOMPAT_EXTENTS) == 0 {
            return Err(Ext4Error::Unsupported);
        }
        let data_blks: u64 = runs.iter().map(|r| u64::from(r.len)).sum();
        let inode_gen = read_le32(inode, 0x64);
        let sb_copy = self.sb;
        let mut newly_allocated_meta = Vec::new();
        let mut pending_writes = Vec::new();

        let res = build_extent_tree(
            &sb_copy,
            ino,
            inode_gen,
            runs,
            &mut || {
                let blk = self.alloc_block()?;
                newly_allocated_meta.push(blk);
                Ok(blk)
            },
            &mut |blk_nr, bytes| {
                pending_writes.push((blk_nr, bytes.to_vec()));
                Ok(())
            },
        );
        let (root, _) = match res {
            Ok(val) => val,
            Err(err) => {
                for meta_blk in newly_allocated_meta {
                    let _ = self.release_data_block(meta_blk);
                }
                return Err(err);
            }
        };

        let cur_flags = read_le32(inode, 0x20) & !EXT4_HUGE_FILE_FL;
        write_le32(inode, 0x20, cur_flags | EXT4_EXTENTS_FL);
        for (blk_nr, bytes) in pending_writes {
            self.write_block(blk_nr, &bytes)?;
        }
        inode[0x28..0x64].copy_from_slice(&root);
        set_inode_size_u64(inode, logical_size);
        let facl_blks = u64::from(inode_file_acl(inode) != 0);
        set_inode_blocks_count(
            inode,
            data_blks + (newly_allocated_meta.len() as u64) + facl_blks,
            self.block_size,
        );
        Ok(())
    }

    fn init_new_inode(&self, mode: u16, uid: u32, gid: u32, links: u16) -> Vec<u8> {
        let mut inode = vec![0_u8; self.inode_size];
        let now = current_unix_secs();
        write_le16(&mut inode, 0x00, mode);
        write_le16(&mut inode, 0x02, uid as u16);
        write_le16(&mut inode, 0x78, (uid >> 16) as u16);
        write_le32(&mut inode, 0x08, now);
        write_le32(&mut inode, 0x0c, now);
        write_le32(&mut inode, 0x10, now);
        write_le16(&mut inode, 0x18, gid as u16);
        write_le16(&mut inode, 0x7a, (gid >> 16) as u16);
        write_le16(&mut inode, 0x1a, links);
        if self.inode_size > 128 {
            let want_extra = read_le16(&self.sb, 0x15e);
            let extra = if want_extra >= 4 && (128 + (want_extra as usize)) <= self.inode_size {
                want_extra
            } else if (sb_ro_compat(&self.sb) & EXT4_RO_COMPAT_EXTRA_ISIZE) != 0
                && self.inode_size >= 160
            {
                32
            } else {
                0
            };
            write_le16(&mut inode, 0x80, extra);
            if extra >= 20 {
                write_le32(&mut inode, 0x90, now);
            }
        }
        inode
    }

    pub fn mkdir_all(
        &mut self,
        path: &str,
        perm: u16,
        uid: u32,
        gid: u32,
        selinux_ctx: Option<&[u8]>,
    ) -> Ext4Result<u32> {
        let parts = split_ext4_path(path)?;
        let mut cur_ino = EXT4_ROOT_INO;
        for part in parts {
            let cur_inode = self.read_inode(cur_ino)?;
            if (read_le16(&cur_inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
                return Err(Ext4Error::NotDir);
            }
            let entries = self.read_dir_entries_from_inode(&cur_inode)?;
            if let Some(found) = entries.iter().find(|item| item.name == part.as_bytes()) {
                let child_inode = self.read_inode(found.inode)?;
                if (read_le16(&child_inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
                    return Err(Ext4Error::NotDir);
                }
                cur_ino = found.inode;
                continue;
            }

            cur_ino = self.create_dir_in(cur_ino, part.as_bytes(), perm, uid, gid, selinux_ctx)?;
        }
        Ok(cur_ino)
    }

    /// Creates a new child directory directly under parent_ino without walking from the root.
    /// Callers must ensure name does not already exist in parent_ino.
    pub fn create_dir_in(
        &mut self,
        parent_ino: u32,
        name: &[u8],
        perm: u16,
        uid: u32,
        gid: u32,
        selinux_ctx: Option<&[u8]>,
    ) -> Ext4Result<u32> {
        validate_entry_name(name)?;
        let parent_inode = self.read_inode(parent_ino)?;
        if (read_le16(&parent_inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
            return Err(Ext4Error::NotDir);
        }

        let new_ino = self.alloc_inode(true)?;
        let dir_blk = self.alloc_block()?;
        let mut blk_buf = vec![0_u8; self.block_size];
        init_empty_dir_block(&self.sb, new_ino, 0, parent_ino, &mut blk_buf);
        self.write_block(dir_blk, &blk_buf)?;

        let mut new_inode = self.init_new_inode(EXT4_S_IFDIR | (perm & 0o7777), uid, gid, 2);
        self.assign_inode_data_runs(
            new_ino,
            &mut new_inode,
            vec![ExtentRun {
                logical: 0,
                physical: dir_blk,
                len: 1,
                unwritten: false,
            }],
            self.block_size as u64,
        )?;
        self.write_inode(new_ino, &mut new_inode)?;

        if let Some(ctx) = selinux_ctx {
            self.set_xattr_by_ino(new_ino, "security.selinux", ctx)?;
        }

        self.insert_dir_entry(parent_ino, new_ino, EXT4_FT_DIR, name)?;
        let mut parent_inode = self.read_inode(parent_ino)?;
        let parent_links = read_le16(&parent_inode, 0x1a);
        if parent_links > 1 {
            let next_links = if parent_links + 1 >= EXT4_LINK_MAX {
                1
            } else {
                parent_links + 1
            };
            write_le16(&mut parent_inode, 0x1a, next_links);
            self.write_inode(parent_ino, &mut parent_inode)?;
        }
        Ok(new_ino)
    }

    fn write_allocated_data(&mut self, ino: u32, inode: &mut [u8], data: &[u8]) -> Ext4Result<()> {
        let bsize = self.block_size;
        let needed_blocks = data.len().div_ceil(bsize);
        let runs = if needed_blocks > 0 {
            let alloc_runs = self.alloc_blocks(needed_blocks)?;
            let mut byte_off = 0_usize;
            for run in &alloc_runs {
                let run_bytes = (run.len as usize)
                    .checked_mul(bsize)
                    .ok_or(Ext4Error::Overflow)?;
                let take = (data.len() - byte_off).min(run_bytes);
                let full_blocks = take / bsize;
                let full_bytes = full_blocks * bsize;
                if full_bytes > 0 {
                    self.write_blocks(run.physical, &data[byte_off..byte_off + full_bytes])?;
                    byte_off += full_bytes;
                }
                let tail_bytes = take - full_bytes;
                if tail_bytes > 0 {
                    let mut blk = vec![0_u8; bsize];
                    blk[..tail_bytes].copy_from_slice(&data[byte_off..byte_off + tail_bytes]);
                    self.write_block(run.physical + full_blocks as u64, &blk)?;
                    byte_off += tail_bytes;
                }
            }
            alloc_runs
        } else {
            Vec::new()
        };
        self.assign_inode_data_runs(ino, inode, runs, data.len() as u64)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_entry_in(
        &mut self,
        parent_ino: u32,
        name: &[u8],
        mode: u16,
        file_type: u8,
        uid: u32,
        gid: u32,
        selinux_ctx: Option<&[u8]>,
        populate: impl FnOnce(&mut Self, u32, &mut [u8]) -> Ext4Result<()>,
    ) -> Ext4Result<u32> {
        validate_entry_name(name)?;
        let parent_inode = self.read_inode(parent_ino)?;
        if (read_le16(&parent_inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
            return Err(Ext4Error::NotDir);
        }

        let new_ino = self.alloc_inode(false)?;
        let mut new_inode = self.init_new_inode(mode, uid, gid, 1);
        populate(self, new_ino, &mut new_inode)?;
        self.write_inode(new_ino, &mut new_inode)?;
        if let Some(ctx) = selinux_ctx {
            self.set_xattr_by_ino(new_ino, "security.selinux", ctx)?;
        }
        self.insert_dir_entry(parent_ino, new_ino, file_type, name)?;
        Ok(new_ino)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_or_replace_entry(
        &mut self,
        path: &str,
        mode: u16,
        file_type: u8,
        uid: u32,
        gid: u32,
        selinux_ctx: Option<&[u8]>,
        populate: impl FnOnce(&mut Self, u32, &mut [u8]) -> Ext4Result<()>,
    ) -> Ext4Result<u32> {
        if self.resolve_path(path).is_ok() {
            self.remove_file_or_symlink(path)?;
        }
        let (parent_ino, name) = self.resolve_parent(path)?;
        self.create_entry_in(
            parent_ino,
            &name,
            mode,
            file_type,
            uid,
            gid,
            selinux_ctx,
            populate,
        )
    }

    /// Streams a regular file from src_ino in src into a new entry under parent_ino using the
    /// caller-supplied block-aligned scratch buffer. Both filesystems must share the same block
    /// size, and callers must ensure name does not already exist in parent_ino.
    #[allow(clippy::too_many_arguments)]
    pub fn copy_file_from_in<R: Ext4Storage>(
        &mut self,
        parent_ino: u32,
        name: &[u8],
        src: &Ext4Fs<R>,
        src_ino: u32,
        perm: u16,
        uid: u32,
        gid: u32,
        scratch: &mut [u8],
    ) -> Ext4Result<u32> {
        let bsize = self.block_size;
        if src.block_size != bsize || scratch.len() < bsize || !scratch.len().is_multiple_of(bsize)
        {
            return Err(Ext4Error::InvalidArg);
        }
        let src_inode = src.read_inode(src_ino)?;
        if (read_le16(&src_inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFREG {
            return Err(Ext4Error::InvalidArg);
        }
        if (read_le32(&src_inode, 0x20) & (EXT4_INLINE_DATA_FL | EXT4_ENCRYPT_FL)) != 0 {
            return Err(Ext4Error::Unsupported);
        }
        let file_size = inode_size_u64(&src_inode);
        let mut src_mapped =
            read_inode_all_blocks(&src_inode, bsize, &mut |blk| src.read_block(blk))?;
        src_mapped.runs.sort_by_key(|run| run.logical);
        src.validate_inode_block_bounds(&src_mapped)?;

        self.create_entry_in(
            parent_ino,
            name,
            EXT4_S_IFREG | (perm & 0o7777),
            EXT4_FT_REG_FILE,
            uid,
            gid,
            None,
            |dst, new_ino, new_inode| {
                dst.stream_runs_into_inode(
                    new_ino,
                    new_inode,
                    src,
                    &src_mapped.runs,
                    file_size,
                    scratch,
                )
            },
        )
    }

    fn stream_runs_into_inode<R: Ext4Storage>(
        &mut self,
        ino: u32,
        inode: &mut [u8],
        src: &Ext4Fs<R>,
        src_runs: &[ExtentRun],
        file_size: u64,
        scratch: &mut [u8],
    ) -> Ext4Result<()> {
        let bsize = self.block_size;
        let total_blocks_u64 = file_size.div_ceil(bsize as u64);
        let total_blocks = usize::try_from(total_blocks_u64).map_err(|_| Ext4Error::TooBig)?;
        let total_blocks_u32 = u32::try_from(total_blocks_u64).map_err(|_| Ext4Error::TooBig)?;
        if total_blocks == 0 {
            return self.assign_inode_data_runs(ino, inode, Vec::new(), 0);
        }

        let dst_runs = self.alloc_blocks(total_blocks)?;
        let window_cap = u32::try_from(scratch.len() / bsize).unwrap_or(u32::MAX);
        let mut src_cursor = 0_usize;
        let mut dst_cursor = 0_usize;
        let mut dst_run_off = 0_u32;
        let mut win_start = 0_u32;

        while win_start < total_blocks_u32 {
            let win_blks = (total_blocks_u32 - win_start).min(window_cap);
            let win_end = win_start + win_blks;
            let win_buf = &mut scratch[..(win_blks as usize) * bsize];

            src.fill_logical_block_window(src_runs, &mut src_cursor, win_start, win_end, win_buf)?;
            if win_end == total_blocks_u32 {
                let tail = (file_size % (bsize as u64)) as usize;
                if tail != 0 {
                    let valid_end = win_buf.len() - bsize + tail;
                    win_buf[valid_end..].fill(0);
                }
            }

            let mut written_blks = 0_u32;
            while written_blks < win_blks {
                let dst_run = dst_runs[dst_cursor];
                let take = (win_blks - written_blks).min(dst_run.len - dst_run_off);
                let byte_start = (written_blks as usize) * bsize;
                let byte_end = ((written_blks + take) as usize) * bsize;
                self.write_blocks(
                    dst_run.physical + u64::from(dst_run_off),
                    &win_buf[byte_start..byte_end],
                )?;
                written_blks += take;
                dst_run_off += take;
                if dst_run_off == dst_run.len {
                    dst_cursor += 1;
                    dst_run_off = 0;
                }
            }
            win_start = win_end;
        }

        self.assign_inode_data_runs(ino, inode, dst_runs, file_size)
    }

    fn fill_logical_block_window(
        &self,
        sorted_runs: &[ExtentRun],
        cursor: &mut usize,
        win_start: u32,
        win_end: u32,
        win_buf: &mut [u8],
    ) -> Ext4Result<()> {
        let bsize = self.block_size;
        let mut filled_blk = win_start;
        while *cursor < sorted_runs.len() {
            let run = sorted_runs[*cursor];
            let run_end = run.logical + run.len;
            if run_end <= win_start {
                *cursor += 1;
                continue;
            }
            if run.logical >= win_end {
                break;
            }
            let seg_start = run.logical.max(win_start);
            let seg_end = run_end.min(win_end);
            if seg_start > filled_blk {
                let gap_start = ((filled_blk - win_start) as usize) * bsize;
                let gap_end = ((seg_start - win_start) as usize) * bsize;
                win_buf[gap_start..gap_end].fill(0);
            }
            let dst_start = ((seg_start - win_start) as usize) * bsize;
            let dst_end = ((seg_end - win_start) as usize) * bsize;
            if run.unwritten {
                win_buf[dst_start..dst_end].fill(0);
            } else {
                let phys = run.physical + u64::from(seg_start - run.logical);
                self.read_blocks_into(phys, &mut win_buf[dst_start..dst_end])?;
            }
            filled_blk = seg_end;
            if run_end <= win_end {
                *cursor += 1;
            } else {
                break;
            }
        }
        if filled_blk < win_end {
            let gap_start = ((filled_blk - win_start) as usize) * bsize;
            win_buf[gap_start..].fill(0);
        }
        Ok(())
    }

    pub fn write_file(
        &mut self,
        path: &str,
        data: &[u8],
        perm: u16,
        uid: u32,
        gid: u32,
        selinux_ctx: Option<&[u8]>,
    ) -> Ext4Result<u32> {
        self.create_or_replace_entry(
            path,
            EXT4_S_IFREG | (perm & 0o7777),
            EXT4_FT_REG_FILE,
            uid,
            gid,
            selinux_ctx,
            |fs, ino, inode| fs.write_allocated_data(ino, inode, data),
        )
    }

    fn populate_symlink_inode(
        &mut self,
        ino: u32,
        inode: &mut [u8],
        target_bytes: &[u8],
    ) -> Ext4Result<()> {
        if target_bytes.len() < 60 {
            inode[0x28..0x28 + target_bytes.len()].copy_from_slice(target_bytes);
            set_inode_size_u64(inode, target_bytes.len() as u64);
            set_inode_blocks_count(inode, 0, self.block_size);
            Ok(())
        } else {
            self.write_allocated_data(ino, inode, target_bytes)
        }
    }

    pub fn create_symlink(
        &mut self,
        path: &str,
        target: &str,
        uid: u32,
        gid: u32,
        selinux_ctx: Option<&[u8]>,
    ) -> Ext4Result<u32> {
        let target_bytes = target.as_bytes();
        self.create_or_replace_entry(
            path,
            EXT4_S_IFLNK | 0o777,
            EXT4_FT_SYMLINK,
            uid,
            gid,
            selinux_ctx,
            |fs, ino, inode| fs.populate_symlink_inode(ino, inode, target_bytes),
        )
    }

    /// Creates a new symlink directly under parent_ino without walking from the root.
    /// Callers must ensure name does not already exist in parent_ino.
    pub fn create_symlink_in(
        &mut self,
        parent_ino: u32,
        name: &[u8],
        target: &str,
        perm: u16,
        uid: u32,
        gid: u32,
    ) -> Ext4Result<u32> {
        let target_bytes = target.as_bytes();
        self.create_entry_in(
            parent_ino,
            name,
            EXT4_S_IFLNK | (perm & 0o7777),
            EXT4_FT_SYMLINK,
            uid,
            gid,
            None,
            |fs, ino, inode| fs.populate_symlink_inode(ino, inode, target_bytes),
        )
    }

    pub fn remove_file_or_symlink(&mut self, path: &str) -> Ext4Result<()> {
        let (parent_ino, name) = self.resolve_parent(path)?;
        let target_ino = self.resolve_path(path)?;
        let target_inode = self.read_inode(target_ino)?;
        if (read_le16(&target_inode, 0x00) & EXT4_S_IFMT) == EXT4_S_IFDIR {
            return Err(Ext4Error::IsDir);
        }
        let unlinked_ino = self.remove_dir_entry(parent_ino, &name)?;
        debug_assert_eq!(unlinked_ino, target_ino);
        self.decref_inode_on_unlink(target_ino, false)
    }

    pub fn rmdir(&mut self, path: &str) -> Ext4Result<()> {
        let (parent_ino, name) = self.resolve_parent(path)?;
        let target_ino = self.resolve_path(path)?;
        if target_ino == EXT4_ROOT_INO {
            return Err(Ext4Error::Busy);
        }
        let target_inode = self.read_inode(target_ino)?;
        if (read_le16(&target_inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
            return Err(Ext4Error::NotDir);
        }
        let entries = self.read_dir_entries_from_inode(&target_inode)?;
        if entries.iter().any(|e| e.name != b"." && e.name != b"..") {
            return Err(Ext4Error::NotEmpty);
        }

        self.remove_dir_entry(parent_ino, &name)?;
        let mut parent_inode = self.read_inode(parent_ino)?;
        let plinks = read_le16(&parent_inode, 0x1a);
        if plinks > 2 {
            write_le16(&mut parent_inode, 0x1a, plinks - 1);
            self.write_inode(parent_ino, &mut parent_inode)?;
        }

        let mut target_mut = self.read_inode(target_ino)?;
        write_le16(&mut target_mut, 0x1a, 1);
        self.write_inode(target_ino, &mut target_mut)?;
        self.decref_inode_on_unlink(target_ino, true)
    }

    pub fn remove_recursive(&mut self, path: &str, keep_dir_mountpoint: bool) -> Ext4Result<()> {
        let target_ino = match self.resolve_path(path) {
            Ok(ino) => ino,
            Err(Ext4Error::NotFound) => return Ok(()),
            Err(err) => return Err(err),
        };
        let inode = self.read_inode(target_ino)?;
        if (read_le16(&inode, 0x00) & EXT4_S_IFMT) != EXT4_S_IFDIR {
            return self.remove_file_or_symlink(path);
        }

        let mut dirs_postorder = vec![path.to_owned()];
        let mut files_to_rm = Vec::new();
        let mut frontier = VecDeque::from([path.to_owned()]);

        while let Some(dir_path) = frontier.pop_front() {
            let entries = self.read_dir(&dir_path)?;
            for entry in entries {
                if entry.name == b"." || entry.name == b".." {
                    continue;
                }
                let name_str = std::str::from_utf8(&entry.name).map_err(|_| Ext4Error::BadUtf8)?;
                let child = if dir_path == "/" {
                    format!("/{name_str}")
                } else {
                    format!("{dir_path}/{name_str}")
                };
                let child_inode = self.read_inode(entry.inode)?;
                if (read_le16(&child_inode, 0x00) & EXT4_S_IFMT) == EXT4_S_IFDIR {
                    frontier.push_back(child.clone());
                    dirs_postorder.push(child);
                } else {
                    files_to_rm.push(child);
                }
            }
        }

        for file_path in files_to_rm {
            self.remove_file_or_symlink(&file_path)?;
        }
        for dir_path in dirs_postorder.into_iter().rev() {
            if keep_dir_mountpoint && dir_path == path {
                continue;
            }
            self.rmdir(&dir_path)?;
        }
        Ok(())
    }

    fn decref_inode_on_unlink(&mut self, ino: u32, is_dir: bool) -> Ext4Result<()> {
        let mut inode = self.read_inode(ino)?;
        let links = read_le16(&inode, 0x1a);
        if links > 1 {
            write_le16(&mut inode, 0x1a, links - 1);
            return self.write_inode(ino, &mut inode);
        }

        if !is_fast_symlink(&inode) {
            let mapped =
                read_inode_all_blocks(&inode, self.block_size, &mut |blk| self.read_block(blk))?;
            self.free_inode_mapped_blocks(&mapped)?;
        }
        self.decref_or_free_file_acl(&inode)?;

        inode.fill(0);
        write_le32(&mut inode, 0x14, current_unix_secs().max(1));
        self.write_inode(ino, &mut inode)?;
        self.free_inode_bit(ino, is_dir)
    }

    pub fn set_inode_attrs(
        &mut self,
        path: &str,
        mode: Option<u16>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Ext4Result<()> {
        let ino = self.resolve_path(path)?;
        self.set_inode_attrs_by_ino(ino, mode, uid, gid)
    }

    pub fn set_inode_attrs_by_ino(
        &mut self,
        ino: u32,
        mode: Option<u16>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Ext4Result<()> {
        let mut inode = self.read_inode(ino)?;
        if let Some(new_mode) = mode {
            let stored = if (new_mode & EXT4_S_IFMT) == 0 {
                (read_le16(&inode, 0x00) & EXT4_S_IFMT) | (new_mode & 0o7777)
            } else {
                new_mode
            };
            write_le16(&mut inode, 0x00, stored);
        }
        if let Some(new_uid) = uid {
            write_le16(&mut inode, 0x02, new_uid as u16);
            write_le16(&mut inode, 0x78, (new_uid >> 16) as u16);
        }
        if let Some(new_gid) = gid {
            write_le16(&mut inode, 0x18, new_gid as u16);
            write_le16(&mut inode, 0x7a, (new_gid >> 16) as u16);
        }
        self.write_inode(ino, &mut inode)
    }

    pub fn set_xattr(&mut self, path: &str, name: &str, value: &[u8]) -> Ext4Result<()> {
        let ino = self.resolve_path(path)?;
        self.set_xattr_by_ino(ino, name, value)
    }

    pub fn set_xattr_by_ino(&mut self, ino: u32, full_name: &str, value: &[u8]) -> Ext4Result<()> {
        self.set_xattrs_by_ino(ino, &[(full_name, value)])
    }

    /// Sets or updates one or more extended attributes on ino in a single inode read/write pass.
    pub fn set_xattrs_by_ino(&mut self, ino: u32, attrs: &[(&str, &[u8])]) -> Ext4Result<()> {
        if attrs.is_empty() {
            return Ok(());
        }
        let mut parsed = Vec::with_capacity(attrs.len());
        for &(full_name, value) in attrs {
            let (name_index, short_name) = parse_xattr_name(full_name)?;
            parsed.push((name_index, short_name, value));
        }

        let mut inode = self.read_inode(ino)?;
        let mut entries = read_inline_xattrs(&inode)?;
        let old_facl = inode_file_acl(&inode);
        if old_facl != 0 {
            let blk = self.read_block(old_facl)?;
            entries.extend(read_block_xattrs(&blk)?);
        }

        for (name_index, short_name, value) in parsed {
            if let Some(existing) = entries
                .iter_mut()
                .find(|item| item.name_index == name_index && item.name == short_name)
            {
                existing.value = value.to_vec();
            } else {
                entries.push(Ext4Xattr {
                    name_index,
                    name: short_name,
                    value: value.to_vec(),
                });
            }
        }

        if try_encode_inline_xattrs(&mut inode, &entries) {
            if old_facl != 0 {
                self.decref_or_free_file_acl(&inode)?;
                set_inode_file_acl(&mut inode, 0);
                let cur_fs_blks = inode_blocks_count(&inode, self.block_size);
                if cur_fs_blks > 0 {
                    set_inode_blocks_count(&mut inode, cur_fs_blks - 1, self.block_size);
                }
            }
            return self.write_inode(ino, &mut inode);
        }

        try_encode_inline_xattrs(&mut inode, &[]);
        let new_facl = self.alloc_block()?;
        let mut blk_buf = vec![0_u8; self.block_size];
        if !try_encode_block_xattrs(&self.sb, new_facl, 1, &mut blk_buf, &entries) {
            self.free_block_raw(new_facl)?;
            return Err(Ext4Error::NoSpace);
        }
        self.write_block(new_facl, &blk_buf)?;
        if old_facl != 0 {
            self.decref_or_free_file_acl(&inode)?;
        } else {
            let cur_fs_blks = inode_blocks_count(&inode, self.block_size);
            set_inode_blocks_count(&mut inode, cur_fs_blks + 1, self.block_size);
        }
        set_inode_file_acl(&mut inode, new_facl);
        self.write_inode(ino, &mut inode)
    }
}

fn validate_entry_name(name: &[u8]) -> Ext4Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name == b"."
        || name == b".."
        || name.contains(&b'/')
        || name.contains(&0)
    {
        return Err(Ext4Error::InvalidArg);
    }
    Ok(())
}

fn split_ext4_path(path: &str) -> Ext4Result<Vec<&str>> {
    if !path.starts_with('/') {
        return Err(Ext4Error::InvalidArg);
    }
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts
        .iter()
        .any(|&p| p == "." || p == ".." || p.len() > 255)
    {
        return Err(Ext4Error::InvalidArg);
    }
    Ok(parts)
}

fn lookup_sorted_run_block(
    runs: &[ExtentRun],
    cursor: &mut usize,
    lblk: u32,
) -> Option<(u64, bool)> {
    while *cursor < runs.len() {
        let run = runs[*cursor];
        let run_end = run.logical.saturating_add(run.len);
        if lblk < run.logical {
            return None;
        }
        if lblk < run_end {
            return Some((run.physical + u64::from(lblk - run.logical), run.unwritten));
        }
        *cursor += 1;
    }
    None
}

fn fill_padded_block(data: &[u8], blk_idx: usize, bsize: usize, out: &mut [u8]) {
    let start = blk_idx * bsize;
    let take = data.len().saturating_sub(start).min(bsize);
    if take > 0 {
        out[..take].copy_from_slice(&data[start..start + take]);
    }
    if take < bsize {
        out[take..].fill(0);
    }
}

fn count_blocks_reaching_zero(
    shared_refcounts: Option<&HashMap<u64, u32>>,
    candidates: &[u64],
) -> usize {
    let Some(counts) = shared_refcounts else {
        let mut uniq = candidates.to_vec();
        uniq.sort_unstable();
        uniq.dedup();
        return uniq.len();
    };
    let mut local_counts: HashMap<u64, u32> = HashMap::new();
    let mut freed = 0_usize;
    for &phys in candidates {
        let cur = *local_counts
            .entry(phys)
            .or_insert_with(|| counts.get(&phys).copied().unwrap_or(1));
        if cur <= 1 {
            if cur == 1 {
                *local_counts.get_mut(&phys).unwrap() = 0;
                freed += 1;
            }
        } else {
            *local_counts.get_mut(&phys).unwrap() = cur - 1;
        }
    }
    freed
}

fn build_runs_from_plan(
    plan: &[BlockPatchPlan],
    alloc_runs: &[ExtentRun],
) -> Ext4Result<Vec<ExtentRun>> {
    let mut runs = Vec::with_capacity(plan.len());
    let mut alloc_iter = alloc_runs
        .iter()
        .flat_map(|run| (0..run.len).map(move |off| run.physical + u64::from(off)));
    for (lblk_idx, action) in plan.iter().enumerate() {
        let phys = match *action {
            BlockPatchPlan::Hole => continue,
            BlockPatchPlan::Keep(blk) | BlockPatchPlan::Overwrite(blk) => blk,
            BlockPatchPlan::Alloc => alloc_iter.next().ok_or(Ext4Error::NoSpace)?,
        };
        if phys == 0 {
            return Err(Ext4Error::InvalidArg);
        }
        runs.push(ExtentRun {
            logical: lblk_idx as u32,
            physical: phys,
            len: 1,
            unwritten: false,
        });
    }
    Ok(runs)
}

fn estimate_extent_tree_blocks(
    num_extents: usize,
    bsize: usize,
    has_csum: bool,
) -> Ext4Result<usize> {
    if num_extents <= 4 {
        return Ok(0);
    }
    let tail_bytes = if has_csum { 4 } else { 0 };
    if bsize <= 12 + tail_bytes {
        return Err(Ext4Error::InvalidArg);
    }
    let max_per_block = (bsize - 12 - tail_bytes) / 12;
    if max_per_block == 0 {
        return Err(Ext4Error::InvalidArg);
    }
    let mut level_nodes = num_extents.div_ceil(max_per_block);
    let mut total_blocks = level_nodes;
    let mut depth = 1_usize;
    while level_nodes > 4 {
        if depth >= 5 {
            return Err(Ext4Error::TooBig);
        }
        level_nodes = level_nodes.div_ceil(max_per_block);
        total_blocks = total_blocks
            .checked_add(level_nodes)
            .ok_or(Ext4Error::Overflow)?;
        depth += 1;
    }
    Ok(total_blocks)
}
