//! Ext4 extent tree and legacy indirect block-map reader, builder, and collector.

use crate::csum::{
    EXT4_S_IFLNK, read_le16, read_le32, sb_block_size, sb_has_metadata_csum,
    update_extent_block_checksum, write_le16, write_le32,
};
use crate::error::{Ext4Error, Ext4Result};
use crate::{EXT4_EXTENT_MAGIC, EXT4_EXTENTS_FL, EXT4_S_IFMT};

const EXT_INIT_MAX_LEN: u32 = 32768;
const EXT4_INODE_ROOT_MAX_ENTRIES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtentRun {
    pub logical: u32,
    pub physical: u64,
    pub len: u32,
    pub unwritten: bool,
}

#[derive(Clone, Debug, Default)]
pub struct InodeBlocks {
    pub runs: Vec<ExtentRun>,
    pub tree_blocks: Vec<u64>,
}

impl InodeBlocks {
    pub fn iter_data_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.runs
            .iter()
            .flat_map(|run| (0..run.len).map(move |off| run.physical + u64::from(off)))
    }

    pub fn iter_phys_blocks(&self) -> impl Iterator<Item = u64> + '_ {
        self.iter_data_blocks()
            .chain(self.tree_blocks.iter().copied())
    }
}

pub fn inode_uses_extents(inode: &[u8]) -> bool {
    (read_le32(inode, 0x20) & EXT4_EXTENTS_FL) != 0
}

pub fn is_fast_symlink(inode: &[u8]) -> bool {
    let mode = read_le16(inode, 0x00);
    let size = u64::from(read_le32(inode, 0x04)) | (u64::from(read_le32(inode, 0x6c)) << 32);
    let blocks = read_le32(inode, 0x1c);
    (mode & EXT4_S_IFMT) == EXT4_S_IFLNK && !inode_uses_extents(inode) && blocks == 0 && size < 60
}

pub fn read_extent_tree<F>(
    inode: &[u8],
    block_size: usize,
    read_block: &mut F,
) -> Ext4Result<InodeBlocks>
where
    F: FnMut(u64) -> Ext4Result<Vec<u8>>,
{
    let mut out = InodeBlocks::default();
    walk_extent_node(&inode[0x28..0x64], block_size, read_block, &mut out)?;
    out.runs.sort_by_key(|run| run.logical);
    Ok(out)
}

fn walk_extent_node<F>(
    node: &[u8],
    block_size: usize,
    read_block: &mut F,
    out: &mut InodeBlocks,
) -> Ext4Result<()>
where
    F: FnMut(u64) -> Ext4Result<Vec<u8>>,
{
    if node.len() < 12 || read_le16(node, 0) != EXT4_EXTENT_MAGIC {
        return Err(Ext4Error::Io(libc::EIO));
    }
    let entries = read_le16(node, 2) as usize;
    let max_entries = read_le16(node, 4) as usize;
    let depth = read_le16(node, 6);
    if entries > max_entries || 12 + entries * 12 > node.len() {
        return Err(Ext4Error::Io(libc::EIO));
    }
    if depth == 0 {
        for idx in 0..entries {
            let off = 12 + idx * 12;
            let raw_len = u32::from(read_le16(node, off + 4));
            let physical =
                (u64::from(read_le16(node, off + 6)) << 32) | u64::from(read_le32(node, off + 8));
            let (len, unwritten) = if raw_len > EXT_INIT_MAX_LEN {
                (raw_len - EXT_INIT_MAX_LEN, true)
            } else {
                (raw_len, false)
            };
            if len > 0 {
                out.runs.push(ExtentRun {
                    logical: read_le32(node, off),
                    physical,
                    len,
                    unwritten,
                });
            }
        }
        return Ok(());
    }
    for idx in 0..entries {
        let off = 12 + idx * 12;
        let child_blk =
            (u64::from(read_le16(node, off + 8)) << 32) | u64::from(read_le32(node, off + 4));
        out.tree_blocks.push(child_blk);
        let child_buf = read_block(child_blk)?;
        if child_buf.len() != block_size {
            return Err(Ext4Error::Io(libc::EIO));
        }
        walk_extent_node(&child_buf, block_size, read_block, out)?;
    }
    Ok(())
}

pub fn read_indirect_blocks<F>(
    inode: &[u8],
    block_size: usize,
    read_block: &mut F,
) -> Ext4Result<InodeBlocks>
where
    F: FnMut(u64) -> Ext4Result<Vec<u8>>,
{
    let mut out = InodeBlocks::default();
    if is_fast_symlink(inode) {
        return Ok(out);
    }
    let ptrs_per_block = block_size / 4;
    let mut raw_blks = [0_u32; 15];
    for (idx, slot) in raw_blks.iter_mut().enumerate() {
        *slot = read_le32(inode, 0x28 + idx * 4);
    }
    for (idx, &blk) in raw_blks[0..12].iter().enumerate() {
        if blk != 0 {
            out.runs.push(ExtentRun {
                logical: idx as u32,
                physical: u64::from(blk),
                len: 1,
                unwritten: false,
            });
        }
    }
    let mut logical_base = 12_u32;
    for (level, stride) in [
        (1_u8, ptrs_per_block as u32),
        (2_u8, (ptrs_per_block * ptrs_per_block) as u32),
        (3_u8, 0_u32),
    ] {
        let meta = raw_blks[11 + usize::from(level)];
        if meta != 0 {
            collect_indirect_level(
                u64::from(meta),
                level,
                logical_base,
                ptrs_per_block,
                read_block,
                &mut out,
            )?;
        }
        logical_base = logical_base.saturating_add(stride);
    }
    Ok(out)
}

fn collect_indirect_level<F>(
    meta_blk: u64,
    level: u8,
    logical_base: u32,
    ptrs_per_block: usize,
    read_block: &mut F,
    out: &mut InodeBlocks,
) -> Ext4Result<()>
where
    F: FnMut(u64) -> Ext4Result<Vec<u8>>,
{
    out.tree_blocks.push(meta_blk);
    let buf = read_block(meta_blk)?;
    let span: u32 = match level {
        1 => 1,
        2 => ptrs_per_block as u32,
        3 => (ptrs_per_block * ptrs_per_block) as u32,
        _ => return Err(Ext4Error::Io(libc::EIO)),
    };
    for idx in 0..ptrs_per_block {
        let ptr = u64::from(read_le32(&buf, idx * 4));
        if ptr == 0 {
            continue;
        }
        let sub_logical = logical_base + (idx as u32) * span;
        if level == 1 {
            out.runs.push(ExtentRun {
                logical: sub_logical,
                physical: ptr,
                len: 1,
                unwritten: false,
            });
        } else {
            collect_indirect_level(ptr, level - 1, sub_logical, ptrs_per_block, read_block, out)?;
        }
    }
    Ok(())
}

pub fn read_inode_all_blocks<F>(
    inode: &[u8],
    block_size: usize,
    read_block: &mut F,
) -> Ext4Result<InodeBlocks>
where
    F: FnMut(u64) -> Ext4Result<Vec<u8>>,
{
    if inode_uses_extents(inode) {
        read_extent_tree(inode, block_size, read_block)
    } else {
        read_indirect_blocks(inode, block_size, read_block)
    }
}

pub fn normalize_extent_runs(mut runs: Vec<ExtentRun>) -> Vec<ExtentRun> {
    const EXT_UNWRITTEN_MAX_LEN: u32 = 32767;

    runs.retain(|run| run.len > 0);
    runs.sort_by_key(|run| run.logical);
    let mut merged: Vec<ExtentRun> = Vec::new();
    for mut cur in runs {
        let max_len = if cur.unwritten {
            EXT_UNWRITTEN_MAX_LEN
        } else {
            EXT_INIT_MAX_LEN
        };
        if let Some(prev) = merged.last_mut()
            && prev.logical.checked_add(prev.len) == Some(cur.logical)
            && prev.physical.checked_add(u64::from(prev.len)) == Some(cur.physical)
            && prev.unwritten == cur.unwritten
            && prev.len < max_len
        {
            let take = cur.len.min(max_len - prev.len);
            prev.len += take;
            cur.logical += take;
            cur.physical += u64::from(take);
            cur.len -= take;
        }
        while cur.len > 0 {
            let chunk = cur.len.min(max_len);
            merged.push(ExtentRun {
                logical: cur.logical,
                physical: cur.physical,
                len: chunk,
                unwritten: cur.unwritten,
            });
            cur.logical += chunk;
            cur.physical += u64::from(chunk);
            cur.len -= chunk;
        }
    }
    merged
}

#[derive(Clone, Copy)]
struct IndexEntry {
    logical: u32,
    leaf_phys: u64,
}

pub fn build_extent_tree<A, W>(
    sb: &[u8; 1024],
    ino: u32,
    generation: u32,
    raw_runs: Vec<ExtentRun>,
    alloc_block: &mut A,
    write_block: &mut W,
) -> Ext4Result<([u8; 60], Vec<u64>)>
where
    A: FnMut() -> Ext4Result<u64>,
    W: FnMut(u64, &[u8]) -> Ext4Result<()>,
{
    let runs = normalize_extent_runs(raw_runs);
    let mut root = [0_u8; 60];
    let mut allocated_tree = Vec::new();

    if runs.len() <= EXT4_INODE_ROOT_MAX_ENTRIES {
        write_extent_header(&mut root, runs.len() as u16, 4, 0, generation);
        for (idx, run) in runs.iter().enumerate() {
            write_leaf_entry(&mut root[12 + idx * 12..12 + (idx + 1) * 12], *run);
        }
        return Ok((root, allocated_tree));
    }

    let bsize = sb_block_size(sb);
    let tail_bytes = if sb_has_metadata_csum(sb) { 4 } else { 0 };
    let max_per_block = (bsize - 12 - tail_bytes) / 12;
    if max_per_block == 0 {
        return Err(Ext4Error::InvalidArg);
    }

    let mut cur_indices = write_extent_level(
        sb,
        ino,
        generation,
        bsize,
        max_per_block,
        0,
        &runs,
        |run| run.logical,
        write_leaf_entry,
        &mut allocated_tree,
        alloc_block,
        write_block,
    )?;
    let mut depth = 1_u16;

    while cur_indices.len() > EXT4_INODE_ROOT_MAX_ENTRIES {
        if depth >= 5 {
            return Err(Ext4Error::TooBig);
        }
        cur_indices = write_extent_level(
            sb,
            ino,
            generation,
            bsize,
            max_per_block,
            depth,
            &cur_indices,
            |item| item.logical,
            write_idx_entry,
            &mut allocated_tree,
            alloc_block,
            write_block,
        )?;
        depth += 1;
    }

    write_extent_header(&mut root, cur_indices.len() as u16, 4, depth, generation);
    for (idx, item) in cur_indices.iter().enumerate() {
        write_idx_entry(&mut root[12 + idx * 12..12 + (idx + 1) * 12], *item);
    }
    Ok((root, allocated_tree))
}

#[allow(clippy::too_many_arguments)]
fn write_extent_level<T: Copy, A, W>(
    sb: &[u8; 1024],
    ino: u32,
    generation: u32,
    bsize: usize,
    max_per_block: usize,
    depth: u16,
    items: &[T],
    first_logical: fn(T) -> u32,
    write_entry: fn(&mut [u8], T),
    allocated_tree: &mut Vec<u64>,
    alloc_block: &mut A,
    write_block: &mut W,
) -> Ext4Result<Vec<IndexEntry>>
where
    A: FnMut() -> Ext4Result<u64>,
    W: FnMut(u64, &[u8]) -> Ext4Result<()>,
{
    let mut parent_indices = Vec::new();
    for chunk in items.chunks(max_per_block) {
        let blk_nr = alloc_block()?;
        allocated_tree.push(blk_nr);
        let mut blk = vec![0_u8; bsize];
        write_extent_header(&mut blk, chunk.len() as u16, max_per_block as u16, depth, 0);
        for (idx, &item) in chunk.iter().enumerate() {
            write_entry(&mut blk[12 + idx * 12..12 + (idx + 1) * 12], item);
        }
        update_extent_block_checksum(sb, ino, generation, &mut blk, max_per_block as u16);
        write_block(blk_nr, &blk)?;
        parent_indices.push(IndexEntry {
            logical: first_logical(chunk[0]),
            leaf_phys: blk_nr,
        });
    }
    Ok(parent_indices)
}

fn write_extent_header(
    buf: &mut [u8],
    entries: u16,
    max_entries: u16,
    depth: u16,
    generation: u32,
) {
    write_le16(buf, 0, EXT4_EXTENT_MAGIC);
    write_le16(buf, 2, entries);
    write_le16(buf, 4, max_entries);
    write_le16(buf, 6, depth);
    write_le32(buf, 8, generation);
}

fn write_leaf_entry(buf: &mut [u8], run: ExtentRun) {
    let raw_len = if run.unwritten {
        (EXT_INIT_MAX_LEN + run.len) as u16
    } else {
        run.len as u16
    };
    write_le32(buf, 0, run.logical);
    write_le16(buf, 4, raw_len);
    write_le16(buf, 6, (run.physical >> 32) as u16);
    write_le32(buf, 8, run.physical as u32);
}

fn write_idx_entry(buf: &mut [u8], item: IndexEntry) {
    write_le32(buf, 0, item.logical);
    write_le32(buf, 4, item.leaf_phys as u32);
    write_le16(buf, 8, (item.leaf_phys >> 32) as u16);
    write_le16(buf, 10, 0);
}
