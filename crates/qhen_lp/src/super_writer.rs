//! Target-slot LP super metadata writer with linear extent cloning and CoW unsharing.

use std::fs::File;

use qhen_sys::{
    BootSlot, drop_page_cache, flush_block_fd, format_size, get_fd_size_bytes, pread_full,
    pwrite_full, read_cstr36, round_up_u64, sha256_fd_range as sha256_file_range, write_cstr36,
};

use crate::{
    LP_BLOCK_BYTES, LP_PARTITION_ATTR_READONLY, LP_PARTITION_ATTR_UPDATED, LP_SECTOR_SIZE,
    LP_TARGET_TYPE_LINEAR, LpError, LpExtentAlloc, LpMetadataBlockDevice, LpMetadataExtent,
    LpMetadataGeometry, LpMetadataPartition, LpMetadataPartitionGroup, MAX_LP_EXTENTS,
    MAX_LP_GROUPS, MAX_LP_PARTITIONS, ParsedLpMetadata, SUPER_DEDUP_CHUNK_BYTES, lp_find_partition,
    lp_parse_metadata_at, lp_parse_slot_metadata_at, lp_partition_disk_alloc,
    lp_partition_size_bytes, lp_read_geometry_at, lp_serialize_metadata,
};

const LP_BLOCK_ALIGN_SECTORS: u64 = (LP_BLOCK_BYTES as u64) / LP_SECTOR_SIZE;
/// Minimum LP metadata minor version permitting LP_PARTITION_ATTR_UPDATED (AOSP liblp).
const LP_MINOR_VERSION_FOR_UPDATED_ATTR: u16 = 1;

/// Returns preferred (alignment_sectors, phase_sectors) derived from the super block device
/// descriptor, falling back to 4 KiB alignment when unspecified or not block-multiple.
fn resolve_extent_alignment(bdev: Option<&LpMetadataBlockDevice>) -> (u64, u64) {
    let Some(bdev) = bdev else {
        return (LP_BLOCK_ALIGN_SECTORS, 0);
    };
    let align_bytes = u64::from(bdev.alignment);
    let offset_bytes = u64::from(bdev.alignment_offset);
    let block_bytes = LP_BLOCK_BYTES as u64;
    if align_bytes <= block_bytes
        || !align_bytes.is_multiple_of(block_bytes)
        || !offset_bytes.is_multiple_of(block_bytes)
    {
        return (LP_BLOCK_ALIGN_SECTORS, 0);
    }
    let align_sectors = align_bytes / LP_SECTOR_SIZE;
    let phase_sectors = (offset_bytes / LP_SECTOR_SIZE) % align_sectors;
    (align_sectors, phase_sectors)
}

/// Rounds sector upward to the smallest value congruent to phase_sectors modulo align_sectors.
fn align_sector_up(sector: u64, align_sectors: u64, phase_sectors: u64) -> Option<u64> {
    if align_sectors <= 1 {
        return Some(sector);
    }
    let remainder = sector % align_sectors;
    let delta = if remainder <= phase_sectors {
        phase_sectors - remainder
    } else {
        align_sectors - (remainder - phase_sectors)
    };
    sector.checked_add(delta)
}

fn target_partition_attrs(minor_version: u16) -> u32 {
    if minor_version >= LP_MINOR_VERSION_FOR_UPDATED_ATTR {
        LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_UPDATED
    } else {
        LP_PARTITION_ATTR_READONLY
    }
}

#[derive(Clone, Copy, Debug)]
struct SectorRange {
    start_sec: u64,
    end_sec: u64,
}

#[derive(Clone, Copy)]
struct BlockRun {
    log_blk: u64,
    phys_sec: u64,
    num_blks: u64,
    matched: bool,
}

/// Non-CoW logical partition belonging to a single A/B slot in super, with disk-relative extents.
#[derive(Clone, Debug)]
pub struct SuperSourcePart {
    pub base_name: String,
    pub bytes: u64,
    pub disk_alloc: LpExtentAlloc,
}

fn is_cow_lp_partition(meta: &ParsedLpMetadata, grp_idx: u32, pname: &str) -> bool {
    let gname = meta
        .groups
        .get(grp_idx as usize)
        .map(|g| read_cstr36(&g.name))
        .unwrap_or_default();
    gname == "cow" || pname.ends_with("-cow") || pname.ends_with("-cow-img")
}

/// Collects all non-CoW logical partitions for slot sorted by base name, verifying 4 KiB size
/// alignment and requiring a non-empty system partition.
pub fn collect_super_source_parts(
    meta: &ParsedLpMetadata,
    slot: BootSlot,
    super_first_sec: u64,
) -> Result<Vec<SuperSourcePart>, String> {
    let slot_suf = slot.suffix();
    let mut parts = Vec::new();
    let mut saw_system = false;

    for part in &meta.partitions {
        let name = read_cstr36(&part.name);
        if name.is_empty() || is_cow_lp_partition(meta, part.group_index, &name) {
            continue;
        }
        let Some(base_name) = name.strip_suffix(slot_suf).filter(|stem| !stem.is_empty()) else {
            continue;
        };
        let bytes = lp_partition_size_bytes(meta, part);
        if !bytes.is_multiple_of(LP_BLOCK_BYTES as u64) {
            return Err(format!(
                "super partition {name} has unaligned size ({bytes} B)"
            ));
        }
        let disk_alloc = if bytes == 0 {
            LpExtentAlloc::default()
        } else {
            lp_partition_disk_alloc(meta, &name, super_first_sec)
                .map_err(|err| format!("Failed resolving {name} extents in super: {err}"))?
        };
        if base_name == "system" {
            if bytes == 0 {
                return Err(format!("{name} in super is empty (0 B)"));
            }
            saw_system = true;
        }
        parts.push(SuperSourcePart {
            base_name: base_name.to_owned(),
            bytes,
            disk_alloc,
        });
    }

    if !saw_system {
        return Err(format!(
            "Missing {} in super metadata",
            slot.partition_name("system")
        ));
    }
    parts.sort_by(|left, right| left.base_name.cmp(&right.base_name));
    Ok(parts)
}

fn is_reclaimed_partition(
    meta: &ParsedLpMetadata,
    part: &LpMetadataPartition,
    target_suf: &str,
) -> bool {
    let pname = read_cstr36(&part.name);
    is_cow_lp_partition(meta, part.group_index, &pname)
        || (pname.len() > 2 && pname.ends_with(target_suf))
}

fn collect_active_busy_ranges(
    active_meta: &ParsedLpMetadata,
    super_bytes: u64,
    target_slot: BootSlot,
) -> (Vec<SectorRange>, u64) {
    let target_suf = target_slot.suffix();
    let Some(bdev) = active_meta.block_devices.first() else {
        return (Vec::new(), 0);
    };
    let first_sec = bdev.first_logical_sector;
    let total_sec = bdev.size.min(super_bytes) / LP_SECTOR_SIZE;

    let mut busy = vec![SectorRange {
        start_sec: 0,
        end_sec: first_sec,
    }];
    for part in &active_meta.partitions {
        if is_reclaimed_partition(active_meta, part, target_suf) {
            continue;
        }
        let start = part.first_extent_index as usize;
        let Some(exts) = start
            .checked_add(part.num_extents as usize)
            .and_then(|end| active_meta.extents.get(start..end))
        else {
            continue;
        };
        for ext in exts {
            if ext.target_type == LP_TARGET_TYPE_LINEAR && ext.num_sectors > 0 {
                busy.push(SectorRange {
                    start_sec: ext.target_data,
                    end_sec: ext.target_data.saturating_add(ext.num_sectors),
                });
            }
        }
    }

    (merge_sector_ranges(&busy), total_sec)
}

/// Returns non-empty sector ranges sorted and coalesced into disjoint half-open intervals.
fn merge_sector_ranges(ranges: &[SectorRange]) -> Vec<SectorRange> {
    let mut sorted: Vec<SectorRange> = ranges
        .iter()
        .copied()
        .filter(|range| range.start_sec < range.end_sec)
        .collect();
    sorted.sort_by(|left, right| {
        left.start_sec
            .cmp(&right.start_sec)
            .then(left.end_sec.cmp(&right.end_sec))
    });
    let mut merged: Vec<SectorRange> = Vec::with_capacity(sorted.len());
    for range in sorted {
        if let Some(last) = merged.last_mut()
            && range.start_sec <= last.end_sec
        {
            last.end_sec = last.end_sec.max(range.end_sec);
            continue;
        }
        merged.push(range);
    }
    merged
}

/// Validates that extents are non-empty, linear, block-aligned, non-overlapping, and cover exactly
/// expected_bytes after subtracting sector_bias, returning their physically sorted sector ranges.
fn alloc_to_sorted_ranges(
    extents: &[LpMetadataExtent],
    sector_bias: u64,
    expected_bytes: u64,
) -> Option<Vec<SectorRange>> {
    if extents.is_empty()
        || expected_bytes == 0
        || !expected_bytes.is_multiple_of(LP_BLOCK_BYTES as u64)
    {
        return None;
    }
    let mut total_sectors = 0_u64;
    let mut ranges = Vec::with_capacity(extents.len());
    for ext in extents {
        if ext.target_type != LP_TARGET_TYPE_LINEAR
            || ext.target_source != 0
            || ext.num_sectors == 0
            || !ext.num_sectors.is_multiple_of(LP_BLOCK_ALIGN_SECTORS)
        {
            return None;
        }
        let start_sec = ext.target_data.checked_sub(sector_bias)?;
        if !start_sec.is_multiple_of(LP_BLOCK_ALIGN_SECTORS) {
            return None;
        }
        let end_sec = start_sec.checked_add(ext.num_sectors)?;
        total_sectors = total_sectors.checked_add(ext.num_sectors)?;
        ranges.push(SectorRange { start_sec, end_sec });
    }
    if total_sectors.checked_mul(LP_SECTOR_SIZE) != Some(expected_bytes) {
        return None;
    }
    ranges.sort_by(|left, right| {
        left.start_sec
            .cmp(&right.start_sec)
            .then(left.end_sec.cmp(&right.end_sec))
    });
    if ranges
        .windows(2)
        .any(|pair| pair[0].end_sec > pair[1].start_sec)
    {
        return None;
    }
    Some(ranges)
}

fn ranges_contained_in(merged_holes: &[SectorRange], claims: &[SectorRange]) -> bool {
    claims.iter().all(|claim| {
        merged_holes
            .iter()
            .any(|hole| hole.start_sec <= claim.start_sec && claim.end_sec <= hole.end_sec)
    })
}

/// Removes sorted disjoint claimed ranges from coalesced free holes, returning the remainder
/// sorted largest-first to preserve contiguous allocation behavior.
fn subtract_sorted_claims(
    merged_holes: &[SectorRange],
    claimed_sorted: &[SectorRange],
) -> Vec<SectorRange> {
    let mut remaining = Vec::with_capacity(merged_holes.len() + claimed_sorted.len());
    for hole in merged_holes {
        let mut cursor = hole.start_sec;
        for claim in claimed_sorted {
            if claim.end_sec <= cursor {
                continue;
            }
            if claim.start_sec >= hole.end_sec {
                break;
            }
            if claim.start_sec > cursor {
                remaining.push(SectorRange {
                    start_sec: cursor,
                    end_sec: claim.start_sec,
                });
            }
            cursor = cursor.max(claim.end_sec);
        }
        if cursor < hole.end_sec {
            remaining.push(SectorRange {
                start_sec: cursor,
                end_sec: hole.end_sec,
            });
        }
    }
    remaining.sort_by(|left, right| {
        (right.end_sec - right.start_sec).cmp(&(left.end_sec - left.start_sec))
    });
    remaining
}

/// Cold-compares file bytes at offset against expected in bounded chunks, returning early on the
/// first differing chunk.
pub fn fd_range_matches_bytes_cold(
    file: &File,
    offset: u64,
    expected: &[u8],
    chunk_bytes: usize,
) -> Result<bool, i32> {
    if expected.is_empty() {
        return Ok(true);
    }
    let step = chunk_bytes.max(LP_BLOCK_BYTES).min(expected.len());
    let mut disk_buf = vec![0_u8; step];
    let mut pos = 0_usize;
    while pos < expected.len() {
        let take = (expected.len() - pos).min(step);
        let abs_off = offset.checked_add(pos as u64).ok_or(libc::EOVERFLOW)?;
        drop_page_cache(file, abs_off, take as u64);
        pread_full(file, &mut disk_buf[..take], abs_off)?;
        if disk_buf[..take] != expected[pos..pos + take] {
            return Ok(false);
        }
        pos += take;
    }
    Ok(true)
}

fn push_aligned_hole(holes: &mut Vec<SectorRange>, start_sec: u64, end_sec: u64) {
    if end_sec <= start_sec {
        return;
    }
    let aligned_start = round_up_u64(start_sec, LP_BLOCK_ALIGN_SECTORS);
    let aligned_end = (end_sec / LP_BLOCK_ALIGN_SECTORS) * LP_BLOCK_ALIGN_SECTORS;
    if aligned_end > aligned_start {
        holes.push(SectorRange {
            start_sec: aligned_start,
            end_sec: aligned_end,
        });
    }
}

fn collect_free_holes(
    active_meta: &ParsedLpMetadata,
    super_bytes: u64,
    target_slot: BootSlot,
) -> (Vec<SectorRange>, u64) {
    let (merged, total_sec) = collect_active_busy_ranges(active_meta, super_bytes, target_slot);
    let mut holes = Vec::new();
    let mut cursor = 0_u64;
    for r in merged {
        push_aligned_hole(&mut holes, cursor, r.start_sec);
        cursor = cursor.max(r.end_sec);
    }
    push_aligned_hole(&mut holes, cursor, total_sec);
    // Largest holes first keeps CoW allocations contiguous.
    holes.sort_by(|a, b| (b.end_sec - b.start_sec).cmp(&(a.end_sec - a.start_sec)));
    let total_free = holes
        .iter()
        .map(|h| (h.end_sec - h.start_sec) * LP_SECTOR_SIZE)
        .sum();
    (holes, total_free)
}

pub fn lp_query_free_super_bytes(
    active_meta: &ParsedLpMetadata,
    super_bytes: u64,
    target_slot: BootSlot,
) -> u64 {
    collect_free_holes(active_meta, super_bytes, target_slot).1
}

struct VecExtSink<'a> {
    other_extents: usize,
    alloc: &'a mut LpExtentAlloc,
}

impl VecExtSink<'_> {
    fn append_coalesced(&mut self, phys_sec: u64, num_sec: u64) -> Result<(), i32> {
        if num_sec == 0 {
            return Ok(());
        }
        if let Some(last) = self.alloc.extents.last_mut()
            && last.target_type == LP_TARGET_TYPE_LINEAR
            && last.target_source == 0
            && last.target_data + last.num_sectors == phys_sec
        {
            last.num_sectors += num_sec;
            self.alloc.total_sectors += num_sec;
            return Ok(());
        }
        if self.alloc.extents.len() >= MAX_LP_EXTENTS || self.total_extents_used() >= MAX_LP_EXTENTS
        {
            return Err(libc::ENOSPC);
        }
        self.alloc.extents.push(LpMetadataExtent {
            num_sectors: num_sec,
            target_type: LP_TARGET_TYPE_LINEAR,
            target_data: phys_sec,
            target_source: 0,
        });
        self.alloc.total_sectors += num_sec;
        Ok(())
    }

    fn total_extents_used(&self) -> usize {
        self.other_extents + self.alloc.extents.len()
    }
}

fn push_empty_partition(meta: &mut ParsedLpMetadata, name: &str, attrs: u32, group_index: u32) {
    let mut raw_name = [0_u8; 36];
    write_cstr36(&mut raw_name, name);
    meta.partitions.push(LpMetadataPartition {
        name: raw_name,
        attributes: attrs,
        first_extent_index: meta.extents.len() as u32,
        num_extents: 0,
        group_index,
    });
}

fn normalize_target_group_sizes(meta: &mut ParsedLpMetadata) -> Result<(), i32> {
    let dev_size = meta.block_devices.first().ok_or(libc::EINVAL)?.size;
    for gidx in 0..meta.groups.len() {
        let max_sz = meta.groups[gidx].maximum_size;
        if max_sz == 0 {
            continue;
        }
        let sum: u64 = meta
            .partitions
            .iter()
            .filter(|p| p.group_index as usize == gidx)
            .map(|p| lp_partition_size_bytes(meta, p))
            .sum();
        if sum <= max_sz {
            continue;
        }
        if sum > dev_size {
            eprintln!(
                "[-] Dynamic partition group size {} exceeds super size {}",
                format_size(sum),
                format_size(dev_size)
            );
            return Err(libc::ENOSPC);
        }
        meta.groups[gidx].maximum_size = sum;
    }
    Ok(())
}

fn normalize_target_block_ranges(
    byte_ranges: &[(u64, u64)],
    part_bytes: u64,
) -> Result<Vec<(u64, u64)>, i32> {
    let bsize = LP_BLOCK_BYTES as u64;
    let mut raw = Vec::new();
    for &(off, len) in byte_ranges {
        if len == 0 {
            continue;
        }
        let end = off.checked_add(len).ok_or(libc::EOVERFLOW)?;
        if end > part_bytes {
            return Err(libc::EINVAL);
        }
        raw.push((off / bsize, end.div_ceil(bsize)));
    }
    raw.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        merged.push((s, e));
    }
    Ok(merged)
}

/// Returns the total block-aligned byte count covered by byte_ranges within a partition of
/// part_bytes, coalescing overlapping and adjacent 4 KiB blocks.
pub fn lp_dirty_cow_bytes(byte_ranges: &[(u64, u64)], part_bytes: u64) -> Result<u64, i32> {
    let dirty_blocks = normalize_target_block_ranges(byte_ranges, part_bytes)?;
    dirty_blocks
        .iter()
        .try_fold(0_u64, |acc, &(start, end)| acc.checked_add(end - start))
        .and_then(|blocks| blocks.checked_mul(LP_BLOCK_BYTES as u64))
        .ok_or(libc::EOVERFLOW)
}

fn split_block_run(
    log_blk_base: u64,
    phys_start_sec: u64,
    num_blks: u64,
    key_base: u64,
    intervals: &[(u64, u64)],
) -> Vec<BlockRun> {
    let mut runs = Vec::new();
    let mut done = 0_u64;
    let key_end = key_base + num_blks;

    let mut push = |count: u64, matched: bool, done_ref: &mut u64| {
        if count == 0 {
            return;
        }
        runs.push(BlockRun {
            log_blk: log_blk_base + *done_ref,
            phys_sec: phys_start_sec + *done_ref * LP_BLOCK_ALIGN_SECTORS,
            num_blks: count,
            matched,
        });
        *done_ref += count;
    };

    for &(iv_s, iv_e) in intervals {
        let cur = key_base + done;
        if iv_e <= cur {
            continue;
        }
        if iv_s >= key_end {
            break;
        }
        if iv_s > cur {
            push(iv_s - cur, false, &mut done);
        }
        let ov_s = key_base + done;
        push(key_end.min(iv_e).saturating_sub(ov_s), true, &mut done);
        if done >= num_blks {
            break;
        }
    }
    push(num_blks - done, false, &mut done);
    runs
}

fn partition_alloc_or_empty(
    meta: &ParsedLpMetadata,
    part_name: &str,
    disk_first_sector: u64,
) -> Result<LpExtentAlloc, i32> {
    let (_, part) = lp_find_partition(meta, part_name).ok_or(libc::ENOENT)?;
    if part.num_extents == 0 {
        return Ok(LpExtentAlloc::default());
    }
    lp_partition_disk_alloc(meta, part_name, disk_first_sector).map_err(|e| e.errno())
}

struct PreservedMetaSlot {
    pri_off: u64,
    bak_off: u64,
    pri_sha256: [u8; 32],
    bak_sha256: [u8; 32],
}

fn resolve_or_create_slot_group_indices(
    groups: &mut Vec<LpMetadataPartitionGroup>,
    meta: &ParsedLpMetadata,
    active_slot: BootSlot,
    target_slot: BootSlot,
) -> Result<(u32, u32), i32> {
    let active_suf = active_slot.suffix();
    let target_suf = target_slot.suffix();
    let sys_name = active_slot.partition_name("system");
    let (_, sys_part) = lp_find_partition(meta, &sys_name).ok_or(libc::EINVAL)?;
    let active_grp = groups
        .get(sys_part.group_index as usize)
        .ok_or(libc::EINVAL)?
        .clone();
    let active_name = read_cstr36(&active_grp.name);
    let stem = active_name.strip_suffix(active_suf).ok_or(libc::EINVAL)?;
    let want_target = format!("{stem}{target_suf}");
    if let Some(target_idx) = groups
        .iter()
        .position(|grp| read_cstr36(&grp.name) == want_target)
    {
        return Ok((sys_part.group_index, target_idx as u32));
    }
    if groups.len() >= MAX_LP_GROUPS {
        return Err(libc::ENOSPC);
    }
    let mut raw_name = [0_u8; 36];
    write_cstr36(&mut raw_name, &want_target);
    let target_idx = groups.len() as u32;
    groups.push(LpMetadataPartitionGroup {
        name: raw_name,
        flags: active_grp.flags,
        maximum_size: active_grp.maximum_size,
    });
    Ok((sys_part.group_index, target_idx))
}

pub struct SuperSlotWriter<'fd> {
    super_fd: &'fd File,
    base_off: u64,
    super_bytes: u64,
    geom: LpMetadataGeometry,
    active_slot: BootSlot,
    target_slot: BootSlot,
    active_meta: ParsedLpMetadata,
    prev_target_meta: Option<ParsedLpMetadata>,
    target_meta: ParsedLpMetadata,
    // SHA-256 snapshots of every non-target LP metadata slot (including spare slot 2 when slots=3).
    preserved_slots: Vec<PreservedMetaSlot>,
    active_group_idx: u32,
    target_group_idx: u32,
    free_holes: Vec<SectorRange>,
    cur_hole: usize,
    extent_align_sec: u64,
    extent_phase_sec: u64,
    total_free_bytes: u64,
    shared_bytes: u64,
    reused_bytes: u64,
    allocated_new_bytes: u64,
    metadata_written: bool,
}

impl<'fd> SuperSlotWriter<'fd> {
    pub fn init_at(
        super_fd: &'fd File,
        base_off: u64,
        super_bytes: u64,
        active_slot: BootSlot,
        target_slot: BootSlot,
    ) -> Result<Self, i32> {
        if active_slot == target_slot
            || super_bytes == 0
            || !base_off.is_multiple_of(LP_SECTOR_SIZE)
        {
            return Err(libc::EINVAL);
        }
        let dev_total = get_fd_size_bytes(super_fd)?;
        if base_off
            .checked_add(super_bytes)
            .is_none_or(|e| e > dev_total)
        {
            return Err(libc::EINVAL);
        }

        // LpMetadataGeometry::parse_blob guarantees metadata_slot_count >= 2.
        let geom = lp_read_geometry_at(super_fd, base_off).map_err(LpError::errno)?;
        let active_meta = lp_parse_slot_metadata_at(super_fd, base_off, &geom, active_slot)
            .map_err(LpError::errno)?;
        let prev_target_meta =
            lp_parse_slot_metadata_at(super_fd, base_off, &geom, target_slot).ok();
        let max_meta_bytes = u64::from(geom.metadata_max_size);
        let first_logical_bytes = active_meta
            .block_devices
            .first()
            .ok_or(libc::EINVAL)?
            .first_logical_sector
            .checked_mul(LP_SECTOR_SIZE)
            .ok_or(libc::EOVERFLOW)?;
        // Reject geometries whose metadata area extends past first_logical_sector before writing.
        let meta_region_end = geom
            .backup_meta_offset_for_index(geom.metadata_slot_count - 1)
            .checked_add(max_meta_bytes)
            .ok_or(libc::EOVERFLOW)?;
        if meta_region_end > first_logical_bytes || first_logical_bytes > super_bytes {
            return Err(libc::EINVAL);
        }
        let target_slot_idx = target_slot.index() as u32;
        let mut preserved_slots = Vec::new();
        for slot_idx in 0..geom.metadata_slot_count {
            if slot_idx == target_slot_idx {
                continue;
            }
            let slot_pri = base_off
                .checked_add(geom.primary_meta_offset_for_index(slot_idx))
                .ok_or(libc::EOVERFLOW)?;
            let slot_bak = base_off
                .checked_add(geom.backup_meta_offset_for_index(slot_idx))
                .ok_or(libc::EOVERFLOW)?;
            preserved_slots.push(PreservedMetaSlot {
                pri_off: slot_pri,
                bak_off: slot_bak,
                pri_sha256: sha256_file_range(super_fd, slot_pri, max_meta_bytes)?,
                bak_sha256: sha256_file_range(super_fd, slot_bak, max_meta_bytes)?,
            });
        }

        let (free_holes, total_free_bytes) =
            collect_free_holes(&active_meta, super_bytes, target_slot);
        let (extent_align_sec, extent_phase_sec) =
            resolve_extent_alignment(active_meta.block_devices.first());
        let mut target_groups = active_meta.groups.clone();
        let (active_group_idx, target_group_idx) = resolve_or_create_slot_group_indices(
            &mut target_groups,
            &active_meta,
            active_slot,
            target_slot,
        )?;

        // Preserve existing group names, flags, and maximum_size values verbatim.
        let target_meta = ParsedLpMetadata {
            hdr: active_meta.hdr.clone(),
            partitions: Vec::new(),
            extents: Vec::new(),
            groups: target_groups,
            block_devices: active_meta.block_devices.clone(),
        };

        Ok(Self {
            super_fd,
            base_off,
            super_bytes,
            geom,
            active_slot,
            target_slot,
            active_meta,
            prev_target_meta,
            target_meta,
            preserved_slots,
            active_group_idx,
            target_group_idx,
            free_holes,
            cur_hole: 0,
            extent_align_sec,
            extent_phase_sec,
            total_free_bytes,
            shared_bytes: 0,
            reused_bytes: 0,
            allocated_new_bytes: 0,
            metadata_written: false,
        })
    }

    pub fn active_meta(&self) -> &ParsedLpMetadata {
        &self.active_meta
    }

    pub fn target_meta(&self) -> &ParsedLpMetadata {
        &self.target_meta
    }

    pub fn shared_bytes(&self) -> u64 {
        self.shared_bytes
    }

    pub fn reused_bytes(&self) -> u64 {
        self.reused_bytes
    }

    pub fn allocated_new_bytes(&self) -> u64 {
        self.allocated_new_bytes
    }

    pub fn metadata_written(&self) -> bool {
        self.metadata_written
    }

    /// Returns the existing disk-relative allocation for base_name on target_slot when it matches
    /// expected_bytes, is strictly contained within unclaimed free holes (guaranteeing isolation
    /// from the active slot and any already-reserved target extents), and fits MAX_LP_EXTENTS.
    pub fn reusable_target_disk_alloc(
        &self,
        base_name: &str,
        expected_bytes: u64,
    ) -> Option<LpExtentAlloc> {
        let (_active_name, target_name) = self.check_can_insert_partition_pair(base_name).ok()?;
        let merged_holes = merge_sector_ranges(&self.free_holes);
        let sector_bias = self.base_off / LP_SECTOR_SIZE;
        // Prefer the target slot's own LP metadata, falling back to active_meta if empty or stale.
        for meta in [self.prev_target_meta.as_ref(), Some(&self.active_meta)]
            .into_iter()
            .flatten()
        {
            let Ok(rel_alloc) = partition_alloc_or_empty(meta, &target_name, 0) else {
                continue;
            };
            if self.target_meta.extents.len() + rel_alloc.extents.len() > MAX_LP_EXTENTS {
                continue;
            }
            let Some(claims) = alloc_to_sorted_ranges(&rel_alloc.extents, 0, expected_bytes) else {
                continue;
            };
            if !ranges_contained_in(&merged_holes, &claims) {
                continue;
            }
            let disk_extents: Option<Vec<LpMetadataExtent>> = rel_alloc
                .extents
                .iter()
                .map(|ext| {
                    Some(LpMetadataExtent {
                        target_data: ext.target_data.checked_add(sector_bias)?,
                        ..*ext
                    })
                })
                .collect();
            if let Some(extents) = disk_extents {
                return Some(LpExtentAlloc {
                    extents,
                    total_sectors: rel_alloc.total_sectors,
                });
            }
        }
        None
    }

    /// Registers a caller-verified existing target-slot allocation without copying bytes, carving
    /// its physical sectors out of free_holes while preserving original logical extent order.
    pub fn reserve_existing_target_partition(
        &mut self,
        base_name: &str,
        disk_alloc: &LpExtentAlloc,
    ) -> Result<LpExtentAlloc, i32> {
        self.check_can_insert_partition_pair(base_name)?;
        let expected_bytes = disk_alloc
            .total_sectors
            .checked_mul(LP_SECTOR_SIZE)
            .ok_or(libc::EOVERFLOW)?;
        let sector_bias = self.base_off / LP_SECTOR_SIZE;
        let claims = alloc_to_sorted_ranges(&disk_alloc.extents, sector_bias, expected_bytes)
            .ok_or(libc::EINVAL)?;
        if self.target_meta.extents.len() + disk_alloc.extents.len() > MAX_LP_EXTENTS {
            return Err(libc::ENOSPC);
        }
        let merged_holes = merge_sector_ranges(&self.free_holes);
        if !ranges_contained_in(&merged_holes, &claims) {
            return Err(libc::EBUSY);
        }
        let rel_extents: Vec<LpMetadataExtent> = disk_alloc
            .extents
            .iter()
            .map(|ext| LpMetadataExtent {
                target_data: ext.target_data - sector_bias,
                ..*ext
            })
            .collect();
        let ext_start = u32::try_from(self.target_meta.extents.len()).map_err(|_| libc::ENOSPC)?;
        let num_extents = u32::try_from(rel_extents.len()).map_err(|_| libc::ENOSPC)?;
        let part_idx = self.insert_partition_pair(base_name)?;
        self.target_meta.extents.extend_from_slice(&rel_extents);
        self.target_meta.partitions[part_idx].first_extent_index = ext_start;
        self.target_meta.partitions[part_idx].num_extents = num_extents;
        self.free_holes = subtract_sorted_claims(&merged_holes, &claims);
        self.cur_hole = 0;
        self.reused_bytes = self.reused_bytes.saturating_add(expected_bytes);
        self.target_partition_disk_alloc(base_name)
    }

    fn verify_extents_disjoint_from_active(
        &self,
        extents: &[LpMetadataExtent],
        sector_bias: u64,
    ) -> Result<(), i32> {
        let (active_busy, total_sec) =
            collect_active_busy_ranges(&self.active_meta, self.super_bytes, self.target_slot);
        let mut combined = active_busy;
        for ext in extents {
            let rel_start = ext
                .target_data
                .checked_sub(sector_bias)
                .ok_or(libc::EBADMSG)?;
            let end = rel_start
                .checked_add(ext.num_sectors)
                .ok_or(libc::EOVERFLOW)?;
            if ext.target_type != LP_TARGET_TYPE_LINEAR
                || ext.target_source != 0
                || ext.num_sectors == 0
                || end > total_sec
            {
                return Err(libc::EBADMSG);
            }
            combined.push(SectorRange {
                start_sec: rel_start,
                end_sec: end,
            });
        }
        combined.sort_by(|left, right| {
            left.start_sec
                .cmp(&right.start_sec)
                .then(left.end_sec.cmp(&right.end_sec))
        });
        if combined
            .windows(2)
            .any(|pair| pair[0].end_sec > pair[1].start_sec)
        {
            return Err(libc::EBADMSG);
        }
        Ok(())
    }

    /// Verify every staged target extent is disjoint from active-slot ranges, reserved metadata
    /// sectors, and every other target extent.
    pub fn verify_target_disjoint_from_active(&self) -> Result<(), i32> {
        self.verify_extents_disjoint_from_active(&self.target_meta.extents, 0)
    }

    /// Verify a non-empty disk-relative extent allocation is disjoint from active-slot ranges,
    /// reserved metadata sectors, and itself.
    pub fn verify_disk_alloc_disjoint_from_active(
        &self,
        disk_alloc: &LpExtentAlloc,
    ) -> Result<(), i32> {
        if disk_alloc.extents.is_empty() || !self.base_off.is_multiple_of(LP_SECTOR_SIZE) {
            return Err(libc::EINVAL);
        }
        self.verify_extents_disjoint_from_active(
            &disk_alloc.extents,
            self.base_off / LP_SECTOR_SIZE,
        )
    }

    fn check_can_insert_partition_pair(&self, base_name: &str) -> Result<(String, String), i32> {
        if self.target_meta.partitions.len() + 2 > MAX_LP_PARTITIONS {
            return Err(libc::ENOSPC);
        }
        let active_name = self.active_slot.partition_name(base_name);
        let target_name = self.target_slot.partition_name(base_name);
        if lp_find_partition(&self.target_meta, &target_name).is_some()
            || lp_find_partition(&self.target_meta, &active_name).is_some()
        {
            return Err(libc::EEXIST);
        }
        Ok((active_name, target_name))
    }

    /// Insert the empty active/target partition descriptor pair ordered so slot A precedes slot B,
    /// returning the index of the newly appended target-slot entry.
    fn insert_partition_pair(&mut self, base_name: &str) -> Result<usize, i32> {
        let (active_name, target_name) = self.check_can_insert_partition_pair(base_name)?;
        if self.target_slot == BootSlot::SlotB {
            push_empty_partition(
                &mut self.target_meta,
                &active_name,
                LP_PARTITION_ATTR_READONLY,
                self.active_group_idx,
            );
        }
        let part_idx = self.target_meta.partitions.len();
        let target_attrs = target_partition_attrs(self.active_meta.hdr.minor_version);
        push_empty_partition(
            &mut self.target_meta,
            &target_name,
            target_attrs,
            self.target_group_idx,
        );
        if self.target_slot == BootSlot::SlotA {
            push_empty_partition(
                &mut self.target_meta,
                &active_name,
                LP_PARTITION_ATTR_READONLY,
                self.active_group_idx,
            );
        }
        Ok(part_idx)
    }

    /// Record a zero-byte target-slot partition entry (paired with an empty active-slot stub).
    pub fn add_empty_partition(&mut self, base_name: &str) -> Result<(), i32> {
        self.insert_partition_pair(base_name)?;
        Ok(())
    }

    /// Stream a brand-new target-slot partition exclusively into free holes outside the active
    /// slot, registering its LP metadata entry only after all bytes finish writing cleanly.
    pub fn write_exclusive_partition_from_fn<E, M, F>(
        &mut self,
        base_name: &str,
        total_bytes: u64,
        chunk_bytes: usize,
        map_errno: M,
        mut fill_chunk: F,
    ) -> Result<LpExtentAlloc, E>
    where
        M: Fn(i32) -> E,
        F: FnMut(u64, &mut [u8]) -> Result<(), E>,
    {
        if total_bytes == 0
            || !total_bytes.is_multiple_of(LP_BLOCK_BYTES as u64)
            || chunk_bytes == 0
            || !chunk_bytes.is_multiple_of(LP_BLOCK_BYTES)
        {
            return Err(map_errno(libc::EINVAL));
        }
        self.check_can_insert_partition_pair(base_name)
            .map_err(&map_errno)?;

        let total_sectors = total_bytes / LP_SECTOR_SIZE;
        self.prefer_aligned_start(total_sectors);

        let other_extents = self.target_meta.extents.len();
        let mut new_alloc = LpExtentAlloc::default();
        let buf_len = total_bytes.min(chunk_bytes as u64) as usize;
        let mut chunk_buf = vec![0_u8; buf_len];
        let mut written = 0_u64;
        while written < total_bytes {
            let take = (total_bytes - written).min(buf_len as u64) as usize;
            fill_chunk(written, &mut chunk_buf[..take])?;
            let mut sink = VecExtSink {
                other_extents,
                alloc: &mut new_alloc,
            };
            self.alloc_from_holes(&mut sink, written, &chunk_buf[..take])
                .map_err(&map_errno)?;
            written += take as u64;
        }
        if new_alloc.total_sectors != total_sectors {
            return Err(map_errno(libc::EIO));
        }
        if self.target_meta.extents.len() + new_alloc.extents.len() > MAX_LP_EXTENTS {
            return Err(map_errno(libc::ENOSPC));
        }

        let ext_start =
            u32::try_from(self.target_meta.extents.len()).map_err(|_| map_errno(libc::ENOSPC))?;
        let num_extents =
            u32::try_from(new_alloc.extents.len()).map_err(|_| map_errno(libc::ENOSPC))?;
        let part_idx = self.insert_partition_pair(base_name).map_err(&map_errno)?;
        self.target_meta
            .extents
            .extend_from_slice(&new_alloc.extents);
        self.target_meta.partitions[part_idx].first_extent_index = ext_start;
        self.target_meta.partitions[part_idx].num_extents = num_extents;
        self.target_partition_disk_alloc(base_name)
            .map_err(map_errno)
    }

    pub fn clone_active_partition(&mut self, base_name: &str) -> Result<u64, i32> {
        let (active_name, _target_name) = self.check_can_insert_partition_pair(base_name)?;
        let alloc = partition_alloc_or_empty(&self.active_meta, &active_name, 0)?;
        let part_bytes = alloc
            .total_sectors
            .checked_mul(LP_SECTOR_SIZE)
            .ok_or(libc::EOVERFLOW)?;
        if !part_bytes.is_multiple_of(LP_BLOCK_BYTES as u64)
            || alloc.extents.iter().any(|ext| ext.num_sectors == 0)
        {
            return Err(libc::EINVAL);
        }
        if self.target_meta.extents.len() + alloc.extents.len() > MAX_LP_EXTENTS {
            return Err(libc::ENOSPC);
        }

        let ext_start = u32::try_from(self.target_meta.extents.len()).map_err(|_| libc::ENOSPC)?;
        let num_extents = u32::try_from(alloc.extents.len()).map_err(|_| libc::ENOSPC)?;
        let part_idx = self.insert_partition_pair(base_name)?;
        self.target_meta.extents.extend_from_slice(&alloc.extents);
        self.target_meta.partitions[part_idx].first_extent_index = ext_start;
        self.target_meta.partitions[part_idx].num_extents = num_extents;
        self.shared_bytes = self.shared_bytes.saturating_add(part_bytes);
        Ok(part_bytes)
    }

    fn target_partition_disk_alloc(&self, base_name: &str) -> Result<LpExtentAlloc, i32> {
        let target_name = self.target_slot.partition_name(base_name);
        partition_alloc_or_empty(
            &self.target_meta,
            &target_name,
            self.base_off / LP_SECTOR_SIZE,
        )
    }

    pub fn ensure_target_ranges_exclusive_disk(
        &mut self,
        base_name: &str,
        byte_ranges: &[(u64, u64)],
    ) -> Result<LpExtentAlloc, i32> {
        self.ensure_target_ranges_exclusive(base_name, byte_ranges)?;
        self.target_partition_disk_alloc(base_name)
    }

    fn advance_empty_holes(&mut self) {
        while self.cur_hole < self.free_holes.len()
            && self.free_holes[self.cur_hole].start_sec >= self.free_holes[self.cur_hole].end_sec
        {
            self.cur_hole += 1;
        }
    }

    fn current_hole_start(&mut self) -> Option<u64> {
        self.advance_empty_holes();
        self.free_holes
            .get(self.cur_hole)
            .map(|hole| hole.start_sec)
    }

    /// Aligns the active free hole's cursor to the block device's preferred alignment when the
    /// aligned tail still fits need_sectors contiguously. Any skipped prefix is recycled at the
    /// back of free_holes so tight super layouts do not lose usable capacity.
    fn prefer_aligned_start(&mut self, need_sectors: u64) {
        if need_sectors == 0 || self.extent_align_sec <= LP_BLOCK_ALIGN_SECTORS {
            return;
        }
        self.advance_empty_holes();
        let Some(hole) = self.free_holes.get_mut(self.cur_hole) else {
            return;
        };
        let old_start = hole.start_sec;
        let Some(aligned_start) =
            align_sector_up(old_start, self.extent_align_sec, self.extent_phase_sec)
        else {
            return;
        };
        let fits_aligned = aligned_start
            .checked_add(need_sectors)
            .is_some_and(|end_sec| end_sec <= hole.end_sec);
        if aligned_start <= old_start || !fits_aligned {
            return;
        }
        hole.start_sec = aligned_start;
        self.free_holes.push(SectorRange {
            start_sec: old_start,
            end_sec: aligned_start,
        });
    }

    fn alloc_from_holes(
        &mut self,
        sink: &mut VecExtSink<'_>,
        mut logical_off: u64,
        data: &[u8],
    ) -> Result<(), i32> {
        let mut rem_sec = (data.len() as u64) / LP_SECTOR_SIZE;
        let mut src_off = 0_usize;
        while rem_sec > 0 {
            self.advance_empty_holes();
            if self.cur_hole >= self.free_holes.len() {
                eprintln!(
                    "[-] Out of free space in super at offset {} (need: {}, pool: {}, written: {}, shared: {}, extents: {}/{})",
                    logical_off,
                    format_size(rem_sec * LP_SECTOR_SIZE),
                    format_size(self.total_free_bytes),
                    format_size(self.allocated_new_bytes),
                    format_size(self.shared_bytes),
                    sink.total_extents_used(),
                    MAX_LP_EXTENTS
                );
                return Err(libc::ENOSPC);
            }

            let hole = &mut self.free_holes[self.cur_hole];
            let take_sec = rem_sec.min(hole.end_sec - hole.start_sec);
            let phys_sec = hole.start_sec;
            let write_bytes = (take_sec * LP_SECTOR_SIZE) as usize;
            hole.start_sec += take_sec;

            let write_off = self
                .base_off
                .checked_add(phys_sec * LP_SECTOR_SIZE)
                .ok_or(libc::EOVERFLOW)?;
            pwrite_full(
                self.super_fd,
                &data[src_off..src_off + write_bytes],
                write_off,
            )?;
            src_off += write_bytes;
            sink.append_coalesced(phys_sec, take_sec)?;
            self.allocated_new_bytes += write_bytes as u64;
            rem_sec -= take_sec;
            logical_off += write_bytes as u64;
        }
        Ok(())
    }

    pub fn ensure_target_ranges_exclusive(
        &mut self,
        base_name: &str,
        byte_ranges: &[(u64, u64)],
    ) -> Result<LpExtentAlloc, i32> {
        let target_name = self.target_slot.partition_name(base_name);
        let (part_idx, part) =
            lp_find_partition(&self.target_meta, &target_name).ok_or(libc::ENOENT)?;
        let ext_start = part.first_extent_index as usize;
        let old_num = part.num_extents as usize;
        let ext_end = ext_start.checked_add(old_num).ok_or(libc::EINVAL)?;
        let part_bytes = lp_partition_size_bytes(&self.target_meta, part);
        if !part_bytes.is_multiple_of(LP_BLOCK_BYTES as u64) {
            return Err(libc::EINVAL);
        }
        let target_blks = normalize_target_block_ranges(byte_ranges, part_bytes)?;
        if target_blks.is_empty() {
            return partition_alloc_or_empty(&self.target_meta, &target_name, 0);
        }

        let old_extents = self
            .target_meta
            .extents
            .get(ext_start..ext_end)
            .ok_or(libc::EINVAL)?
            .to_vec();
        let (active_busy, _) =
            collect_active_busy_ranges(&self.active_meta, self.super_bytes, self.target_slot);
        let busy_blks: Vec<(u64, u64)> = active_busy
            .iter()
            .map(|r| {
                (
                    r.start_sec / LP_BLOCK_ALIGN_SECTORS,
                    r.end_sec.div_ceil(LP_BLOCK_ALIGN_SECTORS),
                )
            })
            .collect();

        let other_extents = self.target_meta.extents.len() - old_num;
        let mut new_alloc = LpExtentAlloc {
            extents: Vec::with_capacity(old_extents.len()),
            total_sectors: 0,
        };
        let mut rewritten = false;
        let mut cur_log_blk = 0_u64;
        let mut copy_buf: Option<Vec<u8>> = None;
        let mut cow_bytes = 0_u64;

        for ext in &old_extents {
            if ext.target_type != LP_TARGET_TYPE_LINEAR
                || !ext.target_data.is_multiple_of(LP_BLOCK_ALIGN_SECTORS)
                || !ext.num_sectors.is_multiple_of(LP_BLOCK_ALIGN_SECTORS)
            {
                return Err(libc::EINVAL);
            }
            let ext_blks = ext.num_sectors / LP_BLOCK_ALIGN_SECTORS;
            let phys_start_blk = ext.target_data / LP_BLOCK_ALIGN_SECTORS;
            phys_start_blk
                .checked_add(ext_blks)
                .ok_or(libc::EOVERFLOW)?;
            cur_log_blk.checked_add(ext_blks).ok_or(libc::EOVERFLOW)?;

            for phys_run in split_block_run(
                cur_log_blk,
                ext.target_data,
                ext_blks,
                phys_start_blk,
                &busy_blks,
            ) {
                if !phys_run.matched {
                    let mut sink = VecExtSink {
                        other_extents,
                        alloc: &mut new_alloc,
                    };
                    sink.append_coalesced(
                        phys_run.phys_sec,
                        phys_run.num_blks * LP_BLOCK_ALIGN_SECTORS,
                    )?;
                    continue;
                }
                for log_run in split_block_run(
                    phys_run.log_blk,
                    phys_run.phys_sec,
                    phys_run.num_blks,
                    phys_run.log_blk,
                    &target_blks,
                ) {
                    if !log_run.matched {
                        let mut sink = VecExtSink {
                            other_extents,
                            alloc: &mut new_alloc,
                        };
                        sink.append_coalesced(
                            log_run.phys_sec,
                            log_run.num_blks * LP_BLOCK_ALIGN_SECTORS,
                        )?;
                        continue;
                    }
                    rewritten = true;
                    // Align the start of a fresh allocation to bdev.alignment without splitting a
                    // multi-extent source partition that can continue coalescing contiguously.
                    let cur_start = self.current_hole_start();
                    let continues_prev = new_alloc
                        .extents
                        .last()
                        .is_some_and(|last| cur_start == Some(last.target_data + last.num_sectors));
                    if !continues_prev {
                        self.prefer_aligned_start(log_run.num_blks * LP_BLOCK_ALIGN_SECTORS);
                    }
                    let buf = copy_buf.get_or_insert_with(|| vec![0_u8; SUPER_DEDUP_CHUNK_BYTES]);
                    let chunk_blks = (SUPER_DEDUP_CHUNK_BYTES / LP_BLOCK_BYTES) as u64;
                    let mut done = 0_u64;
                    while done < log_run.num_blks {
                        let take = (log_run.num_blks - done).min(chunk_blks);
                        let blen = (take as usize) * LP_BLOCK_BYTES;
                        let src_off = self
                            .base_off
                            .checked_add(
                                (log_run.phys_sec + done * LP_BLOCK_ALIGN_SECTORS) * LP_SECTOR_SIZE,
                            )
                            .ok_or(libc::EOVERFLOW)?;
                        let log_off = (log_run.log_blk + done) * (LP_BLOCK_BYTES as u64);
                        pread_full(self.super_fd, &mut buf[..blen], src_off)?;
                        let mut sink = VecExtSink {
                            other_extents,
                            alloc: &mut new_alloc,
                        };
                        self.alloc_from_holes(&mut sink, log_off, &buf[..blen])?;
                        cow_bytes += blen as u64;
                        done += take;
                    }
                }
            }
            cur_log_blk += ext_blks;
        }

        if !rewritten {
            return partition_alloc_or_empty(&self.target_meta, &target_name, 0);
        }

        let new_num = new_alloc.extents.len();
        self.target_meta
            .extents
            .splice(ext_start..ext_end, new_alloc.extents.iter().copied());
        self.target_meta.partitions[part_idx].num_extents =
            u32::try_from(new_num).map_err(|_| libc::ENOSPC)?;
        for other in &mut self.target_meta.partitions[part_idx + 1..] {
            if other.num_extents == 0 {
                continue;
            }
            let adj = (other.first_extent_index as usize + new_num)
                .checked_sub(old_num)
                .ok_or(libc::EINVAL)?;
            other.first_extent_index = u32::try_from(adj).map_err(|_| libc::ENOSPC)?;
        }

        self.shared_bytes = self.shared_bytes.saturating_sub(cow_bytes);
        self.super_fd
            .sync_all()
            .map_err(|e| e.raw_os_error().unwrap_or(libc::EIO))?;
        flush_block_fd(self.super_fd);
        partition_alloc_or_empty(&self.target_meta, &target_name, 0)
    }

    pub fn commit_metadata(&mut self) -> Result<usize, i32> {
        for part in &mut self.target_meta.partitions {
            if part.num_extents == 0 {
                part.first_extent_index = 0;
            }
        }
        let first_sec = self.target_meta.block_devices[0].first_logical_sector;
        let total_sec =
            self.target_meta.block_devices[0].size.min(self.super_bytes) / LP_SECTOR_SIZE;
        for ext in &self.target_meta.extents {
            if ext.target_type != LP_TARGET_TYPE_LINEAR
                || ext.num_sectors == 0
                || ext.target_data < first_sec
                || ext.target_data >= total_sec
                || ext.num_sectors > total_sec - ext.target_data
            {
                return Err(libc::EBADMSG);
            }
        }
        normalize_target_group_sizes(&mut self.target_meta)?;

        let max_size = self.geom.metadata_max_size as usize;
        let ser = lp_serialize_metadata(&self.target_meta, max_size).map_err(|e| e.errno())?;
        let mut padded = vec![0_u8; max_size];
        padded[..ser.len()].copy_from_slice(&ser);

        let max_meta_u64 = u64::from(self.geom.metadata_max_size);
        let tgt_pri = self
            .base_off
            .checked_add(self.geom.primary_meta_offset(self.target_slot))
            .ok_or(libc::EOVERFLOW)?;
        let tgt_bak = self
            .base_off
            .checked_add(self.geom.backup_meta_offset(self.target_slot))
            .ok_or(libc::EOVERFLOW)?;

        // Write backup metadata before primary so a torn write leaves a valid peer copy, skipping
        // copies that already match cold storage byte-for-byte.
        let write_bak = !fd_range_matches_bytes_cold(self.super_fd, tgt_bak, &padded, max_size)?;
        let write_pri = !fd_range_matches_bytes_cold(self.super_fd, tgt_pri, &padded, max_size)?;
        if write_bak {
            pwrite_full(self.super_fd, &padded, tgt_bak)?;
        }
        if write_pri {
            pwrite_full(self.super_fd, &padded, tgt_pri)?;
        }
        let wrote_any = write_bak || write_pri;
        self.metadata_written = wrote_any;
        if wrote_any || self.allocated_new_bytes > 0 {
            self.super_fd
                .sync_all()
                .map_err(|err| err.raw_os_error().unwrap_or(libc::EIO))?;
            flush_block_fd(self.super_fd);
        }
        if wrote_any {
            drop_page_cache(self.super_fd, tgt_pri, max_meta_u64);
            drop_page_cache(self.super_fd, tgt_bak, max_meta_u64);
        }

        let pri_meta =
            lp_parse_metadata_at(self.super_fd, &self.geom, tgt_pri).map_err(|e| e.errno())?;
        let bak_meta =
            lp_parse_metadata_at(self.super_fd, &self.geom, tgt_bak).map_err(|e| e.errno())?;
        if pri_meta != bak_meta || pri_meta != self.target_meta {
            return Err(libc::EBADMSG);
        }
        // Always re-check non-target metadata slots, even when target metadata matched verbatim,
        // because callers may still have written payload bytes (same-sector copy or in-place patch).
        for saved in &self.preserved_slots {
            drop_page_cache(self.super_fd, saved.pri_off, max_meta_u64);
            drop_page_cache(self.super_fd, saved.bak_off, max_meta_u64);
            let cur_pri = sha256_file_range(self.super_fd, saved.pri_off, max_meta_u64)?;
            let cur_bak = sha256_file_range(self.super_fd, saved.bak_off, max_meta_u64)?;
            if cur_pri != saved.pri_sha256 || cur_bak != saved.bak_sha256 {
                return Err(libc::EBADMSG);
            }
        }
        Ok(ser.len())
    }
}
