//! Linear extent lookup and physical super-partition I/O mapping.

use std::fs::File;

use qhen_sys::{pread_full, pwrite_full, read_cstr36};

use crate::error::{LpError, LpResult};
use crate::wire::{LpMetadataExtent, LpMetadataPartition, ParsedLpMetadata};
use crate::{LP_SECTOR_SIZE, LP_TARGET_TYPE_LINEAR};

#[derive(Clone, Debug, Default)]
pub struct LpExtentAlloc {
    pub extents: Vec<LpMetadataExtent>,
    pub total_sectors: u64,
}

pub fn lp_find_partition<'a>(
    meta: &'a ParsedLpMetadata,
    name: &str,
) -> Option<(usize, &'a LpMetadataPartition)> {
    meta.partitions
        .iter()
        .enumerate()
        .find(|(_, part)| read_cstr36(&part.name) == name)
}

pub fn lp_partition_size_bytes(meta: &ParsedLpMetadata, part: &LpMetadataPartition) -> u64 {
    let start = part.first_extent_index as usize;
    let end = start.saturating_add(part.num_extents as usize);
    let Some(slice) = meta.extents.get(start..end) else {
        return 0;
    };
    slice
        .iter()
        .map(|ext| ext.num_sectors.saturating_mul(LP_SECTOR_SIZE))
        .sum()
}

fn walk_linear_extents(
    extents: &[LpMetadataExtent],
    logical_off: u64,
    total_len: usize,
    mut transfer: impl FnMut(u64, usize, usize) -> LpResult<()>,
) -> LpResult<()> {
    if total_len == 0 {
        return Ok(());
    }
    let mut remaining = total_len;
    let mut cur_log = logical_off;
    let mut buf_pos = 0_usize;
    let mut ext_log_base = 0_u64;

    for ext in extents {
        let ext_bytes = ext
            .num_sectors
            .checked_mul(LP_SECTOR_SIZE)
            .ok_or(LpError::Overflow)?;
        let ext_log_end = ext_log_base
            .checked_add(ext_bytes)
            .ok_or(LpError::Overflow)?;
        if ext_log_end > cur_log {
            if ext.target_type != LP_TARGET_TYPE_LINEAR || ext.target_source != 0 {
                return Err(LpError::InvalidMetadata);
            }
            let in_ext = cur_log - ext_log_base;
            let take = (ext_bytes - in_ext).min(remaining as u64) as usize;
            let phys = ext
                .target_data
                .checked_mul(LP_SECTOR_SIZE)
                .and_then(|base| base.checked_add(in_ext))
                .ok_or(LpError::Overflow)?;
            transfer(phys, buf_pos, take)?;
            buf_pos += take;
            cur_log = cur_log.checked_add(take as u64).ok_or(LpError::Overflow)?;
            remaining -= take;
            if remaining == 0 {
                return Ok(());
            }
        }
        ext_log_base = ext_log_end;
    }
    Err(LpError::Io(libc::EIO))
}

pub fn lp_extents_pread_full(
    super_fd: &File,
    extents: &[LpMetadataExtent],
    buf: &mut [u8],
    logical_off: u64,
) -> LpResult<()> {
    let len = buf.len();
    walk_linear_extents(extents, logical_off, len, |phys, pos, take| {
        pread_full(super_fd, &mut buf[pos..pos + take], phys).map_err(LpError::from)
    })
}

pub fn lp_alloc_pread_full(
    super_fd: &File,
    alloc: &LpExtentAlloc,
    buf: &mut [u8],
    logical_off: u64,
) -> LpResult<()> {
    lp_extents_pread_full(super_fd, &alloc.extents, buf, logical_off)
}

pub fn lp_alloc_pwrite_full(
    super_fd: &File,
    alloc: &LpExtentAlloc,
    buf: &[u8],
    logical_off: u64,
) -> LpResult<()> {
    walk_linear_extents(&alloc.extents, logical_off, buf.len(), |phys, pos, take| {
        pwrite_full(super_fd, &buf[pos..pos + take], phys).map_err(LpError::from)
    })
}

pub fn lp_partition_disk_alloc(
    meta: &ParsedLpMetadata,
    name: &str,
    disk_first_sector: u64,
) -> LpResult<LpExtentAlloc> {
    let (_, part) = lp_find_partition(meta, name).ok_or(LpError::NotFound)?;
    let start = part.first_extent_index as usize;
    let end = start
        .checked_add(part.num_extents as usize)
        .ok_or(LpError::InvalidMetadata)?;
    let slice = meta
        .extents
        .get(start..end)
        .ok_or(LpError::InvalidMetadata)?;
    if slice.is_empty() {
        return Err(LpError::NotFound);
    }

    let mut extents = Vec::with_capacity(slice.len());
    let mut total_sectors = 0_u64;
    for ext in slice {
        if ext.target_type != LP_TARGET_TYPE_LINEAR || ext.target_source != 0 {
            return Err(LpError::InvalidMetadata);
        }
        let target_data = ext
            .target_data
            .checked_add(disk_first_sector)
            .ok_or(LpError::Overflow)?;
        extents.push(LpMetadataExtent {
            num_sectors: ext.num_sectors,
            target_type: ext.target_type,
            target_data,
            target_source: ext.target_source,
        });
        total_sectors = total_sectors
            .checked_add(ext.num_sectors)
            .ok_or(LpError::Overflow)?;
    }

    Ok(LpExtentAlloc {
        extents,
        total_sectors,
    })
}
