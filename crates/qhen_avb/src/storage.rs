//! Verified chunked storage synchronization and SHA-256 readback helpers.

use std::fs::File;

use qhen_sys::{drop_page_cache, flush_block_fd, pread_full, pwrite_full};
use sha2::{Digest, Sha256};

use crate::error::{AvbError, AvbResult};
use crate::{ct_eq, sha256_fd_range, sha256_mem};

/// Compare [src_off..src_off + total_bytes) against [dst_off..dst_off + total_bytes),
/// lazily opening dst_rw only if any chunk differs, then flush and verify SHA-256 readback.
pub fn sync_fd_extent_verified(
    src_file: &File,
    src_off: u64,
    dst_ro: &File,
    dst_off: u64,
    total_bytes: u64,
    open_dst_rw: impl FnOnce() -> AvbResult<File>,
) -> AvbResult<bool> {
    if total_bytes == 0 {
        return Ok(false);
    }

    drop_page_cache(src_file, src_off, total_bytes);
    drop_page_cache(dst_ro, dst_off, total_bytes);

    let chunk_cap = total_bytes.min(1024 * 1024) as usize;
    let mut src_buf = vec![0_u8; chunk_cap];
    let mut dst_buf = vec![0_u8; chunk_cap];
    let mut src_hasher = Sha256::new();
    let mut dst_rw: Option<File> = None;
    let mut open_fn = Some(open_dst_rw);

    let mut pos = 0_u64;
    while pos < total_bytes {
        let take = (total_bytes - pos).min(chunk_cap as u64) as usize;
        pread_full(src_file, &mut src_buf[..take], src_off + pos)?;
        src_hasher.update(&src_buf[..take]);

        pread_full(dst_ro, &mut dst_buf[..take], dst_off + pos)?;
        if src_buf[..take] != dst_buf[..take] {
            if dst_rw.is_none()
                && let Some(opener) = open_fn.take()
            {
                dst_rw = Some(opener()?);
            }
            if let Some(ref rw_file) = dst_rw {
                pwrite_full(rw_file, &src_buf[..take], dst_off + pos)?;
            }
        }
        pos += take as u64;
    }

    let Some(rw_file) = dst_rw else {
        return Ok(false);
    };

    let src_sha: [u8; 32] = src_hasher.finalize().into();
    rw_file
        .sync_all()
        .map_err(|err| AvbError::Io(err.raw_os_error().unwrap_or(libc::EIO)))?;
    flush_block_fd(&rw_file);
    drop_page_cache(&rw_file, dst_off, total_bytes);
    let dst_sha = sha256_fd_range(&rw_file, dst_off, total_bytes)?;
    drop(rw_file);

    if !ct_eq(&src_sha, &dst_sha) {
        return Err(AvbError::Io(libc::EIO));
    }
    Ok(true)
}

/// Write changed chunks of data at base_offset, sync, drop cache, and verify SHA-256 readback.
pub fn write_changed_and_verify_sha256(
    rw_file: &File,
    base_offset: u64,
    data: &[u8],
    expected_sha256: &[u8; 32],
    chunk_bytes: usize,
) -> AvbResult<u64> {
    if !ct_eq(&sha256_mem(data), expected_sha256) {
        return Err(AvbError::CorruptData);
    }
    if data.is_empty() {
        return Ok(0);
    }

    let step = chunk_bytes.max(4096).min(data.len());
    let mut disk_chunk = vec![0_u8; step];
    let mut written_bytes = 0_u64;

    for (idx, src_chunk) in data.chunks(step).enumerate() {
        let abs_off = base_offset
            .checked_add((idx * step) as u64)
            .ok_or(AvbError::Overflow)?;
        let same = pread_full(rw_file, &mut disk_chunk[..src_chunk.len()], abs_off).is_ok()
            && &disk_chunk[..src_chunk.len()] == src_chunk;
        if !same {
            pwrite_full(rw_file, src_chunk, abs_off)?;
            written_bytes += src_chunk.len() as u64;
        }
    }

    rw_file
        .sync_all()
        .map_err(|err| AvbError::Io(err.raw_os_error().unwrap_or(libc::EIO)))?;
    flush_block_fd(rw_file);
    drop_page_cache(rw_file, base_offset, data.len() as u64);
    let readback_sha = sha256_fd_range(rw_file, base_offset, data.len() as u64)?;
    if !ct_eq(&readback_sha, expected_sha256) {
        return Err(AvbError::Io(libc::EIO));
    }
    Ok(written_bytes)
}
