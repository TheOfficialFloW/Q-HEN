//! Shared SHA-256 hashing and lowercase hex encoding helpers.

use std::fs::File;

use sha2::{Digest, Sha256};

use crate::io::pread_full;

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Hash two contiguous slices without concatenating them into a temporary buffer.
pub fn sha256_pair(first: &[u8], second: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(first);
    hasher.update(second);
    hasher.finalize().into()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Hash salt followed by length bytes starting at offset from an open file descriptor
/// under an active wake lock.
pub fn sha256_fd_range_salted(
    file: &File,
    salt: &[u8],
    offset: u64,
    length: u64,
) -> Result<[u8; 32], i32> {
    let mut hasher = Sha256::new();
    if !salt.is_empty() {
        hasher.update(salt);
    }
    if length == 0 {
        return Ok(hasher.finalize().into());
    }
    let chunk_cap = length.min(1024 * 1024) as usize;
    let mut buf = vec![0_u8; chunk_cap];
    let mut remaining = length;
    let mut cur_off = offset;

    while remaining > 0 {
        let take = remaining.min(buf.len() as u64) as usize;
        pread_full(file, &mut buf[..take], cur_off)?;
        hasher.update(&buf[..take]);
        cur_off = cur_off.checked_add(take as u64).ok_or(libc::EOVERFLOW)?;
        remaining -= take as u64;
    }
    Ok(hasher.finalize().into())
}

/// Hash length bytes starting at offset from an open file descriptor under an active wake lock.
pub fn sha256_fd_range(file: &File, offset: u64, length: u64) -> Result<[u8; 32], i32> {
    sha256_fd_range_salted(file, &[], offset, length)
}

/// Hash a sequence of (offset, length) disk extents from an open file descriptor in order.
pub fn sha256_fd_ranges(file: &File, ranges: &[(u64, u64)]) -> Result<[u8; 32], i32> {
    let max_len = ranges.iter().map(|&(_, len)| len).max().unwrap_or(0);
    let mut hasher = Sha256::new();
    if max_len == 0 {
        return Ok(hasher.finalize().into());
    }
    let mut buf = vec![0_u8; max_len.min(1024 * 1024) as usize];
    for &(offset, length) in ranges {
        let mut remaining = length;
        let mut cur_off = offset;
        while remaining > 0 {
            let take = remaining.min(buf.len() as u64) as usize;
            pread_full(file, &mut buf[..take], cur_off)?;
            hasher.update(&buf[..take]);
            cur_off = cur_off.checked_add(take as u64).ok_or(libc::EOVERFLOW)?;
            remaining -= take as u64;
        }
    }
    Ok(hasher.finalize().into())
}
