//! Big-endian DWCP .pup header parser and progress display formatting.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use qhen_sys::{read_be32, read_be64};

pub const PUP_MAGIC: &[u8; 4] = b"DWCP";
pub const PUP_HEADER_SIZE: usize = 48;
pub const DWCP_FULL_HEADER_SIZE: usize = 64;
pub const PAGE_ENTRY_SIZE: usize = 48;
pub const SIGNATURE_SIZE: usize = 64;
pub const TRAILER_HASH_SIZE: usize = 32;
pub const BODY_PAGE_SIZE: u64 = 0x10_0000;
pub const MAX_PREFIX_BYTES: usize = 2 * 1024 * 1024;
pub const BAR_WIDTH: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PupHeader {
    pub format_version: u32,
    pub pup_size: u64,
    pub body_size: u64,
    pub flags0: u32,
    pub flags1: u32,
    pub version_major: i32,
    pub version_minor: i32,
    pub version_patch: i32,
    pub reserved: u32,
}

impl PupHeader {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < PUP_HEADER_SIZE {
            return Err(format!(
                "Truncated PUP header ({} bytes, expected at least {PUP_HEADER_SIZE})",
                raw.len()
            ));
        }
        if &raw[..4] != PUP_MAGIC {
            return Err("Invalid PUP magic (expected DWCP)".to_owned());
        }

        let format_version = read_be32(raw, 4);
        let pup_size = read_be64(raw, 8);
        let body_size = read_be64(raw, 16);
        let flags0 = read_be32(raw, 24);
        let flags1 = read_be32(raw, 28);
        let major_u = read_be32(raw, 32);
        let minor_u = read_be32(raw, 36);
        let patch_u = read_be32(raw, 40);
        let reserved = read_be32(raw, 44);

        if format_version != 1 {
            return Err(format!("Unsupported PUP format version: {format_version}"));
        }
        if body_size == 0 {
            return Err("Invalid PUP header: body_size is zero".to_owned());
        }

        let version_major = i32::try_from(major_u)
            .map_err(|_| format!("PUP major version overflows i32: {major_u}"))?;
        let version_minor = i32::try_from(minor_u)
            .map_err(|_| format!("PUP minor version overflows i32: {minor_u}"))?;
        let version_patch = i32::try_from(patch_u)
            .map_err(|_| format!("PUP patch version overflows i32: {patch_u}"))?;

        let num_pages = body_size.div_ceil(BODY_PAGE_SIZE);
        let table_bytes = num_pages
            .checked_mul(PAGE_ENTRY_SIZE as u64)
            .ok_or_else(|| "PUP page table size overflow".to_owned())?;
        let body_off = (DWCP_FULL_HEADER_SIZE as u64)
            .checked_add(table_bytes)
            .and_then(|v| v.checked_add(SIGNATURE_SIZE as u64))
            .ok_or_else(|| "PUP body offset overflow".to_owned())?;
        let expected_total = body_off
            .checked_add(body_size)
            .and_then(|v| v.checked_add(TRAILER_HASH_SIZE as u64))
            .ok_or_else(|| "PUP total size overflow".to_owned())?;

        if pup_size != expected_total {
            return Err(format!(
                "PUP size mismatch in header: got {pup_size}, expected {expected_total}"
            ));
        }

        Ok(Self {
            format_version,
            pup_size,
            body_size,
            flags0,
            flags1,
            version_major,
            version_minor,
            version_patch,
            reserved,
        })
    }

    pub fn num_pages(&self) -> u64 {
        self.body_size.div_ceil(BODY_PAGE_SIZE)
    }

    pub fn body_offset(&self) -> u64 {
        (DWCP_FULL_HEADER_SIZE as u64)
            + self.num_pages() * (PAGE_ENTRY_SIZE as u64)
            + (SIGNATURE_SIZE as u64)
    }

    pub fn body_size_mb(&self) -> f64 {
        (self.body_size as f64) / (1024.0 * 1024.0)
    }
}

pub fn read_local_pup_header(path: &Path) -> Result<PupHeader, String> {
    let mut file = File::open(path)
        .map_err(|err| format!("Invalid or unreadable PUP file '{}': {err}", path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|err| format!("Failed reading metadata for '{}': {err}", path.display()))?
        .len();

    let mut raw = [0_u8; PUP_HEADER_SIZE];
    file.read_exact(&mut raw)
        .map_err(|err| format!("Invalid or unreadable PUP file '{}': {err}", path.display()))?;

    let hdr = PupHeader::from_bytes(&raw)
        .map_err(|err| format!("Invalid PUP file '{}': {err}", path.display()))?;
    if file_len != hdr.pup_size {
        return Err(format!(
            "Truncated or oversized PUP file '{}': file size {file_len} bytes, header expects {} bytes",
            path.display(),
            hdr.pup_size
        ));
    }
    Ok(hdr)
}

pub fn format_progress_line(progress: f32, total_mb: f64, elapsed_sec: f64) -> String {
    let frac = if progress.is_nan() {
        0.0
    } else {
        progress.clamp(0.0, 1.0)
    };
    let filled = ((frac * (BAR_WIDTH as f32)) + 0.5) as usize;
    let bar: String = (0..BAR_WIDTH)
        .map(|i| match i.cmp(&filled) {
            std::cmp::Ordering::Less => '=',
            std::cmp::Ordering::Equal if filled < BAR_WIDTH => '>',
            _ => ' ',
        })
        .collect();

    let done_mb = total_mb * f64::from(frac);
    let speed = if elapsed_sec > 0.05 {
        done_mb / elapsed_sec
    } else {
        0.0
    };
    let rem_sec = if speed > 0.01 && frac < 1.0 {
        (total_mb - done_mb) / speed
    } else {
        0.0
    };
    let eta = rem_sec.max(0.0) as u64;

    format!(
        "[{bar}] {:5.1}%  {:6.1} / {:.1} MB  ({:4.1} MB/s, ETA {:02}:{:02})",
        frac * 100.0,
        done_mb,
        total_mb,
        speed,
        eta / 60,
        eta % 60
    )
}
