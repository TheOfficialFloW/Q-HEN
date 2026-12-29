//! 070701 newc CPIO ramdisk parser, serializer, and /init shim patcher.

use std::fmt::Write as _;

use qhen_sys::LBA_SIZE;

use crate::error::{BootImgError, BootImgResult};

const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
const CPIO_TRAILER_NAME: &str = "TRAILER!!!";

pub const CPIO_TYPE_MASK: u32 = 0o170_000;
pub const CPIO_TYPE_DIR: u32 = 0o040_000;
pub const CPIO_TYPE_REG: u32 = 0o100_000;
pub const CPIO_TYPE_LNK: u32 = 0o120_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpioEntry {
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mtime: u32,
    pub devmajor: u32,
    pub devminor: u32,
    pub rdevmajor: u32,
    pub rdevminor: u32,
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchMode {
    FreshInstall,
    UpdatedExisting,
}

fn align_up_4(val: usize) -> usize {
    (val + 3) & !3_usize
}

fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let rem = buf.len() % align;
    if rem != 0 {
        buf.resize(buf.len() + (align - rem), 0);
    }
}

fn parse_hex_u32(slice: &[u8]) -> Option<u32> {
    std::str::from_utf8(slice)
        .ok()
        .and_then(|s| u32::from_str_radix(s, 16).ok())
}

fn parse_header_fields(hdr: &[u8]) -> BootImgResult<[u32; 12]> {
    if &hdr[..6] != CPIO_NEWC_MAGIC {
        return Err(BootImgError::InvalidCpio(
            "corrupt CPIO header magic".into(),
        ));
    }
    let mut fields = [0_u32; 12];
    for (idx, slot) in fields.iter_mut().enumerate() {
        let start = 6 + idx * 8;
        *slot = parse_hex_u32(&hdr[start..start + 8])
            .ok_or_else(|| BootImgError::InvalidCpio("invalid CPIO hex header field".into()))?;
    }
    Ok(fields)
}

pub fn parse_cpio_newc(buf: &[u8]) -> BootImgResult<Vec<CpioEntry>> {
    let mut entries: Vec<CpioEntry> = Vec::new();
    let mut off = 0_usize;
    let mut saw_trailer = false;

    while off + 110 <= buf.len() {
        let f = parse_header_fields(&buf[off..off + 110])?;
        let filesize = f[6] as usize;
        let namesize = f[11] as usize;

        if namesize == 0 || namesize > 4096 {
            return Err(BootImgError::InvalidCpio(format!(
                "invalid CPIO namesize {namesize} at offset {off:#x}"
            )));
        }
        let name_start = off + 110;
        let name_end = name_start
            .checked_add(namesize)
            .ok_or_else(|| BootImgError::InvalidCpio("CPIO name offset overflow".into()))?;
        if name_end > buf.len() {
            return Err(BootImgError::InvalidCpio(
                "truncated CPIO entry name".into(),
            ));
        }
        let name_raw = &buf[name_start..name_end];
        if name_raw[namesize - 1] != 0 {
            return Err(BootImgError::InvalidCpio(
                "unterminated CPIO entry name".into(),
            ));
        }
        let name = std::str::from_utf8(&name_raw[..namesize - 1])
            .map_err(|_| BootImgError::InvalidCpio("non-UTF8 CPIO entry name".into()))?
            .to_owned();

        let data_off = align_up_4(name_end);
        let data_end = data_off
            .checked_add(filesize)
            .ok_or_else(|| BootImgError::InvalidCpio("CPIO data offset overflow".into()))?;
        if data_end > buf.len() {
            return Err(BootImgError::InvalidCpio(format!(
                "truncated CPIO data for {name}"
            )));
        }

        if name == CPIO_TRAILER_NAME {
            saw_trailer = true;
            off = align_up_4(data_end);
            while off < buf.len() && buf[off] == 0 {
                off += 1;
            }
            if off == buf.len() {
                break;
            }
            if off + 110 > buf.len() {
                return Err(BootImgError::InvalidCpio(format!(
                    "trailing non-zero bytes after TRAILER!!! at offset {off:#x}"
                )));
            }
            // Linux initramfs supports concatenated CPIO archives separated by NUL padding.
            saw_trailer = false;
            continue;
        }

        let next_entry = CpioEntry {
            ino: f[0],
            mode: f[1],
            uid: f[2],
            gid: f[3],
            nlink: f[4],
            mtime: f[5],
            devmajor: f[7],
            devminor: f[8],
            rdevmajor: f[9],
            rdevminor: f[10],
            name,
            data: buf[data_off..data_end].to_vec(),
        };
        if let Some(existing) = entries.iter_mut().find(|e| e.name == next_entry.name) {
            *existing = next_entry;
        } else {
            entries.push(next_entry);
        }
        off = align_up_4(data_end);
    }

    if !saw_trailer {
        return Err(BootImgError::InvalidCpio(
            "CPIO archive missing TRAILER!!! terminator".into(),
        ));
    }
    if off < buf.len() && !buf[off..].iter().all(|&b| b == 0) {
        return Err(BootImgError::InvalidCpio(format!(
            "unexpected trailing data after CPIO archive at offset {off:#x}"
        )));
    }
    Ok(entries)
}

fn append_cpio_record(out: &mut Vec<u8>, entry: &CpioEntry) -> BootImgResult<()> {
    let namesize = entry.name.len() + 1;
    if namesize > u32::MAX as usize || entry.data.len() > u32::MAX as usize {
        return Err(BootImgError::InvalidCpio(
            "CPIO entry exceeds 32-bit field range".into(),
        ));
    }
    let mut hdr = String::with_capacity(110);
    write!(
        hdr,
        "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}\
         {:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        entry.ino,
        entry.mode,
        entry.uid,
        entry.gid,
        entry.nlink,
        entry.mtime,
        entry.data.len() as u32,
        entry.devmajor,
        entry.devminor,
        entry.rdevmajor,
        entry.rdevminor,
        namesize as u32,
        0_u32,
    )
    .map_err(|err| BootImgError::InvalidCpio(format!("CPIO header format failed: {err}")))?;

    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(entry.name.as_bytes());
    out.push(0);
    pad_to(out, 4);
    out.extend_from_slice(&entry.data);
    pad_to(out, 4);
    Ok(())
}

pub fn build_cpio_newc(entries: &[CpioEntry]) -> BootImgResult<Vec<u8>> {
    let approx: usize = entries
        .iter()
        .map(|e| 128 + e.name.len() + e.data.len())
        .sum();
    let mut out = Vec::with_capacity(approx + 1024);

    for entry in entries {
        append_cpio_record(&mut out, entry)?;
    }

    let trailer = CpioEntry {
        ino: 0,
        mode: 0,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        name: CPIO_TRAILER_NAME.to_owned(),
        data: Vec::new(),
    };
    append_cpio_record(&mut out, &trailer)?;
    pad_to(&mut out, LBA_SIZE as usize);
    Ok(out)
}

pub fn find_cpio_entry<'a>(entries: &'a [CpioEntry], rel_path: &str) -> Option<&'a CpioEntry> {
    entries.iter().find(|entry| entry.name == rel_path)
}

pub fn find_cpio_entry_mut<'a>(
    entries: &'a mut [CpioEntry],
    rel_path: &str,
) -> Option<&'a mut CpioEntry> {
    entries.iter_mut().find(|entry| entry.name == rel_path)
}

fn next_unique_ino(entries: &[CpioEntry]) -> u32 {
    entries
        .iter()
        .map(|e| e.ino)
        .max()
        .unwrap_or(0x1000)
        .saturating_add(1)
}

/// Preserves stock /init permission bits (such as 0750 on Android init_boot) while stripping
/// special bits, requiring a regular owner-executable file.
fn shim_init_mode(stock_mode: u32) -> BootImgResult<u32> {
    if (stock_mode & 0o170000) == 0o100000 && (stock_mode & 0o100) != 0 {
        Ok(0o100000 | (stock_mode & 0o777))
    } else {
        Err(BootImgError::InvalidCpio(format!(
            "stock /init is not a regular owner-executable file (mode {stock_mode:#o})"
        )))
    }
}

fn new_root_exec_entry(ino: u32, name: &str, mode: u32, data: Vec<u8>) -> CpioEntry {
    CpioEntry {
        ino,
        mode,
        uid: 0,
        gid: 0,
        nlink: 1,
        mtime: 0,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        name: name.to_owned(),
        data,
    }
}

fn ensure_dev_node(
    entries: &mut Vec<CpioEntry>,
    name: &str,
    mode: u32,
    nlink: u32,
    rdevmajor: u32,
    rdevminor: u32,
) {
    if entries.iter().any(|e| e.name == name) {
        return;
    }
    let ino = next_unique_ino(entries);
    entries.push(CpioEntry {
        ino,
        mode,
        uid: 0,
        gid: 0,
        nlink,
        mtime: 0,
        devmajor: 0,
        devminor: 0,
        rdevmajor,
        rdevminor,
        name: name.to_owned(),
        data: Vec::new(),
    });
}

pub fn is_regular_executable(entry: &CpioEntry) -> bool {
    (entry.mode & 0o170000) == 0o100000 && (entry.mode & 0o111) != 0 && !entry.data.is_empty()
}

pub fn patch_cpio_entries(
    entries: &mut Vec<CpioEntry>,
    init_bin: &[u8],
) -> BootImgResult<PatchMode> {
    if init_bin.is_empty() {
        return Err(BootImgError::InvalidCpio(
            "refusing to install empty init binary".into(),
        ));
    }
    let stock_pos = entries.iter().position(|e| e.name == "init.stock");
    let init_pos = entries.iter().position(|e| e.name == "init");

    let mode = match (stock_pos, init_pos) {
        (Some(stock_idx), Some(idx)) => {
            if !is_regular_executable(&entries[stock_idx]) {
                return Err(BootImgError::InvalidCpio(
                    "existing /init.stock is not a non-empty regular executable file".into(),
                ));
            }
            let init_mode = shim_init_mode(entries[stock_idx].mode)?;
            entries[idx].mode = init_mode;
            entries[idx].uid = 0;
            entries[idx].gid = 0;
            entries[idx].nlink = 1;
            entries[idx].data = init_bin.to_vec();
            PatchMode::UpdatedExisting
        }
        (Some(stock_idx), None) => {
            if !is_regular_executable(&entries[stock_idx]) {
                return Err(BootImgError::InvalidCpio(
                    "existing /init.stock is not a non-empty regular executable file".into(),
                ));
            }
            let init_mode = shim_init_mode(entries[stock_idx].mode)?;
            let ino = next_unique_ino(entries);
            entries.push(new_root_exec_entry(
                ino,
                "init",
                init_mode,
                init_bin.to_vec(),
            ));
            PatchMode::UpdatedExisting
        }
        (None, Some(idx)) => {
            let orig_ino = entries[idx].ino;
            let shares_hardlink = entries[idx].nlink > 1
                || (orig_ino != 0
                    && entries
                        .iter()
                        .enumerate()
                        .any(|(other_idx, e)| other_idx != idx && e.ino == orig_ino));
            if !is_regular_executable(&entries[idx]) || shares_hardlink {
                return Err(BootImgError::InvalidCpio(
                    "stock /init is not a unique non-empty executable file".into(),
                ));
            }
            let init_mode = shim_init_mode(entries[idx].mode)?;
            entries[idx].name = "init.stock".to_owned();
            let ino = next_unique_ino(entries);
            entries.push(new_root_exec_entry(
                ino,
                "init",
                init_mode,
                init_bin.to_vec(),
            ));
            PatchMode::FreshInstall
        }
        (None, None) => {
            return Err(BootImgError::InvalidCpio(
                "missing /init or /init.stock in ramdisk".into(),
            ));
        }
    };

    // Ensure minimal device nodes exist before musl +crt-static runs as PID 1.
    ensure_dev_node(entries, "dev", 0o040755, 2, 0, 0);
    ensure_dev_node(entries, "dev/null", 0o020666, 1, 1, 3);
    ensure_dev_node(entries, "dev/console", 0o020600, 1, 5, 1);
    Ok(mode)
}

#[cfg(feature = "sign")]
pub(crate) fn restore_cpio_entries(entries: &mut Vec<CpioEntry>) -> BootImgResult<()> {
    if entries.iter().filter(|e| e.name == "init.stock").count() != 1 {
        return Err(BootImgError::InvalidCpio(
            "ramdisk must contain exactly one /init.stock entry to restore".into(),
        ));
    }
    let stock_ok = entries
        .iter()
        .find(|e| e.name == "init.stock")
        .is_some_and(is_regular_executable);
    if !stock_ok {
        return Err(BootImgError::InvalidCpio(
            "/init.stock is not a valid non-empty executable".into(),
        ));
    }
    entries.retain(|e| e.name != "init");
    let stock = entries
        .iter_mut()
        .find(|e| e.name == "init.stock")
        .ok_or_else(|| BootImgError::InvalidCpio("missing /init.stock during restore".into()))?;
    stock.name = "init".to_owned();
    Ok(())
}
