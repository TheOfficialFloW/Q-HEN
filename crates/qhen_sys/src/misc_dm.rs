//! Android /misc BCB/VAB state helpers.

use std::fs::File;

use crate::endian::read_u32_le;
use crate::io::{drop_page_cache, flush_block_fd, pread_full, pwrite_full};

pub const MISC_BCB_BYTES: usize = 2048;
pub const MISC_BCB_COMMAND_BYTES: usize = 32;
pub const MISC_BCB_RECOVERY_OFFSET: usize = 0x40;
pub const MISC_BCB_RECOVERY_BYTES: usize = 768;
pub const MISC_VAB_OFFSET: u64 = 0x8000;
pub const MISC_VAB_MAGIC_V2: u32 = 0x5674_0ab0;
pub const MISC_VAB_BYTES: usize = 64;

/// Read Virtual A/B snapshot merge status at base_offset + MISC_VAB_OFFSET.
pub fn read_vab_merge_status_at(misc_file: &File, base_offset: u64) -> Result<u8, i32> {
    let vab_off = base_offset
        .checked_add(MISC_VAB_OFFSET)
        .ok_or(libc::EOVERFLOW)?;
    let mut vab_msg = [0_u8; MISC_VAB_BYTES];
    pread_full(misc_file, &mut vab_msg, vab_off)?;
    if vab_msg[0] == 2 && read_u32_le(&vab_msg, 1) == MISC_VAB_MAGIC_V2 {
        Ok(vab_msg[5])
    } else {
        Ok(0)
    }
}

/// Build a zero-padded bootloader_message BCB block while capping recovery_text inside
/// bootloader_message.recovery[768] so the trailing NUL terminator is preserved.
fn build_bcb_command(command: &[u8], recovery_text: &str) -> Result<[u8; MISC_BCB_BYTES], i32> {
    if command.len() >= MISC_BCB_COMMAND_BYTES {
        return Err(libc::EINVAL);
    }
    let mut bcb = [0_u8; MISC_BCB_BYTES];
    bcb[..command.len()].copy_from_slice(command);

    let text_bytes = recovery_text.as_bytes();
    // Cap within bootloader_message.recovery[768] so trailing NUL is preserved.
    let copy_len = text_bytes.len().min(MISC_BCB_RECOVERY_BYTES - 1);
    bcb[MISC_BCB_RECOVERY_OFFSET..MISC_BCB_RECOVERY_OFFSET + copy_len]
        .copy_from_slice(&text_bytes[..copy_len]);
    Ok(bcb)
}

/// Build the exact bootloader_message BCB block forcing recovery to wipe data partitions.
pub fn build_bcb_wipe_data(reason: &str) -> [u8; MISC_BCB_BYTES] {
    assert!(!reason.is_empty(), "BCB wipe_data reason must not be empty");
    let recovery_text = format!("recovery\n--wipe_data\n--reason={reason}\n");
    build_bcb_command(b"boot-recovery", &recovery_text)
        .expect("boot-recovery fits within MISC_BCB_COMMAND_BYTES")
}

/// Write and cold-verify a raw bootloader_message BCB block at base_offset while leaving
/// Virtual A/B state at offset 0x8000 untouched.
fn write_bcb_raw_at(
    misc_file: &File,
    base_offset: u64,
    bcb: &[u8; MISC_BCB_BYTES],
) -> Result<(), i32> {
    pwrite_full(misc_file, bcb, base_offset)?;
    misc_file
        .sync_all()
        .map_err(|err| err.raw_os_error().unwrap_or(libc::EIO))?;
    flush_block_fd(misc_file);
    drop_page_cache(misc_file, base_offset, MISC_BCB_BYTES as u64);

    let mut verify = [0_u8; MISC_BCB_BYTES];
    pread_full(misc_file, &mut verify, base_offset)?;
    if &verify != bcb {
        return Err(libc::EBADMSG);
    }
    Ok(())
}

/// Write and verify a BCB command at base_offset forcing recovery to wipe /data (and
/// /metadata when present in recovery.fstab).
pub fn write_bcb_wipe_data_at(misc_file: &File, base_offset: u64, reason: &str) -> Result<(), i32> {
    let bcb = build_bcb_wipe_data(reason);
    write_bcb_raw_at(misc_file, base_offset, &bcb)
}

/// Zero and verify the bootloader_message BCB block at base_offset while preserving
/// Virtual A/B state at offset 0x8000.
pub fn clear_bcb_at(misc_file: &File, base_offset: u64) -> Result<(), i32> {
    let empty_bcb = [0_u8; MISC_BCB_BYTES];
    write_bcb_raw_at(misc_file, base_offset, &empty_bcb)
}
