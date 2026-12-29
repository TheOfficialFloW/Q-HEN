//! Endianness accessors, alignment rounding, and fixed 36-byte metadata strings.

#[inline]
fn read_array<const N: usize>(slice: &[u8], off: usize) -> [u8; N] {
    slice[off..off + N].try_into().expect("slice too short")
}

#[inline]
fn try_read_array<const N: usize>(slice: &[u8], off: usize) -> Option<[u8; N]> {
    let end = off.checked_add(N)?;
    slice.get(off..end)?.try_into().ok()
}

#[inline]
fn write_array<const N: usize>(slice: &mut [u8], off: usize, bytes: [u8; N]) {
    slice[off..off + N].copy_from_slice(&bytes);
}

#[inline]
fn try_write_array<const N: usize>(slice: &mut [u8], off: usize, bytes: [u8; N]) -> Option<()> {
    let end = off.checked_add(N)?;
    slice.get_mut(off..end)?.copy_from_slice(&bytes);
    Some(())
}

/// Round value up to the next multiple of align, saturating at u64::MAX.
pub fn round_up_u64(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value.saturating_add(align - rem)
    }
}

pub fn read_u16_le(slice: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(read_array(slice, off))
}

pub fn read_u32_le(slice: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(read_array(slice, off))
}

pub fn read_u64_le(slice: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(read_array(slice, off))
}

pub fn read_be32(slice: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(read_array(slice, off))
}

pub fn read_be64(slice: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(read_array(slice, off))
}

pub fn write_u16_le(slice: &mut [u8], off: usize, val: u16) {
    write_array(slice, off, val.to_le_bytes());
}

pub fn write_u32_le(slice: &mut [u8], off: usize, val: u32) {
    write_array(slice, off, val.to_le_bytes());
}

pub fn write_u64_le(slice: &mut [u8], off: usize, val: u64) {
    write_array(slice, off, val.to_le_bytes());
}

pub fn write_be32(slice: &mut [u8], off: usize, val: u32) {
    write_array(slice, off, val.to_be_bytes());
}

pub fn write_be64(slice: &mut [u8], off: usize, val: u64) {
    write_array(slice, off, val.to_be_bytes());
}

pub fn try_read_u16_le(slice: &[u8], off: usize) -> Option<u16> {
    try_read_array(slice, off).map(u16::from_le_bytes)
}

pub fn try_read_u32_le(slice: &[u8], off: usize) -> Option<u32> {
    try_read_array(slice, off).map(u32::from_le_bytes)
}

pub fn try_write_u16_le(slice: &mut [u8], off: usize, val: u16) -> Option<()> {
    try_write_array(slice, off, val.to_le_bytes())
}

pub fn try_write_u32_le(slice: &mut [u8], off: usize, val: u32) -> Option<()> {
    try_write_array(slice, off, val.to_le_bytes())
}

/// Decode a NUL-padded 36-byte metadata identifier into a UTF-8 lossy String.
pub fn read_cstr36(raw: &[u8; 36]) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

/// Encode text into a NUL-padded 36-byte metadata buffer (truncating if longer).
pub fn write_cstr36(dst: &mut [u8; 36], text: &str) {
    dst.fill(0);
    let bytes = text.as_bytes();
    let len = bytes.len().min(dst.len());
    dst[..len].copy_from_slice(&bytes[..len]);
}
