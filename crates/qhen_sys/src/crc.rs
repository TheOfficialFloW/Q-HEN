//! IEEE 802.3 CRC-32 wrapper backed by crc32fast.

/// Compute IEEE 802.3 CRC-32 over data.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}
