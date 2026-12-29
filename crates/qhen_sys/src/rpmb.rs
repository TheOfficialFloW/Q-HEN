//! Generic JEDEC RPMB frame layout constants and transport-independent reader trait.

/// Total size of a single JEDEC RPMB data frame in bytes.
pub const RPMB_FRAME_BYTES: usize = 512;
/// Byte offset of the 256-byte payload inside an RPMB frame.
pub const RPMB_DATA_OFFSET: usize = 228;
/// Payload size of one RPMB half-sector in bytes.
pub const RPMB_DATA_BYTES: usize = 256;
/// Byte offset of the big-endian half-sector address field.
pub const RPMB_ADDR_OFFSET: usize = 504;
/// Byte offset of the big-endian operation result field.
pub const RPMB_RESULT_OFFSET: usize = 508;
/// Byte offset of the big-endian request/response type field.
pub const RPMB_REQ_RESP_OFFSET: usize = 510;
/// JEDEC RPMB authenticated data read request code.
pub const RPMB_REQ_READ_DATA: u16 = 0x0004;
/// JEDEC RPMB authenticated data read response code.
pub const RPMB_RESP_READ_DATA: u16 = 0x0400;
/// Lower 7 bits of the RPMB result field hold the operation status (bit 7 is counter expiry).
pub const RPMB_RESULT_STATUS_MASK: u16 = 0x007f;
/// Maximum half-sectors accepted by a single multi-sector RPMB read call.
pub const MAX_RPMB_READ_HALF_SECTORS: u16 = 16;

/// Transport-independent reader for 256-byte RPMB half-sectors.
pub trait RpmbReader {
    /// Read count consecutive 256-byte RPMB half-sectors starting at start_half_sector.
    fn read_half_sectors(&self, start_half_sector: u16, count: u16) -> Result<Vec<u8>, i32>;
}
