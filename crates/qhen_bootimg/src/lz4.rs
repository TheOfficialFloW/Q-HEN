//! LZ4 Legacy framing compress/decompress for Boot Header v4 initramfs images.

use qhen_sys::read_u32_le;

use crate::error::{BootImgError, BootImgResult};

pub const LZ4_LEGACY_MAGIC: u32 = 0x184c_2102;
const LZ4_LEGACY_BLOCK_MAX: usize = 8 * 1024 * 1024;
pub const MAX_RAMDISK_UNCOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// Encode src into Linux CONFIG_RD_LZ4 Legacy framing (0x184c2102 magic + chunked blocks).
pub fn lz4_legacy_compress(src: &[u8]) -> BootImgResult<Vec<u8>> {
    if src.is_empty() {
        return Err(BootImgError::Lz4(
            "cannot LZ4-compress empty ramdisk".into(),
        ));
    }
    let mut out = Vec::with_capacity(4 + src.len() / 2 + 64);
    out.extend_from_slice(&LZ4_LEGACY_MAGIC.to_le_bytes());

    for chunk in src.chunks(LZ4_LEGACY_BLOCK_MAX) {
        let compressed = lz4_flex::block::compress(chunk);
        if compressed.is_empty() || compressed.len() > u32::MAX as usize {
            return Err(BootImgError::Lz4(
                "LZ4 block compressed length overflow".into(),
            ));
        }
        out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        out.extend_from_slice(&compressed);
    }
    Ok(out)
}

/// Decode an LZ4 Legacy stream bounding total decoded output to max_total_out.
pub fn lz4_legacy_decompress(src: &[u8], max_total_out: usize) -> BootImgResult<Vec<u8>> {
    if src.len() < 4 || max_total_out == 0 {
        return Err(BootImgError::Lz4("invalid LZ4 legacy input".into()));
    }
    if read_u32_le(src, 0) != LZ4_LEGACY_MAGIC {
        return Err(BootImgError::Lz4(
            "unsupported ramdisk compression (expected LZ4 legacy magic 0x184c2102)".into(),
        ));
    }

    let mut out = Vec::new();
    let mut chunk_scratch = vec![0_u8; LZ4_LEGACY_BLOCK_MAX];
    let mut pos = 4_usize;

    while pos < src.len() {
        if src.len() - pos < 4 {
            return Err(BootImgError::Lz4(
                "truncated LZ4 legacy block header".into(),
            ));
        }
        let blk_sz = read_u32_le(src, pos) as usize;
        pos += 4;
        if blk_sz == 0 {
            if src[pos..].iter().all(|&b| b == 0) {
                break;
            }
            return Err(BootImgError::Lz4(
                "zero-length LZ4 legacy block before end of stream".into(),
            ));
        }
        if blk_sz > src.len() - pos {
            return Err(BootImgError::Lz4(format!(
                "truncated LZ4 legacy block ({blk_sz} B > {} B remaining)",
                src.len() - pos
            )));
        }

        let written = lz4_flex::block::decompress_into(&src[pos..pos + blk_sz], &mut chunk_scratch)
            .map_err(|err| BootImgError::Lz4(format!("LZ4 block decompress failed: {err}")))?;
        let new_total = out
            .len()
            .checked_add(written)
            .ok_or_else(|| BootImgError::Lz4("decompressed ramdisk size overflow".into()))?;
        if new_total > max_total_out {
            return Err(BootImgError::Lz4(format!(
                "decompressed ramdisk exceeds limit ({new_total} > {max_total_out})"
            )));
        }
        out.extend_from_slice(&chunk_scratch[..written]);
        pos += blk_sz;
    }

    if out.is_empty() {
        return Err(BootImgError::Lz4(
            "decompressed LZ4 legacy ramdisk is empty".into(),
        ));
    }
    Ok(out)
}
