//! In-place updates for stored ZIP entries (classes*.dex) without shifting archive offsets.
//!
//! Rewriting entries at fixed offsets preserves uncompressed DEX alignment for direct mmap and
//! keeps the existing APK Signing Block before the central directory intact, which a full ZIP
//! repack would strip.

use std::io::Cursor;

use anyhow::{Context, Result, bail};
use qhen_sys::crc32_ieee;
use zip::{CompressionMethod, ZipArchive};

use super::dex::{DexTables, contains_bytes, patch_single_dex, read_u16, read_u32, write_u32};

// ZIP record signatures, header field offsets, and general-purpose bit flag for data descriptors.
const ZIP_LFH_MAGIC: u32 = 0x0403_4B50;
const ZIP_CDE_MAGIC: u32 = 0x0201_4B50;
const ZIP_LFH_FLAGS_OFFSET: usize = 6;
const ZIP_LFH_CRC_OFFSET: usize = 14;
const ZIP_CDE_CRC_OFFSET: usize = 16;
const ZIP_FLAG_DATA_DESCRIPTOR: u16 = 0x0008;

struct StoredZipSpan {
    name: String,
    local_header_offset: usize,
    central_header_offset: usize,
    data_offset: usize,
    size: usize,
}

fn is_root_classes_dex(name: &str) -> bool {
    !name.contains('/') && name.starts_with("classes") && name.ends_with(".dex")
}

fn collect_stored_zip_spans(
    archive_bytes: &[u8],
    mut should_visit: impl FnMut(&str) -> bool,
) -> Result<Vec<StoredZipSpan>> {
    let mut archive =
        ZipArchive::new(Cursor::new(archive_bytes)).context("Invalid APK/JAR ZIP archive")?;
    let mut spans = Vec::new();
    for entry_index in 0..archive.len() {
        let entry = archive.by_index(entry_index)?;
        if entry.compression() != CompressionMethod::Stored {
            continue;
        }
        let name = entry.name()?;
        if !should_visit(&name) {
            continue;
        }
        let data_offset = entry
            .data_start()
            .with_context(|| format!("Missing ZIP data offset for {name}"))?;
        spans.push(StoredZipSpan {
            name: name.into_owned(),
            local_header_offset: usize::try_from(entry.header_start())?,
            central_header_offset: usize::try_from(entry.central_header_start())?,
            data_offset: usize::try_from(data_offset)?,
            size: usize::try_from(entry.size())?,
        });
    }
    Ok(spans)
}

/// Visits matching uncompressed ZIP entries and writes same-size replacements back in place,
/// refreshing both the local file header and central directory CRC-32 fields.
fn patch_stored_zip_entries(
    archive_bytes: &mut [u8],
    should_visit: impl FnMut(&str) -> bool,
    mut patch_entry: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>>,
) -> Result<()> {
    let spans = collect_stored_zip_spans(archive_bytes, should_visit)?;
    for span in spans {
        let data_end = span
            .data_offset
            .checked_add(span.size)
            .context("ZIP stored entry range overflow")?;
        let existing = archive_bytes
            .get(span.data_offset..data_end)
            .with_context(|| format!("Truncated ZIP stored entry {}", span.name))?;
        let Some(replacement) = patch_entry(existing)? else {
            continue;
        };
        if replacement.len() != span.size {
            bail!(
                "In-place ZIP length mismatch for {}: {} != {}",
                span.name,
                replacement.len(),
                span.size
            );
        }
        if replacement.as_slice() == existing {
            continue;
        }
        if read_u32(archive_bytes, span.local_header_offset)? != ZIP_LFH_MAGIC {
            bail!(
                "Invalid ZIP local file header magic at 0x{:x} for {}",
                span.local_header_offset,
                span.name
            );
        }
        if read_u32(archive_bytes, span.central_header_offset)? != ZIP_CDE_MAGIC {
            bail!(
                "Invalid ZIP central directory header magic at 0x{:x} for {}",
                span.central_header_offset,
                span.name
            );
        }
        let flags = read_u16(
            archive_bytes,
            span.local_header_offset + ZIP_LFH_FLAGS_OFFSET,
        )?;
        // Reject entries with a trailing data descriptor because it stores a separate CRC-32 copy
        // that this fixed-offset updater does not rewrite.
        if (flags & ZIP_FLAG_DATA_DESCRIPTOR) != 0 {
            bail!(
                "Unsupported ZIP data descriptor flag on stored entry {}",
                span.name
            );
        }
        let updated_crc = crc32_ieee(&replacement);
        archive_bytes[span.data_offset..data_end].copy_from_slice(&replacement);
        write_u32(
            archive_bytes,
            span.local_header_offset + ZIP_LFH_CRC_OFFSET,
            updated_crc,
        )?;
        write_u32(
            archive_bytes,
            span.central_header_offset + ZIP_CDE_CRC_OFFSET,
            updated_crc,
        )?;
    }
    Ok(())
}

/// Visits every stored root-level classes*.dex entry mentioning at least one marker class
/// descriptor, parsing DEX tables lazily and rewriting modified entries with fresh DEX hashes.
pub(super) fn patch_stored_dex_entries(
    archive_bytes: &mut [u8],
    markers: &[&str],
    mut patch_dex: impl FnMut(&mut [u8], &DexTables) -> Result<()>,
) -> Result<()> {
    patch_stored_zip_entries(archive_bytes, is_root_classes_dex, |orig_dex| {
        let has_marker = markers
            .iter()
            .any(|marker| contains_bytes(orig_dex, marker.as_bytes()));
        if !has_marker {
            return Ok(None);
        }
        patch_single_dex(orig_dex, markers, |dex_buf, tables| {
            patch_dex(dex_buf, tables)
        })
    })
}
