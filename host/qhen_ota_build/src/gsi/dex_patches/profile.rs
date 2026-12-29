//! ART v015 binary profile checksum synchronization for layout-preserving DEX patches.
//!
//! When an archive such as services.jar is patched strictly in place (all DEX identifier and
//! class-definition tables unchanged), its ZIP entry CRC-32 values change. Without refreshing the
//! matching entries in the sibling .prof file's kDexFiles section, odrefresh silently discards the
//! vendor profile and emits a nearly empty AOT artifact.

use std::collections::HashMap;
use std::io::{Cursor, Read};

use anyhow::{Context, Result, bail, ensure};
use zip::ZipArchive;

// Header layout for ART boot/system-server profiles (art/libprofile/profile_compilation_info.cc).
const PROFILE_MAGIC_V015: &[u8; 8] = b"pro\x00015\x00";
const PROFILE_HEADER_LEN: usize = PROFILE_MAGIC_V015.len() + size_of::<u32>();
const SECTION_ENTRY_LEN: usize = 4 * size_of::<u32>();
const SECTION_TYPE_DEX_FILES: u32 = 0;
// Each kDexFiles record stores crc32, num_type_ids, num_method_ids, and profile_key_len.
const DEX_FILE_RECORD_FIXED_LEN: usize = 3 * size_of::<u32>() + size_of::<u16>();

// Standard DEX header layout for magic verification and table metadata bounds.
const DEX_MAGIC_PREFIX: &[u8; 4] = b"dex\n";
const DEX_HEADER_LEN: usize = 112;
const DEX_ID_TABLES: &[(&str, usize, usize)] = &[
    ("string_ids", 56, 4), // (name, header offset of count/off pair, element size in bytes)
    ("type_ids", 64, 4),
    ("proto_ids", 72, 12),
    ("field_ids", 80, 8),
    ("method_ids", 88, 8),
    ("class_defs", 96, 32),
];
const TYPE_IDS_HEADER_OFFSET: usize = 64;
const METHOD_IDS_HEADER_OFFSET: usize = 88;

struct DexProfileMeta {
    orig_crc: u32,
    patched_crc: u32,
    type_count: u32,
    method_count: u32,
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let slice = bytes
        .get(offset..offset + size_of::<u16>())
        .context("unexpected EOF reading u16")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let slice = bytes
        .get(offset..offset + size_of::<u32>())
        .context("unexpected EOF reading u32")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn is_archive_dex(entry_name: &str) -> bool {
    entry_name.starts_with("classes") && entry_name.ends_with(".dex") && !entry_name.contains('/')
}

fn dex_table_slice<'a>(
    dex_bytes: &'a [u8],
    table_name: &str,
    header_offset: usize,
    element_size: usize,
) -> Result<(u32, &'a [u8])> {
    let count = read_le_u32(dex_bytes, header_offset)?;
    let offset = read_le_u32(dex_bytes, header_offset + size_of::<u32>())? as usize;
    if count == 0 {
        return Ok((0, &[]));
    }
    let byte_len = (count as usize)
        .checked_mul(element_size)
        .context("DEX table byte length overflow")?;
    let end = offset
        .checked_add(byte_len)
        .context("DEX table end offset overflow")?;
    let slice = dex_bytes
        .get(offset..end)
        .with_context(|| format!("DEX {table_name} table out of bounds ({offset}..{end})"))?;
    Ok((count, slice))
}

fn verify_identical_dex_tables(
    entry_name: &str,
    orig_dex: &[u8],
    patched_dex: &[u8],
) -> Result<()> {
    ensure!(
        orig_dex.len() >= DEX_HEADER_LEN && orig_dex.starts_with(DEX_MAGIC_PREFIX),
        "original {entry_name} has invalid DEX header"
    );
    ensure!(
        patched_dex.len() == orig_dex.len() && patched_dex.starts_with(DEX_MAGIC_PREFIX),
        "patched {entry_name} length or DEX magic changed ({} -> {})",
        orig_dex.len(),
        patched_dex.len()
    );
    for &(table_name, header_offset, element_size) in DEX_ID_TABLES {
        let (_, orig_slice) = dex_table_slice(orig_dex, table_name, header_offset, element_size)?;
        let (_, patched_slice) =
            dex_table_slice(patched_dex, table_name, header_offset, element_size)?;
        ensure!(
            orig_slice == patched_slice,
            "patched {entry_name} modified DEX {table_name} table; cannot reuse profile checksum"
        );
    }
    Ok(())
}

fn read_archive_dex_entries(archive_bytes: &[u8]) -> Result<HashMap<String, (u32, Vec<u8>)>> {
    let mut archive = ZipArchive::new(Cursor::new(archive_bytes)).context("open ZIP archive")?;
    let mut entries = HashMap::new();
    for index in 0..archive.len() {
        let mut file = archive.by_index(index).context("read ZIP entry")?;
        let name = file.name().context("read ZIP entry name")?.into_owned();
        if !is_archive_dex(&name) {
            continue;
        }
        let crc = file.crc32();
        let mut content = Vec::with_capacity(file.size() as usize);
        file.read_to_end(&mut content)
            .with_context(|| format!("extract {name}"))?;
        ensure!(
            entries.insert(name.clone(), (crc, content)).is_none(),
            "duplicate DEX entry {name} in archive"
        );
    }
    Ok(entries)
}

fn collect_dex_profile_meta(
    archive_name: &str,
    orig_archive: &[u8],
    patched_archive: &[u8],
) -> Result<HashMap<String, DexProfileMeta>> {
    let orig_entries = read_archive_dex_entries(orig_archive)?;
    let patched_entries = read_archive_dex_entries(patched_archive)?;
    ensure!(
        orig_entries.len() == patched_entries.len(),
        "patched archive changed DEX entry count ({} -> {})",
        orig_entries.len(),
        patched_entries.len()
    );
    let mut meta_by_key = HashMap::new();
    for (entry_name, (orig_crc, orig_dex)) in &orig_entries {
        let (patched_crc, patched_dex) = patched_entries
            .get(entry_name)
            .with_context(|| format!("patched archive missing {entry_name}"))?;
        verify_identical_dex_tables(entry_name, orig_dex, patched_dex)?;
        // ART names the primary classes.dex entry after the archive basename and secondary DEX
        // entries as "<archive_name>!<entry_name>".
        let profile_key = if entry_name == "classes.dex" {
            archive_name.to_owned()
        } else {
            format!("{archive_name}!{entry_name}")
        };
        meta_by_key.insert(
            profile_key,
            DexProfileMeta {
                orig_crc: *orig_crc,
                patched_crc: *patched_crc,
                type_count: read_le_u32(orig_dex, TYPE_IDS_HEADER_OFFSET)?,
                method_count: read_le_u32(orig_dex, METHOD_IDS_HEADER_OFFSET)?,
            },
        );
    }
    Ok(meta_by_key)
}

fn find_dex_files_section(profile: &[u8]) -> Result<(usize, usize)> {
    ensure!(
        profile.len() >= PROFILE_HEADER_LEN && profile.starts_with(PROFILE_MAGIC_V015),
        "unsupported ART profile header (expected v015)"
    );
    let section_count = read_le_u32(profile, PROFILE_MAGIC_V015.len())? as usize;
    let table_end = PROFILE_HEADER_LEN
        .checked_add(
            section_count
                .checked_mul(SECTION_ENTRY_LEN)
                .context("ART profile section count overflow")?,
        )
        .context("ART profile section table overflow")?;
    ensure!(
        table_end <= profile.len(),
        "ART profile section table truncated"
    );

    for index in 0..section_count {
        let entry_offset = PROFILE_HEADER_LEN + index * SECTION_ENTRY_LEN;
        let section_type = read_le_u32(profile, entry_offset)?;
        if section_type != SECTION_TYPE_DEX_FILES {
            continue;
        }
        let file_offset = read_le_u32(profile, entry_offset + 4)? as usize;
        let file_size = read_le_u32(profile, entry_offset + 8)? as usize;
        let inflated_size = read_le_u32(profile, entry_offset + 12)?;
        ensure!(
            inflated_size == 0,
            "compressed ART profile kDexFiles section is unsupported"
        );
        let section_end = file_offset
            .checked_add(file_size)
            .context("ART profile kDexFiles range overflow")?;
        ensure!(
            section_end <= profile.len(),
            "ART profile kDexFiles section out of bounds"
        );
        return Ok((file_offset, section_end));
    }
    bail!("ART profile missing kDexFiles section")
}

/// Refreshes DEX CRC-32 checksums inside an ART v015 binary profile after in-place DEX patching.
///
/// Fails if any DEX entry changed length or altered its identifier or class-definition tables, or
/// if a kDexFiles record does not match the archive's type/method counts and original/patched CRC.
/// Returns the updated profile bytes and the count of records rewritten. Idempotent.
pub fn refresh_art_profile_dex_checksums(
    archive_name: &str,
    orig_archive: &[u8],
    patched_archive: &[u8],
    orig_profile: &[u8],
) -> Result<(Vec<u8>, usize)> {
    let meta_by_key = collect_dex_profile_meta(archive_name, orig_archive, patched_archive)?;
    let (section_start, section_end) = find_dex_files_section(orig_profile)?;
    let mut updated = orig_profile.to_vec();
    let section = &mut updated[section_start..section_end];
    let record_count = read_le_u16(section, 0)? as usize;
    let mut cursor = size_of::<u16>();
    let mut rewritten = 0usize;

    for _ in 0..record_count {
        ensure!(
            cursor + DEX_FILE_RECORD_FIXED_LEN <= section.len(),
            "truncated ART profile kDexFiles record"
        );
        let existing_crc = read_le_u32(section, cursor)?;
        let type_count = read_le_u32(section, cursor + 4)?;
        let method_count = read_le_u32(section, cursor + 8)?;
        let key_len = read_le_u16(section, cursor + 12)? as usize;
        let key_start = cursor + DEX_FILE_RECORD_FIXED_LEN;
        let key_end = key_start + key_len;
        let key_bytes = section
            .get(key_start..key_end)
            .context("truncated ART profile DEX key")?;
        let key = std::str::from_utf8(key_bytes).context("non-UTF-8 ART profile DEX key")?;

        let meta = meta_by_key
            .get(key)
            .with_context(|| format!("ART profile references unknown DEX key {key}"))?;
        ensure!(
            type_count == meta.type_count && method_count == meta.method_count,
            "ART profile metadata mismatch for {key}: profile ({type_count}, {method_count}), \
             archive ({}, {})",
            meta.type_count,
            meta.method_count
        );
        ensure!(
            existing_crc == meta.orig_crc || existing_crc == meta.patched_crc,
            "unexpected ART profile CRC for {key}: 0x{existing_crc:08x} \
             (expected 0x{:08x} or 0x{:08x})",
            meta.orig_crc,
            meta.patched_crc
        );
        if existing_crc != meta.patched_crc {
            section[cursor..cursor + size_of::<u32>()]
                .copy_from_slice(&meta.patched_crc.to_le_bytes());
            rewritten += 1;
        }
        cursor = key_end;
    }
    ensure!(
        cursor == section.len(),
        "trailing bytes in ART profile kDexFiles section ({cursor} != {})",
        section.len()
    );
    Ok((updated, rewritten))
}
