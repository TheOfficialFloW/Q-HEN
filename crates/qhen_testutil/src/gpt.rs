//! Synthetic GPT header, entry-table, and disk-image builders for tests.

use std::fs::{File, OpenOptions};
use std::path::Path;

use qhen_sys::{crc32_ieee, pwrite_full, write_u32_le, write_u64_le};

/// Standard byte size of a single GPT partition entry.
pub const GPT_ENTRY_SIZE: usize = 128;
const GPT_HEADER_SIZE: usize = 92;
const GPT_REVISION_1_0: u32 = 0x0001_0000;
const GPT_NAME_BYTES: usize = 72;
// Leave room for a trailing UTF-16LE NUL code unit in the 72-byte (36-unit) name field.
const GPT_MAX_NAME_UNITS: usize = GPT_NAME_BYTES / 2 - 1;
// Slot attribute byte 54 sits 6 bytes into the 64-bit attribute flags starting at offset 48.
const GPT_ATTR54_SHIFT: u32 = (54 - 48) * 8;

/// Encodes a GPT partition name as a NUL-padded UTF-16LE 72-byte field.
fn encode_utf16le_name(name: &str) -> [u8; GPT_NAME_BYTES] {
    let mut out = [0_u8; GPT_NAME_BYTES];
    for (idx, code_unit) in name.encode_utf16().take(GPT_MAX_NAME_UNITS).enumerate() {
        out[idx * 2..idx * 2 + 2].copy_from_slice(&code_unit.to_le_bytes());
    }
    out
}

/// Returns a 64-bit GPT attribute field with entry byte 54 set to attr54.
const fn attr_flags_from_byte54(attr54: u8) -> u64 {
    (attr54 as u64) << GPT_ATTR54_SHIFT
}

/// Partition entry specification for building a synthetic GPT.
#[derive(Clone, Copy, Debug)]
pub struct GptPartSpec<'a> {
    pub name: &'a str,
    pub start_lba: u64,
    pub sectors: u64,
    pub type_guid: [u8; 16],
    pub unique_guid: Option<[u8; 16]>,
    pub attr_flags: u64,
}

impl<'a> GptPartSpec<'a> {
    /// Creates a partition entry with an explicit type GUID and slot attribute byte (offset 54).
    pub const fn new(
        name: &'a str,
        start_lba: u64,
        sectors: u64,
        type_guid: [u8; 16],
        attr54: u8,
    ) -> Self {
        Self {
            name,
            start_lba,
            sectors,
            type_guid,
            unique_guid: None,
            attr_flags: attr_flags_from_byte54(attr54),
        }
    }

    /// Creates a partition entry with an explicit unique GUID and full 64-bit attribute flags.
    pub const fn with_attrs(
        name: &'a str,
        start_lba: u64,
        sectors: u64,
        type_guid: [u8; 16],
        unique_guid: [u8; 16],
        attr_flags: u64,
    ) -> Self {
        Self {
            name,
            start_lba,
            sectors,
            type_guid,
            unique_guid: Some(unique_guid),
            attr_flags,
        }
    }
}

/// Encoded primary and backup GPT headers and entry table for a synthetic disk.
pub struct GptTable {
    pub lba_size: usize,
    pub total_lbas: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub entries: Vec<u8>,
    pub primary_header: Vec<u8>,
    pub backup_header: Vec<u8>,
}

impl GptTable {
    /// Returns the number of LBAs occupied by one copy of the partition entry array.
    pub const fn table_lbas(lba_size: usize, entry_count: usize) -> u64 {
        (entry_count * GPT_ENTRY_SIZE).div_ceil(lba_size) as u64
    }

    /// Returns the first usable LBA after the protective MBR, primary header, and entry array.
    pub const fn first_usable(lba_size: usize, entry_count: usize) -> u64 {
        2 + Self::table_lbas(lba_size, entry_count)
    }

    /// Builds primary and backup GPT structures for a disk of total_lbas sectors.
    pub fn build(
        lba_size: usize,
        total_lbas: u64,
        entry_count: usize,
        parts: &[GptPartSpec<'_>],
    ) -> Self {
        assert!(
            lba_size >= GPT_HEADER_SIZE,
            "lba_size too small for GPT header"
        );
        assert!(
            parts.len() <= entry_count,
            "more partitions than GPT entry slots"
        );
        let table_lbas = Self::table_lbas(lba_size, entry_count);
        let first_usable_lba = 2 + table_lbas;
        assert!(
            total_lbas >= first_usable_lba + table_lbas + 2,
            "total_lbas {total_lbas} too small for GPT tables"
        );
        let last_usable_lba = total_lbas - 2 - table_lbas;

        let mut entries = vec![0_u8; entry_count * GPT_ENTRY_SIZE];
        for (idx, part) in parts.iter().enumerate() {
            assert!(part.sectors > 0, "partition {} has zero sectors", part.name);
            let end_lba = part.start_lba + part.sectors - 1;
            assert!(
                part.start_lba >= first_usable_lba && end_lba <= last_usable_lba,
                "partition {} ({}..={}) outside usable range {}..={}",
                part.name,
                part.start_lba,
                end_lba,
                first_usable_lba,
                last_usable_lba
            );
            let unique_guid = part
                .unique_guid
                .unwrap_or([(idx as u8).wrapping_add(0x20); 16]);
            let entry = &mut entries[idx * GPT_ENTRY_SIZE..(idx + 1) * GPT_ENTRY_SIZE];
            entry[0..16].copy_from_slice(&part.type_guid);
            entry[16..32].copy_from_slice(&unique_guid);
            write_u64_le(entry, 32, part.start_lba);
            write_u64_le(entry, 40, end_lba);
            write_u64_le(entry, 48, part.attr_flags);
            entry[56..128].copy_from_slice(&encode_utf16le_name(part.name));
        }

        let entries_crc = crc32_ieee(&entries);
        let encode_header = |my_lba: u64, alt_lba: u64, entries_lba: u64| -> Vec<u8> {
            let mut hdr = vec![0_u8; lba_size];
            hdr[0..8].copy_from_slice(b"EFI PART");
            write_u32_le(&mut hdr, 8, GPT_REVISION_1_0);
            write_u32_le(&mut hdr, 12, GPT_HEADER_SIZE as u32);
            write_u64_le(&mut hdr, 24, my_lba);
            write_u64_le(&mut hdr, 32, alt_lba);
            write_u64_le(&mut hdr, 40, first_usable_lba);
            write_u64_le(&mut hdr, 48, last_usable_lba);
            write_u64_le(&mut hdr, 72, entries_lba);
            write_u32_le(&mut hdr, 80, entry_count as u32);
            write_u32_le(&mut hdr, 84, GPT_ENTRY_SIZE as u32);
            write_u32_le(&mut hdr, 88, entries_crc);
            let hdr_crc = crc32_ieee(&hdr[..GPT_HEADER_SIZE]);
            write_u32_le(&mut hdr, 16, hdr_crc);
            hdr
        };
        let backup_hdr_lba = total_lbas - 1;
        let primary_header = encode_header(1, backup_hdr_lba, 2);
        let backup_header = encode_header(backup_hdr_lba, 1, last_usable_lba + 1);
        Self {
            lba_size,
            total_lbas,
            first_usable_lba,
            last_usable_lba,
            entries,
            primary_header,
            backup_header,
        }
    }

    /// Writes primary and backup GPT headers and entry arrays sparsely into an already-sized file.
    fn write_to_file(&self, file: &File) {
        let lba = self.lba_size as u64;
        pwrite_full(file, &self.primary_header, lba).unwrap();
        pwrite_full(file, &self.entries, 2 * lba).unwrap();
        pwrite_full(file, &self.entries, (self.last_usable_lba + 1) * lba).unwrap();
        pwrite_full(file, &self.backup_header, (self.total_lbas - 1) * lba).unwrap();
    }

    /// Creates a new sparse read-write disk image file and writes the GPT structures into it.
    pub fn write_new_file(&self, path: &Path) -> File {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.set_len(self.total_lbas * self.lba_size as u64)
            .unwrap();
        self.write_to_file(&file);
        file
    }

    /// Allocates a zero-filled disk image containing primary and backup GPT structures.
    pub fn to_disk_bytes(&self) -> Vec<u8> {
        let mut img = vec![0_u8; (self.total_lbas as usize) * self.lba_size];
        img[self.lba_size..2 * self.lba_size].copy_from_slice(&self.primary_header);
        let pri_ent_off = 2 * self.lba_size;
        img[pri_ent_off..pri_ent_off + self.entries.len()].copy_from_slice(&self.entries);
        let bak_ent_off = ((self.last_usable_lba + 1) as usize) * self.lba_size;
        img[bak_ent_off..bak_ent_off + self.entries.len()].copy_from_slice(&self.entries);
        let bak_hdr_off = ((self.total_lbas - 1) as usize) * self.lba_size;
        img[bak_hdr_off..bak_hdr_off + self.lba_size].copy_from_slice(&self.backup_header);
        img
    }

    /// Allocates a zero-filled prefix buffer containing LBA 0, the primary header, and the
    /// primary partition entry array.
    pub fn to_primary_prefix(&self, prefix_bytes: usize) -> Vec<u8> {
        let pri_ent_off = 2 * self.lba_size;
        assert!(
            prefix_bytes >= pri_ent_off + self.entries.len(),
            "prefix_bytes too small for primary GPT"
        );
        let mut prefix = vec![0_u8; prefix_bytes];
        prefix[self.lba_size..2 * self.lba_size].copy_from_slice(&self.primary_header);
        prefix[pri_ent_off..pri_ent_off + self.entries.len()].copy_from_slice(&self.entries);
        prefix
    }
}
