//! On-disk EFI GPT header/entry wire encoding, CRC checks, and disk copy loading.

use std::fs::File;

use qhen_sys::{
    crc32_ieee, pread_full, read_u16_le, read_u32_le, read_u64_le, write_u16_le, write_u32_le,
    write_u64_le,
};

pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
pub const GPT_HEADER_MIN_SIZE: usize = 92;
pub const GPT_ENTRY_MIN_SIZE: usize = 128;
pub const GPT_MAX_ENTRIES: usize = 1024;

pub const GPT_ENTRY_FIRST_LBA_OFF: usize = 32;
pub const GPT_ENTRY_LAST_LBA_OFF: usize = 40;
pub const GPT_ENTRY_ATTR_BASE_OFF: usize = 48;
pub const GPT_ENTRY_ATTR54_OFF: usize = 0x36;
pub const GPT_ENTRY_NAME_OFF: usize = 56;
pub const GPT_ENTRY_NAME_UNITS: usize = 36;

#[derive(Clone, Debug)]
pub(crate) struct GptHeader {
    pub header_size: usize,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub partition_entry_lba: u64,
    pub num_partition_entries: usize,
    pub sizeof_partition_entry: usize,
    pub partition_entry_array_crc32: u32,
}

impl GptHeader {
    pub fn parse(hdr_blk: &[u8], lba_size: usize) -> Option<Self> {
        if hdr_blk.len() < GPT_HEADER_MIN_SIZE || &hdr_blk[..8] != GPT_SIGNATURE {
            return None;
        }
        let header_size = read_u32_le(hdr_blk, 12) as usize;
        if !(GPT_HEADER_MIN_SIZE..=lba_size).contains(&header_size) {
            return None;
        }

        let expected_crc = read_u32_le(hdr_blk, 16);
        let mut crc_buf = hdr_blk[..header_size].to_vec();
        crc_buf[16..20].fill(0);
        if crc32_ieee(&crc_buf) != expected_crc {
            return None;
        }

        let num_partition_entries = read_u32_le(hdr_blk, 80) as usize;
        let sizeof_partition_entry = read_u32_le(hdr_blk, 84) as usize;
        if !(GPT_ENTRY_MIN_SIZE..=1024).contains(&sizeof_partition_entry)
            || !sizeof_partition_entry.is_power_of_two()
            || num_partition_entries == 0
            || num_partition_entries > GPT_MAX_ENTRIES
        {
            return None;
        }

        Some(Self {
            header_size,
            my_lba: read_u64_le(hdr_blk, 24),
            alternate_lba: read_u64_le(hdr_blk, 32),
            first_usable_lba: read_u64_le(hdr_blk, 40),
            last_usable_lba: read_u64_le(hdr_blk, 48),
            partition_entry_lba: read_u64_le(hdr_blk, 72),
            num_partition_entries,
            sizeof_partition_entry,
            partition_entry_array_crc32: read_u32_le(hdr_blk, 88),
        })
    }

    pub fn update_crcs(&mut self, hdr_blk: &mut [u8], entries_crc: u32) {
        self.partition_entry_array_crc32 = entries_crc;
        write_u32_le(hdr_blk, 88, entries_crc);
        write_u32_le(hdr_blk, 16, 0);
        let hdr_crc = crc32_ieee(&hdr_blk[..self.header_size]);
        write_u32_le(hdr_blk, 16, hdr_crc);
    }

    pub fn entries_byte_len(&self) -> Option<usize> {
        self.num_partition_entries
            .checked_mul(self.sizeof_partition_entry)
    }
}

pub(crate) struct GptCopy {
    pub hdr_blk: Vec<u8>,
    pub hdr: Option<GptHeader>,
    pub entries: Vec<u8>,
    pub entries_valid: bool,
}

pub(crate) fn build_peer_header(
    src_hdr_blk: &[u8],
    src_hdr: &GptHeader,
    my_lba: u64,
    alt_lba: u64,
    part_lba: u64,
    lba_size: usize,
) -> Option<(GptHeader, Vec<u8>)> {
    let mut dst_blk = src_hdr_blk.to_vec();
    write_u64_le(&mut dst_blk, 24, my_lba);
    write_u64_le(&mut dst_blk, 32, alt_lba);
    write_u64_le(&mut dst_blk, 72, part_lba);
    write_u32_le(&mut dst_blk, 16, 0);
    let hdr_crc = crc32_ieee(&dst_blk[..src_hdr.header_size]);
    write_u32_le(&mut dst_blk, 16, hdr_crc);
    let parsed = GptHeader::parse(&dst_blk, lba_size)?;
    Some((parsed, dst_blk))
}

pub(crate) fn load_gpt_copy(
    file: &File,
    lba_size: usize,
    total_sectors: u64,
    hdr_lba: u64,
    expect_primary: bool,
) -> GptCopy {
    let mut copy = GptCopy {
        hdr_blk: vec![0_u8; lba_size],
        hdr: None,
        entries: Vec::new(),
        entries_valid: false,
    };
    if hdr_lba >= total_sectors {
        return copy;
    }
    let Some(hdr_off) = hdr_lba.checked_mul(lba_size as u64) else {
        return copy;
    };
    if pread_full(file, &mut copy.hdr_blk, hdr_off).is_err() {
        return copy;
    }
    let Some(hdr) = GptHeader::parse(&copy.hdr_blk, lba_size) else {
        return copy;
    };
    if hdr.my_lba != hdr_lba
        || hdr.last_usable_lba <= hdr.first_usable_lba
        || hdr.last_usable_lba >= total_sectors
    {
        return copy;
    }

    let Some(entries_bytes) = hdr.entries_byte_len() else {
        return copy;
    };
    let table_secs = entries_bytes.div_ceil(lba_size) as u64;
    let geometry_ok = if expect_primary {
        hdr.my_lba == 1
            && hdr.first_usable_lba >= 2 + table_secs
            && hdr.partition_entry_lba >= 2
            && hdr
                .partition_entry_lba
                .checked_add(table_secs)
                .is_some_and(|end| end <= hdr.first_usable_lba)
            && hdr.alternate_lba > hdr.last_usable_lba
            && hdr.alternate_lba < total_sectors
    } else {
        hdr.alternate_lba == 1
            && hdr.first_usable_lba >= 2 + table_secs
            && hdr.my_lba > hdr.last_usable_lba
            && hdr.partition_entry_lba > hdr.last_usable_lba
            && hdr
                .partition_entry_lba
                .checked_add(table_secs)
                .is_some_and(|end| end <= hdr.my_lba)
    };
    if !geometry_ok {
        return copy;
    }

    copy.hdr = Some(hdr.clone());
    let Some(entries_off) = hdr.partition_entry_lba.checked_mul(lba_size as u64) else {
        return copy;
    };
    let mut entries = vec![0_u8; entries_bytes];
    if pread_full(file, &mut entries, entries_off).is_err() {
        return copy;
    }
    copy.entries_valid = crc32_ieee(&entries) == hdr.partition_entry_array_crc32;
    copy.entries = entries;
    copy
}

pub(crate) fn decode_utf16_entry_name(entry: &[u8]) -> String {
    let mut name = String::new();
    for idx in 0..GPT_ENTRY_NAME_UNITS {
        let unit = read_u16_le(entry, GPT_ENTRY_NAME_OFF + idx * 2);
        if unit == 0 {
            break;
        }
        name.push(if unit < 0x80 {
            (unit as u8) as char
        } else {
            '?'
        });
    }
    name
}

pub(crate) fn encode_utf16_entry_name(entry: &mut [u8], name: &str) {
    let field = &mut entry[GPT_ENTRY_NAME_OFF..GPT_ENTRY_NAME_OFF + GPT_ENTRY_NAME_UNITS * 2];
    field.fill(0);
    for (idx, &byte) in name
        .as_bytes()
        .iter()
        .take(GPT_ENTRY_NAME_UNITS)
        .enumerate()
    {
        write_u16_le(field, idx * 2, u16::from(byte));
    }
}

pub(crate) fn swap_entry_guid_and_attrs(
    entries: &mut [u8],
    stride: usize,
    idx_a: usize,
    idx_b: usize,
) {
    if idx_a == idx_b {
        return;
    }
    let (lo, hi) = if idx_a < idx_b {
        (idx_a * stride, idx_b * stride)
    } else {
        (idx_b * stride, idx_a * stride)
    };
    let (head, tail) = entries.split_at_mut(hi);
    let slot_lo = &mut head[lo..lo + GPT_ENTRY_MIN_SIZE];
    let slot_hi = &mut tail[..GPT_ENTRY_MIN_SIZE];
    slot_lo[..16].swap_with_slice(&mut slot_hi[..16]);
    slot_lo[GPT_ENTRY_ATTR_BASE_OFF..GPT_ENTRY_ATTR_BASE_OFF + 8]
        .swap_with_slice(&mut slot_hi[GPT_ENTRY_ATTR_BASE_OFF..GPT_ENTRY_ATTR_BASE_OFF + 8]);
}
