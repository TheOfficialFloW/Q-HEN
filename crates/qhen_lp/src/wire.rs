//! On-disk liblp geometry, header, and descriptor wire serialization.

use std::fs::File;

use qhen_sys::{
    BootSlot, pread_full, read_u16_le, read_u32_le, read_u64_le, sha256_bytes, write_u32_le,
    write_u64_le,
};

use crate::error::{LpError, LpResult};
use crate::{
    LP_BLOCK_DEVICE_WIRE_SIZE, LP_EXTENT_WIRE_SIZE, LP_GEOMETRY_STRUCT_SIZE, LP_GROUP_WIRE_SIZE,
    LP_HEADER_V10_0_SIZE, LP_HEADER_V10_2_SIZE, LP_METADATA_GEOMETRY_MAGIC,
    LP_METADATA_GEOMETRY_SIZE, LP_METADATA_HEADER_MAGIC, LP_METADATA_MAJOR_VERSION,
    LP_METADATA_MINOR_MAX, LP_PARTITION_RESERVED_BYTES, LP_PARTITION_WIRE_SIZE, LP_SECTOR_SIZE,
    LP_TARGET_TYPE_LINEAR, MAX_LP_BLOCK_DEVICES, MAX_LP_EXTENTS, MAX_LP_GROUPS, MAX_LP_PARTITIONS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpMetadataGeometry {
    pub magic: u32,
    pub struct_size: u32,
    pub checksum: [u8; 32],
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
    pub logical_block_size: u32,
}

impl LpMetadataGeometry {
    pub fn primary_meta_offset_for_index(&self, slot_idx: u32) -> u64 {
        LP_PARTITION_RESERVED_BYTES
            + 2 * (LP_METADATA_GEOMETRY_SIZE as u64)
            + u64::from(self.metadata_max_size) * u64::from(slot_idx)
    }

    pub fn backup_meta_offset_for_index(&self, slot_idx: u32) -> u64 {
        LP_PARTITION_RESERVED_BYTES
            + 2 * (LP_METADATA_GEOMETRY_SIZE as u64)
            + u64::from(self.metadata_max_size) * u64::from(self.metadata_slot_count)
            + u64::from(self.metadata_max_size) * u64::from(slot_idx)
    }

    pub fn primary_meta_offset(&self, slot: BootSlot) -> u64 {
        self.primary_meta_offset_for_index(slot.index() as u32)
    }

    pub fn backup_meta_offset(&self, slot: BootSlot) -> u64 {
        self.backup_meta_offset_for_index(slot.index() as u32)
    }

    pub fn parse_blob(blob: &[u8; LP_METADATA_GEOMETRY_SIZE]) -> LpResult<Self> {
        let magic = read_u32_le(blob, 0);
        let struct_size = read_u32_le(blob, 4);
        if magic != LP_METADATA_GEOMETRY_MAGIC || (struct_size as usize) != LP_GEOMETRY_STRUCT_SIZE
        {
            return Err(LpError::InvalidMetadata);
        }

        let mut check_buf = [0_u8; LP_GEOMETRY_STRUCT_SIZE];
        check_buf.copy_from_slice(&blob[..LP_GEOMETRY_STRUCT_SIZE]);
        let expected_sha: [u8; 32] = check_buf[8..40].try_into().unwrap();
        check_buf[8..40].fill(0);
        if sha256_bytes(&check_buf) != expected_sha {
            return Err(LpError::ChecksumMismatch);
        }

        let metadata_max_size = read_u32_le(blob, 40);
        let metadata_slot_count = read_u32_le(blob, 44);
        let logical_block_size = read_u32_le(blob, 48);
        if metadata_slot_count < 2 || !u64::from(metadata_max_size).is_multiple_of(LP_SECTOR_SIZE) {
            return Err(LpError::InvalidMetadata);
        }

        Ok(Self {
            magic,
            struct_size,
            checksum: expected_sha,
            metadata_max_size,
            metadata_slot_count,
            logical_block_size,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpTableDescriptor {
    pub offset: u32,
    pub num_entries: u32,
    pub entry_size: u32,
}

impl LpTableDescriptor {
    fn read_from(blob: &[u8], off: usize) -> Self {
        Self {
            offset: read_u32_le(blob, off),
            num_entries: read_u32_le(blob, off + 4),
            entry_size: read_u32_le(blob, off + 8),
        }
    }

    fn write_to(&self, blob: &mut [u8], off: usize) {
        write_u32_le(blob, off, self.offset);
        write_u32_le(blob, off + 4, self.num_entries);
        write_u32_le(blob, off + 8, self.entry_size);
    }

    fn check_bounds(
        &self,
        expected_size: usize,
        max_entries: usize,
        tables_len: usize,
    ) -> LpResult<()> {
        let count = self.num_entries as usize;
        let entry_size = self.entry_size as usize;
        let offset = self.offset as usize;
        if entry_size != expected_size || count > max_entries {
            return Err(LpError::InvalidMetadata);
        }
        let end = count
            .checked_mul(entry_size)
            .and_then(|bytes| offset.checked_add(bytes))
            .ok_or(LpError::InvalidMetadata)?;
        if end > tables_len {
            return Err(LpError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpMetadataHeader {
    pub major_version: u16,
    pub minor_version: u16,
    pub header_size: u32,
    pub flags: u32,
    pub reserved: [u8; 124],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpMetadataPartition {
    pub name: [u8; 36],
    pub attributes: u32,
    pub first_extent_index: u32,
    pub num_extents: u32,
    pub group_index: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LpMetadataExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
    pub target_source: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpMetadataPartitionGroup {
    pub name: [u8; 36],
    pub flags: u32,
    pub maximum_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LpMetadataBlockDevice {
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub size: u64,
    pub partition_name: [u8; 36],
    pub flags: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLpMetadata {
    pub hdr: LpMetadataHeader,
    pub partitions: Vec<LpMetadataPartition>,
    pub extents: Vec<LpMetadataExtent>,
    pub groups: Vec<LpMetadataPartitionGroup>,
    pub block_devices: Vec<LpMetadataBlockDevice>,
}

pub fn lp_read_geometry_at(disk_fd: &File, base_off: u64) -> LpResult<LpMetadataGeometry> {
    let mut raw = [0_u8; LP_METADATA_GEOMETRY_SIZE];
    let pri_off = base_off
        .checked_add(LP_PARTITION_RESERVED_BYTES)
        .ok_or(LpError::Overflow)?;
    pread_full(disk_fd, &mut raw, pri_off)?;
    if let Ok(geom) = LpMetadataGeometry::parse_blob(&raw) {
        return Ok(geom);
    }
    let bak_off = pri_off
        .checked_add(LP_METADATA_GEOMETRY_SIZE as u64)
        .ok_or(LpError::Overflow)?;
    pread_full(disk_fd, &mut raw, bak_off)?;
    LpMetadataGeometry::parse_blob(&raw)
}

fn parse_table<T>(
    tables: &[u8],
    desc: &LpTableDescriptor,
    stride: usize,
    mut decode: impl FnMut(&[u8]) -> LpResult<T>,
) -> LpResult<Vec<T>> {
    let base = desc.offset as usize;
    let count = desc.num_entries as usize;
    let mut out = Vec::with_capacity(count);
    for chunk in tables[base..base + count * stride].chunks_exact(stride) {
        out.push(decode(chunk)?);
    }
    Ok(out)
}

pub fn lp_parse_metadata_at(
    super_fd: &File,
    geom: &LpMetadataGeometry,
    offset: u64,
) -> LpResult<ParsedLpMetadata> {
    let max_size = geom.metadata_max_size as usize;
    if !(LP_HEADER_V10_0_SIZE..=256 * 1024).contains(&max_size) {
        return Err(LpError::InvalidMetadata);
    }
    let mut raw = vec![0_u8; max_size];
    pread_full(super_fd, &mut raw, offset)?;

    let magic = read_u32_le(&raw, 0);
    let major_version = read_u16_le(&raw, 4);
    let minor_version = read_u16_le(&raw, 6);
    let header_size = read_u32_le(&raw, 8) as usize;
    if magic != LP_METADATA_HEADER_MAGIC
        || major_version != LP_METADATA_MAJOR_VERSION
        || minor_version > LP_METADATA_MINOR_MAX
        || !(LP_HEADER_V10_0_SIZE..=LP_HEADER_V10_2_SIZE).contains(&header_size)
        || header_size > max_size
    {
        return Err(LpError::InvalidMetadata);
    }

    let mut header_check = raw[..header_size].to_vec();
    header_check[12..44].fill(0);
    if sha256_bytes(&header_check) != raw[12..44] {
        return Err(LpError::ChecksumMismatch);
    }

    let tables_size = read_u32_le(&raw, 44) as usize;
    if header_size
        .checked_add(tables_size)
        .is_none_or(|end| end > max_size)
    {
        return Err(LpError::InvalidMetadata);
    }
    let tables = &raw[header_size..header_size + tables_size];
    if sha256_bytes(tables) != raw[48..80] {
        return Err(LpError::ChecksumMismatch);
    }

    let part_desc = LpTableDescriptor::read_from(&raw, 80);
    let ext_desc = LpTableDescriptor::read_from(&raw, 92);
    let grp_desc = LpTableDescriptor::read_from(&raw, 104);
    let dev_desc = LpTableDescriptor::read_from(&raw, 116);

    part_desc.check_bounds(LP_PARTITION_WIRE_SIZE, MAX_LP_PARTITIONS, tables_size)?;
    ext_desc.check_bounds(LP_EXTENT_WIRE_SIZE, MAX_LP_EXTENTS, tables_size)?;
    grp_desc.check_bounds(LP_GROUP_WIRE_SIZE, MAX_LP_GROUPS, tables_size)?;
    dev_desc.check_bounds(LP_BLOCK_DEVICE_WIRE_SIZE, MAX_LP_BLOCK_DEVICES, tables_size)?;
    if dev_desc.num_entries == 0 {
        return Err(LpError::InvalidMetadata);
    }

    let mut flags = 0_u32;
    let mut reserved = [0_u8; 124];
    if header_size >= LP_HEADER_V10_2_SIZE {
        flags = read_u32_le(&raw, 128);
        reserved.copy_from_slice(&raw[132..256]);
    }

    let partitions = parse_table(tables, &part_desc, LP_PARTITION_WIRE_SIZE, |entry| {
        let first_extent_index = read_u32_le(entry, 40);
        let num_extents = read_u32_le(entry, 44);
        let group_index = read_u32_le(entry, 48);
        let ext_end = (first_extent_index as usize)
            .checked_add(num_extents as usize)
            .ok_or(LpError::InvalidMetadata)?;
        if ext_end > ext_desc.num_entries as usize || group_index >= grp_desc.num_entries {
            return Err(LpError::InvalidMetadata);
        }
        Ok(LpMetadataPartition {
            name: entry[..36].try_into().unwrap(),
            attributes: read_u32_le(entry, 36),
            first_extent_index,
            num_extents,
            group_index,
        })
    })?;

    let extents = parse_table(tables, &ext_desc, LP_EXTENT_WIRE_SIZE, |entry| {
        let target_type = read_u32_le(entry, 8);
        let target_source = read_u32_le(entry, 20);
        if target_type == LP_TARGET_TYPE_LINEAR && target_source >= dev_desc.num_entries {
            return Err(LpError::InvalidMetadata);
        }
        Ok(LpMetadataExtent {
            num_sectors: read_u64_le(entry, 0),
            target_type,
            target_data: read_u64_le(entry, 12),
            target_source,
        })
    })?;

    let groups = parse_table(tables, &grp_desc, LP_GROUP_WIRE_SIZE, |entry| {
        Ok(LpMetadataPartitionGroup {
            name: entry[..36].try_into().unwrap(),
            flags: read_u32_le(entry, 36),
            maximum_size: read_u64_le(entry, 40),
        })
    })?;

    let block_devices = parse_table(tables, &dev_desc, LP_BLOCK_DEVICE_WIRE_SIZE, |entry| {
        Ok(LpMetadataBlockDevice {
            first_logical_sector: read_u64_le(entry, 0),
            alignment: read_u32_le(entry, 8),
            alignment_offset: read_u32_le(entry, 12),
            size: read_u64_le(entry, 16),
            partition_name: entry[24..60].try_into().unwrap(),
            flags: read_u32_le(entry, 60),
        })
    })?;

    Ok(ParsedLpMetadata {
        hdr: LpMetadataHeader {
            major_version,
            minor_version,
            header_size: header_size as u32,
            flags,
            reserved,
        },
        partitions,
        extents,
        groups,
        block_devices,
    })
}

fn write_table<T>(
    tables: &mut [u8],
    cursor: &mut usize,
    items: &[T],
    stride: usize,
    mut encode: impl FnMut(&T, &mut [u8]),
) -> LpTableDescriptor {
    let offset = *cursor as u32;
    for item in items {
        encode(item, &mut tables[*cursor..*cursor + stride]);
        *cursor += stride;
    }
    LpTableDescriptor {
        offset,
        num_entries: items.len() as u32,
        entry_size: stride as u32,
    }
}

pub fn lp_serialize_metadata(meta: &ParsedLpMetadata, max_size: usize) -> LpResult<Vec<u8>> {
    let header_size = meta.hdr.header_size as usize;
    if !(LP_HEADER_V10_0_SIZE..=LP_HEADER_V10_2_SIZE).contains(&header_size) {
        return Err(LpError::InvalidMetadata);
    }

    let tables_size = meta.partitions.len() * LP_PARTITION_WIRE_SIZE
        + meta.extents.len() * LP_EXTENT_WIRE_SIZE
        + meta.groups.len() * LP_GROUP_WIRE_SIZE
        + meta.block_devices.len() * LP_BLOCK_DEVICE_WIRE_SIZE;
    let total_used = header_size + tables_size;
    if total_used > max_size {
        return Err(LpError::OutOfSpace);
    }

    let mut out = vec![0_u8; total_used];
    let (hdr_slice, tables) = out.split_at_mut(header_size);
    let mut cursor = 0_usize;

    let part_desc = write_table(
        tables,
        &mut cursor,
        &meta.partitions,
        LP_PARTITION_WIRE_SIZE,
        |part, entry| {
            entry[..36].copy_from_slice(&part.name);
            write_u32_le(entry, 36, part.attributes);
            write_u32_le(entry, 40, part.first_extent_index);
            write_u32_le(entry, 44, part.num_extents);
            write_u32_le(entry, 48, part.group_index);
        },
    );
    let ext_desc = write_table(
        tables,
        &mut cursor,
        &meta.extents,
        LP_EXTENT_WIRE_SIZE,
        |ext, entry| {
            write_u64_le(entry, 0, ext.num_sectors);
            write_u32_le(entry, 8, ext.target_type);
            write_u64_le(entry, 12, ext.target_data);
            write_u32_le(entry, 20, ext.target_source);
        },
    );
    let grp_desc = write_table(
        tables,
        &mut cursor,
        &meta.groups,
        LP_GROUP_WIRE_SIZE,
        |grp, entry| {
            entry[..36].copy_from_slice(&grp.name);
            write_u32_le(entry, 36, grp.flags);
            write_u64_le(entry, 40, grp.maximum_size);
        },
    );
    let dev_desc = write_table(
        tables,
        &mut cursor,
        &meta.block_devices,
        LP_BLOCK_DEVICE_WIRE_SIZE,
        |dev, entry| {
            write_u64_le(entry, 0, dev.first_logical_sector);
            write_u32_le(entry, 8, dev.alignment);
            write_u32_le(entry, 12, dev.alignment_offset);
            write_u64_le(entry, 16, dev.size);
            entry[24..60].copy_from_slice(&dev.partition_name);
            write_u32_le(entry, 60, dev.flags);
        },
    );

    let tables_sha = sha256_bytes(tables);
    write_u32_le(hdr_slice, 0, LP_METADATA_HEADER_MAGIC);
    hdr_slice[4..6].copy_from_slice(&meta.hdr.major_version.to_le_bytes());
    hdr_slice[6..8].copy_from_slice(&meta.hdr.minor_version.to_le_bytes());
    write_u32_le(hdr_slice, 8, meta.hdr.header_size);
    write_u32_le(hdr_slice, 44, tables_size as u32);
    hdr_slice[48..80].copy_from_slice(&tables_sha);

    part_desc.write_to(hdr_slice, 80);
    ext_desc.write_to(hdr_slice, 92);
    grp_desc.write_to(hdr_slice, 104);
    dev_desc.write_to(hdr_slice, 116);

    if header_size >= LP_HEADER_V10_2_SIZE {
        write_u32_le(hdr_slice, 128, meta.hdr.flags);
        hdr_slice[132..256].copy_from_slice(&meta.hdr.reserved);
    }

    hdr_slice[12..44].fill(0);
    let hdr_sha = sha256_bytes(hdr_slice);
    hdr_slice[12..44].copy_from_slice(&hdr_sha);
    Ok(out)
}

pub fn lp_parse_slot_metadata_at(
    disk_fd: &File,
    base_off: u64,
    geom: &LpMetadataGeometry,
    slot: BootSlot,
) -> LpResult<ParsedLpMetadata> {
    let pri_off = base_off
        .checked_add(geom.primary_meta_offset(slot))
        .ok_or(LpError::Overflow)?;
    if let Ok(meta) = lp_parse_metadata_at(disk_fd, geom, pri_off) {
        return Ok(meta);
    }
    let bak_off = base_off
        .checked_add(geom.backup_meta_offset(slot))
        .ok_or(LpError::Overflow)?;
    lp_parse_metadata_at(disk_fd, geom, bak_off)
}
