//! Synthetic Android LP (dynamic partition) geometry and metadata builders for tests.

use std::fs::File;

use qhen_lp::{
    LP_BLOCK_BYTES, LP_METADATA_GEOMETRY_MAGIC, LP_METADATA_GEOMETRY_SIZE,
    LP_METADATA_MAJOR_VERSION, LP_PARTITION_ATTR_READONLY, LP_PARTITION_RESERVED_BYTES,
    LP_TARGET_TYPE_LINEAR, LpMetadataBlockDevice, LpMetadataExtent, LpMetadataGeometry,
    LpMetadataHeader, LpMetadataPartition, LpMetadataPartitionGroup, ParsedLpMetadata,
    lp_serialize_metadata,
};
use qhen_sys::{BootSlot, pwrite_full, sha256_bytes, write_cstr36, write_u32_le};

// Fixed on-disk size of LpMetadataGeometry (magic, struct_size, 32-byte checksum, and 3 u32s).
const LP_GEOMETRY_STRUCT_SIZE: u32 = 52;
const LP_HEADER_SIZE_V10_0: u32 = 128;
const LP_HEADER_SIZE_V10_2: u32 = 256;

/// Encodes a name into a NUL-padded 36-byte LP metadata string field.
pub fn lp_cstr36(name: &str) -> [u8; 36] {
    let mut raw = [0_u8; 36];
    write_cstr36(&mut raw, name);
    raw
}

/// Builds a 4 KiB LP metadata geometry block with a valid SHA-256 checksum.
pub fn build_lp_geometry_blob(
    metadata_max_size: u32,
    metadata_slot_count: u32,
) -> [u8; LP_METADATA_GEOMETRY_SIZE] {
    let mut blob = [0_u8; LP_METADATA_GEOMETRY_SIZE];
    write_u32_le(&mut blob, 0, LP_METADATA_GEOMETRY_MAGIC);
    write_u32_le(&mut blob, 4, LP_GEOMETRY_STRUCT_SIZE);
    write_u32_le(&mut blob, 40, metadata_max_size);
    write_u32_le(&mut blob, 44, metadata_slot_count);
    write_u32_le(&mut blob, 48, LP_BLOCK_BYTES as u32);
    let checksum = sha256_bytes(&blob[..LP_GEOMETRY_STRUCT_SIZE as usize]);
    blob[8..40].copy_from_slice(&checksum);
    blob
}

/// Writes primary and backup LP geometry blocks at super_off and returns the matching geometry
/// descriptor without requiring file to be opened for reading.
pub fn write_lp_geometry(
    file: &File,
    super_off: u64,
    metadata_max_size: u32,
    metadata_slot_count: u32,
) -> LpMetadataGeometry {
    let blob = build_lp_geometry_blob(metadata_max_size, metadata_slot_count);
    let pri_off = super_off + LP_PARTITION_RESERVED_BYTES;
    let bak_off = pri_off + LP_METADATA_GEOMETRY_SIZE as u64;
    pwrite_full(file, &blob, pri_off).unwrap();
    pwrite_full(file, &blob, bak_off).unwrap();
    let mut checksum = [0_u8; 32];
    checksum.copy_from_slice(&blob[8..40]);
    LpMetadataGeometry {
        magic: LP_METADATA_GEOMETRY_MAGIC,
        struct_size: LP_GEOMETRY_STRUCT_SIZE,
        checksum,
        metadata_max_size,
        metadata_slot_count,
        logical_block_size: LP_BLOCK_BYTES as u32,
    }
}

/// Serializes meta, zero-pads it to geom.metadata_max_size, and writes both primary and backup
/// copies for slot inside the super partition starting at super_off.
pub fn write_lp_slot_metadata(
    file: &File,
    super_off: u64,
    geom: &LpMetadataGeometry,
    slot: BootSlot,
    meta: &ParsedLpMetadata,
) {
    let max_meta = geom.metadata_max_size as usize;
    let serialized = lp_serialize_metadata(meta, max_meta).unwrap();
    let mut padded = vec![0_u8; max_meta];
    padded[..serialized.len()].copy_from_slice(&serialized);
    pwrite_full(file, &padded, super_off + geom.primary_meta_offset(slot)).unwrap();
    pwrite_full(file, &padded, super_off + geom.backup_meta_offset(slot)).unwrap();
}

/// Layout parameters for a synthetic A/B LP super metadata table.
#[derive(Clone, Copy, Debug)]
pub struct LpAbSpec {
    pub super_bytes: u64,
    pub first_logical_sector: u64,
    pub alignment: u32,
    pub alignment_offset: u32,
    pub minor_version: u16,
    pub flags: u32,
    pub group_max_bytes: u64,
    pub include_empty_slot_b: bool,
}

impl LpAbSpec {
    /// Returns a v10.2 spec with 1 MiB alignment, first logical sector 2048, and group_max_bytes
    /// equal to super_bytes.
    pub const fn new(super_bytes: u64) -> Self {
        Self {
            super_bytes,
            first_logical_sector: 2048,
            alignment: 1024 * 1024,
            alignment_offset: 0,
            minor_version: 2,
            flags: 0,
            group_max_bytes: super_bytes,
            include_empty_slot_b: true,
        }
    }
}

/// Builds ParsedLpMetadata with default, qti_dynamic_partitions_a, and qti_dynamic_partitions_b
/// groups and linear extents for each (base_name, &[(start_sector, num_sectors)]) slot-A entry.
pub fn build_lp_ab_metadata(
    spec: &LpAbSpec,
    slot_a_parts: &[(&str, &[(u64, u64)])],
) -> ParsedLpMetadata {
    let header_size = if spec.minor_version == 0 {
        LP_HEADER_SIZE_V10_0
    } else {
        LP_HEADER_SIZE_V10_2
    };
    let mut partitions = Vec::new();
    let mut extents = Vec::new();

    for &(base_name, ranges) in slot_a_parts {
        let first_extent_index = extents.len() as u32;
        for &(start_sector, num_sectors) in ranges {
            extents.push(LpMetadataExtent {
                num_sectors,
                target_type: LP_TARGET_TYPE_LINEAR,
                target_data: start_sector,
                target_source: 0,
            });
        }
        partitions.push(LpMetadataPartition {
            name: lp_cstr36(&format!("{base_name}_a")),
            attributes: LP_PARTITION_ATTR_READONLY,
            first_extent_index,
            num_extents: ranges.len() as u32,
            group_index: 1,
        });
        if spec.include_empty_slot_b {
            partitions.push(LpMetadataPartition {
                name: lp_cstr36(&format!("{base_name}_b")),
                attributes: LP_PARTITION_ATTR_READONLY,
                first_extent_index: 0,
                num_extents: 0,
                group_index: 2,
            });
        }
    }

    ParsedLpMetadata {
        hdr: LpMetadataHeader {
            major_version: LP_METADATA_MAJOR_VERSION,
            minor_version: spec.minor_version,
            header_size,
            flags: spec.flags,
            reserved: [0_u8; 124],
        },
        partitions,
        extents,
        groups: vec![
            LpMetadataPartitionGroup {
                name: lp_cstr36("default"),
                flags: 0,
                maximum_size: 0,
            },
            LpMetadataPartitionGroup {
                name: lp_cstr36("qti_dynamic_partitions_a"),
                flags: 0,
                maximum_size: spec.group_max_bytes,
            },
            LpMetadataPartitionGroup {
                name: lp_cstr36("qti_dynamic_partitions_b"),
                flags: 0,
                maximum_size: spec.group_max_bytes,
            },
        ],
        block_devices: vec![LpMetadataBlockDevice {
            first_logical_sector: spec.first_logical_sector,
            alignment: spec.alignment,
            alignment_offset: spec.alignment_offset,
            size: spec.super_bytes,
            partition_name: lp_cstr36("super"),
            flags: 0,
        }],
    }
}
