//! Android liblp metadata parser, serializer, super-partition extent I/O, and target-slot writer.

pub mod error;
mod extents;
mod super_writer;
mod wire;

pub use error::{LpError, LpResult};
pub use extents::{
    LpExtentAlloc, lp_alloc_pread_full, lp_alloc_pwrite_full, lp_extents_pread_full,
    lp_find_partition, lp_partition_disk_alloc, lp_partition_size_bytes,
};
pub use super_writer::{
    SuperSlotWriter, SuperSourcePart, collect_super_source_parts, fd_range_matches_bytes_cold,
    lp_dirty_cow_bytes, lp_query_free_super_bytes,
};
pub use wire::{
    LpMetadataBlockDevice, LpMetadataExtent, LpMetadataGeometry, LpMetadataHeader,
    LpMetadataPartition, LpMetadataPartitionGroup, LpTableDescriptor, ParsedLpMetadata,
    lp_parse_metadata_at, lp_parse_slot_metadata_at, lp_read_geometry_at, lp_serialize_metadata,
};

pub const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616c_4467;
pub const LP_METADATA_GEOMETRY_SIZE: usize = 4096;
pub const LP_METADATA_HEADER_MAGIC: u32 = 0x414c_5030;
pub const LP_METADATA_MAJOR_VERSION: u16 = 10;
pub const LP_METADATA_MINOR_MAX: u16 = 2;
pub const LP_PARTITION_RESERVED_BYTES: u64 = 4096;
pub const LP_SECTOR_SIZE: u64 = 512;

pub const LP_PARTITION_ATTR_READONLY: u32 = 1 << 0;
pub const LP_PARTITION_ATTR_UPDATED: u32 = 1 << 2;
pub const LP_TARGET_TYPE_LINEAR: u32 = 0;

pub const MAX_LP_PARTITIONS: usize = 64;
pub const MAX_LP_EXTENTS: usize = 4096;
pub const MAX_LP_GROUPS: usize = 16;
pub const MAX_LP_BLOCK_DEVICES: usize = 8;

pub const LP_BLOCK_BYTES: usize = 4096;
pub const SUPER_DEDUP_CHUNK_BYTES: usize = 4 * 1024 * 1024;

pub(crate) const LP_GEOMETRY_STRUCT_SIZE: usize = 52;
pub(crate) const LP_HEADER_V10_0_SIZE: usize = 128;
pub(crate) const LP_HEADER_V10_2_SIZE: usize = 256;
pub(crate) const LP_PARTITION_WIRE_SIZE: usize = 52;
pub(crate) const LP_EXTENT_WIRE_SIZE: usize = 24;
pub(crate) const LP_GROUP_WIRE_SIZE: usize = 48;
pub(crate) const LP_BLOCK_DEVICE_WIRE_SIZE: usize = 64;
