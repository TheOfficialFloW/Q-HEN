use std::fs::File;

use qhen_lp::*;
use qhen_sys::{BootSlot, pwrite_full};
use qhen_testutil::lp::{build_lp_geometry_blob, lp_cstr36};
use tempfile::TempDir;

#[test]
fn geometry_and_metadata_roundtrip_and_extent_io() {
    let dir = TempDir::new().unwrap();
    let img_path = dir.path().join("super.img");
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&img_path)
        .unwrap();
    file.set_len(1024 * 1024).unwrap();

    let geom_blob = build_lp_geometry_blob(65536, 2);
    // Write only backup geometry to exercise primary->backup fallback.
    pwrite_full(
        &file,
        &geom_blob,
        LP_PARTITION_RESERVED_BYTES + LP_METADATA_GEOMETRY_SIZE as u64,
    )
    .unwrap();
    let geom = lp_read_geometry_at(&file, 0).unwrap();
    assert_eq!(geom.metadata_max_size, 65536);

    let part_name = lp_cstr36("system_a");
    let grp_name = lp_cstr36("qti_dynamic_partitions_a");
    let dev_name = lp_cstr36("super");

    let meta = ParsedLpMetadata {
        hdr: LpMetadataHeader {
            major_version: LP_METADATA_MAJOR_VERSION,
            minor_version: 2,
            header_size: 256,
            flags: 1,
            reserved: [0_u8; 124],
        },
        partitions: vec![LpMetadataPartition {
            name: part_name,
            attributes: LP_PARTITION_ATTR_READONLY,
            first_extent_index: 0,
            num_extents: 2,
            group_index: 0,
        }],
        extents: vec![
            LpMetadataExtent {
                num_sectors: 4,
                target_type: LP_TARGET_TYPE_LINEAR,
                target_data: 512,
                target_source: 0,
            },
            LpMetadataExtent {
                num_sectors: 4,
                target_type: LP_TARGET_TYPE_LINEAR,
                target_data: 520,
                target_source: 0,
            },
        ],
        groups: vec![LpMetadataPartitionGroup {
            name: grp_name,
            flags: 0,
            // 6 GiB minus 4 MiB, matching stock qti_dynamic_partitions group sizing.
            maximum_size: 6 * 1024 * 1024 * 1024 - 4 * 1024 * 1024,
        }],
        block_devices: vec![LpMetadataBlockDevice {
            first_logical_sector: 256,
            alignment: 1024 * 1024,
            alignment_offset: 0,
            size: 1024 * 1024,
            partition_name: dev_name,
            flags: 0,
        }],
    };

    let serialized = lp_serialize_metadata(&meta, geom.metadata_max_size as usize).unwrap();
    pwrite_full(&file, &serialized, geom.backup_meta_offset(BootSlot::SlotA)).unwrap();

    let parsed = lp_parse_slot_metadata_at(&file, 0, &geom, BootSlot::SlotA).unwrap();
    assert_eq!(parsed, meta);

    let (_, part) = lp_find_partition(&parsed, "system_a").unwrap();
    assert_eq!(lp_partition_size_bytes(&parsed, part), 8 * LP_SECTOR_SIZE);

    let alloc = lp_partition_disk_alloc(&parsed, "system_a", 10).unwrap();
    assert_eq!(alloc.extents[0].target_data, 522);
    assert_eq!(alloc.total_sectors, 8);

    // Verify extent write/read spanning the two non-contiguous extents.
    let raw_alloc = lp_partition_disk_alloc(&parsed, "system_a", 0).unwrap();
    let payload: Vec<u8> = (0..(4 * 512 + 256)).map(|i| (i % 251) as u8).collect();
    lp_alloc_pwrite_full(&file, &raw_alloc, &payload, 512).unwrap();
    let mut readback = vec![0_u8; payload.len()];
    lp_alloc_pread_full(&file, &raw_alloc, &mut readback, 512).unwrap();
    assert_eq!(readback, payload);
}
