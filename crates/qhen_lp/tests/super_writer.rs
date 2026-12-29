use std::fs::File;

use qhen_lp::{
    LP_BLOCK_BYTES, LP_PARTITION_ATTR_READONLY, LP_PARTITION_ATTR_UPDATED, LP_SECTOR_SIZE,
    LP_TARGET_TYPE_LINEAR, LpExtentAlloc, LpMetadataExtent, ParsedLpMetadata, SuperSlotWriter,
    lp_alloc_pread_full, lp_find_partition, lp_parse_slot_metadata_at, lp_partition_disk_alloc,
    lp_query_free_super_bytes, lp_read_geometry_at,
};
use qhen_sys::{BootSlot, pread_full, pwrite_full};
use qhen_testutil::lp::{
    LpAbSpec, build_lp_ab_metadata, write_lp_geometry, write_lp_slot_metadata,
};

fn build_super_file(
    super_bytes: u64,
    first_logical_sector: u64,
    alignment: u32,
    alignment_offset: u32,
    minor_version: u16,
    slot_a_parts: &[(&str, &[(u64, u64)], u8)],
) -> File {
    let file = tempfile::tempfile().unwrap();
    file.set_len(super_bytes).unwrap();

    let mut part_ranges = Vec::with_capacity(slot_a_parts.len());
    for &(base_name, ranges, fill_byte) in slot_a_parts {
        for &(start_sec, num_sec) in ranges {
            let payload = vec![fill_byte; (num_sec * LP_SECTOR_SIZE) as usize];
            pwrite_full(&file, &payload, start_sec * LP_SECTOR_SIZE).unwrap();
        }
        part_ranges.push((base_name, ranges));
    }

    let meta = build_lp_ab_metadata(
        &LpAbSpec {
            first_logical_sector,
            alignment,
            alignment_offset,
            minor_version,
            ..LpAbSpec::new(super_bytes)
        },
        &part_ranges,
    );
    let geom = write_lp_geometry(&file, 0, 64 * 1024, 2);
    for slot in [BootSlot::SlotA, BootSlot::SlotB] {
        write_lp_slot_metadata(&file, 0, &geom, slot, &meta);
    }
    file
}

fn copy_exclusive(file: &File, super_bytes: u64, names: &[&str]) -> ParsedLpMetadata {
    let mut writer =
        SuperSlotWriter::init_at(file, 0, super_bytes, BootSlot::SlotA, BootSlot::SlotB).unwrap();
    for name in names {
        let part_bytes = writer.clone_active_partition(name).unwrap();
        writer
            .ensure_target_ranges_exclusive(name, &[(0, part_bytes)])
            .unwrap();
    }
    writer.verify_target_disjoint_from_active().unwrap();
    writer.target_meta().clone()
}

#[test]
fn exclusive_copy_aligns_partitions_and_coalesces_multi_extent_sources() {
    let super_bytes = 5 * 1024 * 1024;
    // Interleave system_a around vendor_a so system_a spans two separate active extents.
    let file = build_super_file(
        super_bytes,
        2048,
        1024 * 1024,
        0,
        2,
        &[
            ("odm", &[(2048, 128)], 0x11),
            ("system", &[(2176, 64), (2304, 64)], 0x22),
            ("vendor", &[(2240, 64)], 0x33),
        ],
    );
    let target = copy_exclusive(&file, super_bytes, &["odm", "system", "vendor"]);
    let odm = lp_partition_disk_alloc(&target, "odm_b", 0).unwrap();
    let system = lp_partition_disk_alloc(&target, "system_b", 0).unwrap();
    let vendor = lp_partition_disk_alloc(&target, "vendor_b", 0).unwrap();

    assert_eq!(odm.extents.len(), 1);
    assert_eq!(odm.extents[0].target_data, 4096);
    assert_eq!(system.extents.len(), 1);
    assert_eq!(system.extents[0].target_data, 6144);
    assert_eq!(system.extents[0].num_sectors, 128);
    assert_eq!(vendor.extents.len(), 1);
    assert_eq!(vendor.extents[0].target_data, 8192);

    let (_, odm_part) = lp_find_partition(&target, "odm_b").unwrap();
    assert_eq!(
        odm_part.attributes,
        LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_UPDATED
    );
}

#[test]
fn exclusive_copy_honors_alignment_offset_and_recycles_skipped_prefix() {
    let super_bytes = 4 * 1024 * 1024;
    let offset_bytes = 16 * 1024;
    let file = build_super_file(
        super_bytes,
        2048,
        1024 * 1024,
        offset_bytes,
        2,
        &[("system", &[(2048, 128)], 0x44)],
    );
    let target = copy_exclusive(&file, super_bytes, &["system"]);
    let system = lp_partition_disk_alloc(&target, "system_b", 0).unwrap();
    assert_eq!(system.extents[0].target_data, 4096 + 32);

    // Zero-slack layout: 4 MiB super (usable [2048, 8192), 6144 sectors), active data covers
    // [2048, 5120) leaving [5120, 8192) (3072 sectors). Aligning odm_b to 6144 skips prefix
    // [5120, 6144) (1024 sectors); system_b (2944 sectors) must recycle it after [6272, 8192).
    let tight_bytes = 4 * 1024 * 1024;
    let tight = build_super_file(
        tight_bytes,
        2048,
        1024 * 1024,
        0,
        2,
        &[
            ("odm", &[(2048, 128)], 0x55),
            ("system", &[(2176, 2944)], 0x66),
        ],
    );
    let tight_target = copy_exclusive(&tight, tight_bytes, &["odm", "system"]);
    let tight_odm = lp_partition_disk_alloc(&tight_target, "odm_b", 0).unwrap();
    let tight_sys = lp_partition_disk_alloc(&tight_target, "system_b", 0).unwrap();
    let odm_ranges: Vec<(u64, u64)> = tight_odm
        .extents
        .iter()
        .map(|ext| (ext.target_data, ext.num_sectors))
        .collect();
    let sys_ranges: Vec<(u64, u64)> = tight_sys
        .extents
        .iter()
        .map(|ext| (ext.target_data, ext.num_sectors))
        .collect();
    assert_eq!(odm_ranges, vec![(6144, 128)]);
    assert_eq!(sys_ranges, vec![(6272, 1920), (5120, 1024)]);
    for (start_sec, num_sec) in sys_ranges {
        let mut verify = vec![0_u8; (num_sec * LP_SECTOR_SIZE) as usize];
        pread_full(&tight, &mut verify, start_sec * LP_SECTOR_SIZE).unwrap();
        assert!(verify.iter().all(|&byte| byte == 0x66));
    }

    // Verify v10.0 metadata omits LP_PARTITION_ATTR_UPDATED and a tight 2 MiB super falls back
    // cleanly to 4 KiB-aligned allocation when no aligned tail fits.
    let v10_0 = build_super_file(
        2 * 1024 * 1024,
        2048,
        1024 * 1024,
        0,
        0,
        &[("system", &[(2048, 128)], 0x88)],
    );
    let v10_0_target = copy_exclusive(&v10_0, 2 * 1024 * 1024, &["system"]);
    let (_, sys_part) = lp_find_partition(&v10_0_target, "system_b").unwrap();
    assert_eq!(sys_part.attributes, LP_PARTITION_ATTR_READONLY);
    let sys_alloc = lp_partition_disk_alloc(&v10_0_target, "system_b", 0).unwrap();
    assert_eq!(sys_alloc.extents[0].target_data, 2176);

    // Non-block-multiple alignment and alignment_offset fall back to 4 KiB alignment.
    let invalid_align = build_super_file(
        super_bytes,
        2048,
        6144,
        512,
        2,
        &[("system", &[(2048, 128)], 0x77)],
    );
    let invalid_target = copy_exclusive(&invalid_align, super_bytes, &["system"]);
    let invalid_alloc = lp_partition_disk_alloc(&invalid_target, "system_b", 0).unwrap();
    assert_eq!(invalid_alloc.extents[0].target_data, 2176);
}

fn set_part_extents(meta: &mut ParsedLpMetadata, part_name: &str, ranges: &[(u64, u64)]) {
    let (part_idx, _) = lp_find_partition(meta, part_name).unwrap();
    let first_extent_index = meta.extents.len() as u32;
    for &(start_sec, num_sec) in ranges {
        meta.extents.push(LpMetadataExtent {
            num_sectors: num_sec,
            target_type: LP_TARGET_TYPE_LINEAR,
            target_data: start_sec,
            target_source: 0,
        });
    }
    meta.partitions[part_idx].first_extent_index = first_extent_index;
    meta.partitions[part_idx].num_extents = ranges.len() as u32;
}

fn shift_file(src: &File, base_off: u64, len: u64) -> File {
    let mut data = vec![0_u8; len as usize];
    pread_full(src, &mut data, 0).unwrap();
    let shifted = tempfile::tempfile().unwrap();
    shifted.set_len(base_off + len).unwrap();
    pwrite_full(&shifted, &data, base_off).unwrap();
    shifted
}

fn extent_pairs(alloc: &LpExtentAlloc) -> Vec<(u64, u64)> {
    alloc
        .extents
        .iter()
        .map(|ext| (ext.target_data, ext.num_sectors))
        .collect()
}

#[test]
fn reuse_preserves_extent_order_carves_holes_and_skips_matching_metadata_commit() {
    let super_bytes = 4 * 1024 * 1024;
    let base_off = LP_BLOCK_BYTES as u64;
    let bias = base_off / LP_SECTOR_SIZE;
    let raw = build_super_file(
        super_bytes,
        2048,
        LP_BLOCK_BYTES as u32,
        0,
        2,
        &[
            ("system", &[(2048, 64)], 0x11),
            ("vendor", &[(2112, 64)], 0x22),
        ],
    );
    let file = shift_file(&raw, base_off, super_bytes);
    let geom = lp_read_geometry_at(&file, base_off).unwrap();
    let mut slot_b_meta =
        lp_parse_slot_metadata_at(&file, base_off, &geom, BootSlot::SlotA).unwrap();
    // Deliberately use non-ascending logical order and place extents mid-hole to check carving.
    let vendor_ranges = [(4096_u64, 32_u64), (2176_u64, 32_u64)];
    set_part_extents(&mut slot_b_meta, "vendor_b", &vendor_ranges);
    write_lp_slot_metadata(&file, base_off, &geom, BootSlot::SlotB, &slot_b_meta);
    pwrite_full(
        &file,
        &vec![0xa1; (32 * LP_SECTOR_SIZE) as usize],
        base_off + 4096 * LP_SECTOR_SIZE,
    )
    .unwrap();
    pwrite_full(
        &file,
        &vec![0xb2; (32 * LP_SECTOR_SIZE) as usize],
        base_off + 2176 * LP_SECTOR_SIZE,
    )
    .unwrap();

    let part_bytes = 64 * LP_SECTOR_SIZE;
    let mut writer = SuperSlotWriter::init_at(
        &file,
        base_off,
        super_bytes,
        BootSlot::SlotA,
        BootSlot::SlotB,
    )
    .unwrap();
    let candidate = writer
        .reusable_target_disk_alloc("vendor", part_bytes)
        .unwrap();
    let expected_disk = vec![(4096 + bias, 32), (2176 + bias, 32)];
    assert_eq!(extent_pairs(&candidate), expected_disk);
    let reserved = writer
        .reserve_existing_target_partition("vendor", &candidate)
        .unwrap();
    assert_eq!(extent_pairs(&reserved), expected_disk);
    assert_eq!(writer.reused_bytes(), part_bytes);
    assert_eq!(writer.allocated_new_bytes(), 0);

    let sys_bytes = writer.clone_active_partition("system").unwrap();
    writer
        .ensure_target_ranges_exclusive("system", &[(0, sys_bytes)])
        .unwrap();
    writer.verify_target_disjoint_from_active().unwrap();
    writer.commit_metadata().unwrap();
    assert!(writer.metadata_written());

    // Confirm preserved logical order, attributes, and untouched bytes in both reserved slices.
    let committed = lp_parse_slot_metadata_at(&file, base_off, &geom, BootSlot::SlotB).unwrap();
    let (_, vendor_part) = lp_find_partition(&committed, "vendor_b").unwrap();
    assert_eq!(
        vendor_part.attributes,
        LP_PARTITION_ATTR_READONLY | LP_PARTITION_ATTR_UPDATED
    );
    assert_eq!(
        extent_pairs(&lp_partition_disk_alloc(&committed, "vendor_b", 0).unwrap()),
        vendor_ranges
    );
    let mut slice_buf = vec![0_u8; (32 * LP_SECTOR_SIZE) as usize];
    pread_full(&file, &mut slice_buf, base_off + 4096 * LP_SECTOR_SIZE).unwrap();
    assert!(slice_buf.iter().all(|&byte| byte == 0xa1));
    pread_full(&file, &mut slice_buf, base_off + 2176 * LP_SECTOR_SIZE).unwrap();
    assert!(slice_buf.iter().all(|&byte| byte == 0xb2));

    // Re-committing the identical reused layout must skip writing both metadata copies.
    let rerun = || {
        let mut next = SuperSlotWriter::init_at(
            &file,
            base_off,
            super_bytes,
            BootSlot::SlotA,
            BootSlot::SlotB,
        )
        .unwrap();
        for base_name in ["vendor", "system"] {
            let alloc = next
                .reusable_target_disk_alloc(base_name, part_bytes)
                .unwrap();
            next.reserve_existing_target_partition(base_name, &alloc)
                .unwrap();
        }
        next.commit_metadata().unwrap();
        (
            next.reused_bytes(),
            next.allocated_new_bytes(),
            next.metadata_written(),
        )
    };
    assert_eq!(rerun(), (2 * part_bytes, 0, false));

    // Corrupting either backup or primary alone triggers a write and repairs that copy.
    let max_meta = geom.metadata_max_size as usize;
    let pri_off = base_off + geom.primary_meta_offset(BootSlot::SlotB);
    let bak_off = base_off + geom.backup_meta_offset(BootSlot::SlotB);
    let mut expected_meta = vec![0_u8; max_meta];
    pread_full(&file, &mut expected_meta, pri_off).unwrap();
    for corrupt_off in [bak_off, pri_off] {
        let mut flipped = [0_u8; 1];
        pread_full(&file, &mut flipped, corrupt_off + 16).unwrap();
        flipped[0] ^= 0xff;
        pwrite_full(&file, &flipped, corrupt_off + 16).unwrap();
        assert_eq!(rerun(), (2 * part_bytes, 0, true));
        for check_off in [pri_off, bak_off] {
            let mut actual_meta = vec![0_u8; max_meta];
            pread_full(&file, &mut actual_meta, check_off).unwrap();
            assert_eq!(actual_meta, expected_meta);
        }
    }
}

#[test]
fn reuse_falls_back_to_active_meta_and_rejects_invalid_or_overlapping_candidates() {
    let super_bytes = 4 * 1024 * 1024;
    let base_off = LP_BLOCK_BYTES as u64;
    let bias = base_off / LP_SECTOR_SIZE;
    let part_bytes = 64 * LP_SECTOR_SIZE;
    let raw = build_super_file(
        super_bytes,
        2048,
        LP_BLOCK_BYTES as u32,
        0,
        2,
        &[
            ("system", &[(2048, 64)], 0x11),
            ("vendor", &[(2112, 64)], 0x22),
        ],
    );
    let file = shift_file(&raw, base_off, super_bytes);
    let geom = lp_read_geometry_at(&file, base_off).unwrap();

    // Populate exclusive vendor_b in slot A metadata and wipe both slot B metadata copies.
    let mut slot_a_meta =
        lp_parse_slot_metadata_at(&file, base_off, &geom, BootSlot::SlotA).unwrap();
    set_part_extents(&mut slot_a_meta, "vendor_b", &[(6144, 64)]);
    write_lp_slot_metadata(&file, base_off, &geom, BootSlot::SlotA, &slot_a_meta);
    let junk = vec![0x5a_u8; geom.metadata_max_size as usize];
    pwrite_full(
        &file,
        &junk,
        base_off + geom.primary_meta_offset(BootSlot::SlotB),
    )
    .unwrap();
    pwrite_full(
        &file,
        &junk,
        base_off + geom.backup_meta_offset(BootSlot::SlotB),
    )
    .unwrap();

    let writer = SuperSlotWriter::init_at(
        &file,
        base_off,
        super_bytes,
        BootSlot::SlotA,
        BootSlot::SlotB,
    )
    .unwrap();
    let fallback = writer
        .reusable_target_disk_alloc("vendor", part_bytes)
        .unwrap();
    assert_eq!(extent_pairs(&fallback), vec![(6144 + bias, 64)]);
    assert!(
        writer
            .reusable_target_disk_alloc("vendor", part_bytes + 4096)
            .is_none()
    );
    assert!(writer.reusable_target_disk_alloc("vendor", 0).is_none());

    // Overlapping slot-B metadata pointing at active system_a falls back to empty (None) for
    // system_b and skips the shared slot-B candidate for vendor_b in favor of active_meta.
    let mut slot_b_meta = slot_a_meta.clone();
    set_part_extents(&mut slot_b_meta, "system_b", &[(2048, 64)]);
    set_part_extents(&mut slot_b_meta, "vendor_b", &[(2112, 64)]);
    write_lp_slot_metadata(&file, base_off, &geom, BootSlot::SlotB, &slot_b_meta);
    let mut writer = SuperSlotWriter::init_at(
        &file,
        base_off,
        super_bytes,
        BootSlot::SlotA,
        BootSlot::SlotB,
    )
    .unwrap();
    assert!(
        writer
            .reusable_target_disk_alloc("system", part_bytes)
            .is_none()
    );
    assert_eq!(
        extent_pairs(
            &writer
                .reusable_target_disk_alloc("vendor", part_bytes)
                .unwrap()
        ),
        vec![(6144 + bias, 64)]
    );

    let make_alloc = |extents: Vec<LpMetadataExtent>, total_sectors| LpExtentAlloc {
        extents,
        total_sectors,
    };
    let linear = |target_data, num_sectors, target_source| LpMetadataExtent {
        num_sectors,
        target_type: LP_TARGET_TYPE_LINEAR,
        target_data,
        target_source,
    };
    // Active-slot overlap must fail with EBUSY.
    assert_eq!(
        writer
            .reserve_existing_target_partition(
                "system",
                &make_alloc(vec![linear(2048 + bias, 64, 0)], 64),
            )
            .err(),
        Some(libc::EBUSY)
    );
    // Self-overlapping, unaligned, wrong target_source, and underflowing bias fail EINVAL.
    let invalid_cases = [
        make_alloc(
            vec![linear(4096 + bias, 32, 0), linear(4112 + bias, 32, 0)],
            64,
        ),
        make_alloc(vec![linear(4097 + bias, 64, 0)], 64),
        make_alloc(vec![linear(4096 + bias, 60, 0)], 60),
        make_alloc(vec![linear(4096 + bias, 64, 1)], 64),
        make_alloc(vec![linear(0, 64, 0)], 64),
    ];
    for bad_alloc in invalid_cases {
        assert_eq!(
            writer
                .reserve_existing_target_partition("system", &bad_alloc)
                .err(),
            Some(libc::EINVAL)
        );
    }

    // Duplicate extents across two target-slot partitions can only be claimed once.
    set_part_extents(&mut slot_b_meta, "system_b", &[(6144, 64)]);
    set_part_extents(&mut slot_b_meta, "vendor_b", &[(6144, 64)]);
    write_lp_slot_metadata(&file, base_off, &geom, BootSlot::SlotB, &slot_b_meta);
    let mut writer = SuperSlotWriter::init_at(
        &file,
        base_off,
        super_bytes,
        BootSlot::SlotA,
        BootSlot::SlotB,
    )
    .unwrap();
    let sys_alloc = writer
        .reusable_target_disk_alloc("system", part_bytes)
        .unwrap();
    writer
        .reserve_existing_target_partition("system", &sys_alloc)
        .unwrap();
    assert!(
        writer
            .reusable_target_disk_alloc("vendor", part_bytes)
            .is_none()
    );
    assert_eq!(
        writer
            .reserve_existing_target_partition("vendor", &sys_alloc)
            .err(),
        Some(libc::EBUSY)
    );
}

#[test]
fn clone_partial_cow_and_commit_without_prior_slot_b_metadata() {
    let super_bytes = 4_u64 * 1024 * 1024;
    // Stock qti_dynamic_partitions group maximum size (6 GiB minus 4 MiB), exceeding super_bytes.
    let group_max_bytes = 6 * 1024 * 1024 * 1024 - 4 * 1024 * 1024;
    let file = tempfile::tempfile().unwrap();
    file.set_len(super_bytes).unwrap();

    // Populate initial LP geometry and SlotA system_a only (sectors 2048..3072 = 512 KiB).
    let geom = write_lp_geometry(&file, 0, 65536, 2);
    let active_meta = build_lp_ab_metadata(
        &LpAbSpec {
            group_max_bytes,
            include_empty_slot_b: false,
            ..LpAbSpec::new(super_bytes)
        },
        &[("system", &[(2048, 1024)])],
    );
    write_lp_slot_metadata(&file, 0, &geom, BootSlot::SlotA, &active_meta);

    // Seed recognizable data inside active system_a block 0 and block 1.
    pwrite_full(&file, &vec![0xab; 4096], 2048 * LP_SECTOR_SIZE).unwrap();
    pwrite_full(&file, &vec![0xcd; 4096], 2048 * LP_SECTOR_SIZE + 4096).unwrap();

    assert!(lp_query_free_super_bytes(&active_meta, super_bytes, BootSlot::SlotB) > 1024 * 1024);

    let mut writer =
        SuperSlotWriter::init_at(&file, 0, super_bytes, BootSlot::SlotA, BootSlot::SlotB).unwrap();
    assert_eq!(writer.clone_active_partition("system").unwrap(), 512 * 1024);
    let target_alloc = writer
        .ensure_target_ranges_exclusive_disk("system", &[(0, 4096)])
        .unwrap();
    assert_eq!(writer.allocated_new_bytes(), LP_BLOCK_BYTES as u64);

    // Block 0 in system_b moved to CoW sectors (copied 0xab); block 1 stayed shared (0xcd).
    let mut block0 = vec![0_u8; 4096];
    let mut block1 = vec![0_u8; 4096];
    lp_alloc_pread_full(&file, &target_alloc, &mut block0, 0).unwrap();
    lp_alloc_pread_full(&file, &target_alloc, &mut block1, 4096).unwrap();
    assert_eq!(block0, vec![0xab; 4096]);
    assert_eq!(block1, vec![0xcd; 4096]);
    writer.commit_metadata().unwrap();
}
