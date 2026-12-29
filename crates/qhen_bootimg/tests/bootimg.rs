use qhen_avb::{parse_avb_footer_layout, parse_vbmeta_hash_desc};
use qhen_bootimg::*;
use qhen_sys::read_u32_le;
use qhen_testutil::bootimg::{build_boot_v4_image, build_boot_v4_with_footer, make_cpio_entry};

fn build_stock_init_boot(part_bytes: usize) -> Vec<u8> {
    let mut dev = make_cpio_entry(100, "dev", 0o040755, b"");
    dev.nlink = 2;
    dev.mtime = 123;
    let mut init = make_cpio_entry(101, "init", 0o100750, b"\x7fELF_STOCK_INIT");
    init.mtime = 456;
    build_boot_v4_with_footer("init_boot", part_bytes, &[dev, init], &[0xa2_u8; 32]).0
}

#[test]
fn lz4_legacy_roundtrip() {
    // Repetitive CPIO-like records, a zero run exceeding the 64 KiB match window, and an
    // incompressible pseudo-random tail.
    let template =
        b"07070100000014000081ED00000000000000000000000165F0123400000400/system/bin/qhend\0";
    let record_count = 250_usize;
    let zero_pad_len = 70 * 1024;
    let random_tail_len = 12 * 1024;
    let target_len = record_count * (template.len() + 4) + zero_pad_len + random_tail_len;
    let mut mixed = Vec::with_capacity(target_len);
    for idx in 0..record_count {
        mixed.extend_from_slice(template);
        mixed.extend_from_slice(&(idx as u32).to_le_bytes());
    }
    mixed.resize(mixed.len() + zero_pad_len, 0);
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
    while mixed.len() < target_len {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        mixed.extend_from_slice(&rng.to_le_bytes());
    }
    mixed.truncate(target_len);

    let compressed = lz4_legacy_compress(&mixed).unwrap();
    assert_eq!(read_u32_le(&compressed, 0), LZ4_LEGACY_MAGIC);
    assert_eq!(
        lz4_legacy_decompress(&compressed, MAX_RAMDISK_UNCOMPRESSED_BYTES).unwrap(),
        mixed
    );
    assert!(lz4_legacy_decompress(&compressed, 1024).is_err());

    // Exercise multi-block legacy framing past the 8 MiB block limit.
    let block_max = 8 * 1024 * 1024;
    let mut multi = vec![0_u8; block_max + 333];
    multi[0] = 0xa5;
    for (offset, byte) in multi[block_max - 16..block_max + 16].iter_mut().enumerate() {
        *byte = (offset as u8).wrapping_add(1);
    }
    *multi.last_mut().unwrap() = 0x5a;
    let multi_fast = lz4_legacy_compress(&multi).unwrap();
    assert_eq!(read_u32_le(&multi_fast, 0), LZ4_LEGACY_MAGIC);
    let first_block_len = read_u32_le(&multi_fast, 4) as usize;
    assert!(8 + first_block_len < multi_fast.len());
    assert_eq!(
        lz4_legacy_decompress(&multi_fast, MAX_RAMDISK_UNCOMPRESSED_BYTES).unwrap(),
        multi
    );
}

#[test]
fn init_boot_patch_update_and_restore_roundtrip() {
    let mut buf = build_stock_init_boot(512 * 1024);
    assert!(matches!(
        inspect_init_boot_buf(&buf, "init_boot_a").unwrap(),
        InitBootInspectState::Stock {
            has_avb_footer: true,
            ..
        }
    ));

    let (mode1, _, desc1) =
        patch_init_boot_buf(&mut buf, b"\x7fELF_V1", true, "init_boot_a").unwrap();
    assert_eq!(mode1, PatchMode::FreshInstall);
    let (_, _, entries1) = decode_init_boot_cpio(&buf, "init_boot_a").unwrap();
    assert_eq!(find_cpio_entry(&entries1, "init").unwrap().mode, 0o100750);
    assert_eq!(
        find_cpio_entry(&entries1, "init.stock").unwrap().mode,
        0o100750
    );
    let desc1 = desc1.unwrap();
    let (orig_sz, vb_start, vb_end) = parse_avb_footer_layout(&buf).unwrap();
    assert_eq!(orig_sz, desc1.image_size);
    assert_eq!(
        parse_vbmeta_hash_desc(&buf[vb_start..vb_end], "init_boot")
            .unwrap()
            .digest,
        desc1.digest
    );

    let (mode2, _, _) = patch_init_boot_buf(&mut buf, b"\x7fELF_V2", true, "init_boot_a").unwrap();
    assert_eq!(mode2, PatchMode::UpdatedExisting);
    let (_, _, entries2) = decode_init_boot_cpio(&buf, "init_boot_a").unwrap();
    assert_eq!(find_cpio_entry(&entries2, "init").unwrap().mode, 0o100750);

    restore_init_boot_buf(&mut buf, true, "init_boot_a").unwrap();
    let (_, _, entries) = decode_init_boot_cpio(&buf, "init_boot_a").unwrap();
    let restored_init = find_cpio_entry(&entries, "init").unwrap();
    assert_eq!(restored_init.data, b"\x7fELF_STOCK_INIT");
    assert_eq!(restored_init.mode, 0o100750);
    assert!(find_cpio_entry(&entries, "init.stock").is_none());
}

#[test]
fn patch_cpio_preserves_owner_exec_mode_and_strips_special_bits() {
    for (stock_mode, expected_mode) in [
        (0o100750, 0o100750), // typical Android init_boot mode
        (0o100755, 0o100755), // world-executable stock init
        (0o104750, 0o100750), // strips setuid bit
    ] {
        let mut entries = vec![make_cpio_entry(101, "init", stock_mode, b"\x7fELF_STOCK")];
        assert_eq!(
            patch_cpio_entries(&mut entries, b"\x7fELF_SHIM").unwrap(),
            PatchMode::FreshInstall
        );
        assert_eq!(
            find_cpio_entry(&entries, "init").unwrap().mode,
            expected_mode
        );
        // Recreating a missing /init keeps deriving mode from /init.stock.
        entries.retain(|entry| entry.name != "init");
        assert_eq!(
            patch_cpio_entries(&mut entries, b"\x7fELF_SHIM2").unwrap(),
            PatchMode::UpdatedExisting
        );
        assert_eq!(
            find_cpio_entry(&entries, "init").unwrap().mode,
            expected_mode
        );
    }

    // Reject stock /init lacking the owner-exec bit instead of substituting a default mode.
    let mut no_owner_exec = vec![make_cpio_entry(101, "init", 0o100010, b"\x7fELF_STOCK")];
    assert!(patch_cpio_entries(&mut no_owner_exec, b"\x7fELF_SHIM").is_err());
}

#[test]
fn rejects_non_executable_or_empty_init_stock() {
    for (bad_mode, bad_data) in [
        (0o100644, b"\x7fELF_STOCK".as_slice()), // non-executable regular file
        (0o100750, b"".as_slice()),              // empty regular executable
        (0o120777, b"/system/bin/init".as_slice()), // symlink
    ] {
        // UpdatedExisting with both init.stock and init present.
        let mut with_init = vec![
            make_cpio_entry(1, "init.stock", bad_mode, bad_data),
            make_cpio_entry(2, "init", 0o100750, b"\x7fELF_OLD"),
        ];
        assert!(patch_cpio_entries(&mut with_init, b"\x7fELF_NEW").is_err());

        // UpdatedExisting with only init.stock present.
        let mut stock_only = vec![make_cpio_entry(1, "init.stock", bad_mode, bad_data)];
        assert!(patch_cpio_entries(&mut stock_only, b"\x7fELF_NEW").is_err());

        // verify_init_boot_buf also rejects bad init.stock whether expected_stock_init is set or not.
        let buf = build_boot_v4_image(&[
            make_cpio_entry(1, "init.stock", bad_mode, bad_data),
            make_cpio_entry(2, "init", 0o100750, b"\x7fELF_SHIM"),
        ]);

        assert!(verify_init_boot_buf(&buf, Some(b"\x7fELF_SHIM"), Some(bad_data), "ib").is_err());
        assert!(verify_init_boot_buf(&buf, Some(b"\x7fELF_SHIM"), None, "ib").is_err());
    }
}
