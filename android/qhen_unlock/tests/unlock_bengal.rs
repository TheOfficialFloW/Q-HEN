use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use clap::Parser as _;
use qhen_avb::{
    AvbFooterSignSpec, AvbHashtreeDescInfo, AvbSigningKey, KMTB_ROLLBACK_SLOTS, KmtbDeviceInfo,
    TESTKEY_RSA4096_AVB_PUBKEY, TESTKEY_X509_PEM, avb_build_vbmeta_blob,
    avb_is_top_vbmeta_testkey_signed, avb_resign_avbf_footer_with_key_in_buf,
    encode_chain_partition_desc, encode_hash_desc, encode_hashtree_desc,
    parse_avb_footer_header_info_any, parse_avb_header_info, parse_vbmeta_chain_descs,
    parse_vbmeta_system_hashtree, verify_vbmeta_blob_with_avbpubkey,
};
use qhen_bootimg::{
    BOOT_IMAGE_MAGIC, InitBootInspectState, VENDOR_BOOT_IMAGE_MAGIC, decode_init_boot_cpio,
    inspect_init_boot_buf,
};
use qhen_gpt::{BootSlot, GPT_ATTR54_ACTIVE_SUCCESS, GPT_ATTR54_INACTIVE_SUCCESS, LoadedGpt};
use qhen_init_bin::QHEN_INIT_BIN;
use qhen_lp::{
    LP_SECTOR_SIZE, lp_alloc_pread_full, lp_parse_slot_metadata_at, lp_partition_disk_alloc,
    lp_read_geometry_at,
};
use qhen_patch::{
    RECOVERY_INIT_CPIO_PATH, RECOVERY_INIT_QCOM_RC_CPIO_PATH, RECOVERY_OTACERTS_CPIO_PATH,
    RECOVERY_PROP_DEFAULT_CPIO_PATH, RecoveryUsbMode, verify_recovery_payload_and_footer,
};
use qhen_sys::{
    MISC_BCB_BYTES, Platform, build_bcb_wipe_data, pread_full, pwrite_full, write_bcb_wipe_data_at,
};
use qhen_testutil::bootimg::{build_boot_v4_with_footer, build_init_boot_v4, make_cpio_entry};
use qhen_testutil::elf::make_synthetic_init_elf;
use qhen_testutil::ext4::create_ext4_image;
use qhen_testutil::gpt::{GptPartSpec, GptTable};
use qhen_testutil::lp::{
    LpAbSpec, build_lp_ab_metadata, write_lp_geometry, write_lp_slot_metadata,
};
use qhen_unlock::WIPE_DATA_BCB_REASON;
use qhen_unlock::cli::Cli;
use qhen_unlock::platform::bengal::device::{
    BengalInstallMode, parse_portal_display_version, select_bengal_install_mode,
    validate_device_identity, validate_display_id,
};
use qhen_unlock::platform::bengal::{
    QHEN_UNLOCK_INIT_BIN, VBMETA_GPT_ORIG_NAME, VBMETA_GPT_PATCHED_NAME, init_bin_for_mode,
    install_two_slot_with_abort_and_init, install_two_slot_with_full_options,
    install_two_slot_with_options, print_status_at,
};
use qhen_unlock::platform::{UnlockBackend, validate_live_platform};
use tempfile::TempDir;

// Stock qti_dynamic_partitions group maximum size on bengal (6 GiB minus 4 MiB).
const BENGAL_QTI_GROUP_MAX_BYTES: u64 = 6 * 1024 * 1024 * 1024 - 4 * 1024 * 1024;
const EMMC_SECTOR_SIZE: u64 = 512;
const RECOVERY_SALT: [u8; 16] = [0x66; 16];

struct SyntheticEmmc {
    disk_path: PathBuf,
    system_raw: Vec<u8>,
    system_hashtree: AvbHashtreeDescInfo,
    super_off: u64,
    misc_off: u64,
}

fn make_dev_info(unlocked: bool, pubkey: &[u8]) -> KmtbDeviceInfo {
    KmtbDeviceInfo {
        is_unlocked: u8::from(unlocked),
        is_unlock_critical: 0,
        user_public_key: pubkey.to_vec(),
        rollback_index: [0_u64; KMTB_ROLLBACK_SLOTS],
    }
}

fn build_stock_recovery(stock_key: &AvbSigningKey, rollback_index: u64) -> Vec<u8> {
    let mut stock_otacerts = Cursor::new(Vec::new());
    {
        let mut zip_writer = zip::ZipWriter::new(&mut stock_otacerts);
        zip_writer
            .start_file(
                "releasekey.x509.pem",
                zip::write::SimpleFileOptions::default(),
            )
            .unwrap();
        zip_writer
            .write_all(b"-----BEGIN CERTIFICATE-----\nSTOCK\n-----END CERTIFICATE-----\n")
            .unwrap();
        zip_writer.finish().unwrap();
    }
    let (mut recovery_buf, _) = build_boot_v4_with_footer(
        "recovery",
        64 * 1024,
        &[
            make_cpio_entry(
                1,
                RECOVERY_INIT_CPIO_PATH,
                0o100_755,
                &make_synthetic_init_elf(true),
            ),
            make_cpio_entry(
                2,
                RECOVERY_PROP_DEFAULT_CPIO_PATH,
                0o100_644,
                b"ro.boot.verifiedbootstate=green\n",
            ),
            make_cpio_entry(
                3,
                RECOVERY_INIT_QCOM_RC_CPIO_PATH,
                0o100_644,
                b"on init\n    mkdir /tmp\n\non property:ro.boot.usbcontroller=*\n    setprop sys.usb.controller ${ro.boot.usbcontroller}\n",
            ),
            make_cpio_entry(
                4,
                RECOVERY_OTACERTS_CPIO_PATH,
                0o100_644,
                &stock_otacerts.into_inner(),
            ),
        ],
        &RECOVERY_SALT,
    );
    avb_resign_avbf_footer_with_key_in_buf(
        &mut recovery_buf,
        "recovery",
        rollback_index,
        stock_key,
    )
    .unwrap();
    recovery_buf
}

fn build_synthetic_emmc(
    tmp: &TempDir,
    init_boot_bytes: usize,
    include_recovery: bool,
    sign_top_with_testkey: bool,
) -> SyntheticEmmc {
    let sys_dir = tmp.path().join("sys_root");
    fs::create_dir_all(sys_dir.join("system/etc/security")).unwrap();
    fs::create_dir_all(sys_dir.join("system/etc/selinux")).unwrap();
    fs::write(
        sys_dir.join("system/build.prop"),
        b"ro.build.display.id=7.3.0\nro.debuggable=0\n",
    )
    .unwrap();
    let cil = b"(allow init rootfs (file (read)))\n";
    fs::write(sys_dir.join("system/etc/selinux/plat_sepolicy.cil"), cil).unwrap();
    let ext4_path = tmp.path().join("sys.img");
    let clean_bytes = 2_u64 * 1024 * 1024;
    create_ext4_image(&ext4_path, clean_bytes, Some(&sys_dir), &[]);
    let clean_raw = fs::read(&ext4_path).unwrap();

    let (init_buf, init_desc) = build_init_boot_v4(
        init_boot_bytes,
        0o100_755,
        b"stock-init-binary",
        &[0x55; 16],
    );
    let stock_key = qhen_testutil::avb::mock_avb_rsa2048_key();
    let key4096 = AvbSigningKey::aosp_testkey_rsa4096().unwrap();
    let recovery_buf = include_recovery.then(|| build_stock_recovery(stock_key, 7));

    // Lay out partitions sequentially with 4 KiB (8-sector) alignment.
    let mut next_lba = 128_u64;
    let mut alloc_part = |sectors: u64| -> u64 {
        let start = next_lba.next_multiple_of(8);
        next_lba = start + sectors;
        start
    };
    let misc_lba = alloc_part(128);
    let boot_a_lba = alloc_part(64);
    let boot_b_lba = alloc_part(64);
    let vboot_a_lba = alloc_part(64);
    let vboot_b_lba = alloc_part(64);
    let init_sectors = (init_buf.len() as u64) / EMMC_SECTOR_SIZE;
    let init_a_lba = alloc_part(init_sectors);
    let init_b_lba = alloc_part(init_sectors);
    let rec_lbas = recovery_buf.as_ref().map(|buf| {
        let rec_sectors = (buf.len() as u64) / EMMC_SECTOR_SIZE;
        (
            alloc_part(rec_sectors),
            alloc_part(rec_sectors),
            rec_sectors,
        )
    });
    let vb_a_lba = alloc_part(128);
    let vb_b_lba = alloc_part(128);
    let vbs_a_lba = alloc_part(128);
    let vbs_b_lba = alloc_part(128);
    let super_sectors = 16_384_u64; // 8 MiB
    let super_start_lba = alloc_part(super_sectors);
    // Reserve space for backup GPT entries and header.
    let total_lbas = (next_lba + 128).next_multiple_of(2048);

    let mut parts: Vec<(&str, u64, u64, u8)> = vec![
        ("misc", misc_lba, 128, 0),
        ("boot_a", boot_a_lba, 64, GPT_ATTR54_ACTIVE_SUCCESS),
        ("boot_b", boot_b_lba, 64, GPT_ATTR54_INACTIVE_SUCCESS),
        ("vendor_boot_a", vboot_a_lba, 64, 0),
        ("vendor_boot_b", vboot_b_lba, 64, 0),
        ("init_boot_a", init_a_lba, init_sectors, 0),
        ("init_boot_b", init_b_lba, init_sectors, 0),
        ("vbmeta_a", vb_a_lba, 128, 0),
        ("vbmeta_b", vb_b_lba, 128, 0),
        ("vbmeta_system_a", vbs_a_lba, 128, 0),
        ("vbmeta_system_b", vbs_b_lba, 128, 0),
        ("super", super_start_lba, super_sectors, 0),
    ];
    if let Some((rec_a_lba, rec_b_lba, rec_sectors)) = rec_lbas {
        parts.push(("recovery_a", rec_a_lba, rec_sectors, 0));
        parts.push(("recovery_b", rec_b_lba, rec_sectors, 0));
    }

    let disk_path = tmp.path().join("emmc.img");
    let gpt_specs: Vec<GptPartSpec<'_>> = parts
        .iter()
        .enumerate()
        .map(|(idx, &(name, start_lba, sectors, attr54))| {
            GptPartSpec::new(name, start_lba, sectors, [idx as u8 + 1; 16], attr54)
        })
        .collect();
    let disk = GptTable::build(EMMC_SECTOR_SIZE as usize, total_lbas, 128, &gpt_specs)
        .write_new_file(&disk_path);

    pwrite_full(&disk, BOOT_IMAGE_MAGIC, boot_a_lba * EMMC_SECTOR_SIZE).unwrap();
    pwrite_full(
        &disk,
        VENDOR_BOOT_IMAGE_MAGIC,
        vboot_a_lba * EMMC_SECTOR_SIZE,
    )
    .unwrap();
    pwrite_full(&disk, &init_buf, init_a_lba * EMMC_SECTOR_SIZE).unwrap();
    if let (Some(rec_buf), Some((rec_a_lba, _, _))) = (&recovery_buf, rec_lbas) {
        pwrite_full(&disk, rec_buf, rec_a_lba * EMMC_SECTOR_SIZE).unwrap();
    }

    let super_off = super_start_lba * EMMC_SECTOR_SIZE;
    let super_bytes = super_sectors * EMMC_SECTOR_SIZE;
    let sys_alloc_bytes = 3_u64 * 1024 * 1024;
    let sys_sectors = sys_alloc_bytes / LP_SECTOR_SIZE;
    let geom = write_lp_geometry(&disk, super_off, 65536, 2);
    let lp_meta = build_lp_ab_metadata(
        &LpAbSpec {
            group_max_bytes: BENGAL_QTI_GROUP_MAX_BYTES,
            include_empty_slot_b: false,
            ..LpAbSpec::new(super_bytes)
        },
        &[("system", &[(2048, sys_sectors)])],
    );
    write_lp_slot_metadata(&disk, super_off, &geom, BootSlot::SlotA, &lp_meta);
    let mut system_raw = clean_raw;
    system_raw.resize(sys_alloc_bytes as usize, 0);
    pwrite_full(&disk, &system_raw, super_off + 2048 * LP_SECTOR_SIZE).unwrap();

    let system_hashtree = AvbHashtreeDescInfo {
        dm_verity_version: 1,
        image_size: clean_bytes,
        tree_offset: clean_bytes,
        tree_size: 4096,
        data_block_size: 4096,
        hash_block_size: 4096,
        fec_num_roots: 0,
        fec_offset: 0,
        fec_size: 0,
        hash_algorithm: "sha256".to_owned(),
        partition_name: "system".to_owned(),
        salt: vec![0x33; 32],
        root_digest: vec![0x11; 32],
        flags: 0,
    };
    let vbs_blob = avb_build_vbmeta_blob(
        &encode_hashtree_desc(&system_hashtree),
        &AvbFooterSignSpec {
            key: Some(stock_key),
            rollback_index: 2,
            ..AvbFooterSignSpec::default()
        },
    )
    .unwrap();
    pwrite_full(&disk, &vbs_blob, vbs_a_lba * EMMC_SECTOR_SIZE).unwrap();

    let mut top_descs = encode_hash_desc(&init_desc);
    top_descs.extend_from_slice(&encode_chain_partition_desc(
        3,
        "vbmeta_system",
        &stock_key.pubkey_blob,
        0,
    ));
    if include_recovery {
        top_descs.extend_from_slice(&encode_chain_partition_desc(
            1,
            "recovery",
            &stock_key.pubkey_blob,
            0,
        ));
    }
    let top_key = if sign_top_with_testkey {
        &key4096
    } else {
        stock_key
    };
    let vb_blob = avb_build_vbmeta_blob(
        &top_descs,
        &AvbFooterSignSpec {
            key: Some(top_key),
            rollback_index: 5,
            ..AvbFooterSignSpec::default()
        },
    )
    .unwrap();
    pwrite_full(&disk, &vb_blob, vb_a_lba * EMMC_SECTOR_SIZE).unwrap();
    drop(disk);

    SyntheticEmmc {
        disk_path,
        system_raw,
        system_hashtree,
        super_off,
        misc_off: misc_lba * EMMC_SECTOR_SIZE,
    }
}

fn read_gpt_part(disk_path: &Path, gpt: &LoadedGpt, name: &str) -> Vec<u8> {
    let idx = gpt.find_entry_by_name(name).unwrap();
    let (off, len) = gpt.entry_byte_range(idx).unwrap();
    let mut buf = vec![0_u8; len as usize];
    pread_full(&File::open(disk_path).unwrap(), &mut buf, off).unwrap();
    buf
}

fn read_lp_system(disk_path: &Path, super_off: u64, slot: BootSlot) -> (Vec<u8>, Vec<(u64, u64)>) {
    let file = File::open(disk_path).unwrap();
    let geom = lp_read_geometry_at(&file, super_off).unwrap();
    let meta = lp_parse_slot_metadata_at(&file, super_off, &geom, slot).unwrap();
    let name = slot.partition_name("system");
    let alloc = lp_partition_disk_alloc(&meta, &name, super_off / LP_SECTOR_SIZE).unwrap();
    let mut buf = vec![0_u8; (alloc.total_sectors * LP_SECTOR_SIZE) as usize];
    lp_alloc_pread_full(&file, &alloc, &mut buf, 0).unwrap();
    let extents = alloc
        .extents
        .iter()
        .map(|ext| (ext.target_data, ext.num_sectors))
        .collect();
    (buf, extents)
}

#[test]
fn firmware_version_validator_rejects_v8_and_malformed() {
    assert_eq!(
        parse_portal_display_version("7.3.0-20261002.r1-rel"),
        Some((7, 3, 0))
    );
    assert_eq!(
        parse_portal_display_version("sp_7.0-20250101"),
        Some((7, 0, 0))
    );
    assert!(validate_display_id("7.3.0-20261002.r1-rel").is_ok());
    let v8_err = validate_display_id("8.0.0-20261101.r1-rel").unwrap_err();
    assert!(v8_err.contains("NO_AVB"), "{v8_err}");
    assert!(v8_err.contains("testkey_rsa4096"), "{v8_err}");
    assert!(validate_display_id("bogus").is_err());
}

#[test]
fn select_bengal_install_mode_enforces_rpmb_and_firmware_rules() {
    let unlocked_testkey = make_dev_info(true, &TESTKEY_RSA4096_AVB_PUBKEY);
    assert_eq!(
        select_bengal_install_mode(&unlocked_testkey, Some("7.3.0-20261002.r1-rel"), false)
            .unwrap(),
        BengalInstallMode::Direct
    );
    assert_eq!(
        select_bengal_install_mode(&unlocked_testkey, Some("8.0.0-20261101.r1-rel"), false)
            .unwrap(),
        BengalInstallMode::Direct
    );
    assert_eq!(
        select_bengal_install_mode(&unlocked_testkey, Some("8.1.0-20261201.r1-rel"), true).unwrap(),
        BengalInstallMode::Direct
    );
    assert_eq!(
        select_bengal_install_mode(&unlocked_testkey, None, true).unwrap(),
        BengalInstallMode::Direct
    );

    // Non-zero RPMB rollback slots fall back to NO_AVB rename on stock < 8.0.0 so
    // qhen_unlock_init resets RPMB, and fail loudly on 8.0.0+ or from Q-HEN.
    for slot_idx in [0_usize, 1, 2, KMTB_ROLLBACK_SLOTS - 1] {
        let mut nonzero = unlocked_testkey.clone();
        nonzero.rollback_index[slot_idx] = 42;
        assert_eq!(
            select_bengal_install_mode(&nonzero, Some("7.3.0-20261002.r1-rel"), false).unwrap(),
            BengalInstallMode::NoAvbRename
        );
        let err =
            select_bengal_install_mode(&nonzero, Some("8.0.0-20261101.r1-rel"), false).unwrap_err();
        assert!(
            err.contains(&format!("rollback_index[{slot_idx}]")),
            "slot {slot_idx}: {err}"
        );
    }

    // Locked device uses NO_AVB rename only below 8.0.0 and only outside Q-HEN.
    let locked = make_dev_info(false, &[]);
    assert_eq!(
        select_bengal_install_mode(&locked, Some("7.3.0-20261002.r1-rel"), false).unwrap(),
        BengalInstallMode::NoAvbRename
    );
    assert!(select_bengal_install_mode(&locked, Some("8.0.0-20261101.r1-rel"), false).is_err());
    assert!(select_bengal_install_mode(&locked, Some("7.3.0-20261002.r1-rel"), true).is_err());
    assert!(select_bengal_install_mode(&locked, None, false).is_err());
    assert!(select_bengal_install_mode(&locked, Some("  "), false).is_err());

    // Unlocked with a different user_public_key cannot use Direct mode.
    let mut wrong_key = TESTKEY_RSA4096_AVB_PUBKEY.to_vec();
    wrong_key[0] ^= 0xff;
    let unlocked_wrong_key = make_dev_info(true, &wrong_key);
    assert!(
        select_bengal_install_mode(&unlocked_wrong_key, Some("8.0.0-20261101.r1-rel"), false)
            .is_err()
    );
    assert_eq!(
        select_bengal_install_mode(&unlocked_wrong_key, Some("7.3.0-20261002.r1-rel"), false)
            .unwrap(),
        BengalInstallMode::NoAvbRename
    );
    assert!(
        select_bengal_install_mode(&unlocked_wrong_key, Some("7.3.0-20261002.r1-rel"), true)
            .is_err()
    );
}

#[test]
fn device_identity_guard_and_embedded_unlock_init() {
    assert!(validate_device_identity(Some("bengal_515")).is_ok());
    assert_eq!(
        validate_live_platform(Some("bengal_515")).unwrap(),
        Platform::Bengal
    );
    assert!(validate_live_platform(Some("other_device")).is_err());
    assert!(validate_live_platform(None).is_err());

    let other_err = validate_device_identity(Some("other_device")).unwrap_err();
    assert!(other_err.contains("bengal_515"), "{other_err}");
    assert!(validate_device_identity(None).is_err());
    assert!(validate_device_identity(Some("")).is_err());
    assert!(validate_device_identity(Some("  ")).is_err());

    assert!(QHEN_UNLOCK_INIT_BIN.len() >= 64);
    assert_eq!(&QHEN_UNLOCK_INIT_BIN[0..4], b"\x7fELF");
    assert_eq!(QHEN_UNLOCK_INIT_BIN[4], 2); // ELFCLASS64
    assert_eq!(
        u16::from_le_bytes([QHEN_UNLOCK_INIT_BIN[16], QHEN_UNLOCK_INIT_BIN[17]]),
        2 // ET_EXEC
    );
    assert_eq!(
        u16::from_le_bytes([QHEN_UNLOCK_INIT_BIN[18], QHEN_UNLOCK_INIT_BIN[19]]),
        183 // EM_AARCH64
    );
    assert_eq!(init_bin_for_mode(BengalInstallMode::Direct), QHEN_INIT_BIN);
    assert_eq!(
        init_bin_for_mode(BengalInstallMode::NoAvbRename),
        QHEN_UNLOCK_INIT_BIN
    );
    assert_ne!(QHEN_INIT_BIN, QHEN_UNLOCK_INIT_BIN);
}

#[test]
fn full_two_slot_install_status_and_restore_on_synthetic_emmc() {
    let tmp = TempDir::new().unwrap();
    let emmc = build_synthetic_emmc(&tmp, 64 * 1024, false, true);

    let fake_shim = b"fake-qhen-init-elf-bytes".to_vec();
    install_two_slot_with_abort_and_init(
        &emmc.disk_path,
        Some(BootSlot::SlotA),
        &fake_shim,
        &|| false,
    )
    .unwrap();

    // Verify GPT switched to SlotB and renamed vbmeta_a -> vbmeta_x.
    let gpt_after = LoadedGpt::load_and_verify(&emmc.disk_path).unwrap();
    assert_eq!(gpt_after.detect_active_slot(), Some(BootSlot::SlotB));
    assert!(gpt_after.find_entry_by_name(VBMETA_GPT_ORIG_NAME).is_none());
    assert!(
        gpt_after
            .find_entry_by_name(VBMETA_GPT_PATCHED_NAME)
            .is_some()
    );

    // system_a and system_b remain verbatim and share the exact same LP extents.
    let (sys_a, ext_a) = read_lp_system(&emmc.disk_path, emmc.super_off, BootSlot::SlotA);
    let (sys_b, ext_b) = read_lp_system(&emmc.disk_path, emmc.super_off, BootSlot::SlotB);
    assert!(sys_a == emmc.system_raw, "system_a was modified");
    assert!(sys_b == emmc.system_raw, "system_b was not kept verbatim");
    assert_eq!(ext_a, ext_b);

    // vbmeta_system_b and vbmeta_b are re-signed with testkey_rsa4096 and rollback_index 0.
    let vbs_b = read_gpt_part(&emmc.disk_path, &gpt_after, "vbmeta_system_b");
    verify_vbmeta_blob_with_avbpubkey(&vbs_b, &TESTKEY_RSA4096_AVB_PUBKEY).unwrap();
    let vbs_info = parse_avb_header_info(&vbs_b).unwrap();
    assert_eq!(
        (vbs_info.alg_type, vbs_info.rollback_index, vbs_info.flags),
        (2, 0, 0)
    );
    let (_, got_ht) = parse_vbmeta_system_hashtree(&vbs_b).unwrap();
    assert_eq!(got_ht, emmc.system_hashtree);

    let vb_b = read_gpt_part(&emmc.disk_path, &gpt_after, "vbmeta_b");
    assert!(avb_is_top_vbmeta_testkey_signed(&vb_b));
    let vb_info = parse_avb_header_info(&vb_b).unwrap();
    assert_eq!(
        (vb_info.alg_type, vb_info.rollback_index, vb_info.flags),
        (2, 0, 0)
    );

    // init_boot_b should now have QHenInitInstalled, init_boot_a still Stock.
    let init_a_raw = read_gpt_part(&emmc.disk_path, &gpt_after, "init_boot_a");
    let init_b_raw = read_gpt_part(&emmc.disk_path, &gpt_after, "init_boot_b");
    assert!(matches!(
        inspect_init_boot_buf(&init_a_raw, "init_boot_a").unwrap(),
        InitBootInspectState::Stock { .. }
    ));
    assert!(matches!(
        inspect_init_boot_buf(&init_b_raw, "init_boot_b").unwrap(),
        InitBootInspectState::QHenInitInstalled { .. }
    ));

    // Re-running --install while vbmeta_x is pending fails.
    assert!(
        install_two_slot_with_abort_and_init(
            &emmc.disk_path,
            Some(BootSlot::SlotB),
            &fake_shim,
            &|| false,
        )
        .is_err()
    );

    // Exercise status printer on the pending-NO_AVB GPT layout.
    print_status_at(&emmc.disk_path, false).unwrap();
}

#[test]
fn direct_install_flashes_qhen_init_resigns_zero_rollback_and_manages_bcb() {
    assert_eq!(WIPE_DATA_BCB_REASON, "qhen_unlock");
    let init_part_bytes = (QHEN_INIT_BIN.len() + 256 * 1024).next_multiple_of(4096);
    let tmp = TempDir::new().unwrap();
    // Non-testkey stock vbmeta_a (rollback 5), vbmeta_system_a (rollback 2), recovery_a (rollback 7).
    let emmc = build_synthetic_emmc(&tmp, init_part_bytes, true, false);

    let direct_bin = init_bin_for_mode(BengalInstallMode::Direct);
    install_two_slot_with_options(
        &emmc.disk_path,
        Some(BootSlot::SlotA),
        BengalInstallMode::Direct,
        false,
        direct_bin,
        &|| false,
    )
    .unwrap();

    // Direct mode switches to SlotB without renaming vbmeta_a -> vbmeta_x.
    let gpt_after = LoadedGpt::load_and_verify(&emmc.disk_path).unwrap();
    assert_eq!(gpt_after.detect_active_slot(), Some(BootSlot::SlotB));
    assert!(gpt_after.find_entry_by_name(VBMETA_GPT_ORIG_NAME).is_some());
    assert!(
        gpt_after
            .find_entry_by_name(VBMETA_GPT_PATCHED_NAME)
            .is_none()
    );

    // init_boot_b embeds QHEN_INIT_BIN, not QHEN_UNLOCK_INIT_BIN.
    let init_b_raw = read_gpt_part(&emmc.disk_path, &gpt_after, "init_boot_b");
    let (_, _, cpio_entries) = decode_init_boot_cpio(&init_b_raw, "init_boot_b").unwrap();
    let init_entry = cpio_entries
        .iter()
        .find(|entry| entry.name == "init")
        .expect("missing init entry in init_boot_b");
    assert_eq!(init_entry.data.as_slice(), QHEN_INIT_BIN);
    assert_ne!(init_entry.data.as_slice(), QHEN_UNLOCK_INIT_BIN);

    // recovery_b is patched for HubOnly and re-signed with testkey_rsa4096 and rollback_index 0.
    let rec_b = read_gpt_part(&emmc.disk_path, &gpt_after, "recovery_b");
    verify_recovery_payload_and_footer(
        &rec_b,
        TESTKEY_X509_PEM.as_bytes(),
        Some(&RECOVERY_SALT),
        RecoveryUsbMode::HubOnly,
        "recovery_b",
    )
    .unwrap();
    let rec_footer = parse_avb_footer_header_info_any(&rec_b).unwrap();
    assert_eq!(rec_footer.header.alg_type, 2);
    assert_eq!(rec_footer.header.rollback_index, 0);

    // vbmeta_system_b and vbmeta_b are re-signed with testkey_rsa4096 and rollback_index 0.
    let vbs_b = read_gpt_part(&emmc.disk_path, &gpt_after, "vbmeta_system_b");
    verify_vbmeta_blob_with_avbpubkey(&vbs_b, &TESTKEY_RSA4096_AVB_PUBKEY).unwrap();
    assert_eq!(parse_avb_header_info(&vbs_b).unwrap().rollback_index, 0);
    assert_eq!(
        parse_vbmeta_system_hashtree(&vbs_b).unwrap().1,
        emmc.system_hashtree
    );

    let vb_b = read_gpt_part(&emmc.disk_path, &gpt_after, "vbmeta_b");
    assert!(avb_is_top_vbmeta_testkey_signed(&vb_b));
    assert_eq!(parse_avb_header_info(&vb_b).unwrap().rollback_index, 0);
    let chains = parse_vbmeta_chain_descs(&vb_b).unwrap();
    for part_name in ["vbmeta_system", "recovery"] {
        let chain = chains
            .iter()
            .find(|entry| entry.partition_name == part_name)
            .unwrap();
        assert_eq!(chain.public_key, TESTKEY_RSA4096_AVB_PUBKEY);
    }

    // system_b remains verbatim.
    let (sys_b, _) = read_lp_system(&emmc.disk_path, emmc.super_off, BootSlot::SlotB);
    assert!(sys_b == emmc.system_raw);

    // Moving off a non-testkey slot arms the recovery --wipe_data BCB.
    let expected_bcb = build_bcb_wipe_data(WIPE_DATA_BCB_REASON);
    let misc_after = read_gpt_part(&emmc.disk_path, &gpt_after, "misc");
    assert_eq!(&misc_after[..MISC_BCB_BYTES], &expected_bcb);

    // When vbmeta_a is already testkey-signed, Direct skips arming BCB unless wipe_data is set.
    let tmp_yellow = TempDir::new().unwrap();
    let yellow = build_synthetic_emmc(&tmp_yellow, 64 * 1024, false, true);
    let external_bcb = build_bcb_wipe_data("external");
    {
        let disk_rw = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&yellow.disk_path)
            .unwrap();
        write_bcb_wipe_data_at(&disk_rw, yellow.misc_off, "external").unwrap();
    }
    install_two_slot_with_options(
        &yellow.disk_path,
        Some(BootSlot::SlotA),
        BengalInstallMode::Direct,
        false,
        b"fake-qhen-init",
        &|| false,
    )
    .unwrap();
    let gpt_yellow = LoadedGpt::load_and_verify(&yellow.disk_path).unwrap();
    assert_eq!(
        &read_gpt_part(&yellow.disk_path, &gpt_yellow, "misc")[..MISC_BCB_BYTES],
        &external_bcb
    );

    // Explicit --wipe-data forces arming the BCB even on a testkey-signed slot.
    let tmp_forced = TempDir::new().unwrap();
    let forced = build_synthetic_emmc(&tmp_forced, 64 * 1024, false, true);
    install_two_slot_with_options(
        &forced.disk_path,
        Some(BootSlot::SlotA),
        BengalInstallMode::Direct,
        true,
        b"fake-qhen-init",
        &|| false,
    )
    .unwrap();
    let gpt_forced = LoadedGpt::load_and_verify(&forced.disk_path).unwrap();
    assert_eq!(
        &read_gpt_part(&forced.disk_path, &gpt_forced, "misc")[..MISC_BCB_BYTES],
        &expected_bcb
    );
}

#[test]
fn cli_action_flags_and_bengal_backend_scoping() {
    let install =
        Cli::try_parse_from(["qhen_unlock", "--install", "--no-reboot", "--wipe"]).unwrap();
    assert!(install.install && install.no_reboot && install.wipe);

    let status = Cli::try_parse_from(["qhen_unlock", "--status"]).unwrap();
    assert!(status.status);

    assert!(Cli::try_parse_from(["qhen_unlock"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "-i"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "-s"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "install"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "--install", "--status"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "--status", "--no-reboot"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "--status", "--wipe"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "--mark-successful"]).is_err());
    assert!(Cli::try_parse_from(["qhen_unlock", "--install", "--share-super"]).is_err());

    let backend = UnlockBackend::for_platform(Platform::Bengal);
    assert_eq!(backend.platform, Platform::Bengal);

    // --dry-run is accepted and leaves disk bytes untouched.
    let dry_run = Cli::try_parse_from(["qhen_unlock", "--install", "--dry-run"]).unwrap();
    assert!(dry_run.dry_run);

    let tmp = TempDir::new().unwrap();
    let emmc = build_synthetic_emmc(&tmp, 64 * 1024, false, true);
    let before = fs::read(&emmc.disk_path).unwrap();
    install_two_slot_with_full_options(
        &emmc.disk_path,
        Some(BootSlot::SlotA),
        BengalInstallMode::Direct,
        false,
        true,
        false,
        b"fake-qhen-init",
        &|| false,
    )
    .unwrap();
    let after = fs::read(&emmc.disk_path).unwrap();
    assert_eq!(before, after, "bengal --dry-run must not write any bytes");
}
