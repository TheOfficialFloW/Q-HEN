use qhen_avb::*;
use qhen_sys::{RpmbReader, write_be32, write_be64};

// Minimum valid PlayStation Portal rollback timestamp (2023-02-05 00:00:00 UTC).
const MIN_ROLLBACK_INDEX: u64 = 1_675_555_200;

#[test]
fn pubkey_fingerprints_and_kmtb_parse() {
    assert_eq!(
        hex_encode(&sha256_mem(&TESTKEY_RSA4096_AVB_PUBKEY)),
        AOSP_TESTKEY_RSA4096_SHA256
    );
    assert_eq!(
        hex_encode(&sha256_mem(TESTKEY_X509_PEM.as_bytes())),
        AOSP_TESTKEY_X509_SHA256
    );

    let mut kmtb = vec![0_u8; usize::from(KMTB_HALF_SECTOR_COUNT) * 256];
    kmtb[..13].copy_from_slice(KMTB_DEVINFO_MAGIC);
    kmtb[KMTB_IS_UNLOCKED_OFF] = 1;
    kmtb[KMTB_USER_PUBKEY_LEN_OFF..KMTB_USER_PUBKEY_LEN_OFF + 4]
        .copy_from_slice(&(TESTKEY_RSA4096_AVB_PUBKEY.len() as u32).to_le_bytes());
    kmtb[KMTB_USER_PUBKEY_OFF..KMTB_USER_PUBKEY_OFF + TESTKEY_RSA4096_AVB_PUBKEY.len()]
        .copy_from_slice(&TESTKEY_RSA4096_AVB_PUBKEY);
    kmtb[KMTB_ROLLBACK_INDEX_OFF..KMTB_ROLLBACK_INDEX_OFF + 8]
        .copy_from_slice(&MIN_ROLLBACK_INDEX.to_le_bytes());

    let parsed = parse_kmtb_device_info(&kmtb).unwrap();
    assert!(parsed.is_unlocked_with_testkey_rsa4096());
    assert_eq!(parsed.rollback_index[0], MIN_ROLLBACK_INDEX);
}

#[test]
fn padded_footer_layout_and_unsigned_headers() {
    let orig_img_sz = 8192_u64;
    let vb_start = orig_img_sz as usize;
    let mut vb_blob = vec![0_u8; AVB_HEADER_SIZE + 64];
    vb_blob[..4].copy_from_slice(AVB_IMAGE_MAGIC);
    write_be32(&mut vb_blob, 4, 1);
    write_be64(&mut vb_blob, 12, 0);
    write_be64(&mut vb_blob, 20, 64);
    write_be64(&mut vb_blob, 112, 42);
    vb_blob[128..141].copy_from_slice(b"avbtool 1.4.0");

    assert_eq!(
        parse_avb_header_info(&vb_blob).unwrap_err(),
        AvbError::CorruptData
    );
    assert_eq!(
        parse_avb_header_info_any(&vb_blob).unwrap().rollback_index,
        42
    );

    let mut padded = vec![0_u8; 24576];
    padded[vb_start..vb_start + vb_blob.len()].copy_from_slice(&vb_blob);
    let container_end = 16384_usize;
    let footer_off = container_end - AVB_FOOTER_SIZE;
    padded[footer_off..footer_off + 4].copy_from_slice(AVB_FOOTER_MAGIC);
    write_be32(&mut padded, footer_off + 4, 1);
    write_be64(&mut padded, footer_off + 12, orig_img_sz);
    write_be64(&mut padded, footer_off + 20, vb_start as u64);
    write_be64(&mut padded, footer_off + 28, vb_blob.len() as u64);

    assert_eq!(parse_avb_footer_layout(&padded), Err(AvbError::InvalidArg));
    assert_eq!(
        parse_avb_footer_layout_padded(&padded).unwrap(),
        (
            container_end,
            orig_img_sz,
            vb_start,
            vb_start + vb_blob.len()
        )
    );
}

struct MockRpmb {
    ptbl: Result<Vec<u8>, i32>,
    expected_kmtb_half_sec: u16,
    kmtb: Result<Vec<u8>, i32>,
}

impl RpmbReader for MockRpmb {
    fn read_half_sectors(&self, start_half_sector: u16, count: u16) -> Result<Vec<u8>, i32> {
        if start_half_sector == 0 && count == 1 {
            return self.ptbl.clone();
        }
        assert_eq!(start_half_sector, self.expected_kmtb_half_sec);
        assert_eq!(count, KMTB_HALF_SECTOR_COUNT);
        self.kmtb.clone()
    }
}

#[test]
fn rpmb_read_kmtb_ptbl_lookup_and_fallback() {
    let mut kmtb = vec![0_u8; KMTB_STATE_BYTES];
    kmtb[..13].copy_from_slice(KMTB_DEVINFO_MAGIC);
    kmtb[KMTB_IS_UNLOCKED_OFF] = 1;
    kmtb[KMTB_USER_PUBKEY_LEN_OFF..KMTB_USER_PUBKEY_LEN_OFF + 4]
        .copy_from_slice(&(TESTKEY_RSA4096_AVB_PUBKEY.len() as u32).to_le_bytes());
    kmtb[KMTB_USER_PUBKEY_OFF..KMTB_USER_PUBKEY_OFF + TESTKEY_RSA4096_AVB_PUBKEY.len()]
        .copy_from_slice(&TESTKEY_RSA4096_AVB_PUBKEY);

    // PTBL containing an unrelated entry followed by BTMK at 512-byte sector 0x0200 -> 0x0400.
    let mut ptbl = vec![0_u8; 256];
    ptbl[..4].copy_from_slice(b"PTBL");
    ptbl[12..16].copy_from_slice(&2_u32.to_le_bytes());
    ptbl[16..20].copy_from_slice(b"OTHR");
    ptbl[20..22].copy_from_slice(&0x0010_u16.to_le_bytes());
    ptbl[32..36].copy_from_slice(b"BTMK");
    ptbl[36..38].copy_from_slice(&0x0200_u16.to_le_bytes());

    let info = rpmb_read_device_info(&MockRpmb {
        ptbl: Ok(ptbl.clone()),
        expected_kmtb_half_sec: 0x0400,
        kmtb: Ok(kmtb.clone()),
    })
    .unwrap();
    assert!(info.check_unlocked_testkey_and_zero_rollback().is_ok());

    // BTMK with start_sec_512 == 0 falls back to default half-sector 0x03a8.
    ptbl[36..38].copy_from_slice(&0_u16.to_le_bytes());
    let raw = rpmb_read_kmtb_raw(&MockRpmb {
        ptbl: Ok(ptbl),
        expected_kmtb_half_sec: 0x03a8,
        kmtb: Ok(kmtb.clone()),
    })
    .unwrap();
    assert_eq!(raw.as_slice(), kmtb.as_slice());

    // PTBL read error and truncated PTBL both fall back to 0x03a8 without panicking.
    assert!(
        rpmb_read_kmtb_raw(&MockRpmb {
            ptbl: Err(libc::EIO),
            expected_kmtb_half_sec: 0x03a8,
            kmtb: Ok(kmtb.clone()),
        })
        .is_ok()
    );
    let mut short_ptbl = vec![0_u8; 20];
    short_ptbl[..4].copy_from_slice(b"PTBL");
    short_ptbl[12..16].copy_from_slice(&5_u32.to_le_bytes());
    assert!(
        rpmb_read_kmtb_raw(&MockRpmb {
            ptbl: Ok(short_ptbl),
            expected_kmtb_half_sec: 0x03a8,
            kmtb: Ok(kmtb),
        })
        .is_ok()
    );

    // Short KMTB response returns EIO.
    assert_eq!(
        rpmb_read_kmtb_raw(&MockRpmb {
            ptbl: Err(libc::EIO),
            expected_kmtb_half_sec: 0x03a8,
            kmtb: Ok(vec![0_u8; 1024]),
        }),
        Err(AvbError::Io(libc::EIO))
    );
}

struct MultiSectorPtblRpmb {
    ptbl_bytes: Vec<u8>,
    expected_kmtb_half_sec: u16,
    kmtb: Vec<u8>,
}

impl RpmbReader for MultiSectorPtblRpmb {
    fn read_half_sectors(&self, start_half_sector: u16, count: u16) -> Result<Vec<u8>, i32> {
        let start = usize::from(start_half_sector) * 256;
        let end = start + usize::from(count) * 256;
        if end <= self.ptbl_bytes.len() {
            return Ok(self.ptbl_bytes[start..end].to_vec());
        }
        assert_eq!(start_half_sector, self.expected_kmtb_half_sec);
        assert_eq!(count, KMTB_HALF_SECTOR_COUNT);
        Ok(self.kmtb.clone())
    }
}

#[test]
fn rpmb_read_kmtb_multi_sector_ptbl_and_nonzero_rollback() {
    let mut kmtb = vec![0_u8; KMTB_STATE_BYTES];
    kmtb[..13].copy_from_slice(KMTB_DEVINFO_MAGIC);
    kmtb[KMTB_IS_UNLOCKED_OFF] = 1;
    kmtb[KMTB_USER_PUBKEY_LEN_OFF..KMTB_USER_PUBKEY_LEN_OFF + 4]
        .copy_from_slice(&(TESTKEY_RSA4096_AVB_PUBKEY.len() as u32).to_le_bytes());
    kmtb[KMTB_USER_PUBKEY_OFF..KMTB_USER_PUBKEY_OFF + TESTKEY_RSA4096_AVB_PUBKEY.len()]
        .copy_from_slice(&TESTKEY_RSA4096_AVB_PUBKEY);
    kmtb[KMTB_ROLLBACK_INDEX_OFF..KMTB_ROLLBACK_INDEX_OFF + 8]
        .copy_from_slice(&MIN_ROLLBACK_INDEX.to_le_bytes());

    // 2048-byte PTBL (v0x00010200) with 18 entries; BTMK sits at index 17 (inside half-sector 1).
    let mut ptbl = vec![0_u8; 2048];
    ptbl[..4].copy_from_slice(b"PTBL");
    ptbl[4..8].copy_from_slice(&0x0001_0200_u32.to_le_bytes());
    ptbl[12..16].copy_from_slice(&18_u32.to_le_bytes());
    for idx in 0..17_usize {
        let off = 16 + idx * 16;
        ptbl[off..off + 4].copy_from_slice(b"OTHR");
        ptbl[off + 4..off + 6].copy_from_slice(&((idx + 1) as u16).to_le_bytes());
    }
    let btmk_off = 16 + 17 * 16;
    ptbl[btmk_off..btmk_off + 4].copy_from_slice(b"BTMK");
    ptbl[btmk_off + 4..btmk_off + 6].copy_from_slice(&0x0310_u16.to_le_bytes());
    ptbl[btmk_off + 6..btmk_off + 8].copy_from_slice(&0x0008_u16.to_le_bytes());

    let info = rpmb_read_device_info(&MultiSectorPtblRpmb {
        ptbl_bytes: ptbl,
        expected_kmtb_half_sec: 0x0620,
        kmtb,
    })
    .unwrap();
    assert!(info.check_unlocked_with_testkey().is_ok());
    assert!(info.check_unlocked_testkey_and_zero_rollback().is_err());
}

#[test]
fn rsa_sign_verify_and_tamper_detection() {
    let key4096 = AvbSigningKey::aosp_testkey_rsa4096().unwrap();
    assert_eq!(
        encode_avb_pubkey_from_rsa(&key4096.priv_key.to_public_key())
            .unwrap()
            .as_slice(),
        TESTKEY_RSA4096_AVB_PUBKEY.as_slice()
    );

    // Exercise both SHA256_RSA2048 (via a mock e=65537 key) and SHA256_RSA4096.
    let mock_rsa2048 = qhen_testutil::avb::mock_avb_rsa2048_key();
    let rsa2048_blob = avb_build_vbmeta_blob(
        &[],
        &AvbFooterSignSpec {
            key: Some(mock_rsa2048),
            ..Default::default()
        },
    )
    .unwrap();
    let rsa4096_blob = build_signed_vbmeta_blob(&[], 0, 0, true).unwrap();
    for (blob, pubkey) in [
        (rsa2048_blob, mock_rsa2048.pubkey_blob.as_slice()),
        (rsa4096_blob, TESTKEY_RSA4096_AVB_PUBKEY.as_slice()),
    ] {
        verify_vbmeta_blob_with_avbpubkey(&blob, pubkey).unwrap();
        let mut tampered = blob;
        tampered[AVB_HEADER_SIZE + 32] ^= 1;
        assert_eq!(
            verify_vbmeta_blob_with_avbpubkey(&tampered, pubkey),
            Err(AvbError::CorruptData)
        );
    }
}

#[test]
fn footer_resign_and_vbmeta_patching_roundtrip() {
    let salt = [0x5a_u8; 32];
    let mut part = vec![0_u8; 8 * 4096];
    for (idx, byte) in part[..8192].iter_mut().enumerate() {
        *byte = ((idx * 29 + 3) & 0xff) as u8;
    }
    let desc =
        avb_update_hash_footer_preserving_in_buf(&mut part, 8192, "init_boot", &salt, 0, &[])
            .unwrap();
    assert_eq!(
        parse_vbmeta_hash_desc(&part[8192..], "init_boot").unwrap(),
        desc
    );

    let key4096 = AvbSigningKey::aosp_testkey_rsa4096().unwrap();
    avb_resign_avbf_footer_with_key_in_buf(&mut part, "init_boot", 0, &key4096).unwrap();
    let footer = parse_avb_footer_header_info_any(&part).unwrap();
    assert_eq!(footer.header.alg_type, 2);

    let mut descs = encode_chain_partition_desc(2, "vbmeta_system", &[0x99_u8; 1032], 0);
    descs.extend_from_slice(&encode_hash_desc(&AvbHashDescInfo {
        digest: vec![0_u8; 32],
        ..desc.clone()
    }));
    let mut top = build_signed_vbmeta_blob(&descs, MIN_ROLLBACK_INDEX, 0, false).unwrap();
    top.resize(8192, 0);

    let patched =
        avb_build_patched_top_vbmeta_with_options(&top, &[desc.clone()], &[], Some(0)).unwrap();
    assert!(avb_is_top_vbmeta_testkey_signed(&patched));
    assert_eq!(parse_vbmeta_hash_desc(&patched, "init_boot").unwrap(), desc);
}

fn sample_hashtree(name: &str, digest_byte: u8) -> AvbHashtreeDescInfo {
    AvbHashtreeDescInfo {
        dm_verity_version: 1,
        image_size: 4096 * 16,
        tree_offset: 4096 * 16,
        tree_size: 4096,
        data_block_size: 4096,
        hash_block_size: 4096,
        hash_algorithm: "sha256".to_owned(),
        partition_name: name.to_owned(),
        salt: vec![0x11; 32],
        root_digest: vec![digest_byte; 32],
        ..Default::default()
    }
}

#[test]
fn vbmeta_system_with_drops_updates_drops_idempotently_and_validates() {
    let extra_hash = AvbHashDescInfo {
        image_size: 8192,
        hash_algorithm: "sha256".to_owned(),
        partition_name: "dtbo".to_owned(),
        salt: vec![0x22; 16],
        digest: vec![0x33; 32],
        flags: 0,
    };
    let mut descs = encode_hash_desc(&extra_hash);
    descs.extend_from_slice(&encode_hashtree_desc(&sample_hashtree("product", 0x01)));
    descs.extend_from_slice(&encode_hashtree_desc(&sample_hashtree("system", 0x02)));
    descs.extend_from_slice(&encode_hashtree_desc(&sample_hashtree("system_ext", 0x03)));
    let src = build_signed_vbmeta_blob(&descs, MIN_ROLLBACK_INDEX, 0, false).unwrap();

    let new_system = sample_hashtree("system", 0xaa);
    let dropped = avb_build_patched_vbmeta_system_with_drops(
        &src,
        &[&new_system],
        &["product", "system_ext"],
        Some(MIN_ROLLBACK_INDEX),
        65536,
    )
    .unwrap();
    verify_vbmeta_blob_with_avbpubkey(&dropped, &TESTKEY_RSA4096_AVB_PUBKEY).unwrap();
    assert_eq!(
        parse_vbmeta_hash_descs(&dropped).unwrap(),
        vec![extra_hash.clone()]
    );
    assert_eq!(
        parse_vbmeta_hashtree_descs(&dropped).unwrap(),
        vec![new_system.clone()]
    );

    // Dropping names that are already absent succeeds idempotently (GSI-to-GSI reflash).
    let newer_system = sample_hashtree("system", 0xbb);
    let reflashed = avb_build_patched_vbmeta_system_with_drops(
        &dropped,
        &[&newer_system],
        &["product", "system_ext"],
        None,
        65536,
    )
    .unwrap();
    assert_eq!(
        parse_vbmeta_hashtree_descs(&reflashed).unwrap(),
        vec![newer_system]
    );
    assert_eq!(
        parse_vbmeta_hash_descs(&reflashed).unwrap(),
        vec![extra_hash]
    );

    // Invalid drop arguments must be rejected.
    for bad_drops in [&[""][..], &["system"][..], &["product", "product"][..]] {
        assert_eq!(
            avb_build_patched_vbmeta_system_with_drops(
                &src,
                &[&new_system],
                bad_drops,
                None,
                65536
            ),
            Err(AvbError::InvalidArg),
            "expected InvalidArg for {bad_drops:?}"
        );
    }
    let new_product = sample_hashtree("product", 0xcc);
    assert_eq!(
        avb_build_patched_vbmeta_system_with_drops(
            &src,
            &[&new_system, &new_product],
            &["product"],
            None,
            65536,
        ),
        Err(AvbError::InvalidArg)
    );

    // Duplicate HASHTREE entry for a dropped partition is rejected as CorruptData.
    let mut dup_descs = descs.clone();
    dup_descs.extend_from_slice(&encode_hashtree_desc(&sample_hashtree("product", 0x04)));
    let dup_src = build_signed_vbmeta_blob(&dup_descs, MIN_ROLLBACK_INDEX, 0, false).unwrap();
    assert_eq!(
        avb_build_patched_vbmeta_system_with_drops(
            &dup_src,
            &[&new_system],
            &["product"],
            None,
            65536,
        ),
        Err(AvbError::CorruptData)
    );

    // Duplicate system HASHTREE entry is rejected by the flexible signer as CorruptData.
    let mut dup_sys_descs = descs;
    dup_sys_descs.extend_from_slice(&encode_hashtree_desc(&sample_hashtree("system", 0x05)));
    let dup_sys_src =
        build_signed_vbmeta_blob(&dup_sys_descs, MIN_ROLLBACK_INDEX, 0, false).unwrap();
    assert_eq!(
        avb_build_patched_vbmeta_system_flexible(&dup_sys_src, &[&new_system], None, 65536),
        Err(AvbError::CorruptData)
    );
}
