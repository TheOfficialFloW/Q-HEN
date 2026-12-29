use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use qhen_avb::{
    AvbFooterSignSpec, AvbHashDescInfo, avb_build_vbmeta_blob,
    avb_update_hash_footer_preserving_in_buf, encode_hash_desc,
};
use qhen_ota::{
    InstallOpType, OtaError, OtaPackage, decode_b64_sha256, is_valid_part_name, parse_crau_header,
    pre_device_matches,
};
use qhen_testutil::ota::{OtaPartSpec, build_ota_payload, wrap_ota_zip};
use tempfile::TempDir;

fn build_synthetic_ota_zip(
    dir: &Path,
    name: &str,
    parts: &[OtaPartSpec<'_>],
    tamper_file_hash: bool,
) -> (PathBuf, Vec<Vec<u8>>) {
    build_synthetic_ota_zip_with_metadata(
        dir,
        name,
        parts,
        tamper_file_hash,
        Some("pre-device=bengal_515\nota-type=AB\n"),
    )
}

fn build_synthetic_ota_zip_with_metadata(
    dir: &Path,
    name: &str,
    parts: &[OtaPartSpec<'_>],
    tamper_file_hash: bool,
    metadata: Option<&str>,
) -> (PathBuf, Vec<Vec<u8>>) {
    let (payload, props, expected_images) = build_ota_payload(parts, "", tamper_file_hash);
    let zip_bytes = wrap_ota_zip(&payload, &props, metadata, false, true);
    let zip_path = dir.join(name);
    fs::write(&zip_path, &zip_bytes).unwrap();
    (zip_path, expected_images)
}

#[test]
fn crau_and_name_validators() {
    assert!(is_valid_part_name("system"));
    assert!(is_valid_part_name("vendor_dlkm"));
    assert!(!is_valid_part_name(""));
    assert!(!is_valid_part_name("boot_a"));
    assert!(!is_valid_part_name("bad/name"));

    let digest = [0x42_u8; 32];
    assert_eq!(decode_b64_sha256(&BASE64.encode(digest)).unwrap(), digest);
    assert!(decode_b64_sha256("AA==").is_err());

    let mut hdr = Vec::new();
    hdr.extend_from_slice(b"CrAU");
    hdr.extend_from_slice(&2_u64.to_be_bytes());
    hdr.extend_from_slice(&128_u64.to_be_bytes());
    hdr.extend_from_slice(&64_u32.to_be_bytes());
    let parsed = parse_crau_header(&hdr, 1024).unwrap();
    assert_eq!(parsed.metadata_size().unwrap(), 24 + 128);
    assert_eq!(parsed.metadata_with_sig_size().unwrap(), 24 + 128 + 64);

    hdr[0] = b'X';
    assert!(parse_crau_header(&hdr, 1024).is_err());
}

#[test]
fn ota_open_verify_extract_slice_and_avb_inspection() {
    let tmp = TempDir::new().unwrap();

    // Build signed top vbmeta + footer-backed boot partition.
    let mock_rsa2048 = qhen_testutil::avb::mock_avb_rsa2048_key();
    let boot_hash = AvbHashDescInfo {
        image_size: 8192,
        hash_algorithm: "sha256".to_owned(),
        partition_name: "boot".to_owned(),
        salt: vec![0x77; 16],
        digest: vec![0x88; 32],
        flags: 0,
    };
    let mut vb_blob = avb_build_vbmeta_blob(
        &encode_hash_desc(&boot_hash),
        &AvbFooterSignSpec {
            key: Some(mock_rsa2048),
            rollback_index: 5,
            rollback_index_location: 0,
            flags: 0,
            ..AvbFooterSignSpec::default()
        },
    )
    .unwrap();
    vb_blob.resize(8192, 0);

    let mut rec_img = vec![0x33_u8; 4 * 4096];
    avb_update_hash_footer_preserving_in_buf(&mut rec_img, 4096, "recovery", &[0x99; 16], 0, &[])
        .unwrap();

    // Create > 32 ops in system to exercise parallel/pipelined batching too.
    let mut sys_ops = Vec::new();
    for i in 0..36_u8 {
        let kind = match i % 4 {
            0 => InstallOpType::Replace,
            1 => InstallOpType::ReplaceBz,
            2 => InstallOpType::ReplaceXz,
            _ => InstallOpType::Zero,
        };
        let chunk = if kind == InstallOpType::Zero {
            vec![0_u8; 4096]
        } else {
            vec![i.wrapping_add(1); 4096]
        };
        sys_ops.push((kind, chunk));
    }

    let (zip_path, expected) = build_synthetic_ota_zip(
        tmp.path(),
        "ota.zip",
        &[
            OtaPartSpec {
                name: "recovery",
                is_dynamic: false,
                ops: vec![(InstallOpType::ReplaceXz, rec_img.clone())],
            },
            OtaPartSpec {
                name: "vbmeta",
                is_dynamic: false,
                ops: vec![(InstallOpType::Replace, vb_blob.clone())],
            },
            OtaPartSpec {
                name: "system",
                is_dynamic: true,
                ops: sys_ops,
            },
        ],
        false,
    );

    let pkg = OtaPackage::open(&zip_path).unwrap();
    assert!(pkg.is_payload_stored());
    assert!(pkg.vbmeta_avb.is_some());
    assert_eq!(pkg.vbmeta_avb.as_ref().unwrap().rollback_index, 5);
    // Dynamic partitions sorted before physical partitions in full open().
    assert_eq!(pkg.parts[0].name, "system");
    assert!(pkg.parts[0].is_dynamic);

    let rec_part = pkg.find_part("recovery").unwrap();
    assert_eq!(pkg.reconstruct_partition(rec_part).unwrap(), rec_img);
    let rec_avb = pkg.inspect_partition_avb_header(rec_part).unwrap().unwrap();
    assert_eq!(rec_avb.alg_type, 0);

    let sys_part = pkg.find_part("system").unwrap();
    let mut extracted = Cursor::new(Vec::new());
    let op_hashes = pkg
        .extract_part_and_op_hashes(sys_part, &mut extracted)
        .unwrap();
    assert_eq!(op_hashes.len(), 36);
    assert_eq!(extracted.into_inner(), expected[2]);

    let slice = pkg.read_partition_slice(sys_part, 4096, 8192).unwrap();
    assert_eq!(slice, expected[2][4096..12288]);

    let insp = OtaPackage::open_inspect(&zip_path).unwrap();
    assert_eq!(insp.parts.len(), 3);
    assert_eq!(insp.pre_device.as_deref(), Some("bengal_515"));
}

#[test]
fn ota_pre_device_parsing_and_expected_device_validation() {
    assert!(pre_device_matches("bengal_515", &["bengal_515"]));
    assert!(pre_device_matches(
        "other_device, bengal_515",
        &["bengal_515"]
    ));
    assert!(pre_device_matches(
        "other_device|bengal_515",
        &["bengal_515"]
    ));
    assert!(pre_device_matches(
        "other_device | bengal_515",
        &["bengal_515"]
    ));
    assert!(!pre_device_matches("other_device|third", &["bengal_515"]));
    assert!(!pre_device_matches("other_device", &["bengal_515"]));
    assert!(!pre_device_matches(" , ", &["bengal_515"]));

    let tmp = TempDir::new().unwrap();
    let boot_part = [OtaPartSpec::replace_padded("boot", false, &[0x22; 4096])];

    let (other_zip, _) = build_synthetic_ota_zip_with_metadata(
        tmp.path(),
        "other.zip",
        &boot_part,
        false,
        Some("pre-device=other_device\nota-type=AB\n"),
    );
    let insp = OtaPackage::open_inspect(&other_zip).unwrap();
    assert_eq!(insp.pre_device.as_deref(), Some("other_device"));
    // Unfiltered open() accepts any device and exposes pre_device to the caller.
    let any_pkg = OtaPackage::open(&other_zip).unwrap();
    assert_eq!(any_pkg.pre_device.as_deref(), Some("other_device"));
    assert!(OtaPackage::open_with_expected_devices(&other_zip, Some(&["other_device"])).is_ok());
    assert!(matches!(
        OtaPackage::open_with_expected_devices(&other_zip, Some(&["bengal_515"])),
        Err(OtaError::InvalidManifest(_))
    ));

    let (multi_zip, _) = build_synthetic_ota_zip_with_metadata(
        tmp.path(),
        "multi.zip",
        &boot_part,
        false,
        Some("pre-device=bengal_515, other_device\nota-type=AB\n"),
    );
    assert!(OtaPackage::open_with_expected_devices(&multi_zip, Some(&["other_device"])).is_ok());
    assert!(OtaPackage::open_with_expected_devices(&multi_zip, Some(&["other"])).is_err());

    let (no_pre_zip, _) = build_synthetic_ota_zip_with_metadata(
        tmp.path(),
        "no_pre.zip",
        &boot_part,
        false,
        Some("ota-type=AB\n"),
    );
    assert_eq!(OtaPackage::open(&no_pre_zip).unwrap().pre_device, None);
    assert!(OtaPackage::open_with_expected_devices(&no_pre_zip, Some(&["bengal_515"])).is_err());

    let (no_meta_zip, _) =
        build_synthetic_ota_zip_with_metadata(tmp.path(), "no_meta.zip", &boot_part, false, None);
    assert_eq!(
        OtaPackage::open_inspect(&no_meta_zip).unwrap().pre_device,
        None
    );
    assert!(OtaPackage::open(&no_meta_zip).is_err());
}

#[test]
fn ota_open_rejects_tampered_file_hash() {
    let tmp = TempDir::new().unwrap();
    let (bad_zip, _) = build_synthetic_ota_zip(
        tmp.path(),
        "tampered.zip",
        &[OtaPartSpec::replace_padded("boot", false, &[0x11; 4096])],
        true,
    );
    let err = OtaPackage::open(&bad_zip).err().unwrap();
    assert!(matches!(err, OtaError::Integrity(_)));
}
