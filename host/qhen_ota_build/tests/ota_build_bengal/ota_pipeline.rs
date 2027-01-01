//! Integration tests for qhen_ota_build::ota (patch, avb, zip_sign, and build).

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use crate::common::{
    SyntheticPartSpec, TEST_AVB_RELEASE, VbmetaPairSpec, assert_images_match_ota_system_pair,
    build_ext4_image_from_files, build_synthetic_stock_system_img, make_hashtree_template,
    make_single_cert_zip, pack_firmware_dir_images, padded_stock_cil, read_ota_system_product_prop,
    reconstruct_ota_part, sorted_dir_file_names, verify_ota_zip_whole_file,
    write_footered_ext4_part, write_hash_footered_blob, write_signed_vbmeta_pair,
    write_synthetic_custom_gsi_system_img, write_synthetic_init_boot_img, write_synthetic_ota_zip,
    write_synthetic_recovery_img,
};
use der::{Decode as _, Encode as _};
use qhen_avb::{
    AvbDescIter, AvbPropDesc, AvbSigningKey, TESTKEY_RSA4096_AVB_PUBKEY, TESTKEY_X509_PEM,
    avb_verify_hashtree_footer_desc, avb_verify_image_file, normalize_x509_cert_pem_strict,
    parse_avb_footer_header_info_any, parse_avb_header_info_any, parse_avb_sections,
    parse_prop_desc_entry, parse_vbmeta_chain_descs, sha256_mem,
};
use qhen_bootimg::decode_init_boot_cpio;
use qhen_ext4::Ext4Fs;
use qhen_ota::OtaPackage;
use qhen_ota_build::avb::{
    HashFooterSignOpts, build_ordered_unsigned_vbmeta, erase_avb_footer,
    read_footer_hash_and_props, read_footer_hashtree_and_props_file, read_footer_vbmeta_blob_file,
    require_zero_vbmeta_flags, verify_vbmeta_excludes_partitions,
};
use qhen_ota_build::firmware::FirmwareSource;
use qhen_ota_build::ota::build::{
    GSI_DEFAULT_ZERO_PARTS, GsiOtaConfig, OTA_MAX_TIMESTAMP, OtaBuildConfig, build_ota,
    build_ota_with_init, extract_firmware_partitions_from_ota, read_input_manifest_and_extras,
    resolve_gsi_ota_selection_inputs,
};
use qhen_ota_build::ota::patch::{
    PLAT_SEPOLICY_CIL_PATH, PLAT_SEPOLICY_SHA256_PATH, PRODUCT_AB_OTA_PARTITIONS_KEY,
    SYSTEM_BUILD_PROP_PATH, SYSTEM_OTACERTS_PATH, SYSTEM_PRODUCT_BUILD_PROP_PATH,
    SystemAvbTemplate, SystemPatchConfig, ensure_build_prop_kv_text,
    finalize_precompiled_system_img, merge_otacerts_zip, normalize_cert_pem, patch_init_boot_img,
    patch_recovery_img, patch_system_img, verify_system_ext4_contents,
    verify_system_ota_downgrade_prop, zip_contains_cert_sha256,
};
use qhen_ota_build::ota::zip_sign::sign_ota_zip_in_place;
use qhen_ota_build::platform::{BENGAL, verify_firmware_matches_target};
use qhen_sys::Platform;
use rsa::pkcs1v15::SigningKey as RsaPkcs1SigningKey;
use rsa::pkcs8::EncodePublicKey;
use sha2::Sha256;
use spki::SubjectPublicKeyInfoOwned;
use tempfile::tempdir;
use x509_cert::builder::{Builder as _, CertificateBuilder, profile};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn read_zip_entry(zip_path: &Path, entry_name: &str) -> Vec<u8> {
    let mut archive = ZipArchive::new(File::open(zip_path).unwrap()).unwrap();
    let mut entry = archive.by_name(entry_name).unwrap();
    let mut out = Vec::new();
    entry.read_to_end(&mut out).unwrap();
    out
}

fn normalized_testkey_cert() -> Vec<u8> {
    let strict = normalize_x509_cert_pem_strict(TESTKEY_X509_PEM.as_bytes()).unwrap();
    normalize_cert_pem(&strict).unwrap()
}

#[test]
fn merge_otacerts_and_build_prop_kv_helpers() {
    let cert_a = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let cert_b = b"-----BEGIN CERTIFICATE-----\r\nBBBB\r\n-----END CERTIFICATE-----\r\n";
    let cert_b_norm = b"-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n";

    let existing = make_single_cert_zip("releasekey.x509.pem", cert_a);
    let (replaced, _) =
        merge_otacerts_zip(Some(&existing), cert_b, "testkey.x509.pem", false).unwrap();
    assert!(!zip_contains_cert_sha256(&replaced, &sha256_mem(cert_a)).unwrap());
    assert!(zip_contains_cert_sha256(&replaced, &sha256_mem(cert_b_norm)).unwrap());

    let (updated, changed) = ensure_build_prop_kv_text("foo=1\nbar=2\nbar=9\n", "bar", "42");
    assert!(changed);
    assert_eq!(updated, "foo=1\nbar=42\n");
    let (_, changed_again) = ensure_build_prop_kv_text(&updated, "bar", "42");
    assert!(!changed_again);
}

#[test]
fn patch_system_init_boot_and_recovery_imgs_and_verify_avb() {
    let tmp = tempdir().unwrap();
    let stock_cert = b"-----BEGIN CERTIFICATE-----\nSTOCKCERT\n-----END CERTIFICATE-----\n";
    let stock_zip = make_single_cert_zip("releasekey.x509.pem", stock_cert);
    let testkey_cert = normalized_testkey_cert();

    let orig_cil = padded_stock_cil();
    let raw_sys = build_ext4_image_from_files(
        tmp.path(),
        "patch_sys",
        512 * 1024,
        &[
            (SYSTEM_OTACERTS_PATH, &stock_zip),
            (
                SYSTEM_BUILD_PROP_PATH,
                b"ro.debuggable=0\nservice.adb.root=0\nro.system.build.date.utc=1737009991\n",
            ),
            (
                SYSTEM_PRODUCT_BUILD_PROP_PATH,
                b"ro.product.product.name=gsi_arm64\n",
            ),
            (PLAT_SEPOLICY_CIL_PATH, orig_cil.as_bytes()),
            (
                PLAT_SEPOLICY_SHA256_PATH,
                b"2222222222222222222222222222222222222222222222222222222222222222\n",
            ),
        ],
    );
    let sys_path = tmp.path().join("system.img");
    fs::write(&sys_path, &raw_sys).unwrap();

    let mut tpl_ht = make_hashtree_template("system", raw_sys.len() as u64, 0x3C);
    tpl_ht.root_digest.clear();
    let cfg = SystemPatchConfig {
        custom_cert_pem: &testkey_cert,
        custom_cert_name: "testkey.x509.pem",
        stock_ab_ota_partitions: Some("system,vendor,vbmeta"),
        avb_template: Some(SystemAvbTemplate {
            hashtree: &tpl_ht,
            props: &[AvbPropDesc {
                key: "com.android.build.system.os_version".to_owned(),
                value: "15".to_owned(),
            }],
            release_string: "avbtool 1.2.0",
        }),
    };
    let info = patch_system_img(&sys_path, None, &cfg).unwrap();
    assert_eq!(info.clean_fs_bytes, raw_sys.len() as u64);
    assert_eq!(info.system_utc, Some(1_737_009_991));

    let (sys_footer, ht_desc, _props) =
        read_footer_hashtree_and_props_file(&sys_path, "system").unwrap();
    assert_eq!(ht_desc.salt, tpl_ht.salt);
    assert_eq!(sys_footer.header.release_string, "avbtool 1.2.0");
    avb_verify_image_file(&sys_path, None, &[]).unwrap();
    let expected_ht = info.hashtree.as_ref().expect("patched hashtree descriptor");
    assert_eq!(expected_ht, &ht_desc);
    avb_verify_hashtree_footer_desc(&sys_path, None, expected_ht).unwrap();
    let mut bad_ht = expected_ht.clone();
    bad_ht.root_digest[0] ^= 0x01;
    assert!(avb_verify_hashtree_footer_desc(&sys_path, None, &bad_ht).is_err());
    let mut bad_size_ht = expected_ht.clone();
    bad_size_ht.image_size += 4096;
    assert!(avb_verify_hashtree_footer_desc(&sys_path, None, &bad_size_ht).is_err());

    let fs_ro = Ext4Fs::open(&sys_path).unwrap();
    verify_system_ota_downgrade_prop(&fs_ro).unwrap();
    let prop_patched = String::from_utf8(fs_ro.read_file(SYSTEM_BUILD_PROP_PATH).unwrap()).unwrap();
    assert!(prop_patched.contains("ro.debuggable=0\n"));
    let prod_text =
        String::from_utf8(fs_ro.read_file(SYSTEM_PRODUCT_BUILD_PROP_PATH).unwrap()).unwrap();
    assert!(prod_text.contains(&format!(
        "{PRODUCT_AB_OTA_PARTITIONS_KEY}=system,vendor,vbmeta\n"
    )));
    drop(fs_ro);

    // Unfootered system.img without a stock AVB hashtree template must fail cleanly, and
    // finalize_precompiled_system_img attaches a valid AVB footer without modifying ext4 bytes.
    let sys_no_adb = tmp.path().join("system_noadb.img");
    fs::write(&sys_no_adb, &raw_sys).unwrap();
    let cfg_missing_tpl = SystemPatchConfig {
        custom_cert_pem: &testkey_cert,
        custom_cert_name: "testkey.x509.pem",
        stock_ab_ota_partitions: None,
        avb_template: None,
    };
    assert!(patch_system_img(&sys_no_adb, None, &cfg_missing_tpl).is_err());
    let cfg_noadb = SystemPatchConfig {
        avb_template: cfg.avb_template,
        ..cfg_missing_tpl
    };
    patch_system_img(&sys_no_adb, None, &cfg_noadb).unwrap();
    let fs_noadb = Ext4Fs::open_read_only(&sys_no_adb).unwrap();
    let prop_noadb =
        String::from_utf8(fs_noadb.read_file(SYSTEM_BUILD_PROP_PATH).unwrap()).unwrap();
    assert!(prop_noadb.contains("ro.debuggable=0\n"));
    drop(fs_noadb);

    erase_avb_footer(&sys_no_adb).unwrap();
    assert!(finalize_precompiled_system_img(&sys_no_adb, None, &cfg_missing_tpl).is_err());
    let precompiled_clean = fs::read(&sys_no_adb).unwrap();
    let pre_info = finalize_precompiled_system_img(&sys_no_adb, None, &cfg_noadb).unwrap();
    let finalized_bytes = fs::read(&sys_no_adb).unwrap();
    assert_eq!(
        &finalized_bytes[..precompiled_clean.len()],
        precompiled_clean.as_slice()
    );
    avb_verify_image_file(&sys_no_adb, None, &[]).unwrap();
    avb_verify_hashtree_footer_desc(&sys_no_adb, None, pre_info.hashtree.as_ref().unwrap())
        .unwrap();

    // init_boot patching preserves /init.stock and the stock AVB release string.
    let stock_init = b"\x7fELF_STOCK_INIT_BODY".to_vec();
    let init_path = tmp.path().join("init_boot.img");
    write_synthetic_init_boot_img(
        &init_path,
        &stock_init,
        &[AvbPropDesc {
            key: "com.android.build.init_boot.security_patch".to_owned(),
            value: "2026-09-05".to_owned(),
        }],
        "avbtool 1.2.0",
    );
    let custom_init = b"\x7fELF_CUSTOM_QHEN_INIT";
    assert_eq!(
        patch_init_boot_img(&init_path, custom_init, None).unwrap(),
        128 * 1024
    );
    let patched_init = fs::read(&init_path).unwrap();
    let (init_footer, _, _) = read_footer_hash_and_props(&patched_init, "init_boot").unwrap();
    assert_eq!(init_footer.header.release_string, "avbtool 1.2.0");
    let (_, _, init_entries) = decode_init_boot_cpio(&patched_init, "init_boot").unwrap();
    assert_eq!(
        init_entries
            .iter()
            .find(|entry| entry.name == "init")
            .unwrap()
            .data,
        custom_init
    );
    assert_eq!(
        init_entries
            .iter()
            .find(|entry| entry.name == "init.stock")
            .unwrap()
            .data,
        stock_init
    );

    // Unsigned recovery patching for bengal USB mode.
    let bengal_usb = BENGAL.recovery_usb_mode;
    let rec_props = [AvbPropDesc {
        key: "com.android.build.recovery.fingerprint".to_owned(),
        value: "sony/bengal_515:13/test".to_owned(),
    }];
    let rec_unsigned = tmp.path().join("rec_u.img");
    write_synthetic_recovery_img(
        &rec_unsigned,
        &stock_zip,
        &rec_props,
        None,
        TEST_AVB_RELEASE,
    );
    patch_recovery_img(
        &rec_unsigned,
        &testkey_cert,
        "testkey.x509.pem",
        None,
        bengal_usb,
    )
    .unwrap();

    // Check ordered unsigned vbmeta preserves property descriptors cleanly.
    let rec_vb = read_footer_vbmeta_blob_file(&rec_unsigned, "recovery").unwrap();
    let built_vb = build_ordered_unsigned_vbmeta(
        &rec_vb,
        &["vbmeta_system"],
        &[],
        &[("recovery", rec_vb.as_slice())],
    )
    .unwrap();
    let built_vb_path = tmp.path().join("built_vb.img");
    fs::write(&built_vb_path, &built_vb).unwrap();
    verify_vbmeta_excludes_partitions(&built_vb_path, "built_vb", &["system_ext"]).unwrap();
    let secs = parse_avb_sections(&built_vb).unwrap();
    let mut iter = AvbDescIter::new(secs.descs);
    let mut prop_keys = Vec::new();
    while let Some((tag, next_bytes, entry)) = iter.next_desc().unwrap() {
        if let Some(prop) = parse_prop_desc_entry(tag, next_bytes, entry) {
            prop_keys.push(prop.key);
        }
    }
    assert!(prop_keys.contains(&"com.android.build.recovery.fingerprint".to_owned()));

    let mut hdr = parse_avb_header_info_any(&built_vb).unwrap();
    require_zero_vbmeta_flags(&hdr, "built_vb").unwrap();
    hdr.flags = 1;
    assert!(require_zero_vbmeta_flags(&hdr, "built_vb").is_err());
}

#[test]
fn whole_file_zip_signing_supports_sha1_and_sha256_and_detects_tampering() {
    let tmp = tempdir().unwrap();
    let write_unsigned_zip = |path: &Path, otacert: Option<&[u8]>| {
        let mut writer = ZipWriter::new(File::create(path).unwrap());
        let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer
            .start_file("META-INF/com/android/metadata", stored)
            .unwrap();
        writer.write_all(b"ota-type=AB\n").unwrap();
        if let Some(cert_bytes) = otacert {
            let deflated =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            writer
                .start_file("META-INF/com/android/otacert", deflated)
                .unwrap();
            writer.write_all(cert_bytes).unwrap();
        }
        writer.finish().unwrap();
    };

    let key = AvbSigningKey::aosp_ota_testkey().unwrap();
    let testkey_pem = normalize_x509_cert_pem_strict(TESTKEY_X509_PEM.as_bytes()).unwrap();
    let sha1_zip = tmp.path().join("sha1.zip");
    write_unsigned_zip(&sha1_zip, Some(&testkey_pem));
    sign_ota_zip_in_place(&sha1_zip, TESTKEY_X509_PEM.as_bytes(), &key.priv_key).unwrap();
    verify_ota_zip_whole_file(&sha1_zip, Some(TESTKEY_X509_PEM.as_bytes())).unwrap();

    let mut tampered = fs::read(&sha1_zip).unwrap();
    tampered[0] ^= 0xFF;
    let tampered_path = tmp.path().join("tampered.zip");
    fs::write(&tampered_path, &tampered).unwrap();
    assert!(verify_ota_zip_whole_file(&tampered_path, None).is_err());

    let spki_der = key.priv_key.to_public_key().to_public_key_der().unwrap();
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes()).unwrap();
    let cert_profile = profile::cabf::Root::new(
        false,
        <Name as std::str::FromStr>::from_str("CN=Q-HEN Test,O=Q-HEN,C=US").unwrap(),
    )
    .unwrap();
    let cert = CertificateBuilder::new(
        cert_profile,
        SerialNumber::from(7_u32),
        Validity::from_now(Duration::from_secs(3600)).unwrap(),
        spki,
    )
    .unwrap()
    .build(&RsaPkcs1SigningKey::<Sha256>::new(key.priv_key.clone()))
    .unwrap();
    let raw_pem = der::pem::encode_string(
        "CERTIFICATE",
        der::pem::LineEnding::LF,
        &cert.to_der().unwrap(),
    )
    .unwrap();
    let pem = normalize_x509_cert_pem_strict(raw_pem.as_bytes()).unwrap();

    // In-place signing rejects archives missing or mismatching otacert, and signs matching ones.
    let missing_cert_zip = tmp.path().join("missing_cert.zip");
    write_unsigned_zip(&missing_cert_zip, None);
    assert!(sign_ota_zip_in_place(&missing_cert_zip, &pem, &key.priv_key).is_err());

    let sha256_zip = tmp.path().join("sha256.zip");
    write_unsigned_zip(&sha256_zip, Some(&pem));
    assert!(
        sign_ota_zip_in_place(&sha256_zip, TESTKEY_X509_PEM.as_bytes(), &key.priv_key).is_err()
    );
    sign_ota_zip_in_place(&sha256_zip, &pem, &key.priv_key).unwrap();
    verify_ota_zip_whole_file(&sha256_zip, Some(&pem)).unwrap();
}

#[test]
fn build_and_verify_stock_and_gsi_ota_modes() {
    let tmp = tempdir().unwrap();
    let img_dir = tmp.path().join("e2e_imgs");
    fs::create_dir_all(&img_dir).unwrap();

    let stock_cert = b"-----BEGIN CERTIFICATE-----\nSTOCKCERT\n-----END CERTIFICATE-----\n";
    let stock_otacerts = make_single_cert_zip("releasekey.x509.pem", stock_cert);
    // Use a distinct mock RSA-2048 AVB key to simulate a stock chain key.
    let chain_key = qhen_testutil::avb::mock_avb_rsa2048_key();
    let top_key = AvbSigningKey::aosp_testkey_rsa4096().unwrap();

    let prod_path = img_dir.join("product.img");
    let sysext_path = img_dir.join("system_ext.img");
    let vendor_path = img_dir.join("vendor.img");
    let init_path = img_dir.join("init_boot.img");
    let rec_path = img_dir.join("recovery.img");
    let boot_path = img_dir.join("boot.img");
    let gsi_sys_path = img_dir.join("gsi_sys.img");

    let release = "avbtool 1.2.0";
    // (partition_name, prop_path, prop_body, avb_salt_byte, os_version)
    let ext4_parts: [(&str, &str, &[u8], u8, &str); 3] = [
        (
            "product",
            "/etc/build.prop",
            b"ro.product.ab_ota_partitions=system,product,system_ext,vendor,abl,boot,init_boot,recovery,vbmeta,vbmeta_system\n",
            0x4D,
            "15",
        ),
        (
            "system_ext",
            "/etc/build.prop",
            b"ro.system_ext.build.version.release=15\n",
            0x5E,
            "15",
        ),
        (
            "vendor",
            "/build.prop",
            b"ro.product.vendor.device=bengal_515\nro.board.platform=bengal\n",
            0x6F,
            "13",
        ),
    ];
    let sys_path = std::thread::scope(|scope| {
        let sys_job = scope.spawn(|| {
            build_synthetic_stock_system_img(&img_dir, "e2e_sys", &stock_otacerts, "8.0.0", release)
        });
        for &(name, prop_path, prop_body, salt_byte, os_ver) in &ext4_parts {
            let img_dir = &img_dir;
            scope.spawn(move || {
                write_footered_ext4_part(
                    img_dir,
                    name,
                    &[(prop_path, prop_body)],
                    salt_byte,
                    Some(os_ver),
                    release,
                );
            });
        }
        scope.spawn(|| {
            write_synthetic_init_boot_img(&init_path, b"\x7fELF_STOCK_INIT", &[], release);
        });
        scope.spawn(|| {
            let rec_sign = HashFooterSignOpts {
                key: chain_key,
                rollback_index: 123,
                rollback_index_location: 1,
            };
            write_synthetic_recovery_img(&rec_path, &stock_otacerts, &[], Some(&rec_sign), release);
        });
        scope.spawn(|| {
            write_hash_footered_blob(&boot_path, "boot", &[0x6B_u8; 8192], 0x1B, release);
        });
        scope.spawn(|| {
            write_synthetic_custom_gsi_system_img(
                &img_dir,
                &gsi_sys_path,
                b"ro.build.version.release=15\nro.system.build.fingerprint=google/gsi_arm64/15\n\
                  ro.system.build.version.release=15\nro.build.version.security_patch=2026-10-05\n\
                  ro.system.build.date.utc=1792000000\n",
            );
        });
        sys_job.join().unwrap()
    });

    let (vbs_path, vb_path) = write_signed_vbmeta_pair(
        &img_dir,
        &VbmetaPairSpec {
            vbs_key: chain_key,
            top_key: &top_key,
            recovery_key: chain_key,
            vbs_rollback_index: 0,
            rollback_index: 123,
            release_string: release,
            vbs_parts: &[
                (&prod_path, "product"),
                (&sys_path, "system"),
                (&sysext_path, "system_ext"),
            ],
            vb_parts: &[(&init_path, "init_boot"), (&vendor_path, "vendor")],
        },
    );

    let input_ota = tmp.path().join("input_full.zip");
    write_synthetic_ota_zip(
        &input_ota,
        "bengal_515",
        "2026-09-05",
        &[
            SyntheticPartSpec::replace_bz("product", true, fs::read(&prod_path).unwrap()),
            SyntheticPartSpec::replace_bz("system", true, fs::read(&sys_path).unwrap()),
            SyntheticPartSpec::from_file("system_ext", true, &sysext_path),
            SyntheticPartSpec::from_file("vendor", true, &vendor_path),
            SyntheticPartSpec::replace("abl", false, vec![0xAA; 16 * 1024]),
            SyntheticPartSpec::from_file("boot", false, &boot_path),
            SyntheticPartSpec::from_file("init_boot", false, &init_path),
            SyntheticPartSpec::from_file("recovery", false, &rec_path),
            SyntheticPartSpec::from_file("vbmeta", false, &vb_path),
            SyntheticPartSpec::from_file("vbmeta_system", false, &vbs_path),
        ],
    );

    let tmp_dir = tmp.path();
    let (manifest, _, _) =
        read_input_manifest_and_extras(&input_ota, &tmp_dir.join("meta_chk")).unwrap();
    let input_pkg = OtaPackage::open(&input_ota).unwrap();

    let stock_out = tmp_dir.join("stock_patched.zip");
    let stock_cfg = OtaBuildConfig {
        input_ota: input_ota.clone(),
        output: stock_out.clone(),
        images_only: false,
        no_wipe: false,
        unpatched: false,
        system_img: None,
    };

    std::thread::scope(|scope| {
        // Check firmware extraction: extracts system, vendor, and optional product/system_ext.
        scope.spawn(|| {
            let fw_dir = tmp_dir.join("fw_extract");
            let (fw_ver, _) = extract_firmware_partitions_from_ota(&input_pkg, &fw_dir).unwrap();
            assert_eq!(fw_ver, "15");
            assert!(fw_dir.join("system.img").is_file());
            assert!(fw_dir.join("product.img").is_file());
            assert!(fw_dir.join("vendor.img").is_file());
            assert!(fw_dir.join("system_ext.img").is_file());
            verify_firmware_matches_target(&FirmwareSource::new(&fw_dir), Platform::Bengal)
                .unwrap();
            let unknown_fw = tmp_dir.join("fw_unknown");
            fs::create_dir_all(unknown_fw.join("vendor")).unwrap();
            fs::write(
                unknown_fw.join("vendor/build.prop"),
                "ro.product.vendor.device=other_device\n",
            )
            .unwrap();
            pack_firmware_dir_images(&unknown_fw);
            assert!(
                verify_firmware_matches_target(
                    &FirmwareSource::new(&unknown_fw),
                    Platform::Bengal,
                )
                .is_err()
            );

            // An OTA missing required rebuilt partitions must be rejected cleanly.
            let partial_ota = tmp_dir.join("partial_boot.zip");
            let mut nonzero_parts = vec![SyntheticPartSpec::from_file("boot", false, &rec_path)];
            write_synthetic_ota_zip(&partial_ota, "bengal_515", "2026-09-05", &nonzero_parts);
            let missing_err = build_ota(&OtaBuildConfig {
                input_ota: partial_ota,
                output: tmp_dir.join("partial_out.zip"),
                images_only: false,
                no_wipe: false,
                unpatched: false,
                system_img: None,
            })
            .unwrap_err();
            assert!(
                missing_err
                    .to_string()
                    .contains("missing required partition 'init_boot'"),
                "unexpected error: {missing_err}"
            );

            // An untouched kept partition (including system in --stock mode) with a non-zero AVB
            // rollback_index must be rejected under bengal's zero-rollback policy.
            for (req_name, data) in [
                ("system", fs::read(&sys_path).unwrap()),
                ("init_boot", vec![0_u8; 4096]),
                ("recovery", vec![0_u8; 4096]),
                ("vbmeta", fs::read(&vb_path).unwrap()),
                ("vbmeta_system", fs::read(&vbs_path).unwrap()),
            ] {
                nonzero_parts.push(SyntheticPartSpec::replace(
                    req_name,
                    req_name == "system",
                    data,
                ));
            }
            let nonzero_ota = tmp_dir.join("nonzero_boot.zip");
            write_synthetic_ota_zip(&nonzero_ota, "bengal_515", "2026-09-05", &nonzero_parts);
            let rb_err = build_ota(&OtaBuildConfig {
                input_ota: nonzero_ota.clone(),
                output: tmp_dir.join("nonzero_out.zip"),
                images_only: false,
                no_wipe: false,
                unpatched: false,
                system_img: None,
            })
            .unwrap_err();
            assert!(
                rb_err.to_string().contains("non-zero AVB rollback_index"),
                "unexpected error: {rb_err:#}"
            );

            // --unpatched warns instead of rejecting non-zero rollback_index on kept partitions.
            let nonzero_unpatched_out = tmp_dir.join("nonzero_unpatched_out.zip");
            build_ota_with_init(
                &OtaBuildConfig {
                    input_ota: nonzero_ota,
                    output: nonzero_unpatched_out.clone(),
                    images_only: false,
                    no_wipe: false,
                    unpatched: true,
                    system_img: None,
                },
                &[],
            )
            .unwrap();
            verify_ota_zip_whole_file(&nonzero_unpatched_out, Some(TESTKEY_X509_PEM.as_bytes()))
                .unwrap();
        });

        // Stock patched mode with auto-detected bengal policy (RSA-4096, rollback 0, recovery
        // and init_boot patched, vbmeta_system re-signed with rollback 0, system kept verbatim).
        scope.spawn(|| {
            build_ota_with_init(&stock_cfg, b"\x7fELF_QHEN_INIT_TEST").unwrap();
            verify_ota_zip_whole_file(&stock_out, Some(TESTKEY_X509_PEM.as_bytes())).unwrap();
            let stock_pkg = OtaPackage::open(&stock_out).unwrap();
            assert_eq!(stock_pkg.max_timestamp, OTA_MAX_TIMESTAMP);
            for part in &stock_pkg.parts {
                let bytes = stock_pkg.reconstruct_partition(part).unwrap();
                assert_eq!(sha256_mem(&bytes), part.expected_sha256);
            }
            // system, system_ext, care_map.pb, and apex_info.pb stay untouched; vbmeta_system is
            // re-signed with testkey_rsa4096 and rollback_index = 0.
            assert_eq!(
                reconstruct_ota_part(&stock_pkg, "system"),
                reconstruct_ota_part(&input_pkg, "system")
            );
            let out_vbs = reconstruct_ota_part(&stock_pkg, "vbmeta_system");
            let out_vbs_hdr = parse_avb_header_info_any(&out_vbs).unwrap();
            assert_eq!(out_vbs_hdr.alg_type, 2); // AVB_ALGORITHM_TYPE_SHA256_RSA4096
            assert_eq!(out_vbs_hdr.rollback_index, 0);
            assert_eq!(
                reconstruct_ota_part(&stock_pkg, "system_ext"),
                fs::read(&sysext_path).unwrap()
            );
            assert_eq!(
                read_zip_entry(&stock_out, "care_map.pb"),
                read_zip_entry(&input_ota, "care_map.pb")
            );
            assert_eq!(
                read_zip_entry(&stock_out, "apex_info.pb"),
                read_zip_entry(&input_ota, "apex_info.pb")
            );

            // Stock system.img retains stock otacerts.zip and ro.debuggable=0 untouched.
            let stock_sys_out = tmp_dir.join("stock_sys_out.img");
            fs::write(&stock_sys_out, reconstruct_ota_part(&stock_pkg, "system")).unwrap();
            let stock_sys_fs = Ext4Fs::open_read_only(&stock_sys_out).unwrap();
            verify_system_ext4_contents(&stock_sys_fs, Some(&stock_otacerts)).unwrap();
            let stock_sys_prop =
                String::from_utf8(stock_sys_fs.read_file(SYSTEM_BUILD_PROP_PATH).unwrap()).unwrap();
            assert!(stock_sys_prop.contains("ro.debuggable=0\n"));
            assert!(!stock_sys_prop.contains("persist.adb.tcp.port"));
            drop(stock_sys_fs);

            // vbmeta chains both vbmeta_system and recovery to testkey_rsa4096.
            let out_vb = reconstruct_ota_part(&stock_pkg, "vbmeta");
            let out_vb_hdr = parse_avb_header_info_any(&out_vb).unwrap();
            assert_eq!(out_vb_hdr.alg_type, 2); // AVB_ALGORITHM_TYPE_SHA256_RSA4096
            assert_eq!(out_vb_hdr.rollback_index, 0);
            let chains = parse_vbmeta_chain_descs(&out_vb).unwrap();
            assert_eq!(
                chains
                    .iter()
                    .find(|d| d.partition_name == "vbmeta_system")
                    .unwrap()
                    .public_key,
                TESTKEY_RSA4096_AVB_PUBKEY
            );
            assert_eq!(
                chains
                    .iter()
                    .find(|d| d.partition_name == "recovery")
                    .unwrap()
                    .public_key,
                TESTKEY_RSA4096_AVB_PUBKEY
            );

            // Stock --images mode must be rejected cleanly.
            assert!(
                build_ota_with_init(
                    &OtaBuildConfig {
                        input_ota: input_ota.clone(),
                        output: tmp_dir.join("stock_images"),
                        images_only: true,
                        no_wipe: false,
                        unpatched: false,
                        system_img: None,
                    },
                    b"\x7fELF_QHEN_INIT_TEST",
                )
                .is_err()
            );
        });

        // Stock --unpatched mode preserves every partition (including non-zero stock rollback
        // indices), care_map.pb, and apex_info.pb verbatim while signing with testkey.
        scope.spawn(|| {
            assert!(
                build_ota_with_init(
                    &OtaBuildConfig {
                        input_ota: input_ota.clone(),
                        output: tmp_dir.join("unpatched_imgs"),
                        images_only: true,
                        no_wipe: false,
                        unpatched: true,
                        system_img: None,
                    },
                    &[],
                )
                .is_err()
            );
            assert!(
                build_ota_with_init(
                    &OtaBuildConfig {
                        input_ota: input_ota.clone(),
                        output: tmp_dir.join("unpatched_gsi.zip"),
                        images_only: false,
                        no_wipe: false,
                        unpatched: true,
                        system_img: Some(gsi_sys_path.clone()),
                    },
                    &[],
                )
                .is_err()
            );

            let unpatched_out = tmp_dir.join("stock_unpatched.zip");
            build_ota_with_init(
                &OtaBuildConfig {
                    input_ota: input_ota.clone(),
                    output: unpatched_out.clone(),
                    images_only: false,
                    no_wipe: false,
                    unpatched: true,
                    system_img: None,
                },
                &[],
            )
            .unwrap();
            verify_ota_zip_whole_file(&unpatched_out, Some(TESTKEY_X509_PEM.as_bytes())).unwrap();

            let unpatched_pkg = OtaPackage::open(&unpatched_out).unwrap();
            assert_eq!(unpatched_pkg.parts.len(), input_pkg.parts.len());
            for in_part in &input_pkg.parts {
                let in_bytes = input_pkg.reconstruct_partition(in_part).unwrap();
                let out_bytes = reconstruct_ota_part(&unpatched_pkg, &in_part.name);
                assert_eq!(
                    out_bytes, in_bytes,
                    "unpatched partition '{}' differed from input",
                    in_part.name
                );
            }
            let vb_bytes = reconstruct_ota_part(&unpatched_pkg, "vbmeta");
            assert_eq!(
                parse_avb_header_info_any(&vb_bytes).unwrap().rollback_index,
                123
            );
            let rec_bytes = reconstruct_ota_part(&unpatched_pkg, "recovery");
            assert_eq!(
                parse_avb_footer_header_info_any(&rec_bytes)
                    .unwrap()
                    .header
                    .rollback_index,
                123
            );
            assert_eq!(
                read_zip_entry(&unpatched_out, "care_map.pb"),
                read_zip_entry(&input_ota, "care_map.pb")
            );
            assert_eq!(
                read_zip_entry(&unpatched_out, "apex_info.pb"),
                read_zip_entry(&input_ota, "apex_info.pb")
            );
        });

        // Full GSI selection + custom system.img build mode (zeroing product and system_ext).
        scope.spawn(|| {
            let gsi_req = GsiOtaConfig {
                input_ota: input_ota.clone(),
                output: tmp_dir.join("gsi_full.zip"),
                images_only: false,
                no_wipe: false,
                full: false,
                system_img: None,
                bluetooth_firmware_dir: None,
                widevine: None,
            };
            let (mut gsi_cfg, gsi_sel) =
                resolve_gsi_ota_selection_inputs(&gsi_req, &BENGAL, &manifest).unwrap();
            assert_eq!(
                gsi_sel.zeroed,
                GSI_DEFAULT_ZERO_PARTS
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<BTreeSet<_>>()
            );

            gsi_cfg.system_img = Some(gsi_sys_path.clone());
            build_ota_with_init(&gsi_cfg, b"\x7fELF_QHEN_INIT_TEST").unwrap();
            verify_ota_zip_whole_file(&gsi_cfg.output, Some(TESTKEY_X509_PEM.as_bytes())).unwrap();
            let default_props =
                String::from_utf8(read_zip_entry(&gsi_cfg.output, "payload_properties.txt"))
                    .unwrap();
            assert!(default_props.contains("POWERWASH=1\n"));
            let gsi_pkg = OtaPackage::open(&gsi_cfg.output).unwrap();
            assert_eq!(gsi_pkg.find_part("product").unwrap().size_bytes, 0);
            assert_eq!(gsi_pkg.find_part("system_ext").unwrap().size_bytes, 0);

            // --no-wipe omits POWERWASH=1 so user data is kept.
            let no_wipe_out = tmp_dir.join("gsi_no_wipe.zip");
            let mut no_wipe_cfg = gsi_cfg.clone();
            no_wipe_cfg.output = no_wipe_out.clone();
            no_wipe_cfg.no_wipe = true;
            build_ota_with_init(&no_wipe_cfg, b"\x7fELF_QHEN_INIT_TEST").unwrap();
            verify_ota_zip_whole_file(&no_wipe_out, Some(TESTKEY_X509_PEM.as_bytes())).unwrap();
            let no_wipe_props =
                String::from_utf8(read_zip_entry(&no_wipe_out, "payload_properties.txt")).unwrap();
            assert!(!no_wipe_props.contains("POWERWASH"));

            // Bengal writes its profile ro.product.ab_ota_partitions when repairing a custom
            // system.img.
            let prod_prop =
                read_ota_system_product_prop(&gsi_pkg, &tmp_dir.join("gsi_sys_out.img"));
            assert!(prod_prop.contains("ro.product.ab_ota_partitions=system,vbmeta_system\n"));

            // GSI --images mode emits system.img and vbmeta_system.img matching the GSI OTA.
            let gsi_imgs_dir = tmp_dir.join("gsi_images");
            let mut gsi_imgs_cfg = gsi_cfg;
            gsi_imgs_cfg.output = gsi_imgs_dir.clone();
            gsi_imgs_cfg.images_only = true;
            build_ota_with_init(&gsi_imgs_cfg, b"\x7fELF_QHEN_INIT_TEST").unwrap();
            assert_eq!(
                sorted_dir_file_names(&gsi_imgs_dir),
                vec!["system.img", "vbmeta_system.img"]
            );
            assert_images_match_ota_system_pair(&gsi_imgs_dir, &gsi_pkg);
        });
    });

    assert!(
        !sorted_dir_file_names(tmp_dir)
            .iter()
            .any(|name| name.starts_with(".qhen_ota_work_")),
        "temporary workspace directory was not cleaned up"
    );
}

#[test]
fn cli_no_wipe_flag() {
    use clap::Parser;
    use qhen_ota_build::cli::Cli;

    let parsed = Cli::try_parse_from([
        "qhen_ota_build",
        "--gsi",
        "--no-wipe",
        "-i",
        "in.zip",
        "-o",
        "out.zip",
    ])
    .unwrap();
    assert!(parsed.no_wipe);

    assert!(
        Cli::try_parse_from([
            "qhen_ota_build",
            "--gsi",
            "--images",
            "--no-wipe",
            "-i",
            "in.zip",
            "-o",
            "out_dir",
        ])
        .is_err()
    );
}
