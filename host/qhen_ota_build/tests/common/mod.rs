//! Shared self-contained test fixtures for qhen_ota_build integration tests.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode as _, Encode as _};
use prost::Message;
use qhen_avb::{
    AVB_BLOCK_SIZE, AvbFooterSignSpec, AvbHashDescInfo, AvbHashtreeDescInfo, AvbPropDesc,
    AvbSigningKey, TESTKEY_RSA4096_AVB_PUBKEY, avb_verify_image_file,
    avb_write_hashtree_footer_file, normalize_x509_cert_pem_strict,
    parse_avb_footer_header_info_any, parse_avb_header_info_any, parse_vbmeta_hash_descs,
    read_vbmeta_rollback_index_location,
};
use qhen_bootimg::CpioEntry;
use qhen_ext4::Ext4Fs;
use qhen_ota::{OtaPackage, proto as payload_proto};
use qhen_ota_build::avb::{
    HashFooterSignOpts, VbmetaSignOpts, add_hash_footer, add_system_hashtree_footer_with_size,
    make_signed_vbmeta_image, parse_hashtree_and_props_from_vb_blob,
    read_footer_hashtree_and_props_file, read_footer_vbmeta_blob_file,
    read_referenced_partition_names,
};
use qhen_ota_build::gsi::config::{
    DUALSENSE_KEYLAYOUT_FILENAME, PRUNED_GSI_PATHS, SYSTEM_FILE_CTX, SYSTEM_VINTF_MANIFEST_PATH,
};
use qhen_ota_build::ota::build::metadata::{care_map_proto, ota_meta_proto};
use qhen_ota_build::ota::patch::{
    PLAT_SEPOLICY_CIL_PATH, PLAT_SEPOLICY_SHA256_PATH, RECOVERY_OTACERTS_CPIO_PATH,
    SYSTEM_BUILD_PROP_PATH, SYSTEM_OTACERTS_PATH, SYSTEM_PRODUCT_BUILD_PROP_PATH,
};
use qhen_ota_build::platform::{MountPhase, StagedOverride};
use qhen_patch::{
    RECOVERY_INIT_CPIO_PATH, RECOVERY_INIT_QCOM_RC_CPIO_PATH, RECOVERY_PROP_DEFAULT_CPIO_PATH,
};
use qhen_sys::{round_up_u64, sha256_bytes as sha256_mem};
use qhen_testutil::bootimg::{build_boot_v4_image, make_cpio_entry};
use qhen_testutil::elf::make_synthetic_init_elf;
use qhen_testutil::ext4::{create_android_ext4_image, create_ext4_image};
use qhen_testutil::ota::{compress_bz2, encode_crau_payload};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, PublicKey};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SyntheticOpType {
    Replace,
    ReplaceBz,
}

pub struct SyntheticPartSpec<'a> {
    name: &'a str,
    is_dynamic: bool,
    data: Vec<u8>,
    op_type: SyntheticOpType,
}

impl<'a> SyntheticPartSpec<'a> {
    pub fn replace(name: &'a str, is_dynamic: bool, data: Vec<u8>) -> Self {
        Self {
            name,
            is_dynamic,
            data,
            op_type: SyntheticOpType::Replace,
        }
    }

    pub fn replace_bz(name: &'a str, is_dynamic: bool, data: Vec<u8>) -> Self {
        Self {
            name,
            is_dynamic,
            data,
            op_type: SyntheticOpType::ReplaceBz,
        }
    }

    pub fn from_file(name: &'a str, is_dynamic: bool, path: &Path) -> Self {
        Self::replace(name, is_dynamic, fs::read(path).unwrap())
    }
}

/// Builds a valid ext4 image containing files at size_bytes (clamped to at least 256 KiB and
/// rounded up to a 4 KiB boundary).
pub fn build_ext4_image_from_files(
    dir: &Path,
    tag: &str,
    size_bytes: u64,
    files: &[(&str, &[u8])],
) -> Vec<u8> {
    let root = dir.join(format!("ext4_root_{tag}"));
    if root.exists() {
        fs::remove_dir_all(&root).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    for &(rel_path, content) in files {
        let trimmed = rel_path.trim_start_matches('/');
        let dst = root.join(trimmed);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dst, content).unwrap();
    }

    let img_path = dir.join(format!("ext4_tmp_{tag}.img"));
    let alloc_len = round_up_u64(size_bytes.max(256 * 1024), 4096);
    create_ext4_image(&img_path, alloc_len, Some(&root), &[]);
    let bytes = fs::read(&img_path).unwrap();
    let _ = fs::remove_file(&img_path);
    let _ = fs::remove_dir_all(&root);
    bytes
}

pub fn make_single_cert_zip(entry_name: &str, cert_bytes: &[u8]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(&mut cursor);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    writer.start_file(entry_name, opts).unwrap();
    writer.write_all(cert_bytes).unwrap();
    writer.finish().unwrap();
    cursor.into_inner()
}

/// Builds the synthetic recovery ramdisk entries (BTI-enabled init ELF, prop.default, and
/// init.recovery.qcom.rc) expected by qhen_patch.
fn make_synthetic_recovery_unlock_entries() -> Vec<CpioEntry> {
    let elf = make_synthetic_init_elf(true);
    let qcom_rc = concat!(
        "on init\n",
        "    mkdir /tmp\n",
        "\n",
        "on property:ro.boot.usbcontroller=*\n",
        "    setprop sys.usb.controller ${ro.boot.usbcontroller}\n",
    );
    vec![
        make_cpio_entry(101, RECOVERY_INIT_CPIO_PATH, 0o100755, &elf),
        make_cpio_entry(
            102,
            RECOVERY_PROP_DEFAULT_CPIO_PATH,
            0o100644,
            b"ro.boot.verifiedbootstate=yellow\n",
        ),
        make_cpio_entry(
            103,
            RECOVERY_INIT_QCOM_RC_CPIO_PATH,
            0o100644,
            qcom_rc.as_bytes(),
        ),
    ]
}

pub fn verify_ota_zip_whole_file(
    signed_zip: &Path,
    expected_cert_pem: Option<&[u8]>,
) -> anyhow::Result<()> {
    use anyhow::{Context, bail};
    use const_oid::db::{rfc5911, rfc5912};

    let bytes = fs::read(signed_zip)?;
    if bytes.len() < 28 {
        bail!("signed zip too short");
    }
    let comment_len = usize::from(u16::from_le_bytes([
        bytes[bytes.len() - 2],
        bytes[bytes.len() - 1],
    ]));
    if comment_len < 6 || bytes.len() < comment_len + 22 {
        bail!("invalid SignApk footer comment length {comment_len}");
    }
    let eocd_start = bytes.len() - comment_len - 22;
    if &bytes[eocd_start..eocd_start + 4] != b"PK\x05\x06" {
        bail!("missing EOCD magic");
    }
    if bytes[bytes.len() - 4] != 0xFF || bytes[bytes.len() - 3] != 0xFF {
        bail!("missing SignApk 0xFFFF sentinel");
    }
    let sig_start = usize::from(u16::from_le_bytes([
        bytes[bytes.len() - 6],
        bytes[bytes.len() - 5],
    ]));
    if sig_start > comment_len || sig_start < 6 {
        bail!("invalid SignApk signature start {sig_start}");
    }
    let cms_start = bytes.len() - sig_start;
    let cms_der = &bytes[cms_start..bytes.len() - 6];
    let content_info = ContentInfo::from_der(cms_der).context("invalid CMS ContentInfo")?;
    if content_info.content_type != rfc5911::ID_SIGNED_DATA {
        bail!("unexpected CMS contentType");
    }
    let signed_data: SignedData = content_info
        .content
        .decode_as()
        .context("invalid CMS SignedData")?;
    let signer = signed_data
        .signer_infos
        .0
        .iter()
        .next()
        .context("missing SignerInfo")?;
    let cert_choice = signed_data
        .certificates
        .as_ref()
        .and_then(|set| set.0.iter().next())
        .context("missing CMS cert")?;
    let CertificateChoices::Certificate(cert) = cert_choice else {
        bail!("unsupported CMS certificate choice");
    };
    let cert_der = cert.to_der()?;
    let pem_body = BASE64.encode(&cert_der);
    let mut rebuilt_pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in pem_body.as_bytes().chunks(64) {
        rebuilt_pem.push_str(std::str::from_utf8(chunk)?);
        rebuilt_pem.push('\n');
    }
    rebuilt_pem.push_str("-----END CERTIFICATE-----\n");
    if let Some(exp_pem) = expected_cert_pem {
        let exp_norm = normalize_x509_cert_pem_strict(exp_pem)
            .map_err(|err| anyhow::anyhow!("bad expected cert pem: {err}"))?;
        if rebuilt_pem.as_bytes() != exp_norm.as_slice() {
            bail!("OTA CMS signer certificate mismatch");
        }
    }

    let signed_len = bytes.len() - comment_len - 2;
    let signed_region = &bytes[..signed_len];
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    let pub_key = PublicKey::from_public_key_der(&spki)?;
    if signer.digest_alg.oid == rfc5912::ID_SHA_1 {
        let digest = Sha1::digest(signed_region);
        pub_key.verify(
            Pkcs1v15Sign::new::<Sha1>(),
            &digest,
            signer.signature.as_bytes(),
        )?;
    } else if signer.digest_alg.oid == rfc5912::ID_SHA_256 {
        let digest = Sha256::digest(signed_region);
        pub_key.verify(
            Pkcs1v15Sign::new::<Sha256>(),
            &digest,
            signer.signature.as_bytes(),
        )?;
    } else {
        bail!("unexpected CMS digest OID {}", signer.digest_alg.oid);
    }

    let archive = ZipArchive::new(Cursor::new(&bytes))?;
    drop(archive);
    Ok(())
}

/// Writes a self-contained Android A/B OTA .zip with stored entries, care_map.pb, and apex_info.pb.
pub fn write_synthetic_ota_zip(
    out_zip: &Path,
    device_name: &str,
    spl: &str,
    specs: &[SyntheticPartSpec<'_>],
) {
    let mut blobs = Vec::new();
    let mut part_updates = Vec::new();
    let mut groups = Vec::new();
    let mut care_parts = Vec::new();

    for spec in specs {
        let size = spec.data.len() as u64;
        assert!(size.is_multiple_of(4096));
        let mut ops = Vec::new();
        let mut raw_sha = None;
        if !spec.data.is_empty() {
            let (chunk, op_type, chunk_sha) = match spec.op_type {
                SyntheticOpType::Replace => {
                    let sha = sha256_mem(&spec.data);
                    raw_sha = Some(sha);
                    (spec.data.clone(), 0_u32, sha)
                }
                SyntheticOpType::ReplaceBz => {
                    let compressed = compress_bz2(&spec.data);
                    let sha = sha256_mem(&compressed);
                    (compressed, 1_u32, sha)
                }
            };
            let data_offset = blobs.len() as u64;
            let data_len = chunk.len() as u64;
            blobs.extend_from_slice(&chunk);
            ops.push(payload_proto::InstallOperation {
                op_type: Some(op_type),
                data_offset: Some(data_offset),
                data_length: Some(data_len),
                dst_extents: vec![payload_proto::Extent {
                    start_block: Some(0),
                    num_blocks: Some(size / 4096),
                }],
                data_sha256_hash: Some(chunk_sha.to_vec()),
                ..Default::default()
            });
        }

        if spec.is_dynamic {
            groups.push(spec.name.to_owned());
            if matches!(
                spec.name,
                "system" | "product" | "system_ext" | "vendor" | "odm"
            ) {
                care_parts.push(care_map_proto::PartitionInfo {
                    name: Some(spec.name.to_owned()),
                    ranges: Some("2,0,4".to_owned()),
                    id: Some("fingerprint".to_owned()),
                    fingerprint: Some(format!("fp/{}", spec.name)),
                });
            }
        }

        part_updates.push(payload_proto::PartitionUpdate {
            partition_name: Some(spec.name.to_owned()),
            new_partition_info: Some(payload_proto::PartitionInfo {
                size: Some(size),
                hash: Some(raw_sha.unwrap_or_else(|| sha256_mem(&spec.data)).to_vec()),
            }),
            operations: ops,
            version: Some("1000".to_owned()),
            ..Default::default()
        });
    }

    let sigs_blob = payload_proto::Signatures {
        signatures: vec![payload_proto::Signature {
            version: Some(1),
            data: Some(vec![0_u8; 256]),
            unpadded_signature_size: Some(256),
        }],
    }
    .encode_to_vec();
    let signatures_offset = blobs.len() as u64;
    let signatures_size = sigs_blob.len() as u64;
    blobs.extend_from_slice(&sigs_blob);

    let manifest = payload_proto::DeltaArchiveManifest {
        block_size: Some(4096),
        signatures_offset: Some(signatures_offset),
        signatures_size: Some(signatures_size),
        minor_version: Some(0),
        partitions: part_updates,
        max_timestamp: Some(1_700_000_000),
        dynamic_partition_metadata: Some(payload_proto::DynamicPartitionMetadata {
            groups: vec![payload_proto::DynamicPartitionGroup {
                name: Some("qti_dynamic_partitions".to_owned()),
                size: Some(64 * 1024 * 1024),
                partition_names: groups,
            }],
            snapshot_enabled: Some(true),
            vabc_enabled: Some(false),
            vabc_compression_param: Some(String::new()),
            cow_version: Some(2),
            ..Default::default()
        }),
        partial_update: None,
        apex_info: vec![b"dummy_apex".to_vec()],
        security_patch_level: Some(spl.to_owned()),
    };
    let manifest_bytes = manifest.encode_to_vec();
    let (payload_bin, props_txt) =
        encode_crau_payload(&manifest_bytes, &sigs_blob, &blobs, "", false);

    let meta_txt = format!(
        "ota-type=AB\npost-build-incremental=100\npost-sdk-level=35\n\
         post-security-patch-level={spl}\npost-timestamp=1700000000\npre-device={device_name}\n"
    );
    let meta_pb = ota_meta_proto::OtaMetadata {
        r#type: 1,
        wipe: true,
        downgrade: false,
        property_files: BTreeMap::new(),
        precondition: Some(ota_meta_proto::DeviceState {
            device: vec![device_name.to_owned()],
            ..Default::default()
        }),
        postcondition: Some(ota_meta_proto::DeviceState {
            device: vec![device_name.to_owned()],
            build: vec![format!(
                "sony/{device_name}/stock:15/AP1/100:user/release-keys"
            )],
            build_incremental: "100".to_owned(),
            timestamp: 1_700_000_000,
            sdk_level: "35".to_owned(),
            security_patch_level: spl.to_owned(),
            partition_state: Vec::new(),
        }),
        retrofit_dynamic_partitions: false,
        required_cache: 0,
        spl_downgrade: false,
    };
    let care_map_bytes = care_map_proto::CareMap {
        partitions: care_parts,
    }
    .encode_to_vec();

    let meta_pb_bytes = meta_pb.encode_to_vec();
    let zip_bytes = make_zip_bytes(&[
        ("META-INF/com/android/metadata", meta_txt.as_bytes()),
        ("META-INF/com/android/metadata.pb", &meta_pb_bytes),
        ("payload.bin", &payload_bin),
        ("payload_properties.txt", props_txt.as_bytes()),
        ("care_map.pb", &care_map_bytes),
        ("apex_info.pb", b"apex_info_payload"),
    ]);
    fs::write(out_zip, zip_bytes).unwrap();
}

pub const TEST_AVB_RELEASE: &str = "avbtool 1.3.0";

pub fn padded_stock_cil() -> String {
    let mut orig_cil = "(type su)\n".to_owned();
    orig_cil.push_str(&"; pad\n".repeat((3768 - orig_cil.len()) / 6));
    while orig_cil.len() < 3768 {
        orig_cil.push('\n');
    }
    orig_cil
}

pub fn make_hashtree_template(name: &str, image_size: u64, salt_byte: u8) -> AvbHashtreeDescInfo {
    AvbHashtreeDescInfo {
        dm_verity_version: 1,
        image_size,
        tree_offset: image_size,
        tree_size: 4096,
        data_block_size: 4096,
        hash_block_size: 4096,
        fec_num_roots: 2,
        fec_offset: image_size + 4096,
        fec_size: 8192,
        hash_algorithm: "sha256".to_owned(),
        partition_name: name.to_owned(),
        salt: vec![salt_byte; 32],
        root_digest: vec![0; 32],
        flags: 0,
    }
}

pub fn make_hashtree_template_no_fec(
    name: &str,
    image_size: u64,
    salt_byte: u8,
) -> AvbHashtreeDescInfo {
    let mut desc = make_hashtree_template(name, image_size, salt_byte);
    desc.fec_num_roots = 0;
    desc.fec_offset = 0;
    desc.fec_size = 0;
    desc
}

fn make_hash_template(name: &str, image_size: u64, salt_byte: u8) -> AvbHashDescInfo {
    AvbHashDescInfo {
        image_size,
        hash_algorithm: "sha256".to_owned(),
        partition_name: name.to_owned(),
        salt: vec![salt_byte; 32],
        digest: vec![0; 32],
        flags: 0,
    }
}

pub fn build_synthetic_stock_system_img(
    img_dir: &Path,
    tag: &str,
    stock_otacerts: &[u8],
    display_id: &str,
    release_string: &str,
) -> PathBuf {
    let orig_cil = padded_stock_cil();
    let build_prop = format!(
        "ro.build.product=qssi\nro.build.version.release=15\nro.build.display.id={display_id}\n\
         ro.system.build.version.release=15\nro.system.build.version.sdk=35\n\
         ro.debuggable=0\nservice.adb.root=0\n"
    );
    let raw_sys = build_ext4_image_from_files(
        img_dir,
        tag,
        512 * 1024,
        &[
            (SYSTEM_OTACERTS_PATH, stock_otacerts),
            (SYSTEM_BUILD_PROP_PATH, build_prop.as_bytes()),
            (PLAT_SEPOLICY_CIL_PATH, orig_cil.as_bytes()),
            (
                PLAT_SEPOLICY_SHA256_PATH,
                b"2222222222222222222222222222222222222222222222222222222222222222\n",
            ),
        ],
    );
    let sys_path = img_dir.join("system.img");
    fs::write(&sys_path, &raw_sys).unwrap();
    let sys_part_sz = (raw_sys.len() + 128 * 1024) as u64;
    let sys_ht = make_hashtree_template("system", raw_sys.len() as u64, 0x3C);
    add_system_hashtree_footer_with_size(
        &sys_path,
        sys_part_sz,
        &sys_ht,
        &[AvbPropDesc {
            key: "com.android.build.system.os_version".to_owned(),
            value: "15".to_owned(),
        }],
        release_string,
    )
    .unwrap();
    sys_path
}

/// Builds a 256 KiB ext4 partition image at img_dir/<name>.img with a no-FEC AVB hashtree footer
/// and 128 KiB of footer headroom.
pub fn write_footered_ext4_part(
    img_dir: &Path,
    name: &str,
    files: &[(&str, &[u8])],
    salt_byte: u8,
    os_version: Option<&str>,
    release_string: &str,
) {
    let raw = build_ext4_image_from_files(img_dir, name, 256 * 1024, files);
    let out_path = img_dir.join(format!("{name}.img"));
    fs::write(&out_path, &raw).unwrap();
    let props: Vec<AvbPropDesc> = os_version
        .map(|version| AvbPropDesc {
            key: format!("com.android.build.{name}.os_version"),
            value: version.to_owned(),
        })
        .into_iter()
        .collect();
    add_system_hashtree_footer_with_size(
        &out_path,
        (raw.len() + 128 * 1024) as u64,
        &make_hashtree_template_no_fec(name, raw.len() as u64, salt_byte),
        &props,
        release_string,
    )
    .unwrap();
}

/// Writes raw bytes to path and appends an unsigned 128 KiB AVB hash footer.
pub fn write_hash_footered_blob(
    path: &Path,
    name: &str,
    raw: &[u8],
    salt_byte: u8,
    release_string: &str,
) {
    fs::write(path, raw).unwrap();
    add_hash_footer(
        path,
        128 * 1024,
        &make_hash_template(name, raw.len() as u64, salt_byte),
        &[],
        None,
        release_string,
    )
    .unwrap();
}

/// Writes a synthetic boot v4 init_boot.img with a single /init entry and a 128 KiB AVB hash
/// footer.
pub fn write_synthetic_init_boot_img(
    path: &Path,
    init_bytes: &[u8],
    props: &[AvbPropDesc],
    release_string: &str,
) {
    let raw = build_boot_v4_image(&[make_cpio_entry(10, "init", 0o100750, init_bytes)]);
    fs::write(path, &raw).unwrap();
    add_hash_footer(
        path,
        128 * 1024,
        &make_hash_template("init_boot", raw.len() as u64, 0x4F),
        props,
        None,
        release_string,
    )
    .unwrap();
}

/// Writes a synthetic boot v4 recovery.img containing recovery, otacerts.zip, and the unlock
/// ramdisk entries, padded with a 128 KiB AVB hash footer.
pub fn write_synthetic_recovery_img(
    path: &Path,
    stock_otacerts: &[u8],
    props: &[AvbPropDesc],
    sign_opts: Option<&HashFooterSignOpts<'_>>,
    release_string: &str,
) {
    let mut entries = vec![
        make_cpio_entry(20, "system/bin/recovery", 0o100755, b"\x7fELF_REC"),
        make_cpio_entry(21, RECOVERY_OTACERTS_CPIO_PATH, 0o100644, stock_otacerts),
    ];
    entries.extend(make_synthetic_recovery_unlock_entries());
    let raw = build_boot_v4_image(&entries);
    fs::write(path, &raw).unwrap();
    add_hash_footer(
        path,
        128 * 1024,
        &make_hash_template("recovery", raw.len() as u64, 0x79),
        props,
        sign_opts,
        release_string,
    )
    .unwrap();
}

/// Writes a minimal unfootered 512 KiB custom GSI system.img for OTA replacement tests.
pub fn write_synthetic_custom_gsi_system_img(img_dir: &Path, out_path: &Path, build_prop: &[u8]) {
    let gsi_otacerts = make_single_cert_zip(
        "gsi.x509.pem",
        b"-----BEGIN CERTIFICATE-----\nGSISYS\n-----END CERTIFICATE-----\n",
    );
    let raw = build_ext4_image_from_files(
        img_dir,
        "gsi_sys",
        512 * 1024,
        &[
            (SYSTEM_OTACERTS_PATH, &gsi_otacerts),
            (SYSTEM_BUILD_PROP_PATH, build_prop),
            (
                SYSTEM_PRODUCT_BUILD_PROP_PATH,
                b"ro.product.product.name=gsi_arm64\n",
            ),
        ],
    );
    fs::write(out_path, &raw).unwrap();
}

/// Signing parameters for a paired vbmeta_system.img (4 KiB, rollback location 2) and vbmeta.img
/// (8 KiB, rollback location 0) chaining vbmeta_system and recovery (rollback location 1).
pub struct VbmetaPairSpec<'a> {
    pub vbs_key: &'a AvbSigningKey,
    pub top_key: &'a AvbSigningKey,
    pub recovery_key: &'a AvbSigningKey,
    pub vbs_rollback_index: u64,
    pub rollback_index: u64,
    pub release_string: &'a str,
    pub vbs_parts: &'a [(&'a Path, &'a str)],
    pub vb_parts: &'a [(&'a Path, &'a str)],
}

/// Signs vbmeta_system.img and vbmeta.img in parallel inside img_dir, returning
/// (vbs_path, vb_path).
pub fn write_signed_vbmeta_pair(img_dir: &Path, spec: &VbmetaPairSpec<'_>) -> (PathBuf, PathBuf) {
    let vbs_path = img_dir.join("vbmeta_system.img");
    let vb_path = img_dir.join("vbmeta.img");
    let read_blobs = |parts: &[(&Path, &str)]| -> Vec<Vec<u8>> {
        parts
            .iter()
            .map(|&(path, name)| read_footer_vbmeta_blob_file(path, name).unwrap())
            .collect()
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let blobs = read_blobs(spec.vbs_parts);
            let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
            make_signed_vbmeta_image(
                &vbs_path,
                4096,
                &VbmetaSignOpts {
                    key: spec.vbs_key,
                    rollback_index: spec.vbs_rollback_index,
                    rollback_index_location: 2,
                    flags: 0,
                    release_string: spec.release_string,
                },
                &refs,
                &[],
            )
            .unwrap();
        });
        scope.spawn(|| {
            let blobs = read_blobs(spec.vb_parts);
            let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
            make_signed_vbmeta_image(
                &vb_path,
                8192,
                &VbmetaSignOpts {
                    key: spec.top_key,
                    rollback_index: spec.rollback_index,
                    rollback_index_location: 0,
                    flags: 0,
                    release_string: spec.release_string,
                },
                &refs,
                &[
                    ("vbmeta_system".to_owned(), 2, &spec.vbs_key.pubkey_blob),
                    ("recovery".to_owned(), 1, &spec.recovery_key.pubkey_blob),
                ],
            )
            .unwrap();
        });
    });
    (vbs_path, vb_path)
}

/// Reconstructs a named partition image from an opened OTA package.
pub fn reconstruct_ota_part(pkg: &OtaPackage, name: &str) -> Vec<u8> {
    pkg.reconstruct_partition(pkg.find_part(name).unwrap())
        .unwrap()
}

/// Asserts that --images output (system.img and vbmeta_system.img) matches the rebuilt OTA
/// partitions. Requires exact byte equality when both builds share the same ext4 superblock
/// s_wtime second; when the two builds cross a wall-clock second boundary (Ext4Fs::flush writes
/// current_unix_secs() into s_wtime), allows only s_wtime, s_checksum, and the resulting AVB
/// hashtree/FEC/signature bytes to differ while re-verifying both AVB artifacts and descriptors.
pub fn assert_images_match_ota_system_pair(imgs_dir: &Path, ota_pkg: &OtaPackage) {
    const EXT4_SB_OFFSET: usize = 0x400;
    const EXT4_SB_WTIME_OFFSET: usize = EXT4_SB_OFFSET + 0x30;
    const EXT4_SB_CHECKSUM_OFFSET: usize = EXT4_SB_OFFSET + 0x3FC;

    let sys_img_path = imgs_dir.join("system.img");
    let vbs_img_path = imgs_dir.join("vbmeta_system.img");
    let img_sys = fs::read(&sys_img_path).unwrap();
    let ota_sys = reconstruct_ota_part(ota_pkg, "system");
    let img_vbs = fs::read(&vbs_img_path).unwrap();
    let ota_vbs = reconstruct_ota_part(ota_pkg, "vbmeta_system");
    assert_eq!(img_sys.len(), ota_sys.len(), "system.img length mismatch");
    assert_eq!(
        img_vbs.len(),
        ota_vbs.len(),
        "vbmeta_system.img length mismatch"
    );

    let img_wtime = &img_sys[EXT4_SB_WTIME_OFFSET..EXT4_SB_WTIME_OFFSET + 4];
    let ota_wtime = &ota_sys[EXT4_SB_WTIME_OFFSET..EXT4_SB_WTIME_OFFSET + 4];
    if img_wtime == ota_wtime {
        assert!(
            img_sys == ota_sys,
            "system.img from --images should match the rebuilt OTA partition"
        );
        assert!(
            img_vbs == ota_vbs,
            "vbmeta_system.img from --images should match the rebuilt OTA partition"
        );
        return;
    }

    let (img_footer, img_ht, img_props) =
        read_footer_hashtree_and_props_file(&sys_img_path, "system").unwrap();
    let ota_footer = parse_avb_footer_header_info_any(&ota_sys).unwrap();
    let ota_vb_start = usize::try_from(ota_footer.vbmeta_offset).unwrap();
    let ota_vb_end = ota_vb_start + usize::try_from(ota_footer.vbmeta_size).unwrap();
    let (ota_ht, ota_props) =
        parse_hashtree_and_props_from_vb_blob(&ota_sys[ota_vb_start..ota_vb_end], "system")
            .unwrap();
    assert_eq!(
        img_footer.original_image_size,
        ota_footer.original_image_size
    );
    assert_eq!(
        (
            img_footer.header.alg_type,
            img_footer.header.rollback_index,
            img_footer.header.flags,
            &img_footer.header.release_string,
        ),
        (
            ota_footer.header.alg_type,
            ota_footer.header.rollback_index,
            ota_footer.header.flags,
            &ota_footer.header.release_string,
        )
    );
    assert_eq!(img_props, ota_props);

    let clean_len = usize::try_from(img_footer.original_image_size).unwrap();
    let mut img_clean = img_sys[..clean_len].to_vec();
    let mut ota_clean = ota_sys[..clean_len].to_vec();
    for buf in [&mut img_clean, &mut ota_clean] {
        buf[EXT4_SB_WTIME_OFFSET..EXT4_SB_WTIME_OFFSET + 4].fill(0);
        buf[EXT4_SB_CHECKSUM_OFFSET..EXT4_SB_CHECKSUM_OFFSET + 4].fill(0);
    }
    assert!(
        img_clean == ota_clean,
        "system.img ext4 bytes differed outside superblock s_wtime/s_checksum"
    );

    let mut img_ht_no_digest = img_ht.clone();
    let mut ota_ht_no_digest = ota_ht;
    img_ht_no_digest.root_digest.clear();
    ota_ht_no_digest.root_digest.clear();
    assert_eq!(img_ht_no_digest, ota_ht_no_digest);

    avb_verify_image_file(&sys_img_path, None, &[]).unwrap();
    avb_verify_image_file(&vbs_img_path, Some(&TESTKEY_RSA4096_AVB_PUBKEY), &[]).unwrap();
    let img_vbs_hdr = parse_avb_header_info_any(&img_vbs).unwrap();
    let ota_vbs_hdr = parse_avb_header_info_any(&ota_vbs).unwrap();
    assert_eq!(
        (
            img_vbs_hdr.alg_type,
            img_vbs_hdr.rollback_index,
            img_vbs_hdr.flags,
            &img_vbs_hdr.release_string,
        ),
        (
            ota_vbs_hdr.alg_type,
            ota_vbs_hdr.rollback_index,
            ota_vbs_hdr.flags,
            &ota_vbs_hdr.release_string,
        )
    );
    assert_eq!(
        read_vbmeta_rollback_index_location(&img_vbs).unwrap(),
        read_vbmeta_rollback_index_location(&ota_vbs).unwrap()
    );
    assert_eq!(
        parse_vbmeta_hash_descs(&img_vbs).unwrap(),
        parse_vbmeta_hash_descs(&ota_vbs).unwrap()
    );
    assert_eq!(
        read_referenced_partition_names(&img_vbs).unwrap(),
        read_referenced_partition_names(&ota_vbs).unwrap()
    );
    let (vbs_sys_ht, _) = parse_hashtree_and_props_from_vb_blob(&img_vbs, "system").unwrap();
    assert_eq!(vbs_sys_ht, img_ht);
}

/// Extracts the system partition from pkg to out_img_path and reads its product build.prop.
pub fn read_ota_system_product_prop(pkg: &OtaPackage, out_img_path: &Path) -> String {
    fs::write(out_img_path, reconstruct_ota_part(pkg, "system")).unwrap();
    let sys_fs = Ext4Fs::open_read_only(out_img_path).unwrap();
    String::from_utf8(sys_fs.read_file(SYSTEM_PRODUCT_BUILD_PROP_PATH).unwrap()).unwrap()
}

pub const SAMPLE_WCNSS_QCOM_CFG_INI: &str = "\
gEnablefwlog=1\n\
# gIPAConfig=0x7d (commented example)\n\
gIPAConfig=0x7d\n\
gIPADescSize=800\n";
pub const SAMPLE_PERF_CONFIG_XML: &str = "\
<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<PerfConfigsStore>\n\
    <PerfConfigs>\n\
        <Prop Name=\"vendor.debug.enable.memperfd\" Value=\"true\"/>\n\
        <Prop Name=\"vendor.debug.enable.lm\" Value=\"true\"/>\n\
    </PerfConfigs>\n\
</PerfConfigsStore>\n";
const SAMPLE_GSI_MAC_PERMS: &[u8] = b"<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\
<policy><signer signature=\"aaaa\"><seinfo value=\"platform\"/></signer></policy>";
const TEST_EXT4_SIZE_BYTES: u64 = 8 * 1024 * 1024;
pub const SAMPLE_STOCK_CERT_NAME: &str = "stock.x509.pem";
pub const SAMPLE_STOCK_CERT_BODY: &[u8] =
    b"-----BEGIN CERTIFICATE-----\nU1RPQ0stQ0VSVC1QTEFDRUhPTERFUgo=\n-----END CERTIFICATE-----\n";

const CACHED_BLANK_EXT4_BYTES: u64 = 512 * 1024;
static CACHED_BLANK_EXT4_512K: OnceLock<Vec<u8>> = OnceLock::new();
static CACHED_GSI_15_EXT4: OnceLock<Vec<u8>> = OnceLock::new();

pub fn create_blank_ext4(path: &Path, size_bytes: u64) {
    if size_bytes == CACHED_BLANK_EXT4_BYTES {
        let cached = CACHED_BLANK_EXT4_512K.get_or_init(|| {
            let tmp = tempfile::tempdir().expect("tempdir for cached blank ext4");
            let cached_path = tmp.path().join("blank_512k.img");
            create_android_ext4_image(&cached_path, CACHED_BLANK_EXT4_BYTES, None);
            fs::read(&cached_path).expect("read cached blank ext4")
        });
        fs::write(path, cached).expect("write cached blank ext4");
        return;
    }
    create_android_ext4_image(path, size_bytes, None);
}

pub fn make_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    let mut writer = ZipWriter::new(&mut cursor);
    let options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for &(name, body) in entries {
        writer.start_file(name, options).expect("start zip entry");
        writer.write_all(body).expect("write zip entry");
    }
    writer.finish().expect("finish zip");
    cursor.into_inner()
}

pub fn write_ext4_file(ext4_fs: &mut Ext4Fs<File>, path: &str, body: &[u8]) {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
        && !ext4_fs.exists(parent)
    {
        ext4_fs
            .mkdir_all(parent, 0o755, 0, 0, Some(SYSTEM_FILE_CTX))
            .expect("mkdir_all");
    }
    ext4_fs
        .write_file(path, body, 0o644, 0, 0, Some(SYSTEM_FILE_CTX))
        .expect("write_file");
}

fn write_fresh_synthetic_gsi_ext4(path: &Path, android_release: &str) {
    create_blank_ext4(path, TEST_EXT4_SIZE_BYTES);
    let mut ext4_fs = Ext4Fs::open(path).expect("open synthetic gsi");

    let sys_prop = format!(
        "ro.build.version.release={android_release}\n\
         ro.system.build.version.release={android_release}\n\
         ro.build.display.id=BP1A.250405.005.C1\n\
         ro.build.version.security_patch=2025-04-05\n\
         ro.debuggable=0\n\
         ro.oem_unlock_supported=1\n"
    );
    write_ext4_file(&mut ext4_fs, "/system/build.prop", sys_prop.as_bytes());
    write_ext4_file(
        &mut ext4_fs,
        "/system/product/etc/build.prop",
        b"ro.product.marker=keep\nro.carrier=unknown\n",
    );
    write_ext4_file(
        &mut ext4_fs,
        "/system/system_ext/etc/build.prop",
        b"ro.system_ext.marker=keep\n",
    );
    write_ext4_file(
        &mut ext4_fs,
        "/system/etc/init/hw/init.rc",
        b"on early-init\n    loglevel 6\n\non init && property:ro.debuggable=1\n    start console\n",
    );
    write_ext4_file(
        &mut ext4_fs,
        "/system/etc/init/cameraserver.rc",
        b"service cameraserver /system/bin/cameraserver\n\
          \x20   class main\n\
          \x20   interface aidl android.frameworks.cameraservice.service.ICameraService/default\n\
          \x20   user cameraserver\n",
    );

    let stock_otacerts = make_zip_bytes(&[(SAMPLE_STOCK_CERT_NAME, SAMPLE_STOCK_CERT_BODY)]);
    write_ext4_file(&mut ext4_fs, SYSTEM_OTACERTS_PATH, &stock_otacerts);
    write_ext4_file(
        &mut ext4_fs,
        "/system/etc/selinux/plat_sepolicy.cil",
        b"(type init)\n",
    );
    write_ext4_file(
        &mut ext4_fs,
        "/system/etc/selinux/plat_sepolicy_and_mapping.sha256",
        b"stale\n",
    );
    write_ext4_file(
        &mut ext4_fs,
        "/system/etc/selinux/plat_property_contexts",
        b"ro.boot.hardware.revision    u:object_r:exported_default_prop:s0 exact string\n\
          ro.boot.hardware.revision_x  u:object_r:exported_default_prop:s0 exact string\n",
    );
    write_ext4_file(
        &mut ext4_fs,
        "/system/etc/selinux/plat_mac_permissions.xml",
        SAMPLE_GSI_MAC_PERMS,
    );
    for (manifest_path, hal_name) in [
        (SYSTEM_VINTF_MANIFEST_PATH, "android.hidl.manager"),
        (
            "/system/system_ext/etc/vintf/manifest.xml",
            "android.hidl.memory",
        ),
        (
            "/system/system_ext/etc/vintf/manifest/android.hidl.allocator@1.0-service.xml",
            "android.hidl.allocator",
        ),
    ] {
        let manifest_xml = format!(
            concat!(
                "<manifest version=\"9.0\" type=\"framework\">\n",
                "    <hal format=\"hidl\" max-level=\"8\">\n",
                "        <name>{hal_name}</name>\n",
                "    </hal>\n",
                "</manifest>\n",
            ),
            hal_name = hal_name,
        );
        write_ext4_file(&mut ext4_fs, manifest_path, manifest_xml.as_bytes());
    }
    write_ext4_file(
        &mut ext4_fs,
        &format!("/system/usr/keylayout/{DUALSENSE_KEYLAYOUT_FILENAME}"),
        b"requires_kernel_config CONFIG_HID_PLAYSTATION\n\
          key 0x130   BUTTON_A\n\
          axis 0x00   X flat 4096\n\
          axis 0x01   Y flat 4096\n\
          axis 0x03   Z flat 4096\n\
          axis 0x04   RZ flat 4096\n\
          axis 0x02   LTRIGGER\n",
    );

    // Mountpoint directories and a dangling adbd symlink mirror stock GSI images.
    ext4_fs
        .mkdir_all("/product", 0o755, 0, 0, Some(SYSTEM_FILE_CTX))
        .expect("mkdir /product");
    ext4_fs
        .mkdir_all("/system_ext", 0o755, 0, 0, Some(SYSTEM_FILE_CTX))
        .expect("mkdir /system_ext");
    ext4_fs
        .mkdir_all("/system/bin", 0o755, 0, 0, Some(SYSTEM_FILE_CTX))
        .expect("mkdir /system/bin");
    ext4_fs
        .create_symlink(
            "/system/bin/adbd",
            "/old/adbd",
            0,
            2000,
            Some(SYSTEM_FILE_CTX),
        )
        .expect("symlink adbd");
    ext4_fs
        .create_symlink(
            "/persist",
            "/mnt/vendor/persist",
            0,
            0,
            Some(SYSTEM_FILE_CTX),
        )
        .expect("symlink persist");

    let sample_pruned = format!("{}/Dummy.apk", PRUNED_GSI_PATHS[0]);
    write_ext4_file(&mut ext4_fs, &sample_pruned, b"unused");

    ext4_fs.flush().expect("flush synthetic gsi");
}

pub fn build_synthetic_gsi_ext4(path: &Path, android_release: &str, with_avb_footer: bool) {
    if android_release == "15" {
        // Cache raw bytes rather than a TempDir so the staging directory is cleaned up on drop.
        let cached = CACHED_GSI_15_EXT4.get_or_init(|| {
            let tmp = tempfile::tempdir().expect("tempdir for cached synthetic gsi");
            let cached_path = tmp.path().join("gsi15.img");
            write_fresh_synthetic_gsi_ext4(&cached_path, "15");
            fs::read(&cached_path).expect("read cached synthetic gsi")
        });
        fs::write(path, cached).expect("write cached synthetic gsi");
    } else {
        write_fresh_synthetic_gsi_ext4(path, android_release);
    }

    if with_avb_footer {
        let footer_spec = AvbFooterSignSpec {
            key: None,
            rollback_index: 0,
            rollback_index_location: 0,
            flags: 0,
            release_string: TEST_AVB_RELEASE,
        };
        avb_write_hashtree_footer_file(
            path,
            "system",
            0,
            AVB_BLOCK_SIZE,
            "sha256",
            &[0x11_u8; 16],
            0,
            0,
            &[],
            &footer_spec,
        )
        .expect("append input footer");
    }
}

pub fn read_xattr_value(
    ext4_fs: &Ext4Fs<qhen_ext4::ReadOnlyExt4File>,
    path: &str,
    name: &str,
) -> Vec<u8> {
    let stat = ext4_fs.stat(path).expect("stat");
    let attrs = ext4_fs.read_inode_xattrs(stat.ino).expect("read xattrs");
    attrs
        .into_iter()
        .find(|attr| qhen_ext4::xattr::format_xattr_name(attr).ok().as_deref() == Some(name))
        .map(|attr| attr.value)
        .unwrap_or_default()
}

pub fn staged_mount(
    staged_path: &'static str,
    target_path: &'static str,
    phase: MountPhase,
) -> StagedOverride {
    StagedOverride {
        staged_path,
        target_path,
        phase,
    }
}

pub const SAMPLE_BENGAL_AUDIO_POLICY_XML: &str = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<audioPolicyConfiguration version=\"7.0\">
    <modules>
        <module name=\"primary\" halVersion=\"2.0\">
            <attachedDevices>
                <item>Speaker</item>
                <item>Earpiece</item>
                <item>Telephony Tx</item>
                <item>Built-In Mic</item>
                <item>Built-In Back Mic</item>
                <item>Telephony Rx</item>
                <item>FM Tuner</item>
            </attachedDevices>
            <mixPorts>
                <mixPort name=\"primary output\" role=\"source\"/>
                <mixPort name=\"voice_tx\" role=\"source\"/>
                <mixPort name=\"incall_music_uplink\" role=\"source\"/>
                <mixPort name=\"primary input\" role=\"sink\" maxOpenCount=\"2\" maxActiveCount=\"2\"/>
                <mixPort name=\"record_24\" role=\"sink\"/>
                <mixPort name=\"voice_rx\" role=\"sink\"/>
                <mixPort name=\"compress_passthrough\" role=\"sink\"/>
            </mixPorts>
            <devicePorts>
                <devicePort tagName=\"Earpiece\" type=\"AUDIO_DEVICE_OUT_EARPIECE\" role=\"sink\"/>
                <devicePort tagName=\"Speaker\" type=\"AUDIO_DEVICE_OUT_SPEAKER\" role=\"sink\"/>
                <devicePort tagName=\"Line\" type=\"AUDIO_DEVICE_OUT_LINE\" role=\"sink\"/>
                <devicePort tagName=\"BT A2DP Out\" type=\"AUDIO_DEVICE_OUT_BLUETOOTH_A2DP\" role=\"sink\"/>
                <devicePort tagName=\"BT A2DP Headphones\" type=\"AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_HEADPHONES\" role=\"sink\"/>
                <devicePort tagName=\"BT A2DP Speaker\" type=\"AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_SPEAKER\" role=\"sink\"/>
                <devicePort tagName=\"USB Headset Out\" type=\"AUDIO_DEVICE_OUT_USB_HEADSET\" role=\"sink\"/>
                <devicePort tagName=\"Telephony Tx\" type=\"AUDIO_DEVICE_OUT_TELEPHONY_TX\" role=\"sink\"/>
                <devicePort tagName=\"HDMI\" type=\"AUDIO_DEVICE_OUT_AUX_DIGITAL\" role=\"sink\"/>
                <devicePort tagName=\"Proxy\" type=\"AUDIO_DEVICE_OUT_PROXY\" role=\"sink\"/>
                <devicePort tagName=\"FM\" type=\"AUDIO_DEVICE_OUT_FM\" role=\"sink\"/>
                <devicePort tagName=\"Built-In Mic\" type=\"AUDIO_DEVICE_IN_BUILTIN_MIC\" role=\"source\"/>
                <devicePort tagName=\"Built-In Back Mic\" type=\"AUDIO_DEVICE_IN_BACK_MIC\" role=\"source\"/>
                <devicePort tagName=\"FM Tuner\" type=\"AUDIO_DEVICE_IN_FM_TUNER\" role=\"source\"/>
                <devicePort tagName=\"Telephony Rx\" type=\"AUDIO_DEVICE_IN_TELEPHONY_RX\" role=\"source\"/>
                <devicePort tagName=\"USB Headset In\" type=\"AUDIO_DEVICE_IN_USB_HEADSET\" role=\"source\"/>
            </devicePorts>
            <routes>
                <route type=\"mix\" sink=\"Earpiece\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"Speaker\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"Line\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"HDMI\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"Proxy\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"FM\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"USB Headset Out\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"BT A2DP Out\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"BT A2DP Headphones\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"BT A2DP Speaker\" sources=\"primary output\"/>
                <route type=\"mix\" sink=\"Telephony Tx\" sources=\"voice_tx,incall_music_uplink\"/>
                <route type=\"mix\" sink=\"voice_rx\" sources=\"Telephony Rx\"/>
                <route type=\"mix\" sink=\"primary input\" sources=\"Built-In Mic,Built-In Back Mic,FM Tuner,USB Headset In,\"/>
            </routes>
        </module>
        <module name=\"a2dp\" halVersion=\"2.0\">
            <mixPorts>
                <mixPort name=\"a2dp input\" role=\"sink\"/>
            </mixPorts>
            <devicePorts>
                <devicePort tagName=\"BT A2DP In\" type=\"AUDIO_DEVICE_IN_BLUETOOTH_A2DP\" role=\"source\"/>
            </devicePorts>
            <routes>
                <route type=\"mix\" sink=\"a2dp input\" sources=\"BT A2DP In\"/>
            </routes>
        </module>
    </modules>
</audioPolicyConfiguration>
";

pub fn sample_bengal_resourcemanager_bytes() -> Vec<u8> {
    let mut raw = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<!-- Copyright ".to_vec();
    raw.push(0xA9); // ISO-8859-1 copyright sign (invalid UTF-8)
    raw.extend_from_slice(
        b" 2024 -->
<resource_manager_info>
    <device_profile>
        <in-device>
            <id>PAL_DEVICE_IN_HANDSET_MIC</id>
            <snd_device_name>handset-mic</snd_device_name>
            <ec_rx_device>
                <id>PAL_DEVICE_OUT_HANDSET</id>
                <id>PAL_DEVICE_OUT_SPEAKER</id>
            </ec_rx_device>
            <usecase>
                <name>PAL_STREAM_VOIP_TX</name>
                <devicePP-metadata>
                    <kvpair key=\"0xAD000000\" value=\"0xAD00000D\"/>
                </devicePP-metadata>
            </usecase>
        </in-device>
        <in-device>
            <id>PAL_DEVICE_IN_SPEAKER_MIC</id>
            <snd_device_name>speaker-mic</snd_device_name>
            <ec_rx_device>
                <id>PAL_DEVICE_OUT_SPEAKER</id>
            </ec_rx_device>
            <usecase>
                <name>PAL_STREAM_LOW_LATENCY</name>
                <snd_device_name>nested-keep</snd_device_name>
            </usecase>
            <usecase>
                <name>PAL_STREAM_VOIP_TX</name>
                <devicePP-metadata>
                    <kvpair key=\"0xAD000000\" value=\"0xAD00000D\"/>
                </devicePP-metadata>
            </usecase>
        </in-device>
        <out-device>
            <id>PAL_DEVICE_OUT_WIRED_HEADSET</id>
            <snd_device_name>headphones</snd_device_name>
            <usecase>
                <name>PAL_STREAM_DEEP_BUFFER</name>
            </usecase>
        </out-device>
        <out-device>
            <id>PAL_DEVICE_OUT_WIRED_HEADPHONE</id>
            <snd_device_name>headphones</snd_device_name>
            <usecase>
                <name>PAL_STREAM_DEEP_BUFFER</name>
            </usecase>
        </out-device>
    </device_profile>
</resource_manager_info>
",
    );
    raw
}

pub fn sample_bengal_usecase_kv_bytes() -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"iso-8859-1\"?>\n\
         <usecase_kv>\n\
         \x20   <stream type=\"PAL_STREAM_VOIP_TX\">\n\
         \x20       <keys_and_values>\n\
         \x20           <graph_kv key=\"0xB1000000\" value=\"0xB1000009\"/>\n\
         \x20       </keys_and_values>\n\
         \x20   </stream>\n\
         \x20   <stream type=\"PAL_STREAM_VOICE_RECOGNITION\">\n\
         \x20       <keys_and_values Direction=\"TX\" Instance=\"1\">\n\
         \x20           <graph_kv key=\"0xB1000000\" value=\"0xB100000A\"/>\n\
         \x20       </keys_and_values>\n\
         \x20   </stream>\n\
         \x20   <keys_and_values StreamType=\"PAL_STREAM_VOIP_TX\">\n\
         \x20       <graph_kv key=\"0xA3000000\" value=\"0xA3000004\"/>\n\
         \x20       <graph_kv key=\"0xAD000000\" value=\"0xAD00000D\"/>\n\
         \x20   </keys_and_values>\n\
         \x20   <keys_and_values StreamType=\"PAL_STREAM_VOIP_TX\">\n\
         \x20       <graph_kv key=\"0xA3000000\" value=\"0xA3000001\"/>\n\
         \x20       <graph_kv key=\"0xAD000000\" value=\"0xAD00000D\"/>\n\
         \x20   </keys_and_values>\n\
         \x20   <keys_and_values StreamType=\"PAL_STREAM_VOIP_TX\" CustomConfig=\"keep\">\n\
         \x20       <graph_kv key=\"0xA3000000\" value=\"0xA3000001\"/>\n\
         \x20       <graph_kv key=\"0xAD000000\" value=\"0xAD00000D\"/>\n\
         \x20   </keys_and_values>\n",
    );
    for dev_val in [
        "0xA3000001",
        "0xA3000004",
        "0xA3000008",
        "0xA3000009",
        "0xA300000A",
    ] {
        xml.push_str(&format!(
            "    <keys_and_values StreamType=\"PAL_STREAM_VOICE_RECOGNITION\">\n\
             \x20       <graph_kv key=\"0xA3000000\" value=\"{dev_val}\"/>\n\
             \x20       <graph_kv key=\"0xAD000000\" value=\"0xAD000017\"/>\n\
             \x20   </keys_and_values>\n"
        ));
    }
    xml.push_str("</usecase_kv>\n");
    xml.into_bytes()
}

pub fn build_bengal_firmware_dir(dir: &Path, include_usecase_kv: bool) {
    let sys_dir = dir.join("system/system");
    let vendor_dir = dir.join("vendor");
    fs::create_dir_all(&sys_dir).unwrap();
    fs::create_dir_all(vendor_dir.join("bin")).unwrap();
    fs::create_dir_all(vendor_dir.join("etc/audio")).unwrap();
    fs::create_dir_all(vendor_dir.join("etc/vintf")).unwrap();
    fs::create_dir_all(vendor_dir.join("etc/perf")).unwrap();
    fs::create_dir_all(vendor_dir.join("etc/wifi")).unwrap();

    fs::write(
        sys_dir.join("build.prop"),
        "ro.build.version.release=15\nro.build.display.id=8.0.0\n\
         ro.build.version.security_patch=2026-09-05\n",
    )
    .unwrap();
    fs::write(
        vendor_dir.join("build.prop"),
        "ro.product.vendor.device=bengal_515\nro.board.platform=bengal\n",
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/vintf/manifest.xml"),
        "<manifest version=\"4.0\" type=\"device\" target-level=\"7\">\n\
         \x20   <hal format=\"aidl\">\n\
         \x20       <name>android.hardware.drm</name>\n\
         \x20       <fqname>ICryptoFactory/wfdhdcp</fqname>\n\
         \x20       <fqname>IDrmFactory/wfdhdcp</fqname>\n\
         \x20   </hal>\n\
         \x20   <hal format=\"hidl\">\n\
         \x20       <name>vendor.sie.hardware.sectrace</name>\n\
         \x20       <fqname>@2.0::ISectrace/default</fqname>\n\
         \x20   </hal>\n\
         \x20   <hal format=\"hidl\">\n\
         \x20       <name>vendor.qti.hardware.wifidisplaysession</name>\n\
         \x20       <fqname>@1.0::IWifiDisplaySession/wifidisplaysession</fqname>\n\
         \x20   </hal>\n\
         \x20   <hal format=\"hidl\">\n\
         \x20       <name>android.hardware.nfc</name>\n\
         \x20       <fqname>@1.2::INfc/default</fqname>\n\
         \x20   </hal>\n\
         \x20   <hal format=\"hidl\">\n\
         \x20       <name>vendor.qti.hardware.trustedui</name>\n\
         \x20       <fqname>@1.2::ITrustedUI/default</fqname>\n\
         \x20   </hal>\n\
         \x20   <hal format=\"aidl\">\n\
         \x20       <name>android.hardware.gatekeeper</name>\n\
         \x20       <fqname>IGatekeeper/default</fqname>\n\
         \x20   </hal>\n\
         </manifest>\n",
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/audio/audio_policy_configuration_gaming.xml"),
        SAMPLE_BENGAL_AUDIO_POLICY_XML,
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/resourcemanager_bengal_qrd.xml"),
        sample_bengal_resourcemanager_bytes(),
    )
    .unwrap();
    if include_usecase_kv {
        fs::write(
            vendor_dir.join("etc/usecaseKvManager.xml"),
            sample_bengal_usecase_kv_bytes(),
        )
        .unwrap();
    }
    fs::write(
        vendor_dir.join("etc/perf/perfconfigstore.xml"),
        SAMPLE_PERF_CONFIG_XML,
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/perf/targetsysnodesconfigs.xml"),
        "<ResourceConfigs>\n\
         \x20   <PerfResources>\n\
         \x20       <SysNode Idx=\"0x6\" Node=\"no\" />\n\
         \x20   </PerfResources>\n\
         </ResourceConfigs>\n",
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/perf/perfboostsconfig.xml"),
        "<BoostConfigs>\n\
         \x20   <PerfBoost>\n\
         \x20       <Config Id=\"0x00001083\" Enable=\"true\" Timeout=\"400\" Target=\"bengal\"\n\
         \x20               Resources=\"0x40804000, 2016, 0x40804100, 1804, 0x40800000, 2208, 0x40800100, 1708\" />\n\
         \x20   </PerfBoost>\n\
         </BoostConfigs>\n",
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/usb_audio_policy_configuration.xml"),
        "<module name=\"usb\" halVersion=\"2.0\">\n\
         \x20   <mixPorts>\n\
         \x20       <mixPort name=\"usb_device output\" role=\"source\"/>\n\
         \x20       <mixPort name=\"usb_device input\" role=\"sink\"/>\n\
         \x20   </mixPorts>\n\
         \x20   <devicePorts>\n\
         \x20       <devicePort tagName=\"USB Device Out\" type=\"AUDIO_DEVICE_OUT_USB_DEVICE\" role=\"sink\"/>\n\
         \x20       <devicePort tagName=\"USB Device In\" type=\"AUDIO_DEVICE_IN_USB_DEVICE\" role=\"source\"/>\n\
         \x20   </devicePorts>\n\
         \x20   <routes>\n\
         \x20       <route type=\"mix\" sink=\"USB Device Out\" sources=\"usb_device output\"/>\n\
         \x20       <route type=\"mix\" sink=\"usb_device input\" sources=\"USB Device In\"/>\n\
         \x20   </routes>\n\
         </module>\n",
    )
    .unwrap();
    fs::write(
        vendor_dir.join("etc/wifi/WCNSS_qcom_cfg.ini"),
        SAMPLE_WCNSS_QCOM_CFG_INI,
    )
    .unwrap();
    fs::write(
        vendor_dir.join("bin/init.qti.display_boot.sh"),
        "#!/vendor/bin/sh\n        setprop vendor.display.enable_rounded_corner 1\n",
    )
    .unwrap();
    pack_firmware_dir_images(dir);
}

fn dir_file_bytes(dir: &Path) -> u64 {
    let mut total = 0_u64;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            total += dir_file_bytes(&path);
        } else if let Ok(meta) = fs::metadata(&path) {
            total += meta.len();
        }
    }
    total
}

/// Packs any staged system/, system_ext/, vendor/, or odm/ subdirectories inside dir into
/// unslotted raw ext4 <part>.img files (replacing previous images when repacking after test
/// mutations).
pub fn pack_firmware_dir_images(dir: &Path) {
    for part in ["system", "system_ext", "vendor", "odm"] {
        let part_dir = dir.join(part);
        if !part_dir.is_dir() {
            continue;
        }
        let img_path = dir.join(format!("{part}.img"));
        let _ = fs::remove_file(&img_path);
        // Reserve double the payload bytes plus 512 KiB for ext4 metadata and inode tables.
        let size_bytes = round_up_u64(dir_file_bytes(&part_dir) * 2 + 512 * 1024, 4096);
        create_ext4_image(&img_path, size_bytes, Some(&part_dir), &[]);
    }
}

/// Returns sorted entry file names in dir for exact output-directory assertions.
pub fn sorted_dir_file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Wraps raw ext4 firmware images (system.img, vendor.img, and optional odm.img) in fw_dir into a
/// complete synthetic full A/B OTA zip with AVB footers, init_boot.img, a signed recovery.img, and
/// a signed vbmeta pair.
pub fn write_synthetic_full_ota_from_fw_dir(
    work_dir: &Path,
    out_zip: &Path,
    device_name: &str,
    spl: &str,
    fw_dir: &Path,
    rollback_index: u64,
) {
    fs::create_dir_all(work_dir).unwrap();
    let copy_and_footer = |name: &str, salt_byte: u8| -> PathBuf {
        let src = fw_dir.join(format!("{name}.img"));
        let dst = work_dir.join(format!("{name}.img"));
        fs::copy(&src, &dst).unwrap();
        let raw_len = fs::metadata(&dst).unwrap().len();
        add_system_hashtree_footer_with_size(
            &dst,
            raw_len + 128 * 1024,
            &make_hashtree_template_no_fec(name, raw_len, salt_byte),
            &[],
            TEST_AVB_RELEASE,
        )
        .unwrap();
        dst
    };

    let sys_path = copy_and_footer("system", 0x11);
    let system_ext_path = fw_dir
        .join("system_ext.img")
        .is_file()
        .then(|| copy_and_footer("system_ext", 0x55));
    let vendor_path = copy_and_footer("vendor", 0x22);
    let odm_path = fw_dir
        .join("odm.img")
        .is_file()
        .then(|| copy_and_footer("odm", 0x44));
    write_footered_ext4_part(
        work_dir,
        "product",
        &[("/etc/build.prop", b"ro.product.name=stock\n")],
        0x33,
        Some("15"),
        TEST_AVB_RELEASE,
    );
    let prod_path = work_dir.join("product.img");

    let init_path = work_dir.join("init_boot.img");
    write_synthetic_init_boot_img(&init_path, b"\x7fELF_STOCK_INIT", &[], TEST_AVB_RELEASE);

    let stock_chain_key = qhen_testutil::avb::mock_avb_rsa2048_key();
    let rsa4096 = AvbSigningKey::aosp_testkey_rsa4096().unwrap();
    let stock_otacerts = make_single_cert_zip(
        "stock.x509.pem",
        b"-----BEGIN CERTIFICATE-----\nSTOCK\n-----END CERTIFICATE-----\n",
    );
    let rec_path = work_dir.join("recovery.img");
    let rec_sign = HashFooterSignOpts {
        key: stock_chain_key,
        rollback_index,
        rollback_index_location: 1,
    };
    write_synthetic_recovery_img(
        &rec_path,
        &stock_otacerts,
        &[],
        Some(&rec_sign),
        TEST_AVB_RELEASE,
    );

    let mut vbs_parts: Vec<(&Path, &str)> = vec![(&sys_path, "system"), (&prod_path, "product")];
    if let Some(ref sys_ext) = system_ext_path {
        vbs_parts.push((sys_ext, "system_ext"));
    }
    let mut vb_parts: Vec<(&Path, &str)> =
        vec![(&init_path, "init_boot"), (&vendor_path, "vendor")];
    if let Some(ref odm) = odm_path {
        vb_parts.push((odm, "odm"));
    }
    let (vbs_path, vb_path) = write_signed_vbmeta_pair(
        work_dir,
        &VbmetaPairSpec {
            vbs_key: stock_chain_key,
            top_key: &rsa4096,
            recovery_key: stock_chain_key,
            vbs_rollback_index: rollback_index,
            rollback_index,
            release_string: TEST_AVB_RELEASE,
            vbs_parts: &vbs_parts,
            vb_parts: &vb_parts,
        },
    );

    let mut specs = vec![
        SyntheticPartSpec::from_file("system", true, &sys_path),
        SyntheticPartSpec::from_file("product", true, &prod_path),
    ];
    if let Some(ref sys_ext) = system_ext_path {
        specs.push(SyntheticPartSpec::from_file("system_ext", true, sys_ext));
    }
    specs.push(SyntheticPartSpec::from_file("vendor", true, &vendor_path));
    if let Some(ref odm) = odm_path {
        specs.push(SyntheticPartSpec::from_file("odm", true, odm));
    }
    specs.extend([
        SyntheticPartSpec::from_file("init_boot", false, &init_path),
        SyntheticPartSpec::from_file("recovery", false, &rec_path),
        SyntheticPartSpec::from_file("vbmeta", false, &vb_path),
        SyntheticPartSpec::from_file("vbmeta_system", false, &vbs_path),
    ]);
    write_synthetic_ota_zip(out_zip, device_name, spl, &specs);
}
