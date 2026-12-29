//! Synthetic Android A/B OTA payload (CrAU v2) and ZIP package builders for tests.

use std::io::{Cursor, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bzip2::Compression as BzCompression;
use bzip2::write::BzEncoder;
use lzma_rust2::{XzOptions, XzWriter};
use prost::Message;
use qhen_ota::{CRAU_HEADER_BYTES, CRAU_MAGIC, InstallOpType, proto};
use qhen_sys::sha256_bytes;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const OTA_BLOCK_BYTES: usize = 4096;
const CRAU_FORMAT_VERSION: u64 = 2;
const DEFAULT_GROUP_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_TIMESTAMP: i64 = 1_700_000_000;

/// Partition specification for building a synthetic CrAU v2 OTA payload.
pub struct OtaPartSpec<'a> {
    pub name: &'a str,
    pub is_dynamic: bool,
    pub ops: Vec<(InstallOpType, Vec<u8>)>,
}

impl<'a> OtaPartSpec<'a> {
    /// Creates a single-REPLACE partition spec, zero-padding raw up to a non-zero 4 KiB multiple.
    pub fn replace_padded(name: &'a str, is_dynamic: bool, raw: &[u8]) -> Self {
        let mut padded = raw.to_vec();
        let aligned = padded
            .len()
            .next_multiple_of(OTA_BLOCK_BYTES)
            .max(OTA_BLOCK_BYTES);
        padded.resize(aligned, 0);
        Self {
            name,
            is_dynamic,
            ops: vec![(InstallOpType::Replace, padded)],
        }
    }
}

/// Compresses data with fast bzip2 for synthetic REPLACE_BZ OTA operations.
pub fn compress_bz2(data: &[u8]) -> Vec<u8> {
    let mut encoder = BzEncoder::new(Vec::new(), BzCompression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn compress_xz(data: &[u8]) -> Vec<u8> {
    let mut writer = XzWriter::new(Vec::new(), XzOptions::with_preset(0)).unwrap();
    writer.write_all(data).unwrap();
    writer.finish().unwrap()
}

fn append_blob(
    blob_stream: &mut Vec<u8>,
    bytes: &[u8],
) -> (Option<u64>, Option<u64>, Option<Vec<u8>>) {
    let offset = blob_stream.len() as u64;
    let digest = sha256_bytes(bytes).to_vec();
    blob_stream.extend_from_slice(bytes);
    (Some(offset), Some(bytes.len() as u64), Some(digest))
}

/// Frames a CrAU v2 payload.bin and formats its matching payload_properties.txt content.
pub fn encode_crau_payload(
    manifest_bytes: &[u8],
    meta_sig: &[u8],
    blobs: &[u8],
    extra_props: &str,
    tamper_file_hash: bool,
) -> (Vec<u8>, String) {
    let meta_size = CRAU_HEADER_BYTES + manifest_bytes.len();
    let mut payload = Vec::with_capacity(meta_size + meta_sig.len() + blobs.len());
    payload.extend_from_slice(CRAU_MAGIC);
    payload.extend_from_slice(&CRAU_FORMAT_VERSION.to_be_bytes());
    payload.extend_from_slice(&(manifest_bytes.len() as u64).to_be_bytes());
    payload.extend_from_slice(&(meta_sig.len() as u32).to_be_bytes());
    payload.extend_from_slice(manifest_bytes);
    let meta_hash = sha256_bytes(&payload);
    payload.extend_from_slice(meta_sig);
    payload.extend_from_slice(blobs);

    let mut file_hash = sha256_bytes(&payload);
    if tamper_file_hash {
        file_hash[0] ^= 0xff;
    }
    let props = format!(
        "FILE_HASH={}\nFILE_SIZE={}\nMETADATA_HASH={}\nMETADATA_SIZE={meta_size}\n{extra_props}",
        BASE64.encode(file_hash),
        payload.len(),
        BASE64.encode(meta_hash),
    );
    (payload, props)
}

/// Builds a synthetic full A/B CrAU v2 payload and payload_properties.txt, returning
/// (payload_bytes, properties_text, reconstructed_partition_images).
pub fn build_ota_payload(
    parts: &[OtaPartSpec<'_>],
    extra_props: &str,
    tamper_file_hash: bool,
) -> (Vec<u8>, String, Vec<Vec<u8>>) {
    let mut blob_stream = Vec::new();
    let mut proto_parts = Vec::with_capacity(parts.len());
    let mut dynamic_names = Vec::new();
    let mut expected_images = Vec::with_capacity(parts.len());

    for part in parts {
        if part.is_dynamic {
            dynamic_names.push(part.name.to_owned());
        }
        let mut full_img = Vec::new();
        let mut ops = Vec::with_capacity(part.ops.len());
        let mut cur_block = 0_u64;

        for (op_type, plain) in &part.ops {
            assert!(plain.len().is_multiple_of(OTA_BLOCK_BYTES));
            let num_blocks = (plain.len() / OTA_BLOCK_BYTES) as u64;
            full_img.extend_from_slice(plain);

            let (data_offset, data_length, data_sha256_hash) = match op_type {
                InstallOpType::Zero => (None, Some(0), None),
                InstallOpType::Replace => append_blob(&mut blob_stream, plain),
                InstallOpType::ReplaceBz => append_blob(&mut blob_stream, &compress_bz2(plain)),
                InstallOpType::ReplaceXz => append_blob(&mut blob_stream, &compress_xz(plain)),
            };
            ops.push(proto::InstallOperation {
                op_type: Some(*op_type as u32),
                data_offset,
                data_length,
                dst_extents: vec![proto::Extent {
                    start_block: Some(cur_block),
                    num_blocks: Some(num_blocks),
                }],
                dst_length: Some(plain.len() as u64),
                data_sha256_hash,
                ..Default::default()
            });
            cur_block += num_blocks;
        }

        let img_hash = (!full_img.is_empty()).then(|| sha256_bytes(&full_img).to_vec());
        proto_parts.push(proto::PartitionUpdate {
            partition_name: Some(part.name.to_owned()),
            new_partition_info: Some(proto::PartitionInfo {
                size: Some(full_img.len() as u64),
                hash: img_hash,
            }),
            operations: ops,
            version: Some("1.0".to_owned()),
            ..Default::default()
        });
        expected_images.push(full_img);
    }

    let manifest = proto::DeltaArchiveManifest {
        block_size: Some(OTA_BLOCK_BYTES as u32),
        minor_version: Some(0),
        partial_update: Some(false),
        max_timestamp: Some(DEFAULT_MAX_TIMESTAMP),
        dynamic_partition_metadata: Some(proto::DynamicPartitionMetadata {
            groups: vec![proto::DynamicPartitionGroup {
                name: Some("qti_dynamic_partitions".to_owned()),
                size: Some(DEFAULT_GROUP_SIZE_BYTES),
                partition_names: dynamic_names,
            }],
            snapshot_enabled: Some(true),
            vabc_enabled: Some(false),
            ..Default::default()
        }),
        partitions: proto_parts,
        ..Default::default()
    };
    let manifest_bytes = manifest.encode_to_vec();
    let (payload, props) = encode_crau_payload(
        &manifest_bytes,
        &[],
        &blob_stream,
        extra_props,
        tamper_file_hash,
    );
    (payload, props, expected_images)
}

/// Wraps payload.bin, payload_properties.txt, and optional META-INF/com/android/metadata into an
/// in-memory OTA ZIP archive.
pub fn wrap_ota_zip(
    payload: &[u8],
    props: &str,
    metadata: Option<&str>,
    deflate_payload: bool,
    deflate_meta: bool,
) -> Vec<u8> {
    let method = |deflate: bool| {
        if deflate {
            CompressionMethod::Deflated
        } else {
            CompressionMethod::Stored
        }
    };
    let payload_opts = SimpleFileOptions::default().compression_method(method(deflate_payload));
    let meta_opts = SimpleFileOptions::default().compression_method(method(deflate_meta));

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        writer.start_file("payload.bin", payload_opts).unwrap();
        writer.write_all(payload).unwrap();
        writer
            .start_file("payload_properties.txt", meta_opts)
            .unwrap();
        writer.write_all(props.as_bytes()).unwrap();
        if let Some(meta_text) = metadata {
            writer
                .start_file("META-INF/com/android/metadata", meta_opts)
                .unwrap();
            writer.write_all(meta_text.as_bytes()).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}
