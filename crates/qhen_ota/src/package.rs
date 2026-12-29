//! Android A/B OTA .zip reader, CrAU v2 manifest validator, and streaming operation decoder.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::Path;
use std::time::Instant;

use bzip2::read::BzDecoder;
use lzma_rust2::XzReader;
use prost::Message;
use qhen_avb::{
    AVB_FOOTER_SIZE, AVB_HEADER_SIZE, AVB_IMAGE_MAGIC, AvbHeaderInfo, parse_avb_footer_trailer,
    parse_avb_header_info, parse_avb_header_info_any,
};
use qhen_sys::{format_size, hex_encode, lookup_kv_line, pread_full, sha256_bytes};
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipArchive};

use crate::crau::{
    CRAU_HEADER_BYTES, InstallOpType, OTA_MAX_PARTITIONS, decode_b64_sha256, is_valid_part_name,
    parse_crau_header, pre_device_matches,
};
use crate::error::{OtaError, OtaResult};
use crate::proto;

const ZIP_SMALL_TEXT_MAX_BYTES: usize = 1024 * 1024;
const OTA_MAX_OP_ALLOC_BYTES: u64 = 64 * 1024 * 1024;
const OTA_HASH_BUF_BYTES: usize = 2 * 1024 * 1024;
const OTA_DECODE_BATCH_SIZE: usize = 32;
const OTA_AVB_MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct OtaInstallOp {
    pub op_type: InstallOpType,
    pub data_offset: u64,
    pub data_length: u64,
    pub dst_offset: u64,
    pub dst_length: u64,
    pub data_sha256: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct OtaPartitionManifest {
    pub name: String,
    pub is_dynamic: bool,
    pub size_bytes: u64,
    pub has_hash: bool,
    pub expected_sha256: [u8; 32],
    pub ops: Vec<OtaInstallOp>,
    pub version: String,
    pub estimate_cow_size: Option<u64>,
}

pub struct OtaPackage {
    zip_file: File,
    payload_is_stored: bool,
    pub payload_compression_desc: String,
    pub payload_offset: u64,
    pub payload_size: u64,
    payload_blobs_offset: u64,
    pub prop_lines: Vec<String>,
    pub pre_device: Option<String>,
    pub minor_version: u32,
    pub partial_update: bool,
    pub max_timestamp: i64,
    pub snapshot_enabled: bool,
    pub vabc_enabled: bool,
    pub vabc_compression_param: String,
    pub cow_version: u32,
    pub parts: Vec<OtaPartitionManifest>,
    pub vbmeta_avb: Option<AvbHeaderInfo>,
    pub vbmeta_system_avb: Option<AvbHeaderInfo>,
}

fn read_small_zip_text<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    entry_name: &str,
    required: bool,
) -> OtaResult<Option<String>> {
    let entry = match archive.by_name(entry_name) {
        Ok(found) => found,
        Err(_) if !required => return Ok(None),
        Err(err) => {
            return Err(OtaError::Zip(format!(
                "missing or unreadable ZIP entry '{entry_name}': {err}"
            )));
        }
    };
    if entry.size() > ZIP_SMALL_TEXT_MAX_BYTES as u64 {
        return Err(OtaError::InvalidManifest(format!(
            "ZIP entry '{entry_name}' size {} exceeds limit",
            entry.size()
        )));
    }
    let mut buf = Vec::with_capacity(entry.size() as usize);
    entry
        .take(ZIP_SMALL_TEXT_MAX_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| OtaError::Zip(format!("failed reading '{entry_name}': {err}")))?;
    if buf.len() > ZIP_SMALL_TEXT_MAX_BYTES {
        return Err(OtaError::InvalidManifest(format!(
            "ZIP entry '{entry_name}' exceeded max text size"
        )));
    }
    let text = String::from_utf8(buf)
        .map_err(|err| OtaError::InvalidManifest(format!("'{entry_name}' is not UTF-8: {err}")))?;
    Ok(Some(text))
}

fn parse_prop_lines(prop_text: &str) -> OtaResult<Vec<String>> {
    let mut out = Vec::new();
    for line in prop_text.replace("\r\n", "\n").lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !trimmed.contains('=') {
            return Err(OtaError::InvalidManifest(format!(
                "malformed line in payload_properties.txt: '{trimmed}'"
            )));
        }
        out.push(trimmed.to_owned());
    }
    Ok(out)
}

fn require_prop<'a>(prop_text: &'a str, key: &str) -> OtaResult<&'a str> {
    lookup_kv_line(prop_text, key)
        .ok_or_else(|| OtaError::InvalidManifest(format!("payload_properties.txt missing {key}")))
}

fn read_payload_manifest<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    payload_entry_idx: usize,
    exp_file_size: u64,
    exp_meta_size: u64,
    exp_hashes: Option<(&[u8; 32], &[u8; 32])>,
) -> OtaResult<(Vec<u8>, u64)> {
    let min_hdr = CRAU_HEADER_BYTES as u64;
    if exp_file_size < min_hdr || exp_meta_size < min_hdr {
        return Err(OtaError::InvalidManifest(format!(
            "payload FILE_SIZE ({}) or METADATA_SIZE ({}) < {}",
            format_size(exp_file_size),
            format_size(exp_meta_size),
            format_size(min_hdr)
        )));
    }

    let started = Instant::now();
    if exp_hashes.is_some() {
        println!(
            "[*] Verifying payload.bin METADATA_HASH and FILE_HASH ({})...",
            format_size(exp_file_size)
        );
    }

    let mut entry = archive
        .by_index(payload_entry_idx)
        .map_err(|err| OtaError::Zip(format!("failed opening payload.bin in ZIP: {err}")))?;
    if entry.size() != exp_file_size {
        return Err(OtaError::InvalidManifest(format!(
            "payload_properties.txt FILE_SIZE ({exp_file_size}) != payload.bin size ({})",
            entry.size()
        )));
    }

    let mut hdr = [0_u8; CRAU_HEADER_BYTES];
    entry
        .read_exact(&mut hdr)
        .map_err(|err| OtaError::Io(format!("failed reading CrAU header: {err}")))?;
    let crau = parse_crau_header(&hdr, exp_file_size)?;
    let actual_meta_size = crau.metadata_size()?;
    let blobs_offset = crau.metadata_with_sig_size()?;
    if actual_meta_size != exp_meta_size {
        return Err(OtaError::InvalidManifest(format!(
            "CrAU header+manifest size ({actual_meta_size}) != METADATA_SIZE ({exp_meta_size})"
        )));
    }

    let manifest_len = usize::try_from(crau.manifest_size).map_err(|_| {
        OtaError::InvalidManifest("CrAU manifest exceeds addressable RAM".to_owned())
    })?;
    let mut manifest = vec![0_u8; manifest_len];
    entry
        .read_exact(&mut manifest)
        .map_err(|err| OtaError::Io(format!("failed reading CrAU manifest: {err}")))?;

    if let Some((exp_meta_hash, exp_file_hash)) = exp_hashes {
        let mut file_hasher = Sha256::new();
        file_hasher.update(hdr);
        file_hasher.update(&manifest);
        let actual_meta: [u8; 32] = file_hasher.clone().finalize().into();
        if actual_meta != *exp_meta_hash {
            return Err(OtaError::Integrity(format!(
                "payload.bin METADATA_HASH mismatch (expected: {}, actual: {})",
                hex_encode(exp_meta_hash),
                hex_encode(&actual_meta)
            )));
        }

        let mut total_read = actual_meta_size;
        let mut scratch = vec![0_u8; OTA_HASH_BUF_BYTES];
        loop {
            let n = entry
                .read(&mut scratch)
                .map_err(|err| OtaError::Io(format!("failed reading payload.bin stream: {err}")))?;
            if n == 0 {
                break;
            }
            file_hasher.update(&scratch[..n]);
            total_read = total_read
                .checked_add(n as u64)
                .ok_or_else(|| OtaError::Integrity("payload byte counter overflow".to_owned()))?;
        }
        if total_read != exp_file_size {
            return Err(OtaError::Integrity(format!(
                "payload.bin stream ended at {} (expected {})",
                format_size(total_read),
                format_size(exp_file_size)
            )));
        }
        let actual_file: [u8; 32] = file_hasher.finalize().into();
        if actual_file != *exp_file_hash {
            return Err(OtaError::Integrity(format!(
                "payload.bin FILE_HASH mismatch (expected: {}, actual: {})",
                hex_encode(exp_file_hash),
                hex_encode(&actual_file)
            )));
        }
        println!(
            "[+] Verified METADATA_HASH + FILE_HASH in {:.2}s",
            started.elapsed().as_secs_f64()
        );
    }

    Ok((manifest, blobs_offset))
}

fn parse_install_operations(
    part_name: &str,
    proto_ops: &[proto::InstallOperation],
    block_size: u64,
    expected_size: u64,
    blobs_offset: u64,
    payload_size: u64,
) -> OtaResult<Vec<OtaInstallOp>> {
    if expected_size == 0 {
        if !proto_ops.is_empty() {
            return Err(OtaError::InvalidManifest(format!(
                "zero-sized partition '{part_name}' must have 0 ops (found {})",
                proto_ops.len()
            )));
        }
        return Ok(Vec::new());
    }
    if proto_ops.is_empty() {
        return Err(OtaError::InvalidManifest(format!(
            "partition '{part_name}' has no InstallOperations"
        )));
    }

    let mut cur_block = 0_u64;
    let mut parsed = Vec::with_capacity(proto_ops.len());

    for (idx, raw) in proto_ops.iter().enumerate() {
        let raw_type = raw.op_type.ok_or_else(|| {
            OtaError::InvalidManifest(format!("partition {part_name} op #{idx} missing op_type"))
        })?;
        let op_type = InstallOpType::from_raw(raw_type).ok_or_else(|| {
            OtaError::InvalidManifest(format!(
                "partition {part_name} op #{idx} uses unsupported op_type {raw_type}"
            ))
        })?;
        if raw.dst_extents.is_empty() {
            return Err(OtaError::InvalidManifest(format!(
                "partition {part_name} op #{idx} has empty dst_extents"
            )));
        }

        let start_blk = cur_block;
        let mut op_blocks = 0_u64;
        for ext in &raw.dst_extents {
            let s = ext.start_block.unwrap_or(0);
            let n = ext.num_blocks.unwrap_or(0);
            if s != cur_block || n == 0 {
                return Err(OtaError::InvalidManifest(format!(
                    "partition {part_name} op #{idx} extent ({s}, {n}) non-contiguous (expected {cur_block})"
                )));
            }
            cur_block = cur_block
                .checked_add(n)
                .ok_or_else(|| OtaError::InvalidManifest("extent block overflow".to_owned()))?;
            op_blocks = op_blocks
                .checked_add(n)
                .ok_or_else(|| OtaError::InvalidManifest("operation block overflow".to_owned()))?;
        }

        let dst_offset = start_blk
            .checked_mul(block_size)
            .ok_or_else(|| OtaError::InvalidManifest("dst_offset overflow".to_owned()))?;
        let dst_length = op_blocks
            .checked_mul(block_size)
            .ok_or_else(|| OtaError::InvalidManifest("dst_length overflow".to_owned()))?;
        if dst_length == 0 || dst_length > OTA_MAX_OP_ALLOC_BYTES {
            return Err(OtaError::InvalidManifest(format!(
                "partition {part_name} op #{idx} dst_length {} exceeds limit ({})",
                format_size(dst_length),
                format_size(OTA_MAX_OP_ALLOC_BYTES)
            )));
        }

        let data_offset = raw.data_offset.unwrap_or(0);
        let data_length = raw.data_length.unwrap_or(0);
        let mut data_sha256 = [0_u8; 32];

        if op_type == InstallOpType::Zero {
            if data_length != 0 {
                return Err(OtaError::InvalidManifest(format!(
                    "partition {part_name} ZERO op #{idx} has non-zero data_length {data_length}"
                )));
            }
        } else {
            let sha_bytes = raw.data_sha256_hash.as_deref().ok_or_else(|| {
                OtaError::InvalidManifest(format!(
                    "partition {part_name} op #{idx} missing data_sha256_hash"
                ))
            })?;
            if sha_bytes.len() != 32 {
                return Err(OtaError::InvalidManifest(format!(
                    "partition {part_name} op #{idx} invalid data_sha256_hash len {}",
                    sha_bytes.len()
                )));
            }
            data_sha256.copy_from_slice(sha_bytes);

            let blob_end = blobs_offset
                .checked_add(data_offset)
                .and_then(|base| base.checked_add(data_length))
                .ok_or_else(|| OtaError::InvalidManifest("blob offset overflow".to_owned()))?;
            if blob_end > payload_size || data_length > OTA_MAX_OP_ALLOC_BYTES {
                return Err(OtaError::InvalidManifest(format!(
                    "partition {part_name} op #{idx} blob [{data_offset} + {data_length}] out of bounds ({payload_size})"
                )));
            }
            if op_type == InstallOpType::Replace && data_length != dst_length {
                return Err(OtaError::InvalidManifest(format!(
                    "partition {part_name} REPLACE op #{idx} data_length {data_length} != dst_length {dst_length}"
                )));
            }
        }

        parsed.push(OtaInstallOp {
            op_type,
            data_offset,
            data_length,
            dst_offset,
            dst_length,
            data_sha256,
        });
    }

    let covered = cur_block
        .checked_mul(block_size)
        .ok_or_else(|| OtaError::InvalidManifest("partition block byte overflow".to_owned()))?;
    if covered != expected_size {
        return Err(OtaError::InvalidManifest(format!(
            "partition {part_name} extents cover {}, expected {}",
            format_size(covered),
            format_size(expected_size)
        )));
    }
    Ok(parsed)
}

type DecodedOpEntry = (u64, Option<[u8; 32]>, Vec<u8>);

fn decoded_op_sha(op: &OtaInstallOp, decoded: &[u8]) -> [u8; 32] {
    if op.op_type == InstallOpType::Replace {
        op.data_sha256
    } else {
        sha256_bytes(decoded)
    }
}

/// Verifies compressed_blob's SHA-256 and decodes one OtaInstallOp payload chunk.
fn decode_op_blob(
    part_name: &str,
    op_idx: usize,
    op: &OtaInstallOp,
    compressed_blob: &[u8],
) -> OtaResult<Vec<u8>> {
    let dst_len = op.dst_length as usize;
    if op.op_type == InstallOpType::Zero {
        return Ok(vec![0_u8; dst_len]);
    }

    let actual_sha = sha256_bytes(compressed_blob);
    if actual_sha != op.data_sha256 {
        return Err(OtaError::Integrity(format!(
            "partition {part_name} op #{op_idx} blob SHA-256 mismatch (expected: {}, actual: {})",
            hex_encode(&op.data_sha256),
            hex_encode(&actual_sha)
        )));
    }

    let max_read = (dst_len as u64).saturating_add(1);
    let mut out = match op.op_type {
        InstallOpType::Replace => compressed_blob.to_vec(),
        InstallOpType::ReplaceBz => {
            let mut decoded = Vec::with_capacity(dst_len);
            BzDecoder::new(compressed_blob)
                .take(max_read)
                .read_to_end(&mut decoded)
                .map_err(|err| {
                    OtaError::Decompression(format!(
                        "bzip2 decode failed on {part_name} op #{op_idx}: {err}"
                    ))
                })?;
            decoded
        }
        InstallOpType::ReplaceXz => {
            let mut decoded = Vec::with_capacity(dst_len);
            XzReader::new(Cursor::new(compressed_blob), false)
                .take(max_read)
                .read_to_end(&mut decoded)
                .map_err(|err| {
                    OtaError::Decompression(format!(
                        "xz decode failed on {part_name} op #{op_idx}: {err}"
                    ))
                })?;
            decoded
        }
        InstallOpType::Zero => unreachable!(),
    };

    if out.len() != dst_len {
        return Err(OtaError::Decompression(format!(
            "partition {part_name} op #{op_idx} decoded length {} != expected {dst_len}",
            out.len()
        )));
    }
    out.shrink_to_fit();
    Ok(out)
}

impl OtaPackage {
    /// Opens and fully verifies an A/B OTA zip without restricting pre-device.
    pub fn open(zip_path: &Path) -> OtaResult<Self> {
        Self::open_with_expected_devices(zip_path, None)
    }

    /// Opens and fully verifies an A/B OTA zip, requiring META-INF/com/android/metadata
    /// pre-device to match at least one entry in expected_devices when Some.
    pub fn open_with_expected_devices(
        zip_path: &Path,
        expected_devices: Option<&[&str]>,
    ) -> OtaResult<Self> {
        Self::open_path(zip_path, true, expected_devices)
    }

    /// Parses payload_properties.txt, optional META-INF/com/android/metadata, and CrAU v2
    /// manifest without hashing the full payload.bin.
    pub fn open_inspect(zip_path: &Path) -> OtaResult<Self> {
        Self::open_path(zip_path, false, None)
    }

    fn open_path(
        zip_path: &Path,
        verify_payload: bool,
        expected_devices: Option<&[&str]>,
    ) -> OtaResult<Self> {
        let f1 = File::open(zip_path).map_err(|err| {
            OtaError::Io(format!("cannot open OTA zip {}: {err}", zip_path.display()))
        })?;
        let f2 = File::open(zip_path).map_err(|err| {
            OtaError::Io(format!(
                "cannot reopen OTA zip {}: {err}",
                zip_path.display()
            ))
        })?;
        Self::open_internal(
            BufReader::new(f1),
            f2,
            &zip_path.display().to_string(),
            verify_payload,
            expected_devices,
        )
    }

    fn open_internal<R: Read + Seek>(
        archive_reader: R,
        zip_file: File,
        source_label: &str,
        verify_payload: bool,
        expected_devices: Option<&[&str]>,
    ) -> OtaResult<Self> {
        let mut archive = ZipArchive::new(archive_reader)
            .map_err(|err| OtaError::Zip(format!("invalid OTA zip {source_label}: {err}")))?;

        if verify_payload {
            println!("[*] Inspecting OTA archive: {source_label}");
        }

        let prop_text = read_small_zip_text(&mut archive, "payload_properties.txt", true)?
            .ok_or_else(|| OtaError::Zip("missing payload_properties.txt in OTA zip".to_owned()))?;
        let prop_lines = parse_prop_lines(&prop_text)?;
        let meta_opt = read_small_zip_text(
            &mut archive,
            "META-INF/com/android/metadata",
            verify_payload,
        )?;
        let pre_device = meta_opt
            .as_deref()
            .and_then(|meta| lookup_kv_line(meta, "pre-device"))
            .map(str::trim)
            .filter(|val| !val.is_empty())
            .map(str::to_owned);
        if verify_payload {
            let meta = meta_opt.as_deref().unwrap_or("");
            let ota_type = lookup_kv_line(meta, "ota-type").unwrap_or("");
            if ota_type != "AB" {
                return Err(OtaError::InvalidManifest(format!(
                    "unsupported ota-type '{ota_type}' (expected 'AB')"
                )));
            }
        }
        if let Some(allowed) = expected_devices {
            let Some(ref pre_dev) = pre_device else {
                return Err(OtaError::InvalidManifest(format!(
                    "OTA metadata missing pre-device (expected one of: {})",
                    allowed.join(", ")
                )));
            };
            if !pre_device_matches(pre_dev, allowed) {
                return Err(OtaError::InvalidManifest(format!(
                    "pre-device '{pre_dev}' does not match expected device(s): {}",
                    allowed.join(", ")
                )));
            }
        }

        let exp_file_size = require_prop(&prop_text, "FILE_SIZE")?
            .parse::<u64>()
            .map_err(|err| OtaError::InvalidManifest(format!("invalid FILE_SIZE: {err}")))?;
        let exp_file_hash = decode_b64_sha256(require_prop(&prop_text, "FILE_HASH")?)?;
        let exp_meta_size = require_prop(&prop_text, "METADATA_SIZE")?
            .parse::<u64>()
            .map_err(|err| OtaError::InvalidManifest(format!("invalid METADATA_SIZE: {err}")))?;
        let exp_meta_hash = decode_b64_sha256(require_prop(&prop_text, "METADATA_HASH")?)?;

        let payload_idx = archive
            .index_for_name("payload.bin")
            .ok_or_else(|| OtaError::Zip("OTA zip is missing 'payload.bin'".to_owned()))?;
        let (payload_is_stored, payload_compression_desc, payload_offset, payload_size) = {
            let entry = archive
                .by_index(payload_idx)
                .map_err(|err| OtaError::Zip(format!("failed inspecting payload.bin: {err}")))?;
            if entry.encrypted() {
                return Err(OtaError::Zip(
                    "encrypted payload.bin is not supported".to_owned(),
                ));
            }
            let comp = entry.compression();
            let is_stored = if comp == CompressionMethod::Stored {
                if entry.compressed_size() != entry.size() {
                    return Err(OtaError::InvalidManifest(format!(
                        "Stored payload.bin compressed_size ({}) != size ({})",
                        entry.compressed_size(),
                        entry.size()
                    )));
                }
                true
            } else {
                if verify_payload {
                    return Err(OtaError::InvalidManifest(format!(
                        "unsupported payload.bin ZIP compression method {comp:?} (expected Stored)"
                    )));
                }
                false
            };
            let data_start = entry.data_start().ok_or_else(|| {
                OtaError::Zip("unable to resolve payload.bin ZIP offset".to_owned())
            })?;
            (is_stored, format!("{comp:?}"), data_start, entry.size())
        };

        let exp_hashes = verify_payload.then_some((&exp_meta_hash, &exp_file_hash));
        let (manifest_bytes, payload_blobs_offset) = read_payload_manifest(
            &mut archive,
            payload_idx,
            exp_file_size,
            exp_meta_size,
            exp_hashes,
        )?;
        let manifest = proto::DeltaArchiveManifest::decode(&manifest_bytes[..]).map_err(|err| {
            OtaError::InvalidManifest(format!("invalid DeltaArchiveManifest protobuf: {err}"))
        })?;

        let block_size = manifest.block_size.unwrap_or(4096);
        let minor_version = manifest.minor_version.unwrap_or(0);
        let partial_update = manifest.partial_update.unwrap_or(false);
        if block_size != 4096 {
            return Err(OtaError::InvalidManifest(format!(
                "unsupported payload block_size: {block_size} (expected 4096)"
            )));
        }
        if verify_payload {
            if partial_update && !(2..=9).contains(&minor_version) {
                return Err(OtaError::InvalidManifest(format!(
                    "unsupported partial OTA minor_version: {minor_version} (expected 2..=9)"
                )));
            } else if !partial_update && minor_version != 0 {
                return Err(OtaError::InvalidManifest(format!(
                    "unsupported delta minor_version: {minor_version}"
                )));
            }
        }
        if manifest.partitions.len() > OTA_MAX_PARTITIONS {
            return Err(OtaError::InvalidManifest(format!(
                "too many partitions in OTA manifest ({})",
                manifest.partitions.len()
            )));
        }

        let mut dyn_names = HashSet::new();
        let mut snapshot_enabled = false;
        let mut vabc_enabled = false;
        let mut vabc_compression_param = String::new();
        let mut cow_version = 0_u32;
        if let Some(dm) = &manifest.dynamic_partition_metadata {
            snapshot_enabled = dm.snapshot_enabled.unwrap_or(false);
            vabc_enabled = dm.vabc_enabled.unwrap_or(false);
            vabc_compression_param = dm.vabc_compression_param.clone().unwrap_or_default();
            cow_version = dm.cow_version.unwrap_or(0);
            for grp in &dm.groups {
                for p in &grp.partition_names {
                    dyn_names.insert(p.clone());
                }
            }
        }

        let mut dynamic_parts = Vec::new();
        let mut physical_parts = Vec::new();
        let mut inspect_parts = Vec::new();
        let mut seen = HashSet::new();

        for upd in &manifest.partitions {
            let Some(name) = upd.partition_name.as_deref() else {
                if verify_payload {
                    return Err(OtaError::InvalidManifest(
                        "invalid or slotted partition name in manifest: ''".to_owned(),
                    ));
                }
                continue;
            };
            if !is_valid_part_name(name) {
                return Err(OtaError::InvalidManifest(format!(
                    "invalid or slotted partition name: '{name}'"
                )));
            }
            if !seen.insert(name.to_owned()) {
                return Err(OtaError::InvalidManifest(format!(
                    "duplicate partition '{name}' in OTA manifest"
                )));
            }

            let info = match upd.new_partition_info.as_ref() {
                Some(info) => Some(info),
                None if !verify_payload => None,
                None => {
                    return Err(OtaError::InvalidManifest(format!(
                        "partition '{name}' missing new_partition_info"
                    )));
                }
            };
            let is_dynamic = dyn_names.contains(name);
            let size_bytes = info.and_then(|i| i.size).unwrap_or(0);
            let hash_slice = info.and_then(|i| i.hash.as_deref()).unwrap_or(&[]);
            let has_hash = !hash_slice.is_empty();
            let mut expected_sha256 = [0_u8; 32];

            if size_bytes == 0 {
                if !is_dynamic {
                    return Err(OtaError::InvalidManifest(format!(
                        "partition '{name}' has size 0"
                    )));
                }
                if has_hash {
                    return Err(OtaError::InvalidManifest(format!(
                        "zero-sized dynamic partition '{name}' must omit hash"
                    )));
                }
            } else {
                if verify_payload && !has_hash {
                    return Err(OtaError::InvalidManifest(format!(
                        "partition '{name}' missing new_partition_info.hash"
                    )));
                }
                if has_hash {
                    if hash_slice.len() != 32 {
                        return Err(OtaError::InvalidManifest(format!(
                            "partition '{name}' invalid SHA-256 length {}",
                            hash_slice.len()
                        )));
                    }
                    expected_sha256.copy_from_slice(hash_slice);
                }
            }

            let ops = if verify_payload || !upd.operations.is_empty() {
                parse_install_operations(
                    name,
                    &upd.operations,
                    u64::from(block_size),
                    size_bytes,
                    payload_blobs_offset,
                    exp_file_size,
                )?
            } else {
                Vec::new()
            };

            let item = OtaPartitionManifest {
                name: name.to_owned(),
                is_dynamic,
                size_bytes,
                has_hash,
                expected_sha256,
                ops,
                version: upd.version.clone().unwrap_or_default(),
                estimate_cow_size: upd.estimate_cow_size,
            };
            if verify_payload {
                if is_dynamic {
                    dynamic_parts.push(item);
                } else {
                    physical_parts.push(item);
                }
            } else {
                inspect_parts.push(item);
            }
        }

        let parts = if verify_payload {
            dynamic_parts.extend(physical_parts);
            dynamic_parts
        } else {
            inspect_parts
        };

        let mut pkg = Self {
            zip_file,
            payload_is_stored,
            payload_compression_desc,
            payload_offset,
            payload_size,
            payload_blobs_offset,
            prop_lines,
            pre_device,
            minor_version,
            partial_update,
            max_timestamp: manifest.max_timestamp.unwrap_or(0),
            snapshot_enabled,
            vabc_enabled,
            vabc_compression_param,
            cow_version,
            parts,
            vbmeta_avb: None,
            vbmeta_system_avb: None,
        };
        if verify_payload {
            pkg.vbmeta_avb = pkg
                .find_part("vbmeta")
                .map(|p| pkg.parse_avb_partition(p))
                .transpose()?;
            pkg.vbmeta_system_avb = pkg
                .find_part("vbmeta_system")
                .map(|p| pkg.parse_avb_partition(p))
                .transpose()?;
        }
        Ok(pkg)
    }

    pub fn find_part(&self, name: &str) -> Option<&OtaPartitionManifest> {
        self.parts.iter().find(|p| p.name == name)
    }

    fn parse_avb_partition(&self, part: &OtaPartitionManifest) -> OtaResult<AvbHeaderInfo> {
        if part.size_bytes > OTA_AVB_MAX_BYTES {
            return Err(OtaError::InvalidManifest(format!(
                "AVB partition '{}' oversized ({})",
                part.name,
                format_size(part.size_bytes)
            )));
        }
        let img = self.reconstruct_partition(part)?;
        parse_avb_header_info(&img).map_err(|source| OtaError::Avb {
            part: part.name.clone(),
            source,
        })
    }

    pub fn is_payload_stored(&self) -> bool {
        self.payload_is_stored
    }

    fn unsupported_comp_err(&self) -> OtaError {
        OtaError::InvalidManifest(format!(
            "unsupported payload.bin ZIP compression method '{}'",
            self.payload_compression_desc
        ))
    }

    fn blob_abs_offset(&self, rel_offset: u64, msg: &str) -> OtaResult<u64> {
        self.payload_offset
            .checked_add(self.payload_blobs_offset)
            .and_then(|base| base.checked_add(rel_offset))
            .ok_or_else(|| OtaError::InvalidManifest(msg.to_owned()))
    }

    fn read_zip_exact_at(&self, offset: u64, buf: &mut [u8]) -> OtaResult<()> {
        pread_full(&self.zip_file, buf, offset).map_err(|errno| {
            OtaError::Io(format!(
                "pread_full failed at ZIP offset {offset} (errno {errno})"
            ))
        })
    }

    fn read_stored_op_blob(&self, op: &OtaInstallOp) -> OtaResult<Vec<u8>> {
        if op.op_type == InstallOpType::Zero || op.data_length == 0 {
            return Ok(Vec::new());
        }
        let abs = self.blob_abs_offset(op.data_offset, "ZIP blob offset overflow")?;
        let mut raw = vec![0_u8; op.data_length as usize];
        self.read_zip_exact_at(abs, &mut raw)?;
        Ok(raw)
    }

    pub fn read_raw_op_blob(&self, op: &OtaInstallOp) -> OtaResult<Vec<u8>> {
        if !self.payload_is_stored {
            return Err(self.unsupported_comp_err());
        }
        self.read_stored_op_blob(op)
    }

    /// Streams raw compressed bytes directly out of a Stored payload.bin.
    pub fn stream_stored_payload_range<Hook>(
        &self,
        rel_offset: u64,
        len: u64,
        mut on_chunk: Hook,
    ) -> OtaResult<()>
    where
        Hook: FnMut(&[u8]) -> OtaResult<()>,
    {
        if !self.payload_is_stored {
            return Err(OtaError::InvalidManifest(
                "stream_stored_payload_range requires Stored payload.bin".to_owned(),
            ));
        }
        let mut cursor = self.blob_abs_offset(rel_offset, "ZIP raw range offset overflow")?;
        let mut scratch = vec![0_u8; 4 * 1024 * 1024];
        let mut rem = len;
        while rem > 0 {
            let take = usize::try_from(rem.min(scratch.len() as u64)).unwrap_or(scratch.len());
            self.read_zip_exact_at(cursor, &mut scratch[..take])?;
            on_chunk(&scratch[..take])?;
            cursor += take as u64;
            rem -= take as u64;
        }
        Ok(())
    }

    /// Decodes only operations overlapping [start_off..start_off+len) without materializing the full image.
    pub fn read_partition_slice(
        &self,
        part: &OtaPartitionManifest,
        start_off: u64,
        len: u64,
    ) -> OtaResult<Vec<u8>> {
        let end_off = start_off.checked_add(len).ok_or_else(|| {
            OtaError::InvalidArg(format!("partition '{}' slice offset overflow", part.name))
        })?;
        if end_off > part.size_bytes {
            return Err(OtaError::InvalidArg(format!(
                "partition '{}' slice [{start_off}..{end_off}) exceeds {}",
                part.name, part.size_bytes
            )));
        }
        let max_slice = OTA_AVB_MAX_BYTES.saturating_mul(2);
        if len > max_slice {
            return Err(OtaError::InvalidArg(format!(
                "partition '{}' slice {len} exceeds {max_slice}",
                part.name
            )));
        }
        let out_len = usize::try_from(len).map_err(|_| {
            OtaError::InvalidArg(format!(
                "partition '{}' slice exceeds address space",
                part.name
            ))
        })?;
        let mut out = vec![0_u8; out_len];
        if out_len == 0 {
            return Ok(out);
        }

        for (idx, op) in part.ops.iter().enumerate() {
            let op_start = op.dst_offset;
            let op_end = op_start.saturating_add(op.dst_length);
            let lo = start_off.max(op_start);
            let hi = end_off.min(op_end);
            if lo >= hi || op.op_type == InstallOpType::Zero {
                continue;
            }
            let raw = self.read_raw_op_blob(op)?;
            let decoded = decode_op_blob(&part.name, idx, op, &raw)?;
            let copy_len = (hi - lo) as usize;
            let src = (lo - op_start) as usize;
            let dst = (lo - start_off) as usize;
            out[dst..dst + copy_len].copy_from_slice(&decoded[src..src + copy_len]);
        }
        Ok(out)
    }

    pub fn inspect_partition_avb_blob(
        &self,
        part: &OtaPartitionManifest,
    ) -> OtaResult<Option<Vec<u8>>> {
        if part.size_bytes < AVB_HEADER_SIZE as u64 {
            return Ok(None);
        }
        let tail_len = part.size_bytes.min(128 * 1024);
        let tail_start = part.size_bytes - tail_len;
        let tail = self.read_partition_slice(part, tail_start, tail_len)?;
        if tail.len() >= AVB_FOOTER_SIZE
            && let Ok(trailer) =
                parse_avb_footer_trailer(&tail[tail.len() - AVB_FOOTER_SIZE..], part.size_bytes)
            && trailer.vbmeta_size <= OTA_AVB_MAX_BYTES
        {
            let vb_end = trailer.vbmeta_offset + trailer.vbmeta_size;
            let vb_blob = if trailer.vbmeta_offset >= tail_start {
                tail[(trailer.vbmeta_offset - tail_start) as usize..(vb_end - tail_start) as usize]
                    .to_vec()
            } else {
                self.read_partition_slice(part, trailer.vbmeta_offset, trailer.vbmeta_size)?
            };
            return Ok(Some(vb_blob));
        }

        if part.size_bytes <= OTA_AVB_MAX_BYTES {
            let head = self.read_partition_slice(part, 0, part.size_bytes.min(65536))?;
            if head.len() >= AVB_HEADER_SIZE && &head[..4] == AVB_IMAGE_MAGIC {
                return Ok(Some(head));
            }
        }
        Ok(None)
    }

    pub fn inspect_partition_avb_header(
        &self,
        part: &OtaPartitionManifest,
    ) -> OtaResult<Option<AvbHeaderInfo>> {
        let Some(vb) = self.inspect_partition_avb_blob(part)? else {
            return Ok(None);
        };
        let info = parse_avb_header_info_any(&vb).map_err(|source| OtaError::Avb {
            part: part.name.clone(),
            source,
        })?;
        Ok(Some(info))
    }

    pub fn reconstruct_partition(&self, part: &OtaPartitionManifest) -> OtaResult<Vec<u8>> {
        let len = usize::try_from(part.size_bytes).map_err(|_| {
            OtaError::InvalidArg(format!(
                "partition '{}' size exceeds address space",
                part.name
            ))
        })?;
        let mut image = vec![0_u8; len];
        self.stream_partition_ops(part, |dst_off, chunk| {
            let start = dst_off as usize;
            let end = start + chunk.len();
            if end > image.len() {
                return Err(OtaError::InvalidManifest(format!(
                    "partition '{}' op write exceeds image size",
                    part.name
                )));
            }
            image[start..end].copy_from_slice(chunk);
            Ok(())
        })?;
        Ok(image)
    }

    fn decode_stored_batch(
        &self,
        part_name: &str,
        base_idx: usize,
        batch: &[OtaInstallOp],
        compute_op_sha: bool,
    ) -> OtaResult<Vec<DecodedOpEntry>> {
        let decode_one = |(off, op): (usize, &OtaInstallOp)| {
            let raw = self.read_stored_op_blob(op)?;
            let decoded = decode_op_blob(part_name, base_idx + off, op, &raw)?;
            let sha = compute_op_sha.then(|| decoded_op_sha(op, &decoded));
            Ok((op.dst_offset, sha, decoded))
        };
        #[cfg(feature = "parallel")]
        {
            batch.par_iter().enumerate().map(decode_one).collect()
        }
        #[cfg(not(feature = "parallel"))]
        {
            batch.iter().enumerate().map(decode_one).collect()
        }
    }

    fn stream_partition_ops_internal<Hook>(
        &self,
        part: &OtaPartitionManifest,
        compute_op_sha: bool,
        mut on_op: Hook,
    ) -> OtaResult<()>
    where
        Hook: FnMut(u64, Option<[u8; 32]>, &[u8]) -> OtaResult<()>,
    {
        if !self.payload_is_stored {
            return Err(self.unsupported_comp_err());
        }
        let mut hasher = Sha256::new();
        let mut produced = 0_u64;
        let mut emit = |dst: u64, sha: Option<[u8; 32]>, chunk: &[u8]| -> OtaResult<()> {
            hasher.update(chunk);
            produced = produced.saturating_add(chunk.len() as u64);
            on_op(dst, sha, chunk)
        };

        if part.ops.len() > OTA_DECODE_BATCH_SIZE {
            let (tx, rx) = std::sync::mpsc::sync_channel::<OtaResult<Vec<DecodedOpEntry>>>(1);
            std::thread::scope(|scope| -> OtaResult<()> {
                scope.spawn(move || {
                    for (batch_idx, batch) in part.ops.chunks(OTA_DECODE_BATCH_SIZE).enumerate() {
                        let res = self.decode_stored_batch(
                            &part.name,
                            batch_idx * OTA_DECODE_BATCH_SIZE,
                            batch,
                            compute_op_sha,
                        );
                        let failed = res.is_err();
                        if tx.send(res).is_err() || failed {
                            break;
                        }
                    }
                });
                for batch in rx {
                    for (dst, sha, data) in batch? {
                        emit(dst, sha, &data)?;
                    }
                }
                Ok(())
            })?;
        } else if !part.ops.is_empty() {
            for (dst, sha, data) in
                self.decode_stored_batch(&part.name, 0, &part.ops, compute_op_sha)?
            {
                emit(dst, sha, &data)?;
            }
        }

        if produced != part.size_bytes {
            return Err(OtaError::Integrity(format!(
                "partition '{}' decompressed size {produced} != {}",
                part.name, part.size_bytes
            )));
        }
        if part.has_hash {
            let actual: [u8; 32] = hasher.finalize().into();
            if actual != part.expected_sha256 {
                return Err(OtaError::Integrity(format!(
                    "SHA-256 mismatch on partition '{}' (expected: {}, actual: {})",
                    part.name,
                    hex_encode(&part.expected_sha256),
                    hex_encode(&actual)
                )));
            }
        } else if part.size_bytes != 0 {
            return Err(OtaError::InvalidManifest(format!(
                "non-zero partition '{}' missing expected SHA-256",
                part.name
            )));
        }
        Ok(())
    }

    pub fn stream_partition_ops<Hook>(
        &self,
        part: &OtaPartitionManifest,
        mut on_op: Hook,
    ) -> OtaResult<()>
    where
        Hook: FnMut(u64, &[u8]) -> OtaResult<()>,
    {
        self.stream_partition_ops_internal(part, false, |dst, _sha, data| on_op(dst, data))
    }

    pub fn extract_part_and_op_hashes<Writer: std::io::Write>(
        &self,
        part: &OtaPartitionManifest,
        writer: &mut Writer,
    ) -> OtaResult<Vec<[u8; 32]>> {
        let mut hashes = Vec::with_capacity(part.ops.len());
        self.stream_partition_ops_internal(part, true, |_dst, maybe_sha, data| {
            hashes.push(maybe_sha.expect("op hash requested"));
            writer
                .write_all(data)
                .map_err(|err| OtaError::Io(format!("failed writing '{}': {err}", part.name)))
        })?;
        Ok(hashes)
    }
}
