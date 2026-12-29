//! A/B OTA metadata protobufs, legacy property-files solver, and ZIP staging/signing helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use prost::Message;
use qhen_ota::{CRAU_HEADER_BYTES, parse_crau_header};
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use super::{PAYLOAD_BLOCK_SIZE, PreparedOtaKeys, STREAM_CHUNK_BYTES, payload_proto};
use crate::ota::patch::PatchedSystemInfo;
use crate::ota::zip_sign::{sign_ota_zip_in_place, write_otacert_entry};

pub const METADATA_TXT_ENTRY: &str = "META-INF/com/android/metadata";
pub const METADATA_PB_ENTRY: &str = "META-INF/com/android/metadata.pb";
pub const PAYLOAD_BIN_ENTRY: &str = "payload.bin";
pub const PAYLOAD_PROPS_ENTRY: &str = "payload_properties.txt";

const ZIP_LFH_FIXED_BYTES: u64 = 30;
const ZIP64_LOCAL_EXTRA_BYTES: u64 = 20;
const MAX_PROPERTY_FILES_ITERS: usize = 16;

pub const OPTIONAL_OTA_EXTRA_ENTRIES: [&str; 3] =
    ["apex_info.pb", "care_map.pb", "compatibility.zip"];

/// AOSP ota_metadata.proto schema stored in META-INF/com/android/metadata.pb.
pub mod ota_meta_proto {
    use std::collections::BTreeMap;

    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    pub struct PartitionState {
        #[prost(string, tag = "1")]
        pub partition_name: String,
        #[prost(string, repeated, tag = "2")]
        pub device: Vec<String>,
        #[prost(string, repeated, tag = "3")]
        pub build: Vec<String>,
        #[prost(string, tag = "4")]
        pub version: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct DeviceState {
        #[prost(string, repeated, tag = "1")]
        pub device: Vec<String>,
        #[prost(string, repeated, tag = "2")]
        pub build: Vec<String>,
        #[prost(string, tag = "3")]
        pub build_incremental: String,
        #[prost(int64, tag = "4")]
        pub timestamp: i64,
        #[prost(string, tag = "5")]
        pub sdk_level: String,
        #[prost(string, tag = "6")]
        pub security_patch_level: String,
        #[prost(message, repeated, tag = "7")]
        pub partition_state: Vec<PartitionState>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct OtaMetadata {
        #[prost(int32, tag = "1")]
        pub r#type: i32,
        #[prost(bool, tag = "2")]
        pub wipe: bool,
        #[prost(bool, tag = "3")]
        pub downgrade: bool,
        #[prost(btree_map = "string, string", tag = "4")]
        pub property_files: BTreeMap<String, String>,
        #[prost(message, optional, tag = "5")]
        pub precondition: Option<DeviceState>,
        #[prost(message, optional, tag = "6")]
        pub postcondition: Option<DeviceState>,
        #[prost(bool, tag = "7")]
        pub retrofit_dynamic_partitions: bool,
        #[prost(int64, tag = "8")]
        pub required_cache: i64,
        #[prost(bool, tag = "9")]
        pub spl_downgrade: bool,
    }
}

/// AOSP care_map.proto schema stored in care_map.pb.
pub mod care_map_proto {
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    pub struct PartitionInfo {
        #[prost(string, optional, tag = "1")]
        pub name: Option<String>,
        #[prost(string, optional, tag = "2")]
        pub ranges: Option<String>,
        #[prost(string, optional, tag = "3")]
        pub id: Option<String>,
        #[prost(string, optional, tag = "4")]
        pub fingerprint: Option<String>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct CareMap {
        #[prost(message, repeated, tag = "1")]
        pub partitions: Vec<PartitionInfo>,
    }
}

#[doc(hidden)]
pub struct StagedExtras {
    pub(super) stored_files: Vec<(String, PathBuf)>,
    pub(super) extra_payload_props: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct PropertyFilesPair {
    pub ab_ota: String,
    pub streaming: String,
}

fn read_input_ota_metadata(
    archive: &mut ZipArchive<BufReader<File>>,
) -> Result<ota_meta_proto::OtaMetadata> {
    let mut pb_entry = archive
        .by_name(METADATA_PB_ENTRY)
        .context("input OTA zip missing META-INF/com/android/metadata.pb")?;
    let mut pb_bytes = Vec::new();
    pb_entry.read_to_end(&mut pb_bytes)?;
    ota_meta_proto::OtaMetadata::decode(&pb_bytes[..])
        .context("failed decoding input META-INF/com/android/metadata.pb")
}

#[doc(hidden)]
pub fn read_input_manifest_and_extras(
    input_ota: &Path,
    extras_dir: &Path,
) -> Result<(
    payload_proto::DeltaArchiveManifest,
    ota_meta_proto::OtaMetadata,
    StagedExtras,
)> {
    fs::create_dir_all(extras_dir)?;
    let open_file =
        File::open(input_ota).with_context(|| format!("cannot open {}", input_ota.display()))?;
    let mut archive = ZipArchive::new(BufReader::new(open_file))
        .with_context(|| format!("invalid OTA ZIP archive {}", input_ota.display()))?;

    let manifest = {
        let mut payload_entry = archive
            .by_name(PAYLOAD_BIN_ENTRY)
            .context("input OTA zip missing payload.bin")?;
        let payload_size = payload_entry.size();
        let mut hdr = [0_u8; CRAU_HEADER_BYTES];
        payload_entry.read_exact(&mut hdr)?;
        let crau =
            parse_crau_header(&hdr, payload_size).context("invalid input payload.bin header")?;
        let manifest_size = usize::try_from(crau.manifest_size)?;
        let mut manifest_bytes = vec![0_u8; manifest_size];
        payload_entry.read_exact(&mut manifest_bytes)?;
        payload_proto::DeltaArchiveManifest::decode(&manifest_bytes[..])
            .context("failed decoding DeltaArchiveManifest from input payload.bin")?
    };

    if manifest.block_size.unwrap_or(4096) != 4096 {
        bail!("unsupported payload block_size (expected 4096)");
    }
    if manifest.minor_version.unwrap_or(0) != 0 {
        bail!("input OTA is not a full (minor_version == 0) A/B payload");
    }

    let ota_metadata = read_input_ota_metadata(&mut archive)?;

    let mut stored_files = Vec::new();
    for entry_name in OPTIONAL_OTA_EXTRA_ENTRIES {
        match archive.by_name(entry_name) {
            Ok(mut zip_ent) => {
                let mut buf = Vec::new();
                zip_ent.read_to_end(&mut buf)?;
                let dst = extras_dir.join(entry_name);
                fs::write(&dst, &buf)?;
                stored_files.push((entry_name.to_owned(), dst));
            }
            Err(ZipError::FileNotFound) => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("failed reading {entry_name} from input OTA zip"));
            }
        }
    }

    let extra_payload_props = match archive.by_name(PAYLOAD_PROPS_ENTRY) {
        Ok(mut prop_ent) => {
            let mut text = String::new();
            prop_ent.read_to_string(&mut text)?;
            text.lines()
                .filter_map(|line| {
                    let trimmed = line.trim();
                    let (key, _) = trimmed.split_once('=')?;
                    if matches!(
                        key.trim(),
                        "FILE_HASH" | "FILE_SIZE" | "METADATA_HASH" | "METADATA_SIZE" | "POWERWASH"
                    ) {
                        return None;
                    }
                    Some(trimmed.to_owned())
                })
                .collect()
        }
        Err(ZipError::FileNotFound) => Vec::new(),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed reading {PAYLOAD_PROPS_ENTRY} from input OTA zip")
            });
        }
    };

    Ok((
        manifest,
        ota_metadata,
        StagedExtras {
            stored_files,
            extra_payload_props,
        },
    ))
}

/// Renders AOSP legacy META-INF/com/android/metadata key-value text matching ota_utils.py.
pub fn build_legacy_metadata_text(meta: &ota_meta_proto::OtaMetadata) -> Result<String> {
    let mut dict: BTreeMap<String, String> = BTreeMap::new();
    let type_str = match meta.r#type {
        1 => "AB",
        2 => "BLOCK",
        3 => "BRICK",
        other => bail!("unsupported OtaMetadata type {other}"),
    };
    dict.insert("ota-type".to_owned(), type_str.to_owned());
    if meta.wipe {
        dict.insert("ota-wipe".to_owned(), "yes".to_owned());
    }
    if meta.downgrade {
        dict.insert("ota-downgrade".to_owned(), "yes".to_owned());
    }
    dict.insert(
        "ota-required-cache".to_owned(),
        meta.required_cache.to_string(),
    );

    if let Some(ref post) = meta.postcondition {
        dict.insert("post-build".to_owned(), post.build.join("|"));
        dict.insert(
            "post-build-incremental".to_owned(),
            post.build_incremental.clone(),
        );
        dict.insert("post-sdk-level".to_owned(), post.sdk_level.clone());
        dict.insert(
            "post-security-patch-level".to_owned(),
            post.security_patch_level.clone(),
        );
        dict.insert("post-timestamp".to_owned(), post.timestamp.to_string());
    }
    if let Some(ref pre) = meta.precondition {
        dict.insert("pre-device".to_owned(), pre.device.join("|"));
        if !pre.build.is_empty() {
            dict.insert("pre-build".to_owned(), pre.build.join("|"));
            dict.insert(
                "pre-build-incremental".to_owned(),
                pre.build_incremental.clone(),
            );
        }
    }
    if meta.spl_downgrade {
        dict.insert("spl-downgrade".to_owned(), "yes".to_owned());
    }
    for (prop_key, prop_val) in &meta.property_files {
        dict.insert(prop_key.clone(), prop_val.clone());
    }

    let mut out = String::new();
    for (key, val) in dict {
        out.push_str(&key);
        out.push('=');
        out.push_str(&val);
        out.push('\n');
    }
    Ok(out)
}

/// Returns (data_offset, metadata_with_sig_size) for a CrAU payload inside an OTA ZIP.
pub fn read_payload_metadata_offset_and_size(
    zip_file: &mut File,
    payload_data_offset: u64,
    payload_size: u64,
) -> Result<(u64, u64)> {
    zip_file.seek(SeekFrom::Start(payload_data_offset))?;
    let mut hdr = [0_u8; CRAU_HEADER_BYTES];
    zip_file.read_exact(&mut hdr)?;
    let crau = parse_crau_header(&hdr, payload_size)
        .with_context(|| format!("invalid CrAU header at ZIP offset {payload_data_offset}"))?;
    let total = crau
        .metadata_with_sig_size()
        .context("CrAU metadata size error")?;
    Ok((payload_data_offset, total))
}

fn collect_zip_entry_offsets(zip_path: &Path) -> Result<BTreeMap<String, (u64, u64)>> {
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let mut map = BTreeMap::new();
    for idx in 0..archive.len() {
        let entry = archive.by_index(idx)?;
        if entry.is_dir() {
            continue;
        }
        let entry_name = entry.name()?.into_owned();
        let data_off = entry
            .data_start()
            .ok_or_else(|| anyhow::anyhow!("missing ZIP data offset on '{entry_name}'"))?;
        map.insert(entry_name, (data_off, entry.size()));
    }
    Ok(map)
}

fn format_property_files_from_offsets(
    offsets: &BTreeMap<String, (u64, u64)>,
    pm_off_and_sz: (u64, u64),
) -> Result<PropertyFilesPair> {
    let (payload_off, payload_sz) = *offsets
        .get(PAYLOAD_BIN_ENTRY)
        .ok_or_else(|| anyhow::anyhow!("signed ZIP missing payload.bin"))?;
    let (props_off, props_sz) = *offsets
        .get(PAYLOAD_PROPS_ENTRY)
        .ok_or_else(|| anyhow::anyhow!("signed ZIP missing payload_properties.txt"))?;

    let mut base_tokens = vec![
        format!("payload.bin:{payload_off}:{payload_sz}"),
        format!("payload_properties.txt:{props_off}:{props_sz}"),
    ];
    for opt_name in OPTIONAL_OTA_EXTRA_ENTRIES {
        if let Some((off, sz)) = offsets.get(opt_name) {
            base_tokens.push(format!("{opt_name}:{off}:{sz}"));
        }
    }

    let (meta_txt_off, meta_txt_sz) = *offsets
        .get(METADATA_TXT_ENTRY)
        .ok_or_else(|| anyhow::anyhow!("signed ZIP missing {METADATA_TXT_ENTRY}"))?;
    base_tokens.push(format!("metadata:{meta_txt_off}:{meta_txt_sz}"));
    let (meta_pb_off, meta_pb_sz) = *offsets
        .get(METADATA_PB_ENTRY)
        .ok_or_else(|| anyhow::anyhow!("signed ZIP missing {METADATA_PB_ENTRY}"))?;
    base_tokens.push(format!("metadata.pb:{meta_pb_off}:{meta_pb_sz}"));

    let streaming = base_tokens.join(",");
    let (pm_off, pm_sz) = pm_off_and_sz;
    let ab_ota = format!("payload_metadata.bin:{pm_off}:{pm_sz},{streaming}");
    Ok(PropertyFilesPair { ab_ota, streaming })
}

/// Computes ota-property-files and ota-streaming-property-files strings from an assembled OTA ZIP.
pub fn build_property_files_strings(zip_path: &Path) -> Result<PropertyFilesPair> {
    let offsets = collect_zip_entry_offsets(zip_path)?;
    let (payload_off, payload_sz) = *offsets
        .get(PAYLOAD_BIN_ENTRY)
        .ok_or_else(|| anyhow::anyhow!("signed ZIP missing payload.bin"))?;
    let mut raw_file = File::open(zip_path)?;
    let pm_pair = read_payload_metadata_offset_and_size(&mut raw_file, payload_off, payload_sz)?;
    format_property_files_from_offsets(&offsets, pm_pair)
}

fn predict_stored_zip_offsets(entries: &[(&str, u64)]) -> BTreeMap<String, (u64, u64)> {
    let mut offsets = BTreeMap::new();
    let mut cursor = 0_u64;
    for &(name, size) in entries {
        let zip64_extra = if size >= u64::from(u32::MAX) {
            ZIP64_LOCAL_EXTRA_BYTES
        } else {
            0
        };
        let data_off = cursor + ZIP_LFH_FIXED_BYTES + (name.len() as u64) + zip64_extra;
        offsets.insert(name.to_owned(), (data_off, size));
        cursor = data_off + size;
    }
    offsets
}

/// Solves exact ota-property-files and ota-streaming-property-files values by fixed-point iteration.
fn resolve_exact_property_files(
    base_metadata: &ota_meta_proto::OtaMetadata,
    extra_sizes: &[(String, u64)],
    payload_len: u64,
    payload_meta_size: u64,
    props_len: u64,
) -> Result<ota_meta_proto::OtaMetadata> {
    let mut meta = base_metadata.clone();
    meta.property_files.clear();
    meta.property_files
        .insert("ota-property-files".to_owned(), String::new());
    meta.property_files
        .insert("ota-streaming-property-files".to_owned(), String::new());

    for _ in 0..MAX_PROPERTY_FILES_ITERS {
        let txt_len = build_legacy_metadata_text(&meta)?.len() as u64;
        let pb_len = meta.encoded_len() as u64;

        let mut layout = Vec::with_capacity(extra_sizes.len() + 4);
        layout.push((METADATA_TXT_ENTRY, txt_len));
        layout.push((METADATA_PB_ENTRY, pb_len));
        for (name, size) in extra_sizes {
            layout.push((name.as_str(), *size));
        }
        layout.push((PAYLOAD_BIN_ENTRY, payload_len));
        layout.push((PAYLOAD_PROPS_ENTRY, props_len));

        let offsets = predict_stored_zip_offsets(&layout);
        let payload_off = offsets[PAYLOAD_BIN_ENTRY].0;
        let pair = format_property_files_from_offsets(&offsets, (payload_off, payload_meta_size))?;

        let prev_ab = meta
            .property_files
            .get("ota-property-files")
            .map(String::as_str);
        let prev_stream = meta
            .property_files
            .get("ota-streaming-property-files")
            .map(String::as_str);
        if prev_ab == Some(pair.ab_ota.as_str()) && prev_stream == Some(pair.streaming.as_str()) {
            return Ok(meta);
        }
        meta.property_files
            .insert("ota-property-files".to_owned(), pair.ab_ota);
        meta.property_files
            .insert("ota-streaming-property-files".to_owned(), pair.streaming);
    }

    bail!(
        "ota-property-files offset calculation did not converge after {MAX_PROPERTY_FILES_ITERS} iterations"
    )
}

/// Verifies on-disk ZIP offsets and metadata.pb property strings match expected_meta.
fn verify_zip_property_files_match(
    signed_zip: &Path,
    expected_meta: &ota_meta_proto::OtaMetadata,
) -> Result<()> {
    let actual_props = build_property_files_strings(signed_zip)?;
    let expected_ab = expected_meta
        .property_files
        .get("ota-property-files")
        .ok_or_else(|| anyhow::anyhow!("missing expected ota-property-files"))?
        .trim();
    let expected_stream = expected_meta
        .property_files
        .get("ota-streaming-property-files")
        .ok_or_else(|| anyhow::anyhow!("missing expected ota-streaming-property-files"))?
        .trim();

    if actual_props.ab_ota != expected_ab {
        bail!(
            "final ota-property-files offset mismatch:\nactual:   {}\nexpected: {expected_ab}",
            actual_props.ab_ota
        );
    }
    if actual_props.streaming != expected_stream {
        bail!(
            "final ota-streaming-property-files offset mismatch:\nactual:   {}\nexpected: {expected_stream}",
            actual_props.streaming
        );
    }

    let file = File::open(signed_zip)?;
    let mut archive = ZipArchive::new(BufReader::new(file))?;
    let on_disk_meta = read_input_ota_metadata(&mut archive)?;
    if on_disk_meta
        .property_files
        .get("ota-property-files")
        .map(String::as_str)
        .map(str::trim)
        != Some(expected_ab)
        || on_disk_meta
            .property_files
            .get("ota-streaming-property-files")
            .map(String::as_str)
            .map(str::trim)
            != Some(expected_stream)
    {
        bail!("metadata.pb on-disk property_files mismatch");
    }
    Ok(())
}

/// Filters care_map.pb when system was rebuilt (leaving it verbatim for unpatched builds when
/// sys_info is None), drops stale apex_info.pb when system was replaced, and configures
/// downgrade/powerwash metadata flags.
pub(super) fn update_staged_extras_and_metadata(
    is_custom_system_img: bool,
    no_wipe: bool,
    out_manifest: &payload_proto::DeltaArchiveManifest,
    sys_info: Option<&PatchedSystemInfo>,
    ota_metadata: &mut ota_meta_proto::OtaMetadata,
    extras: &mut StagedExtras,
) -> Result<()> {
    let active_names: BTreeSet<String> = out_manifest
        .partitions
        .iter()
        .filter(|part| part.new_partition_info.as_ref().and_then(|info| info.size) != Some(0))
        .filter_map(|part| part.partition_name.clone())
        .collect();

    // Drop stock apex_info.pb when system is replaced so stale stock APEX metadata is not shipped
    // alongside a different system image.
    if is_custom_system_img {
        let before = extras.stored_files.len();
        extras
            .stored_files
            .retain(|(entry_name, _)| entry_name != "apex_info.pb");
        if extras.stored_files.len() != before {
            println!("[*] Dropped stale stock apex_info.pb");
        }
    }

    if let Some(sys_info) = sys_info
        && let Some((_, care_path)) = extras
            .stored_files
            .iter()
            .find(|(entry_name, _)| entry_name == "care_map.pb")
    {
        let raw_care = fs::read(care_path)?;
        let mut care_map = care_map_proto::CareMap::decode(&raw_care[..])
            .context("failed decoding care_map.pb")?;
        care_map.partitions.retain(|part_info| {
            part_info
                .name
                .as_deref()
                .is_some_and(|name| active_names.contains(name))
        });
        // Rewrite system's care_map range to cover the rebuilt filesystem blocks (excluding the
        // trailing AVB hashtree/footer) and match a custom GSI's fingerprint for update_verifier.
        let sys_blocks = sys_info.clean_fs_bytes / (PAYLOAD_BLOCK_SIZE as u64);
        for part_info in &mut care_map.partitions {
            if part_info.name.as_deref() == Some("system") {
                part_info.ranges = Some(format!("2,0,{sys_blocks}"));
                if is_custom_system_img
                    && let Some(ref fp) = sys_info.fingerprint
                    && !fp.is_empty()
                {
                    part_info.fingerprint = Some(fp.clone());
                }
            }
        }
        if care_map.partitions.is_empty() {
            extras
                .stored_files
                .retain(|(entry_name, _)| entry_name != "care_map.pb");
        } else {
            fs::write(care_path, care_map.encode_to_vec())?;
        }
    }

    let part_versions: BTreeMap<String, String> = out_manifest
        .partitions
        .iter()
        .filter_map(|part| {
            let name = part.partition_name.as_deref()?;
            let ver = part.version.as_deref().filter(|val| !val.is_empty())?;
            Some((name.to_owned(), ver.to_owned()))
        })
        .collect();

    if let Some(ref mut pre) = ota_metadata.precondition {
        pre.partition_state
            .retain(|state| active_names.contains(&state.partition_name));
    }
    if let Some(ref mut post) = ota_metadata.postcondition {
        if let Some(max_ts) = out_manifest.max_timestamp {
            post.timestamp = max_ts;
        }
        if let Some(ref spl) = out_manifest.security_patch_level
            && !spl.is_empty()
        {
            post.security_patch_level = spl.clone();
        }
        post.partition_state
            .retain(|state| active_names.contains(&state.partition_name));
        for part_state in &mut post.partition_state {
            if part_state.partition_name == "system"
                && is_custom_system_img
                && let Some(sys_info) = sys_info
                && let Some(ref fp) = sys_info.fingerprint
                && !fp.is_empty()
            {
                part_state.build = vec![fp.clone()];
            }
            if let Some(ver) = part_versions.get(&part_state.partition_name) {
                part_state.version = ver.clone();
            }
        }
    }

    ota_metadata.wipe = false;
    ota_metadata.downgrade = true;
    ota_metadata.spl_downgrade = true;
    if !no_wipe {
        extras.extra_payload_props.push("POWERWASH=1".to_owned());
    }
    Ok(())
}

fn write_presign_zip(
    out_zip_path: &Path,
    metadata: &ota_meta_proto::OtaMetadata,
    extras: &StagedExtras,
    payload_path: &Path,
    payload_props_path: &Path,
    ota_cert_pem: &[u8],
) -> Result<()> {
    let pb_bytes = metadata.encode_to_vec();
    let txt_bytes = build_legacy_metadata_text(metadata)?.into_bytes();

    let fixed_time =
        DateTime::from_date_and_time(2008, 1, 1, 0, 0, 0).context("invalid ZIP timestamp")?;
    let payload_len = fs::metadata(payload_path)?.len();
    let stored_small = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .unix_permissions(0o100644)
        .last_modified_time(fixed_time);
    let stored_payload = stored_small.large_file(payload_len >= u64::from(u32::MAX));

    let zip_file = File::create(out_zip_path)
        .with_context(|| format!("failed creating pre-sign ZIP {}", out_zip_path.display()))?;
    let mut writer = ZipWriter::new(BufWriter::with_capacity(STREAM_CHUNK_BYTES, zip_file));

    writer.start_file(METADATA_TXT_ENTRY, stored_small)?;
    writer.write_all(&txt_bytes)?;

    writer.start_file(METADATA_PB_ENTRY, stored_small)?;
    writer.write_all(&pb_bytes)?;

    for (entry_name, src_path) in &extras.stored_files {
        let bytes = fs::read(src_path)?;
        writer.start_file(entry_name, stored_small)?;
        writer.write_all(&bytes)?;
    }

    writer.start_file(PAYLOAD_BIN_ENTRY, stored_payload)?;
    {
        let mut src = BufReader::with_capacity(STREAM_CHUNK_BYTES, File::open(payload_path)?);
        io::copy(&mut src, &mut writer)?;
    }

    let prop_bytes = fs::read(payload_props_path)?;
    writer.start_file(PAYLOAD_PROPS_ENTRY, stored_small)?;
    writer.write_all(&prop_bytes)?;

    // Append otacert last so earlier Stored entry offsets in property-files stay unchanged and
    // the archive can be signed in place without copying the full ZIP a second time.
    write_otacert_entry(&mut writer, ota_cert_pem)?;

    writer.finish()?;
    Ok(())
}

pub(crate) fn finalize_and_sign_ota_zip(
    keys: &PreparedOtaKeys,
    base_metadata: &ota_meta_proto::OtaMetadata,
    extras: &StagedExtras,
    payload_path: &Path,
    payload_props_path: &Path,
    zip_dir: &Path,
) -> Result<PathBuf> {
    fs::create_dir_all(zip_dir)?;
    let payload_len = fs::metadata(payload_path)?.len();
    let props_len = fs::metadata(payload_props_path)?.len();
    let mut payload_reader = File::open(payload_path)?;
    let (_pm_off, pm_sz) =
        read_payload_metadata_offset_and_size(&mut payload_reader, 0, payload_len)?;
    drop(payload_reader);

    let extra_sizes: Vec<(String, u64)> = extras
        .stored_files
        .iter()
        .map(|(name, src_path)| Ok((name.clone(), fs::metadata(src_path)?.len())))
        .collect::<Result<_>>()?;

    let final_meta =
        resolve_exact_property_files(base_metadata, &extra_sizes, payload_len, pm_sz, props_len)?;

    let final_zip = zip_dir.join("final_signed.zip");

    println!("[*] Packing finalized OTA ZIP and signing whole-file...");
    let started = Instant::now();
    write_presign_zip(
        &final_zip,
        &final_meta,
        extras,
        payload_path,
        payload_props_path,
        &keys.ota_cert_pem_bytes,
    )?;
    let _ = fs::remove_file(payload_path);
    sign_ota_zip_in_place(&final_zip, &keys.ota_cert_pem_bytes, &keys.ota_key.priv_key)?;

    verify_zip_property_files_match(&final_zip, &final_meta)?;
    println!(
        "[+] Finalized & signed OTA ZIP in {:.2}s",
        started.elapsed().as_secs_f64()
    );
    Ok(final_zip)
}
