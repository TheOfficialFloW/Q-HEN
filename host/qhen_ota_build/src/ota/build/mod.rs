//! Top-level Android A/B OTA rebuild orchestration for stock and GSI packages.

mod avb_pipeline;
pub mod metadata;
pub mod payload;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use qhen_avb::{AvbSigningKey, TESTKEY_X509_PEM};
use qhen_ota::OtaPackage;
pub use qhen_ota::proto as payload_proto;
use tempfile::TempDir;

use avb_pipeline::{
    extract_partition_file, prepare_modified_partitions, rebuild_and_verify_avb_chain,
};
pub use metadata::{
    PropertyFilesPair, StagedExtras, build_legacy_metadata_text, build_property_files_strings,
    care_map_proto, ota_meta_proto, read_input_manifest_and_extras,
    read_payload_metadata_offset_and_size,
};
use metadata::{finalize_and_sign_ota_zip, update_staged_extras_and_metadata};
use payload::{ModifiedPartInput, generate_and_sign_payload};
pub use payload::{compress_chunk_best, compress_chunk_xz, encode_signatures_proto};

use crate::avb::parent_dir_or_dot;
use crate::cli::resolve_bluetooth_firmware;
use crate::firmware::{
    FirmwareSource, OPTIONAL_FW_PARTITIONS, REQUIRED_FW_PARTITIONS,
    verify_stock_firmware_android_release,
};
use crate::gsi::config::{MAX_SAFE_EXT4_BYTES, verify_required_gsi_assets};
use crate::gsi::download::stage_gsi_system_img;
use crate::gsi::ext4_builder::{compile_gsi_ext4, validate_widevine_service};
use crate::platform::{
    BluetoothStrategy, DeviceProfile, profile_for, resolve_target_for_ota,
    verify_firmware_matches_target,
};

pub const PAYLOAD_BLOCK_SIZE: usize = 4096;
pub const STREAM_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Year-2286 UNIX timestamp so recovery and update_engine always allow downgrades without overflow.
pub const OTA_MAX_TIMESTAMP: i64 = 9_999_999_999;

pub(crate) const STOCK_REBUILT_PARTITIONS: [&str; 4] =
    ["init_boot", "recovery", "vbmeta", "vbmeta_system"];
pub(crate) const GSI_REBUILT_PARTITIONS: [&str; 5] =
    ["system", "init_boot", "recovery", "vbmeta", "vbmeta_system"];
/// Partitions rebuilt and written by --images mode (vbmeta chains vbmeta_system by public key).
pub(crate) const IMAGE_OUTPUT_PARTITIONS: [&str; 2] = ["system", "vbmeta_system"];

pub(crate) const fn rebuilt_partitions_for_mode(is_gsi: bool) -> &'static [&'static str] {
    if is_gsi {
        &GSI_REBUILT_PARTITIONS
    } else {
        &STOCK_REBUILT_PARTITIONS
    }
}
const GSI_BASE_REQUIRED_OTA_PARTS: [&str; 7] = [
    "system",
    "product",
    "vendor",
    "init_boot",
    "recovery",
    "vbmeta",
    "vbmeta_system",
];
/// Dynamic partitions shrunk to zero in GSI OTAs because the GSI embeds them inside system.img,
/// freeing super space for the larger system partition.
pub const GSI_DEFAULT_ZERO_PARTS: [&str; 2] = ["product", "system_ext"];

/// Configuration for building a signed GSI A/B OTA zip or modified partition images from a stock
/// full OTA zip.
#[derive(Clone, Debug)]
pub struct GsiOtaConfig {
    pub input_ota: PathBuf,
    pub output: PathBuf,
    pub images_only: bool,
    pub no_wipe: bool,
    pub full: bool,
    pub system_img: Option<PathBuf>,
    pub bluetooth_firmware_dir: Option<PathBuf>,
    pub widevine: Option<PathBuf>,
}

/// Configuration for rebuilding a stock (or pre-compiled custom system.img) OTA zip or modified
/// partition images.
#[derive(Clone, Debug)]
pub struct OtaBuildConfig {
    pub input_ota: PathBuf,
    pub output: PathBuf,
    pub images_only: bool,
    pub no_wipe: bool,
    pub unpatched: bool,
    #[doc(hidden)]
    pub system_img: Option<PathBuf>,
}

pub(crate) struct PreparedOtaKeys {
    pub ota_key: AvbSigningKey,
    pub ota_cert_pem_bytes: Vec<u8>,
    pub ota_cert_zip_name: String,
    pub avb_key: AvbSigningKey,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PartitionSelection {
    pub kept: BTreeSet<String>,
    pub zeroed: BTreeSet<String>,
}

/// Creates an auto-cleaned temporary working directory next to (or inside, for an existing image
/// output directory) output_path to avoid exhausting smaller /tmp mounts and keep final renames on
/// the same filesystem.
fn create_workspace_dir(output_path: &Path, images_only: bool) -> Result<TempDir> {
    if images_only && output_path.exists() && !output_path.is_dir() {
        bail!(
            "output path {} exists and is not a directory",
            output_path.display()
        );
    }
    if !images_only && output_path.is_dir() {
        bail!(
            "output path {} is a directory; expected an OTA .zip path",
            output_path.display()
        );
    }
    // Stage inside an existing output directory so renames stay on the same filesystem even when
    // output_path is a mountpoint; otherwise stage beside it so failed builds leave no empty dir.
    let base_dir = if images_only && output_path.is_dir() {
        output_path
    } else {
        parent_dir_or_dot(output_path)
    };
    fs::create_dir_all(base_dir)
        .with_context(|| format!("failed creating output directory {}", base_dir.display()))?;
    tempfile::Builder::new()
        .prefix(".qhen_ota_work_")
        .tempdir_in(base_dir)
        .with_context(|| {
            format!(
                "failed creating temporary working directory in {}",
                base_dir.display()
            )
        })
}

struct OtaBuildSession {
    workspace: TempDir,
    profile: &'static DeviceProfile,
    keys: PreparedOtaKeys,
    input_pkg: OtaPackage,
    manifest: payload_proto::DeltaArchiveManifest,
    ota_metadata: ota_meta_proto::OtaMetadata,
    extras: StagedExtras,
}

/// Loads embedded AOSP testkeys for OTA signing and RSA-4096 AVB signing.
fn prepare_keys() -> Result<PreparedOtaKeys> {
    let ota_key =
        AvbSigningKey::aosp_ota_testkey().context("failed loading embedded OTA testkey")?;
    let avb_key =
        AvbSigningKey::aosp_testkey_rsa4096().context("failed loading embedded testkey_rsa4096")?;
    Ok(PreparedOtaKeys {
        ota_key,
        ota_cert_pem_bytes: TESTKEY_X509_PEM.as_bytes().to_vec(),
        ota_cert_zip_name: "testkey.x509.pem".to_owned(),
        avb_key,
    })
}

/// Computes kept vs zeroed partitions for a full (minor_version == 0) OTA rebuild and verifies
/// that every rebuilt partition is present.
fn resolve_partition_selection(
    cfg: &OtaBuildConfig,
    manifest: &payload_proto::DeltaArchiveManifest,
) -> Result<PartitionSelection> {
    let is_gsi = cfg.system_img.is_some();

    let manifest_parts: BTreeSet<&str> = manifest
        .partitions
        .iter()
        .filter_map(|part| part.partition_name.as_deref())
        .collect();
    let dyn_parts: BTreeSet<&str> = manifest
        .dynamic_partition_metadata
        .as_ref()
        .map(|dyn_meta| {
            dyn_meta
                .groups
                .iter()
                .flat_map(|group| group.partition_names.iter().map(String::as_str))
                .collect()
        })
        .unwrap_or_default();

    let zeroed: BTreeSet<String> = if is_gsi {
        GSI_DEFAULT_ZERO_PARTS
            .iter()
            .copied()
            .filter(|name| dyn_parts.contains(name) && manifest_parts.contains(name))
            .map(ToOwned::to_owned)
            .collect()
    } else {
        BTreeSet::new()
    };

    let kept: BTreeSet<String> = manifest_parts.into_iter().map(ToOwned::to_owned).collect();
    for &req_part in rebuilt_partitions_for_mode(is_gsi) {
        if !kept.contains(req_part) {
            bail!("input OTA manifest missing required partition '{req_part}' for full OTA build");
        }
    }
    Ok(PartitionSelection { kept, zeroed })
}

/// Inspects AVB headers across kept partitions in payload-offset order and returns
/// (avb_checked_count, "name:rollback_index" entries with non-zero rollback_index).
fn collect_nonzero_avb_rollback(
    input_pkg: &OtaPackage,
    kept_set: &BTreeSet<String>,
    rebuilt_parts: &[&str],
) -> Result<(usize, Vec<String>)> {
    let mut indices: Vec<usize> = input_pkg
        .parts
        .iter()
        .enumerate()
        .filter(|(_, part)| {
            !rebuilt_parts.contains(&part.name.as_str()) && kept_set.contains(&part.name)
        })
        .map(|(idx, _)| idx)
        .collect();
    indices.sort_by_key(|&idx| {
        input_pkg.parts[idx]
            .ops
            .last()
            .map_or(u64::MAX, |op_item| op_item.data_offset)
    });

    let mut avb_checked = 0_usize;
    let mut nonzero_parts = Vec::new();
    for idx in indices {
        let part = &input_pkg.parts[idx];
        let hdr_opt = input_pkg
            .inspect_partition_avb_header(part)
            .with_context(|| format!("AVB inspection failed on '{}'", part.name))?;
        if let Some(hdr) = hdr_opt {
            avb_checked += 1;
            if hdr.rollback_index != 0 {
                nonzero_parts.push(format!("{}:{}", part.name, hdr.rollback_index));
            }
        }
    }
    Ok((avb_checked, nonzero_parts))
}

/// Confirms all kept non-rebuilt AVB partitions have rollback_index == 0.
fn check_input_untouched_avb_rollback_for_kept(
    input_pkg: &OtaPackage,
    kept_set: &BTreeSet<String>,
    is_gsi: bool,
) -> Result<()> {
    let (avb_checked, nonzero_parts) =
        collect_nonzero_avb_rollback(input_pkg, kept_set, rebuilt_partitions_for_mode(is_gsi))?;
    if !nonzero_parts.is_empty() {
        bail!(
            "untouched kept partition(s) have non-zero AVB rollback_index ({}); cannot safely \
             preserve rollback counters under zero-rollback policy",
            nonzero_parts.join(", ")
        );
    }
    println!(
        "[+] Verified AVB rollback_index: 0 across {avb_checked} untouched kept AVB partitions"
    );
    Ok(())
}

fn check_input_ota_preflight(path: &Path) -> Result<()> {
    if !path.is_file() {
        bail!("input OTA zip not found at {}", path.display());
    }
    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pup"))
    {
        bail!(
            "input {} appears to be an encrypted Sony .pup package; \
             decrypt it to an OTA .zip first with qhen_pup_decrypt",
            path.display()
        );
    }
    Ok(())
}

fn extract_one_raw_partition(pkg: &OtaPackage, name: &str, out_dir: &Path) -> Result<PathBuf> {
    let (img_path, ()) = extract_partition_file(pkg, name, out_dir, true, |pkg_part, writer| {
        pkg.stream_partition_ops(pkg_part, |_off, chunk| {
            writer.write_all(chunk).map_err(|err| {
                qhen_ota::OtaError::Io(format!("failed writing firmware partition '{name}': {err}"))
            })
        })
        .with_context(|| format!("failed extracting firmware partition '{name}'"))
    })?;
    Ok(img_path)
}

fn ensure_required_fw_parts(input_pkg: &OtaPackage) -> Result<()> {
    for part in REQUIRED_FW_PARTITIONS {
        let part_name = part.name();
        if input_pkg.find_part(part_name).is_none() {
            bail!("input OTA is missing required firmware partition '{part_name}' for GSI build");
        }
    }
    Ok(())
}

/// Extracts REQUIRED_FW_PARTITIONS (and any present OPTIONAL_FW_PARTITIONS) concurrently from a
/// Stored-payload input OTA and verifies the stock Android 15 release. Non-Stored payload.bin
/// archives are rejected by OtaPackage.
#[doc(hidden)]
pub fn extract_firmware_partitions_from_ota(
    input_pkg: &OtaPackage,
    fw_dir: &Path,
) -> Result<(String, String)> {
    fs::create_dir_all(fw_dir)?;
    ensure_required_fw_parts(input_pkg)?;
    let mut part_names: Vec<&str> = REQUIRED_FW_PARTITIONS
        .iter()
        .map(|part| part.name())
        .collect();
    for part in OPTIONAL_FW_PARTITIONS {
        let name = part.name();
        if input_pkg.find_part(name).is_some() {
            part_names.push(name);
        }
    }

    let extract_started = Instant::now();
    println!(
        "[*] Extracting firmware partitions ({}) from input OTA...",
        part_names.join(", ")
    );

    let results: Vec<Result<PathBuf>> = std::thread::scope(|scope| {
        let handles: Vec<_> = part_names
            .iter()
            .map(|&name| scope.spawn(move || extract_one_raw_partition(input_pkg, name, fw_dir)))
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| bail!("firmware extraction thread panicked"))
            })
            .collect()
    });
    for item in results {
        let _ = item?;
    }
    let (fw_rel, fw_disp) = verify_stock_firmware_android_release(fw_dir)?;
    println!(
        "[+] Extracted {} verified firmware images (Android {fw_rel}: {fw_disp}) in {:.2}s",
        part_names.len(),
        extract_started.elapsed().as_secs_f64()
    );
    Ok((fw_rel, fw_disp))
}

/// Validates required OTA partitions for profile and returns derived config + selection.
#[doc(hidden)]
pub fn resolve_gsi_ota_selection_inputs(
    cfg: &GsiOtaConfig,
    profile: &DeviceProfile,
    manifest: &payload_proto::DeltaArchiveManifest,
) -> Result<(OtaBuildConfig, PartitionSelection)> {
    let manifest_parts: BTreeSet<&str> = manifest
        .partitions
        .iter()
        .filter_map(|part| part.partition_name.as_deref())
        .collect();
    let mut required: BTreeSet<&str> = GSI_BASE_REQUIRED_OTA_PARTS.iter().copied().collect();
    for part in REQUIRED_FW_PARTITIONS {
        required.insert(part.name());
    }
    for req_part in required {
        if !manifest_parts.contains(req_part) {
            bail!(
                "input OTA manifest missing required partition '{req_part}' for {} --gsi mode \
                 (expected full Android 15 OTA)",
                profile.platform
            );
        }
    }

    let ota_cfg = OtaBuildConfig {
        input_ota: cfg.input_ota.clone(),
        output: cfg.output.clone(),
        images_only: cfg.images_only,
        no_wipe: cfg.no_wipe,
        unpatched: false,
        system_img: Some(PathBuf::from("gsi_system.img")),
    };
    let selection = resolve_partition_selection(&ota_cfg, manifest)?;
    Ok((ota_cfg, selection))
}

fn validate_init_bin(init_bin: &[u8]) -> Result<()> {
    if init_bin.len() < 4 || &init_bin[..4] != b"\x7fELF" {
        bail!("qhen_init payload is empty or not an ELF executable");
    }
    Ok(())
}

fn open_ota_build_session(
    input_ota: &Path,
    output: &Path,
    images_only: bool,
    unpatched: bool,
) -> Result<OtaBuildSession> {
    let workspace = create_workspace_dir(output, images_only)?;
    println!("[*] Working directory: {}", workspace.path().display());

    let input_pkg = OtaPackage::open(input_ota).context("failed opening input OTA")?;
    if input_pkg.partial_update || input_pkg.minor_version != 0 || input_pkg.parts.is_empty() {
        bail!("input OTA must be a non-empty full (minor_version == 0) OTA");
    }

    let extras_dir = workspace.path().join("extras");
    let (manifest, ota_metadata, extras) = read_input_manifest_and_extras(input_ota, &extras_dir)?;
    let platform = resolve_target_for_ota(&ota_metadata, input_pkg.pre_device.as_deref())?;
    let profile = profile_for(platform);
    let avb_label = if unpatched {
        "stock (unpatched)"
    } else {
        "RSA-4096"
    };
    println!(
        "[*] Target platform: {} (device: {}, AVB: {avb_label})",
        profile.platform,
        profile.platform.vendor_device(),
    );
    let keys = prepare_keys()?;

    Ok(OtaBuildSession {
        workspace,
        profile,
        keys,
        input_pkg,
        manifest,
        ota_metadata,
        extras,
    })
}

fn log_and_check_rollback(
    selection: &PartitionSelection,
    input_pkg: &OtaPackage,
    unpatched: bool,
    is_gsi: bool,
) -> Result<()> {
    if !selection.zeroed.is_empty() {
        let zeroed_list: Vec<&str> = selection.zeroed.iter().map(String::as_str).collect();
        println!(
            "[*] Zeroing {} dynamic partition(s) in super: {}",
            zeroed_list.len(),
            zeroed_list.join(", ")
        );
    }
    let rollback_checked: BTreeSet<String> = selection
        .kept
        .difference(&selection.zeroed)
        .cloned()
        .collect();
    if !unpatched {
        return check_input_untouched_avb_rollback_for_kept(input_pkg, &rollback_checked, is_gsi);
    }
    let (avb_checked, nonzero_parts) =
        collect_nonzero_avb_rollback(input_pkg, &rollback_checked, &[])?;
    if nonzero_parts.is_empty() {
        println!("[+] Verified AVB rollback_index: 0 across {avb_checked} kept AVB partitions");
    } else {
        println!(
            "[!] Warning: unpatched OTA keeps non-zero AVB rollback_index ({})",
            nonzero_parts.join(", ")
        );
        println!(
            "    Flashing and marking this slot successful may advance RPMB rollback indices."
        );
    }
    Ok(())
}

/// Moves the rebuilt, AVB-verified system.img and vbmeta_system.img into out_dir.
fn write_modified_images(
    out_dir: &Path,
    modified_parts: &BTreeMap<String, ModifiedPartInput>,
    selection: &PartitionSelection,
) -> Result<()> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed creating output directory {}", out_dir.display()))?;
    let mut written = Vec::new();
    for name in IMAGE_OUTPUT_PARTITIONS {
        let mod_info = modified_parts
            .get(name)
            .with_context(|| format!("missing rebuilt partition '{name}'"))?;
        let file_name = format!("{name}.img");
        let dst_path = out_dir.join(&file_name);
        fs::rename(&mod_info.img_path, &dst_path).with_context(|| {
            format!(
                "failed moving {} to {}",
                mod_info.img_path.display(),
                dst_path.display()
            )
        })?;
        let size_bytes = fs::metadata(&dst_path)?.len();
        written.push((file_name, size_bytes));
    }
    println!(
        "[+] Wrote {} partition image(s) to {}",
        written.len(),
        out_dir.display()
    );
    for (file_name, size_bytes) in &written {
        println!("    {file_name}: {size_bytes} B");
    }
    if !selection.zeroed.is_empty() {
        let zeroed_list: Vec<&str> = selection.zeroed.iter().map(String::as_str).collect();
        println!(
            "[*] Omitted from vbmeta_system.img (embedded in system.img; delete or resize to 0 \
             in fastbootd when flashing over stock): {}",
            zeroed_list.join(", ")
        );
    }
    Ok(())
}

fn finish_ota_build(
    cfg: &OtaBuildConfig,
    selection: &PartitionSelection,
    session: OtaBuildSession,
    init_bin: &[u8],
    system_img_precompiled: bool,
) -> Result<()> {
    let OtaBuildSession {
        workspace,
        profile,
        keys,
        input_pkg,
        manifest,
        mut ota_metadata,
        mut extras,
    } = session;
    let work_root = workspace.path();
    let sub_tmp = work_root.join("tmp");
    let images_dir = work_root.join("images");
    let payload_dir = work_root.join("payload");
    let zip_dir = work_root.join("zip");
    fs::create_dir_all(&sub_tmp)?;

    let (modified_parts, sys_info) = if cfg.unpatched {
        println!("[*] Skipping partition patching and AVB rebuild (--unpatched)");
        (BTreeMap::new(), None)
    } else {
        let prepared_parts = prepare_modified_partitions(&input_pkg, cfg, profile, &images_dir)?;
        let _ = fs::remove_dir_all(work_root.join("gsi"));

        let patched_sys = rebuild_and_verify_avb_chain(
            cfg,
            profile,
            &keys,
            &sub_tmp,
            selection,
            prepared_parts.avb_tpl.as_ref(),
            prepared_parts.stock_ab_ota_partitions.as_deref(),
            &images_dir,
            init_bin,
            system_img_precompiled,
        )?;
        (prepared_parts.modified_parts, patched_sys)
    };

    if cfg.images_only {
        drop(input_pkg);
        return write_modified_images(&cfg.output, &modified_parts, selection);
    }

    let (signed_payload, props_path, out_manifest) = generate_and_sign_payload(
        cfg,
        &keys,
        &input_pkg,
        &manifest,
        &modified_parts,
        selection,
        sys_info.as_ref(),
        &payload_dir,
    )?;
    drop(input_pkg);

    update_staged_extras_and_metadata(
        cfg.system_img.is_some(),
        cfg.no_wipe,
        &out_manifest,
        sys_info.as_ref(),
        &mut ota_metadata,
        &mut extras,
    )?;
    if cfg.no_wipe {
        println!(
            "[*] Configured full OTA downgrade without powerwash and max timestamp \
             (ota-downgrade: yes, spl-downgrade: yes, POWERWASH: disabled, post-timestamp: {})",
            out_manifest.max_timestamp.unwrap_or(OTA_MAX_TIMESTAMP)
        );
    } else {
        println!(
            "[*] Configured full OTA downgrade, powerwash, and max timestamp \
             (ota-downgrade: yes, spl-downgrade: yes, POWERWASH: 1, post-timestamp: {})",
            out_manifest.max_timestamp.unwrap_or(OTA_MAX_TIMESTAMP)
        );
    }

    if !extras.extra_payload_props.is_empty() {
        let mut combined = fs::read_to_string(&props_path)?;
        if !combined.ends_with('\n') {
            combined.push('\n');
        }
        for line in &extras.extra_payload_props {
            combined.push_str(line);
            combined.push('\n');
        }
        fs::write(&props_path, combined.as_bytes())?;
    }

    let _ = fs::remove_dir_all(&images_dir);
    let final_zip = finalize_and_sign_ota_zip(
        &keys,
        &ota_metadata,
        &extras,
        &signed_payload,
        &props_path,
        &zip_dir,
    )?;

    fs::rename(&final_zip, &cfg.output).with_context(|| {
        format!(
            "failed moving {} to {}",
            final_zip.display(),
            cfg.output.display()
        )
    })?;
    println!(
        "[+] Successfully wrote signed PlayStation Portal OTA: {} ({} B)",
        cfg.output.display(),
        fs::metadata(&cfg.output)?.len()
    );
    Ok(())
}

/// Rebuilds a stock PlayStation Portal OTA .zip or writes its modified partition images.
pub fn build_ota(cfg: &OtaBuildConfig) -> Result<()> {
    build_ota_with_init(cfg, qhen_init_bin::QHEN_INIT_BIN)
}

#[doc(hidden)]
pub fn build_ota_with_init(cfg: &OtaBuildConfig, init_bin: &[u8]) -> Result<()> {
    if cfg.images_only && cfg.system_img.is_none() {
        bail!("--images is only supported with --gsi");
    }
    if cfg.no_wipe && cfg.images_only {
        bail!("--no-wipe cannot be combined with --images");
    }
    if cfg.unpatched && cfg.images_only {
        bail!("--unpatched cannot be combined with --images");
    }
    if cfg.unpatched && cfg.system_img.is_some() {
        bail!("--unpatched cannot be combined with a custom system.img");
    }
    if cfg.unpatched {
        println!(
            "[!] WARNING: --unpatched is for experts only and can brick the device or undo the unlock."
        );
        println!(
            "    Partitions, AVB signatures, and rollback indices are kept verbatim from stock; \
             packages with non-zero rollback_index can advance RPMB rollback indices if sideloaded."
        );
    } else {
        validate_init_bin(init_bin)?;
    }
    check_input_ota_preflight(&cfg.input_ota)?;
    if let Some(ref sys_img_path) = cfg.system_img
        && !sys_img_path.is_file()
    {
        bail!("custom system.img not found at {}", sys_img_path.display());
    }

    let is_gsi = cfg.system_img.is_some();
    let session =
        open_ota_build_session(&cfg.input_ota, &cfg.output, cfg.images_only, cfg.unpatched)?;
    let selection = resolve_partition_selection(cfg, &session.manifest)?;
    log_and_check_rollback(&selection, &session.input_pkg, cfg.unpatched, is_gsi)?;
    finish_ota_build(cfg, &selection, session, init_bin, false)
}

/// Compiles a GSI system.img from a local input or cached default GSI download and either packages
/// it into a signed PlayStation Portal OTA .zip or writes system.img and vbmeta_system.img into
/// cfg.output. Validates OTA metadata, target platform, embedded assets, stock firmware Android
/// release, and vendor/build.prop identity before downloading any GSI archive or external
/// firmware.
pub fn build_gsi_ota(cfg: &GsiOtaConfig) -> Result<()> {
    if cfg.no_wipe && cfg.images_only {
        bail!("--no-wipe cannot be combined with --images");
    }
    check_input_ota_preflight(&cfg.input_ota)?;
    if let Some(src_img) = &cfg.system_img
        && !src_img.is_file()
    {
        bail!("Input GSI image not found: {}", src_img.display());
    }
    let widevine = cfg
        .widevine
        .as_deref()
        .map(|path| -> Result<Vec<u8>> {
            let bytes = fs::read(path)
                .with_context(|| format!("Failed reading --widevine {}", path.display()))?;
            validate_widevine_service(&bytes)?;
            Ok(bytes)
        })
        .transpose()?;

    validate_init_bin(qhen_init_bin::QHEN_INIT_BIN)?;
    let session = open_ota_build_session(&cfg.input_ota, &cfg.output, cfg.images_only, false)?;
    let profile = session.profile;
    if cfg.bluetooth_firmware_dir.is_some()
        && matches!(profile.bluetooth, BluetoothStrategy::StockHidl { .. })
    {
        bail!(
            "--bluetooth-firmware-dir is not supported for target '{}' \
             (uses stock vendor HIDL Bluetooth and /vendor/bt_firmware)",
            profile.platform
        );
    }
    verify_required_gsi_assets(profile)?;

    let (mut ota_cfg, selection) =
        resolve_gsi_ota_selection_inputs(cfg, profile, &session.manifest)?;
    log_and_check_rollback(&selection, &session.input_pkg, false, true)?;
    if let Some(ref post) = session.ota_metadata.postcondition
        && !post.sdk_level.is_empty()
        && post.sdk_level != "35"
    {
        bail!(
            "unsupported input OTA post-sdk-level '{}' (expected Android 15 / SDK 35)",
            post.sdk_level
        );
    }

    let fw_dir = session.workspace.path().join("fw");
    let _ = extract_firmware_partitions_from_ota(&session.input_pkg, &fw_dir)?;
    verify_firmware_matches_target(&FirmwareSource::new(&fw_dir), profile.platform)?;

    // Only resolve/download Bluetooth firmware and the GSI archive after all OTA, target,
    // asset, and stock firmware checks have succeeded.
    let bluetooth_fw = resolve_bluetooth_firmware(profile, cfg.bluetooth_firmware_dir.as_deref())?;
    if cfg.full {
        println!("[*] Keeping optional prebuilt consumer apps (--full)");
    }
    let gsi_dir = session.workspace.path().join("gsi");
    let compiled_sys_img = stage_gsi_system_img(
        cfg.system_img.as_deref(),
        MAX_SAFE_EXT4_BYTES,
        cfg.full,
        &gsi_dir,
    )?;

    compile_gsi_ext4(
        &compiled_sys_img,
        profile,
        &fw_dir,
        bluetooth_fw.as_ref(),
        cfg.full,
        widevine.as_deref(),
    )?;
    let _ = fs::remove_dir_all(&fw_dir);

    ota_cfg.system_img = Some(compiled_sys_img);
    finish_ota_build(
        &ota_cfg,
        &selection,
        session,
        qhen_init_bin::QHEN_INIT_BIN,
        true,
    )
}
