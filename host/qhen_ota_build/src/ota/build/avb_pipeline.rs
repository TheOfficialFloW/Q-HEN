//! Partition extraction, parallel patching, and AVB chain re-signing for OTA builds.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use qhen_avb::{
    AvbHashDescInfo, AvbHashtreeDescInfo, AvbPropDesc, AvbSigningKey, parse_avb_header_info_any,
    parse_vbmeta_chain_descs, parse_vbmeta_hash_descs, read_vbmeta_rollback_index_location,
};
use qhen_ota::{OtaPackage, OtaPartitionManifest};

use super::payload::ModifiedPartInput;
use super::{
    IMAGE_OUTPUT_PARTITIONS, OtaBuildConfig, PartitionSelection, PreparedOtaKeys,
    STREAM_CHUNK_BYTES, rebuilt_partitions_for_mode,
};
use crate::avb::{
    AvbVerifyRequest, ExpectedVbmetaHeader, HashFooterSignOpts, VbmetaSignOpts,
    VbmetaSystemVerifyRequest, build_ordered_unsigned_vbmeta, effective_release_string,
    make_signed_vbmeta_image, parse_hashtree_and_props_from_vb_blob, read_footer_hash_and_props,
    read_footer_rollback_index_location, read_footer_vbmeta_blob_file,
    read_referenced_partition_names, require_zero_vbmeta_flags, verify_vbmeta_artifacts,
    verify_vbmeta_system_artifacts,
};
use crate::ota::patch::{
    PatchedSystemInfo, SystemAvbTemplate, SystemPatchConfig, finalize_precompiled_system_img,
    patch_init_boot_img, patch_recovery_img, patch_system_img, system_img_needs_ab_ota_partitions,
};
use crate::platform::DeviceProfile;

pub(crate) struct AvbSystemTemplate {
    pub hashtree: AvbHashtreeDescInfo,
    pub props: Vec<AvbPropDesc>,
    pub release_string: String,
}

pub(crate) struct PreparedModifiedParts {
    pub modified_parts: BTreeMap<String, ModifiedPartInput>,
    pub avb_tpl: Option<AvbSystemTemplate>,
    pub stock_ab_ota_partitions: Option<String>,
}

struct ParsedVbmetaMeta {
    rollback_index_location: u32,
    release_string: String,
}

fn parse_stock_vbmeta_meta(vb_blob: &[u8], label: &str) -> Result<ParsedVbmetaMeta> {
    let header = parse_avb_header_info_any(vb_blob)
        .with_context(|| format!("invalid stock {label} header"))?;
    require_zero_vbmeta_flags(&header, label)?;
    let rollback_index_location = read_vbmeta_rollback_index_location(vb_blob)
        .with_context(|| format!("failed reading stock {label} rollback_index_location"))?;
    let release_string = effective_release_string(&header.release_string).to_owned();
    Ok(ParsedVbmetaMeta {
        rollback_index_location,
        release_string,
    })
}

pub(crate) fn extract_partition_file<Output, WriteFn>(
    pkg: &OtaPackage,
    name: &str,
    out_dir: &Path,
    require_nonempty: bool,
    write_fn: WriteFn,
) -> Result<(PathBuf, Output)>
where
    WriteFn: FnOnce(&OtaPartitionManifest, &mut BufWriter<File>) -> Result<Output>,
{
    let pkg_part = pkg
        .find_part(name)
        .ok_or_else(|| anyhow::anyhow!("partition '{name}' missing in OtaPackage"))?;
    if require_nonempty && pkg_part.size_bytes == 0 {
        bail!("input OTA partition '{name}' has size 0");
    }
    let img_path = out_dir.join(format!("{name}.img"));
    let out_file = File::create(&img_path)
        .with_context(|| format!("failed creating {}", img_path.display()))?;
    let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out_file);
    let output = write_fn(pkg_part, &mut writer)?;
    writer.flush()?;

    let actual_sz = fs::metadata(&img_path)?.len();
    if actual_sz != pkg_part.size_bytes {
        bail!(
            "extracted {} size ({actual_sz} B) != manifest size ({})",
            img_path.display(),
            pkg_part.size_bytes
        );
    }
    Ok((img_path, output))
}

fn extract_one_partition_with_hashes(
    pkg: &OtaPackage,
    name: &str,
    images_dir: &Path,
) -> Result<(String, ModifiedPartInput)> {
    let (img_path, orig_op_hashes) =
        extract_partition_file(pkg, name, images_dir, false, |pkg_part, writer| {
            pkg.extract_part_and_op_hashes(pkg_part, writer)
                .with_context(|| format!("failed extracting partition '{name}'"))
        })?;
    Ok((
        name.to_owned(),
        ModifiedPartInput {
            img_path,
            orig_op_hashes,
        },
    ))
}

fn extract_selected_partitions(
    pkg: &OtaPackage,
    part_names: &[&str],
    images_dir: &Path,
) -> Result<BTreeMap<String, ModifiedPartInput>> {
    fs::create_dir_all(images_dir)?;
    let extract_started = Instant::now();
    println!(
        "[*] Extracting {} partition(s) from input OTA (reusing remaining {})...",
        part_names.len(),
        pkg.parts.len().saturating_sub(part_names.len())
    );

    let results: Vec<Result<(String, ModifiedPartInput)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = part_names
            .iter()
            .map(|&name| {
                scope.spawn(move || extract_one_partition_with_hashes(pkg, name, images_dir))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle
                    .join()
                    .unwrap_or_else(|_| bail!("partition extraction thread panicked"))
            })
            .collect()
    });
    let mut extracted = BTreeMap::new();
    for item in results {
        let (name, info) = item?;
        extracted.insert(name, info);
    }

    println!(
        "[+] Extracted {} verified partition images in {:.2}s",
        extracted.len(),
        extract_started.elapsed().as_secs_f64()
    );
    Ok(extracted)
}

pub(crate) fn prepare_modified_partitions(
    pkg: &OtaPackage,
    cfg: &OtaBuildConfig,
    profile: &DeviceProfile,
    images_dir: &Path,
) -> Result<PreparedModifiedParts> {
    let custom_sys_src = cfg.system_img.as_ref();

    let target_parts: &[&str] = if cfg.images_only {
        &IMAGE_OUTPUT_PARTITIONS
    } else {
        rebuilt_partitions_for_mode(custom_sys_src.is_some())
    };
    let extract_names: Vec<&str> = target_parts
        .iter()
        .copied()
        .filter(|&name| !(name == "system" && custom_sys_src.is_some()))
        .collect();
    let mut extracted = extract_selected_partitions(pkg, &extract_names, images_dir)?;

    let Some(custom_sys_src) = custom_sys_src else {
        return Ok(PreparedModifiedParts {
            modified_parts: extracted,
            avb_tpl: None,
            stock_ab_ota_partitions: None,
        });
    };

    let sys_part = pkg
        .find_part("system")
        .context("input OTA is missing required partition 'system'")?;
    let sys_avb_blob = pkg
        .inspect_partition_avb_blob(sys_part)
        .context("failed inspecting stock system AVB blob")?
        .context("input OTA stock 'system' partition is missing an AVB hashtree footer")?;
    let sys_avb_hdr =
        parse_avb_header_info_any(&sys_avb_blob).context("invalid stock system AVB header")?;
    let (hashtree, props) = parse_hashtree_and_props_from_vb_blob(&sys_avb_blob, "system")?;
    let avb_tpl = Some(AvbSystemTemplate {
        hashtree,
        props,
        release_string: effective_release_string(&sys_avb_hdr.release_string).to_owned(),
    });

    let dst_sys_path = images_dir.join("system.img");
    let custom_sz = fs::metadata(custom_sys_src)?.len();
    // Only rename when moving the freshly compiled GSI out of this workspace's gsi/ subdirectory;
    // never move a caller-provided system.img.
    let is_workspace_gsi = images_dir
        .parent()
        .is_some_and(|work_root| custom_sys_src.starts_with(work_root.join("gsi")));
    if is_workspace_gsi && fs::rename(custom_sys_src, &dst_sys_path).is_ok() {
        println!(
            "[*] Staged compiled GSI system.img ({custom_sz} B -> {})",
            dst_sys_path.display()
        );
    } else {
        println!(
            "[*] Staging custom system.img from {} ({custom_sz} B)...",
            custom_sys_src.display()
        );
        let mut src = BufReader::with_capacity(STREAM_CHUNK_BYTES, File::open(custom_sys_src)?);
        let mut dst = BufWriter::with_capacity(STREAM_CHUNK_BYTES, File::create(&dst_sys_path)?);
        io::copy(&mut src, &mut dst)?;
        dst.flush()?;
    }

    let stock_ab_ota_partitions = system_img_needs_ab_ota_partitions(&dst_sys_path)
        .then(|| profile.ab_ota_partitions.to_owned());

    extracted.insert(
        "system".to_owned(),
        ModifiedPartInput {
            img_path: dst_sys_path,
            orig_op_hashes: Vec::new(),
        },
    );
    Ok(PreparedModifiedParts {
        modified_parts: extracted,
        avb_tpl,
        stock_ab_ota_partitions,
    })
}

fn resolve_hash_footer_sign_opts<'key>(
    img_path: &Path,
    label: &str,
    force_sign: bool,
    chain_key: &'key AvbSigningKey,
) -> Result<Option<HashFooterSignOpts<'key>>> {
    let stock_bytes =
        fs::read(img_path).with_context(|| format!("failed reading extracted {label}.img"))?;
    let (orig_footer, _hash, _props) = read_footer_hash_and_props(&stock_bytes, label)?;
    if !force_sign && orig_footer.header.alg_type == 0 {
        return Ok(None);
    }
    let rollback_index_location = read_footer_rollback_index_location(&stock_bytes, label)?;
    Ok(Some(HashFooterSignOpts {
        key: chain_key,
        rollback_index: 0,
        rollback_index_location,
    }))
}

struct RebuiltVbmetaSystem {
    rollback_index_location: u32,
    release_string: String,
    preserved_hashes: Vec<AvbHashDescInfo>,
}

impl RebuiltVbmetaSystem {
    fn expected_header(&self) -> ExpectedVbmetaHeader<'_> {
        ExpectedVbmetaHeader {
            rollback_index: 0,
            rollback_index_location: self.rollback_index_location,
            release_string: &self.release_string,
        }
    }
}

fn patch_or_finalize_system(
    sys_path: &Path,
    tmpdir: &Path,
    sys_patch_cfg: &SystemPatchConfig<'_>,
    system_img_precompiled: bool,
) -> Result<PatchedSystemInfo> {
    if system_img_precompiled {
        finalize_precompiled_system_img(sys_path, Some(tmpdir), sys_patch_cfg)
    } else {
        patch_system_img(sys_path, Some(tmpdir), sys_patch_cfg)
    }
}

fn rebuild_vbmeta_system(
    vbs_path: &Path,
    stock_vbs: &[u8],
    vbs_meta: &ParsedVbmetaMeta,
    sys_path: Option<&Path>,
    keys: &PreparedOtaKeys,
    dropped_refs: &[&str],
) -> Result<RebuiltVbmetaSystem> {
    if dropped_refs.is_empty() {
        println!("[*] Rebuilding and signing RSA-4096 vbmeta_system.img...");
    } else {
        println!(
            "[*] Rebuilding and signing RSA-4096 vbmeta_system.img (dropping descriptors for: {})...",
            dropped_refs.join(", ")
        );
    }
    let preserved_hashes: Vec<AvbHashDescInfo> = parse_vbmeta_hash_descs(stock_vbs)
        .context("failed parsing vbmeta_system HASH descriptors")?
        .into_iter()
        .filter(|desc| !dropped_refs.contains(&desc.partition_name.as_str()))
        .collect();
    let sys_vb_blob = sys_path
        .map(|path| read_footer_vbmeta_blob_file(path, "system"))
        .transpose()?;
    let replacements: Vec<(&str, &[u8])> = sys_vb_blob
        .as_deref()
        .map(|blob| vec![("system", blob)])
        .unwrap_or_default();
    let vbs_base = build_ordered_unsigned_vbmeta(stock_vbs, &[], dropped_refs, &replacements)?;
    make_signed_vbmeta_image(
        vbs_path,
        stock_vbs.len(),
        &VbmetaSignOpts {
            key: &keys.avb_key,
            rollback_index: 0,
            rollback_index_location: vbs_meta.rollback_index_location,
            flags: 0,
            release_string: &vbs_meta.release_string,
        },
        &[vbs_base.as_slice()],
        &[],
    )?;
    Ok(RebuiltVbmetaSystem {
        rollback_index_location: vbs_meta.rollback_index_location,
        release_string: vbs_meta.release_string.clone(),
        preserved_hashes,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_and_verify_avb_chain(
    cfg: &OtaBuildConfig,
    profile: &DeviceProfile,
    keys: &PreparedOtaKeys,
    tmpdir: &Path,
    selection: &PartitionSelection,
    avb_tpl: Option<&AvbSystemTemplate>,
    stock_ab_ota_partitions: Option<&str>,
    images_dir: &Path,
    init_bin: &[u8],
    system_img_precompiled: bool,
) -> Result<Option<PatchedSystemInfo>> {
    let rebuild_system = cfg.system_img.is_some();
    let vbs_path = images_dir.join("vbmeta_system.img");
    let sys_path = images_dir.join("system.img");
    let dropped_refs: Vec<&str> = selection.zeroed.iter().map(String::as_str).collect();

    let sys_avb_template = avb_tpl.map(|tpl| SystemAvbTemplate {
        hashtree: &tpl.hashtree,
        props: tpl.props.as_slice(),
        release_string: &tpl.release_string,
    });
    let sys_patch_cfg = SystemPatchConfig {
        custom_cert_pem: &keys.ota_cert_pem_bytes,
        custom_cert_name: &keys.ota_cert_zip_name,
        stock_ab_ota_partitions,
        avb_template: sys_avb_template,
    };

    // In --images mode, vbmeta chains vbmeta_system by public key rather than digest, so only
    // system.img and vbmeta_system.img are rebuilt and verified.
    if cfg.images_only {
        let stock_vbs =
            fs::read(&vbs_path).context("failed reading extracted vbmeta_system.img")?;
        let vbs_meta = parse_stock_vbmeta_meta(&stock_vbs, "vbmeta_system")?;
        let patch_started = Instant::now();
        println!("[*] Patching system.img...");
        let sys_info =
            patch_or_finalize_system(&sys_path, tmpdir, &sys_patch_cfg, system_img_precompiled)?;
        let rebuilt_vbs = rebuild_vbmeta_system(
            &vbs_path,
            &stock_vbs,
            &vbs_meta,
            Some(&sys_path),
            keys,
            &dropped_refs,
        )?;
        println!("[*] Verifying rebuilt vbmeta_system.img and system.img footer...");
        let expected_system_hashtree = sys_info
            .hashtree
            .as_ref()
            .context("missing rebuilt system hashtree descriptor")?;
        verify_vbmeta_system_artifacts(&VbmetaSystemVerifyRequest {
            vbmeta_system_path: &vbs_path,
            avb_pub_bytes: &keys.avb_key.pubkey_blob,
            expected_vbmeta_system_header: rebuilt_vbs.expected_header(),
            expected_vbmeta_system_hashes: &rebuilt_vbs.preserved_hashes,
            system_pair: Some((&sys_path, expected_system_hashtree)),
            dropped_parts: &dropped_refs,
        })?;
        println!(
            "[+] Verified rebuilt AVB artifacts (vbmeta_system: 0) in {:.2}s",
            patch_started.elapsed().as_secs_f64()
        );
        return Ok(Some(sys_info));
    }

    let vb_path = images_dir.join("vbmeta.img");
    let init_path = images_dir.join("init_boot.img");
    let rec_path = images_dir.join("recovery.img");

    let stock_vb = fs::read(&vb_path).context("failed reading extracted vbmeta.img")?;
    let orig_chains = parse_vbmeta_chain_descs(&stock_vb).context("vbmeta parse failed")?;
    for ref_part in read_referenced_partition_names(&stock_vb)? {
        if !selection.kept.contains(&ref_part) {
            println!(
                "[!] Warning: 'vbmeta' still references omitted partition '{ref_part}'; \
                 ensure the target slot already has matching '{ref_part}'"
            );
        }
    }
    let vb_meta = parse_stock_vbmeta_meta(&stock_vb, "vbmeta")?;

    let init_sign_opts =
        resolve_hash_footer_sign_opts(&init_path, "init_boot", false, &keys.avb_key)?;
    let rec_in_vb_chains = orig_chains
        .iter()
        .any(|desc| desc.partition_name == "recovery");
    let rec_sign_opts =
        resolve_hash_footer_sign_opts(&rec_path, "recovery", rec_in_vb_chains, &keys.avb_key)?;
    let rec_is_chained = rec_sign_opts.is_some();
    let recovery_usb_mode = profile.recovery_usb_mode;

    let patch_started = Instant::now();
    if rebuild_system {
        println!("[*] Patching system.img, init_boot.img, recovery.img in parallel...");
    } else {
        println!(
            "[*] Patching init_boot.img and recovery.img in parallel (keeping system.img verbatim)..."
        );
    }

    let sys_info = std::thread::scope(|scope| -> Result<Option<PatchedSystemInfo>> {
        let sys_job = rebuild_system.then(|| {
            scope.spawn(|| {
                patch_or_finalize_system(&sys_path, tmpdir, &sys_patch_cfg, system_img_precompiled)
            })
        });
        let init_job =
            scope.spawn(|| patch_init_boot_img(&init_path, init_bin, init_sign_opts.as_ref()));
        let rec_job = scope.spawn(|| {
            patch_recovery_img(
                &rec_path,
                &keys.ota_cert_pem_bytes,
                &keys.ota_cert_zip_name,
                rec_sign_opts.as_ref(),
                recovery_usb_mode,
            )
        });

        let patched_sys = sys_job
            .map(|job| {
                job.join()
                    .unwrap_or_else(|_| bail!("system.img patching thread panicked"))
            })
            .transpose()?;
        let _ = init_job
            .join()
            .unwrap_or_else(|_| bail!("init_boot.img patching thread panicked"))?;
        let _ = rec_job
            .join()
            .unwrap_or_else(|_| bail!("recovery.img patching thread panicked"))?;
        Ok(patched_sys)
    })?;

    let stock_vbs = fs::read(&vbs_path).context("failed reading extracted vbmeta_system.img")?;
    let vbs_meta = parse_stock_vbmeta_meta(&stock_vbs, "vbmeta_system")?;
    let rebuilt_vbs = rebuild_vbmeta_system(
        &vbs_path,
        &stock_vbs,
        &vbs_meta,
        rebuild_system.then_some(sys_path.as_path()),
        keys,
        &dropped_refs,
    )?;

    println!("[*] Rebuilding and signing vbmeta.img...");
    let avb_pub_bytes = &keys.avb_key.pubkey_blob;
    let mut excluded_chains = Vec::new();
    let mut chain_descs: Vec<(String, u32, &[u8])> = Vec::new();
    let mut expected_vb_chains: Vec<(String, u32, Vec<u8>)> = Vec::new();
    for chain in &orig_chains {
        if dropped_refs.contains(&chain.partition_name.as_str()) {
            continue;
        }
        let is_rebuilt_chain =
            chain.partition_name == "recovery" || chain.partition_name == "vbmeta_system";
        let pubkey = if is_rebuilt_chain {
            excluded_chains.push(chain.partition_name.as_str());
            chain_descs.push((
                chain.partition_name.clone(),
                chain.rollback_index_location,
                avb_pub_bytes.as_slice(),
            ));
            avb_pub_bytes.clone()
        } else {
            chain.public_key.clone()
        };
        expected_vb_chains.push((
            chain.partition_name.clone(),
            chain.rollback_index_location,
            pubkey,
        ));
    }

    let init_vb_blob = read_footer_vbmeta_blob_file(&init_path, "init_boot")?;
    let rec_vb_blob_opt = (!rec_is_chained)
        .then(|| read_footer_vbmeta_blob_file(&rec_path, "recovery"))
        .transpose()?;
    let mut vb_replacements: Vec<(&str, &[u8])> = vec![("init_boot", init_vb_blob.as_slice())];
    if let Some(ref rec_blob) = rec_vb_blob_opt {
        vb_replacements.push(("recovery", rec_blob.as_slice()));
    }

    let vb_base = build_ordered_unsigned_vbmeta(
        &stock_vb,
        &excluded_chains,
        &dropped_refs,
        &vb_replacements,
    )?;
    make_signed_vbmeta_image(
        &vb_path,
        stock_vb.len(),
        &VbmetaSignOpts {
            key: &keys.avb_key,
            rollback_index: 0,
            rollback_index_location: vb_meta.rollback_index_location,
            flags: 0,
            release_string: &vb_meta.release_string,
        },
        &[vb_base.as_slice()],
        &chain_descs,
    )?;
    let expected_vb_header = ExpectedVbmetaHeader {
        rollback_index: 0,
        rollback_index_location: vb_meta.rollback_index_location,
        release_string: &vb_meta.release_string,
    };

    println!("[*] Verifying rebuilt AVB artifacts and partition footers...");
    let expected_system_hashtree = sys_info
        .as_ref()
        .map(|info| {
            info.hashtree
                .as_ref()
                .context("missing rebuilt system hashtree descriptor")
        })
        .transpose()?;
    let system_pair = Some(VbmetaSystemVerifyRequest {
        vbmeta_system_path: &vbs_path,
        avb_pub_bytes,
        expected_vbmeta_system_header: rebuilt_vbs.expected_header(),
        expected_vbmeta_system_hashes: &rebuilt_vbs.preserved_hashes,
        system_pair: expected_system_hashtree.map(|ht| (sys_path.as_path(), ht)),
        dropped_parts: &dropped_refs,
    });
    verify_vbmeta_artifacts(&AvbVerifyRequest {
        vbmeta_path: &vb_path,
        avb_pub_bytes,
        expected_vbmeta_header: expected_vb_header,
        expected_chains: &expected_vb_chains,
        system_pair,
        init_boot_path: &init_path,
        recovery_path: &rec_path,
        recovery_is_chained: rec_is_chained,
        dropped_parts: &dropped_refs,
    })?;

    let mut rb_parts = vec!["vbmeta: 0".to_owned(), "vbmeta_system: 0".to_owned()];
    rb_parts.push(match init_sign_opts {
        Some(opts) => format!("init_boot: {}", opts.rollback_index),
        None => "init_boot: unsigned".to_owned(),
    });
    if let Some(opts) = rec_sign_opts {
        rb_parts.push(format!("recovery: {}", opts.rollback_index));
    }
    println!(
        "[+] Verified rebuilt AVB artifacts ({}) in {:.2}s",
        rb_parts.join(", "),
        patch_started.elapsed().as_secs_f64()
    );

    Ok(sys_info)
}
