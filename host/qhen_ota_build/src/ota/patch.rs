//! Partition image patchers for system, init_boot, and recovery.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use qhen_avb::{AVB_BLOCK_SIZE, AvbHashDescInfo, AvbHashtreeDescInfo, AvbPropDesc};
use qhen_bootimg::{
    CpioEntry, decode_init_boot_cpio, patch_cpio_entries, repack_boot_v4_ramdisk,
    verify_init_boot_buf,
};
use qhen_ext4::{Ext4Error, Ext4Fs, Ext4Storage};
pub use qhen_patch::{
    RECOVERY_OTACERTS_CPIO_PATH, merge_otacerts_zip, normalize_cert_pem, zip_contains_cert_sha256,
};
use qhen_patch::{
    RecoveryUsbMode, apply_prop_overrides, patch_recovery_cpio_entries, verify_prop_overrides,
    verify_recovery_payload_and_footer,
};
use qhen_sys::{
    PAGE_SIZE_4K, hex_encode, lookup_kv_line, major_android_release, parse_kv_map, sha256_hex,
};

use crate::avb::{
    HashFooterSignOpts, add_hash_footer, add_system_hashtree_footer_with_size,
    effective_release_string, erase_avb_footer, has_avb_footer_file, merge_system_avb_props,
    query_hashtree_max_image_size, read_footer_hash_and_props, read_footer_hashtree_and_props_file,
};
use crate::gsi::config::SYSTEM_FILE_CTX;
use crate::gsi::ext4_builder::run_e2fsprogs;

pub const SYSTEM_OTACERTS_DIR_PATH: &str = "/system/etc/security";
pub const SYSTEM_OTACERTS_PATH: &str = "/system/etc/security/otacerts.zip";
pub const SYSTEM_BUILD_PROP_PATH: &str = "/system/build.prop";
pub const PLAT_SEPOLICY_CIL_PATH: &str = "/system/etc/selinux/plat_sepolicy.cil";
pub const PLAT_SEPOLICY_SHA256_PATH: &str = "/system/etc/selinux/plat_sepolicy_and_mapping.sha256";
pub const SYSTEM_PRODUCT_BUILD_PROP_PATH: &str = "/system/product/etc/build.prop";
pub const OTA_ALLOW_DOWNGRADE_KEY: &str = "ro.ota.allow_downgrade";
pub const OTA_ALLOW_DOWNGRADE_VAL: &str = "1";
pub const PRODUCT_AB_OTA_PARTITIONS_KEY: &str = "ro.product.ab_ota_partitions";

pub const ADB_SEPOLICY_MARKER: &str = "; QHEN_ADB_ROOT_SEPOLICY";

/// CIL rules appended to plat_sepolicy.cil so adb root works while keeping SELinux enforcing
/// globally. Stock user builds block adbd from entering a permissive su domain, and because peer
/// domains (servicemanager variants, system_server, surfaceflinger, update_engine) remain
/// enforcing, typepermissive su alone does not cover their replies, binder calls, or fd transfers
/// back to su; those reverse allow rules keep shell tools and update_engine_client functional.
pub const ADB_SEPOLICY_RULES: &str = concat!(
    "(typepermissive su)\n",
    "(roletype r su)\n",
    "(roletype object_r su)\n",
    "(typeattributeset domain (su))\n",
    "(typeattributeset coredomain (su))\n",
    "(typeattributeset coredomain_socket (su))\n",
    "(typeattributeset mlstrustedsubject (su))\n",
    "(typeattributeset netdomain (su))\n",
    "(allow adbd self (process (setcurrent)))\n",
    "(allow adbd su (process (dyntransition transition sigchld)))\n",
    "(allow su adbd (fd (use)))\n",
    "(allow su adbd (unix_stream_socket (read write getattr ioctl getopt setopt shutdown)))\n",
    "(allow servicemanager su (binder (call transfer)))\n",
    "(allow servicemanager su (dir (search)))\n",
    "(allow servicemanager su (file (read open)))\n",
    "(allow servicemanager su (process (getattr)))\n",
    "(allow hwservicemanager su (binder (call transfer)))\n",
    "(allow hwservicemanager su (dir (search)))\n",
    "(allow hwservicemanager su (file (read map open)))\n",
    "(allow hwservicemanager su (process (getattr)))\n",
    "(allow vndservicemanager su (binder (call transfer)))\n",
    "(allow vndservicemanager su (dir (search)))\n",
    "(allow vndservicemanager su (file (read open)))\n",
    "(allow vndservicemanager su (process (getattr)))\n",
    "(allow system_server su (unix_stream_socket (connectto read write getattr ioctl getopt setopt shutdown)))\n",
    "(allow system_server su (binder (call transfer)))\n",
    "(allow system_server su (fd (use)))\n",
    "(allow system_server su (fifo_file (read write getattr ioctl)))\n",
    "(allow surfaceflinger su (binder (call transfer)))\n",
    "(allow surfaceflinger su (fd (use)))\n",
    "(allow update_engine su (binder (call transfer)))\n",
    "(allow update_engine su (fd (use)))\n",
);

/// Idempotently appends ADB_SEPOLICY_RULES anchored by ADB_SEPOLICY_MARKER to plat_sepolicy.cil.
pub fn patch_adb_sepolicy_cil_text(orig: &str) -> String {
    let normalized = orig.replace("\r\n", "\n");
    let base = normalized
        .split_once(ADB_SEPOLICY_MARKER)
        .map_or(normalized.as_str(), |(before, _)| before)
        .trim_end();
    if base.is_empty() {
        format!("{ADB_SEPOLICY_MARKER}\n{ADB_SEPOLICY_RULES}")
    } else {
        format!("{base}\n\n{ADB_SEPOLICY_MARKER}\n{ADB_SEPOLICY_RULES}")
    }
}

/// Computes a replacement plat_sepolicy_and_mapping.sha256 from the patched CIL. Android init
/// checks this file against the vendor precompiled-sepolicy digest for equality, so changing it
/// forces init to recompile the patched CIL with secilc at boot instead of loading the stale
/// precompiled policy.
pub fn patch_adb_sepolicy_sha256_text(patched_cil: &[u8]) -> String {
    format!("{}\n", sha256_hex(patched_cil))
}

/// Updates /system/etc/security/otacerts.zip in place (or creates its directory and writes it
/// with system_file SELinux context) so update_engine trusts custom-signed OTA packages.
pub fn patch_system_otacerts_in_ext4<S: Ext4Storage, MergeFn>(
    ext4_fs: &mut Ext4Fs<S>,
    merge_otacerts: MergeFn,
) -> Result<(Vec<u8>, usize)>
where
    MergeFn: FnOnce(Option<&[u8]>) -> Result<Vec<u8>>,
{
    let existing = match ext4_fs.read_file(SYSTEM_OTACERTS_PATH) {
        Ok(bytes) => Some(bytes),
        Err(Ext4Error::NotFound) => None,
        Err(err) => return Err(err.into()),
    };
    let existing_len = existing.as_ref().map_or(0, Vec::len);
    let merged = merge_otacerts(existing.as_deref())?;
    if existing.is_some() {
        let copy = merged.clone();
        ext4_fs.patch_regular_file(SYSTEM_OTACERTS_PATH, |_| Ok(copy))?;
    } else {
        ext4_fs.mkdir_all(SYSTEM_OTACERTS_DIR_PATH, 0o755, 0, 0, Some(SYSTEM_FILE_CTX))?;
        ext4_fs.write_file(
            SYSTEM_OTACERTS_PATH,
            &merged,
            0o644,
            0,
            0,
            Some(SYSTEM_FILE_CTX),
        )?;
    }
    Ok((merged, existing_len))
}

/// Reads back and verifies patched otacerts.zip in a system ext4 image.
pub fn verify_system_ext4_contents<S: Ext4Storage>(
    ext4_fs: &Ext4Fs<S>,
    expected_otacerts: Option<&[u8]>,
) -> Result<()> {
    if let Some(want) = expected_otacerts
        && ext4_fs.read_file(SYSTEM_OTACERTS_PATH)? != want
    {
        bail!("ext4 readback mismatch on {SYSTEM_OTACERTS_PATH}");
    }
    Ok(())
}

/// Inserts or updates a single key=val entry in build.prop text without duplicating keys.
/// Leaves orig untouched (including line endings) when a single exact entry is already present.
pub fn ensure_build_prop_kv_text(orig: &str, key: &str, val: &str) -> (String, bool) {
    let overrides = [(key, val)];
    if verify_prop_overrides(orig, &overrides, SYSTEM_BUILD_PROP_PATH).is_ok() {
        return (orig.to_owned(), false);
    }
    let out = apply_prop_overrides(orig, &overrides, "\n", None);
    let changed = out != orig;
    (out, changed)
}

/// Verifies that /system/build.prop carries a unique ro.ota.allow_downgrade=1 line.
pub fn verify_system_ota_downgrade_prop<S: Ext4Storage>(ext4_fs: &Ext4Fs<S>) -> Result<()> {
    let raw = ext4_fs
        .read_file(SYSTEM_BUILD_PROP_PATH)
        .with_context(|| format!("failed reading {SYSTEM_BUILD_PROP_PATH} from system.img"))?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("{SYSTEM_BUILD_PROP_PATH} is not valid UTF-8"))?;
    verify_prop_overrides(
        text,
        &[(OTA_ALLOW_DOWNGRADE_KEY, OTA_ALLOW_DOWNGRADE_VAL)],
        SYSTEM_BUILD_PROP_PATH,
    )
    .map_err(Into::into)
}

/// Returns true when /system/product/etc/build.prop is missing ro.product.ab_ota_partitions.
pub fn system_img_needs_ab_ota_partitions(sys_path: &Path) -> bool {
    let Ok(sys_fs) = Ext4Fs::open_read_only(sys_path) else {
        return false;
    };
    let Ok(raw) = sys_fs.read_file(SYSTEM_PRODUCT_BUILD_PROP_PATH) else {
        return false;
    };
    let text = String::from_utf8_lossy(&raw);
    lookup_kv_line(&text, PRODUCT_AB_OTA_PARTITIONS_KEY).is_none_or(str::is_empty)
}

/// Stock system AVB hashtree descriptor, properties, and release string reused for a custom
/// system.img footer.
#[derive(Clone, Copy)]
pub struct SystemAvbTemplate<'avb> {
    pub hashtree: &'avb AvbHashtreeDescInfo,
    pub props: &'avb [AvbPropDesc],
    pub release_string: &'avb str,
}

/// Configuration for patching a custom system.img and rebuilding its AVB hashtree footer.
pub struct SystemPatchConfig<'cfg> {
    pub custom_cert_pem: &'cfg [u8],
    pub custom_cert_name: &'cfg str,
    pub stock_ab_ota_partitions: Option<&'cfg str>,
    pub avb_template: Option<SystemAvbTemplate<'cfg>>,
}

/// Build metadata extracted from /system/build.prop after patching system.img.
#[derive(Clone, Debug)]
pub struct PatchedSystemInfo {
    pub clean_fs_bytes: u64,
    pub fingerprint: Option<String>,
    pub os_version: Option<String>,
    pub security_patch: Option<String>,
    pub system_utc: Option<i64>,
    pub hashtree: Option<AvbHashtreeDescInfo>,
}

/// Verified recovery ramdisk size and AVB hash digest.
#[derive(Clone, Debug)]
pub struct AvbPropDescVerification {
    pub ramdisk_size: u32,
    pub digest: Vec<u8>,
}

fn nonempty_prop(map: &BTreeMap<String, String>, key: &str) -> Option<String> {
    map.get(key).filter(|val| !val.is_empty()).cloned()
}

fn extract_system_metadata<S: Ext4Storage>(
    ext4_fs: &Ext4Fs<S>,
    clean_fs_bytes: u64,
) -> Result<PatchedSystemInfo> {
    let raw = ext4_fs
        .read_file(SYSTEM_BUILD_PROP_PATH)
        .with_context(|| format!("failed reading {SYSTEM_BUILD_PROP_PATH} after patch"))?;
    let text = String::from_utf8_lossy(&raw);
    let props = parse_kv_map(&text, true);

    let os_version = nonempty_prop(&props, "ro.system.build.version.release")
        .map(|val| major_android_release(&val).to_owned())
        .filter(|val| !val.is_empty());
    let system_utc =
        nonempty_prop(&props, "ro.system.build.date.utc").and_then(|val| val.parse::<i64>().ok());

    Ok(PatchedSystemInfo {
        clean_fs_bytes,
        fingerprint: nonempty_prop(&props, "ro.system.build.fingerprint"),
        os_version,
        security_patch: nonempty_prop(&props, "ro.build.version.security_patch"),
        system_utc,
        hashtree: None,
    })
}

fn apply_system_avb_template(
    tpl: SystemAvbTemplate<'_>,
    sys_info: &PatchedSystemInfo,
) -> (AvbHashtreeDescInfo, Vec<AvbPropDesc>, String) {
    (
        tpl.hashtree.clone(),
        merge_system_avb_props(
            tpl.props,
            sys_info.os_version.as_deref(),
            sys_info.fingerprint.as_deref(),
            sys_info.security_patch.as_deref(),
        ),
        effective_release_string(tpl.release_string).to_owned(),
    )
}

/// Attaches the AVB hashtree footer to a freshly compiled and already e2fsck-verified GSI
/// system.img without re-opening it read-write or running a redundant e2fsck pass. Fails if the
/// image already carries an AVBf footer or is missing required otacerts, downgrade prop, or
/// ab_ota_partitions updates.
pub fn finalize_precompiled_system_img(
    sys_path: &Path,
    tmpdir: Option<&Path>,
    cfg: &SystemPatchConfig<'_>,
) -> Result<PatchedSystemInfo> {
    let avb_tpl = cfg
        .avb_template
        .context("precompiled system.img requires a stock AVB hashtree template")?;
    if has_avb_footer_file(sys_path)? {
        bail!("precompiled system.img unexpectedly carries an AVBf footer");
    }
    if cfg
        .stock_ab_ota_partitions
        .is_some_and(|val| !val.is_empty())
        && system_img_needs_ab_ota_partitions(sys_path)
    {
        bail!(
            "precompiled system.img is missing {PRODUCT_AB_OTA_PARTITIONS_KEY} in \
             {SYSTEM_PRODUCT_BUILD_PROP_PATH}"
        );
    }

    let clean_fs_bytes = fs::metadata(sys_path)?.len();
    if clean_fs_bytes == 0 || !clean_fs_bytes.is_multiple_of(AVB_BLOCK_SIZE) {
        bail!("clean system.img size ({clean_fs_bytes} B) must be a non-zero 4 KiB multiple");
    }

    let mut info = {
        let ext4_fs =
            Ext4Fs::open_read_only(sys_path).context("failed opening system.img ext4 read-only")?;
        let raw_otacerts = ext4_fs
            .read_file(SYSTEM_OTACERTS_PATH)
            .with_context(|| format!("failed reading {SYSTEM_OTACERTS_PATH} from system.img"))?;
        let (_, has_cert) = merge_otacerts_zip(
            Some(&raw_otacerts),
            cfg.custom_cert_pem,
            cfg.custom_cert_name,
            true,
        )
        .with_context(|| format!("failed inspecting {SYSTEM_OTACERTS_PATH} in system.img"))?;
        if !has_cert {
            bail!(
                "precompiled system.img {SYSTEM_OTACERTS_PATH} is missing {}",
                cfg.custom_cert_name
            );
        }
        verify_system_ota_downgrade_prop(&ext4_fs)?;
        extract_system_metadata(&ext4_fs, clean_fs_bytes)?
    };

    println!("[*] Reusing freshly compiled system.img (skipping redundant patch and e2fsck)");
    let (orig_ht, base_props, release_string) = apply_system_avb_template(avb_tpl, &info);
    let new_ht = verify_and_rebuild_ext4_avb_footer(
        sys_path,
        "system",
        clean_fs_bytes,
        None,
        &orig_ht,
        &base_props,
        &release_string,
        tmpdir,
        false,
    )?;
    info.clean_fs_bytes = clean_fs_bytes;
    info.hashtree = Some(new_ht);
    Ok(info)
}

/// Patches otacerts.zip and ADB/downgrade properties inside system.img and rebuilds its AVB
/// hashtree footer while preserving the stock release string.
pub fn patch_system_img(
    sys_path: &Path,
    tmpdir: Option<&Path>,
    cfg: &SystemPatchConfig<'_>,
) -> Result<PatchedSystemInfo> {
    let had_footer = has_avb_footer_file(sys_path)?;
    let (orig_total_len, local_footer, clean_fs_bytes) = if had_footer {
        let orig_len = fs::metadata(sys_path)?.len();
        let (orig_footer, local_ht, local_props) =
            read_footer_hashtree_and_props_file(sys_path, "system")?;
        let clean_len = local_ht.image_size;
        erase_avb_footer(sys_path)?;
        let erased_len = fs::metadata(sys_path)?.len();
        if erased_len != clean_len {
            bail!(
                "system.img size after erase_footer ({erased_len} B) != AVB image_size \
                 ({clean_len} B)"
            );
        }
        let local = (local_ht, local_props, orig_footer.header.release_string);
        (orig_len, Some(local), clean_len)
    } else {
        if cfg.avb_template.is_none() {
            bail!("system.img has no AVBf footer and no stock AVB hashtree template was provided");
        }
        let clean_len = fs::metadata(sys_path)?.len();
        if clean_len == 0 || !clean_len.is_multiple_of(AVB_BLOCK_SIZE) {
            bail!("clean system.img size ({clean_len} B) must be a non-zero 4 KiB multiple");
        }
        (clean_len, None, clean_len)
    };

    let (mut info, orig_ht, base_props, release_string) = {
        let mut ext4_fs = Ext4Fs::open(sys_path).context("failed opening system.img ext4")?;
        let mut already_present = false;
        // Retain existing certificates so stock OTAs stay verifiable alongside custom-signed ones.
        let (merged, existing_len) = patch_system_otacerts_in_ext4(&mut ext4_fs, |existing| {
            let (out_zip, had_cert) =
                merge_otacerts_zip(existing, cfg.custom_cert_pem, cfg.custom_cert_name, true)?;
            already_present = had_cert;
            Ok(out_zip)
        })
        .with_context(|| format!("failed patching {SYSTEM_OTACERTS_PATH} in system.img"))?;

        let orig_bytes = ext4_fs
            .read_file(SYSTEM_BUILD_PROP_PATH)
            .with_context(|| format!("failed reading {SYSTEM_BUILD_PROP_PATH} from system.img"))?;
        let prop_orig = orig_bytes.len();
        let orig_text = std::str::from_utf8(&orig_bytes)
            .with_context(|| format!("{SYSTEM_BUILD_PROP_PATH} is not valid UTF-8"))?;
        let (updated_text, changed) =
            ensure_build_prop_kv_text(orig_text, OTA_ALLOW_DOWNGRADE_KEY, OTA_ALLOW_DOWNGRADE_VAL);
        let prop_patched = updated_text.len();
        if changed {
            let updated_bytes = updated_text.into_bytes();
            ext4_fs
                .patch_regular_file(SYSTEM_BUILD_PROP_PATH, |_| Ok(updated_bytes))
                .with_context(|| {
                    format!("failed updating {SYSTEM_BUILD_PROP_PATH} in system.img")
                })?;
        }
        println!(
            "[*] Updated {SYSTEM_BUILD_PROP_PATH} (ro.ota.allow_downgrade changed: {changed}, \
             {prop_orig} -> {prop_patched} B)"
        );

        // GSI images embed /product without the device's ro.product.ab_ota_partitions; restore it
        // from stock firmware so update_engine knows the A/B partitions in the product update set.
        if let Some(stock_ab_parts) = cfg.stock_ab_ota_partitions.filter(|val| !val.is_empty())
            && let Ok(prod_bytes) = ext4_fs.read_file(SYSTEM_PRODUCT_BUILD_PROP_PATH)
        {
            let prod_text = String::from_utf8_lossy(&prod_bytes);
            if lookup_kv_line(&prod_text, PRODUCT_AB_OTA_PARTITIONS_KEY).is_none_or(str::is_empty) {
                let (patched_prod, changed) = ensure_build_prop_kv_text(
                    &prod_text,
                    PRODUCT_AB_OTA_PARTITIONS_KEY,
                    stock_ab_parts,
                );
                if changed {
                    let patched_bytes = patched_prod.into_bytes();
                    ext4_fs
                        .patch_regular_file(SYSTEM_PRODUCT_BUILD_PROP_PATH, |_| Ok(patched_bytes))
                        .with_context(|| {
                            format!("failed updating {SYSTEM_PRODUCT_BUILD_PROP_PATH}")
                        })?;
                    println!(
                        "[+] Repaired {SYSTEM_PRODUCT_BUILD_PROP_PATH} \
                         {PRODUCT_AB_OTA_PARTITIONS_KEY}: {stock_ab_parts}"
                    );
                }
            }
        }

        ext4_fs.flush().context("failed flushing system.img ext4")?;
        verify_system_ext4_contents(&ext4_fs, Some(&merged))
            .context("system.img content readback verification failed")?;
        verify_system_ota_downgrade_prop(&ext4_fs)?;

        let sys_info = extract_system_metadata(&ext4_fs, clean_fs_bytes)?;
        println!(
            "[+] Patched system.img {SYSTEM_OTACERTS_PATH} ({existing_len} -> {} B, \
             existing_match: {already_present})",
            merged.len()
        );

        let (tpl_ht, tpl_props, tpl_release) = match cfg.avb_template {
            Some(tpl) => apply_system_avb_template(tpl, &sys_info),
            None => {
                let (local_ht, local_props, local_rel) =
                    local_footer.expect("checked footer presence when avb_template is None");
                (
                    local_ht,
                    local_props,
                    effective_release_string(&local_rel).to_owned(),
                )
            }
        };
        (sys_info, tpl_ht, tpl_props, tpl_release)
    };

    let new_ht = verify_and_rebuild_ext4_avb_footer(
        sys_path,
        "system",
        clean_fs_bytes,
        (had_footer && cfg.avb_template.is_none()).then_some(orig_total_len),
        &orig_ht,
        &base_props,
        &release_string,
        tmpdir,
        true,
    )?;
    info.clean_fs_bytes = clean_fs_bytes;
    info.hashtree = Some(new_ht);
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
fn verify_and_rebuild_ext4_avb_footer(
    img_path: &Path,
    part_name: &str,
    clean_fs_bytes: u64,
    preserve_orig_size: Option<u64>,
    orig_ht: &AvbHashtreeDescInfo,
    expected_props: &[AvbPropDesc],
    release_string: &str,
    tmpdir: Option<&Path>,
    run_e2fsck: bool,
) -> Result<AvbHashtreeDescInfo> {
    let label = format!("{part_name}.img");
    let patched_clean_len = fs::metadata(img_path)?.len();
    if patched_clean_len != clean_fs_bytes {
        bail!(
            "{label} ext4 clean size changed ({clean_fs_bytes} -> {patched_clean_len}); \
             refusing to invalidate care_map"
        );
    }

    if run_e2fsck {
        run_e2fsprogs("e2fsck", &["-f", "-n"], img_path, None, false, tmpdir)?;
        println!("[+] Verified {label} ext4 integrity with e2fsck -f -n");
    }

    let target_part_size = match preserve_orig_size {
        Some(orig_len) if query_hashtree_max_image_size(orig_len, orig_ht)? >= clean_fs_bytes => {
            orig_len
        }
        _ => 0,
    };

    let written_ht = add_system_hashtree_footer_with_size(
        img_path,
        target_part_size,
        orig_ht,
        expected_props,
        release_string,
    )?;
    let final_total_len = fs::metadata(img_path)?.len();
    if target_part_size != 0 && final_total_len != target_part_size {
        bail!(
            "patched {label} size ({final_total_len} B) != expected partition size \
             ({target_part_size} B)"
        );
    }
    let (new_footer, new_ht, new_props) = read_footer_hashtree_and_props_file(img_path, part_name)?;
    if new_footer.original_image_size != clean_fs_bytes
        || new_ht != written_ht
        || new_ht.image_size != clean_fs_bytes
        || new_ht.salt != orig_ht.salt
        || new_ht.fec_num_roots != orig_ht.fec_num_roots
        || new_props != expected_props
    {
        bail!("recomputed {label} AVB hashtree metadata mismatch");
    }
    println!(
        "[+] Updated {label} AVBf hashtree + FEC ({final_total_len} B, root_digest: {})",
        hex_encode(&new_ht.root_digest)
    );
    Ok(new_ht)
}

#[allow(clippy::too_many_arguments)]
fn repack_boot_v4_ramdisk_with_footer(
    img_path: &Path,
    label: &str,
    orig_header_page: &[u8],
    entries: Vec<CpioEntry>,
    orig_total_len: usize,
    orig_hash: &AvbHashDescInfo,
    orig_props: &[AvbPropDesc],
    sign_opts: Option<&HashFooterSignOpts<'_>>,
    release_string: &str,
) -> Result<u32> {
    let mut out = orig_header_page[..PAGE_SIZE_4K as usize].to_vec();
    let (new_ramdisk_sz, _) = repack_boot_v4_ramdisk(&mut out, entries, false, None, label)
        .with_context(|| format!("failed repacking {label} ramdisk"))?;
    let unfootered_len = out.len();
    if unfootered_len
        .checked_add(AVB_BLOCK_SIZE as usize)
        .is_none_or(|needed| needed > orig_total_len)
    {
        bail!(
            "patched {label} ({unfootered_len} B) exceeds partition capacity ({orig_total_len} B)"
        );
    }

    fs::write(img_path, &out)
        .with_context(|| format!("failed writing patched {}", img_path.display()))?;
    // Attach the footer via add_hash_footer rather than BootV4FooterSpec so OTA images preserve
    // the stock release_string, rollback_index_location, property descriptors, and signing key.
    add_hash_footer(
        img_path,
        orig_total_len,
        orig_hash,
        orig_props,
        sign_opts,
        release_string,
    )?;

    let final_len = fs::metadata(img_path)?.len();
    if final_len != orig_total_len as u64 {
        bail!("patched {label} size {final_len} != original partition size {orig_total_len}");
    }
    Ok(new_ramdisk_sz)
}

/// Replaces /init with qhen_init_bin inside init_boot.img while preserving /init.stock so OTA
/// updates keep the early-boot Volume Up direct-recovery shim installed across slot updates.
pub fn patch_init_boot_img(
    init_path: &Path,
    qhen_init_bin: &[u8],
    sign_opts: Option<&HashFooterSignOpts<'_>>,
) -> Result<usize> {
    let init_buf =
        fs::read(init_path).with_context(|| format!("failed reading {}", init_path.display()))?;
    let orig_total_len = init_buf.len();
    let (orig_footer, orig_hash, orig_props) = read_footer_hash_and_props(&init_buf, "init_boot")?;

    let (_orig_ramdisk_sz, _has_avbf, mut entries) =
        decode_init_boot_cpio(&init_buf, "init_boot").context("init_boot CPIO decode failed")?;
    let patch_mode =
        patch_cpio_entries(&mut entries, qhen_init_bin).context("init_boot CPIO patch failed")?;
    let stock_init_bytes = entries
        .iter()
        .find(|entry| entry.name == "init.stock")
        .map(|entry| entry.data.clone())
        .ok_or_else(|| anyhow::anyhow!("init_boot missing /init.stock after CPIO patch"))?;

    let new_ramdisk_sz = repack_boot_v4_ramdisk_with_footer(
        init_path,
        "init_boot",
        &init_buf,
        entries,
        orig_total_len,
        &orig_hash,
        &orig_props,
        sign_opts,
        &orig_footer.header.release_string,
    )?;

    let final_buf = fs::read(init_path)?;
    let verified_desc = verify_init_boot_buf(
        &final_buf,
        Some(qhen_init_bin),
        Some(&stock_init_bytes),
        "init_boot",
    )
    .context("finalized init_boot verification failed")?
    .ok_or_else(|| anyhow::anyhow!("finalized init_boot missing AVBf footer"))?;
    let (_final_footer, _hash_desc, final_props) =
        read_footer_hash_and_props(&final_buf, "init_boot")?;
    if verified_desc.salt != orig_hash.salt || final_props != orig_props {
        bail!("finalized init_boot AVBf footer metadata mismatch");
    }

    println!(
        "[+] Patched init_boot.img ({patch_mode:?}, ramdisk: {new_ramdisk_sz} B, digest: {})",
        hex_encode(&verified_desc.digest)
    );
    Ok(orig_total_len)
}

/// Verifies recovery otacerts.zip, unlock patches, USB setup, and AVB footer integrity.
pub fn verify_recovery_otacerts_and_footer(
    rec_buf: &[u8],
    expected_cert_pem: &[u8],
    expected_salt: Option<&[u8]>,
    expected_props: Option<&[AvbPropDesc]>,
    usb_mode: RecoveryUsbMode,
) -> Result<AvbPropDescVerification> {
    let (ramdisk_sz, hash_desc) = verify_recovery_payload_and_footer(
        rec_buf,
        expected_cert_pem,
        expected_salt,
        usb_mode,
        "recovery",
    )?;

    let (_footer_info, _hash_desc, props) = read_footer_hash_and_props(rec_buf, "recovery")?;
    if let Some(want_props) = expected_props
        && props != want_props
    {
        bail!("recovery AVBf properties changed unexpectedly");
    }

    Ok(AvbPropDescVerification {
        ramdisk_size: ramdisk_sz,
        digest: hash_desc.digest,
    })
}

/// Patches recovery.img so recovery trusts custom-signed OTA sideloads, reports an unlocked boot
/// state with permissive SELinux and root ADB, and switches the USB hub into wired device mode.
pub fn patch_recovery_img(
    rec_path: &Path,
    custom_cert_pem: &[u8],
    custom_cert_name: &str,
    sign_opts: Option<&HashFooterSignOpts<'_>>,
    usb_mode: RecoveryUsbMode,
) -> Result<usize> {
    let rec_buf =
        fs::read(rec_path).with_context(|| format!("failed reading {}", rec_path.display()))?;
    let orig_total_len = rec_buf.len();
    let (orig_footer, orig_hash, orig_props) = read_footer_hash_and_props(&rec_buf, "recovery")?;
    let (_orig_ramdisk_sz, _has_avbf, mut entries) =
        decode_init_boot_cpio(&rec_buf, "recovery").context("failed decoding recovery CPIO")?;

    let outcome = patch_recovery_cpio_entries(
        &mut entries,
        custom_cert_pem,
        custom_cert_name,
        true,
        usb_mode,
    )?;
    println!(
        "[+] Patched recovery unlock checks (init_aa: {}, prop_default: {}, init_selinux: {}, \
         usb_rc: {})",
        outcome.unlock.init_aa_changed,
        outcome.unlock.prop_default_changed,
        outcome.unlock.init_selinux_changed,
        outcome.usb_rc_changed
    );

    let _ = repack_boot_v4_ramdisk_with_footer(
        rec_path,
        "recovery",
        &rec_buf,
        entries,
        orig_total_len,
        &orig_hash,
        &orig_props,
        sign_opts,
        &orig_footer.header.release_string,
    )?;

    let final_buf = fs::read(rec_path)?;
    let check = verify_recovery_otacerts_and_footer(
        &final_buf,
        custom_cert_pem,
        Some(&orig_hash.salt),
        Some(&orig_props),
        usb_mode,
    )?;
    println!(
        "[+] Patched recovery.img {RECOVERY_OTACERTS_CPIO_PATH} ({} -> {} B, existing_match: {}, \
         ramdisk: {} B, digest: {})",
        outcome.orig_zip_len,
        outcome.new_zip_len,
        outcome.already_had_cert,
        check.ramdisk_size,
        hex_encode(&check.digest)
    );
    Ok(orig_total_len)
}
