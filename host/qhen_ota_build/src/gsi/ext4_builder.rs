//! Offline ext4 GSI inspection, compact repacking, pruning, patching, and verification.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use qhen_avb::{AVB_BLOCK_SIZE, TESTKEY_X509_PEM};
use qhen_ext4::xattr::format_xattr_name;
use qhen_ext4::{
    EXT4_ROOT_INO, EXT4_S_IFDIR, EXT4_S_IFLNK, EXT4_S_IFMT, EXT4_S_IFREG, Ext4Error, Ext4Fs,
    Ext4Storage, ReadOnlyExt4File, read_volume_label,
};
use qhen_patch::{TESTKEY_OTACERT_ZIP_NAME, merge_otacerts_zip};
use qhen_sys::{Platform, format_size, sha256_bytes};

use crate::avb::{parent_dir_or_dot, read_avb_footer_trailer};
use crate::firmware::{
    FirmwareExtras, FirmwareSource, FwPartition, PswFirmwareBundle, load_firmware_extras,
    verify_gsi_android_release, verify_stock_firmware_android_release,
};
use crate::gsi::apk_sign::QHenSigner;
use crate::gsi::config::{
    AID_ROOT, AID_SHELL, DISPLAY_SETTINGS_XML, DUALSENSE_KEYLAYOUT_FILENAME, EMBEDDED_OVERLAY_APKS,
    EMBEDDED_QHEN_APK, EMPTY_VENDOR_APP_DIR, EMPTY_VINTF_MANIFEST_PATH,
    EXPECTED_SHARED_OVERLAY_APKS, EXT4_MAGIC_OFFSET, EXT4_SUPER_MAGIC, EXT4_VOLUME_LABEL,
    MAC_PERMS_CTX, MAX_SAFE_EXT4_BYTES, PATCHED_VENDOR_VINTF_MANIFEST_PATH,
    PRIVAPP_PERMISSIONS_QHEN_PATH, PRIVAPP_PERMISSIONS_QHEN_XML, PROPERTY_CONTEXTS_CTX,
    QHEN_APK_PATH, QHEN_APP_PACKAGE, QHEN_EMPTY_VINTF_MANIFEST_XML, QHEN_FEATURES_XML,
    QHEN_FW_OVERLAY_NAME, QHEN_KMOD_PATH, QHEN_SERVICE_CONTEXTS, QHEN_SERVICE_CONTEXTS_MARKER,
    QHEN_SH_PATH, QHEN_SYSCONFIG_XML, QHEN_UNAVAILABLE_FEATURES_XML, QHEN_WIDEVINE_NO_L1_PATH,
    QHEN_WIDEVINE_RC, QHEN_WIDEVINE_RC_PATH, QHEN_WIDEVINE_SERVICE_PATH, ROOTFS_CTX, SEPOLICY_CTX,
    SERVICE_CONTEXTS_CTX, SHARED_DROPPED_VENDOR_VINTF_HALS, SKIP_MOUNT_CFG, SPARSE_HEADER_MAGIC,
    STAGED_PSW_ADAPTER_AUTH_PATH, STAGED_PSW_ADAPTER_BIN_PATH, STAGED_PSW_FIRMWARE_DIR,
    STAGED_PSW_FIRMWARE_INFO_PATH, STOCK_SECTRACE_SYSTEM_LIBS,
    SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH, SYSTEM_FILE_CTX, SYSTEM_LIB_CTX,
    SYSTEM_ONLY_BUILD_PROP_OVERRIDES, VENDOR_APP_CTX, VENDOR_CFG_CTX, VENDOR_FILE_CTX,
    WIDEVINE_EXEC_CTX, WIDEVINE_MOUNT_TARGETS, dualsense_idc_text, gsi_prune_paths, normalize_lf,
    render_qhen_sh,
};
use crate::gsi::dex_patches::{
    patch_launcher3_apk, patch_services_jar, patch_services_jar_for_qmaster, patch_settings_apk,
    refresh_art_profile_dex_checksums,
};
use crate::gsi::elf_patches::{
    patch_gsi_audioserver, patch_gsi_libaudiopolicycomponents_so,
    patch_gsi_libaudiopolicyenginedefault_so, patch_gsi_libaudiopolicymanagerdefault_so,
    patch_gsi_libwilhelm_so, patch_vendor_audio_usb_default_so,
};
use crate::gsi::qmaster_patches::{
    patch_and_resign_sony_priv_apk, patch_authservicehost_apk_bytes, patch_qmaster_apk_bytes,
    patch_services_jar_bytes_raw, patch_systemui_apk_bytes,
};
use crate::gsi::rc::render_qhen_rc;
use crate::gsi::text_patches::{
    PLATFORM_SEINFO_PACKAGES, add_widevine_vintf_hal, merge_plat_mac_permissions_xml,
    parse_firmware_build_props, patch_build_prop_text, patch_default_permissions_qlite_xml,
    patch_dualsense_keylayout_text, patch_fonts_xml_text, patch_init_rc_pre_ueventd_mounts,
    patch_init_rc_text, patch_plat_property_contexts, patch_plat_sepolicy_cil,
    patch_vendor_vintf_manifest_xml, testkey_signing_cert_hex,
};
use crate::ota::patch::{
    PLAT_SEPOLICY_CIL_PATH, PLAT_SEPOLICY_SHA256_PATH, SYSTEM_BUILD_PROP_PATH,
    SYSTEM_OTACERTS_PATH, patch_adb_sepolicy_sha256_text, patch_system_otacerts_in_ext4,
};
use crate::platform::{
    BluetoothStrategy, DUALSENSE_PRODUCT_IDS, DeviceProfile, MountPhase, StagedOverride,
    SystemTextPatchSpec, all_known_custom_bluetooth_paths, all_known_staged_override_paths,
};

/// Ext4 stores symlink targets shorter than 60 bytes inline inside the inode block array.
const EXT4_FAST_SYMLINK_LIMIT: u64 = 60;
/// Minimum metadata reserve during compact repack when estimating the fresh filesystem size.
const MIN_REPACK_META_RESERVE_BYTES: u64 = 8 * 1024 * 1024;
/// Extra headroom reserved while repacking an image to leave room for Qmaster, Sony priv-apps,
/// text edits, and otacerts before final shrinking.
const PATCH_HEADROOM_BYTES: u64 = 320 * 1024 * 1024;
/// Larger expansion headroom used before e2fsck unshares deduplicated ext4 blocks.
const UNSHARE_HEADROOM_BYTES: u64 = 384 * 1024 * 1024;
/// Extra space given to the final dense-inode repack before resize2fs shrinks it to minimum.
const FINAL_REPACK_EXTRA_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum free inodes required prior to adding symlinks, configs, overlays, Qmaster, and qhen.rc.
const MIN_FREE_INODES: u32 = 256;
const REPACK_EXTRA_INODES: u32 = 512;
const REPACK_SLACK_INODES: u32 = 32;
/// Journal-less ext4 feature mask accepted for read-only Android dynamic system mounts.
const COMPACT_EXT4_FEATURES: &str = "ext_attr,dir_index,filetype,extent,sparse_super,large_file,\
huge_file,uninit_bg,dir_nlink,extra_isize,^resize_inode";

const SKIP_MOUNT_CFG_PATH: &str = "/system/system_ext/etc/init/config/skip_mount.cfg";
const INIT_QHEN_RC_PATH: &str = "/system/etc/init/qhen.rc";
const SYSCONFIG_PATH: &str = "/system/etc/sysconfig/qhen_sysconfig.xml";
const FEATURES_PATH: &str = "/system/product/etc/permissions/qhen_features.xml";
const UNAVAILABLE_FEATURES_PATH: &str =
    "/system/product/etc/permissions/qhen_unavailable_features.xml";
const DISPLAY_SETTINGS_PATH: &str = "/system/product/etc/display_settings.xml";
const PRODUCT_OVERLAY_DIR: &str = "/system/product/overlay";
const PLAT_PROPERTY_CONTEXTS_PATH: &str = "/system/etc/selinux/plat_property_contexts";
const PLAT_MAC_PERMISSIONS_PATH: &str = "/system/etc/selinux/plat_mac_permissions.xml";
const KEYLAYOUT_DIR: &str = "/system/usr/keylayout";
const IDC_DIR: &str = "/system/usr/idc";
const SERVICES_JAR_PATH: &str = "/system/framework/services.jar";
const SERVICES_PROF_PATH: &str = "/system/framework/services.jar.prof";
const SERVICES_OAT_STEM: &str = "/system/framework/oat/arm64/services";
const LAUNCHER3_APK_PATH: &str =
    "/system/system_ext/priv-app/Launcher3QuickStep/Launcher3QuickStep.apk";
const LAUNCHER3_OAT_STEM: &str =
    "/system/system_ext/priv-app/Launcher3QuickStep/oat/arm64/Launcher3QuickStep";
const SETTINGS_APK_PATH: &str = "/system/system_ext/priv-app/Settings/Settings.apk";
const SETTINGS_OAT_STEM: &str = "/system/system_ext/priv-app/Settings/oat/arm64/Settings";
const OAT_EXTENSIONS: &[&str] = &["art", "odex", "vdex"];
// /system/product/etc/build.prop loads last in init's PropertyLoadBootDefaults, so
// /system/system_ext/etc/build.prop does not need duplicate overrides.
const GSI_BUILD_PROP_PATHS: &[&str] = &[SYSTEM_BUILD_PROP_PATH, "/system/product/etc/build.prop"];
/// Symlinks replacing standalone GSI mountpoints: /product and /system_ext are embedded inside
/// /system (their separate dynamic partition descriptors are dropped from vbmeta_system), and
/// /system/bin/adbd is pointed at the APEX-provided adbd binary.
const REQUIRED_SYMLINKS: &[(&str, &str, u32)] = &[
    ("/product", "/system/product", AID_ROOT),
    ("/system_ext", "/system/system_ext", AID_ROOT),
    (
        "/system/bin/adbd",
        "/apex/com.android.adbd/bin/adbd",
        AID_SHELL,
    ),
];
/// Static XML configs staged into the GSI: com.qhen privileged-permission allowlist (required
/// under ro.control_privapp_permissions=enforce) and hidden-API sysconfig, an empty VINTF manifest
/// bind-mounted over unused vendor HAL fragments, and hardware feature declarations/exclusions
/// matching PlayStation Portal hardware.
const STATIC_TEXT_ASSETS: &[(&str, &str, &[u8])] = &[
    (
        PRIVAPP_PERMISSIONS_QHEN_PATH,
        PRIVAPP_PERMISSIONS_QHEN_XML,
        SYSTEM_FILE_CTX,
    ),
    (
        EMPTY_VINTF_MANIFEST_PATH,
        QHEN_EMPTY_VINTF_MANIFEST_XML,
        VENDOR_CFG_CTX,
    ),
    (SYSCONFIG_PATH, QHEN_SYSCONFIG_XML, SYSTEM_FILE_CTX),
    (FEATURES_PATH, QHEN_FEATURES_XML, SYSTEM_FILE_CTX),
    (
        UNAVAILABLE_FEATURES_PATH,
        QHEN_UNAVAILABLE_FEATURES_XML,
        SYSTEM_FILE_CTX,
    ),
    (DISPLAY_SETTINGS_PATH, DISPLAY_SETTINGS_XML, SYSTEM_FILE_CTX),
];

/// Basic metadata parsed from a raw ext4 system image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageMeta {
    pub file_size: u64,
    pub raw_size: u64,
    pub has_avb_footer: bool,
}

/// Raw external Bluetooth firmware blobs staged for targets with a custom Bluetooth strategy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BluetoothFirmware {
    pub patch_tlv: Vec<u8>,
    pub nvm_bin: Vec<u8>,
}

/// Expected post-finalize inode kind and payload check for a recorded ext4 path.
enum RecordedKind {
    File { len: u64, sha256: [u8; 32] },
    Dir,
    Symlink(String),
    Any,
}

/// Expected post-finalize state for one present ext4 path recorded during GSI compilation.
struct RecordedInode {
    kind: RecordedKind,
    meta: Option<(u16, u32, u32)>,
    selinux_ctx: Option<Vec<u8>>,
}

/// Wraps a writable ext4 image and tracks the latest expected state of every mutated path (None
/// means removed) by digest and metadata so readback verification avoids retaining file payloads.
pub(crate) struct RecordingExt4 {
    inner: Ext4Fs<File>,
    entries: BTreeMap<String, Option<RecordedInode>>,
}

#[derive(Default)]
struct RepackScanStats {
    entry_count: u32,
    data_bytes: u64,
    matched_excludes: usize,
    seen_non_dir_inodes: HashSet<u32>,
}

/// Runs an e2fsprogs binary against img_path, preferring /usr/sbin and /sbin before PATH.
pub(crate) fn run_e2fsprogs(
    tool: &str,
    args: &[&str],
    img_path: &Path,
    extra_arg: Option<&str>,
    accept_exit_one: bool,
    tmpdir: Option<&Path>,
) -> Result<()> {
    let img_str = img_path
        .to_str()
        .with_context(|| format!("Non-UTF-8 image path: {}", img_path.display()))?;
    let mut full_args = Vec::with_capacity(args.len() + 2);
    full_args.extend_from_slice(args);
    full_args.push(img_str);
    if let Some(arg) = extra_arg {
        full_args.push(arg);
    }
    let tool_path = ["/usr/sbin", "/sbin"]
        .into_iter()
        .map(|dir| Path::new(dir).join(tool))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from(tool));
    let mut cmd = Command::new(&tool_path);
    cmd.args(&full_args);
    if let Some(dir) = tmpdir {
        cmd.env("TMPDIR", dir);
    }
    let output = cmd.output().with_context(|| {
        format!(
            "Failed invoking {} (is e2fsprogs installed?)",
            tool_path.display()
        )
    })?;
    let exit_code = output.status.code().unwrap_or(-1);
    // e2fsck exits 1 when filesystem errors were cleanly corrected.
    if exit_code != 0 && !(accept_exit_one && exit_code == 1) {
        bail!(
            "{tool} {full_args:?} failed (exit {exit_code}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim(),
        );
    }
    Ok(())
}

/// Validates that img_path holds a raw (non-sparse) ext4 image and checks for an AVBf trailer.
pub fn inspect_system_image(img_path: &Path) -> Result<ImageMeta> {
    if !img_path.is_file() {
        bail!("System image not found: {}", img_path.display());
    }
    let mut file = File::open(img_path)?;
    let file_size = file.metadata()?.len();
    if file_size < AVB_BLOCK_SIZE {
        bail!(
            "Image too small ({}): {}",
            format_size(file_size),
            img_path.display()
        );
    }
    let mut header = [0_u8; AVB_BLOCK_SIZE as usize];
    file.read_exact(&mut header)?;

    let sparse_magic = u32::from_le_bytes(header[0..4].try_into()?);
    if sparse_magic == SPARSE_HEADER_MAGIC {
        bail!(
            "{} is an Android sparse image; convert it to raw ext4 (for example with simg2img)",
            img_path.display()
        );
    }
    let ext4_magic =
        u16::from_le_bytes(header[EXT4_MAGIC_OFFSET..EXT4_MAGIC_OFFSET + 2].try_into()?);
    if ext4_magic != EXT4_SUPER_MAGIC {
        bail!(
            "{} is not a valid ext4 filesystem (expected 0x{:04x}, got 0x{ext4_magic:04x})",
            img_path.display(),
            EXT4_SUPER_MAGIC,
        );
    }
    let (has_avb_footer, raw_size) = match read_avb_footer_trailer(&mut file, file_size)? {
        Some(trailer) if trailer.original_image_size.is_multiple_of(AVB_BLOCK_SIZE) => {
            (true, trailer.original_image_size)
        }
        _ => (false, file_size),
    };
    Ok(ImageMeta {
        file_size,
        raw_size,
        has_avb_footer,
    })
}

/// Prints a formatted summary for an inspected raw ext4 image.
pub fn print_image_summary(title: &str, img_path: &Path, meta: &ImageMeta) {
    println!("[+] {title}: {}", img_path.display());
    println!("    Format:        raw_ext4");
    println!("    File Size:     {}", format_size(meta.file_size));
    println!("    Raw Ext4 Size: {}", format_size(meta.raw_size));
    println!("    AVBf Footer:   {}", meta.has_avb_footer);
}

/// Scratch buffer size used when streaming regular files during compact ext4 repacks (4 MiB).
const REPACK_COPY_BUF_BYTES: usize = 4 * 1024 * 1024;

fn list_sorted_children<S: Ext4Storage>(
    ext4_fs: &Ext4Fs<S>,
    dir_ino: u32,
    dir_path: &str,
) -> Result<Vec<(String, u32)>> {
    let mut children = Vec::new();
    for entry in ext4_fs.read_dir_by_ino(dir_ino)? {
        let name = std::str::from_utf8(&entry.name)
            .with_context(|| format!("Non-UTF-8 ext4 directory entry under {dir_path}"))?;
        if name != "." && name != ".." {
            children.push((name.to_owned(), entry.inode));
        }
    }
    children.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(children)
}

fn join_ext4_child_path(parent_path: &str, name: &str) -> String {
    let prefix = parent_path.trim_end_matches('/');
    format!("{prefix}/{name}")
}

fn scan_ext4_tree(
    src_fs: &Ext4Fs<ReadOnlyExt4File>,
    src_ino: u32,
    path: &str,
    exclude_set: &HashSet<&str>,
    block_size: u64,
    stats: &mut RepackScanStats,
) -> Result<()> {
    if path != "/" && exclude_set.contains(path) {
        stats.matched_excludes += 1;
        return Ok(());
    }

    let stat = src_fs.stat_by_ino(src_ino)?;
    let file_type = stat.mode & EXT4_S_IFMT;
    stats.entry_count = stats.entry_count.saturating_add(1);

    match file_type {
        EXT4_S_IFDIR => {
            stats.data_bytes = stats.data_bytes.saturating_add(block_size);
            for (child_name, child_ino) in list_sorted_children(src_fs, src_ino, path)? {
                let child_path = join_ext4_child_path(path, &child_name);
                scan_ext4_tree(
                    src_fs,
                    child_ino,
                    &child_path,
                    exclude_set,
                    block_size,
                    stats,
                )?;
            }
        }
        EXT4_S_IFREG => {
            if !stats.seen_non_dir_inodes.insert(stat.ino) {
                bail!(
                    "Unsupported hardlinked inode {} at {path} during ext4 repack",
                    stat.ino
                );
            }
            stats.data_bytes = stats
                .data_bytes
                .saturating_add(stat.size.next_multiple_of(block_size));
        }
        EXT4_S_IFLNK => {
            if !stats.seen_non_dir_inodes.insert(stat.ino) {
                bail!(
                    "Unsupported hardlinked symlink inode {} at {path} during ext4 repack",
                    stat.ino
                );
            }
            if stat.size >= EXT4_FAST_SYMLINK_LIMIT {
                stats.data_bytes = stats.data_bytes.saturating_add(block_size);
            }
        }
        _ => {
            bail!(
                "Unsupported ext4 inode mode 0o{:o} at {path} during ext4 repack",
                stat.mode
            );
        }
    }
    Ok(())
}

fn copy_inode_xattrs(
    src_fs: &Ext4Fs<ReadOnlyExt4File>,
    src_ino: u32,
    dst_fs: &mut Ext4Fs<File>,
    dst_ino: u32,
) -> Result<()> {
    let xattrs = src_fs.read_inode_xattrs(src_ino)?;
    if xattrs.is_empty() {
        return Ok(());
    }
    let mut formatted = Vec::with_capacity(xattrs.len());
    for attr in &xattrs {
        formatted.push((format_xattr_name(attr)?, attr.value.as_slice()));
    }
    let refs: Vec<(&str, &[u8])> = formatted
        .iter()
        .map(|(name, val)| (name.as_str(), *val))
        .collect();
    dst_fs.set_xattrs_by_ino(dst_ino, &refs)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn copy_ext4_dir_children(
    src_fs: &Ext4Fs<ReadOnlyExt4File>,
    src_dir_ino: u32,
    dst_fs: &mut Ext4Fs<File>,
    dst_dir_ino: u32,
    dir_path: &str,
    dst_lost_and_found_ino: Option<u32>,
    exclude_set: &HashSet<&str>,
    scratch: &mut [u8],
) -> Result<()> {
    for (name, src_ino) in list_sorted_children(src_fs, src_dir_ino, dir_path)? {
        let child_path = join_ext4_child_path(dir_path, &name);
        if exclude_set.contains(child_path.as_str()) {
            continue;
        }

        let stat = src_fs.stat_by_ino(src_ino)?;
        let (uid, gid) = src_fs.read_inode_uid_gid(src_ino)?;
        let perm = stat.mode & 0o7777;
        let file_type = stat.mode & EXT4_S_IFMT;
        let name_bytes = name.as_bytes();

        let dst_ino = match file_type {
            EXT4_S_IFDIR => {
                if dst_dir_ino == EXT4_ROOT_INO
                    && name == "lost+found"
                    && let Some(existing_ino) = dst_lost_and_found_ino
                {
                    dst_fs.set_inode_attrs_by_ino(
                        existing_ino,
                        Some(perm),
                        Some(uid),
                        Some(gid),
                    )?;
                    existing_ino
                } else {
                    dst_fs.create_dir_in(dst_dir_ino, name_bytes, perm, uid, gid, None)?
                }
            }
            EXT4_S_IFREG => dst_fs.copy_file_from_in(
                dst_dir_ino,
                name_bytes,
                src_fs,
                src_ino,
                perm,
                uid,
                gid,
                scratch,
            )?,
            EXT4_S_IFLNK => {
                let link_target = src_fs.read_symlink_by_ino(src_ino)?;
                dst_fs.create_symlink_in(dst_dir_ino, name_bytes, &link_target, perm, uid, gid)?
            }
            _ => {
                bail!(
                    "Unsupported ext4 inode mode 0o{:o} at {child_path} during ext4 repack",
                    stat.mode
                );
            }
        };

        copy_inode_xattrs(src_fs, src_ino, dst_fs, dst_ino)?;
        if file_type == EXT4_S_IFDIR {
            copy_ext4_dir_children(
                src_fs,
                src_ino,
                dst_fs,
                dst_ino,
                &child_path,
                None,
                exclude_set,
                scratch,
            )?;
        }
    }
    Ok(())
}

/// Rebuilds an ext4 image into a fresh journal-less layout with no shared blocks and dense inodes,
/// preserving permissions, ownership, and extended attributes while skipping exclude_targets.
/// Safe to invoke with src_img_path == dst_img_path. Returns the number of matched exclusions.
pub fn repack_ext4_compact(
    src_img_path: &Path,
    dst_img_path: &Path,
    exclude_targets: &[&str],
    extra_bytes: u64,
    extra_inodes: u32,
    volume_label: Option<&str>,
    shrink_to_minimum: bool,
) -> Result<usize> {
    let src_fs = Ext4Fs::open_read_only(src_img_path)
        .with_context(|| format!("Failed opening {}", src_img_path.display()))?;
    let block_size =
        u64::from(u32::try_from(src_fs.block_size()).context("Ext4 block size overflows u32")?);
    let src_has_lost_and_found = src_fs.exists("/lost+found");

    let exclude_set: HashSet<&str> = exclude_targets.iter().copied().collect();
    let mut scan_stats = RepackScanStats::default();
    scan_ext4_tree(
        &src_fs,
        EXT4_ROOT_INO,
        "/",
        &exclude_set,
        block_size,
        &mut scan_stats,
    )?;

    let resolved_label = match volume_label {
        Some(label) => label.to_owned(),
        None => {
            let src_file = File::open(src_img_path)
                .with_context(|| format!("Failed opening {}", src_img_path.display()))?;
            read_volume_label(&src_file).with_context(|| {
                format!(
                    "Failed reading volume label from {}",
                    src_img_path.display()
                )
            })?
        }
    };

    let target_inodes = scan_stats
        .entry_count
        .saturating_add(extra_inodes)
        .saturating_add(REPACK_SLACK_INODES);
    // Reserve ~6.25% (at least 8 MiB) for inode tables, bitmaps, and extent trees.
    let meta_reserve = (scan_stats.data_bytes / 16).max(MIN_REPACK_META_RESERVE_BYTES);
    let raw_target_bytes = scan_stats
        .data_bytes
        .saturating_add(extra_bytes)
        .saturating_add(meta_reserve);
    let alloc_bytes = raw_target_bytes.next_multiple_of(block_size);

    let dst_parent = parent_dir_or_dot(dst_img_path);
    fs::create_dir_all(dst_parent)?;
    let temp_img = tempfile::Builder::new()
        .prefix(".qhen_repack_")
        .suffix(".img")
        .tempfile_in(dst_parent)?;
    let temp_path = temp_img.path().to_path_buf();
    temp_img.as_file().set_len(alloc_bytes)?;

    let block_size_arg = block_size.to_string();
    let inodes_arg = target_inodes.to_string();
    // Create a 256-byte-inode filesystem so inline SELinux xattrs fit without extra blocks.
    let mut mke2fs_args = vec![
        "-q",
        "-F",
        "-t",
        "ext2",
        "-b",
        &block_size_arg,
        "-I",
        "256",
        "-N",
        &inodes_arg,
        "-m",
        "0",
        "-M",
        "/",
        "-O",
        COMPACT_EXT4_FEATURES,
    ];
    if !resolved_label.is_empty() {
        mke2fs_args.push("-L");
        mke2fs_args.push(&resolved_label);
    }
    run_e2fsprogs("mke2fs", &mke2fs_args, &temp_path, None, false, None)?;

    let mut dst_fs = Ext4Fs::open(&temp_path)
        .with_context(|| format!("Failed opening {}", temp_path.display()))?;
    let root_stat = src_fs.stat_by_ino(EXT4_ROOT_INO)?;
    let (root_uid, root_gid) = src_fs.read_inode_uid_gid(EXT4_ROOT_INO)?;
    dst_fs.set_inode_attrs_by_ino(
        EXT4_ROOT_INO,
        Some(root_stat.mode & 0o7777),
        Some(root_uid),
        Some(root_gid),
    )?;
    copy_inode_xattrs(&src_fs, EXT4_ROOT_INO, &mut dst_fs, EXT4_ROOT_INO)?;
    let dst_lost_and_found_ino = dst_fs.resolve_path("/lost+found").ok();
    let mut copy_scratch = vec![0_u8; REPACK_COPY_BUF_BYTES];
    copy_ext4_dir_children(
        &src_fs,
        EXT4_ROOT_INO,
        &mut dst_fs,
        EXT4_ROOT_INO,
        "/",
        dst_lost_and_found_ino,
        &exclude_set,
        &mut copy_scratch,
    )?;
    // Drop the lost+found directory mke2fs creates automatically when the source image lacked one.
    if !src_has_lost_and_found && dst_lost_and_found_ino.is_some() {
        dst_fs.rmdir("/lost+found")?;
    }
    dst_fs.flush()?;
    drop(dst_fs);
    drop(src_fs);

    if shrink_to_minimum {
        run_e2fsprogs("e2fsck", &["-f", "-y"], &temp_path, None, true, None)?;
        run_e2fsprogs("resize2fs", &["-f", "-M"], &temp_path, None, false, None)?;
    }

    temp_img
        .persist(dst_img_path)
        .map_err(|err| err.error)
        .with_context(|| {
            format!(
                "Failed persisting repacked ext4 image to {}",
                dst_img_path.display()
            )
        })?;
    Ok(scan_stats.matched_excludes)
}

/// Repacks a raw GSI ext4 image without prune_paths into a compact layout.
pub fn prune_gsi_system_img(
    src_img_path: &Path,
    out_img_path: &Path,
    prune_paths: &[&str],
) -> Result<usize> {
    println!("[*] Pruning GSI apps into compact image...");
    let pruned_count = repack_ext4_compact(
        src_img_path,
        out_img_path,
        prune_paths,
        PATCH_HEADROOM_BYTES,
        REPACK_EXTRA_INODES,
        None,
        false,
    )?;
    println!("[+] Pruned {pruned_count} entries.");
    Ok(pruned_count)
}

/// Removes each path present inside the ext4 filesystem and returns the removed count.
pub fn remove_ext4_targets(ext4_fs: &mut Ext4Fs<File>, targets: &[&str]) -> Result<usize> {
    let mut removed_count = 0_usize;
    for &target in targets {
        if ext4_fs.exists(target) {
            ext4_fs.remove_recursive(target, false)?;
            removed_count += 1;
        }
    }
    Ok(removed_count)
}

fn ensure_parent_dirs(ext4_fs: &mut Ext4Fs<File>, ext4_path: &str) -> Result<()> {
    if let Some((parent, _)) = ext4_path.rsplit_once('/')
        && !parent.is_empty()
        && !ext4_fs.exists(parent)
    {
        ext4_fs.mkdir_all(parent, 0o755, AID_ROOT, AID_ROOT, Some(SYSTEM_FILE_CTX))?;
    }
    Ok(())
}

impl RecordingExt4 {
    fn new(inner: Ext4Fs<File>) -> Self {
        Self {
            inner,
            entries: BTreeMap::new(),
        }
    }

    fn mark_descendants_removed(&mut self, dir_path: &str) {
        let prefix = format!("{}/", dir_path.trim_end_matches('/'));
        for (path, entry) in &mut self.entries {
            if path.starts_with(&prefix) {
                *entry = None;
            }
        }
    }

    fn record_present(
        &mut self,
        ext4_path: &str,
        kind: RecordedKind,
        meta: Option<(u16, u32, u32)>,
        selinux_ctx: Option<Vec<u8>>,
    ) {
        // Clear any ancestor previously marked removed since writing underneath recreates it.
        let mut cursor = ext4_path;
        while let Some((parent, _)) = cursor.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            if matches!(self.entries.get(parent), Some(None)) {
                self.entries.remove(parent);
            }
            cursor = parent;
        }
        let masked_meta = meta.map(|(mode, uid, gid)| (mode & 0o7777, uid, gid));
        let inode = RecordedInode {
            kind,
            meta: masked_meta,
            selinux_ctx,
        };
        self.entries.insert(ext4_path.to_owned(), Some(inode));
    }

    fn record_file(
        &mut self,
        ext4_path: &str,
        content: &[u8],
        meta: (u16, u32, u32),
        selinux_ctx: Option<Vec<u8>>,
    ) {
        let kind = RecordedKind::File {
            len: content.len() as u64,
            sha256: sha256_bytes(content),
        };
        self.record_present(ext4_path, kind, Some(meta), selinux_ctx);
    }

    fn read_optional(&self, ext4_path: &str) -> Result<Option<Vec<u8>>> {
        match self.inner.read_file(ext4_path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(Ext4Error::NotFound) => Ok(None),
            Err(err) => Err(err).with_context(|| format!("Failed reading {ext4_path}")),
        }
    }

    fn read_required(&self, ext4_path: &str) -> Result<Vec<u8>> {
        self.read_optional(ext4_path)?
            .with_context(|| format!("GSI image is missing required file {ext4_path}"))
    }

    pub(crate) fn write_file_with_meta(
        &mut self,
        content: &[u8],
        ext4_path: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        selinux_ctx: &[u8],
    ) -> Result<()> {
        ensure_parent_dirs(&mut self.inner, ext4_path)?;
        self.inner
            .write_file(ext4_path, content, mode, uid, gid, Some(selinux_ctx))?;
        self.record_file(
            ext4_path,
            content,
            (mode, uid, gid),
            Some(selinux_ctx.to_vec()),
        );
        Ok(())
    }

    pub(crate) fn write_root_file_with_ctx(
        &mut self,
        content: &[u8],
        ext4_path: &str,
        selinux_ctx: &[u8],
    ) -> Result<()> {
        self.write_file_with_meta(content, ext4_path, 0o644, AID_ROOT, AID_ROOT, selinux_ctx)
    }

    fn write_root_file(&mut self, content: &[u8], ext4_path: &str) -> Result<()> {
        self.write_root_file_with_ctx(content, ext4_path, SYSTEM_FILE_CTX)
    }

    /// Records a file patched in place or kept unchanged, preserving its live inode mode and
    /// ownership. When expected_ctx is None, the live security.selinux xattr is captured as well.
    fn record_inode_file(
        &mut self,
        ext4_path: &str,
        content: &[u8],
        expected_ctx: Option<&[u8]>,
    ) -> Result<()> {
        let stat = self
            .inner
            .stat(ext4_path)
            .with_context(|| format!("Failed stating {ext4_path}"))?;
        let (uid, gid) = self
            .inner
            .read_inode_uid_gid(stat.ino)
            .with_context(|| format!("Failed reading owner for {ext4_path}"))?;
        let selinux_ctx = match expected_ctx {
            Some(ctx) => Some(ctx.to_vec()),
            None => read_selinux_xattr(&self.inner, stat.ino, ext4_path)?,
        };
        self.record_file(ext4_path, content, (stat.mode, uid, gid), selinux_ctx);
        Ok(())
    }

    fn patch_text_with_ctx(
        &mut self,
        ext4_path: &str,
        selinux_ctx: &[u8],
        patcher: impl FnOnce(&str) -> String,
    ) -> Result<Vec<u8>> {
        let raw_bytes = self.read_required(ext4_path)?;
        let original = String::from_utf8_lossy(&raw_bytes);
        let patched = patcher(&original).into_bytes();
        self.write_root_file_with_ctx(&patched, ext4_path, selinux_ctx)?;
        Ok(patched)
    }

    pub(crate) fn ensure_empty_dir(
        &mut self,
        dir_path: &str,
        mode: u16,
        uid: u32,
        gid: u32,
        selinux_ctx: &[u8],
    ) -> Result<()> {
        if self.inner.exists(dir_path) {
            self.inner.remove_recursive(dir_path, false)?;
        }
        ensure_parent_dirs(&mut self.inner, dir_path)?;
        self.inner
            .mkdir_all(dir_path, mode, uid, gid, Some(selinux_ctx))?;
        self.mark_descendants_removed(dir_path);
        let ctx = Some(selinux_ctx.to_vec());
        self.record_present(dir_path, RecordedKind::Dir, Some((mode, uid, gid)), ctx);
        Ok(())
    }

    fn replace_symlink(&mut self, ext4_path: &str, target: &str, gid: u32) -> Result<()> {
        if self.inner.exists(ext4_path) {
            self.inner.remove_recursive(ext4_path, false)?;
        }
        ensure_parent_dirs(&mut self.inner, ext4_path)?;
        self.inner
            .create_symlink(ext4_path, target, AID_ROOT, gid, Some(SYSTEM_FILE_CTX))?;
        self.mark_descendants_removed(ext4_path);
        let kind = RecordedKind::Symlink(target.to_owned());
        let ctx = Some(SYSTEM_FILE_CTX.to_vec());
        self.record_present(ext4_path, kind, Some((0o777, AID_ROOT, gid)), ctx);
        Ok(())
    }

    fn set_selinux_xattr(&mut self, ext4_path: &str, selinux_ctx: &[u8]) -> Result<()> {
        self.inner
            .set_xattr(ext4_path, "security.selinux", selinux_ctx)?;
        let ctx = Some(selinux_ctx.to_vec());
        if let Some(Some(inode)) = self.entries.get_mut(ext4_path) {
            inode.selinux_ctx = ctx;
        } else {
            self.record_present(ext4_path, RecordedKind::Any, None, ctx);
        }
        Ok(())
    }

    /// Removes each present target and records every listed target as absent so stale files from
    /// prior builds or other profiles are also verified missing on readback.
    fn remove_targets(&mut self, targets: &[&str]) -> Result<usize> {
        let removed = remove_ext4_targets(&mut self.inner, targets)?;
        for &target in targets {
            self.mark_descendants_removed(target);
            self.entries.insert(target.to_owned(), None);
        }
        Ok(removed)
    }
}

fn read_capacity_state(img_path: &Path) -> Result<(bool, u64, u32)> {
    let ext4_fs = Ext4Fs::open_read_only(img_path)
        .with_context(|| format!("Failed opening {}", img_path.display()))?;
    let has_shared = ext4_fs.has_shared_blocks();
    let free_bytes = ext4_fs
        .total_free_blocks()
        .saturating_mul(ext4_fs.block_size() as u64);
    let free_inodes = ext4_fs.free_inodes_count();
    Ok((has_shared, free_bytes, free_inodes))
}

/// Expands tightly packed GSI images and unshares read-only deduplicated ext4 blocks so subsequent
/// writes have enough free space/inodes and cannot corrupt unrelated files sharing a block.
fn prepare_ext4_capacity(img_path: &Path) -> Result<()> {
    let (needs_unshare, free_bytes, free_inodes) = read_capacity_state(img_path)?;
    if !needs_unshare && free_bytes >= PATCH_HEADROOM_BYTES && free_inodes >= MIN_FREE_INODES {
        return Ok(());
    }

    let headroom = if needs_unshare {
        UNSHARE_HEADROOM_BYTES
    } else {
        PATCH_HEADROOM_BYTES
    };
    let current_size = fs::metadata(img_path)?.len();
    let expanded_bytes = current_size
        .checked_add(headroom)
        .context("Expanded ext4 image size overflow")?;
    let size_arg = format!("{}K", expanded_bytes.div_ceil(1024));
    println!(
        "[*] Expanding ext4 image for patching to {}...",
        format_size(expanded_bytes)
    );
    run_e2fsprogs("resize2fs", &["-f"], img_path, Some(&size_arg), false, None)?;
    if needs_unshare {
        println!("[*] Unsharing shared ext4 blocks via e2fsck...");
        run_e2fsprogs(
            "e2fsck",
            &["-f", "-y", "-E", "unshare_blocks"],
            img_path,
            None,
            true,
            None,
        )?;
    }

    // Confirm unsharing succeeded and repack if a dense image still lacks free inodes.
    let (still_shared, _after_bytes, after_inodes) = read_capacity_state(img_path)?;
    if still_shared {
        bail!("ext4 image still contains shared blocks after e2fsck -E unshare_blocks");
    }
    if after_inodes < MIN_FREE_INODES {
        println!("[*] Repacking ext4 image to reserve free inodes...");
        repack_ext4_compact(
            img_path,
            img_path,
            &[],
            PATCH_HEADROOM_BYTES,
            REPACK_EXTRA_INODES,
            None,
            false,
        )?;
    }
    Ok(())
}

/// Merges the AOSP testkey certificate into /system/etc/security/otacerts.zip (keeping existing
/// certs) so subsequent testkey-signed Q-HEN OTA packages pass signature verification.
fn patch_system_testkey_otacerts(ext4_fs: &mut RecordingExt4) -> Result<()> {
    let mut already_present = false;
    let (merged, existing_len) = patch_system_otacerts_in_ext4(&mut ext4_fs.inner, |existing| {
        let (out_zip, had_cert) = merge_otacerts_zip(
            existing,
            TESTKEY_X509_PEM.as_bytes(),
            TESTKEY_OTACERT_ZIP_NAME,
            true,
        )?;
        already_present = had_cert;
        Ok(out_zip)
    })
    .with_context(|| format!("Failed patching {SYSTEM_OTACERTS_PATH}"))?;
    // patch_system_otacerts_in_ext4 patches existing files in place, keeping their inode metadata.
    ext4_fs.record_inode_file(SYSTEM_OTACERTS_PATH, &merged, None)?;
    println!(
        "[+] Patched {SYSTEM_OTACERTS_PATH} ({existing_len} -> {} B, already_present: {already_present})",
        merged.len()
    );
    Ok(())
}

fn install_optional_embedded_file(
    ext4_fs: &mut RecordingExt4,
    payload: Option<&[u8]>,
    dst_path: &str,
    name: &str,
    rebuild_hint: &str,
) -> Result<()> {
    match payload {
        Some(bytes) => {
            ext4_fs
                .write_root_file(bytes, dst_path)
                .with_context(|| format!("Failed installing {dst_path}"))?;
            println!("[+] Installed {dst_path} ({} B)", bytes.len());
        }
        None => println!("[!] Skipping {name} (not embedded; rebuild via {rebuild_hint})"),
    }
    Ok(())
}

/// Installs embedded resource overlay APKs, the privileged QHen.apk helper, and the per-platform
/// qhen.ko module (placed under /system/etc to leave the /system/lib/modules symlink intact).
/// Omitted per-platform assets are removed so re-patching cannot leave another target's copy.
fn install_embedded_assets(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    kmod_bytes: Option<&[u8]>,
) -> Result<()> {
    for &(apk_name, apk_bytes) in EMBEDDED_OVERLAY_APKS {
        let dst_path = format!("{PRODUCT_OVERLAY_DIR}/{apk_name}");
        ext4_fs.write_root_file(apk_bytes, &dst_path)?;
        println!("[+] Installed {dst_path} ({} B)", apk_bytes.len());
    }
    for &expected_name in EXPECTED_SHARED_OVERLAY_APKS {
        let present = EMBEDDED_OVERLAY_APKS
            .iter()
            .any(|&(apk_name, _)| apk_name == expected_name);
        if !present {
            println!(
                "[!] Skipping {expected_name} (not embedded; rebuild via make -C host/qhen_ota_build)"
            );
        }
    }
    let fw_overlay_path = format!("{PRODUCT_OVERLAY_DIR}/{QHEN_FW_OVERLAY_NAME}");
    let fw_overlay_label = format!("QHenFrameworksOverlay_{}.apk", profile.platform);
    if profile.embedded_fw_overlay.is_none() {
        let _ = ext4_fs.remove_targets(&[fw_overlay_path.as_str()])?;
    }
    install_optional_embedded_file(
        ext4_fs,
        profile.embedded_fw_overlay,
        &fw_overlay_path,
        &fw_overlay_label,
        "make -C host/qhen_ota_build",
    )?;
    install_optional_embedded_file(
        ext4_fs,
        EMBEDDED_QHEN_APK,
        QHEN_APK_PATH,
        "QHen.apk",
        "make -C host/qhen_ota_build",
    )?;
    if kmod_bytes.is_none() {
        let _ = ext4_fs.remove_targets(&[QHEN_KMOD_PATH])?;
    }
    let kmod_label = format!("qhen.ko ({})", profile.platform);
    install_optional_embedded_file(
        ext4_fs,
        kmod_bytes,
        QHEN_KMOD_PATH,
        &kmod_label,
        "make kmod && make host",
    )?;
    Ok(())
}

/// Registers the embedded testkey certificate with seinfo=platform in plat_mac_permissions.xml
/// when QHen.apk is embedded so com.qhen runs in the platform_app domain granted access to
/// qhen_ctrl_prop, sysfs_qhen, and proc_asound. Stock vendor APKs are already mapped to
/// seinfo=platform by /vendor/etc/selinux/vendor_mac_permissions.xml.
fn patch_plat_mac_permissions(ext4_fs: &mut RecordingExt4, register_qhen_apk: bool) -> Result<()> {
    if !register_qhen_apk {
        return Ok(());
    }
    let gsi_mac = ext4_fs.read_required(PLAT_MAC_PERMISSIONS_PATH)?;
    let cert_hex = testkey_signing_cert_hex()
        .context("Failed decoding embedded testkey signing certificate")?;
    let before_len = gsi_mac.len();
    let merged =
        merge_plat_mac_permissions_xml(&gsi_mac, None, PLATFORM_SEINFO_PACKAGES, &cert_hex)
            .with_context(|| {
                format!(
                    "Failed registering {QHEN_APP_PACKAGE} signer in {PLAT_MAC_PERMISSIONS_PATH}"
                )
            })?;
    println!(
        "[+] Registered {QHEN_APP_PACKAGE} platform signer in {PLAT_MAC_PERMISSIONS_PATH} ({before_len} -> {} B)",
        merged.len()
    );
    ext4_fs.write_root_file_with_ctx(&merged, PLAT_MAC_PERMISSIONS_PATH, MAC_PERMS_CTX)
}

/// Applies the base standalone GSI layout: prunes configured paths (including for images small
/// enough to skip prune_gsi_system_img), installs required symlinks, relabels /persist, stages
/// skip_mount.cfg and vendor-app masking, and installs qhen.sh, static XMLs, and embedded
/// assets.
fn install_boot_layout(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    prune_paths: &[&str],
    qhen_sh: &str,
    kmod_bytes: Option<&[u8]>,
) -> Result<()> {
    let removed = ext4_fs.remove_targets(prune_paths)?;
    if removed > 0 {
        println!("[+] Removed {removed} pruned GSI paths");
    }
    for &(link_path, target, gid) in REQUIRED_SYMLINKS {
        ext4_fs.replace_symlink(link_path, target, gid)?;
    }
    // Relabel /persist to rootfs so it avoids persist_file or unlabeled SELinux AVC denials.
    if !ext4_fs.inner.exists("/persist") {
        bail!("GSI image is missing required /persist entry");
    }
    ext4_fs.set_selinux_xattr("/persist", ROOTFS_CTX)?;
    // Empty vendor_app_file directory bind-mounted by qhen.rc over unused modem and QCC telemetry
    // vendor APKs without modifying /vendor.
    ext4_fs.ensure_empty_dir(
        EMPTY_VENDOR_APP_DIR,
        0o755,
        AID_ROOT,
        AID_ROOT,
        VENDOR_APP_CTX,
    )?;
    // Skip mounting /oem, /product, and /system_ext in first-stage init so empty or stock
    // partitions do not shadow the GSI symlinks. Normalize to LF so CRLF checkouts never break
    // fs_mgr's fnmatch() matching on mountpoint lines.
    let skip_mount_cfg = normalize_lf(SKIP_MOUNT_CFG);
    ext4_fs.write_root_file(skip_mount_cfg.as_bytes(), SKIP_MOUNT_CFG_PATH)?;
    // Profile-rendered helper invoked by qhen.rc for USB hub wake/sleep, sysfs tuning,
    // Bluetooth BD_ADDR initialization, and dexopt.
    ext4_fs.remove_targets(&["/system/etc/qhen_hub.sh"])?;
    ext4_fs.write_root_file(qhen_sh.as_bytes(), QHEN_SH_PATH)?;
    println!("[+] Installed {QHEN_SH_PATH}");
    for &(ext4_path, body, selinux_ctx) in STATIC_TEXT_ASSETS {
        let normalized = normalize_lf(body);
        ext4_fs.write_root_file_with_ctx(normalized.as_bytes(), ext4_path, selinux_ctx)?;
        println!("[+] Installed {ext4_path}");
    }
    install_embedded_assets(ext4_fs, profile, kmod_bytes)?;
    Ok(())
}

/// Updates plat_mac_permissions.xml for com.qhen and stages patched vendor/ODM overrides inside
/// /system so qhen.rc can bind-mount them over unmodified /vendor and /odm partitions. Removes
/// stale staged override files left by unchanged inputs or another hardware profile.
fn install_firmware_extras(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    extras: &FirmwareExtras,
    widevine: bool,
) -> Result<Vec<StagedOverride>> {
    patch_plat_mac_permissions(ext4_fs, EMBEDDED_QHEN_APK.is_some())?;

    let mut staged_overrides = Vec::new();
    let mut stage_override = |entry: StagedOverride,
                              src_path: &str,
                              raw: &[u8],
                              patched: &[u8],
                              mode: u16,
                              gid: u32,
                              selinux_ctx: &[u8]|
     -> Result<()> {
        let changed = patched != raw;
        // Skip redundant self-mounts, but keep renamed-target overrides even when byte-identical.
        if !changed && entry.target_path == src_path {
            println!(
                "[*] Skipping unchanged {} (matches stock {src_path})",
                entry.staged_path
            );
            return Ok(());
        }
        ext4_fs.write_file_with_meta(
            patched,
            entry.staged_path,
            mode,
            AID_ROOT,
            gid,
            selinux_ctx,
        )?;
        println!(
            "[+] Installed {} ({} -> {} B, changed: {changed})",
            entry.staged_path,
            raw.len(),
            patched.len(),
        );
        staged_overrides.push(entry);
        Ok(())
    };

    // Strip /wfdhdcp DRM entries and disabled profile HALs from the vendor VINTF manifest and
    // stage it for early-init bind-mounting before servicemanager caches the device manifest.
    let raw_manifest = extras
        .vendor_manifest
        .as_deref()
        .expect("validated in preflight");
    let manifest_rel = profile.vendor_vintf_manifest_rel;
    let manifest_text = std::str::from_utf8(raw_manifest)
        .with_context(|| format!("Stock vendor/{manifest_rel} is not valid UTF-8"))?;
    let dropped_hals: Vec<&str> = SHARED_DROPPED_VENDOR_VINTF_HALS
        .iter()
        .chain(profile.extra_dropped_vendor_vintf_hals.iter())
        .copied()
        .collect();
    let mut patched_manifest = patch_vendor_vintf_manifest_xml(manifest_text, &dropped_hals)
        .with_context(|| format!("Failed patching stock vendor/{manifest_rel}"))?;
    if widevine {
        patched_manifest = add_widevine_vintf_hal(&patched_manifest)?;
    }
    stage_override(
        StagedOverride {
            staged_path: PATCHED_VENDOR_VINTF_MANIFEST_PATH,
            target_path: profile.vendor_vintf_manifest_target,
            phase: MountPhase::EarlyInit,
        },
        &format!("/vendor/{manifest_rel}"),
        raw_manifest,
        patched_manifest.as_bytes(),
        0o644,
        AID_ROOT,
        VENDOR_CFG_CTX,
    )?;

    for spec in profile.vendor_overrides {
        let raw = extras
            .vendor_overrides
            .get(spec.staged_path)
            .expect("validated in preflight");
        let part_name = spec.partition.name();
        let patched_bytes = spec
            .patch
            .apply(raw, spec.src_rel_path)
            .with_context(|| format!("Failed patching stock {part_name}/{}", spec.src_rel_path))?;
        stage_override(
            StagedOverride {
                staged_path: spec.staged_path,
                target_path: spec.target_path,
                phase: spec.phase,
            },
            &format!("/{part_name}/{}", spec.src_rel_path),
            raw,
            &patched_bytes,
            spec.mode,
            spec.gid,
            spec.selinux_ctx,
        )?;
    }

    let active_paths: HashSet<&str> = staged_overrides
        .iter()
        .map(|entry| entry.staged_path)
        .collect();
    let stale_paths: Vec<&str> = all_known_staged_override_paths()
        .into_iter()
        .filter(|path| !active_paths.contains(path))
        .collect();
    let _ = ext4_fs.remove_targets(&stale_paths)?;

    Ok(staged_overrides)
}

fn validate_required_vendor_overrides(
    profile: &DeviceProfile,
    extras: &FirmwareExtras,
) -> Result<()> {
    if extras.vendor_manifest.is_none() {
        bail!(
            "Missing required stock firmware file vendor/{}",
            profile.vendor_vintf_manifest_rel
        );
    }
    for spec in profile.vendor_overrides {
        if !extras.vendor_overrides.contains_key(spec.staged_path) {
            bail!(
                "Missing required stock firmware file {}/{}",
                spec.partition.name(),
                spec.src_rel_path
            );
        }
    }
    Ok(())
}

fn validate_bluetooth_preflight(
    profile: &DeviceProfile,
    bluetooth_fw: Option<&BluetoothFirmware>,
) -> Result<()> {
    match profile.bluetooth {
        BluetoothStrategy::StockHidl { .. } => {
            if bluetooth_fw.is_some() {
                bail!(
                    "Bluetooth firmware blobs are not supported for target '{}' \
                     (uses stock vendor HIDL Bluetooth)",
                    profile.platform
                );
            }
            Ok(())
        }
        BluetoothStrategy::Custom(spec) => (spec.validate_preflight)(bluetooth_fw),
    }
}

/// Applies profile's Bluetooth HAL integration strategy (either installing the framework VINTF
/// manifest fragment for stock vendor HIDL Bluetooth or invoking the platform's custom HAL and
/// firmware installer), removing stale Bluetooth artifacts from other profiles on re-patch.
fn install_bluetooth(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    bluetooth_fw: Option<&BluetoothFirmware>,
) -> Result<()> {
    match profile.bluetooth {
        BluetoothStrategy::StockHidl {
            system_vintf_fragment,
        } => {
            let stale_bt: Vec<&str> = all_known_custom_bluetooth_paths().into_iter().collect();
            let _ = ext4_fs.remove_targets(&stale_bt)?;
            let fragment_bytes = system_vintf_fragment.as_bytes();
            ext4_fs.write_root_file(fragment_bytes, SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH)?;
            println!(
                "[+] Installed {SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH} ({} B)",
                fragment_bytes.len()
            );
            Ok(())
        }
        BluetoothStrategy::Custom(spec) => {
            let mut stale_bt: Vec<&str> = all_known_custom_bluetooth_paths()
                .into_iter()
                .filter(|path| !spec.staged_paths.contains(path))
                .collect();
            stale_bt.push(SYSTEM_BLUETOOTH_VINTF_FRAGMENT_PATH);
            let _ = ext4_fs.remove_targets(&stale_bt)?;
            let firmware = bluetooth_fw.expect("validated in preflight");
            (spec.install)(ext4_fs, firmware)
        }
    }
}

/// Reads the GSI's DualSense keylayout and installs a normalized copy (dropping
/// requires_kernel_config gates, stripping extra stick-axis modifiers, and mapping KEY_MUTE 0x71
/// for QHenMuteKeyReceiver) plus IDC configs (touchpad gesture tuning, IMU bounds, and
/// device.internal for built-in USB controllers) for each profile product ID.
fn install_dualsense_input_configs(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
) -> Result<()> {
    let gsi_kl_path = format!("{KEYLAYOUT_DIR}/{DUALSENSE_KEYLAYOUT_FILENAME}");
    let Some(raw_kl) = ext4_fs.read_optional(&gsi_kl_path)? else {
        bail!("GSI image is missing required keylayout {gsi_kl_path}");
    };
    let raw_text = std::str::from_utf8(&raw_kl)
        .with_context(|| format!("{DUALSENSE_KEYLAYOUT_FILENAME} is not valid UTF-8"))?;
    let patched_bytes = patch_dualsense_keylayout_text(raw_text)
        .with_context(|| format!("Failed patching {DUALSENSE_KEYLAYOUT_FILENAME}"))?
        .into_bytes();
    let mut product_ids = Vec::with_capacity(DUALSENSE_PRODUCT_IDS.len());
    for spec in profile.dualsense_idcs() {
        let kl_path = format!("{KEYLAYOUT_DIR}/Vendor_054c_Product_{}.kl", spec.product_id);
        let idc_path = format!("{IDC_DIR}/Vendor_054c_Product_{}.idc", spec.product_id);
        ext4_fs.write_root_file(&patched_bytes, &kl_path)?;
        let idc_text = normalize_lf(dualsense_idc_text(spec.internal));
        ext4_fs.write_root_file(idc_text.as_bytes(), &idc_path)?;
        product_ids.push(spec.product_id);
    }
    println!(
        "[+] Installed DualSense keylayout and IDC configs (products: {})",
        product_ids.join(", ")
    );
    Ok(())
}

/// Applies shared, profile, and stock-firmware build.prop overrides (keeping
/// ro.product.property_source_order restricted to /system/build.prop so odm/vendor own device
/// identity), disables init.rc's debuggable serial console trigger so SystemUI does not show the
/// serial console warning under ro.debuggable=1, and inserts any MountPhase::PreUeventd
/// bind-mounts immediately before start ueventd.
fn apply_prop_and_rc_patches(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    firmware_props: &[(String, String)],
    pre_ueventd_mounts: &[(&str, &str)],
) -> Result<()> {
    let mut common_extra_props: Vec<(String, String)> = profile
        .extra_build_props
        .iter()
        .map(|&(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    common_extra_props.extend_from_slice(firmware_props);

    let mut system_props: Vec<(String, String)> = SYSTEM_ONLY_BUILD_PROP_OVERRIDES
        .iter()
        .map(|&(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    system_props.extend_from_slice(&common_extra_props);

    for &prop_path in GSI_BUILD_PROP_PATHS {
        let overrides = if prop_path == SYSTEM_BUILD_PROP_PATH {
            system_props.as_slice()
        } else {
            common_extra_props.as_slice()
        };
        ext4_fs.patch_text_with_ctx(prop_path, SYSTEM_FILE_CTX, |orig| {
            patch_build_prop_text(orig, overrides)
        })?;
        println!("[+] Patched {prop_path}");
    }
    let init_rc_path = "/system/etc/init/hw/init.rc";
    let raw_bytes = ext4_fs.read_required(init_rc_path)?;
    let original = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("{init_rc_path} is not valid UTF-8"))?;
    let console_patched =
        patch_init_rc_text(original).with_context(|| format!("Failed patching {init_rc_path}"))?;
    let updated = patch_init_rc_pre_ueventd_mounts(&console_patched, pre_ueventd_mounts)
        .with_context(|| format!("Failed applying pre-ueventd mounts to {init_rc_path}"))?
        .into_bytes();
    ext4_fs.write_root_file(&updated, init_rc_path)?;
    println!("[+] Patched {init_rc_path}");
    Ok(())
}

/// Applies profile-declared in-place UTF-8 text patches to required GSI system files (such as
/// framework VINTF manifests), recording unchanged files as well for readback verification.
fn apply_system_text_patches(
    ext4_fs: &mut RecordingExt4,
    specs: &[SystemTextPatchSpec],
) -> Result<()> {
    for spec in specs {
        let raw_bytes = ext4_fs.read_required(spec.path)?;
        let original = std::str::from_utf8(&raw_bytes)
            .with_context(|| format!("{} is not valid UTF-8", spec.path))?;
        let updated = (spec.patch)(original)
            .with_context(|| format!("Failed patching {}", spec.path))?
            .into_bytes();
        if updated != raw_bytes {
            ext4_fs.write_root_file(&updated, spec.path)?;
            println!(
                "[+] Patched {} ({} -> {} B)",
                spec.path,
                raw_bytes.len(),
                updated.len()
            );
        } else {
            ext4_fs.record_inode_file(spec.path, &updated, Some(SYSTEM_FILE_CTX))?;
        }
    }
    Ok(())
}

/// Appends Q-HEN, per-profile, and ADB root su rules to plat_sepolicy.cil (allowing init
/// bind-mounts and qhen.ko loading, su helpers, and platform_app access to Q-HEN controls),
/// refreshes its SHA-256 digest, and updates plat_property_contexts so vendor_property_contexts
/// stays authoritative for conflicting keys while labeling qhen_ctrl_prop properties.
fn apply_selinux_patches(ext4_fs: &mut RecordingExt4, profile: &DeviceProfile) -> Result<()> {
    let patched_cil =
        ext4_fs.patch_text_with_ctx(PLAT_SEPOLICY_CIL_PATH, SEPOLICY_CTX, |orig| {
            patch_plat_sepolicy_cil(orig, profile.extra_sepolicy_cil)
        })?;
    // Refresh the digest file with sha256(plat_sepolicy.cil) (retaining stock system_file
    // labeling) so init recompiles CIL and mapping files instead of loading precompiled policy.
    let sha_line = patch_adb_sepolicy_sha256_text(&patched_cil);
    ext4_fs.write_root_file(sha_line.as_bytes(), PLAT_SEPOLICY_SHA256_PATH)?;
    println!(
        "[+] Patched {PLAT_SEPOLICY_CIL_PATH} (including ADB root su rules) and refreshed SHA-256"
    );
    ext4_fs.patch_text_with_ctx(
        PLAT_PROPERTY_CONTEXTS_PATH,
        PROPERTY_CONTEXTS_CTX,
        patch_plat_property_contexts,
    )?;
    println!("[+] Patched {PLAT_PROPERTY_CONTEXTS_PATH}");
    const PLAT_SERVICE_CONTEXTS_PATH: &str = "/system/etc/selinux/plat_service_contexts";
    if profile.platform == Platform::Bengal && ext4_fs.inner.exists(PLAT_SERVICE_CONTEXTS_PATH) {
        ext4_fs.patch_text_with_ctx(PLAT_SERVICE_CONTEXTS_PATH, SERVICE_CONTEXTS_CTX, |orig| {
            let base = match orig.find(QHEN_SERVICE_CONTEXTS_MARKER) {
                Some(idx) => orig[..idx].trim_end(),
                None => orig.trim_end(),
            };
            let qhen_services = normalize_lf(QHEN_SERVICE_CONTEXTS);
            format!("{base}\n\n{}\n", qhen_services.trim_end())
        })?;
        println!("[+] Patched {PLAT_SERVICE_CONTEXTS_PATH}");
    }
    Ok(())
}

/// Keeps a DEX-patched archive's sibling ART v015 profile aligned with refreshed entry CRC-32s so
/// odrefresh retains Google's speed-profile data instead of falling back to an empty compilation.
fn sync_sibling_art_profile(
    ext4_fs: &mut RecordingExt4,
    archive_path: &'static str,
    profile_path: &'static str,
    orig_archive: &[u8],
    patched_archive: &[u8],
) -> Result<()> {
    let Some(orig_profile) = ext4_fs.read_optional(profile_path)? else {
        return Ok(());
    };
    let archive_name = archive_path
        .rsplit('/')
        .next()
        .context("missing archive basename")?;
    let (updated_profile, rewritten) = refresh_art_profile_dex_checksums(
        archive_name,
        orig_archive,
        patched_archive,
        &orig_profile,
    )
    .with_context(|| format!("Failed refreshing ART profile {profile_path}"))?;
    if rewritten > 0 {
        ext4_fs.write_root_file(&updated_profile, profile_path)?;
        println!("[+] Refreshed {profile_path} (rewritten_dex_crcs: {rewritten})");
    } else {
        ext4_fs.record_inode_file(profile_path, &updated_profile, Some(SYSTEM_FILE_CTX))?;
    }
    Ok(())
}

/// Applies in-place DEX patches when present: services.jar (denylist PS Link USB audio so
/// com.qhen drives routing), Launcher3QuickStep.apk (hide the pinned first-page Quick Search Box
/// so row-0 icons survive reloads), and Settings.apk (disable the dead logpersist preference that
/// spins Developer Options under ro.debuggable=1). Removes stale AOT artifacts so ART executes
/// the updated bytecode, and syncs services.jar.prof when present (the Android 15 GSI ships no
/// sibling .prof for Launcher3QuickStep.apk or Settings.apk).
fn patch_services_jar_with_qmaster(orig_jar: &[u8]) -> Result<Vec<u8>> {
    let base = patch_services_jar_for_qmaster(orig_jar)?;
    patch_services_jar_bytes_raw(&base)
}

fn apply_apk_dex_patches(ext4_fs: &mut RecordingExt4, qmaster_installed: bool) -> Result<()> {
    type ArchivePatcher = fn(&[u8]) -> Result<Vec<u8>>;
    let services_patcher: ArchivePatcher = if qmaster_installed {
        patch_services_jar_with_qmaster
    } else {
        patch_services_jar
    };
    let targets: [(&str, &str, Option<&str>, ArchivePatcher); 3] = [
        (
            SERVICES_JAR_PATH,
            SERVICES_OAT_STEM,
            Some(SERVICES_PROF_PATH),
            services_patcher,
        ),
        (
            LAUNCHER3_APK_PATH,
            LAUNCHER3_OAT_STEM,
            None,
            patch_launcher3_apk,
        ),
        (
            SETTINGS_APK_PATH,
            SETTINGS_OAT_STEM,
            None,
            patch_settings_apk,
        ),
    ];

    let mut announced = false;
    for (ext4_path, oat_stem, profile_path, patcher) in targets {
        let Some(orig_bytes) = ext4_fs.read_optional(ext4_path)? else {
            continue;
        };
        if orig_bytes.is_empty() {
            continue;
        }
        if !announced {
            println!("[*] Applying GSI APK/DEX patches...");
            announced = true;
        }
        let patched =
            patcher(&orig_bytes).with_context(|| format!("Failed patching {ext4_path}"))?;
        let changed = patched != orig_bytes;
        if changed {
            ext4_fs.write_root_file(&patched, ext4_path)?;
        } else {
            ext4_fs.record_inode_file(ext4_path, &patched, Some(SYSTEM_FILE_CTX))?;
        }
        let removed_oat_paths: Vec<String> = OAT_EXTENSIONS
            .iter()
            .map(|ext| format!("{oat_stem}.{ext}"))
            .collect();
        let oat_refs: Vec<&str> = removed_oat_paths.iter().map(String::as_str).collect();
        let removed_count = ext4_fs.remove_targets(&oat_refs)?;
        println!("[+] Patched {ext4_path} (changed: {changed}, removed_oat: {removed_count})");
        if changed && let Some(profile_path) = profile_path {
            sync_sibling_art_profile(ext4_fs, ext4_path, profile_path, &orig_bytes, &patched)?;
        }
    }
    Ok(())
}

fn read_selinux_xattr<S: Ext4Storage>(
    ext4_fs: &Ext4Fs<S>,
    ino: u32,
    ext4_path: &str,
) -> Result<Option<Vec<u8>>> {
    let attrs = ext4_fs
        .read_inode_xattrs(ino)
        .with_context(|| format!("Failed reading xattrs for {ext4_path}"))?;
    Ok(attrs
        .into_iter()
        .find(|attr| format_xattr_name(attr).ok().as_deref() == Some("security.selinux"))
        .map(|attr| attr.value))
}

fn verify_inode_meta(
    ext4_fs: &Ext4Fs<ReadOnlyExt4File>,
    ext4_path: &str,
    expected_type: Option<u16>,
    expected_meta: Option<(u16, u32, u32)>,
    expected_ctx: Option<&[u8]>,
) -> Result<()> {
    let stat = ext4_fs
        .stat(ext4_path)
        .with_context(|| format!("Failed stating {ext4_path}"))?;
    if let Some(file_type) = expected_type
        && (stat.mode & EXT4_S_IFMT) != file_type
    {
        bail!(
            "Inode type mismatch on {ext4_path}: expected 0o{file_type:06o}, got 0o{:06o}",
            stat.mode & EXT4_S_IFMT,
        );
    }
    if let Some((expected_mode, expected_uid, expected_gid)) = expected_meta {
        let actual_mode = stat.mode & 0o7777;
        if actual_mode != expected_mode {
            bail!(
                "Mode mismatch on {ext4_path}: expected 0o{expected_mode:04o}, \
                 got 0o{actual_mode:04o}"
            );
        }
        let (actual_uid, actual_gid) = ext4_fs
            .read_inode_uid_gid(stat.ino)
            .with_context(|| format!("Failed reading owner for {ext4_path}"))?;
        if (actual_uid, actual_gid) != (expected_uid, expected_gid) {
            bail!(
                "Owner mismatch on {ext4_path}: expected {expected_uid}:{expected_gid}, \
                 got {actual_uid}:{actual_gid}"
            );
        }
    }
    let actual_ctx = read_selinux_xattr(ext4_fs, stat.ino, ext4_path)?;
    if actual_ctx.as_deref() != expected_ctx {
        bail!(
            "SELinux label mismatch on {ext4_path}: expected {:?}, got {:?}",
            expected_ctx.map(String::from_utf8_lossy),
            actual_ctx.as_deref().map(String::from_utf8_lossy),
        );
    }
    Ok(())
}

/// Re-reads every recorded path after e2fsck, resize2fs, and any dense-inode repack to confirm
/// contents, metadata, SELinux labels, symlinks, and removals survived finalization intact.
fn verify_boot_layout(
    ext4_fs: &Ext4Fs<ReadOnlyExt4File>,
    entries: &BTreeMap<String, Option<RecordedInode>>,
) -> Result<()> {
    for (ext4_path, entry) in entries {
        let Some(inode) = entry else {
            if ext4_fs.exists(ext4_path) {
                bail!("Removed path still present after patching: {ext4_path}");
            }
            continue;
        };
        let expected_type = match &inode.kind {
            RecordedKind::File { len, sha256 } => {
                let actual = ext4_fs
                    .read_file(ext4_path)
                    .with_context(|| format!("Failed reading {ext4_path}"))?;
                if actual.len() as u64 != *len {
                    bail!(
                        "Readback length mismatch on {ext4_path}: expected {len} B, got {} B",
                        actual.len()
                    );
                }
                if &sha256_bytes(&actual) != sha256 {
                    bail!("Readback digest mismatch on {ext4_path}");
                }
                Some(EXT4_S_IFREG)
            }
            RecordedKind::Dir => Some(EXT4_S_IFDIR),
            RecordedKind::Symlink(target) => {
                let actual_target = ext4_fs
                    .read_symlink(ext4_path)
                    .with_context(|| format!("Failed reading symlink {ext4_path}"))?;
                if actual_target != *target {
                    bail!(
                        "Symlink mismatch at {ext4_path}: got '{actual_target}', \
                         expected '{target}'"
                    );
                }
                Some(EXT4_S_IFLNK)
            }
            RecordedKind::Any => None,
        };
        verify_inode_meta(
            ext4_fs,
            ext4_path,
            expected_type,
            inode.meta,
            inode.selinux_ctx.as_deref(),
        )?;
    }
    Ok(())
}

/// Ensures the shrunk ext4 image stays within MAX_SAFE_EXT4_BYTES (leaving headroom for the AVB
/// Merkle hashtree and FEC inside the super partition), repacking with denser inodes if needed.
fn enforce_size_limit(img_path: &Path) -> Result<()> {
    let shrunk_size = fs::metadata(img_path)?.len();
    if shrunk_size <= MAX_SAFE_EXT4_BYTES {
        return Ok(());
    }
    println!(
        "[*] Compacted ext4 size ({}) exceeds {} target; repacking with denser inodes...",
        format_size(shrunk_size),
        format_size(MAX_SAFE_EXT4_BYTES),
    );
    repack_ext4_compact(
        img_path,
        img_path,
        &[],
        FINAL_REPACK_EXTRA_BYTES,
        REPACK_EXTRA_INODES,
        Some(EXT4_VOLUME_LABEL),
        true,
    )?;
    let repacked_size = fs::metadata(img_path)?.len();
    if repacked_size > MAX_SAFE_EXT4_BYTES {
        bail!(
            "Compacted GSI ext4 image ({}) still exceeds {} target",
            format_size(repacked_size),
            format_size(MAX_SAFE_EXT4_BYTES),
        );
    }
    Ok(())
}

fn finalize_and_verify_ext4(img_path: &Path, recorded_fs: RecordingExt4) -> Result<()> {
    let RecordingExt4 {
        inner: mut ext4_fs,
        entries,
    } = recorded_fs;
    // Stamp the superblock volume label to identify the image as a Q-HEN GSI.
    println!("[*] Labeling volume {EXT4_VOLUME_LABEL}, shrinking ext4, and verifying...");
    ext4_fs.set_volume_label(EXT4_VOLUME_LABEL)?;
    ext4_fs.flush()?;
    drop(ext4_fs);

    run_e2fsprogs("e2fsck", &["-f", "-y"], img_path, None, true, None)?;
    run_e2fsprogs("resize2fs", &["-f", "-M"], img_path, None, false, None)?;

    enforce_size_limit(img_path)?;

    let verify_fs = Ext4Fs::open_read_only(img_path)
        .with_context(|| format!("Failed reopening {}", img_path.display()))?;
    verify_boot_layout(&verify_fs, &entries)?;
    drop(verify_fs);
    run_e2fsprogs("e2fsck", &["-f", "-n"], img_path, None, false, None)
}

/// Validates and patches a staged raw Android 15 GSI ext4 image in place according to profile,
/// installing the standalone /product and /system_ext layout, skip_mount.cfg, rendered
/// qhen.sh and qhen.rc, VINTF/vendor-app masking, feature and sysconfig XMLs,
/// embedded overlays, QHen.apk, embedded qhen.ko, profile-selected Bluetooth integration and
/// stock vendor/ODM overrides, merged testkey otacerts.zip, build.prop/init RC/SELinux patches,
/// DualSense keylayout/IDC configs, and in-place DEX patches, then shrinks and verifies the
/// filesystem. Optional consumer apps in SLIM_GSI_PRUNE_PATHS are pruned unless full is true.
/// widevine optionally holds a user-supplied Widevine AIDL DRM service to install as L3.
pub fn compile_gsi_ext4(
    img_path: &Path,
    profile: &DeviceProfile,
    firmware_dir: &Path,
    bluetooth_fw: Option<&BluetoothFirmware>,
    full: bool,
    widevine: Option<&[u8]>,
) -> Result<()> {
    compile_gsi_ext4_with_kmod(
        img_path,
        profile,
        firmware_dir,
        bluetooth_fw,
        profile.embedded_kmod,
        full,
        widevine,
    )
}

fn is_sony_font_file(file_name: &str) -> bool {
    file_name.ends_with(".ttf")
        && (file_name.starts_with("SST")
            || file_name.starts_with("PSColorEmoji")
            || file_name.contains("SONY"))
}

fn list_ext4_regular_files<S: Ext4Storage>(fs: &Ext4Fs<S>, dir: &str) -> Vec<String> {
    let Ok(entries) = fs.read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .into_iter()
        .filter_map(|e| {
            let name = std::str::from_utf8(&e.name).ok()?.to_owned();
            if name == "." || name == ".." {
                return None;
            }
            let full = format!("{dir}/{name}");
            let is_reg = fs
                .stat(&full)
                .map(|s| (s.mode & EXT4_S_IFMT) == EXT4_S_IFREG)
                .unwrap_or(false);
            is_reg.then_some(name)
        })
        .collect();
    names.sort();
    names
}

fn copy_fw_matching_dir(
    src_fs: &Ext4Fs<ReadOnlyExt4File>,
    src_dir: &str,
    dst_fs: &mut RecordingExt4,
    dst_dir: &str,
    selinux_ctx: &[u8],
    pred: impl Fn(&str) -> bool,
) -> Result<usize> {
    let mut copied = 0usize;
    for name in list_ext4_regular_files(src_fs, src_dir) {
        if !pred(&name) {
            continue;
        }
        let bytes = src_fs
            .read_file(&format!("{src_dir}/{name}"))
            .with_context(|| format!("Failed reading {src_dir}/{name}"))?;
        dst_fs.write_root_file_with_ctx(&bytes, &format!("{dst_dir}/{name}"), selinux_ctx)?;
        copied += 1;
    }
    Ok(copied)
}

/// Installs Sony Qmaster and its companion privileged services, fonts, native libraries,
/// permissions, CDB firmware assets, and Sony platform SELinux signers from stock firmware
/// images (`system.img` and `system_ext.img`). Returns `true` when Qmaster was present and
/// installed (both Bengal and Parrot stock OTAs), or `false` on synthetic test fixtures.
fn install_qmaster_and_sony_apps(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    firmware_dir: &Path,
) -> Result<bool> {
    let sys_img_path = firmware_dir.join("system.img");
    let sext_img_path = firmware_dir.join("system_ext.img");
    if !sys_img_path.is_file() || !sext_img_path.is_file() {
        return Ok(false);
    }
    let sext_fw = Ext4Fs::open_read_only(&sext_img_path)
        .with_context(|| format!("Failed opening {}", sext_img_path.display()))?;
    let Ok(qmaster_raw) = sext_fw.read_file("/priv-app/Qmaster/Qmaster.apk") else {
        return Ok(false);
    };
    let sys_fw = Ext4Fs::open_read_only(&sys_img_path)
        .with_context(|| format!("Failed opening {}", sys_img_path.display()))?;

    let mut fonts_copied = copy_fw_matching_dir(
        &sys_fw,
        "/system/fonts",
        ext4_fs,
        "/system/fonts",
        SYSTEM_FILE_CTX,
        is_sony_font_file,
    )?;
    let prod_img_path = firmware_dir.join("product.img");
    if prod_img_path.is_file() {
        let prod_fw = Ext4Fs::open_read_only(&prod_img_path)
            .with_context(|| format!("Failed opening {}", prod_img_path.display()))?;
        fonts_copied += copy_fw_matching_dir(
            &prod_fw,
            "/fonts",
            ext4_fs,
            "/system/fonts",
            SYSTEM_FILE_CTX,
            is_sony_font_file,
        )?;
    }
    if fonts_copied > 0 && ext4_fs.inner.exists("/system/etc/fonts.xml") {
        let orig_fonts = ext4_fs.read_required("/system/etc/fonts.xml")?;
        let patched_fonts = patch_fonts_xml_text(&String::from_utf8_lossy(&orig_fonts))?;
        ext4_fs.write_root_file_with_ctx(
            patched_fonts.as_bytes(),
            "/system/etc/fonts.xml",
            SYSTEM_FILE_CTX,
        )?;
    }

    let libs_copied = copy_fw_matching_dir(
        &sys_fw,
        "/system/lib64",
        ext4_fs,
        "/system/lib64",
        SYSTEM_LIB_CTX,
        |file_name| {
            file_name == "libSecSrvWrapper.so"
                || file_name == "libcdbwrapperjni.so"
                || file_name.starts_with("vendor.sie.hardware.")
        },
    )?;
    if libs_copied > 0 && ext4_fs.inner.exists("/system/etc/public.libraries.txt") {
        ext4_fs.patch_text_with_ctx(
            "/system/etc/public.libraries.txt",
            SYSTEM_FILE_CTX,
            |orig| {
                if orig.contains("libSecSrvWrapper.so") {
                    orig.to_owned()
                } else {
                    format!(
                        "{}\nlibSecSrvWrapper.so nopreload\n",
                        orig.trim_end_matches('\n')
                    )
                }
            },
        )?;
    }

    let cdb_copied = copy_fw_matching_dir(
        &sext_fw,
        "/priv-app/ota_package/cdb",
        ext4_fs,
        "/system/system_ext/priv-app/ota_package/cdb",
        SYSTEM_FILE_CTX,
        |_| true,
    )?;

    for subdir in ["permissions", "default-permissions", "sysconfig"] {
        let src_dir = format!("/etc/{subdir}");
        for xml_name in list_ext4_regular_files(&sext_fw, &src_dir) {
            if !xml_name.ends_with(".xml")
                || (!xml_name.contains("sie") && !xml_name.contains("qlite"))
            {
                continue;
            }
            let Ok(raw_xml) = sext_fw.read_file(&format!("{src_dir}/{xml_name}")) else {
                continue;
            };
            let dst_path = format!("/system/system_ext/etc/{subdir}/{xml_name}");
            let out_bytes = if subdir == "default-permissions" && xml_name.contains("qlite") {
                let text = String::from_utf8_lossy(&raw_xml);
                patch_default_permissions_qlite_xml(&text)?.into_bytes()
            } else {
                raw_xml
            };
            ext4_fs.write_root_file(&out_bytes, &dst_path)?;
        }
    }

    let patched_qmaster =
        patch_qmaster_apk_bytes(qmaster_raw, profile.extra_qmaster_stripped_components)
            .context("Failed patching Qmaster.apk")?;
    ext4_fs.write_root_file(
        &patched_qmaster,
        "/system/system_ext/priv-app/Qmaster/Qmaster.apk",
    )?;

    if let Ok(systemui_raw) = sext_fw.read_file("/priv-app/System-UI/System-UI.apk") {
        let patched_systemui =
            patch_systemui_apk_bytes(systemui_raw).context("Failed patching System-UI.apk")?;
        ext4_fs.write_root_file(
            &patched_systemui,
            "/system/system_ext/priv-app/System-UI/System-UI.apk",
        )?;
    }

    if let Ok(bytes) = sext_fw.read_file("/priv-app/Updater/Updater.apk") {
        ext4_fs.write_root_file(&bytes, "/system/system_ext/priv-app/Updater/Updater.apk")?;
    }
    if let Ok(auth_raw) = sext_fw.read_file("/priv-app/AuthServiceHost/AuthServiceHost.apk") {
        let patched_auth = patch_authservicehost_apk_bytes(auth_raw)
            .context("Failed patching AuthServiceHost.apk")?;
        ext4_fs.write_root_file(
            &patched_auth,
            "/system/system_ext/priv-app/AuthServiceHost/AuthServiceHost.apk",
        )?;
    }

    let signer = QHenSigner::embedded_testkey()?;
    for (apk_name, is_audio) in [
        ("AudioServiceHost", true),
        ("PushNotificationServiceHost", false),
    ] {
        let src_path = format!("/priv-app/{apk_name}/{apk_name}.apk");
        if let Ok(raw_apk) = sext_fw.read_file(&src_path) {
            let patched = patch_and_resign_sony_priv_apk(&raw_apk, is_audio, &signer)
                .with_context(|| format!("Failed patching & resigning {apk_name}.apk"))?;
            ext4_fs.write_root_file(&patched, &format!("/system/system_ext{src_path}"))?;
        }
    }

    // Merge Sony's platform signer(s) from stock plat_mac_permissions.xml and grant
    // seinfo=platform to com.qhen + resigned AudioServiceHost/PushNotificationServiceHost.
    let gsi_mac = ext4_fs.read_required(PLAT_MAC_PERMISSIONS_PATH)?;
    let stock_mac = sys_fw.read_file(PLAT_MAC_PERMISSIONS_PATH).ok();
    let merged_mac = merge_plat_mac_permissions_xml(
        &gsi_mac,
        stock_mac.as_deref(),
        PLATFORM_SEINFO_PACKAGES,
        &signer.cert_hex(),
    )?;
    ext4_fs.write_root_file_with_ctx(&merged_mac, PLAT_MAC_PERMISSIONS_PATH, MAC_PERMS_CTX)?;

    println!(
        "[+] Installed Qmaster + Sony priv-apps (fonts: {fonts_copied}, libs: {libs_copied}, cdb: {cdb_copied})"
    );
    Ok(true)
}

fn apply_qmaster_audio_elf_patches(
    ext4_fs: &mut RecordingExt4,
    profile: &DeviceProfile,
    firmware_dir: &Path,
    staged_overrides: &mut Vec<StagedOverride>,
) -> Result<()> {
    type BytesPatcher = fn(&[u8]) -> Result<Vec<u8>>;
    let gsi_elf_patches: [(&str, u16, u32, &[u8], BytesPatcher); 5] = [
        (
            "/system/lib64/libwilhelm.so",
            0o644,
            AID_ROOT,
            SYSTEM_LIB_CTX,
            patch_gsi_libwilhelm_so,
        ),
        (
            "/system/lib64/libaudiopolicyenginedefault.so",
            0o644,
            AID_ROOT,
            SYSTEM_LIB_CTX,
            patch_gsi_libaudiopolicyenginedefault_so,
        ),
        (
            "/system/lib64/libaudiopolicymanagerdefault.so",
            0o644,
            AID_ROOT,
            SYSTEM_LIB_CTX,
            patch_gsi_libaudiopolicymanagerdefault_so,
        ),
        (
            "/system/lib64/libaudiopolicycomponents.so",
            0o644,
            AID_ROOT,
            SYSTEM_LIB_CTX,
            patch_gsi_libaudiopolicycomponents_so,
        ),
        (
            "/system/bin/audioserver",
            0o755,
            AID_SHELL,
            b"u:object_r:audioserver_exec:s0\0",
            patch_gsi_audioserver,
        ),
    ];

    let mut patched_count = 0usize;
    for (ext4_path, perm, gid, ctx, patcher) in gsi_elf_patches {
        let Ok(orig_bytes) = ext4_fs.inner.read_file(ext4_path) else {
            continue;
        };
        let patched = patcher(&orig_bytes)
            .with_context(|| format!("Failed patching GSI audio ELF {ext4_path}"))?;
        ext4_fs.write_file_with_meta(&patched, ext4_path, perm, AID_ROOT, gid, ctx)?;
        patched_count += 1;
    }

    if profile.platform == Platform::Bengal {
        let vendor_img = firmware_dir.join("vendor.img");
        if vendor_img.is_file() {
            let vend_fw = Ext4Fs::open_read_only(&vendor_img)
                .with_context(|| format!("Failed opening {}", vendor_img.display()))?;
            if let Ok(usb_hal_raw) = vend_fw.read_file("/lib64/hw/audio.usb.default.so") {
                let usb_hal_patched = patch_vendor_audio_usb_default_so(&usb_hal_raw)
                    .context("Failed patching /vendor/lib64/hw/audio.usb.default.so")?;
                const STAGED_USB_HAL: &str = "/system/lib64/qhen_audio.usb.default.so";
                const TARGET_USB_HAL: &str = "/vendor/lib64/hw/audio.usb.default.so";
                ext4_fs.write_root_file_with_ctx(
                    &usb_hal_patched,
                    STAGED_USB_HAL,
                    b"u:object_r:vendor_hal_file:s0\0",
                )?;
                staged_overrides.push(StagedOverride {
                    staged_path: STAGED_USB_HAL,
                    target_path: TARGET_USB_HAL,
                    phase: MountPhase::PostFs,
                });
                patched_count += 1;
            }
        }
    }

    println!("[+] Applied {patched_count} Qmaster audio/haptics ELF patch(es)");
    Ok(())
}

fn install_psw_firmware(
    ext4_fs: &mut RecordingExt4,
    psw_firmware: Option<&PswFirmwareBundle>,
) -> Result<()> {
    let Some(bundle) = psw_firmware else {
        let _ = ext4_fs.remove_targets(&[STAGED_PSW_FIRMWARE_DIR])?;
        return Ok(());
    };
    ext4_fs.write_root_file(&bundle.firmware_info_json, STAGED_PSW_FIRMWARE_INFO_PATH)?;
    ext4_fs.write_root_file(&bundle.adapter_bin, STAGED_PSW_ADAPTER_BIN_PATH)?;
    ext4_fs.write_root_file(&bundle.adapter_auth_der, STAGED_PSW_ADAPTER_AUTH_PATH)?;
    println!(
        "[+] Installed {STAGED_PSW_FIRMWARE_DIR} (fw: {} B, auth: {} B)",
        bundle.adapter_bin.len(),
        bundle.adapter_auth_der.len(),
    );
    Ok(())
}

/// Rejects anything that is not a 64-bit ARM ELF linked against the AIDL NDK binder library, since
/// older HIDL Widevine services cannot register the declared AIDL instance.
pub fn validate_widevine_service(bytes: &[u8]) -> Result<()> {
    const ELF64_LE: &[u8] = b"\x7fELF\x02\x01";
    const EM_AARCH64: [u8; 2] = [0xb7, 0x00];
    if !bytes.starts_with(ELF64_LE) || bytes.get(18..20) != Some(EM_AARCH64.as_slice()) {
        bail!("--widevine must be a 64-bit ARM (AArch64) ELF executable");
    }
    let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
    if !contains(b"libbinder_ndk.so") || !contains(b"IDrmFactory") {
        bail!("--widevine is not an AIDL android.hardware.drm service");
    }
    Ok(())
}

/// Ensures the stock vendor files that qhen_widevine.rc bind-mounts over exist.
fn validate_widevine_preflight(fw_source: &FirmwareSource, widevine: Option<&[u8]>) -> Result<()> {
    let Some(bytes) = widevine else {
        return Ok(());
    };
    validate_widevine_service(bytes)?;
    for rel_path in WIDEVINE_MOUNT_TARGETS {
        if fw_source.read_file(FwPartition::Vendor, rel_path).is_none() {
            bail!("--widevine requires stock /vendor/{rel_path}, which this firmware lacks");
        }
    }
    Ok(())
}

/// Installs the optional user-supplied Widevine L3 service, or removes it when re-patching
/// without one.
fn install_widevine(ext4_fs: &mut RecordingExt4, widevine: Option<&[u8]>) -> Result<()> {
    let Some(bytes) = widevine else {
        let _ = ext4_fs.remove_targets(&[
            QHEN_WIDEVINE_SERVICE_PATH,
            QHEN_WIDEVINE_NO_L1_PATH,
            QHEN_WIDEVINE_RC_PATH,
        ])?;
        return Ok(());
    };
    ext4_fs.write_file_with_meta(
        bytes,
        QHEN_WIDEVINE_SERVICE_PATH,
        0o755,
        AID_ROOT,
        AID_SHELL,
        WIDEVINE_EXEC_CTX,
    )?;
    ext4_fs.write_root_file_with_ctx(b"", QHEN_WIDEVINE_NO_L1_PATH, VENDOR_FILE_CTX)?;
    ext4_fs.write_root_file(
        normalize_lf(QHEN_WIDEVINE_RC).as_bytes(),
        QHEN_WIDEVINE_RC_PATH,
    )?;
    println!("[+] Installed Widevine L3 service ({} B)", bytes.len());
    Ok(())
}

fn install_stock_sectrace_libs(
    ext4_fs: &mut RecordingExt4,
    fw_source: &FirmwareSource,
) -> Result<()> {
    let mut installed = 0usize;
    for rel_path in STOCK_SECTRACE_SYSTEM_LIBS {
        let dest = format!("/system/{rel_path}");
        if let Some(bytes) = fw_source.read_file(FwPartition::System, rel_path) {
            ext4_fs.write_root_file_with_ctx(&bytes, &dest, SYSTEM_LIB_CTX)?;
            installed += 1;
        }
    }
    if installed > 0 {
        println!("[+] Installed {installed} stock sectrace library(ies) into /system/lib64");
    }
    Ok(())
}

#[doc(hidden)]
pub fn compile_gsi_ext4_with_kmod(
    img_path: &Path,
    profile: &DeviceProfile,
    firmware_dir: &Path,
    bluetooth_fw: Option<&BluetoothFirmware>,
    kmod_bytes: Option<&[u8]>,
    full: bool,
    widevine: Option<&[u8]>,
) -> Result<()> {
    validate_bluetooth_preflight(profile, bluetooth_fw)?;
    let (gsi_release, gsi_display) = verify_gsi_android_release(img_path)?;
    let (_fw_release, fw_display) = verify_stock_firmware_android_release(firmware_dir)?;
    println!(
        "[+] Verified Android {gsi_release} release (stock: {fw_display}, gsi: {gsi_display})"
    );
    let firmware_props = parse_firmware_build_props(firmware_dir, profile.ab_ota_partitions)?;
    let firmware_extras = load_firmware_extras(firmware_dir, profile);
    let fw_source = FirmwareSource::new(firmware_dir);
    let psw_firmware = fw_source.load_psw_firmware()?;
    validate_widevine_preflight(&fw_source, widevine)?;

    validate_required_vendor_overrides(profile, &firmware_extras)?;

    let prune_paths = gsi_prune_paths(full);
    let qhen_sh = render_qhen_sh(profile);

    prepare_ext4_capacity(img_path)?;
    let raw_fs =
        Ext4Fs::open(img_path).with_context(|| format!("Failed opening {}", img_path.display()))?;
    let mut ext4_fs = RecordingExt4::new(raw_fs);

    install_boot_layout(&mut ext4_fs, profile, &prune_paths, &qhen_sh, kmod_bytes)?;
    let mut staged_overrides =
        install_firmware_extras(&mut ext4_fs, profile, &firmware_extras, widevine.is_some())?;
    install_widevine(&mut ext4_fs, widevine)?;
    install_psw_firmware(&mut ext4_fs, psw_firmware.as_ref())?;
    install_stock_sectrace_libs(&mut ext4_fs, &fw_source)?;
    let qmaster_installed = install_qmaster_and_sony_apps(&mut ext4_fs, profile, firmware_dir)?;
    if qmaster_installed {
        apply_qmaster_audio_elf_patches(
            &mut ext4_fs,
            profile,
            firmware_dir,
            &mut staged_overrides,
        )?;
    }
    install_bluetooth(&mut ext4_fs, profile, bluetooth_fw)?;
    install_dualsense_input_configs(&mut ext4_fs, profile)?;
    // Render qhen.rc after staging overrides so its bind-mounts, disabled-service stops, qhen.ko
    // load, persistent-property replays, and qhen.sh triggers match the staged artifacts.
    let qhen_rc = render_qhen_rc(profile, &staged_overrides, kmod_bytes.is_some());
    let pre_ueventd_mounts: Vec<(&str, &str)> = staged_overrides
        .iter()
        .filter(|entry| entry.phase == MountPhase::PreUeventd)
        .map(|entry| (entry.staged_path, entry.target_path))
        .collect();
    drop(staged_overrides);
    ext4_fs.write_root_file(qhen_rc.as_bytes(), INIT_QHEN_RC_PATH)?;
    patch_system_testkey_otacerts(&mut ext4_fs)?;
    apply_prop_and_rc_patches(&mut ext4_fs, profile, &firmware_props, &pre_ueventd_mounts)?;
    apply_system_text_patches(&mut ext4_fs, profile.system_text_patches)?;
    apply_selinux_patches(&mut ext4_fs, profile)?;
    apply_apk_dex_patches(&mut ext4_fs, qmaster_installed)?;

    finalize_and_verify_ext4(img_path, ext4_fs)
}
