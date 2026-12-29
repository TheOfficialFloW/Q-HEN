//! Storage discovery and direct in-memory recovery ramdisk handoff.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use qhen_bootimg::{
    CPIO_TYPE_DIR, CPIO_TYPE_LNK, CPIO_TYPE_MASK, CPIO_TYPE_REG, CpioEntry,
    MAX_RAMDISK_UNCOMPRESSED_BYTES, find_cpio_entry, find_cpio_entry_mut, is_regular_executable,
    lz4_legacy_decompress, parse_cpio_newc, verify_boot_hdr_v4,
};
use qhen_gpt::{GptVerifyMode, LoadedGpt};
use qhen_patch::{
    RECOVERY_INIT_CPIO_PATH, RECOVERY_INIT_QCOM_RC_CPIO_PATH, RECOVERY_INIT_RC_CPIO_PATH,
    RECOVERY_PROP_DEFAULT_CPIO_PATH, RecoveryUsbMode, patch_recovery_init_aa_bytes,
    patch_recovery_init_force_normal_boot, patch_recovery_init_qcom_rc_bytes,
    patch_recovery_init_rc_show_text_bytes, patch_recovery_init_selinux_bytes,
    patch_recovery_prop_default_bytes,
};
use qhen_sys::{BootSlot, PAGE_SIZE_4K, Platform, pread_full, round_up_u64};

use crate::early_sys::ensure_dev_node;
use crate::keys::extract_boot_param;
use crate::platform::InitProfile;

const RECOVERY_MAX_BYTES: u64 = 256 * 1024 * 1024;

// Files present only in Android 15 init_boot ramdisk that should not linger in recovery rootfs.
const INIT_BOOT_ONLY_FILES: &[&str] = &[
    "init.stock",
    "system/bin/snapuserd",
    "system/bin/snapuserd_ramdisk",
    "system/etc/init/snapuserd.rc",
    "system/etc/ramdisk/build.prop",
];
const INIT_BOOT_ONLY_EMPTY_DIRS: &[&str] = &["system/etc/ramdisk"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryDiskTarget {
    pub slot: BootSlot,
    pub recovery_disk: PathBuf,
    pub recovery_offset: u64,
    pub recovery_bytes: u64,
}

struct DirAttr {
    path: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
}

struct UmaskGuard(libc::mode_t);

impl UmaskGuard {
    fn clear() -> Self {
        Self(unsafe { libc::umask(0) })
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.0);
        }
    }
}

/// Returns sorted (sysfs_dev, dev_path) pairs for candidate whole-disk storage devices under
/// sys_block without creating device nodes, delegating to the platform's InitProfile discovery hook.
pub fn discover_storage_candidates_in(
    platform: Platform,
    sys_block: &Path,
    dev_dir: &Path,
    boot_devices: Option<&str>,
) -> Vec<(PathBuf, PathBuf)> {
    (InitProfile::for_platform(platform).discover_storage)(sys_block, dev_dir, boot_devices)
}

/// Discovers whole-disk storage entries for platform under sys_block, creates missing block nodes
/// under dev_dir from sysfs dev attributes, and returns sorted device paths. Callers must only
/// invoke this against /dev after /dev tmpfs is mounted.
pub fn discover_storage_disks_in(
    platform: Platform,
    sys_block: &Path,
    dev_dir: &Path,
    boot_devices: Option<&str>,
) -> Vec<PathBuf> {
    let candidates = discover_storage_candidates_in(platform, sys_block, dev_dir, boot_devices);

    let mut disks = Vec::new();
    for (sys_dev_path, dev_path) in candidates {
        let (Some(sys_dev_str), Some(dev_str)) = (sys_dev_path.to_str(), dev_path.to_str()) else {
            continue;
        };
        if ensure_dev_node(sys_dev_str, dev_str, 0o660, true).is_ok() {
            disks.push(dev_path);
        }
    }
    disks
}

fn discover_live_storage_disks(platform: Platform) -> Vec<PathBuf> {
    let boot_devices = extract_boot_param("androidboot.boot_devices")
        .or_else(|| extract_boot_param("androidboot.bootdevice"));
    discover_storage_disks_in(
        platform,
        Path::new("/sys/block"),
        Path::new("/dev"),
        boot_devices.as_deref(),
    )
}

fn resolve_boot_slot(
    loaded: &[(PathBuf, LoadedGpt)],
    slot_override: Option<BootSlot>,
) -> Option<BootSlot> {
    if let Some(slot) = slot_override {
        return Some(slot);
    }
    if let Some(suffix) = extract_boot_param("androidboot.slot_suffix")
        && let Ok(slot) = suffix.parse::<BootSlot>()
    {
        return Some(slot);
    }
    loaded
        .iter()
        .find(|(_, gpt)| {
            gpt.find_entry_by_name("boot_a").is_some() && gpt.find_entry_by_name("boot_b").is_some()
        })
        .and_then(|(_, gpt)| gpt.detect_active_slot())
}

/// Scans candidate storage disk paths and locates the active recovery partition disk and byte
/// range without assuming fixed device-name assignments.
pub fn find_recovery_disk(
    disks: &[PathBuf],
    slot_override: Option<BootSlot>,
) -> Result<RecoveryDiskTarget, String> {
    let mut loaded = Vec::new();
    for disk_path in disks {
        if let Ok(gpt) = LoadedGpt::load_with_mode(disk_path, GptVerifyMode::Recoverable) {
            loaded.push((disk_path.clone(), gpt));
        }
    }
    let slot = resolve_boot_slot(&loaded, slot_override)
        .ok_or_else(|| "unable to resolve active boot slot from boot params or GPT".to_owned())?;
    let recovery_name = slot.partition_name("recovery");
    let (recovery_disk, rec_idx, gpt) = loaded
        .iter()
        .find_map(|(path, gpt)| {
            gpt.find_entry_by_name(&recovery_name)
                .map(|idx| (path.clone(), idx, gpt))
        })
        .ok_or_else(|| format!("partition {recovery_name} not found on any storage disk"))?;
    let (recovery_offset, recovery_bytes) = gpt
        .entry_byte_range(rec_idx)
        .ok_or_else(|| format!("invalid GPT range for {recovery_name}"))?;
    Ok(RecoveryDiskTarget {
        slot,
        recovery_disk,
        recovery_offset,
        recovery_bytes,
    })
}

/// Discovers live storage disks under /sys/block and returns the resolved active recovery target
/// once a readable GPT exposes it, so callers can read the partition without reloading GPTs.
pub fn find_live_recovery_disk(platform: Platform) -> Option<RecoveryDiskTarget> {
    let disks = discover_live_storage_disks(platform);
    find_recovery_disk(&disks, None).ok()
}

fn normalize_cpio_rel_path(raw: &str) -> Result<Option<&str>, String> {
    if raw.contains('\0') {
        return Err("CPIO entry name contains NUL byte".to_owned());
    }
    let mut trimmed = raw;
    while let Some(rest) = trimmed
        .strip_prefix("./")
        .or_else(|| trimmed.strip_prefix('/'))
    {
        trimmed = rest;
    }
    let trimmed = trimmed.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Ok(None);
    }
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(format!("unsafe CPIO entry path: {raw}"));
        }
    }
    Ok(Some(trimmed))
}

fn is_live_mountpoint_dir(rel: &str) -> bool {
    matches!(rel, "dev" | "sys" | "proc")
}

fn is_under_live_mountpoint(rel: &str) -> bool {
    rel.starts_with("dev/") || rel.starts_with("sys/") || rel.starts_with("proc/")
}

fn lchown_if_root(path: &Path, uid: u32, gid: u32) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| format!("invalid path encoding: {}", path.display()))?;
    if unsafe { libc::lchown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(format!("lchown {} failed: {err}", path.display()));
    }
    Ok(())
}

fn chmod_path(path: &Path, mode: u32) -> Result<(), String> {
    let mut perms = fs::symlink_metadata(path)
        .map_err(|err| format!("stat {} failed: {err}", path.display()))?
        .permissions();
    perms.set_mode(mode & 0o7777);
    fs::set_permissions(path, perms)
        .map_err(|err| format!("chmod {} failed: {err}", path.display()))
}

fn remove_existing_any(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => fs::remove_dir_all(path)
            .map_err(|err| format!("remove dir {} failed: {err}", path.display())),
        Ok(_) => {
            fs::remove_file(path).map_err(|err| format!("unlink {} failed: {err}", path.display()))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("lstat {} failed: {err}", path.display())),
    }
}

fn is_executable_reg(entry: &CpioEntry) -> bool {
    is_regular_executable(entry) && !entry.data.is_empty()
}

fn collect_hardlink_data(entries: &[CpioEntry]) -> BTreeMap<u32, &[u8]> {
    entries
        .iter()
        .filter(|entry| {
            (entry.mode & CPIO_TYPE_MASK) == CPIO_TYPE_REG
                && entry.nlink > 1
                && entry.ino != 0
                && !entry.data.is_empty()
        })
        .map(|entry| (entry.ino, entry.data.as_slice()))
        .collect()
}

fn validate_recovery_cpio(entries: &[CpioEntry]) -> Result<(), String> {
    let hardlinks = collect_hardlink_data(entries);
    for entry in entries {
        let Some(rel) = normalize_cpio_rel_path(&entry.name)? else {
            continue;
        };
        let file_type = entry.mode & CPIO_TYPE_MASK;
        if file_type != CPIO_TYPE_DIR && file_type != CPIO_TYPE_REG && file_type != CPIO_TYPE_LNK {
            return Err(format!(
                "unsupported CPIO entry type {file_type:#o} for {rel}"
            ));
        }
        if is_under_live_mountpoint(rel) {
            return Err(format!("recovery CPIO populates mounted path {rel}"));
        }
        if is_live_mountpoint_dir(rel) && file_type != CPIO_TYPE_DIR {
            return Err(format!("recovery CPIO entry {rel} is not a directory"));
        }
        if file_type == CPIO_TYPE_LNK && (entry.data.is_empty() || entry.data.contains(&0)) {
            return Err(format!("invalid symlink target for {rel}"));
        }
        if file_type == CPIO_TYPE_REG
            && entry.nlink > 1
            && entry.ino != 0
            && entry.data.is_empty()
            && !hardlinks.contains_key(&entry.ino)
        {
            return Err(format!(
                "unresolved CPIO hardlink payload for {}",
                entry.name
            ));
        }
    }

    let init_entry =
        find_cpio_entry(entries, "init").ok_or_else(|| "recovery CPIO missing /init".to_owned())?;
    let init_type = init_entry.mode & CPIO_TYPE_MASK;
    match init_type {
        CPIO_TYPE_REG if is_executable_reg(init_entry) => {}
        CPIO_TYPE_REG => return Err("recovery /init is not a non-empty executable".to_owned()),
        CPIO_TYPE_LNK => {
            let link = std::str::from_utf8(&init_entry.data)
                .map_err(|_| "recovery /init symlink target is not UTF-8".to_owned())?;
            let target_rel = normalize_cpio_rel_path(link)?
                .ok_or_else(|| "recovery /init symlink has empty target".to_owned())?;
            let target_entry = find_cpio_entry(entries, target_rel)
                .ok_or_else(|| format!("recovery /init target {target_rel} missing in CPIO"))?;
            if !is_executable_reg(target_entry) {
                return Err(format!(
                    "recovery /init target {target_rel} is not executable"
                ));
            }
        }
        _ => return Err(format!("recovery /init has invalid type {init_type:#o}")),
    }

    let recovery_entry = find_cpio_entry(entries, "system/bin/recovery")
        .ok_or_else(|| "recovery CPIO missing /system/bin/recovery".to_owned())?;
    if !is_executable_reg(recovery_entry) {
        return Err("recovery /system/bin/recovery is not a non-empty executable".to_owned());
    }
    Ok(())
}

fn read_recovery_lz4_ramdisk(target: &RecoveryDiskTarget) -> Result<Vec<u8>, String> {
    let rec_name = target.slot.partition_name("recovery");
    let rec_off = target.recovery_offset;
    let rec_bytes = target.recovery_bytes;
    let disk_path = &target.recovery_disk;
    if !(PAGE_SIZE_4K..=RECOVERY_MAX_BYTES).contains(&rec_bytes) {
        return Err(format!("unexpected size {rec_bytes} for {rec_name}"));
    }

    let mut hdr = [0_u8; PAGE_SIZE_4K as usize];
    let file = File::open(disk_path)
        .map_err(|err| format!("failed opening {}: {err}", disk_path.display()))?;
    pread_full(&file, &mut hdr, rec_off)
        .map_err(|err| format!("failed reading {rec_name} header (errno {err})"))?;
    let (ramdisk_sz, hdr_sz) =
        verify_boot_hdr_v4(&hdr, &rec_name).map_err(|err| err.to_string())?;
    let ramdisk_rel = round_up_u64(u64::from(hdr_sz), PAGE_SIZE_4K).max(PAGE_SIZE_4K);
    let ramdisk_end = ramdisk_rel
        .checked_add(u64::from(ramdisk_sz))
        .ok_or_else(|| format!("{rec_name} ramdisk offset overflow"))?;
    if ramdisk_end > rec_bytes {
        return Err(format!(
            "{rec_name} ramdisk ({ramdisk_end} B) exceeds partition ({rec_bytes} B)"
        ));
    }
    if ramdisk_sz as usize > MAX_RAMDISK_UNCOMPRESSED_BYTES {
        return Err(format!(
            "{rec_name} compressed ramdisk ({ramdisk_sz} B) exceeds limit"
        ));
    }
    let read_off = rec_off
        .checked_add(ramdisk_rel)
        .ok_or_else(|| format!("{rec_name} physical offset overflow"))?;
    let mut lz4_buf = vec![0_u8; ramdisk_sz as usize];
    pread_full(&file, &mut lz4_buf, read_off)
        .map_err(|err| format!("failed reading {rec_name} ramdisk (errno {err})"))?;
    Ok(lz4_buf)
}

/// Loads, validates, and idempotently patches target's recovery ramdisk in memory prior to
/// overlaying rootfs (works for both stock and pre-patched recovery partitions). Reuses the
/// resolved GPT byte range in target without reloading the GPT.
pub fn load_recovery_cpio_entries(
    target: &RecoveryDiskTarget,
    usb_mode: RecoveryUsbMode,
) -> Result<Vec<CpioEntry>, String> {
    let lz4_buf = read_recovery_lz4_ramdisk(target)?;
    let cpio_raw = lz4_legacy_decompress(&lz4_buf, MAX_RAMDISK_UNCOMPRESSED_BYTES)
        .map_err(|err| err.to_string())?;
    drop(lz4_buf);
    let mut entries = parse_cpio_newc(&cpio_raw).map_err(|err| err.to_string())?;
    drop(cpio_raw);

    validate_recovery_cpio(&entries)?;
    let init_entry = find_cpio_entry_mut(&mut entries, RECOVERY_INIT_CPIO_PATH)
        .ok_or_else(|| format!("recovery CPIO missing /{RECOVERY_INIT_CPIO_PATH}"))?;
    patch_recovery_init_force_normal_boot(&mut init_entry.data).map_err(|err| err.to_string())?;
    patch_recovery_init_aa_bytes(&mut init_entry.data).map_err(|err| err.to_string())?;
    patch_recovery_init_selinux_bytes(&mut init_entry.data).map_err(|err| err.to_string())?;
    let prop_entry = find_cpio_entry_mut(&mut entries, RECOVERY_PROP_DEFAULT_CPIO_PATH)
        .ok_or_else(|| format!("recovery CPIO missing /{RECOVERY_PROP_DEFAULT_CPIO_PATH}"))?;
    patch_recovery_prop_default_bytes(&mut prop_entry.data).map_err(|err| err.to_string())?;
    let rc_entry = find_cpio_entry_mut(&mut entries, RECOVERY_INIT_QCOM_RC_CPIO_PATH)
        .ok_or_else(|| format!("recovery CPIO missing /{RECOVERY_INIT_QCOM_RC_CPIO_PATH}"))?;
    patch_recovery_init_qcom_rc_bytes(&mut rc_entry.data, usb_mode)
        .map_err(|err| err.to_string())?;
    // Pass --show_text purely in memory via init.rc instead of writing boot-recovery to misc.
    // Leaving misc untouched preserves ABL trial-boot retry decrements and avoids stale BCB loops
    // across unexpected power loss.
    let init_rc_entry = find_cpio_entry_mut(&mut entries, RECOVERY_INIT_RC_CPIO_PATH)
        .ok_or_else(|| format!("recovery CPIO missing /{RECOVERY_INIT_RC_CPIO_PATH}"))?;
    patch_recovery_init_rc_show_text_bytes(&mut init_rc_entry.data)
        .map_err(|err| err.to_string())?;
    Ok(entries)
}

fn ensure_parent_dir(target: &Path) -> Result<(), String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("mkdir_p {} failed: {err}", parent.display()))?;
    }
    Ok(())
}

fn extract_dir_entry(
    target: &Path,
    rel: &str,
    entry: &CpioEntry,
    perms: u32,
    dir_attrs: &mut Vec<DirAttr>,
) -> Result<(), String> {
    if is_live_mountpoint_dir(rel) {
        if fs::symlink_metadata(target).is_err() {
            fs::create_dir(target)
                .map_err(|err| format!("mkdir {} failed: {err}", target.display()))?;
        }
        return Ok(());
    }
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            fs::remove_file(target)
                .map_err(|err| format!("unlink {} failed: {err}", target.display()))?;
            ensure_parent_dir(target)?;
            fs::create_dir(target)
                .map_err(|err| format!("mkdir {} failed: {err}", target.display()))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            ensure_parent_dir(target)?;
            fs::create_dir(target)
                .map_err(|err| format!("mkdir {} failed: {err}", target.display()))?;
        }
        Err(err) => return Err(format!("lstat {} failed: {err}", target.display())),
    }
    dir_attrs.push(DirAttr {
        path: target.to_path_buf(),
        mode: perms,
        uid: entry.uid,
        gid: entry.gid,
    });
    Ok(())
}

fn extract_reg_entry(
    target: &Path,
    rel: &str,
    entry: &CpioEntry,
    perms: u32,
    hardlink_data: &BTreeMap<u32, &[u8]>,
) -> Result<(), String> {
    ensure_parent_dir(target)?;
    remove_existing_any(target)?;
    let payload = if entry.data.is_empty() && entry.nlink > 1 && entry.ino != 0 {
        *hardlink_data
            .get(&entry.ino)
            .ok_or_else(|| format!("missing hardlink data for {rel}"))?
    } else {
        entry.data.as_slice()
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(perms & 0o777)
        .open(target)
        .map_err(|err| format!("create {} failed: {err}", target.display()))?;
    file.write_all(payload)
        .map_err(|err| format!("write {} failed: {err}", target.display()))?;
    drop(file);
    // Change ownership before applying final permission bits so special mode bits are retained.
    lchown_if_root(target, entry.uid, entry.gid)?;
    chmod_path(target, perms)
}

/// Replaces init_boot entries under root with the validated recovery CPIO while keeping
/// live virtual mountpoints (/dev, /sys, /proc) intact.
pub fn apply_recovery_rootfs(root: &Path, entries: &[CpioEntry]) -> Result<(), String> {
    let _umask = UmaskGuard::clear();
    let hardlink_data = collect_hardlink_data(entries);

    for rel in INIT_BOOT_ONLY_FILES {
        let entry_path = root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&entry_path)
            && !meta.file_type().is_dir()
        {
            fs::remove_file(&entry_path)
                .map_err(|err| format!("unlink {} failed: {err}", entry_path.display()))?;
        }
    }
    for rel_dir in INIT_BOOT_ONLY_EMPTY_DIRS {
        let _ = fs::remove_dir(root.join(rel_dir));
    }
    // Unlink the running /init inode before unpacking recovery /init; execv completes the swap.
    remove_existing_any(&root.join("init"))?;

    let mut dir_attrs = Vec::new();
    for entry in entries {
        let Some(rel) = normalize_cpio_rel_path(&entry.name)? else {
            continue;
        };
        let target = root.join(rel);
        let file_type = entry.mode & CPIO_TYPE_MASK;
        let perms = entry.mode & 0o7777;
        match file_type {
            CPIO_TYPE_DIR => extract_dir_entry(&target, rel, entry, perms, &mut dir_attrs)?,
            CPIO_TYPE_LNK => {
                ensure_parent_dir(&target)?;
                remove_existing_any(&target)?;
                symlink(OsStr::from_bytes(&entry.data), &target)
                    .map_err(|err| format!("symlink {} failed: {err}", target.display()))?;
                lchown_if_root(&target, entry.uid, entry.gid)?;
            }
            CPIO_TYPE_REG => extract_reg_entry(&target, rel, entry, perms, &hardlink_data)?,
            _ => return Err(format!("unexpected CPIO type {file_type:#o} for {rel}")),
        }
    }

    for attr in dir_attrs.into_iter().rev() {
        lchown_if_root(&attr.path, attr.uid, attr.gid)?;
        chmod_path(&attr.path, attr.mode)?;
    }
    verify_extracted_init(root)
}

fn verify_extracted_init(root: &Path) -> Result<(), String> {
    let mut current = root.join("init");
    for _ in 0..8 {
        let meta = fs::symlink_metadata(&current)
            .map_err(|err| format!("extracted /init unreadable: {err}"))?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&current)
                .map_err(|err| format!("readlink {} failed: {err}", current.display()))?;
            let target_str = target
                .to_str()
                .ok_or_else(|| "non-UTF-8 /init symlink target".to_owned())?;
            let rel = normalize_cpio_rel_path(target_str)?
                .ok_or_else(|| "empty /init symlink target".to_owned())?;
            current = root.join(rel);
            continue;
        }
        if !meta.file_type().is_file() || (meta.permissions().mode() & 0o111) == 0 {
            return Err("extracted /init does not resolve to an executable file".to_owned());
        }
        return Ok(());
    }
    Err("extracted /init symlink resolution exceeded depth limit".to_owned())
}

/// Prepares direct recovery boot on / using an already-resolved recovery partition target so
/// storage GPTs are not reloaded after readiness polling succeeds.
pub fn prepare_direct_recovery_boot(
    profile: &InitProfile,
    target: &RecoveryDiskTarget,
) -> Result<(), String> {
    let entries = load_recovery_cpio_entries(target, profile.recovery_usb_mode)?;
    apply_recovery_rootfs(Path::new("/"), &entries)
}
