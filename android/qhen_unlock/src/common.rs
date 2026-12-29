//! Shared constants, runtime safety checks, AVB/bootimg helpers, BCB management, and status
//! printers used across all qhen_unlock platform backends.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use qhen_avb::{
    AvbHashDescInfo, AvbHashtreeDescInfo, AvbHeaderInfo, KmtbDeviceInfo,
    TESTKEY_RSA4096_AVB_PUBKEY, TESTKEY_X509_PEM, avb_build_patched_top_vbmeta_flexible,
    avb_build_patched_vbmeta_system_flexible, avb_build_patched_vbmeta_system_with_drops,
    avb_is_top_vbmeta_testkey_signed, describe_avb_pubkey, parse_avb_header_info,
    parse_vbmeta_chain_descs, parse_vbmeta_hash_desc, read_vbmeta_rollback_index_location,
    sha256_mem, write_changed_and_verify_sha256,
};
use qhen_bootimg::{InitBootInspectState, inspect_init_boot_buf, patch_init_boot_buf};
use qhen_gpt::{BootSlot, DEFAULT_BY_NAME_DIR};
use qhen_lp::{
    LP_SECTOR_SIZE, lp_find_partition, lp_parse_slot_metadata_at, lp_partition_disk_alloc,
    lp_partition_size_bytes, lp_read_geometry_at,
};
use qhen_patch::{
    RecoveryPatchOpts, RecoveryPatchOutcome, RecoveryUsbMode, TESTKEY_OTACERT_ZIP_NAME,
    patch_recovery_buf,
};
use qhen_sys::{
    DEFAULT_BATTERY_CAPACITY_PATH, MIN_SAFE_BATTERY_PCT, MISC_VAB_BYTES, MISC_VAB_OFFSET,
    check_battery_safe_at, flush_block_node_cache, format_size, read_prop,
    read_vab_merge_status_at, write_bcb_wipe_data_at,
};

use crate::WIPE_DATA_BCB_REASON;

pub const MAX_INIT_BOOT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RECOVERY_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_VBMETA_BYTES: u64 = 1024 * 1024;
pub const MIN_TOP_VBMETA_BYTES: u64 = 8192;
pub const MIN_VBMETA_SYSTEM_BYTES: u64 = 4096;
pub const INIT_WRITE_CHUNK_BYTES: usize = 256 * 1024;
pub const RECOVERY_WRITE_CHUNK_BYTES: usize = 1024 * 1024;
pub const VBMETA_WRITE_CHUNK_BYTES: usize = 64 * 1024;

pub const SNAPSHOT_BOOT_MARKER: &str = "/metadata/ota/snapshot-boot";
pub const SNAPSHOTS_DIR: &str = "/metadata/ota/snapshots";

/// Returns true if path resolves to an existing block device node.
pub fn is_block_device(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_block_device())
}

/// Reads a trimmed non-empty Android system property.
pub fn non_empty_prop(name: &str) -> Option<String> {
    let value = read_prop(name);
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Validates that ro.product.vendor.device matches expected_device.
pub fn validate_vendor_device(
    vendor_device: Option<&str>,
    expected_device: &str,
) -> Result<(), String> {
    let device = vendor_device.map(str::trim).filter(|text| !text.is_empty());
    let Some(device) = device else {
        return Err(format!(
            "Cannot verify device identity: ro.product.vendor.device is empty (expected {expected_device})"
        ));
    };
    if device == expected_device {
        return Ok(());
    }
    Err(format!(
        "Unsupported device '{device}': qhen_unlock only supports {expected_device}"
    ))
}

/// Reads and parses ro.boot.slot_suffix when populated.
pub fn read_running_slot() -> Result<Option<BootSlot>, String> {
    let Some(slot_prop) = non_empty_prop("ro.boot.slot_suffix") else {
        return Ok(None);
    };
    slot_prop
        .parse::<BootSlot>()
        .map(Some)
        .map_err(|()| format!("Unexpected ro.boot.slot_suffix value: {slot_prop}"))
}

/// Reads ro.boot.slot_suffix and returns an error when unset.
pub fn require_running_slot() -> Result<BootSlot, String> {
    read_running_slot()?
        .ok_or_else(|| "Cannot determine running slot: ro.boot.slot_suffix is empty".to_owned())
}

/// Verifies that no Virtual A/B snapshot indicator or snapshot directory entry exists.
pub fn check_vab_snapshots_absent_at(
    marker_path: &Path,
    snapshots_dir: &Path,
) -> Result<(), String> {
    if marker_path.exists() {
        return Err(format!(
            "Active Virtual A/B snapshot indicator {} present; finish OTA before continuing",
            marker_path.display()
        ));
    }
    let mut entries = match fs::read_dir(snapshots_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(format!("Failed reading {}: {err}", snapshots_dir.display()));
        }
    };
    if let Some(first_res) = entries.next() {
        let first = first_res
            .map_err(|err| format!("Failed reading entry in {}: {err}", snapshots_dir.display()))?;
        return Err(format!(
            "Active Virtual A/B snapshot {}/{} present; finish OTA before continuing",
            snapshots_dir.display(),
            first.file_name().to_string_lossy()
        ));
    }
    Ok(())
}

/// Checks /metadata/ota for active Virtual A/B snapshots on a live Android device.
pub fn check_live_vab_snapshots_absent() -> Result<(), String> {
    check_vab_snapshots_absent_at(Path::new(SNAPSHOT_BOOT_MARKER), Path::new(SNAPSHOTS_DIR))
}

/// Verifies that the device battery is above the minimum safe installation threshold.
pub fn check_live_battery_safe(action_label: &str) -> Result<(), String> {
    if let Err(capacity) = check_battery_safe_at(Path::new(DEFAULT_BATTERY_CAPACITY_PATH)) {
        return Err(format!(
            "Battery too low ({capacity}% < {MIN_SAFE_BATTERY_PCT}%) for safe {action_label}"
        ));
    }
    Ok(())
}

/// Formats non-zero RPMB rollback_index slots as "[idx]: val" entries.
pub fn format_nonzero_rollback_slots(info: &KmtbDeviceInfo) -> Vec<String> {
    info.rollback_index
        .iter()
        .enumerate()
        .filter(|&(_, &val)| val != 0)
        .map(|(idx, &val)| format!("[{idx}]: {val}"))
        .collect()
}

/// Prints a read-only summary of KMTB RPMB unlock state, user key, and any non-zero rollback
/// index slots.
pub fn print_rpmb_device_info(info: &KmtbDeviceInfo, show_skip_rename: bool) {
    let unlock_str = if info.is_unlocked != 0 {
        "unlocked"
    } else {
        "locked"
    };
    let key_str = if info.is_unlocked_with_testkey_rsa4096() {
        "testkey_rsa4096".to_owned()
    } else {
        info.user_pubkey_sha256_hex()
            .as_deref()
            .map(describe_avb_pubkey)
            .unwrap_or("unset")
            .to_owned()
    };
    let nonzero = format_nonzero_rollback_slots(info);
    let rb_zero = nonzero.is_empty();
    let extra = if show_skip_rename {
        let direct_ok = info.check_unlocked_testkey_and_zero_rollback().is_ok();
        format!(", skip_vbmeta_rename: {direct_ok}")
    } else {
        String::new()
    };
    println!(
        "[+] RPMB State:   {unlock_str} (is_unlocked: {}, key: {key_str}, rollback_zero: {rb_zero}{extra})",
        info.is_unlocked
    );
    if !nonzero.is_empty() {
        println!("[!] RPMB Rollback: non-zero {}", nonzero.join(", "));
    }
}

/// Flushes the kernel page cache for /dev/block/by-name/<part_name> when present.
pub fn flush_by_name_cache(part_name: &str) {
    if !part_name.is_empty() {
        flush_block_node_cache(&Path::new(DEFAULT_BY_NAME_DIR).join(part_name));
    }
}

/// Zero-pads a signed AVB blob out to the exact target partition byte size.
pub fn pad_to_partition(blob: &[u8], part_bytes: u64, label: &str) -> Result<Vec<u8>, String> {
    let total = usize::try_from(part_bytes).map_err(|_| format!("{label}: size overflow"))?;
    if blob.len() > total {
        return Err(format!(
            "{label}: signed blob ({}) exceeds partition ({})",
            format_size(blob.len() as u64),
            format_size(part_bytes)
        ));
    }
    let mut padded = vec![0_u8; total];
    padded[..blob.len()].copy_from_slice(blob);
    Ok(padded)
}

/// Writes changed chunks of data at offset, cold-verifies the full SHA-256 digest on disk, and
/// flushes the corresponding by-name block cache entry.
pub fn write_verified_partition_range(
    dev_file: &File,
    offset: u64,
    part_bytes: u64,
    data: &[u8],
    chunk_bytes: usize,
    part_name: &str,
) -> Result<(), String> {
    if data.len() as u64 != part_bytes {
        return Err(format!(
            "{part_name}: prepared size ({}) != partition size ({})",
            format_size(data.len() as u64),
            format_size(part_bytes)
        ));
    }
    let sha = sha256_mem(data);
    write_changed_and_verify_sha256(dev_file, offset, data, &sha, chunk_bytes)
        .map_err(|err| format!("Failed writing {part_name}: {err}"))?;
    flush_by_name_cache(part_name);
    Ok(())
}

/// Reads the Virtual A/B merge status stored in misc, returning None if misc is too small.
pub fn read_misc_vab_status_at(
    file: &File,
    misc_offset: u64,
    misc_bytes: u64,
) -> Result<Option<u8>, String> {
    if misc_bytes < MISC_VAB_OFFSET + (MISC_VAB_BYTES as u64) {
        return Ok(None);
    }
    let status = read_vab_merge_status_at(file, misc_offset)
        .map_err(|err| format!("Failed reading misc VAB merge status (errno {err})"))?;
    Ok(Some(status))
}

/// Refuses mutation if misc reports an active Virtual A/B merge (statuses 1..=3).
pub fn check_misc_vab_clean_at(
    file: &File,
    misc_offset: u64,
    misc_bytes: u64,
) -> Result<(), String> {
    if let Some(status) = read_misc_vab_status_at(file, misc_offset, misc_bytes)?
        && (1..=3).contains(&status)
    {
        return Err(format!(
            "misc reports active Virtual A/B MergeStatus {status}; finish OTA before continuing"
        ));
    }
    Ok(())
}

/// Writes and cold-verifies the recovery --wipe_data BCB at offset 0 of misc so the first boot
/// formats /data and /metadata while preserving Virtual A/B metadata at offset 0x8000.
pub fn arm_wipe_data_bcb_at(
    rw_file: &File,
    misc_offset: u64,
    device_label: &str,
    slot_armed_note: &str,
) -> Result<(), String> {
    write_bcb_wipe_data_at(rw_file, misc_offset, WIPE_DATA_BCB_REASON).map_err(|errno| {
        format!(
            "Failed to arm recovery --wipe_data BCB in misc ({device_label}): {}. \
             {slot_armed_note} and was NOT rolled back; wipe /data and /metadata manually via \
             recovery before rebooting",
            std::io::Error::from_raw_os_error(errno),
        )
    })?;
    flush_by_name_cache("misc");
    println!(
        "[+] Armed recovery --wipe_data BCB in misc (wipes /data and /metadata on next boot; VAB state preserved)"
    );
    Ok(())
}

/// Parses an AVB0 vbmeta header and verifies flags == 0 and rollback_index_location == 0.
pub fn check_avb_header_clean(blob: &[u8], label: &str) -> Result<AvbHeaderInfo, String> {
    let info = parse_avb_header_info(blob)
        .map_err(|err| format!("{label}: unreadable AVB header: {err}"))?;
    if info.flags != 0 {
        return Err(format!(
            "{label}: unsupported non-zero AVB flags ({})",
            info.flags
        ));
    }
    let rbloc = read_vbmeta_rollback_index_location(blob)
        .map_err(|err| format!("{label}: unreadable rollback_index_location: {err}"))?;
    if rbloc != 0 {
        return Err(format!(
            "{label}: unexpected rollback_index_location ({rbloc}; expected 0)"
        ));
    }
    Ok(info)
}

/// Validates and patches an init_boot image in memory, embedding init_bin as /init and updating
/// its AVBf footer when present.
pub fn prepare_patched_init_boot(
    mut raw_buf: Vec<u8>,
    init_bin: &[u8],
    require_avb_footer: bool,
    vb_name: &str,
    init_name: &str,
) -> Result<(Vec<u8>, u32, Option<AvbHashDescInfo>), String> {
    inspect_init_boot_buf(&raw_buf, init_name).map_err(|err| err.to_string())?;
    let (_mode, ramdisk_size, init_desc) =
        patch_init_boot_buf(&mut raw_buf, init_bin, true, init_name)
            .map_err(|err| err.to_string())?;
    if require_avb_footer && init_desc.is_none() {
        return Err(format!(
            "{vb_name} enforces HASH init_boot, but {init_name} lacks an AVBf footer"
        ));
    }
    Ok((raw_buf, ramdisk_size, init_desc))
}

/// Patches a recovery image in memory for root ADB, unlocked fastbootd, permissive SELinux,
/// testkey OTA sideload, and the platform USB gadget mode.
pub fn prepare_patched_recovery(
    mut raw_buf: Vec<u8>,
    usb_mode: RecoveryUsbMode,
    sign_with_testkey: bool,
    part_name: &str,
) -> Result<(Vec<u8>, RecoveryPatchOutcome, AvbHashDescInfo), String> {
    let opts = RecoveryPatchOpts {
        custom_cert_pem: TESTKEY_X509_PEM.as_bytes(),
        custom_cert_name: TESTKEY_OTACERT_ZIP_NAME,
        keep_existing_otacerts: true,
        fixed_partition: true,
        sign_with_testkey,
        rollback_index: 0,
        usb_mode,
    };
    let (outcome, desc) =
        patch_recovery_buf(&mut raw_buf, opts, part_name).map_err(|err| err.to_string())?;
    Ok((raw_buf, outcome, desc))
}

/// Re-signs vbmeta_system with AOSP testkey_rsa4096 and rollback_index = 0, optionally replacing
/// hashtree descriptors and dropping unused dynamic partitions.
pub fn resign_vbmeta_system_zero_rollback(
    vbs_raw: &[u8],
    hashtrees: &[&AvbHashtreeDescInfo],
    drop_partitions: &[&str],
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let max_len = usize::try_from(max_bytes).map_err(|_| format!("{label}: size overflow"))?;
    let blob = if drop_partitions.is_empty() {
        avb_build_patched_vbmeta_system_flexible(vbs_raw, hashtrees, Some(0), max_len)
    } else {
        avb_build_patched_vbmeta_system_with_drops(
            vbs_raw,
            hashtrees,
            drop_partitions,
            Some(0),
            max_len,
        )
    }
    .map_err(|err| format!("Failed re-signing {label}: {err}"))?;
    Ok(blob)
}

/// Re-signs top-level vbmeta with AOSP testkey_rsa4096 and rollback_index = 0, verifying the
/// resulting signature in memory.
pub fn resign_top_vbmeta_testkey_zero_rollback(
    vb_raw: &[u8],
    hash_replacements: &[AvbHashDescInfo],
    chain_pubkeys: &[(&str, &[u8])],
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let max_len = usize::try_from(max_bytes).map_err(|_| format!("{label}: size overflow"))?;
    let blob = avb_build_patched_top_vbmeta_flexible(
        vb_raw,
        hash_replacements,
        chain_pubkeys,
        Some(0),
        max_len,
    )
    .map_err(|err| format!("Failed re-signing {label}: {err}"))?;
    if !avb_is_top_vbmeta_testkey_signed(&blob) {
        return Err(format!("{label}: RSA-4096 testkey self-check failed"));
    }
    Ok(blob)
}

/// Verifies a written top-level vbmeta buffer is signed with testkey_rsa4096, has rollback_index 0
/// and flags 0, and carries the expected HASH and CHAIN descriptors.
pub fn verify_patched_top_vbmeta_blob(
    vb_buf: &[u8],
    vb_name: &str,
    expected_hashes: &[(&str, Option<&AvbHashDescInfo>)],
    expected_chains: &[(&str, bool)],
) -> Result<AvbHeaderInfo, String> {
    if !avb_is_top_vbmeta_testkey_signed(vb_buf) {
        return Err(format!("{vb_name}: RSA-4096 testkey verification failed"));
    }
    let info = parse_avb_header_info(vb_buf).map_err(|err| format!("{vb_name}: {err}"))?;
    if info.rollback_index != 0 || info.flags != 0 {
        return Err(format!(
            "{vb_name}: unexpected rollback ({}) or flags ({})",
            info.rollback_index, info.flags
        ));
    }
    for &(part, expected_opt) in expected_hashes {
        let Some(want) = expected_opt else {
            continue;
        };
        let got = parse_vbmeta_hash_desc(vb_buf, part)
            .map_err(|err| format!("{vb_name}: missing HASH {part}: {err}"))?;
        if &got != want {
            return Err(format!("{vb_name}: HASH {part} mismatch"));
        }
    }
    let chains = parse_vbmeta_chain_descs(vb_buf).map_err(|err| format!("{vb_name}: {err}"))?;
    for &(part, required) in expected_chains {
        if required
            && !chains.iter().any(|chain| {
                chain.partition_name == part
                    && chain.public_key.as_slice() == TESTKEY_RSA4096_AVB_PUBKEY.as_slice()
            })
        {
            return Err(format!(
                "{vb_name}: {part} chain key is not testkey_rsa4096"
            ));
        }
    }
    Ok(info)
}

/// Prints a formatted status line for an inspected init_boot image.
pub fn print_init_inspect_line(label: &str, state: &InitBootInspectState) {
    match state {
        InitBootInspectState::Stock {
            ramdisk_size,
            init_size,
            has_avb_footer,
        } => {
            println!(
                "[+] {label}: STOCK (ramdisk: {}, /init: {}, AVBf: {has_avb_footer})",
                format_size(u64::from(*ramdisk_size)),
                format_size(u64::from(*init_size)),
            );
        }
        InitBootInspectState::QHenInitInstalled {
            ramdisk_size,
            qhen_init_size,
            stock_init_size,
            has_avb_footer,
        } => {
            println!(
                "[+] {label}: INSTALLED (ramdisk: {}, shim: {}, /init.stock: {}, AVBf: {has_avb_footer})",
                format_size(u64::from(*ramdisk_size)),
                format_size(u64::from(*qhen_init_size)),
                format_size(u64::from(*stock_init_size)),
            );
        }
    }
}

/// Prints the logical super partition size for system_<slot> when readable.
pub fn print_super_system_status(dev_file: &File, super_offset: u64, slot: BootSlot) {
    if !super_offset.is_multiple_of(LP_SECTOR_SIZE) {
        return;
    }
    let Ok(geom) = lp_read_geometry_at(dev_file, super_offset) else {
        return;
    };
    let Ok(meta) = lp_parse_slot_metadata_at(dev_file, super_offset, &geom, slot) else {
        return;
    };
    let name = slot.partition_name("system");
    let Some((_, part)) = lp_find_partition(&meta, &name) else {
        return;
    };
    let bytes = lp_partition_size_bytes(&meta, part);
    if bytes == 0 {
        println!("[!] {name}: empty");
        return;
    }
    if lp_partition_disk_alloc(&meta, &name, super_offset / LP_SECTOR_SIZE).is_err() {
        println!("[!] {name}: unreadable extents ({})", format_size(bytes));
        return;
    }
    println!("[+] {name}: {}", format_size(bytes));
}

/// Formats a parsed VBMeta header status line with key description, algorithm, rollback index,
/// flags, and optional suffix.
pub fn format_vbmeta_header_line(part_name: &str, info: &AvbHeaderInfo, suffix: &str) -> String {
    format!(
        "[+] {part_name}: {} (alg: {}, rollback: {}, flags: {}{suffix})",
        describe_avb_pubkey(&info.pubkey_sha256_hex),
        info.alg_type,
        info.rollback_index,
        info.flags,
    )
}
