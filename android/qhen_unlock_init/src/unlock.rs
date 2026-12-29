//! Early-boot NO_AVB (vbmeta_a -> vbmeta_x) detection, Keymaster unlock, data wipe,
//! init_boot self-replacement with qhen_init, and GPT restoration for bengal (< 8.0.0).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::slice;

use qhen_avb::{
    AvbHashDescInfo, avb_build_patched_top_vbmeta_preserving_chains,
    avb_is_top_vbmeta_testkey_signed, parse_avb_header_info, parse_vbmeta_chain_descs,
    parse_vbmeta_hash_desc, sha256_mem, write_changed_and_verify_sha256,
};
use qhen_bootimg::{PatchMode, patch_init_boot_buf};
use qhen_emmc::{
    DEFAULT_EMMC_RPMB_DEV, EARLY_EMMC_DEV, SYSFS_EMMC_BLK_DEV, SYSFS_EMMC_RPMB_DEV,
    SYSFS_RPMB_REL_SECTORS, SYSFS_RPMB_SIZE_MULT,
};
use qhen_gpt::{GPT_ATTR54_ACTIVE_SUCCESS, GPT_ATTR54_INACTIVE_SUCCESS, GptVerifyMode, LoadedGpt};
use qhen_init::BENGAL_PROFILE;
use qhen_init::early_sys::{ensure_dev_node, mkdir_p, mknod_dev};
use qhen_init::keys::extract_boot_param;
use qhen_init::modules::{ModuleState, load_extra_modules_with_fallback};
use qhen_init_bin::QHEN_INIT_BIN;
use qhen_sys::{
    BootSlot, LBA_SIZE, MISC_BCB_BYTES, flush_block_fd, open_sync_rw, pread_full, sleep_ms,
    write_bcb_wipe_data_at, zero_fd_range,
};

use crate::devinfo::{RawKmtbTransport, provision_unlock_and_testkey_with};
use crate::qsee::{
    QSEECOM_DEV_PATH, QSEECOM_HEAP_PATH, SYSFS_QSEECOM_DEV, SYSFS_QSEECOM_HEAP_DEV,
    qseecom_mutate_device_state,
};

pub const VBMETA_GPT_ORIG_NAME: &str = "vbmeta_a";
pub const VBMETA_GPT_PATCHED_NAME: &str = "vbmeta_x";

/// Extra kernel modules (present in stock bengal modules.load) needed for
/// /dev/dma_heap/qcom,qseecom and /dev/qseecom when talking to keymaster64.
pub const UNLOCK_QSEE_MODS: &[&str] = &[
    "/lib/modules/qcom_dma_heaps.ko",
    "/lib/modules/qseecom_dlkm.ko",
];

/// Modules skipped when falling back to stock modules.load during unlock bring-up.
/// Unlike qhen_init, qseecom_dlkm is permitted here.
pub const UNLOCK_FALLBACK_SKIP: &[&str] = &["msm_poweroff", "mem_offline", "qrng_dlkm"];

const USERDATA_WIPE_HEAD_BYTES: u64 = 32 * 1024 * 1024;
const USERDATA_WIPE_TAIL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_INIT_BOOT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_VBMETA_BYTES: u64 = 1024 * 1024;
const MIN_TOP_VBMETA_BYTES: u64 = 8192;
const INIT_WRITE_CHUNK_BYTES: usize = 256 * 1024;
const VBMETA_WRITE_CHUNK_BYTES: usize = 64 * 1024;
const KMSG_DEV_PATH: &str = "/dev/kmsg";

struct PreparedVbmetaUpdate {
    name: String,
    offset: u64,
    data: Vec<u8>,
}

struct PreparedInitReplacement {
    init_name: String,
    init_offset: u64,
    orig_init_buf: Vec<u8>,
    new_init_buf: Vec<u8>,
    vbmeta: PreparedVbmetaUpdate,
}

enum WipeSpan {
    Full,
    HeadTail { head: u64, tail: u64 },
}

fn errno_to_io(err: i32) -> io::Error {
    io::Error::from_raw_os_error(err)
}

/// Best-effort diagnostic write to /dev/kmsg (character device 1:11) while /dev tmpfs is mounted.
/// Formats into one buffer so /dev/kmsg receives a single record preserving the <3> loglevel.
pub fn log_kmsg(message: &str) {
    let _ = mknod_dev(KMSG_DEV_PATH, false, 0o600, 1, 11);
    if let Ok(mut file) = OpenOptions::new().write(true).open(KMSG_DEV_PATH) {
        let line = format!("<3>qhen_unlock_init: {message}\n");
        let _ = file.write_all(line.as_bytes());
    }
}

/// Returns true when GPT has vbmeta_x present and vbmeta_a absent (pending NO_AVB unlock).
pub fn gpt_has_no_avb_rename(disk_path: &Path) -> Result<bool, i32> {
    let gpt = LoadedGpt::load_with_mode(disk_path, GptVerifyMode::Recoverable)
        .map_err(|err| err.errno())?;
    Ok(gpt.find_entry_by_name(VBMETA_GPT_ORIG_NAME).is_none()
        && gpt.find_entry_by_name(VBMETA_GPT_PATCHED_NAME).is_some())
}

fn unlock_devices_ready() -> bool {
    [
        SYSFS_QSEECOM_DEV,
        SYSFS_QSEECOM_HEAP_DEV,
        SYSFS_EMMC_RPMB_DEV,
        SYSFS_EMMC_BLK_DEV,
        SYSFS_RPMB_SIZE_MULT,
        SYSFS_RPMB_REL_SECTORS,
    ]
    .iter()
    .all(|path| Path::new(path).exists())
}

fn load_unlock_modules(mod_state: &mut ModuleState) {
    let mut roots =
        Vec::with_capacity(BENGAL_PROFILE.storage_modules.len() + UNLOCK_QSEE_MODS.len());
    roots.extend_from_slice(BENGAL_PROFILE.storage_modules);
    roots.extend_from_slice(UNLOCK_QSEE_MODS);
    let _ = load_extra_modules_with_fallback(
        mod_state,
        &roots,
        UNLOCK_FALLBACK_SKIP,
        30,
        30,
        unlock_devices_ready,
    );
}

fn ensure_unlock_dev_nodes() -> (bool, bool) {
    mkdir_p("/dev/dma_heap", 0o755);
    let have_blk = ensure_dev_node(SYSFS_EMMC_BLK_DEV, EARLY_EMMC_DEV, 0o660, true).is_ok();
    let km_nodes = [
        (SYSFS_QSEECOM_DEV, QSEECOM_DEV_PATH, 0o660),
        (SYSFS_QSEECOM_HEAP_DEV, QSEECOM_HEAP_PATH, 0o444),
        (SYSFS_EMMC_RPMB_DEV, DEFAULT_EMMC_RPMB_DEV, 0o660),
    ];
    let mut have_km = true;
    for (sysfs, dev_path, mode) in km_nodes {
        if ensure_dev_node(sysfs, dev_path, mode, false).is_err() {
            have_km = false;
        }
    }
    (have_blk, have_km)
}

fn detect_orig_slot_before_unlock(disk_path: &Path) -> Result<BootSlot, String> {
    if let Some(raw_suf) = extract_boot_param("androidboot.slot_suffix")
        && let Ok(booted) = raw_suf.parse::<BootSlot>()
    {
        return Ok(booted.other());
    }
    let gpt = LoadedGpt::load_with_mode(disk_path, GptVerifyMode::Recoverable)
        .map_err(|err| format!("cannot determine active slot: failed loading GPT ({err})"))?;
    let active = gpt.detect_active_slot().ok_or_else(|| {
        "cannot determine active slot: missing androidboot.slot_suffix and ambiguous boot_a/boot_b"
            .to_owned()
    })?;
    Ok(active.other())
}

fn zero_and_sync(dev_file: &File, offset: u64, len: u64) -> io::Result<()> {
    zero_fd_range(dev_file, offset, len).map_err(errno_to_io)?;
    dev_file.sync_all()
}

fn wipe_partition_by_name(
    dev_file: &File,
    gpt: &LoadedGpt,
    name: &str,
    span: WipeSpan,
) -> io::Result<()> {
    let Some(idx) = gpt.find_entry_by_name(name) else {
        return Ok(());
    };
    let (base, bytes) = gpt
        .entry_byte_range(idx)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if bytes <= LBA_SIZE {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    match span {
        WipeSpan::Full => zero_and_sync(dev_file, base, bytes),
        WipeSpan::HeadTail { head, .. } if head >= bytes => zero_and_sync(dev_file, base, bytes),
        WipeSpan::HeadTail { head, tail } => {
            let hlen = head.min(bytes);
            zero_and_sync(dev_file, base, hlen)?;
            if tail > 0 && bytes > hlen {
                let tlen = tail.min(bytes - hlen);
                zero_and_sync(dev_file, base + bytes - tlen, tlen)?;
            }
            Ok(())
        }
    }
}

fn wipe_data_partitions_on(disk_path: &Path) -> io::Result<()> {
    let gpt = LoadedGpt::load_with_mode(disk_path, GptVerifyMode::Recoverable)
        .map_err(|err| errno_to_io(err.errno()))?;
    let dev_file = open_sync_rw(disk_path).map_err(errno_to_io)?;

    wipe_partition_by_name(&dev_file, &gpt, "metadata", WipeSpan::Full)?;
    wipe_partition_by_name(
        &dev_file,
        &gpt,
        "userdata",
        WipeSpan::HeadTail {
            head: USERDATA_WIPE_HEAD_BYTES,
            tail: USERDATA_WIPE_TAIL_BYTES,
        },
    )?;
    wipe_partition_by_name(&dev_file, &gpt, "misc", WipeSpan::Full)?;

    if let Some(misc_idx) = gpt.find_entry_by_name("misc") {
        let (misc_off, misc_bytes) = gpt
            .entry_byte_range(misc_idx)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        if misc_bytes < MISC_BCB_BYTES as u64 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        write_bcb_wipe_data_at(&dev_file, misc_off, "qhen_unlock").map_err(errno_to_io)?;
    }
    flush_block_fd(&dev_file);
    Ok(())
}

fn restore_gpt_internal(disk_path: &Path, restore_slot: Option<BootSlot>) -> io::Result<()> {
    let mut gpt = LoadedGpt::load_with_mode(disk_path, GptVerifyMode::Recoverable)
        .map_err(|err| errno_to_io(err.errno()))?;

    if gpt.find_entry_by_name(VBMETA_GPT_ORIG_NAME).is_some()
        && gpt.find_entry_by_name(VBMETA_GPT_PATCHED_NAME).is_some()
    {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }

    let mut dirty = gpt.repair_needed();
    if let Some(vb_idx) = gpt.find_entry_by_name(VBMETA_GPT_PATCHED_NAME) {
        gpt.set_entry_name(vb_idx, VBMETA_GPT_ORIG_NAME);
        dirty = true;
    }

    if let Some(orig_slot) = restore_slot {
        gpt.collect_slotted_pairs_verified()
            .map_err(|err| errno_to_io(err.errno()))?;
        if gpt.detect_active_slot() != Some(orig_slot) {
            gpt.swap_slotted_pairs_in_memory(orig_slot);
            dirty = true;
        }
        let other_slot = orig_slot.other();
        for (slot, target_attr) in [
            (orig_slot, GPT_ATTR54_ACTIVE_SUCCESS),
            (other_slot, GPT_ATTR54_INACTIVE_SUCCESS),
        ] {
            if let Some(idx) = gpt.boot_entry_idx(slot)
                && gpt.entry_attr54(idx) != target_attr
            {
                gpt.set_entry_attr54(idx, target_attr);
                dirty = true;
            }
        }
    }

    if dirty {
        gpt.commit_and_verify()
            .map_err(|err| errno_to_io(err.errno()))?;
        if let Ok(dev_file) = open_sync_rw(disk_path) {
            flush_block_fd(&dev_file);
        }
    }
    Ok(())
}

/// Renames vbmeta_x -> vbmeta_a while keeping the staged unlocked slot active.
fn restore_vbmeta_name_only_on(disk_path: &Path) -> io::Result<()> {
    restore_gpt_internal(disk_path, None)
}

/// Restores vbmeta_x -> vbmeta_a and reverts active slot back to orig_slot on failure.
fn restore_gpt_and_slot_on(disk_path: &Path, orig_slot: BootSlot) -> io::Result<()> {
    restore_gpt_internal(disk_path, Some(orig_slot))
}

fn retry_once(mut op: impl FnMut() -> io::Result<()>) -> Result<(), String> {
    let Err(first_err) = op() else {
        return Ok(());
    };
    sleep_ms(50);
    op().map_err(|second_err| format!("first attempt: {first_err}; retry: {second_err}"))
}

fn rollback_error(primary: &str, disk_path: &Path, orig_slot: BootSlot) -> String {
    match retry_once(|| restore_gpt_and_slot_on(disk_path, orig_slot)) {
        Ok(()) => primary.to_owned(),
        Err(restore_err) => format!("{primary}; GPT rollback also failed ({restore_err})"),
    }
}

fn read_partition_checked(
    dev_file: &File,
    offset: u64,
    bytes: u64,
    max_bytes: u64,
    name: &str,
) -> Result<Vec<u8>, String> {
    if bytes == 0 || bytes > max_bytes {
        return Err(format!(
            "{name} has invalid size ({bytes} B; max {max_bytes} B)"
        ));
    }
    let len = usize::try_from(bytes).map_err(|_| format!("{name} size overflow"))?;
    let mut buf = vec![0_u8; len];
    pread_full(dev_file, &mut buf, offset)
        .map_err(|errno| format!("failed reading {name} (errno {errno})"))?;
    Ok(buf)
}

/// Resolves the top-level vbmeta GPT entry for slot, accepting vbmeta_x for SlotA while the
/// NO_AVB rename is still active.
fn find_slot_vbmeta_entry(gpt: &LoadedGpt, slot: BootSlot) -> Result<(String, usize), String> {
    if slot == BootSlot::SlotA {
        let orig = gpt.find_entry_by_name(VBMETA_GPT_ORIG_NAME);
        let patched = gpt.find_entry_by_name(VBMETA_GPT_PATCHED_NAME);
        return match (orig, patched) {
            (Some(_), Some(_)) => Err(format!(
                "both {VBMETA_GPT_ORIG_NAME} and {VBMETA_GPT_PATCHED_NAME} exist in GPT"
            )),
            (Some(idx), None) => Ok((VBMETA_GPT_ORIG_NAME.to_owned(), idx)),
            (None, Some(idx)) => Ok((VBMETA_GPT_PATCHED_NAME.to_owned(), idx)),
            (None, None) => Err(format!(
                "missing {VBMETA_GPT_ORIG_NAME}/{VBMETA_GPT_PATCHED_NAME} partition in GPT"
            )),
        };
    }
    let name = slot.partition_name("vbmeta");
    let idx = gpt
        .find_entry_by_name(&name)
        .ok_or_else(|| format!("missing {name} partition in GPT"))?;
    Ok((name, idx))
}

fn prepare_vbmeta_update(
    dev_file: &File,
    gpt: &LoadedGpt,
    slot: BootSlot,
    updated_hash: Option<&AvbHashDescInfo>,
) -> Result<PreparedVbmetaUpdate, String> {
    let (name, idx) = find_slot_vbmeta_entry(gpt, slot)?;
    let (offset, bytes) = gpt
        .entry_byte_range(idx)
        .ok_or_else(|| format!("invalid LBA range for {name}"))?;
    if bytes < MIN_TOP_VBMETA_BYTES {
        return Err(format!("{name} too small ({bytes} B)"));
    }
    let orig_vb_buf = read_partition_checked(dev_file, offset, bytes, MAX_VBMETA_BYTES, &name)?;
    parse_avb_header_info(&orig_vb_buf)
        .map_err(|err| format!("{name}: unreadable AVB header: {err}"))?;
    parse_vbmeta_hash_desc(&orig_vb_buf, "init_boot")
        .map_err(|err| format!("{name}: missing or invalid HASH init_boot descriptor: {err}"))?;
    let hash_desc = updated_hash.ok_or_else(|| {
        format!("{name} enforces HASH init_boot, but target init_boot lacks an AVBf footer")
    })?;

    let orig_chains =
        parse_vbmeta_chain_descs(&orig_vb_buf).map_err(|err| format!("{name}: {err}"))?;
    let patched_top = avb_build_patched_top_vbmeta_preserving_chains(
        &orig_vb_buf,
        slice::from_ref(hash_desc),
        Some(0),
    )
    .map_err(|err| format!("failed re-signing {name}: {err}"))?;

    let mut data = vec![0_u8; bytes as usize];
    data[..patched_top.len()].copy_from_slice(&patched_top);

    if !avb_is_top_vbmeta_testkey_signed(&data) {
        return Err(format!("{name}: RSA-4096 testkey self-check failed"));
    }
    let hdr_info = parse_avb_header_info(&data).map_err(|err| format!("{name}: {err}"))?;
    if hdr_info.flags != 0 || hdr_info.rollback_index != 0 {
        return Err(format!(
            "{name}: unexpected rollback ({}) or flags ({})",
            hdr_info.rollback_index, hdr_info.flags
        ));
    }
    let embedded = parse_vbmeta_hash_desc(&data, &hash_desc.partition_name)
        .map_err(|err| format!("{name}: missing HASH init_boot: {err}"))?;
    if &embedded != hash_desc {
        return Err(format!("{name}: HASH init_boot mismatch after re-signing"));
    }
    let new_chains = parse_vbmeta_chain_descs(&data).map_err(|err| format!("{name}: {err}"))?;
    if new_chains != orig_chains {
        return Err(format!(
            "{name}: chained partition keys changed unexpectedly"
        ));
    }

    Ok(PreparedVbmetaUpdate { name, offset, data })
}

/// Builds and self-verifies the replacement init_boot (swapping /init to qhen_init while keeping
/// /init.stock intact) and its re-signed top-level vbmeta entirely in memory.
fn prepare_init_replacement(
    disk_path: &Path,
    booted_slot: BootSlot,
    qhen_init_bin: &[u8],
) -> Result<PreparedInitReplacement, String> {
    let gpt = LoadedGpt::load_with_mode(disk_path, GptVerifyMode::Recoverable)
        .map_err(|err| format!("failed loading GPT: {err}"))?;
    let dev_file = File::open(disk_path)
        .map_err(|err| format!("failed opening {}: {err}", disk_path.display()))?;

    let init_name = booted_slot.partition_name("init_boot");
    let init_idx = gpt
        .find_entry_by_name(&init_name)
        .ok_or_else(|| format!("missing {init_name} partition in GPT"))?;
    let (init_offset, init_bytes) = gpt
        .entry_byte_range(init_idx)
        .ok_or_else(|| format!("invalid LBA range for {init_name}"))?;
    let orig_init_buf = read_partition_checked(
        &dev_file,
        init_offset,
        init_bytes,
        MAX_INIT_BOOT_BYTES,
        &init_name,
    )?;

    let mut new_init_buf = orig_init_buf.clone();
    let (mode, _ramdisk_sz, updated_desc) =
        patch_init_boot_buf(&mut new_init_buf, qhen_init_bin, true, &init_name)
            .map_err(|err| format!("failed patching {init_name}: {err}"))?;
    // Require an existing /init.stock so qhen_unlock_init is never preserved as /init.stock.
    if mode != PatchMode::UpdatedExisting {
        return Err(format!(
            "{init_name} is missing /init.stock; refusing to replace /init"
        ));
    }

    let vbmeta = prepare_vbmeta_update(&dev_file, &gpt, booted_slot, updated_desc.as_ref())?;
    Ok(PreparedInitReplacement {
        init_name,
        init_offset,
        orig_init_buf,
        new_init_buf,
        vbmeta,
    })
}

fn write_init_replacement(disk_path: &Path, plan: &PreparedInitReplacement) -> Result<(), String> {
    let dev_file = open_sync_rw(disk_path)
        .map_err(|errno| format!("failed opening {} rw (errno {errno})", disk_path.display()))?;

    let init_sha = sha256_mem(&plan.new_init_buf);
    write_changed_and_verify_sha256(
        &dev_file,
        plan.init_offset,
        &plan.new_init_buf,
        &init_sha,
        INIT_WRITE_CHUNK_BYTES,
    )
    .map_err(|err| format!("failed writing {}: {err}", plan.init_name))?;

    let vb_plan = &plan.vbmeta;

    let vb_sha = sha256_mem(&vb_plan.data);
    let vb_res = write_changed_and_verify_sha256(
        &dev_file,
        vb_plan.offset,
        &vb_plan.data,
        &vb_sha,
        VBMETA_WRITE_CHUNK_BYTES,
    );
    if let Err(err) = vb_res {
        let orig_sha = sha256_mem(&plan.orig_init_buf);
        if let Err(rb_err) = write_changed_and_verify_sha256(
            &dev_file,
            plan.init_offset,
            &plan.orig_init_buf,
            &orig_sha,
            INIT_WRITE_CHUNK_BYTES,
        ) {
            log_kmsg(&format!("failed rolling back {}: {rb_err}", plan.init_name));
        }
        flush_block_fd(&dev_file);
        return Err(format!("failed writing {}: {err}", vb_plan.name));
    }

    flush_block_fd(&dev_file);
    Ok(())
}

/// Runs the full one-shot unlock sequence against disk_path: prepares the qhen_init replacement
/// in memory before mutating RPMB or userdata, provisions unlock and testkey_rsa4096, wipes data
/// partitions, swaps init_boot (and vbmeta) to qhen_init, and restores vbmeta_a.
pub fn run_unlock_on(
    disk_path: &Path,
    mutate_raw: &mut RawKmtbTransport<'_>,
    orig_slot: BootSlot,
    qhen_init_bin: &[u8],
) -> Result<(), String> {
    let booted_slot = orig_slot.other();
    let replacement = match prepare_init_replacement(disk_path, booted_slot, qhen_init_bin) {
        Ok(plan) => plan,
        Err(err) => return Err(rollback_error(&err, disk_path, orig_slot)),
    };
    if let Err(err) = provision_unlock_and_testkey_with(mutate_raw) {
        return Err(rollback_error(&err, disk_path, orig_slot));
    }
    if let Err(err) = wipe_data_partitions_on(disk_path) {
        return Err(rollback_error(
            &format!("data wipe failed: {err}"),
            disk_path,
            orig_slot,
        ));
    }
    // Write init_boot and vbmeta right before restoring vbmeta_a so a power loss during the
    // slower wipe leaves qhen_unlock_init and vbmeta_x intact to retry on the next boot.
    if let Err(err) = write_init_replacement(disk_path, &replacement) {
        return Err(rollback_error(&err, disk_path, orig_slot));
    }
    retry_once(|| restore_vbmeta_name_only_on(disk_path))
        .map_err(|err| format!("restore GPT vbmeta rename failed ({err})"))
}

/// Brings up eMMC, QSEECom, and RPMB modules and runs the one-shot NO_AVB unlock, self-replace
/// with qhen_init, and GPT restore flow on /dev/mmcblk0. Does not mutate anything if /dev/mmcblk0
/// is unavailable, and reverts to the original slot if vbmeta_x is not pending or any step fails.
pub fn run_unlock_flow(mod_state: &mut ModuleState) -> Result<(), String> {
    load_unlock_modules(mod_state);
    let (have_blk, have_km) = ensure_unlock_dev_nodes();
    if !have_blk {
        return Err(format!(
            "eMMC block device {EARLY_EMMC_DEV} unavailable; leaving storage untouched"
        ));
    }
    let disk_path = Path::new(EARLY_EMMC_DEV);
    let orig_slot = detect_orig_slot_before_unlock(disk_path)?;
    let pending = gpt_has_no_avb_rename(disk_path)
        .map_err(|errno| format!("failed reading GPT for vbmeta_x check (errno {errno})"))?;
    if !pending {
        return Err(rollback_error(
            "vbmeta_x rename not pending; reverting to original slot",
            disk_path,
            orig_slot,
        ));
    }
    if !have_km {
        return Err(rollback_error(
            "QSEECom or RPMB device nodes unavailable",
            disk_path,
            orig_slot,
        ));
    }
    let rpmb_path = Path::new(DEFAULT_EMMC_RPMB_DEV);
    let mut transport = |mutator: &mut crate::devinfo::RawKmtbMutator<'_>| {
        qseecom_mutate_device_state(rpmb_path, mutator)
    };
    run_unlock_on(disk_path, &mut transport, orig_slot, QHEN_INIT_BIN)
}
