//! Unified dual-slot inactive firmware sync, init_boot/recovery patching, RSA-4096 AVB
//! signing (rollback_index 0), cold AVB chain verification, and atomic slot switchover.

use std::collections::BTreeMap;
use std::fs::File;

use qhen_avb::{
    AOSP_TESTKEY_RSA4096_SHA256, AvbError, AvbHashDescInfo, AvbHashtreeDescInfo,
    TESTKEY_RSA4096_AVB_PUBKEY, describe_avb_pubkey, parse_avb_footer_header_info_any,
    parse_vbmeta_chain_descs, parse_vbmeta_hash_desc, parse_vbmeta_system_hashtree,
    sync_fd_extent_verified,
};
use qhen_bootimg::{BOOT_IMAGE_MAGIC, VENDOR_BOOT_IMAGE_MAGIC};
use qhen_gpt::{BootSlot, SlotAttr};
use qhen_lp::{
    LP_SECTOR_SIZE, SuperSlotWriter, collect_super_source_parts, fd_range_matches_bytes_cold,
    lp_parse_slot_metadata_at, lp_query_free_super_bytes, lp_read_geometry_at,
};
use qhen_patch::RecoveryUsbMode;
use qhen_sys::{MISC_BCB_BYTES, flush_block_fd, format_size, open_sync_rw, pread_full};

use crate::avb_verify::{AvbVerifyPolicy, ExpectedChain, verify_slot_avb_chain};
use crate::common::{
    INIT_WRITE_CHUNK_BYTES, MAX_INIT_BOOT_BYTES, MAX_RECOVERY_BYTES, MAX_VBMETA_BYTES,
    MIN_TOP_VBMETA_BYTES, MIN_VBMETA_SYSTEM_BYTES, RECOVERY_WRITE_CHUNK_BYTES,
    VBMETA_WRITE_CHUNK_BYTES, arm_wipe_data_bcb_at, check_avb_header_clean, flush_by_name_cache,
    pad_to_partition, prepare_patched_init_boot, prepare_patched_recovery,
    resign_top_vbmeta_testkey_zero_rollback, resign_vbmeta_system_zero_rollback,
    verify_patched_top_vbmeta_blob, write_verified_partition_range,
};
use crate::slot_set::{
    CoreSlotSwitchPlan, PairSwitchMode, PartRef, SlotSwitchControl, StorageSlotSet, read_part_cold,
};

const PART_COMPARE_MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Policy controlling whether --install arms a recovery --wipe_data BCB in misc.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WipeDataMode {
    /// Arm the wipe BCB only when vbmeta_<cur> is not already signed with AOSP
    /// testkey_rsa4096.
    #[default]
    Auto,
    /// Always arm the wipe BCB, including YELLOW-to-YELLOW installs.
    Always,
}

/// Caller-supplied options for install_with_init_and_abort.
#[derive(Clone, Debug)]
pub struct InstallOptions {
    /// Validate everything read-only and build/self-check patched images without writing storage.
    pub dry_run: bool,
    /// Control whether to arm a recovery --wipe_data BCB in misc after switching slots.
    pub wipe_data: WipeDataMode,
    /// Block abort signals during the critical slot switchover commit window.
    pub block_signals: bool,
}

impl Default for InstallOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            wipe_data: WipeDataMode::Auto,
            block_signals: true,
        }
    }
}

/// Platform-specific policy parameters passed to the shared installer pipeline.
pub struct PlatformInstallConfig<'a> {
    /// USB gadget mode configured inside the patched recovery ramdisk.
    pub recovery_usb_mode: RecoveryUsbMode,
    /// Require recovery_<cur> and recovery_<other> to exist on disk.
    pub require_recovery: bool,
    /// Require boot_<cur> and vendor_boot_<cur> to carry valid Android boot/vendor_boot magics.
    pub check_boot_magics: bool,
    /// Check the full firmware magic table before and after staging the target slot.
    pub check_all_firmware_magics: bool,
    /// GPT attribute byte 54 written to boot_<cur> and boot_<target> during slot switch.
    pub cur_boot_attr54: u8,
    pub target_boot_attr54: u8,
    pub pair_switch_mode: PairSwitchMode,
    /// Optional GPT entry rename applied atomically during slot switchover.
    pub rename_entry: Option<(usize, &'static str)>,
    /// Skip arming --wipe_data BCB regardless of vbmeta key when first-boot provisioning wipes.
    pub force_no_wipe_bcb: bool,
    /// Optional informational message printed when wipe_data is requested under force_no_wipe_bcb.
    pub wipe_skipped_note: Option<&'a str>,
    /// Optional hardware slot-selector controller for multi-unit boot storage.
    pub hw_switch: Option<&'a dyn SlotSwitchControl>,
}

#[derive(Clone, Copy)]
struct RecoveryDescriptorMode {
    has_hash: bool,
    has_chain: bool,
}

struct PreparedInstall {
    cur_slot: BootSlot,
    other_slot: BootSlot,
    wipe_data: bool,
    has_vb_init_hash: bool,
    recovery_mode: RecoveryDescriptorMode,
    init_desc: Option<AvbHashDescInfo>,
    patched_init: Vec<u8>,
    patched_rec: Option<(Vec<u8>, AvbHashDescInfo)>,
    patched_vb: Vec<u8>,
    patched_vbs: Vec<u8>,
    sys_hashtree: AvbHashtreeDescInfo,
    super_target_bytes: u64,
    super_free_bytes: u64,
    super_part_count: usize,
    super_metadata_slots: u32,
}

struct SlotSyncStats {
    updated: usize,
    identical: usize,
    skipped_overridden: usize,
}

fn check_magic_prefix_at(file: &File, part: &PartRef, expected_magic: &[u8]) -> Result<(), String> {
    if part.bytes < expected_magic.len() as u64 {
        return Err(format!(
            "{} too small ({})",
            part.name,
            format_size(part.bytes)
        ));
    }
    let mut buf = vec![0_u8; expected_magic.len()];
    pread_full(file, &mut buf, part.offset)
        .map_err(|err| format!("Failed reading {} magic (errno {err})", part.name))?;
    if buf != expected_magic {
        return Err(format!("{} has invalid magic ({buf:02x?})", part.name));
    }
    Ok(())
}

fn check_abort(
    abort_check: &dyn Fn() -> bool,
    cur_slot: BootSlot,
    stage: &str,
) -> Result<(), String> {
    if abort_check() {
        return Err(format!(
            "Aborted by signal before {stage} (slot {cur_slot} untouched)"
        ));
    }
    Ok(())
}

fn inspect_top_vbmeta_requirements(
    vb_raw: &[u8],
    vb_name: &str,
) -> Result<(bool, RecoveryDescriptorMode), String> {
    check_avb_header_clean(vb_raw, vb_name)?;
    let chains = parse_vbmeta_chain_descs(vb_raw)
        .map_err(|err| format!("{vb_name} chain parse failed: {err}"))?;
    if !chains
        .iter()
        .any(|chain| chain.partition_name == "vbmeta_system")
    {
        return Err(format!(
            "{vb_name} missing required vbmeta_system chain descriptor"
        ));
    }
    let has_vb_init_hash = parse_vbmeta_hash_desc(vb_raw, "init_boot").is_ok();
    let has_rec_hash = parse_vbmeta_hash_desc(vb_raw, "recovery").is_ok();
    let has_rec_chain = chains
        .iter()
        .any(|chain| chain.partition_name == "recovery");
    if has_rec_hash && has_rec_chain {
        return Err(format!(
            "{vb_name} has both HASH and CHAIN descriptors for recovery"
        ));
    }
    Ok((
        has_vb_init_hash,
        RecoveryDescriptorMode {
            has_hash: has_rec_hash,
            has_chain: has_rec_chain,
        },
    ))
}

fn preflight_install(
    slots: &StorageSlotSet,
    ro_files: &[File],
    expected_slot: Option<BootSlot>,
    init_bin: &[u8],
    opts: &InstallOptions,
    cfg: &PlatformInstallConfig<'_>,
) -> Result<PreparedInstall, String> {
    if init_bin.is_empty() {
        return Err("Embedded qhen_init binary is empty".to_owned());
    }

    let cur_slot = slots.active_slot()?;
    let other_slot = cur_slot.other();
    if let Some(running) = expected_slot
        && running != cur_slot
    {
        return Err(format!(
            "Running slot {running} disagrees with GPT active slot {cur_slot}; reboot to settle slot change"
        ));
    }

    if cfg.pair_switch_mode == PairSwitchMode::AllPairsGuidAndActiveBit {
        let inconsistent = slots.inconsistent_pairs(cur_slot);
        if !inconsistent.is_empty() {
            let detail: Vec<String> = inconsistent
                .iter()
                .map(|(base, owner)| format!("{base}: {owner:?}"))
                .collect();
            return Err(format!(
                "Inconsistent multi-disk slotted pair ownership (expected {cur_slot}): {}",
                detail.join(", ")
            ));
        }
    }

    let cur_boot_idx = slots
        .boot_gpt()
        .boot_entry_idx(cur_slot)
        .ok_or("Missing cur boot")?;
    let cur_boot_attr = SlotAttr(slots.boot_gpt().entry_attr54(cur_boot_idx));
    if !cur_boot_attr.is_active_healthy() {
        return Err(format!(
            "Active slot boot{cur_slot} is not healthy (attr54: 0x{:02x}, p: {}, a: {}, t: {}, s: {}, u: {})",
            cur_boot_attr.0,
            cur_boot_attr.priority(),
            u8::from(cur_boot_attr.is_active()),
            cur_boot_attr.retries(),
            u8::from(cur_boot_attr.is_successful()),
            u8::from(cur_boot_attr.is_unbootable()),
        ));
    }
    slots.check_slot_boot_abl_guids(cur_slot)?;
    slots.ensure_disks_writable(true)?;
    slots.check_misc_vab_clean(ro_files)?;

    if let Some(ctrl) = cfg.hw_switch {
        let exp_hw_id = ctrl.target_id_for_slot(cur_slot);
        ctrl.verify_writable_open()?;
        let active_hw_id = ctrl.read_consistent()?;
        if active_hw_id != exp_hw_id {
            return Err(format!(
                "Hardware slot selector is {active_hw_id}, expected {exp_hw_id} for active slot {cur_slot}"
            ));
        }
        println!(
            "[+] Verified hardware slot selector: {active_hw_id} ({})",
            ctrl.describe()
        );
    }
    if !slots.unpaired.is_empty() {
        println!(
            "[!] Leaving known unpaired partition(s) untouched: {}",
            slots.unpaired.join(", ")
        );
    }

    println!("[*] Verifying active slot {cur_slot} firmware magics and AVB chain...");
    if cfg.check_all_firmware_magics {
        slots.check_slot_firmware_magics(ro_files, cur_slot)?;
    } else if cfg.check_boot_magics {
        let boot_part = slots
            .find_part(&cur_slot.partition_name("boot"))
            .ok_or("Missing current boot partition")?;
        check_magic_prefix_at(&ro_files[boot_part.disk_idx], boot_part, BOOT_IMAGE_MAGIC)?;
        let vboot_part = slots
            .find_part(&cur_slot.partition_name("vendor_boot"))
            .ok_or("Missing current vendor_boot partition")?;
        check_magic_prefix_at(
            &ro_files[vboot_part.disk_idx],
            vboot_part,
            VENDOR_BOOT_IMAGE_MAGIC,
        )?;
    }
    let active_avb_policy = AvbVerifyPolicy {
        expected_top_pubkey: None,
        expected_top_rollback: None,
        expected_chains: &[],
        require_super_backup_match: false,
    };
    let active_avb = verify_slot_avb_chain(&(&*slots, ro_files), cur_slot, &active_avb_policy)
        .map_err(|err| format!("Active slot {cur_slot} AVB preflight failed: {err}"))?;
    println!(
        "[+] Active slot {cur_slot} AVB OK (key: {}, rollback: {}, hashes: {}, chains: {}, hashtrees: {})",
        describe_avb_pubkey(&active_avb.top_pubkey_sha256_hex),
        active_avb.top_rollback_index,
        active_avb.hash_count,
        active_avb.chain_count,
        active_avb.hashtree_count,
    );

    let super_part = slots.super_part();
    if !super_part.offset.is_multiple_of(LP_SECTOR_SIZE) {
        return Err(format!(
            "super offset 0x{:x} is not sector-aligned",
            super_part.offset
        ));
    }
    let super_file = &ro_files[super_part.disk_idx];
    let lp_geom = lp_read_geometry_at(super_file, super_part.offset)
        .map_err(|err| format!("Failed reading super LP geometry: {err}"))?;
    let lp_meta = lp_parse_slot_metadata_at(super_file, super_part.offset, &lp_geom, cur_slot)
        .map_err(|err| format!("Failed reading super LP slot {cur_slot}: {err}"))?;
    let super_parts =
        collect_super_source_parts(&lp_meta, cur_slot, super_part.offset / LP_SECTOR_SIZE)?;
    let super_active_bytes = super_parts
        .iter()
        .try_fold(0_u64, |acc, part| acc.checked_add(part.bytes))
        .ok_or_else(|| "super active size overflow".to_owned())?;
    let super_free_bytes = lp_query_free_super_bytes(&lp_meta, super_part.bytes, other_slot);

    let vb_part = slots
        .find_part(&cur_slot.partition_name("vbmeta"))
        .ok_or("Missing current vbmeta")?;
    let vb_other_part = slots
        .find_part(&other_slot.partition_name("vbmeta"))
        .ok_or("Missing target vbmeta")?;
    if vb_part.bytes < MIN_TOP_VBMETA_BYTES || vb_other_part.bytes < MIN_TOP_VBMETA_BYTES {
        return Err(format!(
            "{}/{} too small (need >= {MIN_TOP_VBMETA_BYTES} B)",
            vb_part.name, vb_other_part.name
        ));
    }
    let vb_raw = read_part_cold(&ro_files[vb_part.disk_idx], vb_part, MAX_VBMETA_BYTES)?;
    let (has_vb_init_hash, recovery_mode) =
        inspect_top_vbmeta_requirements(&vb_raw, &vb_part.name)?;

    let vb_info = check_avb_header_clean(&vb_raw, &vb_part.name)?;
    let source_already_testkey = vb_info.pubkey_sha256_hex == AOSP_TESTKEY_RSA4096_SHA256;
    let effective_wipe_data = if cfg.force_no_wipe_bcb {
        if opts.wipe_data == WipeDataMode::Always
            && let Some(note) = cfg.wipe_skipped_note
        {
            println!("{note}");
        }
        false
    } else {
        let (arm_wipe, wipe_auto_skipped) = match opts.wipe_data {
            WipeDataMode::Auto => (!source_already_testkey, source_already_testkey),
            WipeDataMode::Always => (true, false),
        };
        if wipe_auto_skipped {
            println!(
                "[+] {} is already signed with AOSP testkey_rsa4096; skipping recovery --wipe_data BCB",
                vb_part.name
            );
        }
        arm_wipe
    };
    if effective_wipe_data {
        let misc = slots.misc_part();
        let misc_disk = &slots.disks[misc.disk_idx];
        if misc_disk.read_only {
            return Err(format!(
                "misc disk {} is marked read-only in sysfs; cannot arm recovery --wipe_data BCB",
                misc_disk.path.display()
            ));
        }
        if misc.bytes < MISC_BCB_BYTES as u64 {
            return Err(format!(
                "misc partition is too small for BCB ({} bytes, need at least {MISC_BCB_BYTES})",
                misc.bytes
            ));
        }
    }

    let vbs_part = slots
        .find_part(&cur_slot.partition_name("vbmeta_system"))
        .ok_or("Missing current vbmeta_system")?;
    let vbs_other_part = slots
        .find_part(&other_slot.partition_name("vbmeta_system"))
        .ok_or("Missing target vbmeta_system")?;
    if vbs_part.bytes < MIN_VBMETA_SYSTEM_BYTES || vbs_other_part.bytes < MIN_VBMETA_SYSTEM_BYTES {
        return Err(format!(
            "{}/{} too small (need >= {MIN_VBMETA_SYSTEM_BYTES} B)",
            vbs_part.name, vbs_other_part.name
        ));
    }
    let vbs_raw = read_part_cold(&ro_files[vbs_part.disk_idx], vbs_part, MAX_VBMETA_BYTES)?;
    let _vbs_info = check_avb_header_clean(&vbs_raw, &vbs_part.name)?;

    let sys_src = super_parts
        .iter()
        .find(|part| part.base_name == "system")
        .ok_or_else(|| {
            format!(
                "Missing {} in super metadata",
                cur_slot.partition_name("system")
            )
        })?;
    if sys_src.bytes == 0 {
        return Err(format!(
            "{} in super metadata is empty (0 B)",
            cur_slot.partition_name("system")
        ));
    }
    let (_orig_rb, sys_hashtree) = parse_vbmeta_system_hashtree(&vbs_raw).map_err(|err| {
        format!(
            "{} missing system HASHTREE descriptor: {err}",
            vbs_part.name
        )
    })?;
    let target_vbs_name = other_slot.partition_name("vbmeta_system");
    let vbs_blob = resign_vbmeta_system_zero_rollback(
        &vbs_raw,
        &[],
        &[],
        vbs_other_part.bytes,
        &target_vbs_name,
    )?;
    let vbs_blob_len = vbs_blob.len();
    let patched_vbs = pad_to_partition(&vbs_blob, vbs_other_part.bytes, &target_vbs_name)?;
    let target_sys_name = other_slot.partition_name("system");
    println!(
        "[+] Keeping {target_sys_name} verbatim ({}); prepared {target_vbs_name} (RSA-4096, size: {}, rollback: 0)",
        format_size(sys_src.bytes),
        format_size(vbs_blob_len as u64),
    );

    let init_part = slots
        .find_part(&cur_slot.partition_name("init_boot"))
        .ok_or("Missing current init_boot")?;
    let init_other_part = slots
        .find_part(&other_slot.partition_name("init_boot"))
        .ok_or("Missing target init_boot")?;
    println!(
        "[*] Preparing patched {} (embedding qhen_init: {})...",
        init_other_part.name,
        format_size(init_bin.len() as u64)
    );
    let raw_init = read_part_cold(
        &ro_files[init_part.disk_idx],
        init_part,
        MAX_INIT_BOOT_BYTES,
    )?;
    let (patched_init_raw, init_ram_sz, init_desc) = prepare_patched_init_boot(
        raw_init,
        init_bin,
        has_vb_init_hash,
        &vb_part.name,
        &init_part.name,
    )?;
    let patched_init = pad_to_partition(
        &patched_init_raw,
        init_other_part.bytes,
        &init_other_part.name,
    )?;
    println!(
        "[+] Prepared {} (ramdisk: {})",
        init_other_part.name,
        format_size(u64::from(init_ram_sz))
    );

    let rec_cur_name = cur_slot.partition_name("recovery");
    let rec_other_name = other_slot.partition_name("recovery");
    let rec_cur_opt = slots.find_part(&rec_cur_name);
    let rec_other_opt = slots.find_part(&rec_other_name);
    if (cfg.require_recovery || recovery_mode.has_hash || recovery_mode.has_chain)
        && (rec_cur_opt.is_none() || rec_other_opt.is_none())
    {
        return Err(format!(
            "Missing required recovery partition {rec_cur_name}/{rec_other_name}"
        ));
    }
    if rec_cur_opt.is_some() != rec_other_opt.is_some() {
        return Err(format!(
            "Asymmetric recovery GPT presence ({rec_cur_name} vs {rec_other_name})"
        ));
    }
    let patched_rec = if let (Some(rec_part), Some(rec_other_part)) = (rec_cur_opt, rec_other_opt) {
        check_magic_prefix_at(&ro_files[rec_part.disk_idx], rec_part, BOOT_IMAGE_MAGIC)?;
        let raw_rec = read_part_cold(&ro_files[rec_part.disk_idx], rec_part, MAX_RECOVERY_BYTES)?;
        if recovery_mode.has_chain {
            parse_avb_footer_header_info_any(&raw_rec)
                .map_err(|err| format!("{}: unreadable AVBf footer: {err}", rec_part.name))?;
        }
        println!(
            "[*] Preparing patched {} (RSA-4096, rollback: 0)...",
            rec_other_part.name
        );
        let (rec_buf_raw, rec_outcome, rec_desc) = prepare_patched_recovery(
            raw_rec,
            cfg.recovery_usb_mode,
            recovery_mode.has_chain,
            &rec_part.name,
        )?;
        let rec_buf = pad_to_partition(&rec_buf_raw, rec_other_part.bytes, &rec_other_part.name)?;
        println!(
            "[+] Prepared {} (otacerts: {} -> {} B, rollback: 0)",
            rec_other_part.name, rec_outcome.orig_zip_len, rec_outcome.new_zip_len
        );
        Some((rec_buf, rec_desc))
    } else {
        None
    };

    let mut hash_replacements = Vec::new();
    if has_vb_init_hash && let Some(ref desc) = init_desc {
        hash_replacements.push(desc.clone());
    }
    if recovery_mode.has_hash
        && let Some((_, ref desc)) = patched_rec
    {
        hash_replacements.push(desc.clone());
    }
    let mut chain_pubkeys: Vec<(&str, &[u8])> =
        vec![("vbmeta_system", &TESTKEY_RSA4096_AVB_PUBKEY)];
    if recovery_mode.has_chain {
        chain_pubkeys.push(("recovery", &TESTKEY_RSA4096_AVB_PUBKEY));
    }

    let target_vb_name = other_slot.partition_name("vbmeta");
    let vb_blob = resign_top_vbmeta_testkey_zero_rollback(
        &vb_raw,
        &hash_replacements,
        &chain_pubkeys,
        vb_other_part.bytes,
        &target_vb_name,
    )?;
    let patched_vb = pad_to_partition(&vb_blob, vb_other_part.bytes, &target_vb_name)?;
    println!(
        "[+] Prepared {} (RSA-4096, size: {}, rollback: 0)",
        target_vb_name,
        format_size(vb_blob.len() as u64),
    );

    Ok(PreparedInstall {
        cur_slot,
        other_slot,
        wipe_data: effective_wipe_data,
        has_vb_init_hash,
        recovery_mode,
        init_desc,
        patched_init,
        patched_rec,
        patched_vb,
        patched_vbs,
        sys_hashtree,
        super_target_bytes: super_active_bytes,
        super_free_bytes,
        super_part_count: super_parts.len(),
        super_metadata_slots: lp_geom.metadata_slot_count,
    })
}

fn open_rw_cached<'a>(
    cache: &'a mut BTreeMap<usize, File>,
    slots: &StorageSlotSet,
    disk_idx: usize,
) -> Result<&'a File, String> {
    if !cache.contains_key(&disk_idx) {
        let path = &slots.disks[disk_idx].path;
        let file = open_sync_rw(path)
            .map_err(|err| format!("Cannot open {} rw (errno {err})", path.display()))?;
        cache.insert(disk_idx, file);
    }
    Ok(&cache[&disk_idx])
}

fn write_part_verified(
    rw_file: &File,
    part: &PartRef,
    data: &[u8],
    chunk_bytes: usize,
) -> Result<(), String> {
    write_verified_partition_range(
        rw_file,
        part.offset,
        part.bytes,
        data,
        chunk_bytes,
        &part.name,
    )
}

fn sync_inactive_firmware(
    slots: &StorageSlotSet,
    ro_files: &[File],
    plan: &PreparedInstall,
    abort_check: &dyn Fn() -> bool,
) -> Result<SlotSyncStats, String> {
    let mut stats = SlotSyncStats {
        updated: 0,
        identical: 0,
        skipped_overridden: 0,
    };
    let is_overridden =
        |base: &str| matches!(base, "init_boot" | "recovery" | "vbmeta" | "vbmeta_system");
    let mut to_sync: Vec<_> = slots
        .pairs
        .iter()
        .filter(|pair| !is_overridden(&pair.base))
        .collect();
    to_sync.sort_by(|left, right| left.base.cmp(&right.base));
    stats.skipped_overridden = slots.pairs.len() - to_sync.len();
    let total = to_sync.len();
    println!(
        "[*] Syncing {total} A/B partition pairs ({} -> {}, skipping {} overridden)...",
        plan.cur_slot, plan.other_slot, stats.skipped_overridden
    );

    for (idx, pair) in to_sync.into_iter().enumerate() {
        check_abort(
            abort_check,
            plan.cur_slot,
            &format!("syncing {}", pair.base),
        )?;
        let (src, dst) = pair.src_dst(plan.cur_slot);
        if src.disk_idx == dst.disk_idx && src.offset == dst.offset {
            return Err(format!("Refusing self-copy for {}", pair.base));
        }
        println!(
            "[{}/{total}] Checking {} -> {} ({})...",
            idx + 1,
            src.name,
            dst.name,
            format_size(src.bytes)
        );
        let dst_path = slots.disks[dst.disk_idx].path.clone();
        let copied = sync_fd_extent_verified(
            &ro_files[src.disk_idx],
            src.offset,
            &ro_files[dst.disk_idx],
            dst.offset,
            src.bytes,
            move || open_sync_rw(&dst_path).map_err(AvbError::Io),
        )
        .map_err(|err| format!("Failed syncing {} -> {}: {err}", src.name, dst.name))?;
        if copied {
            flush_by_name_cache(&dst.name);
            stats.updated += 1;
            println!("    updated");
        } else {
            stats.identical += 1;
            println!("    identical, skipped");
        }
    }
    Ok(stats)
}

fn sync_super_slot(
    super_rw: &File,
    super_part: &PartRef,
    cur_slot: BootSlot,
    other_slot: BootSlot,
    abort_check: &dyn Fn() -> bool,
) -> Result<bool, String> {
    println!(
        "[*] Syncing super dynamic partitions {cur_slot} -> {other_slot} (sharing read-only extents verbatim)..."
    );

    let mut writer = SuperSlotWriter::init_at(
        super_rw,
        super_part.offset,
        super_part.bytes,
        cur_slot,
        other_slot,
    )
    .map_err(|err| format!("Failed initializing super slot writer (errno {err})"))?;
    let cur_parts = collect_super_source_parts(
        writer.active_meta(),
        cur_slot,
        super_part.offset / LP_SECTOR_SIZE,
    )?;

    for part in &cur_parts {
        writer
            .clone_active_partition(&part.base_name)
            .map_err(|err| format!("Failed cloning super {} (errno {err})", part.base_name))?;
    }

    check_abort(abort_check, cur_slot, "committing super metadata")?;
    writer.commit_metadata().map_err(|err| {
        format!("Failed committing super slot {other_slot} metadata (errno {err})")
    })?;
    let modified = writer.allocated_new_bytes() > 0 || writer.metadata_written();
    if modified {
        flush_block_fd(super_rw);
        flush_by_name_cache("super");
        for part in &cur_parts {
            flush_by_name_cache(&other_slot.partition_name(&part.base_name));
        }
    }
    let meta_verb = if writer.metadata_written() {
        "Committed super slot"
    } else {
        "Super metadata already up to date for slot"
    };
    println!(
        "[+] {meta_verb} {other_slot} (shared: {}, all other slots unchanged)",
        format_size(writer.shared_bytes()),
    );
    drop(writer);

    Ok(modified)
}

/// Syncs active slot firmware to the inactive slot, stages patched init_boot (embedding
/// init_bin), optional patched recovery, shared read-only super partitions, and RSA-4096-signed
/// AVB with rollback_index 0, cold-verifies the target AVB chain, and switches slots atomically.
pub fn install_with_init_and_abort(
    slots: &mut StorageSlotSet,
    expected_slot: Option<BootSlot>,
    init_bin: &[u8],
    opts: InstallOptions,
    cfg: PlatformInstallConfig<'_>,
    abort_check: &dyn Fn() -> bool,
) -> Result<(), String> {
    let ro_files = slots.open_all_ro()?;
    let plan = preflight_install(slots, &ro_files, expected_slot, init_bin, &opts, &cfg)?;

    println!(
        "[+] Preflight OK: {} -> {} (pairs: {}, super: {} partitions / {}, free: {}, lp_slots: {}, boot_attr54: 0x{:02x}, wipe_data: {})",
        plan.cur_slot,
        plan.other_slot,
        slots.pairs.len(),
        plan.super_part_count,
        format_size(plan.super_target_bytes),
        format_size(plan.super_free_bytes),
        plan.super_metadata_slots,
        cfg.target_boot_attr54,
        plan.wipe_data,
    );
    if opts.dry_run {
        println!("[+] Dry run complete; no bytes were written to storage");
        return Ok(());
    }

    let sync_stats = sync_inactive_firmware(slots, &ro_files, &plan, abort_check)?;
    println!(
        "[+] Synced firmware {} -> {} (updated: {}, identical: {}, patched_next: {})",
        plan.cur_slot,
        plan.other_slot,
        sync_stats.updated,
        sync_stats.identical,
        sync_stats.skipped_overridden,
    );
    check_abort(abort_check, plan.cur_slot, "syncing super")?;

    let mut rw_cache: BTreeMap<usize, File> = BTreeMap::new();
    let super_part = slots.super_part().clone();
    let super_modified = {
        let super_rw = open_rw_cached(&mut rw_cache, slots, super_part.disk_idx)?;
        sync_super_slot(
            super_rw,
            &super_part,
            plan.cur_slot,
            plan.other_slot,
            abort_check,
        )?
    };
    if !super_modified {
        rw_cache.remove(&super_part.disk_idx);
    }

    let write_stage = |rw_cache: &mut BTreeMap<usize, File>,
                       base: &str,
                       data: &[u8],
                       chunk_bytes: usize|
     -> Result<(), String> {
        let name = plan.other_slot.partition_name(base);
        check_abort(abort_check, plan.cur_slot, &format!("writing {name}"))?;
        let part = slots
            .find_part(&name)
            .ok_or_else(|| format!("Missing {name}"))?
            .clone();
        if data.len() as u64 != part.bytes {
            return Err(format!(
                "{name}: prepared size ({}) != partition size ({})",
                format_size(data.len() as u64),
                format_size(part.bytes)
            ));
        }
        println!("[*] Checking {name}...");
        let compare_chunk = chunk_bytes.min(PART_COMPARE_MAX_CHUNK_BYTES);
        let unchanged =
            fd_range_matches_bytes_cold(&ro_files[part.disk_idx], part.offset, data, compare_chunk)
                .map_err(|errno| format!("Failed comparing {name} (errno {errno})"))?;
        if unchanged {
            println!("    identical, skipped");
            return Ok(());
        }
        println!("[*] Writing and verifying {name}...");
        let rw_file = open_rw_cached(rw_cache, slots, part.disk_idx)?;
        write_part_verified(rw_file, &part, data, chunk_bytes)
    };

    write_stage(
        &mut rw_cache,
        "init_boot",
        &plan.patched_init,
        INIT_WRITE_CHUNK_BYTES,
    )?;
    let rec_desc = if let Some((ref rec_buf, ref desc)) = plan.patched_rec {
        write_stage(
            &mut rw_cache,
            "recovery",
            rec_buf,
            RECOVERY_WRITE_CHUNK_BYTES,
        )?;
        Some(desc)
    } else {
        None
    };
    write_stage(
        &mut rw_cache,
        "vbmeta_system",
        &plan.patched_vbs,
        VBMETA_WRITE_CHUNK_BYTES,
    )?;
    write_stage(
        &mut rw_cache,
        "vbmeta",
        &plan.patched_vb,
        VBMETA_WRITE_CHUNK_BYTES,
    )?;

    for file in rw_cache.values() {
        file.sync_all()
            .map_err(|err| format!("Failed syncing block device before verify: {err}"))?;
        flush_block_fd(file);
    }
    drop(rw_cache);

    println!(
        "[*] Running cold AVB chain verification on inactive slot {}...",
        plan.other_slot
    );
    let mut expected_chains = vec![ExpectedChain {
        partition_name: "vbmeta_system",
        pubkey: &TESTKEY_RSA4096_AVB_PUBKEY,
        rollback_index: Some(0),
    }];
    if plan.recovery_mode.has_chain {
        expected_chains.push(ExpectedChain {
            partition_name: "recovery",
            pubkey: &TESTKEY_RSA4096_AVB_PUBKEY,
            rollback_index: Some(0),
        });
    }
    let policy = AvbVerifyPolicy {
        expected_top_pubkey: Some(&TESTKEY_RSA4096_AVB_PUBKEY),
        expected_top_rollback: Some(0),
        expected_chains: &expected_chains,
        require_super_backup_match: true,
    };
    let verified = verify_slot_avb_chain(&(&*slots, &ro_files[..]), plan.other_slot, &policy)?;
    let vbs_name = plan.other_slot.partition_name("vbmeta_system");
    let vbs_part = slots
        .find_part(&vbs_name)
        .ok_or_else(|| format!("Missing {vbs_name}"))?;
    let cold_vbs = read_part_cold(&ro_files[vbs_part.disk_idx], vbs_part, MAX_VBMETA_BYTES)?;
    let (_rb, cold_ht) = parse_vbmeta_system_hashtree(&cold_vbs)
        .map_err(|err| format!("{vbs_name}: failed reparsing cold system hashtree: {err}"))?;
    if cold_ht != plan.sys_hashtree {
        return Err(format!(
            "{vbs_name}: cold system HASHTREE descriptor does not match written system"
        ));
    }
    let vb_name = plan.other_slot.partition_name("vbmeta");
    let vb_part = slots
        .find_part(&vb_name)
        .ok_or_else(|| format!("Missing {vb_name}"))?;
    let cold_vb = read_part_cold(&ro_files[vb_part.disk_idx], vb_part, MAX_VBMETA_BYTES)?;
    verify_patched_top_vbmeta_blob(
        &cold_vb,
        &vb_name,
        &[
            (
                "init_boot",
                plan.has_vb_init_hash
                    .then_some(plan.init_desc.as_ref())
                    .flatten(),
            ),
            (
                "recovery",
                plan.recovery_mode.has_hash.then_some(rec_desc).flatten(),
            ),
        ],
        &[
            ("vbmeta_system", true),
            ("recovery", plan.recovery_mode.has_chain),
        ],
    )?;
    if cfg.check_all_firmware_magics {
        slots.check_slot_firmware_magics(&ro_files, plan.other_slot)?;
    }
    drop(ro_files);
    println!(
        "[+] Cold AVB OK on {} (key: {}, rollback: {}, hashes: {}, chains: {}, hashtrees: {})",
        plan.other_slot,
        describe_avb_pubkey(AOSP_TESTKEY_RSA4096_SHA256),
        verified.top_rollback_index,
        verified.hash_count,
        verified.chain_count,
        verified.hashtree_count,
    );

    check_abort(abort_check, plan.cur_slot, "atomic slot switchover")?;
    let expect_cur_hw_id = cfg
        .hw_switch
        .map(|ctrl| ctrl.target_id_for_slot(plan.cur_slot));
    let target_hw_id = cfg
        .hw_switch
        .map(|ctrl| ctrl.target_id_for_slot(plan.other_slot));
    if let (Some(cur_id), Some(tgt_id)) = (expect_cur_hw_id, target_hw_id) {
        println!(
            "[*] Switching hardware slot selector ({cur_id} -> {tgt_id}) and GPTs ({} -> {})...",
            plan.cur_slot, plan.other_slot,
        );
    } else if let Some((_, new_name)) = cfg.rename_entry {
        println!(
            "[*] Switching slot {} -> {} and renaming vbmeta_a -> {new_name}...",
            plan.cur_slot, plan.other_slot,
        );
    } else {
        println!(
            "[*] Switching slot {} -> {}...",
            plan.cur_slot, plan.other_slot
        );
    }
    slots.switch_active_slot_full(
        cfg.hw_switch,
        CoreSlotSwitchPlan {
            cur_slot: plan.cur_slot,
            target_slot: plan.other_slot,
            cur_boot_attr54: cfg.cur_boot_attr54,
            target_boot_attr54: cfg.target_boot_attr54,
            expect_cur_hw_id,
            require_all_pairs_on_cur: cfg.pair_switch_mode
                == PairSwitchMode::AllPairsGuidAndActiveBit,
            block_signals: opts.block_signals,
        },
        cfg.pair_switch_mode,
        cfg.rename_entry,
        |_disk_idx, gpt| gpt.commit_and_verify().map_err(|err| err.to_string()),
    )?;

    if let Some(tgt_id) = target_hw_id {
        println!(
            "[+] Armed slot {} (hw_selector: {tgt_id}, boot{}: 0x{:02x}, fallback boot{}: 0x{:02x})",
            plan.other_slot,
            plan.other_slot,
            cfg.target_boot_attr54,
            plan.cur_slot,
            cfg.cur_boot_attr54,
        );
    } else {
        println!(
            "[+] Atomically switched active slot {} -> {} (boot{}: 0x{:02x})",
            plan.cur_slot, plan.other_slot, plan.other_slot, cfg.target_boot_attr54,
        );
    }
    if plan.wipe_data {
        arm_wipe_data_bcb(slots, plan.other_slot, target_hw_id)?;
    }
    Ok(())
}

fn arm_wipe_data_bcb(
    slots: &StorageSlotSet,
    target_slot: BootSlot,
    target_hw_id: Option<u8>,
) -> Result<(), String> {
    let misc = slots.misc_part();
    let misc_path = &slots.disks[misc.disk_idx].path;
    let label = misc_path.display().to_string();
    let slot_note = match target_hw_id {
        Some(hw_id) => format!("Slot {target_slot} (hw_selector: {hw_id}) is ALREADY armed"),
        None => format!("Slot {target_slot} is ALREADY active"),
    };
    let misc_rw = open_sync_rw(misc_path).map_err(|errno| {
        format!(
            "Failed to arm recovery --wipe_data BCB in misc ({label}): open rw: {}. \
             {slot_note} and was NOT rolled back; wipe /data and /metadata manually via \
             recovery before rebooting",
            std::io::Error::from_raw_os_error(errno),
        )
    })?;
    arm_wipe_data_bcb_at(&misc_rw, misc.offset, &label, &slot_note)
}
