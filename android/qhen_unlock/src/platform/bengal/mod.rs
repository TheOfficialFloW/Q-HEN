//! Bengal (bengal_515) eMMC unlock and dual-slot installer backend.

pub mod device;

use std::path::Path;

use qhen_avb::rpmb_read_device_info;
use qhen_emmc::{DEFAULT_EMMC_RPMB_DEV, EmmcRpmb};
use qhen_gpt::{BootSlot, GPT_ATTR54_ACTIVE_SUCCESS, GPT_ATTR54_INACTIVE_SUCCESS, GptVerifyMode};
use qhen_init_bin::QHEN_INIT_BIN;
use qhen_patch::RecoveryUsbMode;
use qhen_sys::{
    Platform, abort_signal_number, format_size, install_abort_signal_handlers, reboot_device,
};

use super::UnlockBackend;
use crate::cli::Cli;
use crate::common::read_running_slot;
use crate::install::{
    InstallOptions, PlatformInstallConfig, WipeDataMode, install_with_init_and_abort,
};
use crate::slot_set::{DiskSpec, PairSwitchMode, SlotLoadPolicy, StorageSlotSet};
pub use crate::slot_set::{VBMETA_GPT_ORIG_NAME, VBMETA_GPT_PATCHED_NAME};
use crate::status::{StatusDisplayConfig, print_storage_status};
use device::{
    BengalInstallMode, DEFAULT_DEVICE_PATH, check_live_install_plan, require_android_block_device,
};

/// Embedded static aarch64-unknown-linux-musl PID 1 qhen_unlock_init ELF (bengal < 8.0.0 only).
pub const QHEN_UNLOCK_INIT_BIN: &[u8] = include_bytes!(env!("QHEN_UNLOCK_INIT_BIN"));

const BENGAL_REQUIRED_BASES: &[&str] = &["boot", "init_boot", "vbmeta", "vbmeta_system"];

const BENGAL_LOAD_POLICY: SlotLoadPolicy<'_> = SlotLoadPolicy {
    verify_mode: GptVerifyMode::Recoverable,
    required_bases: BENGAL_REQUIRED_BASES,
    allowed_unpaired: &[],
    required_unit_placements: &[],
    allow_vbmeta_x_rename: true,
};

/// Unlock backend for bengal_515.
pub const BACKEND: UnlockBackend = UnlockBackend {
    platform: Platform::Bengal,
    run,
};

/// Returns the embedded PID 1 shim binary used for the given bengal_515 install mode.
pub const fn init_bin_for_mode(mode: BengalInstallMode) -> &'static [u8] {
    match mode {
        BengalInstallMode::Direct => QHEN_INIT_BIN,
        BengalInstallMode::NoAvbRename => QHEN_UNLOCK_INIT_BIN,
    }
}

fn load_emmc_slot_set(target_path: &Path) -> Result<StorageSlotSet, String> {
    let spec = DiskSpec {
        path: target_path.to_path_buf(),
        unit_id: None,
        read_only: false,
    };
    StorageSlotSet::load_with_policy(&[spec], &BENGAL_LOAD_POLICY)
}

pub fn print_status_at(target_path: &Path, check_rpmb: bool) -> Result<(), String> {
    let slots = load_emmc_slot_set(target_path)?;
    let (vb_name, vb_state) = if slots.vbmeta_renamed() {
        (VBMETA_GPT_PATCHED_NAME, "NO_AVB")
    } else {
        (VBMETA_GPT_ORIG_NAME, "NORMAL")
    };
    let vb_idx = slots.vbmeta_entry_idx().unwrap_or(0);
    let rpmb_info = check_rpmb.then(|| {
        EmmcRpmb::open(Path::new(DEFAULT_EMMC_RPMB_DEV))
            .map_err(|err| err.to_string())
            .and_then(|reader| rpmb_read_device_info(&reader).map_err(|err| err.to_string()))
    });
    let running = read_running_slot().ok().flatten();
    print_storage_status(
        &slots,
        running,
        StatusDisplayConfig {
            embedded_summary: format!(
                "qhen_init ({}), qhen_unlock_init ({})",
                format_size(QHEN_INIT_BIN.len() as u64),
                format_size(QHEN_UNLOCK_INIT_BIN.len() as u64),
            ),
            recovery_usb_mode: Some(RecoveryUsbMode::HubOnly),
            hw_switch: None,
            rpmb_info,
            show_skip_vbmeta_rename: true,
            vbmeta_rename_summary: Some((vb_name, vb_idx, vb_state)),
            cross_disk_pairing_label: None,
        },
    )
}

pub fn print_status(target_path: &Path) -> Result<(), String> {
    require_android_block_device(target_path)?;
    print_status_at(target_path, true)
}

#[allow(clippy::too_many_arguments)]
pub fn install_two_slot_with_full_options(
    dst_path: &Path,
    expected_slot: Option<BootSlot>,
    mode: BengalInstallMode,
    wipe_data: bool,
    dry_run: bool,
    block_signals: bool,
    init_bin: &[u8],
    abort_check: &dyn Fn() -> bool,
) -> Result<(), String> {
    let mut slots = load_emmc_slot_set(dst_path)?;
    let boot_gpt = slots.boot_gpt();
    if boot_gpt.pri_valid() && !boot_gpt.bak_valid() {
        println!(
            "[!] Backup GPT on {} was incomplete and will be repaired",
            dst_path.display()
        );
    } else if !boot_gpt.pri_valid() && boot_gpt.bak_valid() {
        println!(
            "[!] Primary GPT on {} was incomplete and recovered from Backup",
            dst_path.display()
        );
    } else if boot_gpt.repair_needed() {
        println!(
            "[!] Backup GPT differed from Primary on {}; using Primary",
            dst_path.display()
        );
    }

    if slots.vbmeta_renamed() {
        return Err(format!(
            "{VBMETA_GPT_PATCHED_NAME} is already active in GPT of {}",
            dst_path.display()
        ));
    }
    let rename_entry = (mode == BengalInstallMode::NoAvbRename).then(|| {
        let idx = slots
            .vbmeta_entry_idx()
            .expect("vbmeta_a entry resolved during load");
        (idx, VBMETA_GPT_PATCHED_NAME)
    });

    let wipe_mode = if wipe_data {
        WipeDataMode::Always
    } else {
        WipeDataMode::Auto
    };
    let opts = InstallOptions {
        dry_run,
        wipe_data: wipe_mode,
        block_signals,
    };
    let cfg = PlatformInstallConfig {
        recovery_usb_mode: RecoveryUsbMode::HubOnly,
        require_recovery: false,
        check_boot_magics: true,
        check_all_firmware_magics: false,
        cur_boot_attr54: GPT_ATTR54_INACTIVE_SUCCESS,
        target_boot_attr54: GPT_ATTR54_ACTIVE_SUCCESS,
        pair_switch_mode: PairSwitchMode::OwnedPairsOnly,
        rename_entry,
        force_no_wipe_bcb: mode == BengalInstallMode::NoAvbRename,
        wipe_skipped_note: Some(
            "[*] Note: NO_AVB unlock already wipes /data during first-boot provisioning",
        ),
        hw_switch: None,
    };
    install_with_init_and_abort(&mut slots, expected_slot, init_bin, opts, cfg, abort_check)
}

pub fn install_two_slot_with_options(
    dst_path: &Path,
    expected_slot: Option<BootSlot>,
    mode: BengalInstallMode,
    wipe_data: bool,
    init_bin: &[u8],
    abort_check: &dyn Fn() -> bool,
) -> Result<(), String> {
    install_two_slot_with_full_options(
        dst_path,
        expected_slot,
        mode,
        wipe_data,
        false,
        true,
        init_bin,
        abort_check,
    )
}

pub fn install_two_slot_with_abort_and_init(
    dst_path: &Path,
    expected_slot: Option<BootSlot>,
    init_bin: &[u8],
    abort_check: &dyn Fn() -> bool,
) -> Result<(), String> {
    install_two_slot_with_options(
        dst_path,
        expected_slot,
        BengalInstallMode::NoAvbRename,
        false,
        init_bin,
        abort_check,
    )
}

pub fn install_two_slot_for_mode(
    dst_path: &Path,
    expected_slot: Option<BootSlot>,
    mode: BengalInstallMode,
    wipe_data: bool,
) -> Result<(), String> {
    require_android_block_device(dst_path)?;
    install_two_slot_with_options(
        dst_path,
        expected_slot,
        mode,
        wipe_data,
        init_bin_for_mode(mode),
        &|| abort_signal_number() != 0,
    )
}

pub fn install_two_slot(dst_path: &Path, expected_slot: Option<BootSlot>) -> Result<(), String> {
    install_two_slot_for_mode(
        dst_path,
        expected_slot,
        BengalInstallMode::NoAvbRename,
        false,
    )
}

/// Runs the requested qhen_unlock action on a live bengal_515 device.
pub fn run(cli: &Cli) -> Result<(), String> {
    let target_path = Path::new(DEFAULT_DEVICE_PATH);
    require_android_block_device(target_path)?;

    if cli.status {
        return print_status(target_path);
    }

    if !cli.dry_run {
        install_abort_signal_handlers();
    }
    println!("[*] Checking device firmware, RPMB state, and safety invariants...");
    let plan = check_live_install_plan(target_path)?;
    install_two_slot_with_full_options(
        target_path,
        Some(plan.slot),
        plan.mode,
        cli.wipe,
        cli.dry_run,
        true,
        init_bin_for_mode(plan.mode),
        &|| abort_signal_number() != 0,
    )?;
    if !cli.dry_run && !cli.no_reboot {
        println!("[*] Syncing filesystems and rebooting...");
        reboot_device();
    } else if !cli.dry_run {
        println!("[+] Reboot skipped (--no-reboot)");
    }
    Ok(())
}
