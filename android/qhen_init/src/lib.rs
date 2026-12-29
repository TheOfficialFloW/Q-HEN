//! Early-boot PID 1 init shim library for PlayStation Portal.

pub mod early_sys;
pub mod keys;
pub mod modules;
pub mod platform;
pub mod recovery_boot;

use std::path::Path;

use qhen_sys::{Platform, reboot_device, sleep_ms, sync_filesystems};

pub use crate::early_sys::is_executable_file;
use crate::early_sys::{
    close_fds_from, exec_recovery_init, exec_stock_init, exit_pid1, mkdir_p, mknod_dev, mount_fs,
    rebind_stdio_dev_null, umount_path,
};
use crate::keys::detect_volume_up_held;
use crate::modules::{
    ModuleState, load_restart_modules, load_storage_modules, load_trigger_modules_into,
};
use crate::platform::detect_init_platform;
pub use crate::platform::profiles::*;
pub use crate::platform::{DEFAULT_RESTART_MODULES, InitProfile};
use crate::recovery_boot::prepare_direct_recovery_boot;

/// Path to the preserved stock first-stage init binary in init_boot.
const STOCK_INIT_PATH: &str = "/init.stock";

/// Target PID 1 binary for teardown_mounts_and_exec.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitTarget {
    Stock,
    Recovery,
}

/// Mounts early virtual filesystems required to read devicetree, sample Volume Up, and discover
/// storage disks. Only populates device nodes inside /dev when the tmpfs mount succeeded so
/// rootfs stays clean.
pub fn setup_early_mounts() -> bool {
    mkdir_p("/dev", 0o755);
    mkdir_p("/sys", 0o755);
    mkdir_p("/proc", 0o755);
    let dev_mounted = mount_fs("tmpfs", "/dev", "tmpfs", Some("mode=0755")).is_ok();
    let sys_mounted = mount_fs("sysfs", "/sys", "sysfs", None).is_ok();
    let proc_mounted = mount_fs("proc", "/proc", "proc", None).is_ok();
    if dev_mounted {
        // Standard Linux character device numbers for null (1:3) and console (5:1).
        let _ = mknod_dev("/dev/null", false, 0o666, 1, 3);
        let _ = mknod_dev("/dev/console", false, 0o600, 5, 1);
        rebind_stdio_dev_null();
    }
    dev_mounted && sys_mounted && proc_mounted
}

/// Closes stray descriptors, unmounts early virtual filesystems, and execs target.
/// Returns only if execv fails.
fn teardown_mounts_and_exec(target: InitTarget) {
    close_fds_from(3, 1024);
    umount_path("/sys", true);
    umount_path("/proc", true);
    // Detach fallback lets /dev unmount immediately while stdio stays bound to the detached null.
    umount_path("/dev", true);

    let _ = match target {
        InitTarget::Stock => exec_stock_init(),
        InitTarget::Recovery => exec_recovery_init(),
    };
}

fn attempt_reboot() {
    sync_filesystems();
    sleep_ms(50);
    reboot_device();
}

/// Reboots via built-in PSCI first, tries loading only restart_modules if reboot() returns, and
/// finally exits PID 1 to force a kernel panic reset (CONFIG_PANIC_TIMEOUT=-1).
pub fn reboot_to_fallback(module_state: Option<&mut ModuleState>, restart_modules: &[&str]) -> ! {
    attempt_reboot();
    match module_state {
        Some(state) => load_restart_modules(state, restart_modules),
        None => {
            let mut state = ModuleState::from_rootfs();
            load_restart_modules(&mut state, restart_modules);
        }
    }
    attempt_reboot();
    exit_pid1();
}

fn run_direct_recovery(profile: &InitProfile, module_state: &mut ModuleState) {
    let (used_full_fallback, target) = load_storage_modules(module_state, profile);
    if let Some(target) = target
        && prepare_direct_recovery_boot(profile, &target).is_ok()
    {
        teardown_mounts_and_exec(InitTarget::Recovery);
        reboot_to_fallback(Some(module_state), profile.restart_modules);
    }
    // Reboot rather than handing a broadened fallback module state (or missing /init.stock) to init.
    if used_full_fallback || !is_executable_file(Path::new(STOCK_INIT_PATH)) {
        reboot_to_fallback(Some(module_state), profile.restart_modules);
    }
}

/// Continues normal boot with early mounts active and an already-initialized ModuleState.
fn run_boot_with_state(profile: &InitProfile, module_state: &mut ModuleState) -> ! {
    if !is_executable_file(Path::new(STOCK_INIT_PATH)) {
        reboot_to_fallback(Some(module_state), profile.restart_modules);
    }
    load_trigger_modules_into(module_state, profile);
    if detect_volume_up_held() {
        run_direct_recovery(profile, module_state);
    }
    teardown_mounts_and_exec(InitTarget::Stock);
    reboot_to_fallback(Some(module_state), profile.restart_modules);
}

/// Continues normal boot after setup_early_mounts() has succeeded.
///
/// When platform is None (unknown, ambiguous, or unreadable devicetree), loads zero kernel modules
/// and immediately unmounts and execs /init.stock.
fn run_boot_with_mounts(platform: Option<Platform>) -> ! {
    let Some(platform) = platform else {
        if is_executable_file(Path::new(STOCK_INIT_PATH)) {
            teardown_mounts_and_exec(InitTarget::Stock);
        }
        reboot_to_fallback(None, DEFAULT_RESTART_MODULES);
    };
    let profile = InitProfile::for_platform(platform);
    let mut module_state = ModuleState::from_rootfs();
    run_boot_with_state(profile, &mut module_state);
}

/// Full PID 1 entry point.
pub fn run_boot() -> ! {
    // Check /init.stock before mounting or loading any kernel modules so broken installs fail out.
    if !is_executable_file(Path::new(STOCK_INIT_PATH)) {
        reboot_to_fallback(None, DEFAULT_RESTART_MODULES);
    }

    if !setup_early_mounts() {
        teardown_mounts_and_exec(InitTarget::Stock);
        reboot_to_fallback(None, DEFAULT_RESTART_MODULES);
    }

    let platform = detect_init_platform();
    run_boot_with_mounts(platform);
}
