//! One-shot early-boot PID 1 NO_AVB unlock shim embedded solely by qhen_unlock (bengal < 8.0.0).
//!
//! Mounts early virtual filesystems, runs the unlock flow (provisions Keymaster RPMB unlock and
//! testkey_rsa4096, wipes metadata/userdata/misc, replaces /init in the booted init_boot partition
//! with qhen_init and re-signs vbmeta, and restores vbmeta_a), and unconditionally reboots.

use qhen_init::modules::ModuleState;
use qhen_init::{BENGAL_PROFILE, DEFAULT_RESTART_MODULES, reboot_to_fallback, setup_early_mounts};
use qhen_sys::WakeLock;
use qhen_unlock_init::unlock::{log_kmsg, run_unlock_flow};

fn main() {
    if !setup_early_mounts() {
        reboot_to_fallback(None, DEFAULT_RESTART_MODULES);
    }

    let _wake = WakeLock::acquire("qhen_unlock_init");
    let mut module_state = ModuleState::from_rootfs();
    if let Err(err) = run_unlock_flow(&mut module_state) {
        log_kmsg(&format!("unlock flow failed: {err}"));
    }
    reboot_to_fallback(Some(&mut module_state), BENGAL_PROFILE.restart_modules);
}
