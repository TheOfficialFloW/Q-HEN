//! Per-platform early-boot module profiles and strict devicetree detection for qhen_init.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use qhen_patch::RecoveryUsbMode;
use qhen_sys::Platform;

/// Linux sysfs path exposing the root devicetree compatible string list.
pub const DT_COMPATIBLE_PATH: &str = "/sys/firmware/devicetree/base/compatible";

/// Minimal restart-handler driver tried only if the built-in PSCI reboot syscall returns.
pub const DEFAULT_RESTART_MODULES: &[&str] = &["/lib/modules/qcom-scm.ko"];

/// Callback returning sorted (sysfs_dev, dev_path) pairs for candidate whole-disk block devices.
pub type StorageDiscoverFn = fn(&Path, &Path, Option<&str>) -> Vec<(PathBuf, PathBuf)>;

/// Static early-boot configuration for one supported hardware platform.
#[derive(Clone, Copy)]
pub struct InitProfile {
    pub platform: Platform,
    pub trigger_modules: &'static [&'static str],
    pub storage_modules: &'static [&'static str],
    pub storage_fallback_skip: &'static [&'static str],
    pub restart_modules: &'static [&'static str],
    pub recovery_usb_mode: RecoveryUsbMode,
    pub discover_storage: StorageDiscoverFn,
}

impl fmt::Debug for InitProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InitProfile")
            .field("platform", &self.platform)
            .field("trigger_modules", &self.trigger_modules)
            .field("storage_modules", &self.storage_modules)
            .field("storage_fallback_skip", &self.storage_fallback_skip)
            .field("restart_modules", &self.restart_modules)
            .field("recovery_usb_mode", &self.recovery_usb_mode)
            .finish()
    }
}

impl PartialEq for InitProfile {
    fn eq(&self, other: &Self) -> bool {
        self.platform == other.platform
            && self.trigger_modules == other.trigger_modules
            && self.storage_modules == other.storage_modules
            && self.storage_fallback_skip == other.storage_fallback_skip
            && self.restart_modules == other.restart_modules
            && self.recovery_usb_mode == other.recovery_usb_mode
    }
}

impl Eq for InitProfile {}

pub mod profiles {
    use super::{DEFAULT_RESTART_MODULES, InitProfile, Platform};
    include!(concat!(env!("OUT_DIR"), "/init_platforms.rs"));
}
pub use profiles::*;

/// Read the live root devicetree compatible property and match it against the strict allowlist.
/// Returns None when sysfs is unreadable, unknown, or ambiguously matches multiple platforms.
pub fn detect_init_platform() -> Option<Platform> {
    let raw = fs::read(DT_COMPATIBLE_PATH).ok()?;
    Platform::from_dt_compatible(&raw)
}
