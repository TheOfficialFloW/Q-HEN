//! Early-boot module profile and eMMC storage discovery for bengal (khaje).

use std::path::{Path, PathBuf};

use qhen_patch::RecoveryUsbMode;
use qhen_sys::Platform;

use super::{DEFAULT_RESTART_MODULES, InitProfile};

// Minimal DT dependency closure for Volume Up on bengal (khaje):
// built-in gpio-keys -> PMIC GPIO (pinctrl-spmi-gpio) -> qcom-spmi-pmic -> spmi-pmic-arb
// -> qcom-mpm. Omits clocks, regulators, interconnects, TLMM, and qpnp-power-on.
const TRIGGER_MODULES: &[&str] = &[
    "/lib/modules/qcom-mpm.ko",
    "/lib/modules/qcom-spmi-pmic.ko",
    "/lib/modules/spmi-pmic-arb.ko",
    "/lib/modules/pinctrl-spmi-gpio.ko",
];

// Minimal DT supplier roots for /soc/sdhci@4744000 (eMMC) on bengal (khaje), loaded strictly on
// Volume Up direct recovery boot (every entry belongs to stock modules.load). Transitive ELF and
// softdep pre: dependencies (including rpm-smd, qcom-mpm, qcom_hwspinlock, smem, qcom-scm,
// gdsc-regulator, clk-qcom, pinctrl-msm, cqhci, and crypto-qti-*) are resolved from modules.dep
// and modules.softdep. Self-contained without TRIGGER_MODULES for qhen_unlock_init.
// Deliberately excludes msm-poweroff, qpnp-power-on, glink_probe, and recovery-only drivers.
const STORAGE_MODULES: &[&str] = &[
    "/lib/modules/qcom-apcs-ipc-mailbox.ko",
    "/lib/modules/qcom_glink_rpm.ko",
    "/lib/modules/rpm-smd-regulator.ko",
    "/lib/modules/clk-smd-rpm.ko",
    "/lib/modules/gcc-khaje.ko",
    "/lib/modules/pinctrl-khaje.ko",
    "/lib/modules/qnoc-bengal.ko",
    "/lib/modules/nvmem_qfprom.ko",
    "/lib/modules/arm_smmu.ko",
    "/lib/modules/sdhci-msm.ko",
];

// Exclude restart/dload, memory-offline, QSEECom, and QRNG drivers when falling back to stock
// modules.load during bengal storage bring-up.
const STORAGE_FALLBACK_SKIP: &[&str] =
    &["msm_poweroff", "mem_offline", "qseecom_dlkm", "qrng_dlkm"];

fn discover_storage(
    sys_block: &Path,
    dev_dir: &Path,
    boot_devices: Option<&str>,
) -> Vec<(PathBuf, PathBuf)> {
    qhen_emmc::discover_emmc_disks_in(sys_block, dev_dir, boot_devices)
        .unwrap_or_default()
        .into_iter()
        .map(|disk| (disk.sysfs_dev, disk.dev_path))
        .collect()
}

/// Early-boot profile for bengal (khaje, eMMC).
pub const PROFILE: InitProfile = InitProfile {
    platform: Platform::Bengal,
    trigger_modules: TRIGGER_MODULES,
    storage_modules: STORAGE_MODULES,
    storage_fallback_skip: STORAGE_FALLBACK_SKIP,
    restart_modules: DEFAULT_RESTART_MODULES,
    recovery_usb_mode: RecoveryUsbMode::HubOnly,
    discover_storage,
};
