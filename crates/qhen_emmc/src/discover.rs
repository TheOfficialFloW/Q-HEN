//! Sysfs discovery for whole-disk eMMC block devices.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use qhen_sys::{read_sysfs_block_sectors_and_ro, sysfs_path_matches_boot_devices};

/// Primary soldered eMMC block device name under /sys/block.
pub const DEFAULT_EMMC_NAME: &str = "mmcblk0";
/// Default Android eMMC user-data-area block device path.
pub const DEFAULT_EMMC_DEV: &str = "/dev/block/mmcblk0";
/// Early PID 1 eMMC user-data-area block device path under /dev tmpfs.
pub const EARLY_EMMC_DEV: &str = "/dev/mmcblk0";

/// Metadata for a discovered whole-disk eMMC block device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredEmmcDisk {
    pub name: String,
    pub sysfs_dir: PathBuf,
    pub sysfs_dev: PathBuf,
    pub dev_path: PathBuf,
    pub read_only: bool,
    pub sectors: u64,
}

/// Inspect the primary soldered eMMC block device (mmcblk0) under sys_block.
///
/// Returns an empty list while mmcblk0 is absent or zero-length, or when its canonical sysfs
/// device path does not match boot_devices (if supplied). Does not check whether dev_path already
/// exists on disk so early PID 1 callers can create the node from sysfs_dev.
pub fn discover_emmc_disks_in(
    sys_block: &Path,
    dev_dir: &Path,
    boot_devices: Option<&str>,
) -> io::Result<Vec<DiscoveredEmmcDisk>> {
    fs::metadata(sys_block)?;
    let sysfs_dir = sys_block.join(DEFAULT_EMMC_NAME);
    let Some((sectors, read_only)) = read_sysfs_block_sectors_and_ro(&sysfs_dir) else {
        return Ok(Vec::new());
    };

    if let Some(filter) = boot_devices {
        let Ok(resolved) = fs::canonicalize(sysfs_dir.join("device")) else {
            return Ok(Vec::new());
        };
        if !sysfs_path_matches_boot_devices(&resolved, filter) {
            return Ok(Vec::new());
        }
    }

    let sysfs_dev = sysfs_dir.join("dev");
    let dev_path = dev_dir.join(DEFAULT_EMMC_NAME);
    Ok(vec![DiscoveredEmmcDisk {
        name: DEFAULT_EMMC_NAME.to_owned(),
        sysfs_dir,
        sysfs_dev,
        dev_path,
        read_only,
        sectors,
    }])
}
