use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use qhen_emmc::{
    EmmcRpmbGeometry, discover_emmc_disks_in, read_emmc_rpmb_geometry_in, rpmb_read_half_sectors,
};

fn add_fake_emmc(
    sys_block: &Path,
    name: &str,
    sectors: u64,
    read_only: bool,
    device_target: Option<&Path>,
) {
    let disk_dir = sys_block.join(name);
    fs::create_dir_all(&disk_dir).unwrap();
    fs::write(disk_dir.join("size"), format!("{sectors}\n")).unwrap();
    fs::write(disk_dir.join("ro"), if read_only { "1\n" } else { "0\n" }).unwrap();
    fs::write(disk_dir.join("dev"), "179:0\n").unwrap();
    if let Some(target) = device_target {
        fs::create_dir_all(target).unwrap();
        symlink(target, disk_dir.join("device")).unwrap();
    }
}

#[test]
fn discover_emmc_disks_filters_and_sorts() {
    let temp = tempfile::tempdir().unwrap();
    let sys_block = temp.path().join("sys/block");
    let dev_dir = temp.path().join("dev");
    let sdhci0 = temp
        .path()
        .join("sys/devices/platform/soc/4744000.sdhci/mmc_host/mmc0/mmc0:0001");
    let sdhci1 = temp
        .path()
        .join("sys/devices/platform/soc/4784000.sdhci/mmc_host/mmc1/mmc1:0001");

    add_fake_emmc(&sys_block, "mmcblk1", 2048, true, Some(&sdhci1));
    add_fake_emmc(&sys_block, "mmcblk0", 8192, false, Some(&sdhci0));
    add_fake_emmc(&sys_block, "mmcblk2", 0, false, Some(&sdhci0));
    add_fake_emmc(&sys_block, "mmcblk0boot0", 8192, true, Some(&sdhci0));
    add_fake_emmc(&sys_block, "mmcblk0rpmb", 8192, false, Some(&sdhci0));
    add_fake_emmc(&sys_block, "mmcblk0p1", 1024, false, Some(&sdhci0));
    add_fake_emmc(&sys_block, "sda", 8192, false, None);

    let all = discover_emmc_disks_in(&sys_block, &dev_dir, None).unwrap();
    let names: Vec<&str> = all.iter().map(|disk| disk.name.as_str()).collect();
    assert_eq!(names, ["mmcblk0"]);
    assert_eq!(all[0].sectors, 8192);
    assert!(!all[0].read_only);
    assert_eq!(all[0].dev_path, dev_dir.join("mmcblk0"));
    assert_eq!(all[0].sysfs_dev, sys_block.join("mmcblk0/dev"));

    let filtered = discover_emmc_disks_in(&sys_block, &dev_dir, Some("soc/4744000.sdhci")).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "mmcblk0");

    assert!(
        discover_emmc_disks_in(&sys_block, &dev_dir, Some("soc/4784000.sdhci"))
            .unwrap()
            .is_empty()
    );

    fs::write(sys_block.join("mmcblk0/size"), "0\n").unwrap();
    assert!(
        discover_emmc_disks_in(&sys_block, &dev_dir, None)
            .unwrap()
            .is_empty()
    );

    assert!(discover_emmc_disks_in(&temp.path().join("missing"), &dev_dir, None).is_err());
}

#[test]
fn read_rpmb_geometry_and_validate_counts() {
    let temp = tempfile::tempdir().unwrap();
    assert_eq!(read_emmc_rpmb_geometry_in(temp.path()), None);

    fs::write(temp.path().join("raw_rpmb_size_mult"), "0x20\n").unwrap();
    assert_eq!(read_emmc_rpmb_geometry_in(temp.path()), None);

    fs::write(temp.path().join("rel_sectors"), "0x01\n").unwrap();
    assert_eq!(
        read_emmc_rpmb_geometry_in(temp.path()),
        Some(EmmcRpmbGeometry {
            raw_rpmb_size_mult: 0x20,
            rpmb_sectors: 0x2000,
            rel_sectors: 1,
            enhanced: false,
        })
    );

    fs::write(temp.path().join("enhanced_rpmb_supported"), "0x00\n").unwrap();
    assert_eq!(
        read_emmc_rpmb_geometry_in(temp.path()).unwrap().rel_sectors,
        1
    );

    fs::write(temp.path().join("enhanced_rpmb_supported"), "0x01\n").unwrap();
    assert_eq!(
        read_emmc_rpmb_geometry_in(temp.path()),
        Some(EmmcRpmbGeometry {
            raw_rpmb_size_mult: 0x20,
            rpmb_sectors: 0x2000,
            rel_sectors: 0x20,
            enhanced: true,
        })
    );

    // Count bounds are checked before invoking the ioctl.
    assert_eq!(rpmb_read_half_sectors(-1, 0, 0), Err(libc::EINVAL));
    assert_eq!(rpmb_read_half_sectors(-1, 0, 17), Err(libc::EINVAL));
}
