use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::str::FromStr;

use qhen_sys::*;
use tempfile::TempDir;

#[test]
fn platform_names_and_parsing() {
    assert!(Platform::ALL.contains(&Platform::Bengal));

    assert_eq!(
        Platform::from_vendor_device("bengal_515"),
        Some(Platform::Bengal)
    );
    assert_eq!(Platform::from_vendor_device("bengal"), None);

    assert_eq!(
        Platform::from_board_platform("bengal"),
        Some(Platform::Bengal)
    );
    assert_eq!(Platform::from_board_platform("bengal_515"), None);

    assert_eq!(Platform::from_str("bengal"), Ok(Platform::Bengal));
    assert_eq!(Platform::from_str("bengal_515"), Ok(Platform::Bengal));
    assert!(Platform::from_str("unknown_soc").is_err());
    assert!(Platform::from_str("").is_err());
}

#[test]
fn dt_compatible_strict_allowlist() {
    for token in [
        b"qcom,khaje\0".as_slice(),
        b"qcom,khajeg\0".as_slice(),
        b"qcom,khajep-qrd\0qcom,khajep\0qcom,qrd\0".as_slice(),
        b"qcom,khajeq\0".as_slice(),
        b"qcom,khaje".as_slice(),
    ] {
        assert_eq!(Platform::from_dt_compatible(token), Some(Platform::Bengal));
    }

    // Reject unknown, partial/prefixed tokens, and empty properties.
    for token in [
        b"".as_slice(),
        b"\0\0".as_slice(),
        b"qcom,unknown\0".as_slice(),
        b"qcom,other-soc\0".as_slice(),
        b"qcom,khajep-qrd\0qcom,qrd\0".as_slice(),
        b"qcom,khaje2\0".as_slice(),
    ] {
        assert_eq!(Platform::from_dt_compatible(token), None);
    }
}

#[test]
fn sysfs_boot_devices_matching_handles_quotes_and_boundaries() {
    let emmc_path = Path::new("/sys/devices/platform/soc/4744000.sdhci/mmc_host/mmc0/mmc0:0001");
    let other_path = Path::new("/sys/devices/platform/soc/4784000.sdhci/mmc_host/mmc1/mmc1:0001");

    assert!(sysfs_path_matches_boot_devices(
        emmc_path,
        "soc/4744000.sdhci"
    ));
    assert!(sysfs_path_matches_boot_devices(emmc_path, "4744000.sdhci"));
    assert!(sysfs_path_matches_boot_devices(
        emmc_path,
        "\"soc/4784000.sdhci\", \"soc/4744000.sdhci\""
    ));
    assert!(sysfs_path_matches_boot_devices(
        other_path,
        " 'soc/4784000.sdhci' , 'soc/4744000.sdhci' "
    ));
    assert!(sysfs_path_matches_boot_devices(
        emmc_path,
        "/soc/4744000.sdhci/"
    ));
    assert!(!sysfs_path_matches_boot_devices(emmc_path, ""));
    assert!(!sysfs_path_matches_boot_devices(emmc_path, " , \"\" , '' "));

    // Partial segment matches must fail.
    assert!(!sysfs_path_matches_boot_devices(emmc_path, "744000.sdhci"));
    assert!(!sysfs_path_matches_boot_devices(emmc_path, "4744000.sdhc"));
    assert!(!sysfs_path_matches_boot_devices(
        emmc_path,
        "soc/4784000.sdhci"
    ));
}

#[test]
fn round_up_handles_zero_aligned_and_saturation() {
    assert_eq!(round_up_u64(0, 4096), 0);
    assert_eq!(round_up_u64(4096, 4096), 4096);
    assert_eq!(round_up_u64(4097, 4096), 8192);
    assert_eq!(round_up_u64(u64::MAX, 4096), u64::MAX);
}

#[test]
fn checked_le_helpers_enforce_bounds() {
    let mut buf = [0_u8; 8];
    assert_eq!(try_write_u16_le(&mut buf, 0, 0x1234), Some(()));
    assert_eq!(try_write_u32_le(&mut buf, 2, 0xdead_beef), Some(()));
    assert_eq!(try_read_u16_le(&buf, 0), Some(0x1234));
    assert_eq!(try_read_u32_le(&buf, 2), Some(0xdead_beef));
    assert_eq!(try_read_u16_le(&buf, 7), None);
    assert_eq!(try_read_u32_le(&buf, usize::MAX), None);
    assert_eq!(try_write_u32_le(&mut buf, 6, 1), None);
}

#[test]
fn cstr36_roundtrips_and_truncates() {
    let mut raw = [0_u8; 36];
    write_cstr36(&mut raw, "system_a");
    assert_eq!(read_cstr36(&raw), "system_a");

    let long = "a".repeat(48);
    write_cstr36(&mut raw, &long);
    assert_eq!(read_cstr36(&raw).len(), 36);
}

#[test]
fn bcb_commands_truncation_and_clear_preserve_vab() {
    // Oversized wipe reasons must stay NUL-terminated within the recovery field.
    let truncated = build_bcb_wipe_data(&"x".repeat(1200));
    let recovery_end = MISC_BCB_RECOVERY_OFFSET + MISC_BCB_RECOVERY_BYTES;
    assert_eq!(truncated[recovery_end - 1], 0);
    assert!(truncated[recovery_end..].iter().all(|&byte| byte == 0));

    let dir = TempDir::new().unwrap();
    let misc_path = dir.path().join("misc");
    let total = MISC_VAB_OFFSET as usize + MISC_VAB_BYTES;
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&misc_path)
        .unwrap();
    file.set_len(total as u64).unwrap();

    // Seed a Virtual A/B v2 header and verify wipe-data and clear leave it untouched.
    let mut vab = [0_u8; MISC_VAB_BYTES];
    vab[0] = 2;
    write_u32_le(&mut vab, 1, MISC_VAB_MAGIC_V2);
    vab[5] = 3;
    vab[16] = 0x5a;
    pwrite_full(&file, &vab, MISC_VAB_OFFSET).unwrap();
    assert_eq!(read_vab_merge_status_at(&file, 0).unwrap(), 3);

    let mut readback = [0_u8; MISC_BCB_BYTES];

    write_bcb_wipe_data_at(&file, 0, "qhen_unlock").unwrap();
    let expected = build_bcb_wipe_data("qhen_unlock");
    pread_full(&file, &mut readback, 0).unwrap();
    assert_eq!(readback, expected);
    assert_eq!(&readback[..14], b"boot-recovery\0");
    let expected_text = b"recovery\n--wipe_data\n--reason=qhen_unlock\n\0";
    assert_eq!(
        &readback[MISC_BCB_RECOVERY_OFFSET..MISC_BCB_RECOVERY_OFFSET + expected_text.len()],
        expected_text
    );

    clear_bcb_at(&file, 0).unwrap();
    pread_full(&file, &mut readback, 0).unwrap();
    assert_eq!(readback, [0_u8; MISC_BCB_BYTES]);

    let mut vab_after = [0_u8; MISC_VAB_BYTES];
    pread_full(&file, &mut vab_after, MISC_VAB_OFFSET).unwrap();
    assert_eq!(vab_after, vab);
}

#[test]
fn sha256_hex_and_fd_range() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("blob");
    fs::write(&path, b"prefix-abc-suffix").unwrap();
    let file = File::open(&path).unwrap();
    assert_eq!(sha256_fd_range(&file, 7, 3).unwrap(), sha256_bytes(b"abc"));
    assert_eq!(sha256_fd_range(&file, 7, 64), Err(libc::EIO));
}

#[test]
fn size_formatting() {
    assert_eq!(format_size(512), "512 B");
    assert_eq!(format_size(1024 * 1024 - 52), "1023.9 KB");
    assert_eq!(format_size(1024 * 1024 - 51), "1.0 MB");
    assert_eq!(format_size(1024 * 1024 * 1024 - 52_428), "1.0 GB");
}

#[test]
fn props_kv_and_battery() {
    let text = "# comment\n  ro.build.display.id = 7.3.0\nro.build.version.release=15.1.0\n";
    assert_eq!(lookup_kv_line(text, "ro.build.display.id"), Some("7.3.0"));
    let map = parse_kv_map(text, true);
    assert_eq!(props_android_release(&map), "15");
    assert_eq!(props_android_release(&BTreeMap::new()), "");

    let dir = TempDir::new().unwrap();
    let bat = dir.path().join("capacity");
    assert_eq!(check_battery_safe_at(&bat), Ok(None));
    fs::write(&bat, "29\n").unwrap();
    assert_eq!(check_battery_safe_at(&bat), Err(29));
    fs::write(&bat, "30\n").unwrap();
    assert_eq!(check_battery_safe_at(&bat), Ok(Some(30)));
}

#[test]
fn wakelock_refcounting() {
    let dir = TempDir::new().unwrap();
    let lock = dir.path().join("wake_lock");
    let unlock = dir.path().join("wake_unlock");
    File::create(&lock).unwrap();
    File::create(&unlock).unwrap();

    let first_guard = WakeLock::acquire_at(&lock, &unlock, "ng_test");
    let second_guard = WakeLock::acquire_at(&lock, &unlock, "ng_test");
    assert!(first_guard.is_active());
    assert!(second_guard.is_active());
    assert_eq!(fs::read_to_string(&lock).unwrap(), "ng_test\n");
    drop(second_guard);
    assert_eq!(fs::read_to_string(&unlock).unwrap(), "");
    drop(first_guard);
    assert_eq!(fs::read_to_string(&unlock).unwrap(), "ng_test\n");

    let missing = dir.path().join("missing_wake_lock");
    assert!(!WakeLock::acquire_at(&missing, &unlock, "ng_test").is_active());
    assert!(!missing.exists());
    assert!(!WakeLock::acquire_at(&lock, &unlock, "").is_active());
    assert!(!WakeLock::acquire_at(&lock, &unlock, "bad name").is_active());
    assert!(!WakeLock::acquire_at(&lock, &unlock, &"a".repeat(65)).is_active());
    assert!(!WakeLock::acquire_if(false, "ng_test").is_active());
}
