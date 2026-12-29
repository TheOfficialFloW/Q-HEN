use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use qhen_bootimg::{CPIO_TYPE_DIR, CPIO_TYPE_LNK, CPIO_TYPE_REG, CpioEntry};
use qhen_init::keys::{
    KEY_BITMAP_BYTES, KEY_VOLUMEUP, confirm_volume_up_held, extract_boot_param_from_strs,
    is_volume_up_pressed,
};
use qhen_init::modules::{
    parse_modules_blocklist_from_str, parse_modules_dep_and_softdep_from_strs,
    plan_ordered_module_loads,
};
use qhen_init::recovery_boot::{apply_recovery_rootfs, find_recovery_disk};
use qhen_init::{BENGAL_PROFILE, InitProfile, is_executable_file};
use qhen_sys::{BootSlot, Platform};
use qhen_testutil::gpt::{GptPartSpec, GptTable};
use tempfile::TempDir;

const DISK_LBA_SIZE: usize = 4096;
const GPT_ENTRY_COUNT: usize = 32;

fn build_gpt_disk(dir: &Path, filename: &str, parts: &[(&str, u64, u64, [u8; 16], u8)]) -> PathBuf {
    let disk_path = dir.join(filename);
    let specs: Vec<GptPartSpec<'_>> = parts
        .iter()
        .map(|&(name, start_lba, sectors, type_guid, attr54)| {
            GptPartSpec::new(name, start_lba, sectors, type_guid, attr54)
        })
        .collect();
    GptTable::build(DISK_LBA_SIZE, 128, GPT_ENTRY_COUNT, &specs).write_new_file(&disk_path);
    disk_path
}

fn make_cpio_entry(ino: u32, mode: u32, nlink: u32, name: &str, data: &[u8]) -> CpioEntry {
    CpioEntry {
        ino,
        mode,
        uid: 0,
        gid: 0,
        nlink,
        mtime: 0,
        devmajor: 0,
        devminor: 0,
        rdevmajor: 0,
        rdevminor: 0,
        name: name.to_owned(),
        data: data.to_vec(),
    }
}

#[test]
fn boot_params_evdev_moddep_and_blocklist_parsing() {
    assert_eq!(
        extract_boot_param_from_strs(
            "androidboot.slot_suffix",
            "foo=1 androidboot.slot_suffix='_b';bar=2",
            ""
        )
        .as_deref(),
        Some("_b")
    );
    assert_eq!(
        extract_boot_param_from_strs(
            "androidboot.boot_devices",
            "androidboot.boot_devices=wrong",
            "androidboot.boot_devices = \"soc/4744000.sdhci\""
        )
        .as_deref(),
        Some("soc/4744000.sdhci")
    );
    assert_eq!(
        extract_boot_param_from_strs(
            "androidboot.boot_devices",
            "console=tty0 androidboot.boot_devices=soc/other.dev,soc/4744000.sdhci quiet",
            ""
        )
        .as_deref(),
        Some("soc/other.dev,soc/4744000.sdhci")
    );

    let mut caps = [0_u8; KEY_BITMAP_BYTES];
    let mut pressed = [0_u8; KEY_BITMAP_BYTES];
    caps[KEY_VOLUMEUP / 8] |= 1 << (KEY_VOLUMEUP % 8);
    assert!(!is_volume_up_pressed(&caps, &pressed));
    pressed[KEY_VOLUMEUP / 8] |= 1 << (KEY_VOLUMEUP % 8);
    assert!(is_volume_up_pressed(&caps, &pressed));

    let deps = parse_modules_dep_and_softdep_from_strs(
        "/lib/modules/sdhci-msm.ko: /lib/modules/cqhci.ko /lib/modules/clk-qcom.ko\n/lib/modules/rpm-smd.ko:\n",
        "softdep sdhci_msm pre: rpm_smd missing_builtin\n",
    );
    let sdhci_deps = &deps["/lib/modules/sdhci-msm.ko"];
    assert_eq!(sdhci_deps[0], "/lib/modules/rpm-smd.ko");
    assert!(!sdhci_deps.contains(&"/lib/modules/missing-builtin.ko".to_owned()));
    assert!(sdhci_deps.contains(&"/lib/modules/cqhci.ko".to_owned()));

    let blocked = parse_modules_blocklist_from_str(
        "# comment\nblocklist adc-tm\nblocklist dummy_hcd\nblacklist rtc-test\n",
    );
    assert!(blocked.contains("adc_tm"));
    assert!(blocked.contains("dummy_hcd"));
    assert!(!blocked.contains("rtc_test"));
    assert!(!blocked.contains("sdhci_msm"));
}

#[test]
fn finds_recovery_across_candidate_disks() {
    let tmp = TempDir::new().unwrap();
    let disk0 = build_gpt_disk(tmp.path(), "disk0.img", &[("misc", 10, 4, [0x11; 16], 0)]);
    let disk1 = build_gpt_disk(tmp.path(), "disk1.img", &[("cdt", 10, 4, [0x22; 16], 0)]);
    let disk2 = build_gpt_disk(
        tmp.path(),
        "disk2.img",
        &[
            ("boot_a", 10, 4, [0x33; 16], 0x72),
            ("boot_b", 20, 4, [0x44; 16], 0x1f),
            ("recovery_a", 30, 8, [0x55; 16], 0x40),
            ("recovery_b", 40, 8, [0x66; 16], 0x44),
        ],
    );

    // Deliberately order unslotted and misc disks ahead of the boot/recovery disk.
    let target = find_recovery_disk(&[disk1.clone(), disk0.clone(), disk2.clone()], None).unwrap();
    assert_eq!(target.slot, BootSlot::SlotB);
    assert_eq!(target.recovery_disk, disk2);
    assert_eq!(target.recovery_offset, 40 * DISK_LBA_SIZE as u64);
    assert_eq!(target.recovery_bytes, 8 * DISK_LBA_SIZE as u64);

    let forced = find_recovery_disk(&[disk2.clone()], Some(BootSlot::SlotA)).unwrap();
    assert_eq!(forced.slot, BootSlot::SlotA);
    assert_eq!(forced.recovery_disk, disk2);
    assert_eq!(forced.recovery_offset, 30 * DISK_LBA_SIZE as u64);
    assert_eq!(forced.recovery_bytes, 8 * DISK_LBA_SIZE as u64);
}

#[test]
fn apply_recovery_rootfs_overlays_cleanly() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("rootfs");
    fs::create_dir_all(root.join("dev")).unwrap();
    fs::create_dir_all(root.join("system/bin")).unwrap();
    fs::create_dir_all(root.join("system/etc/ramdisk")).unwrap();
    fs::write(root.join("init"), b"old-init").unwrap();
    fs::write(root.join("init.stock"), b"stock").unwrap();
    fs::write(root.join("system/bin/snapuserd"), b"snap").unwrap();
    fs::write(root.join("system/bin/snapuserd_ramdisk"), b"snap-rd").unwrap();
    fs::write(root.join("system/etc/ramdisk/build.prop"), b"prop").unwrap();
    fs::write(root.join("dev/keep"), b"keep").unwrap();

    let entries = vec![
        make_cpio_entry(1, CPIO_TYPE_DIR | 0o755, 2, "system", b""),
        make_cpio_entry(2, CPIO_TYPE_DIR | 0o755, 2, "system/bin", b""),
        make_cpio_entry(3, CPIO_TYPE_LNK | 0o777, 1, "init", b"/system/bin/init"),
        make_cpio_entry(
            4,
            CPIO_TYPE_REG | 0o755,
            2,
            "system/bin/init",
            b"#!/bin/sh\necho hi\n",
        ),
        make_cpio_entry(4, CPIO_TYPE_REG | 0o755, 2, "system/bin/init_alias", b""),
    ];

    apply_recovery_rootfs(&root, &entries).unwrap();
    assert!(!root.join("init.stock").exists());
    assert!(!root.join("system/bin/snapuserd").exists());
    assert!(!root.join("system/bin/snapuserd_ramdisk").exists());
    assert!(!root.join("system/etc/ramdisk").exists());
    assert!(root.join("dev/keep").exists());
    assert_eq!(
        fs::read(root.join("system/bin/init_alias")).unwrap(),
        b"#!/bin/sh\necho hi\n"
    );
    assert_eq!(
        fs::metadata(root.join("system/bin/init"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

#[test]
fn volume_up_debounce_requires_two_hits_and_exits_early() {
    let run_case = |samples: &[bool]| -> (bool, usize, usize) {
        let mut seen = 0_usize;
        let mut pauses = 0_usize;
        let held = confirm_volume_up_held(
            || {
                let value = samples[seen];
                seen += 1;
                value
            },
            || pauses += 1,
        );
        (held, seen, pauses)
    };

    // Single transient spike is rejected.
    assert_eq!(run_case(&[true, false, false, false]), (false, 4, 3));
    // All-released stops once the remaining poll can no longer reach two hits.
    assert_eq!(run_case(&[false, false, false, false]), (false, 3, 2));
    // Sustained press returns immediately on the second hit.
    assert_eq!(run_case(&[true, true, true, true]), (true, 2, 1));
    // Late or split press meeting two hits still activates recovery.
    assert_eq!(run_case(&[false, true, false, true]), (true, 4, 3));
    assert_eq!(run_case(&[false, false, true, true]), (true, 4, 3));
}

#[test]
fn module_load_plan_follows_stock_order_honors_blocklist_and_breaks_cycles() {
    let deps = parse_modules_dep_and_softdep_from_strs(
        concat!(
            "/lib/modules/base_drv.ko:\n",
            "/lib/modules/qcom_hwspinlock.ko:\n",
            "/lib/modules/smem.ko:\n",
            "/lib/modules/qcom-scm.ko: /lib/modules/base_drv.ko\n",
            "/lib/modules/qcom-mpm.ko: /lib/modules/qcom-scm.ko /lib/modules/smem.ko\n",
            "/lib/modules/spmi-pmic-arb.ko:\n",
            "/lib/modules/pinctrl-spmi-gpio.ko:\n",
            "/lib/modules/sched-walt.ko: /lib/modules/smem.ko\n",
            "/lib/modules/blocked.ko:\n",
        ),
        "softdep smem pre: qcom_hwspinlock\n",
    );
    let blocklist = parse_modules_blocklist_from_str("blocklist blocked\n");
    let stock_load = concat!(
        "base_drv.ko\n",
        "sched-walt.ko\n",
        "qcom-mpm.ko\n",
        "spmi-pmic-arb.ko\n",
        "blocked.ko\n",
    );
    let roots: Vec<String> = [
        "/lib/modules/spmi-pmic-arb.ko",
        "/lib/modules/pinctrl-spmi-gpio.ko",
        "/lib/modules/qcom-mpm.ko",
        "/lib/modules/blocked.ko",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    // Matches full stock DFS order (sched-walt excluded, smem still ordered ahead of qcom-scm)
    // and appends the recovery-only pinctrl-spmi-gpio.ko last.
    let plan = plan_ordered_module_loads(&roots, &deps, &blocklist, stock_load);
    assert_eq!(
        plan,
        vec![
            "/lib/modules/base_drv.ko",
            "/lib/modules/qcom_hwspinlock.ko",
            "/lib/modules/smem.ko",
            "/lib/modules/qcom-scm.ko",
            "/lib/modules/qcom-mpm.ko",
            "/lib/modules/spmi-pmic-arb.ko",
            "/lib/modules/pinctrl-spmi-gpio.ko",
        ]
    );

    // Empty modules.load falls back cleanly to declaration-driven dependency order.
    let fallback = plan_ordered_module_loads(&roots, &deps, &blocklist, "");
    assert_eq!(fallback.len(), plan.len());
    let pos = |name: &str| fallback.iter().position(|item| item == name).unwrap();
    assert!(pos("/lib/modules/qcom_hwspinlock.ko") < pos("/lib/modules/smem.ko"));
    assert!(pos("/lib/modules/base_drv.ko") < pos("/lib/modules/qcom-scm.ko"));
    assert!(pos("/lib/modules/qcom-scm.ko") < pos("/lib/modules/qcom-mpm.ko"));
    assert!(pos("/lib/modules/smem.ko") < pos("/lib/modules/qcom-mpm.ko"));

    // Cycles terminate without duplicating modules.
    let cyclic = parse_modules_dep_and_softdep_from_strs(
        "/lib/modules/alpha.ko: /lib/modules/beta.ko\n/lib/modules/beta.ko: /lib/modules/alpha.ko\n",
        "",
    );
    let cyc_plan = plan_ordered_module_loads(
        &["/lib/modules/alpha.ko".to_owned()],
        &cyclic,
        &blocklist,
        "alpha.ko\n",
    );
    assert_eq!(cyc_plan.len(), 2);

    // Guard against reintroducing unnecessary or recovery-only drivers into static module lists.
    assert_eq!(InitProfile::for_platform(Platform::Bengal), &BENGAL_PROFILE);
    for forbidden in [
        "/lib/modules/msm-poweroff.ko",
        "/lib/modules/qpnp-power-on.ko",
        "/lib/modules/glink_probe.ko",
        "/lib/modules/msm_geni_serial.ko",
        "/lib/modules/clk-rpm.ko",
        "/lib/modules/qcom_rpm.ko",
        "/lib/modules/glink_pkt.ko",
        "/lib/modules/qcom-pon.ko",
        "/lib/modules/reboot-mode.ko",
        "/lib/modules/pm8941-pwrkey.ko",
        "/lib/modules/qseecom_dlkm.ko",
        "/lib/modules/mem-offline.ko",
        "/lib/modules/qrng_dlkm.ko",
    ] {
        assert!(
            !BENGAL_PROFILE.trigger_modules.contains(&forbidden),
            "{forbidden} in BENGAL_PROFILE.trigger_modules"
        );
        assert!(
            !BENGAL_PROFILE.storage_modules.contains(&forbidden),
            "{forbidden} in BENGAL_PROFILE.storage_modules"
        );
        assert!(
            !BENGAL_PROFILE.restart_modules.contains(&forbidden),
            "{forbidden} in BENGAL_PROFILE.restart_modules"
        );
    }
    for skip in ["msm_poweroff", "mem_offline", "qseecom_dlkm", "qrng_dlkm"] {
        assert!(
            BENGAL_PROFILE.storage_fallback_skip.contains(&skip),
            "missing {skip} in BENGAL_PROFILE.storage_fallback_skip"
        );
    }
}

#[test]
fn executable_file_checks() {
    let tmp = TempDir::new().unwrap();
    let exec_path = tmp.path().join("init.exec");
    fs::write(&exec_path, b"\x7fELF").unwrap();
    fs::set_permissions(&exec_path, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(is_executable_file(&exec_path));

    let plain_path = tmp.path().join("init.plain");
    fs::write(&plain_path, b"\x7fELF").unwrap();
    fs::set_permissions(&plain_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!is_executable_file(&plain_path));

    let link_path = tmp.path().join("init.link");
    symlink(&exec_path, &link_path).unwrap();
    assert!(!is_executable_file(&link_path));

    let dir_path = tmp.path().join("init.dir");
    fs::create_dir(&dir_path).unwrap();
    assert!(!is_executable_file(&dir_path));
    assert!(!is_executable_file(&tmp.path().join("missing")));
}
