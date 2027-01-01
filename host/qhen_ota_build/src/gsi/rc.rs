//! Profile-driven renderer for /system/etc/init/qhen.rc.
//!
//! Vendor and ODM partitions stay untouched, so overrides are staged under /system/etc and
//! bind-mounted at boot. Unused vendor services are disabled via stop in on init plus
//! init.svc.*=running triggers because .rc files are parsed before early-init bind-mounts and
//! Android 15 init rejects service override across Treble subcontexts.

use std::fmt::Write as _;

use qhen_sys::Platform;

use crate::gsi::config::{
    EMPTY_VENDOR_APP_DIR, EMPTY_VINTF_MANIFEST_PATH, MASKED_VENDOR_APPS,
    PATCHED_VENDOR_VINTF_MANIFEST_PATH, QHEN_KMOD_PATH, QHEN_SH_PATH,
    SHARED_MASKED_VENDOR_VINTF_MANIFESTS, SHARED_PERSISTENT_PROP_OVERRIDES,
    SHARED_POST_BOOT_CGROUP_WRITES, SHARED_STOPPED_BOOT_SERVICES, STOPPED_MANIFEST_SERVICES,
};
use crate::platform::{BluetoothStrategy, DeviceProfile, MountPhase, StagedOverride};

const HUB_SYSFS_DIR: &str = "/sys/devices/platform/soc/soc:qcom,usb-hub-data";
// Read-write attributes exposed by the USB hub driver (excluding hubPowerCtrl, tightened to 0644).
// Absent names from vendor init.qcom.rc (weakCtrl, wakeup) are intentionally omitted because init
// logs an error on fchmodat ENOENT.
const HUB_RW_SYSFS_ATTRS: &[&str] = &[
    "hubAllPowerCtrl",
    "cdbCtrl",
    "cdbIntCtrl",
    "detectShow",
    "devCtrl",
    "extCtrl",
    "hubResetCtrl",
    "skyConnCtrl",
    "skyCtrl",
    "skyIntCtrl",
    "skyResetCtrl",
    "vbusCtrl",
    "wakesleepCtrl",
];

/// Appends a disabled oneshot service executing qhen.sh with the given identity and seclabel.
fn push_qhen_oneshot_service(
    script: &mut String,
    name: &str,
    subcommand: &str,
    user: &str,
    group: &str,
    seclabel: &str,
) {
    let _ = write!(
        script,
        "\nservice {name} /system/bin/sh {QHEN_SH_PATH} {subcommand}\n\
         \x20   user {user}\n\
         \x20   group {group}\n\
         \x20   seclabel {seclabel}\n\
         \x20   oneshot\n\
         \x20   disabled\n"
    );
}

/// Renders /system/etc/init/qhen.rc for profile from the staged vendor/ODM overrides and whether
/// qhen.ko is installed.
pub fn render_qhen_rc(
    profile: &DeviceProfile,
    staged_overrides: &[StagedOverride],
    install_qhen_kmod: bool,
) -> String {
    let mut script =
        String::from("# Q-HEN init actions and services for /system/etc/init/qhen.rc\n");
    // Run sysfs tuning under u:r:su:s0 so the script can grant com.qhen group-write access to
    // capacity_alert_max and silence touch logging.
    push_qhen_oneshot_service(
        &mut script,
        "qhen_tune_sysfs",
        "tune",
        "root",
        "root system",
        "u:r:su:s0",
    );
    // Run post-boot dexopt as shell (allowed by ART Service and AOSP shell sepolicy) so DEX-patched
    // system apps and QHen.apk compile without granting su binder access to system_server.
    push_qhen_oneshot_service(
        &mut script,
        "qhen_dexopt",
        "dexopt",
        "shell",
        "shell",
        "u:r:shell:s0",
    );
    if let BluetoothStrategy::Custom(spec) = profile.bluetooth {
        (spec.render_rc_services)(&mut script);
    }

    // Only stop manifest-gated HAL services when their VINTF entries are also stripped, avoiding
    // stalls waiting on still-declared HALs.
    let mask_vendor_manifest = staged_overrides
        .iter()
        .any(|entry| entry.staged_path == PATCHED_VENDOR_VINTF_MANIFEST_PATH);
    let manifest_services: &[&str] = if mask_vendor_manifest {
        STOPPED_MANIFEST_SERVICES
    } else {
        &[]
    };
    let stopped_services = || {
        SHARED_STOPPED_BOOT_SERVICES
            .iter()
            .chain(profile.extra_stopped_boot_services.iter())
            .chain(manifest_services.iter())
            .copied()
    };

    // system, vendor, and odm are first_stage_mount in fstab.default, so mount VINTF overrides in
    // early-init before servicemanager starts and caches the device manifest.
    // MountPhase::PreUeventd entries are emitted in /system/etc/init/hw/init.rc before start
    // ueventd instead.
    script.push_str("\non early-init\n");
    for manifest in SHARED_MASKED_VENDOR_VINTF_MANIFESTS
        .iter()
        .chain(profile.extra_masked_vendor_vintf_fragments.iter())
    {
        let _ = writeln!(
            script,
            "    mount none {EMPTY_VINTF_MANIFEST_PATH} /vendor/etc/vintf/manifest/{manifest} bind"
        );
    }
    for entry in staged_overrides
        .iter()
        .filter(|entry| entry.phase == MountPhase::EarlyInit)
    {
        let _ = writeln!(
            script,
            "    mount none {} {} bind",
            entry.staged_path, entry.target_path
        );
    }
    if let BluetoothStrategy::Custom(spec) = profile.bluetooth {
        (spec.render_rc_early_init)(&mut script);
    }

    // Calling stop in on init sets SVC_DISABLED before class_start runs so disabled daemons never
    // fork/exec during boot; the init.svc.*=running triggers below still catch explicit starts.
    script.push_str("\non init\n");
    for service in stopped_services() {
        let _ = writeln!(script, "    stop {service}");
    }

    // Apply all remaining vendor/ODM bind-mounts before blocking on vendor.all.modules.ready so
    // configs and HAL binaries are in place prior to late-fs/early_hal and qhen.ko loading.
    script.push_str("\non post-fs\n");
    for entry in staged_overrides
        .iter()
        .filter(|entry| entry.phase == MountPhase::PostFs)
    {
        let _ = writeln!(
            script,
            "    mount none {} {} bind",
            entry.staged_path, entry.target_path
        );
    }
    if let BluetoothStrategy::Custom(spec) = profile.bluetooth {
        (spec.render_rc_post_fs)(&mut script);
    }
    // Mask unused vendor APK directories before PackageManager scans /vendor/app.
    for app_dir in MASKED_VENDOR_APPS {
        let _ = writeln!(
            script,
            "    mount none {EMPTY_VENDOR_APP_DIR} /vendor/app/{app_dir} bind"
        );
    }
    if install_qhen_kmod {
        // Wait for vendor kernel modules so the drivers and symbols qhen.ko attaches to exist.
        let _ = writeln!(script, "    wait_for_prop vendor.all.modules.ready 1");
        let _ = writeln!(script, "    insmod {QHEN_KMOD_PATH}");
    }

    let mut bt_post_fs_data = String::new();
    if let BluetoothStrategy::Custom(spec) = profile.bluetooth {
        (spec.render_rc_post_fs_data)(&mut bt_post_fs_data);
    }
    if !bt_post_fs_data.is_empty() || profile.wake_hub_on_post_fs_data {
        script.push_str("\non post-fs-data\n");
        script.push_str(&bt_post_fs_data);
        if profile.wake_hub_on_post_fs_data {
            // Power on the internal USB hub early when the panel is lit (or record screen_on=0
            // otherwise) on platforms that do not defer initial hub bring-up to a charger driver.
            let _ = writeln!(
                script,
                "    exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} wake-if-lit"
            );
        }
    }

    // init.rc imports /vendor/etc/init/hw/init.${ro.hardware}.rc before scanning /system/etc/init,
    // so this on boot block runs after init.qcom.rc's chmod 777 lines and restores restrictive
    // modes directly in init. Silence FocalTech touch logging in the background.
    let _ = write!(
        script,
        "\non boot\n    \
         chmod 0755 {HUB_SYSFS_DIR}\n    \
         chmod 0644 {HUB_SYSFS_DIR}/hubPowerCtrl\n"
    );
    for attr in HUB_RW_SYSFS_ATTRS {
        let _ = writeln!(script, "    chmod 0664 {HUB_SYSFS_DIR}/{attr}");
    }
    if install_qhen_kmod && profile.platform == Platform::Bengal {
        script.push_str("    setprop sys.qhen.usb_device_mode 0\n");
    }
    let _ = write!(
        script,
        "    chmod 0444 /sys/class/backlight/panel0-backlight/max_brightness\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} boot\n"
    );
    for service in stopped_services() {
        let _ = write!(
            script,
            "\non property:init.svc.{service}=running\n    stop {service}\n"
        );
    }

    // Replay persistent overrides after /data/property loads so previously persisted vendor
    // defaults cannot outrank build.prop overrides, keeping software A2DP active before class hal.
    script.push_str("\non property:ro.persistent_properties.ready=true\n");
    for &(prop_key, prop_value) in SHARED_PERSISTENT_PROP_OVERRIDES
        .iter()
        .chain(profile.extra_persistent_prop_overrides.iter())
    {
        let _ = writeln!(script, "    setprop {prop_key} {prop_value}");
    }

    if install_qhen_kmod {
        // Bridge com.qhen control properties to /sys/kernel/qhen via init so platform_app never
        // needs write access to sysfs_qhen. A single compound trigger replays the saved color once
        // persistent props finish loading and fires once on each subsequent live update without
        // duplicating sysfs writes.
        script.push_str(
            "\non property:ro.persistent_properties.ready=true && \
             property:persist.sys.qhen.lightbar=*\n    \
             write /sys/kernel/qhen/lightbar ${persist.sys.qhen.lightbar}\n\
             \non property:sys.qhen.mic_muted=*\n    \
             write /sys/kernel/qhen/mic_muted ${sys.qhen.mic_muted}\n\
             \non property:sys.qhen.qmaster_fg=*\n    \
             write /sys/kernel/qhen/qmaster_fg ${sys.qhen.qmaster_fg}\n",
        );
        if profile.platform == Platform::Bengal {
            let _ = write!(
                script,
                "\non property:sys.qhen.usb_device_mode=0\n    \
                 exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} usb-host\n\
                 \non property:sys.qhen.usb_device_mode=1\n    \
                 exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} usb-device\n"
            );
            // Also fires on each screen transition while performance mode is enabled.
            let _ = write!(
                script,
                "\non property:sys.qhen.perf_mode=1 && property:sys.qhen.hub_state=*\n    \
                 exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} perf-sync\n\
                 \non property:sys.qhen.perf_mode=0\n    \
                 exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} perf-sync\n"
            );
        }
    }
    // QHenPowerController drives a two-stage screen-off transition: off clears screen_on in
    // qhen.ko right away, while sleep runs after a short delay to sleep the DualSense MCU, unbind
    // internal hubs, and drop hub power for s2idle; on restores screen_on and wakes the hub.
    script.push_str("\non property:sys.qhen.hub_state=on\n");
    if install_qhen_kmod {
        script.push_str("    write /sys/kernel/qhen/screen_on 1\n");
    }
    let _ = write!(
        script,
        "    exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} wake\n"
    );
    if install_qhen_kmod {
        script.push_str(
            "\non property:sys.qhen.hub_state=off\n    \
             write /sys/kernel/qhen/screen_on 0\n",
        );
    }
    // Use exec_background (serialized by flock inside qhen.sh) for sleep just like wake so a
    // rapid sleep -> on -> sleep sequence cannot be dropped while a prior oneshot is exiting.
    // Defer tightening charge_control_limit until sys.boot_completed=1 because the battery
    // power_supply can probe asynchronously after on boot; this avoids an init fchmodat ENOENT
    // error while still overriding init.qcom.rc's 0777 mode when it probed earlier.
    let _ = write!(
        script,
        "\non property:sys.qhen.hub_state=sleep\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} sleep\n\
         \non property:sys.user.0.ce_available=true\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} mount-extra\n\
         \non property:sys.boot_completed=1\n    \
         chmod 0664 /sys/class/power_supply/battery/charge_control_limit\n    \
         exec_background u:r:su:s0 root root -- /system/bin/sh {QHEN_SH_PATH} grant-perms\n"
    );
    // Defer background and dex2oat cgroup throttling until boot completes to avoid slowing startup.
    for &(cgroup_path, value) in SHARED_POST_BOOT_CGROUP_WRITES {
        let _ = writeln!(script, "    write {cgroup_path} {value}");
    }

    // Run post-boot sysfs/readahead tuning, vendor post-boot overrides, and one-shot dexopt once
    // kernel-post-boot exits (avoiding the race with qcom-post-boot setting
    // vendor.post_boot.parsed=1 in parallel on bengal). Restore VM watermark_scale_factor (forced
    // to 1 by vendor init.kernel.post_boot-*.sh) across all targets before extra writes.
    script.push_str(
        "\non property:init.svc.kernel-post-boot=stopped && property:sys.boot_completed=1\n    \
         start qhen_tune_sysfs\n    \
         start qhen_dexopt\n    \
         write /proc/sys/vm/watermark_scale_factor 100\n",
    );
    for &(node_path, value) in profile.extra_vendor_post_boot_writes {
        let _ = writeln!(script, "    write {node_path} {value}");
    }
    script
}
