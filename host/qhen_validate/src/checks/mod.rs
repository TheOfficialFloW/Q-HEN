//! Non-destructive end-to-end validation checks organized by PlayStation Portal subsystem.

mod apps_perf;
mod bluetooth;
mod boot;
mod display;
mod dualsense_audio;

use std::collections::BTreeMap;

use anyhow::Result;

use crate::adb::ADB_ERROR_PREFIX;
use crate::platform::{DeviceProfile, detect_profile_from_probe};
use crate::validator::{Validator, parse_i64, parse_kv_lines};

pub use crate::platform::BindMountSpec;
pub use apps_perf::{
    eval_absent_packages, eval_charge_limit_roundtrip, eval_cpu_governors, eval_declared_features,
    eval_dexopt_state, eval_installed_system_packages, eval_platform_app_domains,
    eval_power_profile, eval_psw_firmware_bundle, eval_qhen_app_state,
    eval_qmaster_recreate_lifecycle, eval_runtime_tuning, eval_thermal_hal_status,
    eval_thermal_zones, eval_unavailable_features, eval_unused_services,
};
pub use bluetooth::{eval_bluetooth_firmware, eval_bluetooth_live_cycle, eval_bluetooth_stack};
pub use boot::{
    eval_bind_mount_entry, eval_build_props, eval_data_mount, eval_gsi_symlinks,
    eval_ota_readiness, eval_qhen_dualsense_kv, eval_qhen_sysfs_validation,
    eval_restricted_sysfs_modes, eval_runtime_health_logs, eval_sepolicy_counts,
    eval_sepolicy_live_labels, eval_stale_oat_absent, eval_unroot_guard,
    eval_vboot_and_blocked_pids, eval_vintf_and_app_masks, eval_vintf_servicemanager_and_hidl,
    parse_rgb_triplet,
};
pub use display::{
    eval_backlight_min_dimming, eval_display_panel_and_props, eval_framework_rro_booleans,
    eval_hardware_absence_props, eval_qs_tile_preferences_routing, eval_rapid_standby_race,
    eval_standby_probe, eval_systemui_overlay, eval_wifi_rro_and_cfg,
};
pub(crate) use dualsense_audio::{
    SHARED_FORBIDDEN_PRIMARY_AUDIO_DEVICES, audio_flinger_fast_mixer_cmd,
    check_audio_module_tokens, check_pslink_alsa_and_autosuspend,
    check_shared_audio_policy_modules, pal_wired_low_latency_awk_cmd, parse_audio_policy_modules,
};
pub use dualsense_audio::{
    eval_dualsense_input_dump, eval_dualsense_keylayout_and_idc, eval_imu_and_sensorservice,
    eval_key_mute_roundtrip, eval_lightbar_roundtrip, eval_pal_wired_low_latency,
    eval_pslink_alsa_state, eval_snd_usb_audio_unblocked, has_evdev_ff_rumble,
};

pub(crate) const HUB_DIR: &str = "/sys/devices/platform/soc/soc:qcom,usb-hub-data";

pub(crate) fn is_adb_error(raw: &str) -> bool {
    raw.contains(ADB_ERROR_PREFIX)
}

pub(crate) fn kv_str<'val>(
    kv: &'val BTreeMap<String, String>,
    key: &str,
    default_val: &'val str,
) -> &'val str {
    kv.get(key).map(String::as_str).unwrap_or(default_val)
}

pub(crate) fn kv_i64(kv: &BTreeMap<String, String>, key: &str, default_val: i64) -> i64 {
    kv.get(key)
        .map(|val| parse_i64(val, default_val))
        .unwrap_or(default_val)
}

#[derive(Clone, Copy)]
pub(crate) enum LineRule {
    Exact(&'static str),
    EqI64(i64),
    MinI64(i64),
}

impl LineRule {
    fn matches(self, line: &str) -> bool {
        match self {
            Self::Exact(expected) => line == expected,
            Self::EqI64(expected) => line.parse::<i64>().ok() == Some(expected),
            Self::MinI64(min) => line.parse::<i64>().is_ok_and(|val| val >= min),
        }
    }
}

pub(crate) fn eval_line_rules(raw: &str, rules: &[LineRule], sep: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let lines: Vec<&str> = raw.lines().map(str::trim).collect();
    let ok = lines.len() >= rules.len()
        && lines
            .iter()
            .zip(rules.iter())
            .all(|(line, rule)| rule.matches(line));
    (ok, lines.join(sep))
}

/// Validates a set of exact key=value expectations, reporting every mismatch with expected vs
/// actual values and a concise count when all keys match.
pub(crate) fn eval_expected_kv(
    raw: &str,
    expected: &[(&str, &str)],
) -> (bool, Vec<String>, BTreeMap<String, String>) {
    let kv = parse_kv_lines(raw);
    if is_adb_error(raw) {
        return (false, vec![raw.trim().to_owned()], kv);
    }
    let mut mismatches = Vec::new();
    for &(key, want) in expected {
        let got = kv_str(&kv, key, "<missing>");
        if got != want {
            mismatches.push(format!("{key}: {got} (want {want})"));
        }
    }
    (mismatches.is_empty(), mismatches, kv)
}

pub(crate) fn eval_empty_line_list(raw: &str, empty_msg: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let items: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let detail = if items.is_empty() {
        empty_msg.to_owned()
    } else {
        items.join(", ")
    };
    (items.is_empty(), detail)
}

pub(crate) fn check_eval(validator: &mut Validator, title: &str, eval_res: (bool, String)) {
    validator.check(title, eval_res.0, &eval_res.1);
}

pub(crate) type ShellCheckSpec = (&'static str, &'static str, fn(&str) -> (bool, String));

pub(crate) fn run_shell_check_table(validator: &mut Validator, table: &[ShellCheckSpec]) {
    for &(title, cmd, eval_fn) in table {
        let out = validator.shell(cmd);
        check_eval(validator, title, eval_fn(&out));
    }
}

/// Captures unrooted shell control-guard results, initial wakefulness, and any platform-specific
/// display probe that must run while adbd is still in u:r:shell:s0.
fn collect_unrooted_probes(
    validator: &Validator,
    profile: &DeviceProfile,
) -> (String, String, bool, String) {
    let unroot_probe = validator.shell(
        "id; printf 'adb_root=%s\\nwakefulness=%s\\n' \
         \"$(getprop service.adb.root)\" \
         \"$(dumpsys power 2>/dev/null | sed -n 's/^[[:space:]]*mWakefulness=//p' | head -n 1)\"",
    );
    let started_awake = parse_kv_lines(&unroot_probe)
        .get("wakefulness")
        .is_some_and(|state| state == "Awake");

    // Attempt distinct writes against every Q-HEN control property, writable sysfs_qhen node, and
    // USB hub power node from uid=2000(shell), then confirm the readable properties did not drift.
    let unroot_ctrl = validator.shell(
        r#"lb_before=$(getprop persist.sys.qhen.lightbar 2>/dev/null)
mm_before=$(getprop sys.qhen.mic_muted 2>/dev/null)
hs_before=$(getprop sys.qhen.hub_state 2>/dev/null)
lb_try="1,2,3"; [ "$lb_before" = "$lb_try" ] && lb_try="4,5,6"
mm_try="1"; [ "$mm_before" = "1" ] && mm_try="0"
hs_try="sleep"; [ "$hs_before" = "sleep" ] && hs_try="on"
try_rc() { "$@" >/dev/null 2>&1; printf '%d' "$?"; }
try_wr() { sh -c "printf '%s\n' \"\$1\" > \"\$2\"" _ "$1" "$2" >/dev/null 2>&1; printf '%d' "$?"; }
hub=/sys/devices/platform/soc/soc:qcom,usb-hub-data
printf 'lb_before=%s\nmm_before=%s\nhs_before=%s\n' "$lb_before" "$mm_before" "$hs_before"
printf 'rc_prop_lb=%s\n' "$(try_rc setprop persist.sys.qhen.lightbar "$lb_try")"
printf 'rc_prop_mm=%s\n' "$(try_rc setprop sys.qhen.mic_muted "$mm_try")"
printf 'rc_prop_hs=%s\n' "$(try_rc setprop sys.qhen.hub_state "$hs_try")"
printf 'rc_sys_lb=%s\n' "$(try_wr "$lb_try" /sys/kernel/qhen/lightbar)"
printf 'rc_sys_mm=%s\n' "$(try_wr "$mm_try" /sys/kernel/qhen/mic_muted)"
printf 'rc_sys_sleep=%s\n' "$(try_wr 1 /sys/kernel/qhen/sleep)"
printf 'rc_sys_cl=%s\n' "$(try_wr 90 /sys/class/power_supply/battery/capacity_alert_max)"
printf 'rc_hub_pwr=%s\n' "$(try_wr 1 "$hub/hubPowerCtrl")"
printf 'rc_hub_all=%s\n' "$(try_wr 0 "$hub/hubAllPowerCtrl")"
printf 'lb_after=%s\nmm_after=%s\nhs_after=%s\n' \
    "$(getprop persist.sys.qhen.lightbar 2>/dev/null)" \
    "$(getprop sys.qhen.mic_muted 2>/dev/null)" \
    "$(getprop sys.qhen.hub_state 2>/dev/null)""#,
    );

    let unrooted_display = profile
        .display
        .collect_unrooted_probe
        .map_or_else(String::new, |probe| probe(validator));

    (unroot_probe, unroot_ctrl, started_awake, unrooted_display)
}

pub fn run_all(validator: &mut Validator) -> Result<()> {
    validator.wait_device()?;
    let identity_raw =
        validator.shell("printf 'vendor_device=%s\\n' \"$(getprop ro.product.vendor.device)\"");
    let profile = detect_profile_from_probe(&identity_raw)?;
    println!(
        "[*] Target platform: {} (device: {})",
        profile.platform,
        profile.platform.vendor_device(),
    );

    let initial_id = validator.shell("id");
    let started_unrooted = initial_id.contains("uid=2000(shell)");
    if !started_unrooted {
        validator.unroot();
    }
    let (unroot_probe, unroot_ctrl, started_awake, unrooted_display) =
        collect_unrooted_probes(validator, profile);
    validator.connect_root()?;

    let kv = boot::check_boot_and_security(
        validator,
        profile,
        started_unrooted,
        &unroot_probe,
        &unroot_ctrl,
    );
    let hub_mode = kv_str(&kv, "usb_hub_power_ctrl", "?").to_owned();
    let otg_active = profile.external_usb_host_active(&kv);

    boot::check_vendor_bind_mounts(validator, profile);
    display::check_display_and_systemui(validator, profile, &unrooted_display);
    dualsense_audio::check_dualsense_and_input(validator, profile, &hub_mode);
    dualsense_audio::check_audio_and_haptics(validator, profile, &kv, &hub_mode, otg_active);
    display::check_wifi_and_standby(validator, profile, &hub_mode, otg_active);
    bluetooth::check_bluetooth(validator, profile);
    apps_perf::check_qhen_apps(validator, profile);
    apps_perf::check_qmaster_suite(validator, profile, &hub_mode);
    apps_perf::check_cpu_and_performance(validator, profile);
    apps_perf::check_thermal_subsystem(validator, profile);
    // Run runtime crash/AVC/init-error inspection last so any issue triggered by the active
    // functional probes above is caught as well.
    boot::check_runtime_health_logs(validator, profile);

    // Return the display to sleep if the device was asleep before validation started.
    if !started_awake {
        let _ = validator.shell("input keyevent 223 >/dev/null 2>&1");
    }
    if started_unrooted {
        validator.unroot();
    }
    Ok(())
}
