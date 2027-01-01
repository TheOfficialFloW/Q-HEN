//! Q-HEN system app, dexopt, runtime tuning, perf HAL/config semantics, hardware absence, and
//! thermal subsystem checks.

use std::collections::BTreeMap;

use super::{
    LineRule, check_eval, eval_empty_line_list, eval_expected_kv, eval_line_rules, is_adb_error,
    kv_i64, kv_str, run_shell_check_table,
};
use crate::platform::DeviceProfile;
use crate::validator::{Validator, parse_i64, parse_kv_lines};

const EXPECTED_SYSTEM_PACKAGES: &[(&str, &str)] = &[
    ("com.qhen", "package:/system/priv-app/QHen/QHen.apk"),
    (
        "android.overlay.qhen",
        "package:/system/product/overlay/QHenFrameworksOverlay.apk",
    ),
    (
        "com.android.providers.settings.overlay.qhen",
        "package:/system/product/overlay/QHenSettingsProviderOverlay.apk",
    ),
    (
        "com.android.systemui.overlay.qhen",
        "package:/system/product/overlay/QHenSystemUIOverlay.apk",
    ),
    (
        "com.google.android.wifi.resources.overlay.qhen",
        "package:/system/product/overlay/QHenWifiOverlay.apk",
    ),
];

/// Validates that com.qhen and all four Q-HEN RRO APKs resolve strictly to their /system paths
/// (never shadowed by /data/app updates), that all four overlays are enabled with zero
/// unresolved-resource idmap warnings, and that retired QRD overlays are absent.
#[doc(hidden)]
pub fn eval_installed_system_packages(raw: &str) -> (bool, String) {
    let (paths_ok, mut issues, kv) = eval_expected_kv(raw, EXPECTED_SYSTEM_PACKAGES);
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let fw_enabled = kv_i64(&kv, "fw_enabled", 0) >= 1;
    let sp_enabled = kv_i64(&kv, "sp_enabled", 0) >= 1;
    let sysui_enabled = kv_i64(&kv, "sysui_enabled", 0) >= 1;
    let wifi_enabled = kv_i64(&kv, "wifi_enabled", 0) >= 1;
    if !fw_enabled || !sp_enabled || !sysui_enabled || !wifi_enabled {
        issues.push(format!(
            "overlays_enabled: ({fw_enabled}/{sp_enabled}/{sysui_enabled}/{wifi_enabled})"
        ));
    }
    let idmap_files = kv_i64(&kv, "idmap_files", -1);
    let idmap_warns = kv_i64(&kv, "idmap_warns", -1);
    if idmap_files != 4 || idmap_warns != 0 {
        issues.push(format!(
            "idmaps: {idmap_files}/4, idmap_warns: {idmap_warns}"
        ));
    }
    let retired = kv_str(&kv, "retired_overlays", "<missing>");
    if !retired.is_empty() {
        issues.push(format!("retired_overlays: [{retired}]"));
    }
    if paths_ok && issues.is_empty() {
        (
            true,
            "5/5 at exact /system paths (unshadowed), 4/4 overlays [x], idmap_warns: 0, retired_qrd: 0"
                .to_owned(),
        )
    } else {
        (false, issues.join(", "))
    }
}

#[doc(hidden)]
pub fn eval_power_profile(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let batt_pct = lines
        .last()
        .filter(|line| line.bytes().all(|byte| byte.is_ascii_digit()))
        .copied()
        .unwrap_or("");
    let batt_ok = batt_pct.parse::<u32>().is_ok_and(|pct| pct <= 100);
    let prefix = if lines.len() > 1 {
        lines[..lines.len() - 1].join(" ")
    } else {
        String::new()
    };
    let spec = &profile.power_profile;
    let cap_token = format!("battery.capacity={}.0", spec.battery_capacity_mah);
    let c0_token = format!("{}.0", spec.cluster0_max_khz);
    let c1_token = format!("{}.0", spec.cluster1_max_khz);
    let ok =
        raw.contains(&cap_token) && raw.contains(&c0_token) && raw.contains(&c1_token) && batt_ok;
    (
        ok,
        format!(
            "soc: {}%, {prefix}",
            if batt_pct.is_empty() { "n/a" } else { batt_pct }
        ),
    )
}

#[doc(hidden)]
pub fn eval_qhen_app_state(
    pid: &str,
    pkg_dump: &str,
    acc_svc: &str,
    acc_bound: &str,
    threads: &str,
    profile: &DeviceProfile,
) -> (bool, String) {
    if [pid, pkg_dump, acc_svc, acc_bound, threads]
        .iter()
        .any(|text| is_adb_error(text))
    {
        return (false, "adb error inspecting com.qhen".to_owned());
    }
    let has_perms = [
        "PERSISTENT",
        "android.permission.MANAGE_USB: granted=true",
        "android.permission.MODIFY_AUDIO_ROUTING: granted=true",
        "android.permission.STATUS_BAR: granted=true",
        "android.permission.WRITE_SECURE_SETTINGS: granted=true",
    ]
    .iter()
    .all(|token| pkg_dump.contains(token));
    let crashed = acc_bound.lines().any(|line| {
        line.trim_start().starts_with("Crashed services:") && line.contains("QHenKeyService")
    });
    let bound = acc_bound
        .lines()
        .take_while(|line| !line.trim_start().starts_with("Crashed services:"))
        .any(|line| line.contains("QHenKeyService"));
    // Linux /proc/<pid>/task/*/comm truncates thread names to 15 bytes.
    let expected_workers = profile.expected_qhen_workers;
    let missing_threads: Vec<&str> = expected_workers
        .iter()
        .copied()
        .filter(|name| !threads.split(',').any(|entry| entry.trim() == *name))
        .collect();
    let ok = !pid.trim().is_empty()
        && has_perms
        && acc_svc.contains("QHenKeyService")
        && !crashed
        && bound
        && missing_threads.is_empty();
    let pid_lbl = if pid.trim().is_empty() {
        "none"
    } else {
        pid.trim()
    };
    let thread_note = if missing_threads.is_empty() {
        format!("{0}/{0}", expected_workers.len())
    } else {
        format!("missing [{}]", missing_threads.join(", "))
    };
    (
        ok,
        format!(
            "pid: {pid_lbl}, perms: {has_perms}, a11y_bound: {bound}, \
             crashed: {crashed}, workers: {thread_note}"
        ),
    )
}

/// Checks a hex allowed mask returned by /sys/fs/selinux/access against the 1-based permission
/// indices read from /sys/fs/selinux/class/<class>/perms/<name>.
fn check_selinux_av(av_hex: &str, perms_csv: &str, names: &[&str]) -> (bool, String) {
    let Ok(allowed) = u32::from_str_radix(av_hex.trim(), 16) else {
        return (false, format!("invalid av '{av_hex}'"));
    };
    let parts: Vec<&str> = perms_csv.split(',').collect();
    if parts.len() != names.len() {
        return (false, format!("invalid perms '{perms_csv}'"));
    }
    let mut needed = 0_u32;
    let mut missing = Vec::new();
    for (&name, raw_idx) in names.iter().zip(parts.iter()) {
        let Ok(idx) = raw_idx.trim().parse::<u32>() else {
            return (false, format!("invalid perm index for {name}: '{raw_idx}'"));
        };
        if !(1..=32).contains(&idx) {
            return (false, format!("out-of-range perm index for {name}: {idx}"));
        }
        let bit = 1_u32 << (idx - 1);
        needed |= bit;
        if allowed & bit == 0 {
            missing.push(name);
        }
    }
    if missing.is_empty() {
        return (true, format!("ok (0x{allowed:x})"));
    }
    (
        false,
        format!(
            "missing [{}] (av: 0x{allowed:x}, need: 0x{needed:x})",
            missing.join(", ")
        ),
    )
}

/// Validates capacity_alert_max ownership (system:<com.qhen uid>, 0664) including persistence
/// across a power_supply change uevent, the live kernel SELinux/MLS access vector from com.qhen's
/// running context (catching MLS write denials that a root write misses), ChargeLimitActivity
/// IA_SETTINGS registration, and a live sysfs write/read-back plus ChargeLimitSummaryProvider
/// summary round-trip.
#[doc(hidden)]
pub fn eval_charge_limit_roundtrip(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let qhen_uid = kv_i64(&kv, "qhen_uid", -1);
    let qhen_gid = kv_i64(&kv, "qhen_gid", -1);
    let qhen_ctx = kv_str(&kv, "qhen_ctx", "");
    let node_ctx = kv_str(&kv, "node_ctx", "");
    let dir_ctx = kv_str(&kv, "dir_ctx", "");
    let file_perms = kv_str(&kv, "file_perms", "");
    let file_av = kv_str(&kv, "file_av", "");
    let dir_perms = kv_str(&kv, "dir_perms", "");
    let dir_av = kv_str(&kv, "dir_av", "");
    let stat_before = kv_str(&kv, "stat_before", "");
    let stat_after_uevent = kv_str(&kv, "stat_after_uevent", "");
    let ia_hit = kv_i64(&kv, "ia_hit", 0);
    let orig = kv_str(&kv, "orig", "");
    let test_val = kv_str(&kv, "test_val", "");
    let after = kv_str(&kv, "after", "");
    let restored = kv_str(&kv, "restored", "");
    let sum_orig = kv_str(&kv, "sum_orig", "");
    let sum_after = kv_str(&kv, "sum_after", "");
    let sum_restored = kv_str(&kv, "sum_restored", "");

    let want_stat = format!("664:1000:{qhen_uid}");
    let perms_ok = qhen_uid >= 10000
        && qhen_gid == qhen_uid
        && stat_before == want_stat
        && stat_after_uevent == want_stat;
    let ctx_ok =
        qhen_ctx.starts_with("u:r:platform_app:s0") && !node_ctx.is_empty() && !dir_ctx.is_empty();
    let (file_av_ok, file_av_msg) =
        check_selinux_av(file_av, file_perms, &["read", "write", "open", "getattr"]);
    let (dir_av_ok, dir_av_msg) = check_selinux_av(dir_av, dir_perms, &["search"]);
    let selinux_ok = ctx_ok && file_av_ok && dir_av_ok;
    let orig_valid = orig
        .parse::<u32>()
        .is_ok_and(|val| (1..=100).contains(&val));
    let roundtrip_ok = orig_valid
        && matches!(test_val, "80" | "90")
        && test_val != orig
        && after == test_val
        && restored == orig;
    let summary_has = |summary: &str, expected: &str| {
        !expected.is_empty()
            && summary.contains("com.android.settings.summary=")
            && summary.contains(expected)
    };
    let summary_ok = summary_has(sum_orig, orig)
        && summary_has(sum_after, test_val)
        && summary_has(sum_restored, orig);
    let ok = perms_ok && selinux_ok && ia_hit >= 1 && roundtrip_ok && summary_ok;
    (
        ok,
        format!(
            "stat: {stat_before} (after_uevent: {stat_after_uevent}, want: {want_stat}, \
             fsgid: {qhen_gid}), se: {qhen_ctx}->{node_ctx} (file: {file_av_msg}, \
             dir: {dir_av_msg}), ia_tile: {ia_hit}, roundtrip: {orig}->{after}->{restored} \
             (test: {test_val}), summary_ok: {summary_ok}"
        ),
    )
}

/// Validates qhen_dexopt execution, ART compiler filters for com.qhen / Launcher3 / Settings, and
/// odrefresh-compiled services.jar artifacts with no services.jar.prof checksum rejection.
#[doc(hidden)]
pub fn eval_dexopt_state(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let svc = kv_str(&kv, "svc", "");
    let boottime = kv_str(&kv, "boottime", "");
    let qhen = kv_str(&kv, "com.qhen", "");
    let launcher = kv_str(&kv, "com.android.launcher3", "");
    let settings = kv_str(&kv, "com.android.settings", "");
    let srv_files = kv_i64(&kv, "services_oat_files", 0);
    let srv_prof_err = kv_i64(&kv, "services_prof_err", -1);

    let ran = svc == "stopped" && !boottime.is_empty();
    let qhen_ok = qhen == "speed";
    let launcher_ok = matches!(launcher, "speed-profile" | "speed");
    let settings_ok = matches!(settings, "speed-profile" | "speed");
    let ok = ran && qhen_ok && launcher_ok && settings_ok && srv_files == 3 && srv_prof_err == 0;
    (
        ok,
        format!(
            "qhen_dexopt: {svc} (ran: {}), qhen: {qhen}, launcher3: {launcher}, \
             settings: {settings}, services_oat: {srv_files}/3, prof_err: {srv_prof_err}",
            !boottime.is_empty()
        ),
    )
}

/// Validates that the stock PS Link adapter firmware bundle is staged at
/// /system_ext/priv-app/ota_package/psw with a valid hex Version and non-empty image/signature.
#[doc(hidden)]
pub fn eval_psw_firmware_bundle(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let version = kv_str(&kv, "version", "");
    let bin_bytes = kv_i64(&kv, "bin_bytes", 0);
    let auth_bytes = kv_i64(&kv, "auth_bytes", 0);
    let hex_digits = version
        .strip_prefix("0x")
        .or_else(|| version.strip_prefix("0X"))
        .unwrap_or("");
    let ver_ok = !hex_digits.is_empty() && u16::from_str_radix(hex_digits, 16).is_ok();
    let ok = ver_ok && bin_bytes > 0 && auth_bytes > 0;
    (
        ok,
        format!("version: {version}, bin: {bin_bytes} B, auth: {auth_bytes} B"),
    )
}

#[doc(hidden)]
pub fn eval_platform_app_domains(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let domains: BTreeMap<&str, &str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(|line| line.split_once('='))
        .map(|(key, val)| (key.trim(), val.trim()))
        .collect();
    let required = ["com.qhen"];
    let missing: Vec<&str> = required
        .iter()
        .filter(|pkg| !domains.contains_key(*pkg))
        .map(|pkg| pkg.rsplit('.').next().unwrap_or(pkg))
        .collect();
    let wrong: Vec<String> = domains
        .iter()
        .filter(|(_, lbl)| !lbl.starts_with("u:r:platform_app:s0"))
        .map(|(pkg, lbl)| format!("{}: {lbl}", pkg.rsplit('.').next().unwrap_or(pkg)))
        .collect();
    if missing.is_empty() && wrong.is_empty() {
        (
            true,
            format!("verified: {} process(es) in platform_app", domains.len()),
        )
    } else {
        (
            false,
            format!(
                "missing: [{}], wrong: [{}]",
                missing.join(", "),
                wrong.join(", ")
            ),
        )
    }
}

#[doc(hidden)]
pub fn eval_cpu_governors(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let policies = parse_kv_lines(raw);
    if policies.is_empty() {
        return (false, "no cpufreq policies found".to_owned());
    }
    let ok = policies.contains_key("policy0")
        && policies.contains_key("policy4")
        && policies.values().all(|gov| gov == "walt");
    let detail = policies
        .iter()
        .map(|(policy, gov)| format!("{policy}: {gov}"))
        .collect::<Vec<_>>()
        .join(", ");
    (ok, detail)
}

/// Validates platform Dalvik heap props, background dex2oat pinning, LMKD props, replayed
/// persistent props, post-boot cgroups, VM watermark_scale_factor, platform-specific extra knobs,
/// and qhen_tune_sysfs completion.
#[doc(hidden)]
pub fn eval_runtime_tuning(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    let tuning = &profile.runtime_tuning;
    let expected: Vec<(&str, &str)> = tuning.expected_entries().collect();
    let (kv_ok, mut issues, kv) = eval_expected_kv(raw, &expected);
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    if kv_str(&kv, "tune_boottime", "").is_empty() {
        issues.push("qhen_tune_sysfs: never ran".to_owned());
    }
    if kv_ok && issues.is_empty() {
        (
            true,
            format!("verified: {} tuning knobs", tuning.expected_count()),
        )
    } else {
        (false, issues.join(", "))
    }
}

#[doc(hidden)]
pub fn eval_unavailable_features(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let mut lines = raw.lines().map(str::trim);
    let present = lines.next().unwrap_or("0") == "1";
    let mut count = 0_i64;
    let mut leaked = Vec::new();
    for line in lines.filter(|line| !line.is_empty()) {
        if let Some(num) = line.strip_prefix("checked:") {
            count = parse_i64(num, 0);
        } else {
            leaked.push(line);
        }
    }
    if !present {
        (false, "missing qhen_unavailable_features.xml".to_owned())
    } else if count == 0 {
        (false, "checked: 0 features".to_owned())
    } else if leaked.is_empty() {
        (true, format!("all {count} excluded"))
    } else {
        (false, leaked.join(", "))
    }
}

#[doc(hidden)]
pub fn eval_declared_features(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let mut lines = raw.lines().map(str::trim);
    let present = lines.next().unwrap_or("0") == "1";
    let missing: Vec<&str> = lines.filter(|line| !line.is_empty()).collect();
    if !present {
        (false, "missing qhen_features.xml".to_owned())
    } else if missing.is_empty() {
        (true, "all declared".to_owned())
    } else {
        (false, format!("missing: {}", missing.join(", ")))
    }
}

#[doc(hidden)]
pub fn eval_unused_services(raw: &str) -> (bool, String) {
    eval_empty_line_list(raw, "all stopped")
}

#[doc(hidden)]
pub fn eval_absent_packages(raw: &str) -> (bool, String) {
    eval_empty_line_list(raw, "all removed and absent from PackageManager")
}

#[doc(hidden)]
pub fn eval_thermal_zones(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let thermal = &profile.thermal;
    let kv = parse_kv_lines(raw);
    let read = |name: &str| kv.get(name).and_then(|val| val.trim().parse::<i64>().ok());
    let fmt_val =
        |val: Option<i64>| val.map_or_else(|| "missing".to_owned(), |num| num.to_string());

    let mut details = Vec::new();
    let vbat_ok = if let Some((ref_zone, proxy_zone)) = thermal.vbat_proxy {
        let ref_mv = read(ref_zone);
        let proxy_mv = read(proxy_zone);
        details.push(format!("{ref_zone}: {} mV", fmt_val(ref_mv)));
        details.push(format!("{proxy_zone}: {} mV", fmt_val(proxy_mv)));
        // Valid Li-ion cell voltage window (2.5..=5.5 V) with at most 300 mV proxy drift.
        ref_mv.zip(proxy_mv).is_some_and(|(base, proxied)| {
            (2500..=5500).contains(&base)
                && (2500..=5500).contains(&proxied)
                && (base - proxied).abs() <= 300
        })
    } else {
        true
    };

    let quiet = read(thermal.quiet_zone);
    details.push(format!("{}: {} mC", thermal.quiet_zone, fmt_val(quiet)));
    let quiet_ok = quiet.is_some_and(|val| (0..=90_000).contains(&val));
    let mut proxied_ok = true;
    for &zone in thermal.quiet_proxied_zones {
        let sample = read(zone);
        details.push(format!("{zone}: {} mC", fmt_val(sample)));
        let matches = quiet.zip(sample).is_some_and(|(quiet_mc, sample_mc)| {
            (-30_000..=90_000).contains(&sample_mc) && (quiet_mc - sample_mc).abs() <= 5000
        });
        proxied_ok &= matches;
    }
    let mut skin_ok = true;
    if let Some(skin_zone) = thermal.skin_tracking_zone
        && !thermal.quiet_proxied_zones.contains(&skin_zone)
    {
        let sample = read(skin_zone);
        details.push(format!("{skin_zone}: {} mC", fmt_val(sample)));
        skin_ok = sample.is_some_and(|val| (0..=90_000).contains(&val));
    }
    (
        vbat_ok && quiet_ok && proxied_ok && skin_ok,
        details.join(", "),
    )
}

fn has_finite_bracket_value(text: &str) -> bool {
    let Some(start) = text.find('[') else {
        return false;
    };
    let Some(end) = text[start + 1..].find(']') else {
        return false;
    };
    text[start + 1..start + 1 + end]
        .split(',')
        .any(|tok| tok.trim().parse::<f64>().is_ok_and(f64::is_finite))
}

struct TemperatureRecord<'a> {
    value: Option<f64>,
    sensor_type: Option<&'a str>,
    status: Option<i64>,
}

fn parse_temperature_record(trimmed: &str) -> Option<TemperatureRecord<'_>> {
    let inner = trimmed.strip_prefix("Temperature{")?.strip_suffix('}')?;
    let mut rec = TemperatureRecord {
        value: None,
        sensor_type: None,
        status: None,
    };
    for part in inner.split(',') {
        let Some((key, raw_val)) = part.trim().split_once('=') else {
            continue;
        };
        match key.trim() {
            "mValue" => rec.value = raw_val.trim().parse::<f64>().ok(),
            "mType" => rec.sensor_type = Some(raw_val.trim()),
            "mStatus" => rec.status = raw_val.trim().parse::<i64>().ok(),
            _ => {}
        }
    }
    Some(rec)
}

/// Validates ThermalHAL readiness for the platform's configured HAL transport, live TYPE_SKIN and
/// headroom thresholds, optional full AIDL sensor/threshold checks (battery, CPU/GPU, TYPE_SKIN
/// static thresholds), optional BCL_VOLTAGE (mType=6), and optional skin-vs-sysfs tracking.
#[doc(hidden)]
pub fn eval_thermal_hal_status(
    dumpsys_raw: &str,
    tracked_skin_mc: Option<i64>,
    profile: &DeviceProfile,
) -> (bool, String) {
    if is_adb_error(dumpsys_raw) {
        return (false, "adb error reading thermalservice".to_owned());
    }
    let thermal = &profile.thermal;
    let hal_connected = dumpsys_raw
        .lines()
        .any(|line| line.contains(thermal.hal_connection_token) && line.contains("connected: yes"));
    let hal_ready = dumpsys_raw.contains("HAL Ready: true") && hal_connected;
    let (mut in_temps, mut in_static_thresh, mut in_headroom) = (false, false, false);
    let (mut skin_thresh_valid, mut headroom_valid) = (false, false);
    let mut battery_val: Option<f64> = None;
    let mut skin_val: Option<f64> = None;
    let mut bcl_vbat_val: Option<f64> = None;
    let mut skin_status_ok = false;
    let mut cpu_gpu_valid = 0_usize;

    for raw_line in dumpsys_raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "Current temperatures from HAL:" {
            (in_temps, in_static_thresh, in_headroom) = (true, false, false);
            continue;
        }
        if trimmed == "Temperature static thresholds from HAL:" {
            (in_temps, in_static_thresh, in_headroom) = (false, true, false);
            continue;
        }
        if trimmed == "Temperature headroom thresholds:" {
            (in_temps, in_static_thresh, in_headroom) = (false, false, true);
            continue;
        }
        if in_headroom && trimmed.starts_with('[') {
            headroom_valid = has_finite_bracket_value(trimmed);
            in_headroom = false;
            continue;
        }
        if !raw_line.starts_with([' ', '\t']) && !trimmed.is_empty() {
            (in_temps, in_static_thresh, in_headroom) = (false, false, false);
            continue;
        }
        if in_static_thresh
            && trimmed.contains("mType=3,")
            && let Some((_, rest)) = trimmed.split_once("mHotThrottlingThresholds=")
            && has_finite_bracket_value(rest)
        {
            skin_thresh_valid = true;
            continue;
        }
        if !in_temps {
            continue;
        }
        let Some(rec) = parse_temperature_record(trimmed) else {
            continue;
        };
        if rec.sensor_type == Some("2") {
            battery_val = rec.value;
        } else if rec.sensor_type == Some("3") {
            skin_val = rec.value;
            skin_status_ok = rec.status.is_some_and(|status| (0..=6).contains(&status));
        } else if rec.sensor_type == Some("6") {
            // Temperature.TYPE_BCL_VOLTAGE (6) reported in V or mV depending on HAL scaling.
            bcl_vbat_val = rec.value;
        } else if matches!(rec.sensor_type, Some("0" | "1"))
            && rec
                .value
                .is_some_and(|temp| temp.is_finite() && (-30.0..=115.0).contains(&temp))
        {
            cpu_gpu_valid += 1;
        }
    }

    let battery_ok =
        battery_val.is_some_and(|val| val.is_finite() && (-30.0..=90.0).contains(&val));
    let skin_ok = skin_val.is_some_and(|temp| temp.is_finite() && (-30.0..=90.0).contains(&temp))
        && skin_status_ok;
    let bcl_ok = !thermal.require_bcl_voltage
        || bcl_vbat_val.is_some_and(|val| {
            val.is_finite() && ((2.5..=5.5).contains(&val) || (2500.0..=5500.0).contains(&val))
        });
    let full_ok = !thermal.require_full_aidl_sensors
        || (battery_ok && cpu_gpu_valid >= 1 && skin_thresh_valid);
    let skin_tracks_zone = match (skin_val, tracked_skin_mc) {
        (Some(skin_c), Some(zone_mc)) => (skin_c - zone_mc as f64 / 1000.0).abs() <= 5.0,
        (None, _) => false,
        (Some(_), None) => thermal.skin_tracking_zone.is_none(),
    };
    let ok = hal_ready && skin_ok && skin_tracks_zone && full_ok && bcl_ok && headroom_valid;
    let skin_str = skin_val.map_or_else(|| "missing".to_owned(), |temp| format!("{temp:.1}"));
    if thermal.require_full_aidl_sensors {
        let batt_str = battery_val.map_or_else(|| "missing".to_owned(), |val| format!("{val:.1}"));
        let track_label = thermal.skin_tracking_zone.unwrap_or("skin_zone");
        (
            ok,
            format!(
                "hal_connected: {hal_ready}, battery: {batt_str} C, skin: {skin_str} C \
                 (tracks_{track_label}: {skin_tracks_zone}), cpu_gpu: {cpu_gpu_valid}, \
                 skin_thresh: {skin_thresh_valid}, headroom: {headroom_valid}"
            ),
        )
    } else {
        let vbat_str = bcl_vbat_val.map_or_else(|| "missing".to_owned(), |val| format!("{val:.3}"));
        (
            ok,
            format!(
                "hal_connected: {hal_ready}, skin: {skin_str} C, bcl_vbat: {vbat_str}, \
                 headroom: {headroom_valid}"
            ),
        )
    }
}

pub(super) fn check_qhen_apps(validator: &mut Validator, profile: &DeviceProfile) {
    println!("\n[*] 7. Q-HEN System Apps, Overlays & Dexopt...");
    let rel = validator.shell("getprop ro.build.version.release");
    validator.check(
        "Android 15 GSI release",
        qhen_sys::major_android_release(&rel) == "15",
        &format!("ro.build.version.release: {rel}"),
    );

    run_shell_check_table(
        validator,
        &[(
            "Q-HEN app & 4 RRO overlays at /system paths, enabled, clean idmaps & retired QRD overlays absent",
            r#"for pkg in com.qhen android.overlay.qhen \
    com.android.providers.settings.overlay.qhen com.android.systemui.overlay.qhen \
    com.google.android.wifi.resources.overlay.qhen; do
    printf '%s=%s\n' "$pkg" "$(pm path "$pkg" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
done
ovl=$(cmd overlay list 2>/dev/null)
printf 'fw_enabled=%s\nsp_enabled=%s\nsysui_enabled=%s\nwifi_enabled=%s\n' \
    "$(printf '%s\n' "$ovl" | grep -cF '[x] android.overlay.qhen')" \
    "$(printf '%s\n' "$ovl" | grep -cF '[x] com.android.providers.settings.overlay.qhen')" \
    "$(printf '%s\n' "$ovl" | grep -cF '[x] com.android.systemui.overlay.qhen')" \
    "$(printf '%s\n' "$ovl" | grep -cF '[x] com.google.android.wifi.resources.overlay.qhen')"
idmap_files=0; idmap_warns=0
for apk in QHenFrameworksOverlay QHenSettingsProviderOverlay QHenSystemUIOverlay QHenWifiOverlay; do
    idmap="/data/resource-cache/system@product@overlay@${apk}.apk@idmap"
    [ -f "$idmap" ] || continue
    idmap_files=$((idmap_files + 1))
    warn_cnt=$(idmap2 dump --idmap-path "$idmap" 2>/dev/null | grep -cE '^[[:space:]]*W ')
    idmap_warns=$((idmap_warns + ${warn_cnt:-0}))
done
retired=""
for apk in FrameworksResCommon_Sys SystemUIResCommon_Sys WifiResCommon_Sys WifiResCommonMainline_Sys; do
    [ -e "/system/product/overlay/${apk}.apk" ] && retired="${retired:+$retired,}${apk}.apk"
done
printf 'idmap_files=%s\nidmap_warns=%s\nretired_overlays=%s\n' "$idmap_files" "$idmap_warns" "$retired""#,
            eval_installed_system_packages,
        )],
    );

    let qhen_pid = validator.shell("pidof com.qhen | awk '{print $1}'");
    let qhen_pkg = validator.shell("dumpsys package com.qhen");
    let acc_svc = validator.shell("cmd settings get secure enabled_accessibility_services");
    let acc_bound = validator.shell("dumpsys accessibility | grep -A 8 'Bound services'");
    let qhen_threads = if qhen_pid.trim().bytes().all(|byte| byte.is_ascii_digit())
        && !qhen_pid.trim().is_empty()
    {
        validator.shell(&format!(
            "cat /proc/{}/task/*/comm 2>/dev/null | tr '\\n' ','",
            qhen_pid.trim()
        ))
    } else {
        String::new()
    };
    check_eval(
        validator,
        "QHenApplication persistent priv-app running, QHenKeyService bound & worker threads alive",
        eval_qhen_app_state(
            &qhen_pid,
            &qhen_pkg,
            &acc_svc,
            &acc_bound,
            &qhen_threads,
            profile,
        ),
    );

    let domain_raw = validator
        .shell(r#"ps -AZ 2>/dev/null | awk '$NF == "com.qhen" { printf "%s=%s\n", $NF, $1 }'"#);
    check_eval(
        validator,
        "com.qhen runs in u:r:platform_app:s0 SELinux domain",
        eval_platform_app_domains(&domain_raw),
    );

    let charge_limit_raw = validator.shell(
        r#"node=/sys/class/power_supply/battery/capacity_alert_max
qhen_uid=$(awk '$1 == "com.qhen" { print $2; exit }' /data/system/packages.list 2>/dev/null)
qhen_pid=$(pidof com.qhen 2>/dev/null | awk '{ print $1 }')
qhen_ctx=""; qhen_gid=""
if [ -n "$qhen_pid" ]; then
    qhen_ctx=$(tr -d '\000' < "/proc/$qhen_pid/attr/current" 2>/dev/null | tr -d '[:space:]')
    qhen_gid=$(awk '$1 == "Gid:" { print $5; exit }' "/proc/$qhen_pid/status" 2>/dev/null)
fi
real_node=$(readlink -f "$node" 2>/dev/null)
node_ctx=""; dir_ctx=""
if [ -n "$real_node" ]; then
    node_ctx=$(stat -c '%C' "$real_node" 2>/dev/null)
    dir_ctx=$(stat -c '%C' "${real_node%/*}" 2>/dev/null)
fi
perm_bits() {
    cls=$1; shift
    out=""
    for perm in "$@"; do
        bit=$(tr -d '[:space:]' < "/sys/fs/selinux/class/$cls/perms/$perm" 2>/dev/null)
        out="${out:+$out,}$bit"
    done
    printf '%s' "$out"
}
sel_av() {
    cls_idx=$(tr -d '[:space:]' < "/sys/fs/selinux/class/$1/index" 2>/dev/null)
    [ -n "$2" ] && [ -n "$3" ] && [ -n "$cls_idx" ] || return 0
    (
        exec 3<>/sys/fs/selinux/access || exit 1
        printf '%s %s %s ffffffff' "$2" "$3" "$cls_idx" >&3 || exit 1
        cat <&3 | awk '{ print $1; exit }'
    ) 2>/dev/null
}
file_perms=$(perm_bits file read write open getattr)
file_av=$(sel_av file "$qhen_ctx" "$node_ctx")
dir_perms=$(perm_bits dir search)
dir_av=$(sel_av dir "$qhen_ctx" "$dir_ctx")
stat_before=$(stat -c '%a:%u:%g' "$node" 2>/dev/null)
echo change > /sys/class/power_supply/battery/uevent 2>/dev/null || true
sleep 0.2
stat_after_uevent=$(stat -c '%a:%u:%g' "$node" 2>/dev/null)
ia_hit=$(cmd package query-activities --brief -a com.android.settings.action.IA_SETTINGS -p com.qhen 2>/dev/null | grep -cF 'com.qhen/.ChargeLimitActivity')
read_summary() {
    content call --uri content://com.qhen.settings/getDynamicSummary/charge_limit \
        --method getDynamicSummary 2>/dev/null | tr '\n' ' '
}
orig=$(tr -d '[:space:]' < "$node" 2>/dev/null)
sum_orig=$(read_summary)
test_val=90; [ "$orig" = "90" ] && test_val=80
after=""; sum_after=""; restored=""; sum_restored=""
case "$orig" in
    ''|*[!0-9]*) ;;
    *)
        trap 'printf "%s\n" "$orig" > "$node" 2>/dev/null || true' EXIT
        printf '%s\n' "$test_val" > "$node" 2>/dev/null || true
        after=$(tr -d '[:space:]' < "$node" 2>/dev/null)
        sum_after=$(read_summary)
        printf '%s\n' "$orig" > "$node" 2>/dev/null || true
        trap - EXIT
        restored=$(tr -d '[:space:]' < "$node" 2>/dev/null)
        sum_restored=$(read_summary)
        ;;
esac
printf 'qhen_uid=%s\nqhen_gid=%s\nqhen_ctx=%s\nnode_ctx=%s\ndir_ctx=%s\nfile_perms=%s\nfile_av=%s\ndir_perms=%s\ndir_av=%s\nstat_before=%s\nstat_after_uevent=%s\nia_hit=%s\norig=%s\ntest_val=%s\nafter=%s\nrestored=%s\nsum_orig=%s\nsum_after=%s\nsum_restored=%s\n' \
    "$qhen_uid" "$qhen_gid" "$qhen_ctx" "$node_ctx" "$dir_ctx" \
    "$file_perms" "$file_av" "$dir_perms" "$dir_av" \
    "$stat_before" "$stat_after_uevent" "$ia_hit" \
    "$orig" "$test_val" "$after" "$restored" "$sum_orig" "$sum_after" "$sum_restored""#,
    );
    check_eval(
        validator,
        "Charge limit sysfs ownership, SELinux/MLS write access, Settings tile & live round-trip",
        eval_charge_limit_roundtrip(&charge_limit_raw),
    );

    let sysconfig_raw = validator.shell(
        "hw=/system/etc/sysconfig/hiddenapi-package-whitelist.xml; \
         sc=/system/etc/sysconfig/qhen_sysconfig.xml; \
         grep -cF '<hidden-api-whitelisted-app package=\"com.qhen\"' \"$sc\" 2>/dev/null || [ -e \"$sc\" ] || echo -1; \
         grep -cF 'com.playstation.qlite.' \"$hw\" 2>/dev/null || [ -e \"$hw\" ] || echo -1; \
         [ ! -e /system/etc/sysconfig/qhen_component_overrides.xml ] && echo 1 || echo 0",
    );
    check_eval(
        validator,
        "Sysconfig hiddenapi whitelist drop-in (com.qhen only) & legacy overrides absent",
        eval_line_rules(
            &sysconfig_raw,
            &[LineRule::MinI64(1), LineRule::EqI64(0), LineRule::EqI64(1)],
            ", ",
        ),
    );

    run_shell_check_table(
        validator,
        &[(
            "PS Link adapter firmware bundle staged at /system_ext/priv-app/ota_package/psw",
            r#"dir=/system_ext/priv-app/ota_package/psw
ver=$(sed -n 's/.*"Version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/firmware_info.json" 2>/dev/null | head -n 1)
bin_sz=$(stat -c '%s' "$dir/psw_adapter.cfs.bin" 2>/dev/null || echo 0)
auth_sz=$(stat -c '%s' "$dir/psw_adapter.cfs.auth.der" 2>/dev/null || echo 0)
printf 'version=%s\nbin_bytes=%s\nauth_bytes=%s\n' "$ver" "$bin_sz" "$auth_sz""#,
            eval_psw_firmware_bundle,
        )],
    );

    run_shell_check_table(
        validator,
        &[(
            "Post-boot dexopt (com.qhen: speed, Launcher3/Settings: speed-profile) & services.jar OAT",
            r#"printf 'svc=%s\nboottime=%s\n' \
    "$(getprop init.svc.qhen_dexopt)" "$(getprop ro.boottime.qhen_dexopt)"
for pkg in com.qhen com.android.launcher3 com.android.settings; do
    st=$(dumpsys package "$pkg" 2>/dev/null | awk '/Dexopt state:/{p=1; next} p && /^[^ ]/{p=0} p && /arm64:.*\[status=/{sub(/.*\[status=/,""); sub(/\].*/,""); print; exit}')
    printf '%s=%s\n' "$pkg" "$st"
done
cnt=0
for ext in art odex vdex; do
    [ -s "/data/misc/apexdata/com.android.art/dalvik-cache/arm64/system@framework@services.jar@classes.$ext" ] && cnt=$((cnt + 1))
done
printf 'services_oat_files=%d\nservices_prof_err=%s\n' \
    "$cnt" "$(logcat -d 2>/dev/null | grep -ciE 'services\.jar\.prof.*(mismatch|invalid|failed)')" "#,
            eval_dexopt_state,
        )],
    );

    let power_raw = validator.shell(
        r"dumpsys batterystats --power-profile | grep -E 'battery\.capacity=|cpu\.core_speeds\.cluster[01]='; cat /sys/class/power_supply/battery/capacity 2>/dev/null",
    );
    check_eval(
        validator,
        profile.power_profile.summary_label,
        eval_power_profile(&power_raw, profile),
    );
}

pub(super) fn check_cpu_and_performance(validator: &mut Validator, profile: &DeviceProfile) {
    println!("\n[*] 8. CPU, Memory, Storage, Perf HAL & Hardware Absence...");
    run_shell_check_table(
        validator,
        &[(
            "CPU scaling governor active (walt DVFS on policy0 and policy4)",
            r#"for policy in /sys/devices/system/cpu/cpufreq/policy*; do [ -r "$policy/scaling_governor" ] && printf '%s=%s\n' "${policy##*/}" "$(cat "$policy/scaling_governor" 2>/dev/null)"; done"#,
            eval_cpu_governors,
        )],
    );

    let mut tuning_cmd =
        r#"for prop in dalvik.vm.heapstartsize dalvik.vm.heapgrowthlimit dalvik.vm.heapsize \
    dalvik.vm.heaptargetutilization dalvik.vm.heapminfree dalvik.vm.heapmaxfree \
    dalvik.vm.background-dex2oat-cpu-set dalvik.vm.background-dex2oat-threads \
    ro.lmk.kill_heaviest_task ro.lmk.thrashing_limit ro.lmk.thrashing_limit_decay \
    persist.radio.multisim.config persist.vendor.qfp persist.vendor.dpm.vndr.feature \
    persist.vendor.data.qmipriod_load persist.vendor.data.shsusr_load \
    vendor.post_boot.parsed; do
    printf '%s=%s\n' "$prop" "$(getprop "$prop")"
done
printf 'tune_svc=%s\ntune_boottime=%s\ncg_sysbg=%s\ncg_dex2oat=%s\ncg_bg=%s\ncpuset_restricted=%s\nwatermark_scale=%s\n' \
    "$(getprop init.svc.qhen_tune_sysfs)" \
    "$(getprop ro.boottime.qhen_tune_sysfs)" \
    "$(cat /dev/cpuctl/system-background/cpu.shares 2>/dev/null)" \
    "$(cat /dev/cpuctl/dex2oat/cpu.shares 2>/dev/null)" \
    "$(cat /dev/cpuctl/background/cpu.shares 2>/dev/null)" \
    "$(cat /dev/cpuset/restricted/cpus 2>/dev/null)" \
    "$(cat /proc/sys/vm/watermark_scale_factor 2>/dev/null)""#
            .to_owned();
    if !profile.runtime_tuning.extra_probe_cmd.is_empty() {
        tuning_cmd.push('\n');
        tuning_cmd.push_str(profile.runtime_tuning.extra_probe_cmd);
    }
    let tuning_raw = validator.shell(&tuning_cmd);
    check_eval(
        validator,
        profile.runtime_tuning.summary_label,
        eval_runtime_tuning(&tuning_raw, profile),
    );

    (profile.check_perf_overrides)(validator);

    let stopped_list = profile.stopped_services().collect::<Vec<_>>().join(" ");
    let stopped_raw = validator.shell(&format!(
        "for svc in {stopped_list}; do st=$(getprop \"init.svc.$svc\"); \
         if [ -n \"$st\" ] && [ \"$st\" != \"stopped\" ]; then echo \"$svc:$st\"; fi; done"
    ));
    check_eval(
        validator,
        &format!(
            "All {} unused services stopped",
            profile.stopped_service_count()
        ),
        eval_unused_services(&stopped_raw),
    );

    run_shell_check_table(
        validator,
        &[
            (
                "All qhen_unavailable_features.xml entries suppressed in PackageManager",
                r#"xml=/system/product/etc/permissions/qhen_unavailable_features.xml
if [ ! -f "$xml" ]; then echo 0; exit 0; fi
echo 1
active=$(pm list features 2>/dev/null | sed 's/^feature://; s/=.*$//')
feats=$(sed -n 's/.*<unavailable-feature name="\([^"]*\)".*/\1/p' "$xml")
checked=0
for feat in $feats; do
    checked=$((checked + 1))
    if printf '%s\n' "$active" | grep -qxF "$feat"; then
        echo "$feat"
    fi
done
echo "checked:$checked""#,
                eval_unavailable_features,
            ),
            (
                "Present hardware features declared via qhen_features.xml (bluetooth_le, gamepad, ethernet)",
                r#"test -f /system/product/etc/permissions/qhen_features.xml && echo 1 || echo 0; for feat in android.hardware.bluetooth_le android.hardware.gamepad android.hardware.ethernet; do pm has-feature "$feat" >/dev/null 2>&1 || echo "$feat"; done"#,
                eval_declared_features,
            ),
            (
                "No-RIL/wifi-only/no-camera/no-UVC props & cameraserver.rc pruned",
                r#"printf 'noril=%s\ncarrier=%s\ndisable_cam=%s\nuvc=%s\ncam_rc_absent=%s\n' \
    "$(getprop ro.radio.noril)" "$(getprop ro.carrier)" \
    "$(getprop config.disable_cameraservice)" "$(getprop ro.usb.uvc.enabled)" \
    "$([ ! -e /system/etc/init/cameraserver.rc ] && echo 1 || echo 0)""#,
                super::eval_hardware_absence_props,
            ),
            (
                "Pruned apps removed from /system & masked vendor apps absent from PackageManager",
                r#"for pkg_path in \
    /system/app/CameraExtensionsProxy /system/app/CarrierDefaultApp \
    /system/app/SecureElement /system/app/SimAppDialog /system/app/Stk \
    /system/priv-app/BlockedNumberProvider /system/priv-app/CallLogBackup \
    /system/priv-app/CellBroadcastLegacyApp /system/priv-app/DeviceAsWebcam \
    /system/priv-app/DeviceDiagnostics /system/priv-app/MmsService /system/priv-app/ONS \
    /system/priv-app/TagGoogle \
    /system/priv-app/TeleService /system/priv-app/TelephonyProvider \
    /system/product/app/Calendar /system/product/app/Camera2 \
    /system/product/app/messaging /system/product/etc/permissions/com.android.contacts.xml \
    /system/product/etc/permissions/com.android.dialer.xml \
    /system/product/priv-app/AndroidAutoStubPrebuilt /system/product/priv-app/Contacts \
    /system/product/priv-app/Dialer /system/product/priv-app/ImsServiceEntitlement \
    /system/product/priv-app/Velvet /system/product/priv-app/WellbeingPrebuilt \
    /system/system_ext/etc/permissions/com.android.carrierconfig.xml \
    /system/system_ext/etc/permissions/com.android.emergency.xml \
    /system/system_ext/priv-app/CarrierConfig /system/system_ext/priv-app/EmergencyInfo; do
    [ -e "$pkg_path" ] && echo "path:$pkg_path"
done
all_pkgs=$(pm list packages 2>/dev/null | sed 's/^package://')
for pkg in com.qualcomm.qti.cne vendor.qti.iwlan com.qualcomm.qti.smq; do
    if printf '%s\n' "$all_pkgs" | grep -qxF "$pkg"; then
        echo "pkg:$pkg"
    fi
done
sys_pkgs=$(pm list packages -s 2>/dev/null | sed 's/^package://')
for pkg in \
    com.android.emergency com.android.apps.tag com.google.android.tag \
    com.android.carrierconfig com.android.carrierdefaultapp com.android.ons \
    com.android.calllogbackup com.android.providers.blockednumber com.android.stk \
    com.android.simappdialog com.android.se com.android.mms.service \
    com.android.phone com.android.providers.telephony \
    com.android.calendar com.android.camera2 com.android.contacts com.android.dialer com.android.messaging \
    com.android.DeviceAsWebcam com.android.devicediagnostics \
    com.google.android.googlequicksearchbox com.google.android.apps.wellbeing \
    com.google.android.projection.gearhead; do
    if printf '%s\n' "$sys_pkgs" | grep -qxF "$pkg"; then
        echo "pkg:$pkg"
    fi
done"#,
                eval_absent_packages,
            ),
        ],
    );
}

pub(super) fn check_thermal_subsystem(validator: &mut Validator, profile: &DeviceProfile) {
    let thermal = &profile.thermal;
    println!(
        "\n[*] 9. Thermal Subsystem, Sysfs Zones & {}...",
        thermal.hal_label
    );
    let svc_raw = validator.shell(&format!(
        "rc=/system/etc/init/qhen.rc; \
         grep -cF 'wait_for_prop vendor.all.modules.ready 1' \"$rc\" 2>/dev/null || [ -e \"$rc\" ] || echo -1; \
         getprop init.svc.{}; \
         getprop init.svc.thermal-engine",
        thermal.hal_service
    ));
    check_eval(
        validator,
        &format!(
            "qhen.rc waits for vendor.all.modules.ready & {} / thermal-engine running",
            thermal.hal_service
        ),
        eval_line_rules(
            &svc_raw,
            &[
                LineRule::MinI64(1),
                LineRule::Exact("running"),
                LineRule::Exact("running"),
            ],
            ", ",
        ),
    );

    let zones_raw = validator.shell(
        r#"for zone_dir in /sys/class/thermal/thermal_zone*; do [ -r "$zone_dir/type" ] && [ -r "$zone_dir/temp" ] && printf '%s=%s\n' "$(cat "$zone_dir/type" 2>/dev/null)" "$(cat "$zone_dir/temp" 2>/dev/null)"; done"#,
    );
    check_eval(
        validator,
        thermal.zones_title,
        eval_thermal_zones(&zones_raw, profile),
    );
    let tracked_skin_mc = thermal.skin_tracking_zone.and_then(|zone| {
        parse_kv_lines(&zones_raw)
            .get(zone)
            .and_then(|val| val.trim().parse::<i64>().ok())
    });

    let dumpsys_thermal = validator.shell("dumpsys thermalservice");
    check_eval(
        validator,
        thermal.hal_title,
        eval_thermal_hal_status(&dumpsys_thermal, tracked_skin_mc, profile),
    );

    // Bounded with -t so a flooded system buffer cannot stall logcat; match only the polling
    // method so the single boot-time getAndUpdateThresholds lookup on 1.0.0 is not flagged.
    let watcher_errs = validator.shell(concat!(
        "logcat -b system -d -t 200 2>/dev/null | ",
        "grep -cF 'TemperatureWatcher.getAndUpdateTemperatureSamples'",
    ));
    validator.check(
        "No ThermalManagerService TemperatureWatcher polling exception spam in recent system log",
        parse_i64(&watcher_errs, -1) == 0,
        &format!("recent_watcher_exceptions: {}", watcher_errs.trim()),
    );
}

#[doc(hidden)]
pub fn eval_qmaster_recreate_lifecycle(
    pid_before: &str,
    pid_after: &str,
    recreate_fg: &str,
    crashes: i64,
    suite_crashes: i64,
) -> (bool, String) {
    let same_pid = !pid_before.is_empty() && pid_before != "none" && pid_before == pid_after;
    let ok = same_pid && recreate_fg == "1" && crashes == 0 && suite_crashes == 0;
    (
        ok,
        format!(
            "pid: {pid_before}->{pid_after}, same_process: {same_pid}, \
             recreate_fg: {recreate_fg}, crashes: {crashes}"
        ),
    )
}

pub(super) fn check_qmaster_suite(
    validator: &mut Validator,
    profile: &DeviceProfile,
    hub_mode: &str,
) {
    let qm_path = validator.shell("pm path com.playstation.qlite.qmaster");
    if !qm_path.starts_with("package:") {
        return;
    }

    println!("\n[*] 7b. Sony Qmaster Suite, Haptics & Mute Integration...");
    let has_systemui = validator
        .shell("test -f /system/system_ext/priv-app/System-UI/System-UI.apk && echo 1 || echo 0")
        == "1";
    let mut required_pkgs = vec![
        "com.playstation.qlite.qmaster",
        "com.playstation.qlite.services.audioservicehost",
        "com.playstation.qlite.services.authservicehost",
        "com.playstation.qlite.services.pushnotificationservicehost",
        "com.playstation.qlite.updater",
    ];
    if has_systemui {
        required_pkgs.push("com.playstation.qlite.systemui");
    }
    let mut missing_pkgs = Vec::new();
    for pkg in &required_pkgs {
        if !validator
            .shell(&format!("pm path {pkg}"))
            .starts_with("package:")
        {
            missing_pkgs.push(*pkg);
        }
    }
    validator.check(
        "Sony Qmaster suite packages installed",
        missing_pkgs.is_empty(),
        &if missing_pkgs.is_empty() {
            format!("{0}/{0} installed", required_pkgs.len())
        } else {
            format!("missing: {}", missing_pkgs.join(", "))
        },
    );

    let ash_raw = validator.shell(
        r#"ash_pid=$(pidof com.playstation.qlite.services.audioservicehost)
ash_ctx=""
[ -n "$ash_pid" ] && ash_ctx=$(tr '\0' '\n' < "/proc/$ash_pid/attr/current" 2>/dev/null | head -n 1)
ash_pkg=$(dumpsys package com.playstation.qlite.services.audioservicehost 2>/dev/null)
qm_pkg=$(dumpsys package com.playstation.qlite.qmaster 2>/dev/null)
has_route=$(printf '%s\n' "$ash_pkg" | grep -c 'android.permission.MODIFY_AUDIO_ROUTING: granted=true')
has_rec=$(printf '%s\n' "$ash_pkg" | grep -c 'android.permission.RECORD_AUDIO: granted=true')
qm_rec=$(printf '%s\n' "$qm_pkg" | grep -c 'android.permission.RECORD_AUDIO: granted=true')
qm_fine=$(printf '%s\n' "$qm_pkg" | grep -c 'android.permission.ACCESS_FINE_LOCATION: granted=true')
qm_coarse=$(printf '%s\n' "$qm_pkg" | grep -c 'android.permission.ACCESS_COARSE_LOCATION: granted=true')
acc_svc=$(cmd settings get secure enabled_accessibility_services 2>/dev/null)
acc_bound=$(dumpsys accessibility 2>/dev/null | grep -A 8 'Bound services')
usage_op=$(cmd appops get com.qhen GET_USAGE_STATS 2>/dev/null | head -n 1)
printf 'ash_pid=%s\nash_ctx=%s\nhas_route=%s\nhas_rec=%s\nqm_rec=%s\nqm_fine=%s\nqm_coarse=%s\nacc_key=%d\nacc_bound=%d\nusage_op=%s\n' \
    "$ash_pid" "$ash_ctx" "$has_route" "$has_rec" "$qm_rec" "$qm_fine" "$qm_coarse" \
    "$(printf '%s\n' "$acc_svc" | grep -c 'KeyDispatchService')" \
    "$(printf '%s\n' "$acc_bound" | grep -c 'KeyDispatchService')" \
    "$usage_op""#,
    );
    let ash_kv = parse_kv_lines(&ash_raw);
    let ash_pid = kv_str(&ash_kv, "ash_pid", "");
    let ash_ctx = kv_str(&ash_kv, "ash_ctx", "");
    let has_route = kv_i64(&ash_kv, "has_route", 0) >= 1;
    let has_rec = kv_i64(&ash_kv, "has_rec", 0) >= 1;
    let qm_rec = kv_i64(&ash_kv, "qm_rec", 0) >= 1;
    let qm_fine = kv_i64(&ash_kv, "qm_fine", 0) >= 1;
    let qm_coarse = kv_i64(&ash_kv, "qm_coarse", 0) >= 1;
    let acc_key = kv_i64(&ash_kv, "acc_key", 0) >= 1;
    let usage_allow = kv_str(&ash_kv, "usage_op", "").contains("allow");
    validator.check(
        "AudioServiceHost running in platform_app with MODIFY_AUDIO_ROUTING & RECORD_AUDIO",
        !ash_pid.is_empty() && ash_ctx.starts_with("u:r:platform_app:") && has_route && has_rec,
        &format!("pid: {ash_pid}, ctx: {ash_ctx}, route: {has_route}, record: {has_rec}"),
    );
    validator.check(
        "Qmaster runtime permissions granted (RECORD_AUDIO, ACCESS_FINE/COARSE_LOCATION)",
        qm_rec && qm_fine && qm_coarse,
        &format!("record: {qm_rec}, fine_loc: {qm_fine}, coarse_loc: {qm_coarse}"),
    );
    validator.check(
        "QHenApplication GET_USAGE_STATS allowed & Sony KeyDispatchService enabled",
        usage_allow && acc_key,
        &format!(
            "usage_stats: {}, key_dispatch_enabled: {acc_key}",
            kv_str(&ash_kv, "usage_op", "missing")
        ),
    );

    let harden_raw = validator.shell(
        "printf 'boot_recv=%s\\ntel_pid=%s\\n' \
         \"$(dumpsys package com.playstation.qlite.qmaster 2>/dev/null | grep -cE 'BootBroadcastReceiver|BootWallpaperActivity')\" \
         \"$(pidof com.playstation.qlite.services.telemetryservicehost 2>/dev/null || true)\"",
    );
    let harden_kv = parse_kv_lines(&harden_raw);
    let boot_recv = kv_i64(&harden_kv, "boot_recv", -1);
    let tel_pid = kv_str(&harden_kv, "tel_pid", "");
    validator.check(
        "Qmaster kiosk boot receivers stripped & telemetry host absent",
        boot_recv == 0 && tel_pid.is_empty(),
        &format!(
            "boot_recv: {boot_recv}, telemetry_pid: {}",
            if tel_pid.is_empty() { "none" } else { tel_pid }
        ),
    );

    if hub_mode != "0" {
        return;
    }

    if profile.platform == qhen_sys::Platform::Bengal {
        let hap_raw = validator.shell(
            r#"cards=$(cat /proc/asound/cards 2>/dev/null)
ap=$(dumpsys media.audio_policy 2>/dev/null)
af=$(dumpsys media.audio_flinger 2>/dev/null)
printf 'ds_card=%d\nusb_dev=%d\nhap_port=%d\ndup_thread=%d\n' \
    "$(printf '%s\n' "$cards" | grep -c 'Wireless Controller')" \
    "$(printf '%s\n' "$ap" | grep -c 'AUDIO_DEVICE_OUT_USB_DEVICE')" \
    "$(printf '%s\n' "$ap" | grep -c '0x30000003')" \
    "$(printf '%s\n' "$af" | grep -c 'DUPLICATING')""#,
        );
        let hap_kv = parse_kv_lines(&hap_raw);
        let ds_card = kv_i64(&hap_kv, "ds_card", 0) >= 1;
        let usb_dev = kv_i64(&hap_kv, "usb_dev", 0) >= 1;
        let hap_port = kv_i64(&hap_kv, "hap_port", 0) >= 1;
        let dup_thread = kv_i64(&hap_kv, "dup_thread", 0) >= 1;
        validator.check(
            "Bengal DualSense haptics topology (USB_DEVICE, 0x30000003, AudioFlinger DUPLICATING thread)",
            ds_card && usb_dev && hap_port && dup_thread,
            &format!("ds_card: {ds_card}, usb_dev: {usb_dev}, 0x30000003: {hap_port}, duplicating: {dup_thread}"),
        );
    }

    let lc_script = r#"
qm_pkg=com.playstation.qlite.qmaster
pat='FromApi=true|from system=true'
input keyevent 224 >/dev/null 2>&1
wm dismiss-keyguard >/dev/null 2>&1
if [ "$(cat /sys/kernel/qhen/qmaster_fg 2>/dev/null)" = '1' ]; then
  input keyevent KEYCODE_HOME >/dev/null 2>&1
  sleep 1.0
fi
to_before=$(cmd settings get system screen_off_timeout 2>/dev/null)
logcat -b crash -c 2>/dev/null || true
am start -W -n "$qm_pkg/.MainActivity" >/dev/null 2>&1
sleep 3.0
qm_pid_before=$(pidof "$qm_pkg")
am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -f 0x10008000 "$qm_pkg/.MainActivity" >/dev/null 2>&1
sleep 3.0
recreate_fg=$([ "$(cat /sys/kernel/qhen/qmaster_fg 2>/dev/null)" = '1' ] && echo 1 || echo 0)
qm_pid=$(pidof "$qm_pkg")
auth_pid=$(pidof com.playstation.qlite.services.authservicehost)
sysui_pid=$(pidof com.playstation.qlite.systemui)
upd_pid=$(pidof com.playstation.qlite.updater)
tel_pid=$(pidof com.playstation.qlite.services.telemetryservicehost)
crash_dump=$(logcat -d -b crash 2>/dev/null)
crashes=$(printf '%s\n' "$crash_dump" | grep -c "$qm_pkg")
suite_crashes=$(printf '%s\n' "$crash_dump" |
  grep -Ec 'com\.playstation\.qlite\.|com\.qhen|Untrusted APK signature fingerprint')
sysui_overlays=$(dumpsys window windows 2>/dev/null | awk '
  /Window #.*com\.playstation\.qlite\.systemui/ { in_win = 1; next }
  /Window #/ { in_win = 0 }
  in_win && /ty=APPLICATION_OVERLAY/ { cnt++; in_win = 0 }
  END { print cnt + 0 }
')
hid_fd=0
if [ -n "$qm_pid" ]; then
  hid_fd=$(ls -l /proc/$qm_pid/fd 2>/dev/null | grep -cE '/dev/(dualsense|hidraw)')
fi
qm_hap_info=$(dumpsys media.audio_flinger 2>/dev/null | awk -v pid="$qm_pid" '
  /0x30000003/ { hap_refs++ }
  /^Output thread / { is_dup = ($0 ~ /type 2 \(DUPLICATING\)/); in_tracks = 0; next }
  /^(Historical Thread Log|- Output thread )/ { is_dup = 0; in_tracks = 0; next }
  /^[ \t]*[0-9]+ Tracks/ { in_tracks = 1; next }
  /^[ \t]*([0-9]+ Effect Chains|Local log:)/ { in_tracks = 0; next }
  in_tracks && pid != "" && $0 ~ ("(yes|no)[ \t]+" pid "(/|[ \t])") &&
    $0 ~ /(^|[ \t])(0x)?30000003([ \t]|$)/ {
    if (is_dup) dup++; else nondup++;
  }
  END { printf "%d:%d:%d\n", hap_refs+0, dup+0, nondup+0 }
')
qm_hap=${qm_hap_info%%:*}
qm_hap_rest=${qm_hap_info#*:}
qm_dup_hap=${qm_hap_rest%%:*}
qm_nondup_hap=${qm_hap_rest#*:}
fg_active=$([ "$(cat /sys/kernel/qhen/qmaster_fg 2>/dev/null)" = '1' ] && echo 1 || echo 0)
qm_mute_yield=0
qm_mute_err=0
evdev=""
for nf in /sys/class/input/event*/device/name; do
  dir=${nf%/name}
  if [ "$(cat "$nf" 2>/dev/null)" = "Sony Interactive Entertainment Wireless Controller" ]; then
    evdir=${dir%/device}; evdev="/dev/input/${evdir##*/}"; break
  fi
done
if [ -n "$evdev" ]; then
  mic_before=$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)
  logcat -c 2>/dev/null || true
  sendevent "$evdev" 1 113 1; sendevent "$evdev" 0 0 0
  sleep 0.1
  sendevent "$evdev" 1 113 0; sendevent "$evdev" 0 0 0
  sleep 0.4
  mic_after=$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)
  [ -n "$mic_before" ] && [ "$mic_before" = "$mic_after" ] && qm_mute_yield=1
  qm_mute_err=$(logcat -d 2>/dev/null | grep -c 'AudioRecord-JNI: Error creating AudioRecord')
fi
input keyevent KEYCODE_HOME >/dev/null 2>&1
sleep 1.0
bg_active=$([ "$(cat /sys/kernel/qhen/qmaster_fg 2>/dev/null)" = '1' ] && echo 1 || echo 0)
bg_mute=$(dumpsys audio 2>/dev/null | grep 'mic mute' | grep -cE "$pat")
qm_wakelocks=$(dumpsys power 2>/dev/null | awk -v pid="$qm_pid" '
  /^Wake Locks:/ { in_wl = 1; next }
  in_wl && /^$/ { exit }
  in_wl && /PARTIAL_WAKE_LOCK/ &&
    ($0 ~ /com\.playstation\.qlite\.qmaster/ || (pid != "" && $0 ~ ("pid=" pid "[^0-9]"))) {
    cnt++
  }
  END { print cnt + 0 }
')
to_after=$(cmd settings get system screen_off_timeout 2>/dev/null)
printf 'pid_before=%s\npid=%s\nrecreate_fg=%s\nauth_pid=%s\nsysui_pid=%s\nupdater_pid=%s\ntelemetry_pid=%s\ncrashes=%s\nsuite_crashes=%s\nsysui_overlays=%s\nqm_wakelocks=%s\nhid_fd=%s\nhap_refs=%s\ndup_hap_tracks=%s\nnon_dup_hap_tracks=%s\nfg_active=%s\nbg_active=%s\nbg_mute=%s\nqm_mute_yield=%s\nqm_mute_err=%s\nto_before=%s\nto_after=%s\n' \
    "${qm_pid_before:-none}" "${qm_pid:-none}" "$recreate_fg" "${auth_pid:-none}" "${sysui_pid:-none}" "${upd_pid:-none}" "${tel_pid:-none}" \
    "$crashes" "$suite_crashes" "$sysui_overlays" "$qm_wakelocks" "$hid_fd" \
    "$qm_hap" "$qm_dup_hap" "$qm_nondup_hap" "$fg_active" "$bg_active" "$bg_mute" "$qm_mute_yield" "$qm_mute_err" "$to_before" "$to_after"
"#;
    let lc = parse_kv_lines(&validator.shell(lc_script.trim()));
    let pid_before = kv_str(&lc, "pid_before", "none");
    let pid = kv_str(&lc, "pid", "none");
    let recreate_fg = kv_str(&lc, "recreate_fg", "0");
    let crashes = kv_i64(&lc, "crashes", -1);
    let suite_crashes = kv_i64(&lc, "suite_crashes", -1);
    let sysui_overlays = kv_i64(&lc, "sysui_overlays", 0);
    let hid_fd = kv_i64(&lc, "hid_fd", 0);
    let hap_refs = kv_i64(&lc, "hap_refs", 0);
    let dup_hap = kv_i64(&lc, "dup_hap_tracks", 0);
    let nondup_hap = kv_i64(&lc, "non_dup_hap_tracks", 0);
    let fg_active = kv_str(&lc, "fg_active", "0");
    let bg_active = kv_str(&lc, "bg_active", "1");
    let bg_mute = kv_i64(&lc, "bg_mute", -1);
    let qm_mute_yield = kv_i64(&lc, "qm_mute_yield", 0);
    let qm_mute_err = kv_i64(&lc, "qm_mute_err", -1);
    let wakelocks = kv_i64(&lc, "qm_wakelocks", -1);
    let to_before = kv_str(&lc, "to_before", "");
    let to_after = kv_str(&lc, "to_after", "");
    let upd_pid = kv_str(&lc, "updater_pid", "none");
    let tel_pid = kv_str(&lc, "telemetry_pid", "none");

    validator.check(
        "Sony Qmaster launches cleanly without crashing",
        pid != "none" && !pid.is_empty() && crashes == 0 && suite_crashes == 0,
        &format!("pid: {pid}, crashes: {crashes}, suite_crashes: {suite_crashes}"),
    );
    check_eval(
        validator,
        "Sony Qmaster survives in-process MainActivity destroy & recreate",
        eval_qmaster_recreate_lifecycle(pid_before, pid, recreate_fg, crashes, suite_crashes),
    );
    if has_systemui {
        validator.check(
            "Sony System-UI attaches APPLICATION_OVERLAY windows",
            sysui_overlays >= 1,
            &format!("overlay_windows: {sysui_overlays}"),
        );
    }
    validator.check(
        "Sony Qmaster claims DualSense HID (/dev/dualsense or /dev/hidraw)",
        hid_fd >= 1,
        &format!("hid_fd: {hid_fd}"),
    );
    if profile.platform == qhen_sys::Platform::Bengal {
        validator.check(
            "Sony Qmaster opens 4-ch (0x30000003) OpenSL ES haptics tracks on DUPLICATING thread",
            hap_refs >= 1 && dup_hap >= 1 && nondup_hap == 0,
            &format!(
                "hap_refs: {hap_refs}, dup_hap_tracks: {dup_hap}, non_dup_hap_tracks: {nondup_hap}"
            ),
        );
    }
    validator.check(
        "QHenApplication tracks Qmaster foreground/background (qmaster_fg 1 -> 0 & mic unmuted)",
        fg_active == "1" && bg_active == "0" && bg_mute == 0,
        &format!("fg_active: {fg_active}, bg_active: {bg_active}, bg_mute: {bg_mute}"),
    );
    validator.check(
        "QHenMuteKeyReceiver yields KEY_MUTE to Qmaster when foreground (no double-toggle or AudioRecord error)",
        qm_mute_yield == 1 && qm_mute_err == 0,
        &format!("mute_yield: {qm_mute_yield}, audio_record_errs: {qm_mute_err}"),
    );
    validator.check(
        "Sony Qmaster holds zero leaked PARTIAL_WAKE_LOCK & preserves screen_off_timeout",
        wakelocks == 0 && !to_before.is_empty() && to_before == to_after,
        &format!("wakelocks: {wakelocks}, timeout: {to_before}ms -> {to_after}ms"),
    );
    validator.check(
        "Sony Qmaster does not bind updater or telemetry service hosts",
        upd_pid == "none" && tel_pid == "none",
        &format!("updater_pid: {upd_pid}, telemetry_pid: {tel_pid}"),
    );
}
