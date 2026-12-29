//! Boot slot, security invariants, SELinux policy, OTA readiness, vendor bind-mounts, and runtime
//! log health checks.

use std::collections::BTreeMap;
use std::str::FromStr;

use base64::Engine as _;
use qhen_gpt::{BootSlot, gpt_boot_attrs_from_prefix};

use super::{
    HUB_DIR, LineRule, check_eval, eval_empty_line_list, eval_line_rules, is_adb_error, kv_i64,
    kv_str, run_shell_check_table,
};
use crate::platform::{BindMountSpec, DeviceProfile, GatekeeperHal};
use crate::validator::{Validator, collapse_whitespace, parse_i64, parse_kv_lines};

const QHEN_DUALSENSE_STATE_CMD: &str = "printf 'lightbar_rgb=%s\\nmic_muted=%s\\n' \
     \"$(cat /sys/kernel/qhen/lightbar 2>/dev/null)\" \
     \"$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)\"";

// Vendor sysfs paths that must exist and match the exact mode enforced by qhen.rc.
const REQUIRED_SYSFS_MODES: &[(&str, &str)] = &[
    (HUB_DIR, "755"),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl",
        "644",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubAllPowerCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/cdbCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/cdbIntCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/detectShow",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/devCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/extCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubResetCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyConnCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyIntCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/skyResetCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/vbusCtrl",
        "664",
    ),
    (
        "/sys/devices/platform/soc/soc:qcom,usb-hub-data/wakesleepCtrl",
        "664",
    ),
    (
        "/sys/class/power_supply/battery/charge_control_limit",
        "664",
    ),
    (
        "/sys/class/backlight/panel0-backlight/max_brightness",
        "444",
    ),
];

// Unrooted write-rejection keys emitted by collect_unrooted_probes.
const UNROOT_DENIED_RC_KEYS: &[&str] = &[
    "rc_prop_lb",
    "rc_prop_mm",
    "rc_prop_hs",
    "rc_sys_lb",
    "rc_sys_mm",
    "rc_sys_sleep",
    "rc_sys_cl",
    "rc_hub_pwr",
    "rc_hub_all",
];

#[doc(hidden)]
pub fn parse_rgb_triplet(raw: &str) -> Option<[u8; 3]> {
    let parts: Vec<&str> = raw.trim().split(',').collect();
    if parts.len() != 3 {
        return None;
    }
    Some([
        parts[0].trim().parse::<u8>().ok()?,
        parts[1].trim().parse::<u8>().ok()?,
        parts[2].trim().parse::<u8>().ok()?,
    ])
}

fn is_binary_flag(kv: &BTreeMap<String, String>, key: &str) -> bool {
    kv.get(key)
        .is_some_and(|val| matches!(val.as_str(), "0" | "1"))
}

fn is_nonzero_rc(kv: &BTreeMap<String, String>, key: &str) -> bool {
    kv.get(key)
        .and_then(|val| val.trim().parse::<i32>().ok())
        .is_some_and(|code| code != 0)
}

#[doc(hidden)]
pub fn eval_unroot_guard(
    started_unrooted: bool,
    unroot_probe: &str,
    unroot_ctrl: &str,
) -> (bool, String) {
    if is_adb_error(unroot_probe) || is_adb_error(unroot_ctrl) {
        return (false, "adb error during unrooted guard probe".to_owned());
    }
    let probe_kv = parse_kv_lines(unroot_probe);
    let adb_root = kv_str(&probe_kv, "adb_root", "");
    let is_shell = unroot_probe.contains("uid=2000(shell)");
    let adb_not_root = matches!(adb_root, "" | "0");

    let ctrl_kv = parse_kv_lines(unroot_ctrl);
    let lb_before = kv_str(&ctrl_kv, "lb_before", "");
    let lb_after = kv_str(&ctrl_kv, "lb_after", "");
    let mm_before = kv_str(&ctrl_kv, "mm_before", "");
    let mm_after = kv_str(&ctrl_kv, "mm_after", "");
    let hs_before = kv_str(&ctrl_kv, "hs_before", "");
    let hs_after = kv_str(&ctrl_kv, "hs_after", "");

    let allowed: Vec<&str> = UNROOT_DENIED_RC_KEYS
        .iter()
        .copied()
        .filter(|key| !is_nonzero_rc(&ctrl_kv, key))
        .collect();
    let readable = matches!(mm_before, "0" | "1") && !hs_before.is_empty();
    let unchanged = lb_before == lb_after && mm_before == mm_after && hs_before == hs_after;
    let ok = is_shell && adb_not_root && readable && allowed.is_empty() && unchanged;
    let denied_count = UNROOT_DENIED_RC_KEYS.len() - allowed.len();
    let allowed_note = if allowed.is_empty() {
        String::new()
    } else {
        format!(", not_denied: [{}]", allowed.join(", "))
    };
    (
        ok,
        format!(
            "boot_unrooted: {started_unrooted}, shell_uid: {is_shell}, \
             adb_root: {}, mic_muted: {mm_before}, denied: {denied_count}/{}, \
             unchanged: {unchanged}{allowed_note}",
            if adb_root.is_empty() {
                "unset"
            } else {
                adb_root
            },
            UNROOT_DENIED_RC_KEYS.len(),
        ),
    )
}

#[doc(hidden)]
pub fn eval_qhen_dualsense_kv(kv: &BTreeMap<String, String>) -> bool {
    let rgb_ok = kv
        .get("lightbar_rgb")
        .and_then(|val| parse_rgb_triplet(val))
        .is_some();
    rgb_ok && is_binary_flag(kv, "mic_muted")
}

/// Validates exact modes of all vendor sysfs nodes tightened by qhen.rc.
/// Input lines have the form "dir|<mode>|<path>", "file|<mode>|<path>", or "missing|<path>".
#[doc(hidden)]
pub fn eval_restricted_sysfs_modes(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let mut seen: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut bad = Vec::new();
    let mut checked = 0_usize;

    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(path) = line.strip_prefix("missing|") {
            let short = path.rsplit('/').next().unwrap_or(path);
            bad.push(format!("{short}: missing"));
            seen.insert(path, ("missing", ""));
            continue;
        }
        let mut parts = line.splitn(3, '|');
        let (Some(kind), Some(mode), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            bad.push(format!("malformed: {line}"));
            continue;
        };
        checked += 1;
        seen.insert(path, (kind, mode));
        let Some(&(_, expected)) = REQUIRED_SYSFS_MODES
            .iter()
            .find(|&&(req_path, _)| req_path == path)
        else {
            let short = path.rsplit('/').next().unwrap_or(path);
            bad.push(format!("{short}: unexpected"));
            continue;
        };
        if mode != expected {
            let short = path.rsplit('/').next().unwrap_or(path);
            bad.push(format!("{short}: {mode} (want {expected})"));
        }
    }

    for &(req_path, _) in REQUIRED_SYSFS_MODES {
        if !seen.contains_key(req_path) {
            let short = req_path.rsplit('/').next().unwrap_or(req_path);
            bad.push(format!("{short}: missing"));
        }
    }

    if bad.is_empty() {
        (true, format!("checked: {checked} nodes, all exact"))
    } else {
        (
            false,
            format!("checked: {checked}, bad: [{}]", bad.join(", ")),
        )
    }
}

/// Validates /data is mounted as rw f2fs on the exact /data mountpoint and passes a real
/// write/read-back/unlink round-trip in /data/local/tmp.
#[doc(hidden)]
pub fn eval_data_mount(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let mount_line = kv_str(&kv, "mount", "");
    let mut fields = mount_line.split_whitespace();
    let device = fields.next().unwrap_or("");
    let mountpoint = fields.next().unwrap_or("");
    let fstype = fields.next().unwrap_or("");
    let opts = fields.next().unwrap_or("");
    let is_rw = opts.split(',').any(|opt| opt == "rw");
    let io_ok = kv_str(&kv, "io", "") == "ok";
    let usage = kv_str(&kv, "usage", "n/a");
    let ok = mountpoint == "/data" && fstype == "f2fs" && is_rw && io_ok;
    (
        ok,
        format!("dev: {device}, fs: {fstype}, rw: {is_rw}, io_roundtrip: {io_ok}, usage: {usage}"),
    )
}

/// Validates required GSI symlinks and confirms /product and /system_ext are not shadowed by
/// separate mounts in /proc/mounts.
#[doc(hidden)]
pub fn eval_gsi_symlinks(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let product = kv_str(&kv, "product", "");
    let system_ext = kv_str(&kv, "system_ext", "");
    let adbd = kv_str(&kv, "adbd", "");
    let shadowed = kv_i64(&kv, "shadowed_mounts", -1);
    let ok = product == "/system/product"
        && system_ext == "/system/system_ext"
        && adbd == "/apex/com.android.adbd/bin/adbd"
        && shadowed == 0;
    (
        ok,
        format!("product: {product}, system_ext: {system_ext}, adbd: {adbd}, shadowed: {shadowed}"),
    )
}

#[doc(hidden)]
pub fn eval_build_props(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let ro_secure = kv_str(&kv, "ro.secure", "");
    let ro_adb_secure = kv_str(&kv, "ro.adb.secure", "");
    let ro_debuggable = kv_str(&kv, "ro.debuggable", "");
    let oem_unlock = kv_str(&kv, "ro.oem_unlock_supported", "");
    let jdwp = kv_str(&kv, "persist.debug.dalvik.vm.jdwp.enabled", "");
    let downgrade = kv_str(&kv, "ro.ota.allow_downgrade", "");
    let logpersist = kv_str(&kv, "persist.logd.logpersistd", "");
    let usb_cfg = kv_str(&kv, "persist.sys.usb.config", "");
    let ok = ro_secure == "1"
        && ro_adb_secure == "1"
        && ro_debuggable == "1"
        && oem_unlock == "0"
        && jdwp == "0"
        && downgrade == "1"
        && logpersist.is_empty()
        && usb_cfg.split(',').any(|token| token.trim() == "adb");
    (
        ok,
        format!(
            "secure: {ro_secure}, adb_secure: {ro_adb_secure}, debug: {ro_debuggable}, \
             oem_unlock: {oem_unlock}, jdwp: {jdwp}, downgrade: {downgrade}, \
             logpersist: {}, usb: {usb_cfg}",
            if logpersist.is_empty() {
                "off"
            } else {
                logpersist
            }
        ),
    )
}

/// Validates live SELinux digest sync, /sys/kernel/qhen node labels/modes, qhen_ctrl_prop labels,
/// and vendor_psn_prop precedence for ro.boot.hardware.revision.
#[doc(hidden)]
pub fn eval_sepolicy_live_labels(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let stored_sha = kv_str(&kv, "stored_sha", "");
    let cil_sha = kv_str(&kv, "cil_sha", "");
    let sha_valid = stored_sha.len() == 64
        && stored_sha.bytes().all(|byte| byte.is_ascii_hexdigit())
        && stored_sha.eq_ignore_ascii_case(cil_sha);
    let qhen_nodes = kv_i64(&kv, "qhen_nodes", 0);
    let bad_qhen = kv_str(&kv, "bad_qhen", "");
    let lb_ctx = kv_str(&kv, "ctx_lb", "");
    let mm_ctx = kv_str(&kv, "ctx_mm", "");
    let hs_ctx = kv_str(&kv, "ctx_hs", "");
    let hw_rev_ctx = kv_str(&kv, "ctx_hw_rev", "");
    let props_ok = [lb_ctx, mm_ctx, hs_ctx]
        .iter()
        .all(|&ctx| ctx == "u:object_r:qhen_ctrl_prop:s0")
        && hw_rev_ctx == "u:object_r:vendor_psn_prop:s0";
    // /sys/kernel/qhen directory plus the platform's exact attribute count.
    let expected_nodes = profile.qhen_sysfs_attr_count + 1;
    let sysfs_ok = qhen_nodes == expected_nodes && bad_qhen.is_empty();
    let ok = sha_valid && sysfs_ok && props_ok;
    let bad_note = if bad_qhen.is_empty() {
        String::new()
    } else {
        format!(", bad_sysfs: [{bad_qhen}]")
    };
    (
        ok,
        format!(
            "sha_match: {sha_valid}, sysfs_qhen_nodes: {qhen_nodes}/{expected_nodes}, \
             ctrl_props_ok: {props_ok}, hw_rev_ctx: {hw_rev_ctx}{bad_note}"
        ),
    )
}

/// Validates that malformed writes to writable /sys/kernel/qhen attributes fail with non-zero exit
/// codes without mutating state, that out-of-range lightbar channels clamp to 0..=255 (matching
/// lightbar_store's clamp_t contract) and restore cleanly, and that legacy /system/bin/qhend is
/// absent.
#[doc(hidden)]
pub fn eval_qhen_sysfs_validation(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let tested = kv_i64(&kv, "tested", 0);
    let accepted = kv_str(&kv, "accepted", "");
    let mutated = kv_str(&kv, "mutated", "");
    let clamped = kv_str(&kv, "clamped", "");
    let clamp_restored = kv_str(&kv, "clamp_restored", "") == "1";
    let legacy = kv_str(&kv, "legacy", "");
    let clamp_ok = clamped == "255,0,128" && clamp_restored;
    let ok =
        tested >= 5 && accepted.is_empty() && mutated.is_empty() && clamp_ok && legacy == "absent";
    (
        ok,
        format!(
            "tested: {tested}, accepted: {}, mutated: {}, \
             lightbar_clamp: {clamped} (restored: {clamp_restored}), legacy_qhend: {legacy}",
            if accepted.is_empty() {
                "none"
            } else {
                accepted
            },
            if mutated.is_empty() { "none" } else { mutated },
        ),
    )
}

/// Validates one batched bind-mount record: "<target>|<mnt_count>|<same>|<mode>|<context>".
#[doc(hidden)]
pub fn eval_bind_mount_entry(spec: &BindMountSpec, line: Option<&str>) -> (bool, String) {
    let Some(raw_line) = line else {
        return (false, "missing probe row".to_owned());
    };
    let parts: Vec<&str> = raw_line.split('|').collect();
    if parts.len() != 5 || parts[0] != spec.target {
        return (false, format!("malformed row: {raw_line}"));
    }
    let mnt_count = parse_i64(parts[1], 0);
    let same_field = parts[2];
    let mode = parts[3];
    let context = parts[4];
    if same_field == "unstaged" {
        if spec.optional_if_unstaged && mnt_count == 0 && mode != "missing" {
            return (
                true,
                format!("unstaged (stock unchanged), mode: {mode}, ctx: {context}"),
            );
        }
        return (
            false,
            format!("mnt: {mnt_count}, match: unstaged, mode: {mode}, ctx: {context}"),
        );
    }
    let same = same_field == "1";
    let ok = mnt_count >= 1 && same && mode == spec.mode && context == spec.context;
    let detail = format!("mnt: {mnt_count}, match: {same}, mode: {mode}, ctx: {context}");
    (ok, detail)
}

#[doc(hidden)]
pub fn eval_vintf_and_app_masks(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() < 2 {
        return (false, format!("incomplete probe (lines: {})", lines.len()));
    }
    let expected =
        (profile.masked_vintf_fragment_count() + profile.masked_vendor_apps().len()) as i64;
    let mut checked = 0_i64;
    let mut issues = Vec::new();
    for &line in &lines[2..] {
        if let Some(count_str) = line.strip_prefix("checked:") {
            checked = parse_i64(count_str, 0);
        } else {
            issues.push(line);
        }
    }
    let ok = lines[0] == "1" && lines[1] == "1" && checked == expected && issues.is_empty();
    let detail = if lines[0] != "1" || lines[1] != "1" {
        format!("empty_vintf: {}, empty_app: {}", lines[0], lines[1])
    } else if !issues.is_empty() {
        issues.join(", ")
    } else if checked == expected {
        format!("verified: {checked}/{expected} masked (exact mount, content, empty app dirs)")
    } else {
        format!("checked: {checked}/{expected}")
    };
    (ok, detail)
}

/// Validates that the vendor VINTF manifest stripped stopped HALs while keeping gatekeeper, that
/// the platform's Gatekeeper HAL is live (AIDL servicemanager or HIDL lshal) and none of the masked
/// AIDL HALs are exposed, and that the framework HIDL runtime HALs remain registered in lshal.
#[doc(hidden)]
pub fn eval_vintf_servicemanager_and_hidl(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let gk_manifest = kv_i64(&kv, "gk_manifest", 0);
    let stripped_hits = kv_i64(&kv, "stripped_hits", -1);
    let gk_svc = kv_str(&kv, "gk_svc", "");
    let leaked = kv_str(&kv, "leaked_hals", "");
    let checked_hals = kv_i64(&kv, "checked_hals", 0);
    let hidl_alloc = kv_i64(&kv, "hidl_alloc", 0);
    let hidl_mgr = kv_i64(&kv, "hidl_mgr", 0);
    let hidl_token = kv_i64(&kv, "hidl_token", 0);
    let hidl_mem = kv_i64(&kv, "hidl_mem", 0);
    let expected_hals = profile.absent_aidl_hal_count() as i64;

    let ok = gk_manifest >= 1
        && stripped_hits == 0
        && gk_svc == "found"
        && checked_hals >= expected_hals
        && leaked.is_empty()
        && hidl_alloc >= 1
        && hidl_mgr >= 1
        && hidl_token >= 1
        && hidl_mem >= 1;
    (
        ok,
        format!(
            "gatekeeper: {gk_svc} (manifest: {gk_manifest}), stripped_hits: {stripped_hits}, \
             masked_absent: {checked_hals}, leaked: {}, \
             hidl: ({hidl_alloc}/{hidl_mgr}/{hidl_token}/{hidl_mem})",
            if leaked.is_empty() { "none" } else { leaked },
        ),
    )
}

#[doc(hidden)]
pub fn eval_ota_readiness(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let zip_ok = kv_str(&kv, "zip_ok", "") == "1";
    let testkey = kv_i64(&kv, "testkey", 0);
    let pem_count = kv_i64(&kv, "pem_count", 0);
    let valid_pems = kv_i64(&kv, "valid_pems", 0);
    let ue_raw = kv_str(&kv, "ue", "");
    let ue_found = ue_raw.contains(": found") && !ue_raw.contains("not found");
    let skip_oem = kv_i64(&kv, "skip_oem", 0) >= 1;
    let skip_prod = kv_i64(&kv, "skip_product", 0) >= 1;
    let skip_sext = kv_i64(&kv, "skip_system_ext", 0) >= 1;
    let ab_raw = kv_str(&kv, "ab_ota", "");
    let ab_parts: Vec<&str> = ab_raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    let ab_ok = ab_parts.contains(&"system")
        && ab_parts.contains(&"vbmeta_system")
        && !ab_parts.contains(&"product")
        && !ab_parts.contains(&"system_ext");

    let ok = zip_ok
        && testkey >= 1
        && pem_count >= 2
        && valid_pems == pem_count
        && ue_found
        && skip_oem
        && skip_prod
        && skip_sext
        && ab_ok;
    (
        ok,
        format!(
            "zip_ok: {zip_ok}, testkey: {testkey}, valid_pems: {valid_pems}/{pem_count}, \
             update_engine: {}, skip_mount: {}/{}/{}, ab_ota: {ab_raw}",
            if ue_found { "found" } else { "missing" },
            i32::from(skip_oem),
            i32::from(skip_prod),
            i32::from(skip_sext),
        ),
    )
}

#[doc(hidden)]
pub fn eval_stale_oat_absent(raw: &str) -> (bool, String) {
    let (ok, detail) = eval_empty_line_list(raw, "none");
    if ok {
        (true, detail)
    } else {
        (false, format!("stale: {detail}"))
    }
}

#[doc(hidden)]
pub fn eval_vboot_and_blocked_pids(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let vboot_state = kv_str(&kv, "vboot", "");
    let verity_mode = kv_str(&kv, "verity", "");
    let disp_id = kv_str(&kv, "display", "");
    let device = kv_str(&kv, "device", "");
    let src_order = kv_str(&kv, "src_order", "");
    let sec_patch = kv_str(&kv, "sec_patch", "");
    let vendor_patch = kv_str(&kv, "vendor_patch", "");
    let blocked_pids = kv_str(&kv, "pids", "");

    let expected_device = profile.platform.vendor_device();
    let disp_lower = disp_id.to_ascii_lowercase();
    let disp_ok = !disp_id.is_empty()
        && !disp_lower.contains(expected_device)
        && !profile
            .forbidden_display_id_tokens
            .iter()
            .any(|token| disp_lower.contains(token));
    let patch_ok = !sec_patch.is_empty() && sec_patch == vendor_patch;
    let ok = matches!(vboot_state, "yellow" | "green" | "orange")
        && verity_mode == "enforcing"
        && disp_ok
        && device == expected_device
        && src_order == "odm,vendor,product,system_ext,system"
        && patch_ok
        && blocked_pids.is_empty();
    let pids_desc = if blocked_pids.is_empty() {
        "none"
    } else {
        blocked_pids
    };
    (
        ok,
        format!(
            "vboot: {vboot_state}, verity: {verity_mode}, device: {device}, \
             display: {disp_id}, spl: {sec_patch}/{vendor_patch}, \
             src_order_ok: {}, persistent_pids: {pids_desc}",
            src_order == "odm,vendor,product,system_ext,system",
        ),
    )
}

#[doc(hidden)]
pub fn eval_sepolicy_counts(raw: &str) -> (bool, String) {
    const RULES: &[LineRule] = &[
        LineRule::Exact("1"),
        LineRule::Exact("0"),
        LineRule::Exact("1"),
        LineRule::Exact("0"),
        LineRule::Exact("0"),
        LineRule::Exact("1"),
        LineRule::Exact("1"),
        LineRule::MinI64(3),
        LineRule::MinI64(1),
        LineRule::Exact("0"),
        LineRule::MinI64(1),
        LineRule::MinI64(1),
        LineRule::MinI64(1),
        LineRule::Exact("0"),
        LineRule::MinI64(1),
        LineRule::MinI64(1),
        LineRule::MinI64(1),
    ];
    eval_line_rules(raw, RULES, ",")
}

fn eval_persist_label(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (false, "missing".to_owned());
    }
    let ok = trimmed.contains("u:object_r:rootfs:s0")
        && trimmed.contains("/mnt/vendor/persist")
        && !trimmed.contains("unlabeled")
        && !trimmed.contains("persist_file");
    (ok, collapse_whitespace(trimmed))
}

/// Evaluates runtime health logs tagged with "rc_err:", "avc:", and "crash:" prefixes.
/// Fails on qhen.rc init errors, managed-domain AVC denials, or critical process crashes, and
/// reports any other crash-buffer lines in the detail summary.
#[doc(hidden)]
pub fn eval_runtime_health_logs(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let mut rc_errs = Vec::new();
    let mut avcs = Vec::new();
    let mut crit_crashes = Vec::new();
    let mut other_crashes = 0_usize;

    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(msg) = line.strip_prefix("rc_err:") {
            rc_errs.push(msg.trim());
        } else if let Some(msg) = line.strip_prefix("avc:") {
            avcs.push(msg.trim());
        } else if let Some(msg) = line.strip_prefix("crash:") {
            let trimmed = msg.trim();
            if profile
                .critical_crash_procs()
                .any(|proc_name| trimmed.contains(proc_name))
            {
                crit_crashes.push(trimmed);
            } else {
                other_crashes += 1;
            }
        }
    }

    let ok = rc_errs.is_empty() && avcs.is_empty() && crit_crashes.is_empty();
    let mut detail = format!(
        "qhen_rc_errs: {}, managed_avcs: {}, critical_crashes: {}, other_crash_lines: {other_crashes}",
        rc_errs.len(),
        avcs.len(),
        crit_crashes.len(),
    );
    if let Some(first) = rc_errs.first().or(avcs.first()).or(crit_crashes.first()) {
        let snippet: String = first.chars().take(260).collect();
        detail.push_str(&format!(", first: {snippet}"));
    }
    (ok, detail)
}

pub(super) fn check_boot_and_security(
    validator: &mut Validator,
    profile: &DeviceProfile,
    started_unrooted: bool,
    unroot_probe: &str,
    unroot_ctrl: &str,
) -> BTreeMap<String, String> {
    println!("\n[*] 1. Boot, Slot, Security & Safety Invariants...");
    check_eval(
        validator,
        "Unrooted-by-default ADB (uid=2000) & read-only shell qhen/hub control guard",
        eval_unroot_guard(started_unrooted, unroot_probe, unroot_ctrl),
    );

    let mut boot_cmd =
        "printf 'qhen_active=%s\\nslot_suffix=%s\\nsys.boot_completed=%s\\n\
         selinux_enforce=%s\\nusb_hub_power_ctrl=%s\\n' \
         \"$(test -f /system/etc/init/qhen.rc && echo true || echo false)\" \
         \"$(getprop ro.boot.slot_suffix)\" \
         \"$(getprop sys.boot_completed)\" \
         \"$(cat /sys/fs/selinux/enforce 2>/dev/null || echo '?')\" \
         \"$(cat /sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl 2>/dev/null || echo '?')\""
            .to_owned();
    if !profile.extra_boot_probe_cmd.is_empty() {
        boot_cmd.push('\n');
        boot_cmd.push_str(profile.extra_boot_probe_cmd);
    }
    let boot_raw = validator.shell(&boot_cmd);
    let qhen_ds = validator.shell(QHEN_DUALSENSE_STATE_CMD);
    let mut kv = parse_kv_lines(&boot_raw);
    kv.extend(parse_kv_lines(&qhen_ds));

    let qhen_active = kv_str(&kv, "qhen_active", "?") == "true";
    let slot_suffix = kv_str(&kv, "slot_suffix", "");
    let cur_slot = BootSlot::from_str(slot_suffix).ok();
    let portal_slot = cur_slot.map(|slot| if qhen_active { slot.other() } else { slot });

    for (title, key, label) in [
        (
            "Android boot completed",
            "sys.boot_completed",
            "sys.boot_completed",
        ),
        ("SELinux enforcing", "selinux_enforce", "enforce"),
    ] {
        let actual = kv_str(&kv, key, "?");
        validator.check(title, actual == "1", &format!("{label}: {actual}"));
    }
    let ds_detail = format!(
        "lightbar: {}, mic_muted: {}",
        kv_str(&kv, "lightbar_rgb", "?"),
        kv_str(&kv, "mic_muted", "?"),
    );
    validator.check(
        "qhen.ko /sys/kernel/qhen DualSense control sysfs readable",
        eval_qhen_dualsense_kv(&kv),
        &ds_detail,
    );

    let sec_raw = validator.shell(
        "grep -c 'package name=\"com.qhen\"' /system/etc/selinux/plat_mac_permissions.xml 2>/dev/null || [ -e /system/etc/selinux/plat_mac_permissions.xml ] || echo -1; \
         getprop ro.control_privapp_permissions",
    );
    check_eval(
        validator,
        "Scoped MAC signer for com.qhen & privapp-permissions enforcement",
        eval_line_rules(
            &sec_raw,
            &[LineRule::MinI64(1), LineRule::Exact("enforce")],
            " | ",
        ),
    );

    let mode_nodes = REQUIRED_SYSFS_MODES
        .iter()
        .map(|&(path, _)| path)
        .collect::<Vec<_>>()
        .join(" ");
    let modes_raw = validator.shell(&format!(
        r#"for node in {mode_nodes}; do
    if [ -d "$node" ]; then
        printf 'dir|%s|%s\n' "$(stat -c '%a' "$node")" "$node"
    elif [ -e "$node" ]; then
        printf 'file|%s|%s\n' "$(stat -c '%a' "$node")" "$node"
    else
        printf 'missing|%s\n' "$node"
    fi
done"#
    ));
    check_eval(
        validator,
        "Vendor 0777 sysfs modes tightened (USB hub, charge_control_limit, max_brightness)",
        eval_restricted_sysfs_modes(&modes_raw),
    );

    // Resolve the parent block disk dynamically from boot_a and read 64 KiB for the primary GPT.
    let gpt_b64: String = validator
        .shell(
            "dev=$(readlink -f /dev/block/by-name/boot_a 2>/dev/null); \
             disk=$(printf '%s' \"$dev\" | sed -E 's/p?[0-9]+$//'); \
             [ -b \"$disk\" ] && dd if=\"$disk\" bs=4096 count=16 2>/dev/null | base64",
        )
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    let gpt_attrs = base64::engine::general_purpose::STANDARD
        .decode(&gpt_b64)
        .ok()
        .and_then(|bytes| gpt_boot_attrs_from_prefix(&bytes).ok());
    let rc_guard_cnt = validator.shell(
        "grep -cE 'boot-once-guard|recovery-key-guard' /system/etc/init/qhen.rc 2>/dev/null || \
         [ -e /system/etc/init/qhen.rc ] || echo -1",
    );
    let (gpt_ok, gpt_detail) = match (cur_slot, portal_slot, gpt_attrs) {
        (Some(cur), Some(portal), Some((attr_a, attr_b))) => {
            let (attr_portal, attr_qhen) = portal.pick((attr_a, attr_b), (attr_b, attr_a));
            let next_slot = if attr_a.is_active() {
                Some(BootSlot::SlotA)
            } else if attr_b.is_active() {
                Some(BootSlot::SlotB)
            } else {
                None
            };
            let ok = attr_portal.is_successful()
                && attr_qhen.is_successful()
                && next_slot == Some(cur)
                && parse_i64(&rc_guard_cnt, -1) == 0;
            let detail = format!(
                "portal: 0x{:02x} (boot_success: {}), qhen: 0x{:02x} (boot_success: {}), \
                 current: {cur}, next: {}",
                attr_portal.0,
                u8::from(attr_portal.is_successful()),
                attr_qhen.0,
                u8::from(attr_qhen.is_successful()),
                next_slot.map_or("?", BootSlot::suffix),
            );
            (ok, detail)
        }
        _ => (false, "failed reading GPT boot slot attributes".to_owned()),
    };
    validator.check(
        "PlayStation Portal slot healthy, standard GPT slot state & no legacy boot guards",
        gpt_ok,
        &gpt_detail,
    );

    let init_rc_raw = validator.shell(
        "rc=/system/etc/init/hw/init.rc; \
         gc() { grep -cE \"$1\" \"$rc\" 2>/dev/null || [ -e \"$rc\" ] || echo -1; }; \
         gc '^[[:space:]]*exec_start update_verifier[[:space:]]*$'; \
         gc '^[[:space:]]*start console[[:space:]]*$'",
    );
    check_eval(
        validator,
        "init.rc keeps A/B update_verifier enabled and removes debuggable start console",
        eval_line_rules(
            &init_rc_raw,
            &[LineRule::MinI64(1), LineRule::EqI64(0)],
            ", ",
        ),
    );

    run_shell_check_table(
        validator,
        &[
            (
                "/data mounted as rw f2fs and passes write/read/unlink probe",
                r#"mnt=$(awk '$2 == "/data" {print; exit}' /proc/mounts)
usage=$(df -h /data 2>/dev/null | awk 'NR==2 {printf "%s/%s (%s, avail %s)", $3, $2, $5, $4}')
tmp="/data/local/tmp/.qhen_validate_$$"
token="qhen_probe_$$"
io=fail
if printf '%s' "$token" > "$tmp" 2>/dev/null && [ "$(cat "$tmp" 2>/dev/null)" = "$token" ] && rm -f "$tmp" 2>/dev/null && [ ! -e "$tmp" ]; then
    io=ok
else
    rm -f "$tmp" 2>/dev/null || true
fi
printf 'mount=%s\nio=%s\nusage=%s\n' "$mnt" "$io" "$usage""#,
                eval_data_mount,
            ),
            (
                "SELinux plat_sepolicy.cil hardened (least-privilege socket/binder/prop/thermal rules)",
                "cil=/system/etc/selinux/plat_sepolicy.cil; \
                 pc=/system/etc/selinux/plat_property_contexts; \
                 gc() { grep -cF \"$1\" \"$2\" 2>/dev/null || [ -e \"$2\" ] || echo -1; }; \
                 gc '(type sqlite_log_prop)' \"$cil\"; \
                 gc '(allow domain su (unix_stream_socket' \"$cil\"; \
                 gc '; QHEN_SEPOLICY_MARKER' \"$cil\"; \
                 gc '(allow domain su (binder' \"$cil\"; \
                 gc '(allow platform_app system_prop (property_service' \"$cil\"; \
                 gc '(type qhen_ctrl_prop)' \"$cil\"; \
                 gc '(type sysfs_qhen)' \"$cil\"; \
                 gc 'qhen_ctrl_prop' \"$pc\"; \
                 gc '(allow init su (process (transition' \"$cil\"; \
                 gc '(allow untrusted_app_all su ' \"$cil\"; \
                 gc '(dontaudit hal_thermal sysfs_thermal (dir (write add_name)))' \"$cil\"; \
                 gc '(allow system_suspend sysfs_rtc (file (read open getattr)))' \"$cil\"; \
                 gc '(allow platform_app proc_asound (file (read open getattr)))' \"$cil\"; \
                 gc '(allow appdomain su ' \"$cil\"; \
                 gc '(dontaudit hal_bluetooth_default vendor_ramdump_vendor_data_file (dir (read open)))' \"$cil\"; \
                 gc '(dontaudit appdomain su (unix_stream_socket (connectto)))' \"$cil\"; \
                 gc '(allow platform_app vendor_sysfs_battery_supply (file (read write open getattr)))' \"$cil\"",
                eval_sepolicy_counts,
            ),
            (
                "/persist symlink labeled u:object_r:rootfs:s0 (no persist_file / unlabeled fallback)",
                "ls -ldZ /persist 2>/dev/null",
                eval_persist_label,
            ),
            (
                "Required GSI symlinks (/product, /system_ext, /system/bin/adbd) intact & unshadowed",
                r#"printf 'product=%s\nsystem_ext=%s\nadbd=%s\nshadowed_mounts=%s\n' \
    "$(readlink /product 2>/dev/null)" \
    "$(readlink /system_ext 2>/dev/null)" \
    "$(readlink /system/bin/adbd 2>/dev/null)" \
    "$(awk '$2 == "/product" || $2 == "/system_ext" {c++} END{print c+0}' /proc/mounts)""#,
                eval_gsi_symlinks,
            ),
        ],
    );

    let ro_case = if profile.extra_readonly_sysfs_attrs.is_empty() {
        String::new()
    } else {
        format!(
            "\n        {}) want=444 ;;",
            profile.extra_readonly_sysfs_attrs.join("|")
        )
    };
    let live_se_cmd = format!(
        r#"stored=$(tr -d '[:space:]' < /system/etc/selinux/plat_sepolicy_and_mapping.sha256 2>/dev/null)
cil_sha=$(sha256sum /system/etc/selinux/plat_sepolicy.cil 2>/dev/null | awk '{{print $1}}')
nodes=0; bad=""
for entry in /sys/kernel/qhen /sys/kernel/qhen/*; do
    [ -e "$entry" ] || continue
    nodes=$((nodes + 1))
    mode=$(stat -c '%a' "$entry" 2>/dev/null)
    ctx=$(stat -c '%C' "$entry" 2>/dev/null)
    name=${{entry##*/}}
    case "$name" in
        qhen) want=755 ;;
        sleep) want=200 ;;{ro_case}
        *) want=644 ;;
    esac
    if [ "$ctx" != "u:object_r:sysfs_qhen:s0" ] || [ "$mode" != "$want" ]; then
        bad="${{bad:+$bad,}}$name:$mode:$ctx"
    fi
done
printf 'stored_sha=%s\ncil_sha=%s\nqhen_nodes=%d\nbad_qhen=%s\nctx_lb=%s\nctx_mm=%s\nctx_hs=%s\nctx_hw_rev=%s\n' \
    "$stored" "$cil_sha" "$nodes" "$bad" \
    "$(getprop -Z persist.sys.qhen.lightbar 2>/dev/null)" \
    "$(getprop -Z sys.qhen.mic_muted 2>/dev/null)" \
    "$(getprop -Z sys.qhen.hub_state 2>/dev/null)" \
    "$(getprop -Z ro.boot.hardware.revision 2>/dev/null)""#
    );
    let live_se_raw = validator.shell(&live_se_cmd);
    check_eval(
        validator,
        "SELinux digest synced & live sysfs_qhen / qhen_ctrl_prop / vendor_psn_prop labels active",
        eval_sepolicy_live_labels(&live_se_raw, profile),
    );

    let vboot_raw = validator.shell(
        "printf 'vboot=%s\\nverity=%s\\ndisplay=%s\\ndevice=%s\\nsrc_order=%s\\n\
         sec_patch=%s\\nvendor_patch=%s\\npids=%s\\n' \
         \"$(getprop ro.boot.verifiedbootstate)\" \
         \"$(getprop ro.boot.veritymode)\" \
         \"$(getprop ro.build.display.id)\" \
         \"$(getprop ro.product.device)\" \
         \"$(getprop ro.product.property_source_order)\" \
         \"$(getprop ro.build.version.security_patch)\" \
         \"$(getprop ro.vendor.build.security_patch)\" \
         \"$(pidof com.android.phone com.android.nfc com.qualcomm.qti.cne 2>/dev/null || true)\"",
    );
    check_eval(
        validator,
        "Verified Boot/verity, device identity, SPL parity & blocked persistent apps",
        eval_vboot_and_blocked_pids(&vboot_raw, profile),
    );

    run_shell_check_table(
        validator,
        &[
            (
                "/sys/kernel/qhen rejects malformed writes, clamps lightbar RGB & legacy qhend absent",
                r#"tested=0; accepted=""; mutated=""
check_bad() {
    attr="$1"; val="$2"; path="/sys/kernel/qhen/$attr"
    before=$(cat "$path" 2>/dev/null)
    tested=$((tested + 1))
    if sh -c 'printf "%s\n" "$1" > "$2"' _ "$val" "$path" >/dev/null 2>&1; then
        accepted="${accepted:+$accepted,}$attr=$val"
    fi
    after=$(cat "$path" 2>/dev/null)
    if [ -z "$before" ] || [ "$before" != "$after" ]; then
        mutated="${mutated:+$mutated,}$attr:$before->$after"
        [ -n "$before" ] && printf '%s\n' "$before" > "$path" 2>/dev/null || true
    fi
}
check_bad lightbar invalid
check_bad lightbar 1,2,3,4
check_bad lightbar 1,2
check_bad mic_muted 2
check_bad mic_muted abc
lb_orig=$(cat /sys/kernel/qhen/lightbar 2>/dev/null)
clamped=""; clamp_restored=0
if [ -n "$lb_orig" ]; then
    trap 'printf "%s\n" "$lb_orig" > /sys/kernel/qhen/lightbar 2>/dev/null' EXIT
    printf '300,-5,128\n' > /sys/kernel/qhen/lightbar 2>/dev/null
    clamped=$(cat /sys/kernel/qhen/lightbar 2>/dev/null)
    printf '%s\n' "$lb_orig" > /sys/kernel/qhen/lightbar 2>/dev/null
    trap - EXIT
    [ "$(cat /sys/kernel/qhen/lightbar 2>/dev/null)" = "$lb_orig" ] && clamp_restored=1
fi
legacy=$(test -e /system/bin/qhend && echo present || echo absent)
printf 'tested=%d\naccepted=%s\nmutated=%s\nclamped=%s\nclamp_restored=%d\nlegacy=%s\n' \
    "$tested" "$accepted" "$mutated" "$clamped" "$clamp_restored" "$legacy""#,
                eval_qhen_sysfs_validation,
            ),
            (
                "Hardened ADB/OEM/JDWP build props active",
                "for key in ro.secure ro.adb.secure ro.debuggable ro.oem_unlock_supported \
                 persist.debug.dalvik.vm.jdwp.enabled ro.ota.allow_downgrade \
                 persist.logd.logpersistd persist.sys.usb.config; do \
                 printf '%s=%s\\n' \"$key\" \"$(getprop \"$key\")\"; done",
                eval_build_props,
            ),
            (
                "Stale prebuilt OAT removed for DEX-patched services.jar, Launcher3QuickStep & Settings",
                r#"for path in /system/framework/oat/arm64/services.art /system/framework/oat/arm64/services.odex /system/framework/oat/arm64/services.vdex /system/system_ext/priv-app/Launcher3QuickStep/oat/arm64/Launcher3QuickStep.art /system/system_ext/priv-app/Launcher3QuickStep/oat/arm64/Launcher3QuickStep.odex /system/system_ext/priv-app/Launcher3QuickStep/oat/arm64/Launcher3QuickStep.vdex /system/system_ext/priv-app/Settings/oat/arm64/Settings.art /system/system_ext/priv-app/Settings/oat/arm64/Settings.odex /system/system_ext/priv-app/Settings/oat/arm64/Settings.vdex; do [ -e "$path" ] && echo "$path"; done"#,
                eval_stale_oat_absent,
            ),
        ],
    );

    let ota_raw = validator.shell(
        r#"zip=/system/etc/security/otacerts.zip
zip_ok=0; unzip -t "$zip" >/dev/null 2>&1 && zip_ok=1
names=$(unzip -l "$zip" 2>/dev/null | awk '/\.x509\.pem$/ {print $NF}')
testkey=0; pem_count=0; valid_pems=0
for name in $names; do
    case "$name" in
        *.x509.pem)
            pem_count=$((pem_count + 1))
            [ "$name" = "testkey.x509.pem" ] && testkey=$((testkey + 1))
            body=$(unzip -p "$zip" "$name" 2>/dev/null)
            if printf '%s\n' "$body" | grep -qF -- '-----BEGIN CERTIFICATE-----' && \
               printf '%s\n' "$body" | grep -qF -- '-----END CERTIFICATE-----'; then
                valid_pems=$((valid_pems + 1))
            fi
            ;;
    esac
done
skip=/system/system_ext/etc/init/config/skip_mount.cfg
gcx() { grep -cxF "$1" "$skip" 2>/dev/null || [ -e "$skip" ] || echo -1; }
printf 'zip_ok=%d\ntestkey=%d\npem_count=%d\nvalid_pems=%d\nue=%s\nskip_oem=%s\nskip_product=%s\nskip_system_ext=%s\nab_ota=%s\n' \
    "$zip_ok" "$testkey" "$pem_count" "$valid_pems" \
    "$(service check android.os.UpdateEngineService 2>/dev/null)" \
    "$(gcx /oem)" "$(gcx /product)" "$(gcx /system_ext)" \
    "$(getprop ro.product.ab_ota_partitions)""#,
    );
    check_eval(
        validator,
        "OTA readiness (valid PEMs in otacerts.zip, UpdateEngineService, skip_mount.cfg, ab_ota_partitions)",
        eval_ota_readiness(&ota_raw),
    );
    kv
}

fn build_bind_mount_probe_cmd(profile: &DeviceProfile) -> String {
    let mut pairs = String::new();
    for spec in profile.bind_mounts() {
        pairs.push(' ');
        pairs.push_str(spec.source);
        pairs.push(':');
        pairs.push_str(spec.target);
    }
    format!(
        r#"for pair in{pairs}; do
    src=${{pair%%:*}}; dst=${{pair#*:}}
    mnt=$(awk -v target="$dst" '$2 == target {{c++}} END{{print c+0}}' /proc/mounts)
    same=0
    if [ ! -e "$src" ]; then
        same=unstaged
    elif [ -d "$src" ] && [ -d "$dst" ]; then
        [ "$(stat -c '%d:%i' "$src" 2>/dev/null)" = "$(stat -c '%d:%i' "$dst" 2>/dev/null)" ] && same=1
    elif [ -f "$src" ] && [ -f "$dst" ]; then
        cmp -s "$src" "$dst" 2>/dev/null && same=1
    fi
    meta=$(stat -c '%a|%C' "$dst" 2>/dev/null || echo 'missing|missing')
    printf '%s|%s|%s|%s\n' "$dst" "$mnt" "$same" "$meta"
done"#
    )
}

fn build_vintf_mask_probe_cmd(profile: &DeviceProfile) -> String {
    let mut vintf_targets = String::new();
    for fragment in profile.masked_vintf_fragments() {
        vintf_targets.push_str(" /vendor/etc/vintf/manifest/");
        vintf_targets.push_str(fragment);
    }
    let mut app_targets = String::new();
    for app in profile.masked_vendor_apps() {
        app_targets.push_str(" /vendor/app/");
        app_targets.push_str(app);
    }
    format!(
        r#"empty_vintf=/system/etc/qhen_empty_vintf_manifest.xml
empty_app=/system/etc/qhen_empty_app
[ -f "$empty_vintf" ] && echo 1 || echo 0
[ -d "$empty_app" ] && echo 1 || echo 0
checked=0
for target in{vintf_targets}; do
    if [ ! -e "$target" ]; then
        echo "missing:$target"
        continue
    fi
    checked=$((checked + 1))
    if ! awk -v t="$target" '$2 == t {{found=1}} END{{exit !found}}' /proc/mounts; then
        echo "unmasked:$target"
    elif ! cmp -s "$empty_vintf" "$target" 2>/dev/null; then
        echo "mismatch:$target"
    fi
done
for appdir in{app_targets}; do
    if [ ! -e "$appdir" ]; then
        echo "missing:$appdir"
        continue
    fi
    checked=$((checked + 1))
    if ! awk -v t="$appdir" '$2 == t {{found=1}} END{{exit !found}}' /proc/mounts; then
        echo "unmasked:$appdir"
    elif [ -n "$(ls -A "$appdir" 2>/dev/null)" ]; then
        echo "nonempty:$appdir"
    elif [ "$(stat -c '%C' "$appdir" 2>/dev/null)" != "u:object_r:vendor_app_file:s0" ]; then
        echo "badctx:$appdir"
    fi
done
echo "checked:$checked""#
    )
}

pub(super) fn check_vendor_bind_mounts(validator: &mut Validator, profile: &DeviceProfile) {
    println!("\n[*] 2. Vendor Bind-Mounts, VINTF & HIDL...");
    let probe_raw = validator.shell(&build_bind_mount_probe_cmd(profile));
    let rows: BTreeMap<&str, &str> = probe_raw
        .lines()
        .map(str::trim)
        .filter_map(|line| line.split_once('|').map(|(target, _)| (target, line)))
        .collect();
    for spec in profile.bind_mounts() {
        let (ok, detail) = eval_bind_mount_entry(spec, rows.get(spec.target).copied());
        validator.check(
            &format!("Bind-mount verified: {}", spec.target),
            ok,
            &detail,
        );
    }

    let mask_raw = validator.shell(&build_vintf_mask_probe_cmd(profile));
    check_eval(
        validator,
        "Absent-hardware VINTF manifests & CneApp/IWlanService/QCC-TR-UI bind-masked and empty",
        eval_vintf_and_app_masks(&mask_raw, profile),
    );

    let gk_probe = match profile.gatekeeper_hal {
        GatekeeperHal::Aidl => {
            "service check android.hardware.gatekeeper.IGatekeeper/default 2>/dev/null | grep -q ': found$' && echo found || echo missing"
        }
        GatekeeperHal::Hidl => {
            "printf '%s\\n' \"$hidl\" | grep -qF 'android.hardware.gatekeeper@1.0::IGatekeeper/default' && echo found || echo missing"
        }
    };
    let absent_hals = profile.absent_aidl_hals().collect::<Vec<_>>().join(" ");
    let vintf_svc_cmd = format!(
        r#"mp={manifest}
gk_m=$(grep -cF '<name>android.hardware.gatekeeper</name>' "$mp" 2>/dev/null || [ -e "$mp" ] || echo -1)
stripped=$(grep -cE '{stripped_re}' "$mp" 2>/dev/null || [ -e "$mp" ] || echo -1)
hidl=$(lshal --neat 2>/dev/null)
gk_svc=$({gk_probe})
leaked=""; checked=0
for svc in {absent_hals}; do
    checked=$((checked + 1))
    if service check "$svc" 2>/dev/null | grep -q ': found$'; then
        leaked="${{leaked:+$leaked,}}$svc"
    fi
done
printf 'gk_manifest=%s\nstripped_hits=%s\ngk_svc=%s\nchecked_hals=%d\nleaked_hals=%s\n' \
    "$gk_m" "$stripped" "$gk_svc" "$checked" "$leaked"
printf 'hidl_alloc=%s\nhidl_mgr=%s\nhidl_token=%s\nhidl_mem=%s\n' \
    "$(printf '%s\n' "$hidl" | grep -cF 'android.hidl.allocator@1.0::IAllocator/ashmem')" \
    "$(printf '%s\n' "$hidl" | grep -cF 'android.hidl.manager@1.2::IServiceManager/default')" \
    "$(printf '%s\n' "$hidl" | grep -cF 'android.hidl.token@1.0::ITokenManager/default')" \
    "$(printf '%s\n' "$hidl" | grep -cF 'android.hidl.memory@1.0::')""#,
        manifest = profile.vendor_vintf_manifest,
        stripped_re = profile.stripped_vintf_regex,
    );
    let vintf_svc_raw = validator.shell(&vintf_svc_cmd);
    check_eval(
        validator,
        "Masked AIDL HALs absent from servicemanager, IGatekeeper live & HIDL runtime active",
        eval_vintf_servicemanager_and_hidl(&vintf_svc_raw, profile),
    );
}

pub(super) fn check_runtime_health_logs(validator: &mut Validator, profile: &DeviceProfile) {
    println!("\n[*] 10. Runtime Health (init, SELinux AVCs & Crash Buffer)...");
    // Query both dmesg and logcat's auditd events buffer (deduplicated) so denials are not missed
    // when dmesg wraps. Exclude scontext=u:r:shell:s0 denials on sysfs_qhen/qhen_ctrl_prop/hub
    // sysfs generated intentionally by the unrooted control-guard probe at the start of run_all.
    // Scope init mounton matching to Q-HEN's bind-mount target types so stock Qualcomm tracefs
    // remount denials on /sys/kernel/tracing (debugfs_tracing_debug) do not trigger failures.
    let mut mounton_types =
        "vendor_file|vendor_configs_file|vendor_app_file|vendor_firmware_file|qti_display_boot_exec"
            .to_owned();
    for target_type in profile.extra_mounton_types {
        mounton_types.push('|');
        mounton_types.push_str(target_type);
    }
    let extra_avc = if profile.extra_avc_regex.is_empty() {
        String::new()
    } else {
        format!("|{}", profile.extra_avc_regex)
    };
    let health_cmd = format!(
        r#"dmesg 2>/dev/null | grep -E 'init:.*qhen\.rc.*(failed|returned error)' | head -n 10 | sed 's/^/rc_err:/'
{{ dmesg 2>/dev/null; logcat -b events -d -s auditd 2>/dev/null; }} | \
    grep 'avc:.*denied' | grep 'permissive=0' | \
    grep -vE 'scontext=u:r:shell:s0.*(sysfs_qhen|qhen_ctrl_prop|sysfs_hub)' | \
    grep -E 'sysfs_qhen|qhen_ctrl_prop|scontext=u:r:hal_bluetooth_default:s0|scontext=u:r:hal_thermal{extra_avc}|[{{] mounton [}}].*scontext=u:r:init:s0.*tcontext=u:object_r:({mounton_types}):s0|scontext=u:r:platform_app:s0.*(proc_asound|vendor_sysfs_battery_supply)|scontext=u:r:system_suspend:s0.*sysfs_rtc|persist_file' | \
    sed -E 's/^.*(avc:)/\1/; s/pid=[0-9]+ //; s/ino=[0-9]+ //' | sort -u | \
    head -n 10 | sed 's/^/avc:/'
logcat -b crash -d -t 200 2>/dev/null | grep -E 'Fatal signal|FATAL EXCEPTION|Process:' | head -n 40 | sed 's/^/crash:/'"#
    );
    let raw = validator.shell(&health_cmd);
    check_eval(
        validator,
        "No qhen.rc init failures, managed-domain AVC denials, or critical process crashes",
        eval_runtime_health_logs(&raw, profile),
    );
}
