//! Property override and init.recovery.qcom.rc USB setup patchers.

use crate::error::{PatchError, PatchResult};
use crate::recovery_unlock::{
    RECOVERY_INIT_QCOM_RC_CPIO_PATH, RECOVERY_INIT_RC_CPIO_PATH, RECOVERY_PROP_DEFAULT_CPIO_PATH,
};

const RECOVERY_SHOW_TEXT_ARG: &str = "--show_text";

pub const RECOVERY_USB_HUB_POWER_CTRL_PATH: &str =
    "/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl";
const RECOVERY_USB_CONTROLLER_HEADER: &str = "on property:ro.boot.usbcontroller=*";

/// Selects the USB controller setup lines written into init.recovery.qcom.rc.
///
/// The PlayStation Portal routes its USB-C port through an internal hub controlled by
/// hubPowerCtrl; writing 1 switches it into wired USB device mode so ADB, fastbootd, and sideload
/// work in recovery. Some platforms also require forcing dwc3_msm into peripheral mode before the
/// UDC node appears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryUsbMode {
    /// Switch the internal USB hub to device mode and wait for the UDC node.
    HubOnly,
    /// Switch the internal USB hub, set dwc3_msm into peripheral mode, and wait for the UDC node.
    HubAndDwc3Peripheral { controller: &'static str },
}

impl RecoveryUsbMode {
    // Bound every sysfs wait so recovery boot cannot stall if a node is delayed.
    fn controller_body(self) -> Vec<String> {
        let mut lines = vec![
            "    setprop sys.usb.controller ${ro.boot.usbcontroller}".to_owned(),
            format!("    wait {RECOVERY_USB_HUB_POWER_CTRL_PATH} 15"),
            format!("    write {RECOVERY_USB_HUB_POWER_CTRL_PATH} 1"),
        ];
        if let Self::HubAndDwc3Peripheral { controller } = self {
            let mode_path = format!("/sys/bus/platform/devices/{controller}/mode");
            lines.push(format!("    wait {mode_path} 5"));
            lines.push(format!("    write {mode_path} peripheral"));
        }
        lines.push("    wait /sys/class/udc/${ro.boot.usbcontroller} 5".to_owned());
        lines
    }
}

// Recovery /prop.default overrides:
// - ro.boot.verifiedbootstate=orange makes recovery, fastbootd, and adbd treat the device as
//   unlocked (requires the PropertySet "ro." guard bypass because ro.boot.* is imported earlier).
// - ro.debuggable=1 and service.adb.root=1 enable ADB and start adbd as root in recovery.
// - ro.ota.allow_downgrade=1 lets OTA updates install packages with older build timestamps, such
//   as switching between stock and custom builds or reinstalling an earlier release.
const RECOVERY_PROP_OVERRIDES: [(&str, &str); 4] = [
    ("ro.boot.verifiedbootstate", "orange"),
    ("ro.debuggable", "1"),
    ("service.adb.root", "1"),
    ("ro.ota.allow_downgrade", "1"),
];

pub(crate) fn require_utf8<'a>(bytes: &'a [u8], path: &str) -> PatchResult<&'a str> {
    std::str::from_utf8(bytes)
        .map_err(|_| PatchError::InvalidArg(format!("{path} is not valid UTF-8")))
}

fn parse_prop_kv(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (key, val) = trimmed.split_once('=')?;
    Some((key.trim(), val.trim()))
}

/// Replaces existing entries matching keys in overrides in place (dropping later duplicates of any
/// overridden key) and appends missing key=value entries in override order using line_sep.
///
/// When section_header is Some and at least one key is appended, a blank line (if output is
/// non-empty) and section_header precede the appended entries. Keys in overrides must be unique.
/// Uses a linear scan instead of HashMap/HashSet so early-boot PID 1 never invokes getrandom.
pub fn apply_prop_overrides(
    orig: &str,
    overrides: &[(&str, &str)],
    line_sep: &str,
    section_header: Option<&str>,
) -> String {
    let mut seen = vec![false; overrides.len()];
    let mut out = String::with_capacity(orig.len() + overrides.len() * 32);
    for line in orig.lines() {
        let matched = parse_prop_kv(line)
            .and_then(|(key, _)| overrides.iter().position(|(ov_key, _)| *ov_key == key));
        let Some(idx) = matched else {
            out.push_str(line);
            out.push_str(line_sep);
            continue;
        };
        if !seen[idx] {
            seen[idx] = true;
            let (key, val) = overrides[idx];
            out.push_str(key);
            out.push('=');
            out.push_str(val);
            out.push_str(line_sep);
        }
    }

    if seen.iter().all(|&was_seen| was_seen) {
        return out;
    }
    if let Some(header) = section_header {
        if !out.is_empty() {
            out.push_str(line_sep);
        }
        out.push_str(header);
        out.push_str(line_sep);
    }
    for (&(key, val), &was_seen) in overrides.iter().zip(seen.iter()) {
        if !was_seen {
            out.push_str(key);
            out.push('=');
            out.push_str(val);
            out.push_str(line_sep);
        }
    }
    out
}

/// Verifies that every (key, value) pair in overrides appears exactly once in text as an exact
/// trimmed key=value line, rejecting missing, duplicate, or conflicting entries.
pub fn verify_prop_overrides(
    text: &str,
    overrides: &[(&str, &str)],
    path: &str,
) -> PatchResult<()> {
    let mut counts = vec![0_usize; overrides.len()];
    for line in text.lines() {
        let Some((key, _val)) = parse_prop_kv(line) else {
            continue;
        };
        let Some(idx) = overrides.iter().position(|(ov_key, _)| *ov_key == key) else {
            continue;
        };
        let (expected_key, expected_val) = overrides[idx];
        counts[idx] += 1;
        let trimmed = line.trim();
        let exact = trimmed
            .strip_prefix(expected_key)
            .and_then(|rest| rest.strip_prefix('='))
            == Some(expected_val);
        if !exact {
            return Err(PatchError::BadMessage(format!(
                "{path} has unexpected {expected_key} entry '{trimmed}'"
            )));
        }
    }
    for (idx, &(expected_key, expected_val)) in overrides.iter().enumerate() {
        if counts[idx] != 1 {
            return Err(PatchError::BadMessage(format!(
                "{path} expected one '{expected_key}={expected_val}' entry (found {})",
                counts[idx]
            )));
        }
    }
    Ok(())
}

pub fn verify_recovery_prop_default_bytes(prop_bytes: &[u8]) -> PatchResult<()> {
    let text = require_utf8(prop_bytes, RECOVERY_PROP_DEFAULT_CPIO_PATH)?;
    verify_prop_overrides(
        text,
        &RECOVERY_PROP_OVERRIDES,
        RECOVERY_PROP_DEFAULT_CPIO_PATH,
    )
}

/// Applies RECOVERY_PROP_OVERRIDES to recovery /prop.default so recovery reports an unlocked boot
/// state, runs adbd as root, and permits downgrade OTAs.
pub fn patch_recovery_prop_default_bytes(prop_bytes: &mut Vec<u8>) -> PatchResult<bool> {
    let text = require_utf8(prop_bytes, RECOVERY_PROP_DEFAULT_CPIO_PATH)?;
    if verify_recovery_prop_default_bytes(prop_bytes).is_ok() {
        return Ok(false);
    }
    let rebuilt = apply_prop_overrides(text, &RECOVERY_PROP_OVERRIDES, "\n", None).into_bytes();
    verify_recovery_prop_default_bytes(&rebuilt)?;
    *prop_bytes = rebuilt;
    Ok(true)
}

fn rc_strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("")
}

fn rc_section_keyword(line: &str) -> Option<&str> {
    let stripped = rc_strip_comment(line);
    if stripped.trim().is_empty() || stripped.starts_with([' ', '\t']) {
        return None;
    }
    stripped.split_whitespace().next()
}

fn rc_header_matches(line: &str, expected: &str) -> bool {
    rc_section_keyword(line).is_some()
        && rc_strip_comment(line)
            .split_whitespace()
            .eq(expected.split_whitespace())
}

fn rc_usb_state_ok(text: &str, usb_mode: RecoveryUsbMode) -> PatchResult<()> {
    let mut in_usb_ctrl = false;
    let mut usb_sections = 0_usize;
    let mut usb_lines = Vec::new();

    for line in text.lines() {
        if rc_section_keyword(line).is_some() {
            in_usb_ctrl = rc_header_matches(line, RECOVERY_USB_CONTROLLER_HEADER);
            if in_usb_ctrl {
                usb_sections += 1;
            }
            continue;
        }
        if in_usb_ctrl {
            let trimmed = rc_strip_comment(line).trim();
            if !trimmed.is_empty() {
                usb_lines.push(trimmed);
            }
        }
    }

    if usb_sections != 1 {
        return Err(PatchError::BadMessage(format!(
            "{RECOVERY_INIT_QCOM_RC_CPIO_PATH} expected one {RECOVERY_USB_CONTROLLER_HEADER} section (found {usb_sections})"
        )));
    }
    let expected_body = usb_mode.controller_body();
    let body_matches = usb_lines.len() == expected_body.len()
        && usb_lines
            .iter()
            .zip(expected_body.iter())
            .all(|(actual, exp)| actual.split_whitespace().eq(exp.split_whitespace()));
    if !body_matches {
        return Err(PatchError::BadMessage(format!(
            "{RECOVERY_INIT_QCOM_RC_CPIO_PATH} missing expected USB setup sequence ({usb_mode:?})"
        )));
    }
    Ok(())
}

pub fn verify_recovery_init_qcom_rc_bytes(
    rc_bytes: &[u8],
    usb_mode: RecoveryUsbMode,
) -> PatchResult<()> {
    rc_usb_state_ok(
        require_utf8(rc_bytes, RECOVERY_INIT_QCOM_RC_CPIO_PATH)?,
        usb_mode,
    )
}

fn section_bounds(lines: &[String], hdr_idx: usize) -> (usize, usize) {
    let sec_end = lines
        .iter()
        .enumerate()
        .skip(hdr_idx + 1)
        .find(|(_, line)| rc_section_keyword(line).is_some())
        .map_or(lines.len(), |(idx, _)| idx);
    let last_content = (hdr_idx + 1..sec_end)
        .rfind(|&idx| !lines[idx].trim().is_empty())
        .unwrap_or(hdr_idx);
    (sec_end, last_content)
}

fn replace_rc_section(lines: &mut Vec<String>, header: &str, body: &[String]) -> PatchResult<()> {
    let hdrs: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| rc_header_matches(line, header))
        .map(|(idx, _)| idx)
        .collect();

    let Some(&first_hdr) = hdrs.first() else {
        return Err(PatchError::NotFound(format!(
            "{RECOVERY_INIT_QCOM_RC_CPIO_PATH} missing {header} section"
        )));
    };

    let mut replacement = Vec::with_capacity(1 + body.len());
    replacement.push(header.to_owned());
    replacement.extend(body.iter().cloned());

    for &extra in hdrs.iter().skip(1).rev() {
        let (end, _) = section_bounds(lines, extra);
        lines.drain(extra..end);
    }
    let (_, last_content) = section_bounds(lines, first_hdr);
    lines.splice(first_hdr..=last_content, replacement);
    Ok(())
}

/// Rewrites on property:ro.boot.usbcontroller=* in init.recovery.qcom.rc for usb_mode so the
/// internal USB hub (and dwc3_msm when needed) enters device mode and the UDC node is ready before
/// recovery configfs binds ADB or fastbootd.
pub fn patch_recovery_init_qcom_rc_bytes(
    rc_bytes: &mut Vec<u8>,
    usb_mode: RecoveryUsbMode,
) -> PatchResult<bool> {
    let text = require_utf8(rc_bytes, RECOVERY_INIT_QCOM_RC_CPIO_PATH)?;
    if rc_usb_state_ok(text, usb_mode).is_ok() {
        return Ok(false);
    }
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let body = usb_mode.controller_body();
    replace_rc_section(&mut lines, RECOVERY_USB_CONTROLLER_HEADER, &body)?;

    let mut rebuilt = lines.join("\n");
    rebuilt.push('\n');
    let out = rebuilt.into_bytes();
    if out == *rc_bytes {
        return Ok(false);
    }
    *rc_bytes = out;
    Ok(true)
}

fn is_recovery_service_line(line: &str) -> bool {
    if rc_section_keyword(line) != Some("service") {
        return false;
    }
    let mut tokens = rc_strip_comment(line).split_whitespace();
    tokens.next() == Some("service") && tokens.next() == Some("recovery")
}

fn find_recovery_service_line(text: &str) -> PatchResult<(usize, bool)> {
    let mut matched = Vec::new();
    for (line_idx, line) in text.lines().enumerate() {
        if !is_recovery_service_line(line) {
            continue;
        }
        let has_flag = rc_strip_comment(line)
            .split_whitespace()
            .skip(3)
            .any(|token| token == RECOVERY_SHOW_TEXT_ARG);
        matched.push((line_idx, has_flag));
    }
    if matched.is_empty() {
        return Err(PatchError::NotFound(format!(
            "{RECOVERY_INIT_RC_CPIO_PATH} missing service recovery definition"
        )));
    }
    if matched.len() > 1 {
        return Err(PatchError::BadMessage(format!(
            "{RECOVERY_INIT_RC_CPIO_PATH} expected one service recovery definition (found {})",
            matched.len()
        )));
    }
    Ok(matched[0])
}

/// Appends --show_text to service recovery in recovery system/etc/init/hw/init.rc so direct
/// recovery boot opens the text menu without writing a boot-recovery BCB to /misc, preserving ABL
/// trial-boot retry accounting and avoiding stale recovery boot loops after power loss.
pub fn patch_recovery_init_rc_show_text_bytes(rc_bytes: &mut Vec<u8>) -> PatchResult<bool> {
    let text = require_utf8(rc_bytes, RECOVERY_INIT_RC_CPIO_PATH)?;
    let (target_idx, has_flag) = find_recovery_service_line(text)?;
    if has_flag {
        return Ok(false);
    }
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let orig_line = &lines[target_idx];
    let updated = match orig_line.find('#') {
        Some(comment_pos) => {
            let head = orig_line[..comment_pos].trim_end_matches([' ', '\t']);
            let tail = &orig_line[comment_pos..];
            format!("{head} {RECOVERY_SHOW_TEXT_ARG} {tail}")
        }
        None => {
            let head = orig_line.trim_end_matches([' ', '\t']);
            format!("{head} {RECOVERY_SHOW_TEXT_ARG}")
        }
    };
    lines[target_idx] = updated;
    let mut rebuilt = lines.join("\n");
    rebuilt.push('\n');
    *rc_bytes = rebuilt.into_bytes();
    Ok(true)
}
