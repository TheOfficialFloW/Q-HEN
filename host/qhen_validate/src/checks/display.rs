//! Display, orientation lock, SystemUI/Wi-Fi overlays, QS tile routing, standby, and Doze checks.

use super::dualsense_audio::has_evdev_ff_rumble;
use super::{check_eval, eval_expected_kv, is_adb_error, kv_i64, kv_str, run_shell_check_table};
use crate::adb::LONG_SHELL_TIMEOUT;
use crate::platform::DeviceProfile;
use crate::validator::{Validator, collapse_whitespace, parse_kv_lines};

// At screen_brightness=1 (0.001 float floor on a 0..4095 backlight), panel0-backlight must stay
// strictly above 0 (so qhen.sh still treats the panel as on) and dim well below stock levels.
const BACKLIGHT_MIN_FLOOR: i64 = 1;
const BACKLIGHT_MIN_CEIL: i64 = 64;

const EXPECTED_FW_RRO_KV: &[(&str, &str)] = &[
    ("config_disableUsbPermissionDialogs", "true"),
    ("config_supportAutoRotation", "false"),
    ("config_useCurrentRotationOnRotationLockChange", "true"),
    ("config_safe_media_volume_enabled", "false"),
    ("config_voice_capable", "false"),
    ("config_mobile_data_capable", "false"),
    ("config_sms_capable", "false"),
    ("config_cellBroadcastAppLinks", "false"),
    ("config_telephony5gNonStandalone", "false"),
    ("config_telephony5gStandalone", "false"),
    ("config_supportAudioSourceUnprocessed", "true"),
    ("config_autoPowerModeUseMotionSensor", "false"),
    ("config_flipToScreenOffEnabled", "false"),
    ("config_dozeAlwaysOnDisplayAvailable", "false"),
    ("config_automatic_brightness_available", "false"),
    ("config_unplugTurnsOnScreen", "true"),
    ("config_dreamsSupported", "false"),
    ("config_dreamsEnabledByDefault", "false"),
    ("config_dozeComponent", "empty"),
    ("config_dreamsDefaultComponent", "empty"),
    ("config_mainDisplayShape", "empty"),
    ("rounded_corner_radius", "0.0dip"),
    ("config_screenBrightnessSettingMinimum", "1"),
    ("config_screenBrightnessSettingMinimumFloat", "0.001"),
    ("config_screenBrightnessSettingMaximumFloat", "1.0"),
    ("config_screenBrightnessSettingDefaultFloat", "0.4"),
];

const EXPECTED_WIFI_RRO_KV: &[(&str, &str)] = &[
    ("config_wifi6ghzSupport", "false"),
    ("config_wifiSoftap6ghzSupported", "false"),
    ("config_wifiSoftapHeSuBeamformeeSupported", "false"),
    ("config_wifiSoftapHeSuBeamformerSupported", "false"),
    ("config_wifiSoftapIeee80211axSupported", "false"),
    ("config_wifiDelayDisconnectOnImsLostMs", "0"),
];

/// Validates DisplayDeviceInfo tokens and platform display override properties.
#[doc(hidden)]
pub fn eval_display_panel_and_props(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    let expected_props: Vec<(&str, &str)> = profile.display.expected_props().collect();
    let (props_ok, mut issues, kv) = eval_expected_kv(raw, &expected_props);
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let info = kv_str(&kv, "display_info", "");
    for token in profile.display.required_info_tokens() {
        if !info.contains(token) {
            issues.push(format!("missing '{token}'"));
        }
    }
    let ok = props_ok && issues.is_empty();
    if ok {
        (
            true,
            format!(
                "1080x1920@60Hz SDR, props: {}, brightness: 0.001/0.4/1.0",
                expected_props.len()
            ),
        )
    } else {
        (false, issues.join(", "))
    }
}

/// Validates a live minimum-brightness round-trip against panel0-backlight/brightness.
#[doc(hidden)]
pub fn eval_backlight_min_dimming(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let orig_setting = kv_i64(&kv, "orig_setting", -1);
    let orig_bl = kv_i64(&kv, "orig_bl", -1);
    let max_bl = kv_i64(&kv, "max_bl", -1);
    let min_bl = kv_i64(&kv, "min_bl", -1);
    let restored_setting = kv_i64(&kv, "restored_setting", -1);
    let restored_bl = kv_i64(&kv, "restored_bl", -1);

    let min_ok = (BACKLIGHT_MIN_FLOOR..=BACKLIGHT_MIN_CEIL).contains(&min_bl);
    let dropped_ok = orig_setting < 10 || min_bl < orig_bl;
    let restored_ok = orig_setting >= 0
        && restored_setting == orig_setting
        && (orig_setting < 10 || restored_bl > min_bl);
    let ok = max_bl == 4095 && min_ok && dropped_ok && restored_ok;
    (
        ok,
        format!(
            "setting: {orig_setting}->{restored_setting}, \
             backlight: {orig_bl}->{min_bl}->{restored_bl}/{max_bl}"
        ),
    )
}

/// Validates QsTilePreferencesActivity resolution and live long-press routing for both Q-HEN tiles.
#[doc(hidden)]
pub fn eval_qs_tile_preferences_routing(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let resolved = kv_str(&kv, "resolved", "");
    let orig_top = kv_str(&kv, "orig_top", "");
    let after_lb = kv_str(&kv, "after_lightbar", "");
    let after_ps = kv_str(&kv, "after_pslink", "");
    let after_back = kv_str(&kv, "after_back", "");

    let resolved_ok = resolved == "com.qhen/.QsTilePreferencesActivity";
    let was_pslink = orig_top.contains("com.qhen/.PsLinkActivity");
    let lb_ok = !after_lb.is_empty() && (was_pslink || !after_lb.contains("PsLinkActivity"));
    let ps_ok = after_ps.contains("com.qhen/.PsLinkActivity");
    let back_ok = was_pslink || !after_back.contains("com.qhen/.PsLinkActivity");
    let ok = resolved_ok && lb_ok && ps_ok && back_ok;
    (
        ok,
        format!(
            "resolved: {resolved}, lightbar_ignored: {lb_ok}, \
             pslink_opened: {ps_ok}, dismissed: {back_ok}"
        ),
    )
}

#[doc(hidden)]
pub fn eval_framework_rro_booleans(raw: &str) -> (bool, String) {
    let (kv_ok, mut issues, kv) = eval_expected_kv(raw, EXPECTED_FW_RRO_KV);
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let net_attrs = kv_str(&kv, "networkAttributes", "");
    let has_expected_nets = net_attrs.contains("wifi,1,")
        && net_attrs.contains("bluetooth,7,")
        && net_attrs.contains("ethernet,9,");
    let has_cellular_net = net_attrs
        .split_whitespace()
        .any(|entry| entry.starts_with("mobile,") || entry.contains(",0,"));
    if !has_expected_nets || has_cellular_net {
        issues.push(format!("networkAttributes: {net_attrs}"));
    }

    let icons: Vec<&str> = kv_str(&kv, "config_statusBarIcons", "")
        .split_whitespace()
        .collect();
    let pslink_after_bt = icons
        .windows(2)
        .any(|pair| pair == ["bluetooth", "ps_link__external"]);
    if !pslink_after_bt {
        issues.push("config_statusBarIcons: missing ps_link__external after bluetooth".to_owned());
    }

    let ok = kv_ok && issues.is_empty();
    if ok {
        (
            true,
            format!(
                "verified: {} framework RRO resources",
                EXPECTED_FW_RRO_KV.len() + 2
            ),
        )
    } else {
        (false, issues.join(", "))
    }
}

/// Validates QHenSystemUIOverlay resolved resources (doze_display_state_supported and default QS
/// tile list) and privapp-permissions-qhen.xml presence.
#[doc(hidden)]
pub fn eval_systemui_overlay(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let privapp = kv_str(&kv, "privapp", "") == "1";
    let doze = kv_str(&kv, "doze", "");
    let defaults = kv_str(&kv, "default_tiles", "");
    let defaults_ok = defaults.contains("custom(com.qhen/.PsLinkTileService)")
        && defaults.contains("custom(com.qhen/.LightBarTileService)")
        && !format!(",{defaults},").contains(",rotation,");
    let ok = privapp && doze == "false" && defaults_ok;
    (
        ok,
        format!(
            "privapp_xml: {privapp}, doze_display_state: {doze}, default_tiles_ok: {defaults_ok}"
        ),
    )
}

/// Validates QHenWifiOverlay resolved Mainline resources and WCNSS_qcom_cfg.ini IPA/fwlog disable.
#[doc(hidden)]
pub fn eval_wifi_rro_and_cfg(raw: &str) -> (bool, String) {
    let (rro_ok, mut issues, kv) = eval_expected_kv(raw, EXPECTED_WIFI_RRO_KV);
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let ipa_zero = kv_i64(&kv, "ipa_zero", -1);
    let ipa_total = kv_i64(&kv, "ipa_total", -1);
    let fwlog_zero = kv_i64(&kv, "fwlog_zero", -1);
    let fwlog_total = kv_i64(&kv, "fwlog_total", -1);

    if (ipa_zero, ipa_total) != (1, 1) {
        issues.push(format!("gIPAConfig: {ipa_zero}/{ipa_total}"));
    }
    if (fwlog_zero, fwlog_total) != (1, 1) {
        issues.push(format!("gEnablefwlog: {fwlog_zero}/{fwlog_total}"));
    }
    let ok = rro_ok && issues.is_empty();
    if ok {
        (
            true,
            format!(
                "rro: {}/{} ok, gIPAConfig: 0, gEnablefwlog: 0",
                EXPECTED_WIFI_RRO_KV.len(),
                EXPECTED_WIFI_RRO_KV.len(),
            ),
        )
    } else {
        (false, issues.join(", "))
    }
}

fn eval_assistant_no_hotword(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let hw_conn = kv_i64(&kv, "active_hw_conn", 1);
    let hw_rec = kv_i64(&kv, "hotword_rec", 1);
    let st_enrolled = kv_i64(&kv, "st_enrolled", 1);
    let st_active = kv_i64(&kv, "st_active", 1);
    let ok = hw_conn == 0 && hw_rec == 0 && st_enrolled == 0 && st_active == 0;
    (
        ok,
        format!("hw_conn: {hw_conn}, hw_rec: {hw_rec}, st: ({st_enrolled}/{st_active})"),
    )
}

fn eval_rotation_hardening(
    wm_after_settings: &str,
    wm_after_cmd: &str,
    post_user_rot: &str,
    post_accel_rot: &str,
) -> bool {
    let tokens = [
        "cur=1920x1080",
        "mCurrentRotation=ROTATION_90",
        "mUserRotationMode=USER_ROTATION_LOCKED",
        "mUserRotation=ROTATION_90",
    ];
    tokens.iter().all(|token| wm_after_settings.contains(token))
        && post_user_rot == "1"
        && post_accel_rot == "0"
        && tokens.iter().all(|token| wm_after_cmd.contains(token))
}

/// Validates a full standby sleep/s2idle/wake cycle, including Wi-Fi link/IP retention,
/// screen_on/hub_state transitions, and post-wake DualSense (FF_RUMBLE, lightbar, stick knobs)
/// and PS Link recovery.
#[doc(hidden)]
pub fn eval_standby_probe(
    raw: &str,
    hub_mode: &str,
    otg_active: bool,
    profile: &DeviceProfile,
) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let susp_before = kv_i64(&kv, "susp_before", -1);
    let susp_after = kv_i64(&kv, "susp_after", -1);
    let fail_before = kv_i64(&kv, "fail_before", -1);
    let fail_after = kv_i64(&kv, "fail_after", -1);
    let off_hub = kv_str(&kv, "off_hub", "?");
    let off_ssusb = kv_str(&kv, "off_ssusb", "?");
    let off_ssusb_rt = kv_str(&kv, "off_ssusb_rt", "?");
    let off_screen = kv_str(&kv, "off_screen_on", "?");
    let off_state = kv_str(&kv, "off_hub_state", "?");
    let off_ds = kv_str(&kv, "off_ds", "?");
    let wake_hub = kv_str(&kv, "wake_hub", "?");
    let wake_screen = kv_str(&kv, "wake_screen_on", "?");
    let wake_state = kv_str(&kv, "wake_hub_state", "?");
    let wake_ds = kv_str(&kv, "wake_ds", "?");
    let wake_ff = kv_str(&kv, "wake_ff", "");
    let wake_pslink = kv_str(&kv, "wake_pslink", "?");
    let lb_before = kv_str(&kv, "lb_before", "");
    let lb_after = kv_str(&kv, "lb_after", "");
    let ip_before = kv_str(&kv, "ip_before", "");
    let ip_off = kv_str(&kv, "ip_off", "");
    let wl_link = kv_str(&kv, "wl_link", "");
    let wl_stat = kv_str(&kv, "wl_stat", "");

    let wifi_ok = wl_stat.contains("Wifi is enabled")
        && wl_link.contains("UP")
        && (ip_before.is_empty() || ip_before == ip_off);
    let s2idle_ok = susp_before >= 0 && susp_after > susp_before;
    let wired_adb = !otg_active && hub_mode == "1";
    // Wired ADB keeps the USB controller awake. External USB-C OTG still gates the internal hub
    // rails (hubAllPowerCtrl=0) while external VBUS stays powered.
    let sleep_ok = if wired_adb {
        off_screen == "0" && matches!(off_state, "off" | "sleep")
    } else {
        off_hub == "0"
            && off_ssusb == "0"
            && off_ssusb_rt == "suspended"
            && off_screen == "0"
            && off_state == "sleep"
            && off_ds == "0"
            && s2idle_ok
    };
    let expect_ds = !(wired_adb && profile.dualsense.behind_usb_hub);
    let ds_ok = !expect_ds || (wake_ds == "1" && has_evdev_ff_rumble(wake_ff));
    let pslink_ok = hub_mode != "0" || otg_active || wake_pslink == "1";
    let wake_ok = wake_hub == "1"
        && wake_screen == "1"
        && wake_state == "on"
        && ds_ok
        && !lb_before.is_empty()
        && lb_before == lb_after
        && pslink_ok;

    let ok = wifi_ok && sleep_ok && wake_ok;
    let fail_delta = if fail_before >= 0 && fail_after >= fail_before {
        fail_after - fail_before
    } else {
        -1
    };
    (
        ok,
        format!(
            "off(hub: {off_hub}, ssusb: {off_ssusb}/{off_ssusb_rt}, scr: {off_screen}, \
             state: {off_state}, ds: {off_ds}), s2idle: {susp_before}->{susp_after} \
             (fail_delta: {fail_delta}), wake(hub: {wake_hub}, scr: {wake_screen}, \
             state: {wake_state}, ds: {wake_ds}, ff: {}, pslink: {wake_pslink}, \
             lb_kept: {}), wifi_ok: {wifi_ok}",
            has_evdev_ff_rumble(wake_ff),
            lb_before == lb_after && !lb_before.is_empty(),
        ),
    )
}

/// Validates that a rapid sleep -> wake -> sleep sequence (overlapping QHenPowerController's
/// 800 ms hub sleep delay and qhen.sh's flock-serialized exec_background) does not drop the
/// final sleep, and recovers cleanly on the subsequent wake.
#[doc(hidden)]
pub fn eval_rapid_standby_race(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let off_hub = kv_str(&kv, "off_hub", "?");
    let off_rt = kv_str(&kv, "off_rt", "?");
    let off_scr = kv_str(&kv, "off_screen_on", "?");
    let off_state = kv_str(&kv, "off_hub_state", "?");
    let off_ds = kv_str(&kv, "off_ds", "?");
    let wake_hub = kv_str(&kv, "wake_hub", "?");
    let wake_ds = kv_str(&kv, "wake_ds", "?");
    let ok = off_hub == "0"
        && off_rt == "suspended"
        && off_scr == "0"
        && off_state == "sleep"
        && off_ds == "0"
        && wake_hub == "1"
        && wake_ds == "1";
    (
        ok,
        format!(
            "off(hub: {off_hub}, rt: {off_rt}, scr: {off_scr}, state: {off_state}, ds: {off_ds}), \
             wake(hub: {wake_hub}, ds: {wake_ds})"
        ),
    )
}

fn eval_deviceidle_doze(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let deep = raw.contains("mDeepEnabled=true");
    let light = raw.contains("mLightEnabled=true");
    (
        deep && light,
        format!("mDeepEnabled: {deep}, mLightEnabled: {light}"),
    )
}

#[doc(hidden)]
pub fn eval_hardware_absence_props(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let noril = kv_str(&kv, "noril", "");
    let carrier = kv_str(&kv, "carrier", "");
    let disable_cam = kv_str(&kv, "disable_cam", "");
    let uvc = kv_str(&kv, "uvc", "");
    let cam_rc_absent = kv_i64(&kv, "cam_rc_absent", 0) == 1;
    let ok = noril == "yes"
        && carrier == "wifi-only"
        && disable_cam == "true"
        && uvc == "false"
        && cam_rc_absent;
    (
        ok,
        format!(
            "noril: {noril}, carrier: {carrier}, disable_cam: {disable_cam}, \
             uvc: {uvc}, cam_rc_absent: {cam_rc_absent}"
        ),
    )
}

fn restore_system_setting(validator: &Validator, key: &str, value: &str) {
    let cleaned = value.trim();
    if matches!(cleaned, "0" | "1" | "2" | "3") {
        validator.shell(&format!("cmd settings put system {key} {cleaned}"));
    } else if cleaned == "null" {
        validator.shell(&format!("cmd settings delete system {key}"));
    }
}

fn test_rotation_hardening(validator: &Validator) -> (bool, String) {
    let orig_user = validator.shell("cmd settings get system user_rotation");
    let orig_accel = validator.shell("cmd settings get system accelerometer_rotation");
    let wm_grep = "dumpsys window displays | grep -E 'cur=|mCurrentRotation=|mUserRotationMode=|mFixedToUserRotation='";

    let after_settings = validator.shell(&format!(
        "cmd settings put system user_rotation 0; cmd settings put system accelerometer_rotation 1; sleep 0.2; {wm_grep}"
    ));
    let after_cmd = validator.shell(&format!(
        "cmd window user-rotation free; cmd window user-rotation lock 0; sleep 0.2; {wm_grep}"
    ));
    let post_user = validator.shell("cmd settings get system user_rotation");
    let post_accel = validator.shell("cmd settings get system accelerometer_rotation");

    let ok = eval_rotation_hardening(&after_settings, &after_cmd, &post_user, &post_accel);
    if ok {
        restore_system_setting(validator, "user_rotation", "1");
        restore_system_setting(validator, "accelerometer_rotation", "0");
    } else {
        restore_system_setting(validator, "user_rotation", &orig_user);
        restore_system_setting(validator, "accelerometer_rotation", &orig_accel);
    }
    (
        ok,
        format!(
            "post_wm: ({post_user}/{post_accel}), after_settings: {}",
            collapse_whitespace(&after_settings)
        ),
    )
}

pub(super) fn check_display_and_systemui(
    validator: &mut Validator,
    profile: &DeviceProfile,
    unrooted_display_probe: &str,
) {
    println!("\n[*] 3. Display, Orientation & SystemUI...");
    // Ensure the display is awake and unlocked before panel, backlight, and activity probes.
    let _ = validator.shell(
        "if ! dumpsys power 2>/dev/null | grep -q 'mWakefulness=Awake'; then \
         input keyevent 224; sleep 0.5; fi; wm dismiss-keyguard >/dev/null 2>&1",
    );

    let basic_raw = validator.shell(
        "printf 'density=%s\\nbootanim=%s\\ndef_rot=%s\\nconsole_bt=%s\\nhome=%s\\nqs_tiles=%s\\nmic_dot=%s\\n' \
         \"$(getprop ro.sf.lcd_density)\" \
         \"$(getprop ro.bootanim.set_orientation_logical_0)\" \
         \"$(cmd overlay lookup com.android.providers.settings com.android.providers.settings:integer/def_user_rotation 2>/dev/null)\" \
         \"$(getprop ro.boottime.console)\" \
         \"$(cmd package resolve-activity --brief -c android.intent.category.HOME -a android.intent.action.MAIN 2>/dev/null | tail -n 1)\" \
         \"$(cmd settings get secure sysui_qs_tiles 2>/dev/null)\" \
         \"$(cmd device_config get privacy camera_mic_icons_enabled 2>/dev/null)\"",
    );
    let basic_kv = parse_kv_lines(&basic_raw);
    let density = kv_str(&basic_kv, "density", "");
    let bootanim = kv_str(&basic_kv, "bootanim", "");
    let def_rot = kv_str(&basic_kv, "def_rot", "");
    let console_bt = kv_str(&basic_kv, "console_bt", "<missing>");
    let home_act = kv_str(&basic_kv, "home", "");
    let qs_tiles = kv_str(&basic_kv, "qs_tiles", "");
    let mic_dot = kv_str(&basic_kv, "mic_dot", "");

    validator.check(
        "LCD density (280), bootanim ORIENTATION_90 & SettingsProvider def_user_rotation (1)",
        density == "280" && bootanim == "ORIENTATION_90" && def_rot == "1",
        &format!("density: {density}, bootanim: {bootanim}, def_user_rotation: {def_rot}"),
    );

    if let Some(extra_checks) = profile.display.extra_checks {
        extra_checks(validator, unrooted_display_probe);
    }

    let prop_names = profile
        .display
        .expected_props()
        .map(|(name, _)| name)
        .collect::<Vec<_>>()
        .join(" ");
    let panel_cmd = format!(
        "for prop in {prop_names}; do printf '%s=%s\\n' \"$prop\" \"$(getprop \"$prop\")\"; done\n\
         printf 'display_info=%s\\n' \"$(dumpsys display 2>/dev/null | grep -m1 'DisplayDeviceInfo{{' | tr '\\n' ' ')\""
    );
    let panel_raw = validator.shell(&panel_cmd);
    check_eval(
        validator,
        profile.display.panel_check_title,
        eval_display_panel_and_props(&panel_raw, profile),
    );

    run_shell_check_table(
        validator,
        &[(
            "Backlight minimum dimming round-trip (stays > 0 for qhen.sh, restores level)",
            r#"bl=/sys/class/backlight/panel0-backlight/brightness
max_bl=$(cat /sys/class/backlight/panel0-backlight/max_brightness 2>/dev/null)
orig_setting=$(cmd settings get system screen_brightness 2>/dev/null)
orig_bl=$(cat "$bl" 2>/dev/null)
wait_settle() {
    prev=""
    for step in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
        sleep 0.25
        cur=$(cat "$bl" 2>/dev/null)
        if [ "$step" -ge 3 ] && [ "$cur" = "$prev" ]; then
            break
        fi
        prev="$cur"
    done
    printf '%s' "$cur"
}
min_bl="$orig_bl"
restored_bl="$orig_bl"
if [ "$orig_setting" -ge 1 ] 2>/dev/null; then
    trap 'cmd settings put system screen_brightness "$orig_setting" >/dev/null 2>&1' EXIT
    cmd settings put system screen_brightness 1 >/dev/null 2>&1
    min_bl=$(wait_settle)
    cmd settings put system screen_brightness "$orig_setting" >/dev/null 2>&1
    trap - EXIT
    restored_bl=$(wait_settle)
fi
restored_setting=$(cmd settings get system screen_brightness 2>/dev/null)
printf 'orig_setting=%s\norig_bl=%s\nmax_bl=%s\nmin_bl=%s\nrestored_setting=%s\nrestored_bl=%s\n' \
    "$orig_setting" "$orig_bl" "$max_bl" "$min_bl" "$restored_setting" "$restored_bl""#,
            eval_backlight_min_dimming,
        )],
    );

    validator.check(
        "Auto-rotate QS tile hidden (sysui_qs_tiles)",
        !qs_tiles.is_empty() && !format!(",{qs_tiles},").contains(",rotation,"),
        qs_tiles,
    );
    let wm_disp = validator.shell(
        "dumpsys window displays | grep -E 'cur=|mCurrentRotation=|mUserRotationMode=|mFixedToUserRotation='",
    );
    let wm_ok = [
        "cur=1920x1080",
        "mCurrentRotation=ROTATION_90",
        "mUserRotationMode=USER_ROTATION_LOCKED",
        "mUserRotation=ROTATION_90",
    ]
    .iter()
    .all(|token| wm_disp.contains(token));
    validator.check(
        "Active WindowManager horizontal geometry (1920x1080, ROTATION_90, USER_ROTATION_LOCKED)",
        wm_ok,
        &collapse_whitespace(&wm_disp),
    );
    check_eval(
        validator,
        "Landscape lock hardened against rotation changes (DisplayRotation)",
        test_rotation_hardening(validator),
    );

    let bt_label = if console_bt.is_empty() {
        "unset"
    } else {
        console_bt
    };
    validator.check(
        "Serial console service never started (no SystemUI console warning)",
        !is_adb_error(&basic_raw) && console_bt.is_empty(),
        &format!("ro.boottime.console: {bt_label}"),
    );
    validator.check(
        "Default home launcher (QuickstepLauncher)",
        home_act.contains("QuickstepLauncher"),
        home_act,
    );
    validator.check(
        "Q-HEN Quick Settings tiles registered (LightBarTileService, PsLinkTileService)",
        qs_tiles.contains("LightBarTileService") && qs_tiles.contains("PsLinkTileService"),
        "",
    );

    run_shell_check_table(
        validator,
        &[(
            "QS tile long-press routing (LightBar ignored, PsLink opens PsLinkActivity)",
            r#"top_act() { dumpsys activity activities 2>/dev/null | grep -F 'topResumedActivity=' | head -n 1 | tr -d '\r'; }
resolved=$(cmd package resolve-activity --brief -a android.service.quicksettings.action.QS_TILE_PREFERENCES -p com.qhen 2>/dev/null | tail -n 1)
orig_top=$(top_act)
am start -W -a android.service.quicksettings.action.QS_TILE_PREFERENCES -p com.qhen \
    --ecn android.intent.extra.COMPONENT_NAME com.qhen/.LightBarTileService >/dev/null 2>&1
sleep 0.3
after_lb=$(top_act)
am start -W -a android.service.quicksettings.action.QS_TILE_PREFERENCES -p com.qhen \
    --ecn android.intent.extra.COMPONENT_NAME com.qhen/.PsLinkTileService >/dev/null 2>&1
sleep 0.4
after_ps=$(top_act)
case "$orig_top" in
    *com.qhen/.PsLinkActivity*) ;;
    *)
        case "$after_ps" in
            *com.qhen/.PsLinkActivity*) input keyevent 4 >/dev/null 2>&1; sleep 0.3 ;;
        esac
        ;;
esac
after_back=$(top_act)
printf 'resolved=%s\norig_top=%s\nafter_lightbar=%s\nafter_pslink=%s\nafter_back=%s\n' \
    "$resolved" "$orig_top" "$after_lb" "$after_ps" "$after_back""#,
            eval_qs_tile_preferences_routing,
        )],
    );

    let global_cfg = validator.shell(
        "dumpsys window | grep -m1 'mGlobalConfiguration='; cmd settings get secure default_input_method",
    );
    let mut cfg_lines = global_cfg.lines();
    let mglobal = cfg_lines.next().unwrap_or("");
    let ime_detail = cfg_lines
        .next()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .unwrap_or("missing");
    validator.check(
        "On-screen soft keyboard active with DualSense (-keyb, non-alphabetic controller)",
        mglobal.contains("-keyb/") && ime_detail.contains('/'),
        ime_detail,
    );

    validator.check(
        "Green mic privacy dot enabled",
        mic_dot == "true" || mic_dot == "null",
        &format!("camera_mic_icons_enabled: {mic_dot}"),
    );

    run_shell_check_table(
        validator,
        &[
            (
                "Hotword capture and SoundTrigger sessions disabled (no AUDIO_SOURCE_HOTWORD)",
                r#"printf 'active_hw_conn=%s\nhotword_rec=%s\nst_enrolled=%s\nst_active=%s\n' "$(dumpsys voiceinteraction 2>/dev/null | grep -Ec '^[[:space:]]*Hotword detection connection:')" "$(dumpsys media.audio_flinger 2>/dev/null | grep -Ec 'AUDIO_SOURCE_HOTWORD')" "$(dumpsys voiceinteraction 2>/dev/null | awk '/Enrolled KeyphraseSoundModels:/,/^(  mUser=|  \(No active)/{if ($0 !~ /Enrolled KeyphraseSoundModels:/ && /KeyphraseSoundModel/) c++} END{print c+0}')" "$(dumpsys soundtrigger 2>/dev/null | awk '/Active Session dumps:/,/Detached Session dumps:/{if (/START_RECOGNITION|LOAD_SOUND_MODEL/) c++} END{print c+0}')""#,
                eval_assistant_no_hotword,
            ),
            (
                "QHenFrameworksOverlay resolved resources active (RRO booleans, brightness, shape, networks, status bar)",
                r#"lk() { cmd overlay lookup android "android:$1" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//'; }
for name in config_disableUsbPermissionDialogs config_supportAutoRotation \
    config_useCurrentRotationOnRotationLockChange config_safe_media_volume_enabled \
    config_voice_capable config_mobile_data_capable config_sms_capable \
    config_cellBroadcastAppLinks config_telephony5gNonStandalone config_telephony5gStandalone \
    config_supportAudioSourceUnprocessed config_autoPowerModeUseMotionSensor \
    config_flipToScreenOffEnabled config_dozeAlwaysOnDisplayAvailable \
    config_automatic_brightness_available config_unplugTurnsOnScreen \
    config_dreamsSupported config_dreamsEnabledByDefault; do
    printf '%s=%s\n' "$name" "$(lk "bool/$name")"
done
for name in config_dozeComponent config_dreamsDefaultComponent config_mainDisplayShape; do
    val=$(lk "string/$name")
    [ -z "$val" ] && val=empty || val="set:$val"
    printf '%s=%s\n' "$name" "$val"
done
for name in rounded_corner_radius config_screenBrightnessSettingMinimumFloat \
    config_screenBrightnessSettingMaximumFloat config_screenBrightnessSettingDefaultFloat; do
    printf '%s=%s\n' "$name" "$(lk "dimen/$name")"
done
printf 'config_screenBrightnessSettingMinimum=%s\n' "$(lk integer/config_screenBrightnessSettingMinimum)"
printf 'networkAttributes=%s\n' "$(lk array/networkAttributes)"
printf 'config_statusBarIcons=%s\n' "$(lk array/config_statusBarIcons)""#,
                eval_framework_rro_booleans,
            ),
            (
                "QHenSystemUIOverlay resolved resources (no doze display state, default QS tiles) & privapp XML",
                r#"printf 'privapp=%s\ndoze=%s\ndefault_tiles=%s\n' \
    "$([ -f /system/etc/permissions/privapp-permissions-qhen.xml ] && echo 1 || echo 0)" \
    "$(cmd overlay lookup com.android.systemui com.android.systemui:bool/doze_display_state_supported 2>/dev/null)" \
    "$(cmd overlay lookup com.android.systemui com.android.systemui:string/quick_settings_tiles_default 2>/dev/null)""#,
                eval_systemui_overlay,
            ),
        ],
    );
}

pub(super) fn check_wifi_and_standby(
    validator: &mut Validator,
    profile: &DeviceProfile,
    hub_mode: &str,
    otg_active: bool,
) {
    println!("\n[*] 6. Wi-Fi, Standby Display-Off Persistence & Bluetooth...");
    let wifi_cfg_cmd = format!(
        r#"pkg=com.google.android.wifi.resources
for name in config_wifi6ghzSupport config_wifiSoftap6ghzSupported \
    config_wifiSoftapHeSuBeamformeeSupported config_wifiSoftapHeSuBeamformerSupported \
    config_wifiSoftapIeee80211axSupported; do
    printf '%s=%s\n' "$name" "$(cmd overlay lookup "$pkg" "$pkg:bool/$name" 2>/dev/null)"
done
printf 'config_wifiDelayDisconnectOnImsLostMs=%s\n' \
    "$(cmd overlay lookup "$pkg" "$pkg:integer/config_wifiDelayDisconnectOnImsLostMs" 2>/dev/null)"
ini={wcnss_cfg}
gc() {{ grep -cE "$1" "$ini" 2>/dev/null || [ -e "$ini" ] || echo -1; }}
printf 'ipa_zero=%s\nipa_total=%s\nfwlog_zero=%s\nfwlog_total=%s\n' \
    "$(gc '^gIPAConfig=0[[:space:]]*$')" \
    "$(gc '^gIPAConfig=')" \
    "$(gc '^gEnablefwlog=0[[:space:]]*$')" \
    "$(gc '^gEnablefwlog=')""#,
        wcnss_cfg = profile.wcnss_cfg_path,
    );
    let wifi_cfg_raw = validator.shell(&wifi_cfg_cmd);
    check_eval(
        validator,
        "QHenWifiOverlay (no 6 GHz/11ax/IMS delay) & WCNSS_qcom_cfg.ini (no IPA/fwlog)",
        eval_wifi_rro_and_cfg(&wifi_cfg_raw),
    );

    println!("[*] Testing standby sleep, s2idle entry, and post-wake peripheral recovery...");
    let expect_pslink = if hub_mode == "0" && !otg_active {
        "1"
    } else {
        "0"
    };
    let is_wired_adb = hub_mode == "1" && !otg_active;
    let wired_adb = if is_wired_adb { "1" } else { "0" };
    let expect_ds = if is_wired_adb && profile.dualsense.behind_usb_hub {
        "0"
    } else {
        "1"
    };
    let ssusb_device = profile.ssusb_device;
    let ds_bus = profile.dualsense.bus_hex;
    let standby_cmd = format!(
        r#"hub=/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubAllPowerCtrl
ssusb={ssusb_device}
wired={wired_adb}; want_pslink={expect_pslink}; want_ds={expect_ds}
has_pslink() {{
    for usbid in /proc/asound/card*/usbid; do
        [ -r "$usbid" ] || continue
        case "$(tr -d '[:space:]' < "$usbid" 2>/dev/null)" in
            054c:0fa3|054c:0ecc) return 0 ;;
        esac
    done
    return 1
}}
ds_ff() {{
    for nf in /sys/class/input/event*/device/name; do
        dir=${{nf%/name}}
        if [ "$(cat "$dir/id/bustype" 2>/dev/null)" = "{ds_bus}" ] && \
           [ "$(cat "$nf" 2>/dev/null)" = "Sony Interactive Entertainment Wireless Controller" ]; then
            cat "$dir/capabilities/ff" 2>/dev/null; return 0
        fi
    done
}}
wlan_ip() {{ ip -4 -o addr show wlan0 2>/dev/null | awk '{{print $4; exit}}'; }}
susp_before=$(cat /sys/power/suspend_stats/success 2>/dev/null || echo -1)
fail_before=$(cat /sys/power/suspend_stats/fail 2>/dev/null || echo -1)
lb_before=$(cat /sys/kernel/qhen/lightbar 2>/dev/null)
ip_before=$(wlan_ip)
input keyevent 223 >/dev/null 2>&1
if [ "$wired" = "1" ]; then
    for _ in $(seq 1 8); do
        sleep 0.25
        [ "$(cat /sys/kernel/qhen/screen_on 2>/dev/null)" = "0" ] && break
    done
else
    for _ in $(seq 1 24); do
        sleep 0.5
        [ "$(cat "$hub" 2>/dev/null || echo 1)" = "0" ] && \
        [ "$(cat "/sys/devices/platform/soc/$ssusb/power/wakeup_active" 2>/dev/null || echo 1)" = "0" ] && \
        [ "$(cat "/sys/devices/platform/soc/$ssusb/power/runtime_status" 2>/dev/null || echo unknown)" = "suspended" ] && \
        [ "$(cat /sys/power/suspend_stats/success 2>/dev/null || echo 0)" -gt "$susp_before" ] 2>/dev/null && break
    done
fi
off_hub=$(cat "$hub" 2>/dev/null || echo 1)
off_ssusb=$(cat "/sys/devices/platform/soc/$ssusb/power/wakeup_active" 2>/dev/null || echo 1)
off_ssusb_rt=$(cat "/sys/devices/platform/soc/$ssusb/power/runtime_status" 2>/dev/null || echo unknown)
off_screen=$(cat /sys/kernel/qhen/screen_on 2>/dev/null)
off_state=$(getprop sys.qhen.hub_state 2>/dev/null)
off_ds=$([ -e /dev/dualsense ] && echo 1 || echo 0)
susp_after=$(cat /sys/power/suspend_stats/success 2>/dev/null || echo -1)
fail_after=$(cat /sys/power/suspend_stats/fail 2>/dev/null || echo -1)
ip_off=$(wlan_ip)
wl_link=$(ip -o link show wlan0 2>/dev/null | tr '\n' ' ')
wl_stat=$(cmd wifi status 2>/dev/null | head -n 2 | tr '\n' ' ')
input keyevent 224 >/dev/null 2>&1
wm dismiss-keyguard >/dev/null 2>&1
for _ in $(seq 1 32); do
    ds_ready=1
    if [ "$want_ds" = "1" ]; then
        [ -e /dev/dualsense ] && [ -n "$(ds_ff)" ] || ds_ready=0
    fi
    if [ "$ds_ready" = "1" ] && [ "$(cat "$hub" 2>/dev/null)" = "1" ] && \
       [ "$(cat /sys/kernel/qhen/screen_on 2>/dev/null)" = "1" ]; then
        if [ "$want_pslink" = "0" ] || has_pslink; then break; fi
    fi
    sleep 0.25
done
sleep 0.3
wake_pslink=0; has_pslink && wake_pslink=1
printf 'susp_before=%s\nsusp_after=%s\nfail_before=%s\nfail_after=%s\n' "$susp_before" "$susp_after" "$fail_before" "$fail_after"
printf 'off_hub=%s\noff_ssusb=%s\noff_ssusb_rt=%s\noff_screen_on=%s\noff_hub_state=%s\noff_ds=%s\n' \
    "$off_hub" "$off_ssusb" "$off_ssusb_rt" "$off_screen" "$off_state" "$off_ds"
printf 'wake_hub=%s\nwake_screen_on=%s\nwake_hub_state=%s\nwake_ds=%s\nwake_ff=%s\nwake_pslink=%s\n' \
    "$(cat "$hub" 2>/dev/null)" "$(cat /sys/kernel/qhen/screen_on 2>/dev/null)" \
    "$(getprop sys.qhen.hub_state 2>/dev/null)" "$([ -e /dev/dualsense ] && echo 1 || echo 0)" \
    "$(ds_ff)" "$wake_pslink"
printf 'lb_before=%s\nlb_after=%s\nip_before=%s\nip_off=%s\nwl_link=%s\nwl_stat=%s\n' \
    "$lb_before" "$(cat /sys/kernel/qhen/lightbar 2>/dev/null)" \
    "$ip_before" "$ip_off" "$wl_link" "$wl_stat""#
    );
    let standby_probe = validator.shell_with_timeout(&standby_cmd, LONG_SHELL_TIMEOUT);
    let standby_title = if otg_active {
        "Standby sleep (USB-C OTG) gates hub, enters s2idle, keeps Wi-Fi IP & recovers DualSense"
    } else if hub_mode == "1" && profile.dualsense.behind_usb_hub {
        "Standby sleep (wired ADB) syncs screen_on & keeps Wi-Fi IP"
    } else if hub_mode == "1" {
        "Standby sleep (wired ADB) syncs screen_on, keeps Wi-Fi IP & recovers DualSense"
    } else {
        "Standby sleep gates hub, enters s2idle, keeps Wi-Fi IP & recovers DualSense/PS Link"
    };
    check_eval(
        validator,
        standby_title,
        eval_standby_probe(&standby_probe, hub_mode, otg_active, profile),
    );

    if hub_mode == "0" || otg_active {
        // Wait 0.9 s after the first sleep so QHenPowerController's 800 ms delay dispatches
        // sys.qhen.hub_state=sleep, then bounce wake -> sleep to exercise exec_background + flock.
        let rapid_cmd = format!(
            r#"hub=/sys/devices/platform/soc/soc:qcom,usb-hub-data/hubAllPowerCtrl
ssusb={ssusb_device}
input keyevent 223 >/dev/null 2>&1
sleep 0.9
input keyevent 224 >/dev/null 2>&1
sleep 0.15
input keyevent 223 >/dev/null 2>&1
for _ in $(seq 1 20); do
    sleep 0.5
    [ "$(cat "$hub" 2>/dev/null)" = "0" ] && \
    [ "$(cat "/sys/devices/platform/soc/$ssusb/power/runtime_status" 2>/dev/null)" = "suspended" ] && break
done
off_hub=$(cat "$hub" 2>/dev/null)
off_rt=$(cat "/sys/devices/platform/soc/$ssusb/power/runtime_status" 2>/dev/null)
off_scr=$(cat /sys/kernel/qhen/screen_on 2>/dev/null)
off_state=$(getprop sys.qhen.hub_state 2>/dev/null)
off_ds=$([ -e /dev/dualsense ] && echo 1 || echo 0)
input keyevent 224 >/dev/null 2>&1
wm dismiss-keyguard >/dev/null 2>&1
for _ in $(seq 1 28); do
    [ -e /dev/dualsense ] && [ "$(cat "$hub" 2>/dev/null)" = "1" ] && break
    sleep 0.25
done
printf 'off_hub=%s\noff_rt=%s\noff_screen_on=%s\noff_hub_state=%s\noff_ds=%s\nwake_hub=%s\nwake_ds=%s\n' \
    "$off_hub" "$off_rt" "$off_scr" "$off_state" "$off_ds" \
    "$(cat "$hub" 2>/dev/null)" "$([ -e /dev/dualsense ] && echo 1 || echo 0)""#
        );
        let rapid_raw = validator.shell_with_timeout(&rapid_cmd, LONG_SHELL_TIMEOUT);
        check_eval(
            validator,
            "Rapid sleep -> wake -> sleep does not drop hub sleep (exec_background + flock)",
            eval_rapid_standby_race(&rapid_raw),
        );
    }

    run_shell_check_table(
        validator,
        &[(
            "Deep Doze & Light Doze enabled at runtime (dumpsys deviceidle)",
            "dumpsys deviceidle 2>/dev/null | grep -E 'mDeepEnabled=|mLightEnabled=' | head -n 4",
            eval_deviceidle_doze,
        )],
    );
}
