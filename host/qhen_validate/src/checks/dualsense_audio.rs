//! DualSense controller, live input/LED/mute round-trips, IMU/sensorservice, audio policy topology,
//! PS Link, and haptics checks.

use std::collections::BTreeMap;

use super::boot::parse_rgb_triplet;
use super::{
    LineRule, check_eval, eval_line_rules, is_adb_error, kv_i64, kv_str, run_shell_check_table,
};
use crate::platform::DeviceProfile;
use crate::validator::{Validator, parse_kv_lines};

// Linux input-event-codes.h FF_RUMBLE (0x50 = 80).
const FF_RUMBLE_BIT: usize = 0x50;
const BITS_PER_U64: usize = 64;

// DualSense analog stick raw range is 0..=255 (half-span 127.5); InputReader scales flat and fuzz
// by 1 / 127.5.
const STICK_HALF_SPAN: f64 = 127.5;
const STICK_NORM_TOLERANCE: f64 = 0.001;
const STICK_AXES: [&str; 4] = ["X", "Y", "Z", "RZ"];

// DualSense accelerometer resolution is 8192 LSB/g; at rest the 3-axis norm is ~1 g.
const ACCEL_NORM_MIN_LSB: f64 = 4500.0;
const ACCEL_NORM_MAX_LSB: f64 = 13000.0;

/// Absent-hardware audio device types stripped from AudioPolicyManager across both platforms.
const SHARED_PHANTOM_AUDIO_DEVICE_PREFIXES: &[&str] = &[
    "AUDIO_DEVICE_OUT_EARPIECE",
    "AUDIO_DEVICE_OUT_TELEPHONY_TX",
    "AUDIO_DEVICE_IN_TELEPHONY_RX",
    "AUDIO_DEVICE_IN_BACK_MIC",
    "AUDIO_DEVICE_OUT_AUX_DIGITAL",
    "AUDIO_DEVICE_OUT_LINE",
    "AUDIO_DEVICE_OUT_PROXY",
    "AUDIO_DEVICE_OUT_FM",
    "AUDIO_DEVICE_OUT_BLUETOOTH_SCO",
    "AUDIO_DEVICE_IN_BLUETOOTH_SCO",
    "AUDIO_DEVICE_IN_FM_TUNER",
    "AUDIO_DEVICE_IN_BLUETOOTH_A2DP",
];

fn parse_hw_module_header(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("  ")?;
    if rest.starts_with(' ') || !rest.contains(". Handle: ") {
        return None;
    }
    let (_, after_quote) = rest.split_once('"')?;
    let (name, _) = after_quote.split_once('"')?;
    Some(name)
}

/// Splits dumpsys media.audio_policy's "Hardware modules (...)" section into module name -> body.
pub(crate) fn parse_audio_policy_modules(dump: &str) -> BTreeMap<String, String> {
    let mut modules: BTreeMap<String, String> = BTreeMap::new();
    let mut in_hw = false;
    let mut current_name: Option<String> = None;

    for line in dump.lines() {
        let trimmed = line.trim();
        if line.starts_with(" Hardware modules (") {
            in_hw = true;
            current_name = None;
            continue;
        }
        if !in_hw {
            continue;
        }
        if !trimmed.is_empty() && !line.starts_with("  ") {
            break;
        }
        if let Some(name) = parse_hw_module_header(line) {
            current_name = Some(name.to_owned());
            modules.entry(name.to_owned()).or_default();
            continue;
        }
        if let Some(ref name) = current_name
            && let Some(buf) = modules.get_mut(name)
        {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    modules
}

/// Verifies that module_name exists in modules, contains every required substring, and contains
/// none of the forbidden substrings.
pub(crate) fn check_audio_module_tokens<'a>(
    modules: &'a BTreeMap<String, String>,
    module_name: &str,
    required: &[&str],
    forbidden: &[&str],
    issues: &mut Vec<String>,
) -> Option<&'a str> {
    let Some(body) = modules.get(module_name) else {
        issues.push(format!("missing module {module_name}"));
        return None;
    };
    for &token in required {
        if !body.contains(token) {
            issues.push(format!("{module_name} missing {token}"));
        }
    }
    for &token in forbidden {
        if body.contains(token) {
            issues.push(format!("{module_name} still owns {token}"));
        }
    }
    Some(body.as_str())
}

/// Audio devices stripped from primary and owned by bluetooth or usb across both platforms.
pub(crate) const SHARED_FORBIDDEN_PRIMARY_AUDIO_DEVICES: &[&str] = &[
    "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP",
    "AUDIO_DEVICE_OUT_USB_HEADSET",
    "AUDIO_DEVICE_IN_USB_HEADSET",
    "AUDIO_DEVICE_OUT_USB_DEVICE",
    "AUDIO_DEVICE_IN_USB_DEVICE",
];

const SHARED_USB_AUDIO_DEVICES: &[&str] = &[
    "AUDIO_DEVICE_OUT_USB_HEADSET",
    "AUDIO_DEVICE_IN_USB_HEADSET",
    "AUDIO_DEVICE_OUT_USB_DEVICE",
    "AUDIO_DEVICE_IN_USB_DEVICE",
];

/// Validates shared AudioPolicyManager module invariants across platforms: usb module device
/// ownership with AUDIO_OUTPUT_FLAG_FAST on usb_device output, bluetooth software A2DP device
/// ownership, and complete absence of stripped phantom hardware device types.
pub(crate) fn check_shared_audio_policy_modules(
    modules: &BTreeMap<String, String>,
    extra_phantom_prefixes: &[&str],
    issues: &mut Vec<String>,
) {
    if let Some(usb) =
        check_audio_module_tokens(modules, "usb", SHARED_USB_AUDIO_DEVICES, &[], issues)
    {
        let usb_fast = usb.lines().any(|line| {
            line.contains("\"usb_device output\"") && line.contains("AUDIO_OUTPUT_FLAG_FAST")
        });
        if !usb_fast {
            issues.push("usb_device output missing AUDIO_OUTPUT_FLAG_FAST".to_owned());
        }
    }

    check_audio_module_tokens(
        modules,
        "bluetooth",
        &[
            "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP",
            "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_HEADPHONES",
            "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_SPEAKER",
        ],
        &[],
        issues,
    );

    for (mod_name, body) in modules {
        for &phantom in SHARED_PHANTOM_AUDIO_DEVICE_PREFIXES
            .iter()
            .chain(extra_phantom_prefixes.iter())
        {
            if body.contains(phantom) {
                issues.push(format!("phantom {phantom} in {mod_name}"));
            }
        }
    }
}

/// Probes and validates the internal PlayStation Link adapter (054c:0fa3 on parrot, 054c:0ecc on
/// bengal) ALSA PCM devices, USB autosuspend control, and UsbAlsaManager denylist.
pub(crate) fn check_pslink_alsa_and_autosuspend(validator: &mut Validator) {
    let pslink_state = validator.shell(
        r#"bound=""; pwr_ctrl=""; pwr_rt=""
for iface in /sys/bus/usb/drivers/snd-usb-audio/*:*; do
    [ -e "$iface" ] || continue
    name=${iface##*/}; dev="/sys/bus/usb/devices/${name%%:*}"
    vid=$(cat "$dev/idVendor" 2>/dev/null); pid=$(cat "$dev/idProduct" 2>/dev/null)
    case "$vid:$pid" in
        054c:0fa3|054c:0ecc)
            bound="${bound:+$bound,}$name"
            pwr_ctrl=$(cat "$dev/power/control" 2>/dev/null)
            pwr_rt=$(cat "$dev/power/runtime_status" 2>/dev/null)
            ;;
    esac
done
card=""
for usbid in /proc/asound/card*/usbid; do
    [ -r "$usbid" ] || continue
    case "$(tr -d '[:space:]' < "$usbid" 2>/dev/null)" in
        054c:0fa3|054c:0ecc) dir=${usbid%/usbid}; card=${dir##*/card}; break ;;
    esac
done
pcm_p=0; pcm_c=0; stream_pb=0; stream_cap=0; refs=0
if [ -n "$card" ]; then
    pcm_p=$(ls /dev/snd/pcmC"${card}"D*p 2>/dev/null | wc -l | tr -d ' ')
    pcm_c=$(ls /dev/snd/pcmC"${card}"D*c 2>/dev/null | wc -l | tr -d ' ')
    stream_pb=$(grep -c '^Playback:' "/proc/asound/card${card}/stream0" 2>/dev/null || [ -e "/proc/asound/card${card}/stream0" ] || echo 0)
    stream_cap=$(grep -c '^Capture:' "/proc/asound/card${card}/stream0" 2>/dev/null || [ -e "/proc/asound/card${card}/stream0" ] || echo 0)
    refs=$(dumpsys usb 2>/dev/null | awk -v target="card=$card" '/alsa_devices=/{in_a=1} in_a{for (i=1; i<=NF; i++) {if ($i==target) hit=1; if (hit && ($i=="has_output=true" || $i=="has_input=true")) bad++} if (/\}/) hit=0; if (/\]/) {in_a=0; hit=0}} END{print bad+0}')
fi
music_dev=$(dumpsys audio 2>/dev/null | grep -A 8 '^- STREAM_MUSIC:' | sed -n 's/^[[:space:]]*Devices: //p' | head -n 1)
printf 'bound=%s\ncard=%s\npcm_p=%s\npcm_c=%s\nstream_pb=%s\nstream_cap=%s\npwr_ctrl=%s\npwr_rt=%s\nalsa_mgr_refs=%s\nmusic_dev=%s\n' \
    "$bound" "$card" "$pcm_p" "$pcm_c" "$stream_pb" "$stream_cap" "$pwr_ctrl" "$pwr_rt" "$refs" "$music_dev""#,
    );
    check_eval(
        validator,
        "PlayStation Link ALSA PCM, USB autosuspend & UsbAlsaManager denylist",
        eval_pslink_alsa_state(&pslink_state),
    );
}

/// Returns an awk probe script checking PAL_STREAM_LOW_LATENCY on wired headphone and headset
/// out-devices in a PAL resourcemanager XML file.
pub(crate) fn pal_wired_low_latency_awk_cmd(resourcemanager_xml_path: &str) -> String {
    String::from(
        r#"awk '/<out-device>/{b=""} {b=b $0 "\n"} /<\/out-device>/{
    ll=(b ~ /<name>PAL_STREAM_LOW_LATENCY<\/name>/)?1:0
    if (b ~ /<id>PAL_DEVICE_OUT_WIRED_HEADPHONE<\/id>/) hp=ll
    if (b ~ /<id>PAL_DEVICE_OUT_WIRED_HEADSET<\/id>/) hs=ll
} END {printf "pal_headphone_ll=%d\npal_headset_ll=%d\n", hp+0, hs+0}' "#,
    ) + resourcemanager_xml_path
        + " 2>/dev/null"
}

/// Returns a shell probe script counting 48 kHz / 192-frame FastMixer primary output threads
/// (and quad-channel 0x00000033 haptic threads when include_quad_haptics is true) alongside
/// af.fast_track_multiplier.
pub(crate) fn audio_flinger_fast_mixer_cmd(include_quad_haptics: bool) -> &'static str {
    if include_quad_haptics {
        r#"af=$(dumpsys media.audio_flinger 2>/dev/null | awk '
    /^Output thread / {
        if (sr==48000 && fc==192 && fm && pri) pf++
        if (sr==48000 && fc==192 && fm && quad) qf++
        sr=0; fc=0; fm=0; pri=0; quad=0; next
    }
    /Sample rate: 48000 Hz/ {sr=48000}
    /HAL frame count: 192$/ {fc=192}
    /FastMixer thread / {fm=1}
    /AUDIO_OUTPUT_FLAG_PRIMARY/ && /AUDIO_OUTPUT_FLAG_FAST/ {pri=1}
    /Channel mask: 0x00000033 / {quad=1}
    END {
        if (sr==48000 && fc==192 && fm && pri) pf++
        if (sr==48000 && fc==192 && fm && quad) qf++
        printf "primary_fast_192=%d\nquad_fast_192=%d\n", pf+0, qf+0
    }')
printf '%s\nfast_mult=%s\n' "$af" "$(getprop af.fast_track_multiplier)""#
    } else {
        r#"af=$(dumpsys media.audio_flinger 2>/dev/null | awk '
    /^Output thread / {
        if (sr==48000 && fc==192 && fm && pri) pf++
        sr=0; fc=0; fm=0; pri=0; next
    }
    /Sample rate: 48000 Hz/ {sr=48000}
    /HAL frame count: 192$/ {fc=192}
    /FastMixer thread / {fm=1}
    /AUDIO_OUTPUT_FLAG_PRIMARY/ && /AUDIO_OUTPUT_FLAG_FAST/ {pri=1}
    END {
        if (sr==48000 && fc==192 && fm && pri) pf++
        printf "primary_fast_192=%d\n", pf+0
    }')
printf '%s\nfast_mult=%s\n' "$af" "$(getprop af.fast_track_multiplier)""#
    }
}

/// Validates that PAL_STREAM_LOW_LATENCY is enabled for both PAL_DEVICE_OUT_WIRED_HEADPHONE and
/// PAL_DEVICE_OUT_WIRED_HEADSET in a PAL resourcemanager XML file.
#[doc(hidden)]
pub fn eval_pal_wired_low_latency(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let hp = kv_i64(&kv, "pal_headphone_ll", 0);
    let hs = kv_i64(&kv, "pal_headset_ll", 0);
    (
        hp == 1 && hs == 1,
        format!("pal_headphone_ll: {hp}, pal_headset_ll: {hs}"),
    )
}

/// Returns true when a Linux 64-bit sysfs capabilities/ff bitmap (MSB-first hex longs) sets
/// FF_RUMBLE (bit 0x50).
#[doc(hidden)]
pub fn has_evdev_ff_rumble(raw: &str) -> bool {
    let words: Vec<&str> = raw.split_whitespace().collect();
    let word_from_lsb = FF_RUMBLE_BIT / BITS_PER_U64;
    let bit_in_word = FF_RUMBLE_BIT % BITS_PER_U64;
    let Some(&hex_word) = words.iter().rev().nth(word_from_lsb) else {
        return false;
    };
    u64::from_str_radix(hex_word, 16).is_ok_and(|mask| (mask & (1_u64 << bit_in_word)) != 0)
}

/// Verifies snd_usb_audio module parameters leave every slot as an enabled wildcard so both the
/// internal PlayStation Link adapter and external USB-C audio devices bind normally.
#[doc(hidden)]
pub fn eval_snd_usb_audio_unblocked(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let lines: Vec<&str> = raw.lines().map(str::trim).collect();
    if lines.len() < 3 {
        return (false, format!("incomplete params (lines: {})", lines.len()));
    }
    let vids: Vec<i64> = lines[0]
        .split(',')
        .filter_map(|tok| tok.trim().parse().ok())
        .collect();
    let pids: Vec<i64> = lines[1]
        .split(',')
        .filter_map(|tok| tok.trim().parse().ok())
        .collect();
    let enables: Vec<&str> = lines[2].split(',').map(str::trim).collect();
    let count = vids.len().min(pids.len()).min(enables.len());
    if count == 0 || vids.len() != pids.len() || pids.len() != enables.len() {
        return (
            false,
            format!(
                "mismatched param lengths ({}/{}/{})",
                vids.len(),
                pids.len(),
                enables.len()
            ),
        );
    }
    let blocked_slots = (0..count)
        .filter(|&idx| (vids[idx], pids[idx], enables[idx]) != (-1, -1, "Y"))
        .count();
    (
        blocked_slots == 0,
        format!("slots: {count}, blocked_slots: {blocked_slots}"),
    )
}

const DUALSENSE_PIDS: [&str; 3] = ["0ce6", "0df2", "0e45"];
// Matches DS_STICK_FUZZ and DS_STICK_FLAT applied by qhen.ko during internal DualSense retrofit.
const EXPECTED_STICK_FUZZ: i64 = 0;
const EXPECTED_STICK_FLAT: i64 = 4;

#[doc(hidden)]
pub fn eval_dualsense_keylayout_and_idc(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    // Per PID (0ce6, 0df2, 0e45): flat overrides (0), requires_kernel_config (0),
    // key 0x71 MUTE (1), VOLUME_MUTE (0), device.internal (1 if listed in idc_internal_pids else 0),
    // Palm_Edge_Zone_Width=0 (1), accelerometer reportingMode=0 (1), gyroscope reportingMode=0 (1).
    let mut rules = Vec::with_capacity(8 * DUALSENSE_PIDS.len());
    for pid in DUALSENSE_PIDS {
        let want_internal = i64::from(profile.dualsense.idc_internal_pids.contains(&pid));
        rules.extend_from_slice(&[
            LineRule::EqI64(0),
            LineRule::EqI64(0),
            LineRule::EqI64(1),
            LineRule::EqI64(0),
            LineRule::EqI64(want_internal),
            LineRule::EqI64(1),
            LineRule::EqI64(1),
            LineRule::EqI64(1),
        ]);
    }
    eval_line_rules(raw, &rules, ",")
}

#[derive(Default)]
struct EventHubEntry<'a> {
    id: i32,
    classes: &'a str,
    identifier: &'a str,
    key_layout: &'a str,
    config_file: &'a str,
}

impl EventHubEntry<'_> {
    fn dualsense_pid(&self, bus_hex: &str) -> Option<&'static str> {
        let bus_token = format!("bus=0x{bus_hex}");
        if !self.identifier.contains(&bus_token) || !self.identifier.contains("vendor=0x054c") {
            return None;
        }
        if self.identifier.contains("product=0x0ce6") {
            Some("0ce6")
        } else if self.identifier.contains("product=0x0e45") {
            Some("0e45")
        } else {
            None
        }
    }
}

struct InputReaderBlock<'a> {
    eventhub_ids: Vec<i32>,
    lines: Vec<&'a str>,
}

fn parse_eventhub_header(line: &str) -> Option<i32> {
    let rest = line.strip_prefix("    ")?;
    if rest.starts_with(' ') {
        return None;
    }
    let (id_str, _) = rest.split_once(": ")?;
    id_str.parse::<i32>().ok()
}

fn parse_eventhub_entries(dump: &str) -> Vec<EventHubEntry<'_>> {
    let mut entries = Vec::new();
    let mut current: Option<EventHubEntry<'_>> = None;
    for line in dump.lines() {
        if let Some(id) = parse_eventhub_header(line) {
            if let Some(prev) = current.take() {
                entries.push(prev);
            }
            current = Some(EventHubEntry {
                id,
                ..Default::default()
            });
            continue;
        }
        if !line.starts_with("      ") && !line.trim().is_empty() {
            if let Some(prev) = current.take() {
                entries.push(prev);
            }
            continue;
        }
        let Some(entry) = current.as_mut() else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Classes:") {
            entry.classes = val.trim();
        } else if let Some(val) = trimmed.strip_prefix("Identifier:") {
            entry.identifier = val.trim();
        } else if let Some(val) = trimmed.strip_prefix("KeyLayoutFile:") {
            entry.key_layout = val.trim();
        } else if let Some(val) = trimmed.strip_prefix("ConfigurationFile:") {
            entry.config_file = val.trim();
        }
    }
    if let Some(prev) = current {
        entries.push(prev);
    }
    entries
}

fn parse_bracket_ids(line: &str) -> Vec<i32> {
    let Some((_, rest)) = line.split_once('[') else {
        return Vec::new();
    };
    let Some((inner, _)) = rest.split_once(']') else {
        return Vec::new();
    };
    inner
        .split_whitespace()
        .filter_map(|tok| tok.parse::<i32>().ok())
        .collect()
}

fn parse_input_reader_blocks(dump: &str) -> Vec<InputReaderBlock<'_>> {
    let mut blocks = Vec::new();
    let mut current: Option<InputReaderBlock<'_>> = None;
    for line in dump.lines() {
        if line.starts_with("  Device ") && line.contains(": ") {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            current = Some(InputReaderBlock {
                eventhub_ids: Vec::new(),
                lines: Vec::new(),
            });
            continue;
        }
        let is_body = line.starts_with("    ") || line.trim().is_empty();
        if !is_body {
            if let Some(prev) = current.take() {
                blocks.push(prev);
            }
            continue;
        }
        let Some(block) = current.as_mut() else {
            continue;
        };
        if line.trim_start().starts_with("EventHub Devices:") {
            block.eventhub_ids = parse_bracket_ids(line);
        }
        block.lines.push(line);
    }
    if let Some(prev) = current {
        blocks.push(prev);
    }
    blocks
}

fn extract_csv_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split(',')
        .map(str::trim)
        .find_map(|part| part.strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
}

#[derive(Clone, Copy, Debug)]
struct StickAxisInfo {
    flat: f64,
    fuzz: f64,
    raw_flat: i64,
    raw_fuzz: i64,
}

/// Extracts X/Y/Z/RZ axis calibration from an InputReader block's Joystick Input Mapper section.
fn parse_joystick_stick_axes(lines: &[&str]) -> BTreeMap<String, StickAxisInfo> {
    let mut axes = BTreeMap::new();
    let mut in_joystick = false;
    let mut pending: Option<(&str, f64, f64)> = None;

    for &line in lines {
        let trimmed = line.trim();
        if line.starts_with("    ") && !line.starts_with("      ") && !trimmed.is_empty() {
            in_joystick = trimmed == "Joystick Input Mapper:";
            pending = None;
            continue;
        }
        if !in_joystick {
            continue;
        }
        if let Some((name, rest)) = trimmed.split_once(": min=")
            && STICK_AXES.contains(&name)
        {
            let flat = extract_csv_field(rest, "flat").and_then(|val| val.parse::<f64>().ok());
            let fuzz = extract_csv_field(rest, "fuzz").and_then(|val| val.parse::<f64>().ok());
            pending = flat
                .zip(fuzz)
                .map(|(flat_val, fuzz_val)| (name, flat_val, fuzz_val));
            continue;
        }
        if let Some((name, flat, fuzz)) = pending
            && trimmed.starts_with("rawAxis=")
        {
            let raw_flat = extract_csv_field(trimmed, "rawFlat").and_then(|val| val.parse().ok());
            let raw_fuzz = extract_csv_field(trimmed, "rawFuzz").and_then(|val| val.parse().ok());
            if let (Some(raw_flat_val), Some(raw_fuzz_val)) = (raw_flat, raw_fuzz) {
                axes.insert(
                    name.to_owned(),
                    StickAxisInfo {
                        flat,
                        fuzz,
                        raw_flat: raw_flat_val,
                        raw_fuzz: raw_fuzz_val,
                    },
                );
            }
            pending = None;
        }
    }
    axes
}

fn sensor_mapper_has_power(lines: &[&str], sensor_name: &str, expected_power: &str) -> bool {
    let mut in_sensor_mapper = false;
    let mut in_target = false;
    for &line in lines {
        let trimmed = line.trim();
        if line.starts_with("    ") && !line.starts_with("      ") && !trimmed.is_empty() {
            in_sensor_mapper = trimmed == "Sensor Input Mapper:";
            in_target = false;
            continue;
        }
        if !in_sensor_mapper {
            continue;
        }
        if line.starts_with("        ") && !line.starts_with("          ") && !trimmed.is_empty() {
            in_target = trimmed == sensor_name;
            continue;
        }
        if in_target && let Some(val) = trimmed.strip_prefix("power:") {
            return val.trim() == expected_power;
        }
    }
    false
}

fn check_stick_axes_match(
    axes: &BTreeMap<String, StickAxisInfo>,
    expected_fuzz: i64,
    expected_flat: i64,
) -> Vec<String> {
    let want_flat_norm = expected_flat as f64 / STICK_HALF_SPAN;
    let want_fuzz_norm = expected_fuzz as f64 / STICK_HALF_SPAN;
    let mut issues = Vec::new();
    for axis_name in STICK_AXES {
        let Some(info) = axes.get(axis_name) else {
            issues.push(format!("{axis_name}: missing"));
            continue;
        };
        let raw_ok = info.raw_flat == expected_flat && info.raw_fuzz == expected_fuzz;
        let norm_ok = (info.flat - want_flat_norm).abs() <= STICK_NORM_TOLERANCE
            && (info.fuzz - want_fuzz_norm).abs() <= STICK_NORM_TOLERANCE;
        if !raw_ok || !norm_ok {
            issues.push(format!(
                "{axis_name}: raw({}/{}) norm({:.3}/{:.3}) want({expected_fuzz}/{expected_flat})",
                info.raw_fuzz, info.raw_flat, info.fuzz, info.flat
            ));
        }
    }
    issues
}

fn check_gamepad_input_block(
    blocks: &[InputReaderBlock<'_>],
    gamepad_id: i32,
    expected_fuzz: i64,
    expected_flat: i64,
    issues: &mut Vec<String>,
) {
    let Some(block) = blocks
        .iter()
        .find(|blk| blk.eventhub_ids.contains(&gamepad_id))
    else {
        issues.push(format!("no InputReader block for gamepad id {gamepad_id}"));
        return;
    };
    let has_line = |needle: &str| block.lines.iter().any(|line| line.trim() == needle);
    if !has_line("IsExternal: false") {
        issues.push("gamepad IsExternal is not false".to_owned());
    }
    if !has_line("KeyboardType: 1") {
        issues.push("gamepad KeyboardType is not 1".to_owned());
    }
    if !has_line("Vibrator Input Mapper:") {
        issues.push("missing Vibrator Input Mapper".to_owned());
    }
    let axes = parse_joystick_stick_axes(&block.lines);
    issues.extend(check_stick_axes_match(&axes, expected_fuzz, expected_flat));
}

fn check_sensor_input_block(
    entries: &[EventHubEntry<'_>],
    blocks: &[InputReaderBlock<'_>],
    bus_hex: &str,
    bus_label: &str,
    want_idc: &str,
    issues: &mut Vec<String>,
) {
    let Some(sensor) = entries
        .iter()
        .find(|entry| entry.dualsense_pid(bus_hex).is_some() && entry.classes.contains("SENSOR"))
    else {
        issues.push(format!(
            "{bus_label} DualSense Motion Sensors missing from EventHub"
        ));
        return;
    };
    if sensor.config_file != want_idc {
        issues.push(format!(
            "sensor idc: {} (want {want_idc})",
            sensor.config_file
        ));
    }
    let Some(block) = blocks
        .iter()
        .find(|blk| blk.eventhub_ids.contains(&sensor.id))
    else {
        issues.push(format!("no InputReader block for sensor id {}", sensor.id));
        return;
    };
    if !block
        .lines
        .iter()
        .any(|line| line.trim() == "IsExternal: false")
    {
        issues.push("sensor IsExternal is not false".to_owned());
    }
    if !sensor_mapper_has_power(&block.lines, "ACCELEROMETER", "1.500000") {
        issues.push("ACCELEROMETER missing or wrong .idc power".to_owned());
    }
    if !sensor_mapper_has_power(&block.lines, "GYROSCOPE", "0.800000") {
        issues.push("GYROSCOPE missing or wrong .idc power".to_owned());
    }
}

/// Parses dumpsys input by linking EventHub IDs (platform bus, vendor=0x054c, product=0x0ce6/0x0e45)
/// to their InputReader Device block(s), positively asserting IsExternal: false, .kl/.idc paths,
/// VIBRATOR class/mapper, non-alphabetic KeyboardType: 1, Sensor Input Mapper (with .idc power
/// values), and exact X/Y/Z/RZ stick deadzones.
#[doc(hidden)]
pub fn eval_dualsense_input_dump(
    dump: &str,
    expected_fuzz: i64,
    expected_flat: i64,
    profile: &DeviceProfile,
) -> (bool, String) {
    if is_adb_error(dump) {
        return (false, dump.trim().to_owned());
    }
    let bus_hex = profile.dualsense.bus_hex;
    let bus_label = profile.dualsense.bus_label;
    let entries = parse_eventhub_entries(dump);
    let blocks = parse_input_reader_blocks(dump);
    let Some((gamepad, pid)) = entries.iter().find_map(|entry| {
        if !entry.classes.contains("GAMEPAD") || !entry.classes.contains("JOYSTICK") {
            return None;
        }
        entry.dualsense_pid(bus_hex).map(|pid| (entry, pid))
    }) else {
        return (
            false,
            format!("{bus_label} DualSense gamepad missing from EventHub"),
        );
    };
    let want_kl = format!("/system/usr/keylayout/Vendor_054c_Product_{pid}.kl");
    let want_idc = format!("/system/usr/idc/Vendor_054c_Product_{pid}.idc");
    let mut issues = Vec::new();

    if !gamepad.classes.contains("VIBRATOR") {
        issues.push("gamepad missing VIBRATOR class".to_owned());
    }
    if gamepad.key_layout != want_kl {
        issues.push(format!("kl: {} (want {want_kl})", gamepad.key_layout));
    }
    if gamepad.config_file != want_idc {
        issues.push(format!("idc: {} (want {want_idc})", gamepad.config_file));
    }

    check_gamepad_input_block(
        &blocks,
        gamepad.id,
        expected_fuzz,
        expected_flat,
        &mut issues,
    );
    check_sensor_input_block(
        &entries,
        &blocks,
        bus_hex,
        bus_label,
        &want_idc,
        &mut issues,
    );

    if issues.is_empty() {
        (
            true,
            format!(
                "pid: {pid}, eh_pad: {}, internal: true, vibrator: true, \
                 imu_idc: ok, axes: 4/4 (fuzz: {expected_fuzz}, flat: {expected_flat})",
                gamepad.id
            ),
        )
    } else {
        (false, issues.join(", "))
    }
}

/// Validates a live persist.sys.qhen.lightbar -> init -> /sys/kernel/qhen/lightbar -> LED class
/// multi_intensity round-trip and restore.
#[doc(hidden)]
pub fn eval_lightbar_roundtrip(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let orig_sys = kv_str(&kv, "orig_sys", "");
    let test_rgb = kv_str(&kv, "test_rgb", "");
    let after_sys = kv_str(&kv, "after_sys", "");
    let after_led = kv_str(&kv, "after_led", "");
    let restored_sys = kv_str(&kv, "restored_sys", "");
    let restored_led = kv_str(&kv, "restored_led", "");

    let want_test_led =
        parse_rgb_triplet(test_rgb).map(|[red, green, blue]| format!("{red} {green} {blue}"));
    let want_orig_led =
        parse_rgb_triplet(orig_sys).map(|[red, green, blue]| format!("{red} {green} {blue}"));
    let sys_ok = !orig_sys.is_empty()
        && orig_sys != test_rgb
        && after_sys == test_rgb
        && restored_sys == orig_sys;
    let led_ok = want_test_led.as_deref() == Some(after_led)
        && want_orig_led.as_deref() == Some(restored_led);
    (
        sys_ok && led_ok,
        format!(
            "sysfs: {orig_sys}->{after_sys}->{restored_sys}, \
             led: [{after_led}]->[{restored_led}]"
        ),
    )
}

/// Validates a live DualSense evdev KEY_MUTE (113) press -> .kl -> GlobalKeyManager (no double
/// toggle) -> QHenMuteKeyReceiver -> AudioService -> sys.qhen.mic_muted -> qhen.ko round-trip.
#[doc(hidden)]
pub fn eval_key_mute_roundtrip(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let evdev = kv_str(&kv, "evdev", "");
    let sys0 = kv_str(&kv, "sys0", "");
    let sys1 = kv_str(&kv, "sys1", "");
    let sys2 = kv_str(&kv, "sys2", "");
    let prop1 = kv_str(&kv, "prop1", "");
    let prop2 = kv_str(&kv, "prop2", "");
    let api0 = kv_str(&kv, "api0", "");
    let api1 = kv_str(&kv, "api1", "");
    let api2 = kv_str(&kv, "api2", "");

    let (want_mid_sys, want_mid_api, want_end_api) = match sys0 {
        "0" => ("1", "true", "false"),
        "1" => ("0", "false", "true"),
        _ => return (false, format!("invalid initial mic_muted: {sys0}")),
    };
    let ok = !evdev.is_empty()
        && api0 == want_end_api
        && sys1 == want_mid_sys
        && prop1 == want_mid_sys
        && api1 == want_mid_api
        && sys2 == sys0
        && prop2 == sys0
        && api2 == want_end_api;
    (
        ok,
        format!(
            "evdev: {evdev}, sys: {sys0}->{sys1}->{sys2}, prop: {prop1}->{prop2}, \
             audio_api: {api0}->{api1}->{api2}"
        ),
    )
}

/// Parses "ABS_X=..., ABS_Y=..., ABS_Z=..." from EventHub's Motion Sensors AbsState line and
/// computes the 3-axis accelerometer vector magnitude in LSB.
fn parse_accel_norm_lsb(abs_state: &str) -> Option<f64> {
    let ax = extract_csv_field(abs_state, "ABS_X")?.parse::<f64>().ok()?;
    let ay = extract_csv_field(abs_state, "ABS_Y")?.parse::<f64>().ok()?;
    let az = extract_csv_field(abs_state, "ABS_Z")?.parse::<f64>().ok()?;
    Some((ax * ax + ay * ay + az * az).sqrt())
}

/// Validates live DualSense Motion Sensors events, gravity norm, and absence of sensor wakelocks,
/// plus any platform-specific sensor HAL checks configured on the profile.
#[doc(hidden)]
pub fn eval_imu_and_sensorservice(raw: &str, profile: &DeviceProfile) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let inhibited = kv_str(&kv, "inhibited", "");
    let ev_count = kv_i64(&kv, "ev_count", 0);
    let abs_count = kv_i64(&kv, "abs_count", 0);
    let abs_state = kv_str(&kv, "abs_state", "");
    let wake_locks = kv_str(&kv, "wake_locks", "");

    let norm = parse_accel_norm_lsb(abs_state);
    let norm_ok = norm.is_some_and(|val| (ACCEL_NORM_MIN_LSB..=ACCEL_NORM_MAX_LSB).contains(&val));
    let wl_lower = wake_locks.to_ascii_lowercase();
    let wl_ok =
        !wl_lower.contains("sensor") && !wl_lower.contains("accel") && !wl_lower.contains("gyro");
    let norm_label = norm.map_or_else(
        || "missing".to_owned(),
        |val| format!("{:.2}g", val / 8192.0),
    );
    let base_ok = inhibited == "0" && ev_count >= 4 && abs_count >= 2 && norm_ok && wl_ok;
    let (extra_ok, extra_note) = match profile.dualsense.eval_imu_extra {
        Some(eval_extra) => eval_extra(&kv),
        None => (true, String::new()),
    };
    (
        base_ok && extra_ok,
        format!(
            "inhibited: {inhibited}, live_events: {ev_count} (abs: {abs_count}), \
             gravity: {norm_label}{extra_note}, no_sensor_wl: {wl_ok}"
        ),
    )
}

/// Validates that the internal PlayStation Link adapter binds snd-usb-audio, exposes ALSA playback
/// and capture PCM devices, enables USB autosuspend control, and stays denylisted from
/// UsbAlsaManager auto-routing.
#[doc(hidden)]
pub fn eval_pslink_alsa_state(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let bound = kv_str(&kv, "bound", "").trim();
    let card = kv_str(&kv, "card", "").trim();
    let pcm_p = kv_i64(&kv, "pcm_p", 0);
    let pcm_c = kv_i64(&kv, "pcm_c", 0);
    let stream_pb = kv_i64(&kv, "stream_pb", 0);
    let stream_cap = kv_i64(&kv, "stream_cap", 0);
    let pwr_ctrl = kv_str(&kv, "pwr_ctrl", "");
    let pwr_rt = kv_str(&kv, "pwr_rt", "?");
    let alsa_mgr_refs = kv_i64(&kv, "alsa_mgr_refs", -1);
    let music_dev = kv_str(&kv, "music_dev", "?");

    let card_ok = !card.is_empty() && card.bytes().all(|byte| byte.is_ascii_digit());
    let ok = !bound.is_empty()
        && card_ok
        && pcm_p >= 1
        && pcm_c >= 1
        && stream_pb >= 1
        && stream_cap >= 1
        && pwr_ctrl == "auto"
        && alsa_mgr_refs == 0;
    (
        ok,
        format!(
            "bound: {}, card: {}, pcm: ({pcm_p}p/{pcm_c}c), stream0: ({stream_pb}/{stream_cap}), \
             usb_pm: {pwr_ctrl}/{pwr_rt}, alsa_mgr_refs: {alsa_mgr_refs}, music: {music_dev}",
            if bound.is_empty() { "none" } else { bound },
            if card.is_empty() { "none" } else { card },
        ),
    )
}

fn eval_aud_vol_dump(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let bypass = raw.lines().any(|line| line.trim() == "bypass=true");
    let detail = raw
        .lines()
        .map(str::trim)
        .filter(|line| line.contains("Devices:") || line.contains("mSafeMediaVolumeState="))
        .collect::<Vec<_>>()
        .join(" ");
    let ok = bypass && raw.contains("mSafeMediaVolumeState=SAFE_MEDIA_VOLUME_DISABLED");
    (ok, detail)
}

fn eval_fts_touch_logging(raw: &str) -> (bool, String) {
    if is_adb_error(raw) {
        return (false, raw.trim().to_owned());
    }
    let kv = parse_kv_lines(raw);
    let level_raw = kv_str(&kv, "level", "").trim();
    let level_val = level_raw
        .strip_prefix("log level:")
        .and_then(|rest| rest.trim().parse::<i64>().ok());
    let qhen_seen = kv_i64(&kv, "qhen_seen", 0) >= 1;
    let total = kv_i64(&kv, "total", -1);
    let after = kv_i64(&kv, "after", -1);
    let ok = level_val == Some(0) && after == 0 && total >= 0 && (qhen_seen || total == 0);
    let lvl_label = if level_raw.is_empty() {
        "missing"
    } else {
        level_raw
    };
    (
        ok,
        format!(
            "fts_log_level: {lvl_label}, post_qhen_coord_logs: {after}, total_coord_logs: {total}"
        ),
    )
}

pub(super) fn check_dualsense_and_input(
    validator: &mut Validator,
    profile: &DeviceProfile,
    hub_mode: &str,
) {
    println!("\n[*] 4. DualSense Controller, Motion Sensors & LEDs...");
    let ds = &profile.dualsense;
    let pid_specs = DUALSENSE_PIDS
        .iter()
        .map(|&pid| {
            let want_int = u8::from(ds.idc_internal_pids.contains(&pid));
            format!("{pid}:{want_int}")
        })
        .collect::<Vec<_>>()
        .join(" ");
    let kl_idc_cmd = format!(
        r#"gc() {{ grep -cE "$1" "$2" 2>/dev/null || [ -e "$2" ] || echo -1; }}
for spec in {pid_specs}; do
    pid=${{spec%%:*}}; want_int=${{spec#*:}}
    kl="/system/usr/keylayout/Vendor_054c_Product_${{pid}}.kl"
    idc="/system/usr/idc/Vendor_054c_Product_${{pid}}.idc"
    gc '^axis .* flat ' "$kl"
    gc 'requires_kernel_config' "$kl"
    gc '^key[[:space:]]+0x71[[:space:]]+MUTE[[:space:]]*$' "$kl"
    gc 'VOLUME_MUTE' "$kl"
    if [ "$want_int" = "1" ]; then
        gc '^device\.internal[[:space:]]*=[[:space:]]*1[[:space:]]*$' "$idc"
    else
        gc 'device\.internal' "$idc"
    fi
    gc '^gestureProp\.Palm_Edge_Zone_Width = 0$' "$idc"
    gc '^sensor\.accelerometer\.reportingMode = 0$' "$idc"
    gc '^sensor\.gyroscope\.reportingMode = 0$' "$idc"
done"#
    );
    let kl_idc_raw = validator.shell(&kl_idc_cmd);
    check_eval(
        validator,
        ds.kl_idc_check_title,
        eval_dualsense_keylayout_and_idc(&kl_idc_raw, profile),
    );

    let snd_params = validator.shell(
        "cat /sys/module/snd_usb_audio/parameters/vid 2>/dev/null; \
         cat /sys/module/snd_usb_audio/parameters/pid 2>/dev/null; \
         cat /sys/module/snd_usb_audio/parameters/enable 2>/dev/null",
    );
    let (snd_ok, snd_detail) = eval_snd_usb_audio_unblocked(&snd_params);
    let qhen_err = validator.shell("dmesg 2>/dev/null | grep -cE '\\[qhen\\] .*[Ff]ailed'");
    validator.check(
        "snd_usb_audio unblocked for PS Link / USB-C audio & clean qhen.ko dmesg",
        snd_ok && qhen_err.trim() == "0",
        &format!("{snd_detail}, dmesg_err: {}", qhen_err.trim()),
    );

    run_shell_check_table(
        validator,
        &[(
            "FocalTech touchscreen coordinate logging silenced (fts_log_level: 0)",
            r#"lvl=$(cat /sys/bus/i2c/drivers/fts_ts*/*/fts_log_level 2>/dev/null | head -n 1); dmesg 2>/dev/null | awk -v lvl="$lvl" '/\[qhen\] Loaded/{seen=1; after=0; next} /\[FTS_TS\]fts_input_report_b/{total++; if (seen) after++} END{printf "level=%s\nqhen_seen=%d\ntotal=%d\nafter=%d\n", lvl, seen+0, total+0, after+0}'"#,
            eval_fts_touch_logging,
        )],
    );

    if ds.behind_usb_hub && hub_mode == "1" {
        println!(
            "[*] USB-C hub in wired ADB mode (hubPowerCtrl: 1); skipping internal {} DualSense checks",
            ds.bus_label
        );
        return;
    }

    // Wake the panel and wait for /dev/dualsense when the internal hub was asleep.
    let _ = validator.shell(
        r#"if [ "$(cat /sys/devices/platform/soc/soc:qcom,usb-hub-data/hubAllPowerCtrl 2>/dev/null)" = '0' ] || [ ! -e /dev/dualsense ]; then input keyevent 224; wm dismiss-keyguard >/dev/null 2>&1; for _ in $(seq 1 24); do [ -e /dev/dualsense ] && break; sleep 0.25; done; sleep 0.5; fi"#,
    );

    let ds_dev = validator.shell("ls -l /dev/dualsense 2>/dev/null");
    validator.check(
        "Internal DualSense hidraw node (/dev/dualsense) present",
        !is_adb_error(&ds_dev) && ds_dev.contains("/dev/dualsense"),
        if ds_dev.trim().is_empty() {
            "missing"
        } else {
            ds_dev.trim()
        },
    );

    let input_dump = validator.shell("dumpsys input");
    check_eval(
        validator,
        &format!(
            "{} DualSense EventHub/InputReader (IsExternal: false, .kl/.idc, vibrator, IMU, stick axes)",
            ds.bus_label
        ),
        eval_dualsense_input_dump(
            &input_dump,
            EXPECTED_STICK_FUZZ,
            EXPECTED_STICK_FLAT,
            profile,
        ),
    );

    let lb_cmd = format!(
        r#"read_led() {{
    for led in /sys/class/leds/input*:rgb:indicator/multi_intensity; do
        [ -r "$led" ] || continue
        case "$(readlink -f "${{led%/multi_intensity}}" 2>/dev/null)" in
            *{hid_bus}:054C:*) cat "$led" 2>/dev/null; return 0 ;;
        esac
    done
}}
orig_prop=$(getprop persist.sys.qhen.lightbar 2>/dev/null)
orig_sys=$(cat /sys/kernel/qhen/lightbar 2>/dev/null)
restore_val=${{orig_prop:-$orig_sys}}
test_rgb="12,34,56"; [ "$orig_sys" = "$test_rgb" ] && test_rgb="65,43,21"
want_led=$(printf '%s' "$test_rgb" | tr ',' ' ')
orig_led=$(printf '%s' "$orig_sys" | tr ',' ' ')
trap '[ -n "$restore_val" ] && setprop persist.sys.qhen.lightbar "$restore_val"' EXIT
setprop persist.sys.qhen.lightbar "$test_rgb"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 0.1
    [ "$(cat /sys/kernel/qhen/lightbar 2>/dev/null)" = "$test_rgb" ] && \
    [ "$(read_led)" = "$want_led" ] && break
done
after_sys=$(cat /sys/kernel/qhen/lightbar 2>/dev/null)
after_led=$(read_led)
[ -n "$restore_val" ] && setprop persist.sys.qhen.lightbar "$restore_val"
trap - EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do
    sleep 0.1
    [ "$(cat /sys/kernel/qhen/lightbar 2>/dev/null)" = "$orig_sys" ] && \
    [ "$(read_led)" = "$orig_led" ] && break
done
printf 'orig_sys=%s\ntest_rgb=%s\nafter_sys=%s\nafter_led=%s\nrestored_sys=%s\nrestored_led=%s\n' \
    "$orig_sys" "$test_rgb" "$after_sys" "$after_led" \
    "$(cat /sys/kernel/qhen/lightbar 2>/dev/null)" "$(read_led)""#,
        hid_bus = ds.hid_bus_upper,
    );
    let lb_raw = validator.shell(&lb_cmd);
    check_eval(
        validator,
        "DualSense lightbar live round-trip (persist.sys.qhen.lightbar -> qhen.ko -> LED class)",
        eval_lightbar_roundtrip(&lb_raw),
    );

    if let Some(extra_checks) = ds.extra_checks {
        extra_checks(validator);
    }

    let mut imu_cmd = format!(
        r#"mev=""; inh=""
for nf in /sys/class/input/event*/device/name; do
    dir=${{nf%/name}}
    if [ "$(cat "$dir/id/bustype" 2>/dev/null)" = "{bus_hex}" ] && grep -qF 'Motion Sensors' "$nf" 2>/dev/null; then
        evdir=${{dir%/device}}; mev="/dev/input/${{evdir##*/}}"
        inh=$(cat "$dir/inhibited" 2>/dev/null); break
    fi
done
evs=""
[ -n "$mev" ] && evs=$(timeout 1 getevent -c 6 "$mev" 2>/dev/null)
ev_count=$(printf '%s\n' "$evs" | grep -cE '^[0-9a-f]{{4}} [0-9a-f]{{4}} [0-9a-f]{{8}}')
abs_count=$(printf '%s\n' "$evs" | grep -cE '^0003 ')
abs_state=$(dumpsys input 2>/dev/null | awk '/^    [0-9]+: .*Motion Sensors$/{{p=1; hit=0; next}} /^    [0-9]+: /{{p=0; hit=0}} p && /bus=0x{bus_hex}/{{hit=1}} p && hit && /AbsState:/{{sub(/.*AbsState: /,""); print; exit}}')
printf 'inhibited=%s\nev_count=%s\nabs_count=%s\nabs_state=%s\nwake_locks=%s\n' \
    "$inh" "$ev_count" "$abs_count" "$abs_state" \
    "$(cat /sys/power/wake_lock 2>/dev/null | tr '\n' ' ')""#,
        bus_hex = ds.bus_hex,
    );
    if !ds.extra_imu_probe_cmd.is_empty() {
        imu_cmd.push('\n');
        imu_cmd.push_str(ds.extra_imu_probe_cmd);
    }
    let imu_raw = validator.shell(&imu_cmd);
    check_eval(
        validator,
        ds.imu_check_title,
        eval_imu_and_sensorservice(&imu_raw, profile),
    );
}

pub(super) fn check_audio_and_haptics(
    validator: &mut Validator,
    profile: &DeviceProfile,
    kv: &BTreeMap<String, String>,
    hub_mode: &str,
    otg_active: bool,
) {
    println!("\n[*] 5. Audio, Microphone, 3.5mm Jack, PS Link & Haptics...");
    let audio_svcs = validator.shell(&format!(
        "getprop init.svc.audioserver; getprop init.svc.{}; getprop vendor.audio.gaming.enabled",
        profile.audio_hal_service
    ));
    check_eval(
        validator,
        &format!(
            "audioserver, {} & vendor.audio.gaming.enabled active",
            profile.audio_hal_service
        ),
        eval_line_rules(
            &audio_svcs,
            &[
                LineRule::Exact("running"),
                LineRule::Exact("running"),
                LineRule::Exact("true"),
            ],
            ", ",
        ),
    );

    (profile.check_audio_stack)(validator, profile, kv, hub_mode, otg_active);

    run_shell_check_table(
        validator,
        &[(
            "Safe media volume disabled (audio.safemedia.bypass: true)",
            "printf 'bypass=%s\\n' \"$(getprop audio.safemedia.bypass)\"; \
             dumpsys audio | grep -A 8 '^- STREAM_MUSIC:'; \
             dumpsys audio | grep 'mSafeMediaVolumeState='",
            eval_aud_vol_dump,
        )],
    );

    if profile.dualsense.behind_usb_hub && hub_mode == "1" {
        println!("[*] USB-C hub in wired ADB mode (hubPowerCtrl: 1); skipping KEY_MUTE round-trip");
        return;
    }

    let mute_cmd = format!(
        r#"gev=""
for nf in /sys/class/input/event*/device/name; do
    dir=${{nf%/name}}
    if [ "$(cat "$dir/id/bustype" 2>/dev/null)" = "{bus_hex}" ] && \
       [ "$(cat "$nf" 2>/dev/null)" = "Sony Interactive Entertainment Wireless Controller" ]; then
        evdir=${{dir%/device}}; gev="/dev/input/${{evdir##*/}}"; break
    fi
done
read_api() {{
    line=$(dumpsys audio 2>/dev/null | grep -i 'mic mute' | head -n 1)
    case "$line" in
        *FromApi=true*) echo true ;;
        *FromApi=false*) echo false ;;
        *) echo unknown ;;
    esac
}}
tap_mute() {{
    sendevent "$gev" 1 113 1; sendevent "$gev" 0 0 0
    sendevent "$gev" 1 113 0; sendevent "$gev" 0 0 0
}}
sys0=$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)
api0=$(read_api)
sys1=""; prop1=""; api1=""; sys2="$sys0"; prop2="$(getprop sys.qhen.mic_muted)"; api2="$api0"
if [ -n "$gev" ] && {{ [ "$sys0" = "0" ] || [ "$sys0" = "1" ]; }}; then
    want1=1; [ "$sys0" = "1" ] && want1=0
    tap_mute
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        sleep 0.1
        [ "$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)" = "$want1" ] && break
    done
    sys1=$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)
    prop1=$(getprop sys.qhen.mic_muted 2>/dev/null)
    api1=$(read_api)
    if [ "$sys1" != "$sys0" ] || [ "$api1" != "$api0" ]; then
        tap_mute
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            sleep 0.1
            [ "$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)" = "$sys0" ] && break
        done
    fi
    sys2=$(cat /sys/kernel/qhen/mic_muted 2>/dev/null)
    prop2=$(getprop sys.qhen.mic_muted 2>/dev/null)
    api2=$(read_api)
fi
printf 'evdev=%s\nsys0=%s\napi0=%s\nsys1=%s\nprop1=%s\napi1=%s\nsys2=%s\nprop2=%s\napi2=%s\n' \
    "$gev" "$sys0" "$api0" "$sys1" "$prop1" "$api1" "$sys2" "$prop2" "$api2""#,
        bus_hex = profile.dualsense.bus_hex,
    );
    let mute_raw = validator.shell(&mute_cmd);
    check_eval(
        validator,
        "Hardware KEY_MUTE end-to-end toggle (evdev -> .kl -> QHenMuteKeyReceiver -> AudioService -> qhen.ko)",
        eval_key_mute_roundtrip(&mute_raw),
    );
}
