//! Volume Up evdev key detection and bootconfig/cmdline inspection.

use std::fs::{self, File};

use qhen_sys::{IoctlRequest, sleep_ms};

use crate::early_sys::{ensure_dev_node, ioctl_read_buf, mkdir_p};

pub const KEY_VOLUMEUP: usize = 115;
pub const KEY_BITMAP_BYTES: usize = 96;
/// Number of evdev polls used to debounce Volume Up at boot.
pub const VOLUME_UP_SAMPLE_COUNT: usize = 4;
/// Minimum pressed samples required across VOLUME_UP_SAMPLE_COUNT polls.
pub const VOLUME_UP_REQUIRED_HITS: usize = 2;
const EVIOCGBIT_EV_KEY_REQ: u32 = 0x8060_4521;
const EVIOCGKEY_REQ: u32 = 0x8060_4518;

fn tokenize_cmdline(blob: &str) -> impl Iterator<Item = &str> {
    // Keep commas intact so multi-entry values like androidboot.boot_devices=a,b stay whole.
    blob.split(|ch: char| ch.is_whitespace() || ch == ';')
        .map(|tok| tok.trim_matches(|ch: char| ch == '"' || ch == '\''))
        .filter(|tok| !tok.is_empty())
}

pub fn extract_boot_param_from_strs(key: &str, cmdline: &str, bootconfig: &str) -> Option<String> {
    for line in bootconfig.lines() {
        let Some((lhs, rhs)) = line.trim().split_once('=') else {
            continue;
        };
        if lhs.trim() == key {
            let val = rhs.trim().trim_matches(|c: char| c == '"' || c == '\'');
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    let prefix = format!("{key}=");
    for tok in tokenize_cmdline(cmdline) {
        if let Some(raw_val) = tok.strip_prefix(&prefix) {
            let val = raw_val.trim_matches(|c: char| c == '"' || c == '\'');
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

pub fn extract_boot_param(key: &str) -> Option<String> {
    let bootconfig = fs::read_to_string("/proc/bootconfig").unwrap_or_default();
    let cmdline = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    extract_boot_param_from_strs(key, &cmdline, &bootconfig)
}

pub fn create_input_event_nodes() {
    mkdir_p("/dev/input", 0o755);
    let Ok(entries) = fs::read_dir("/sys/class/input") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("event") {
            continue;
        }
        if let Some(sys_dev) = entry.path().join("dev").to_str() {
            let _ = ensure_dev_node(sys_dev, &format!("/dev/input/{name_str}"), 0o600, false);
        }
    }
}

pub fn bit_is_set(bitmap: &[u8], bit_index: usize) -> bool {
    bitmap
        .get(bit_index / 8)
        .is_some_and(|&byte| (byte & (1_u8 << (bit_index % 8))) != 0)
}

pub fn is_volume_up_pressed(key_caps: &[u8], pressed: &[u8]) -> bool {
    bit_is_set(key_caps, KEY_VOLUMEUP) && bit_is_set(pressed, KEY_VOLUMEUP)
}

fn scan_evdev_volume_up(check_pressed: bool) -> (bool, bool) {
    create_input_event_nodes();
    let Ok(entries) = fs::read_dir("/dev/input") else {
        return (false, false);
    };
    let mut paths: Vec<_> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("event"))
        .map(|entry| entry.path())
        .collect();
    paths.sort();

    let mut found_device = false;
    for path in paths {
        // Opening the evdev node refreshes driver GPIO state before EVIOCGKEY.
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let mut caps = [0_u8; KEY_BITMAP_BYTES];
        if ioctl_read_buf(&file, EVIOCGBIT_EV_KEY_REQ as IoctlRequest, &mut caps) < 0 {
            continue;
        }
        if !bit_is_set(&caps, KEY_VOLUMEUP) {
            continue;
        }
        found_device = true;
        if !check_pressed {
            return (true, false);
        }
        let mut pressed = [0_u8; KEY_BITMAP_BYTES];
        if ioctl_read_buf(&file, EVIOCGKEY_REQ as IoctlRequest, &mut pressed) >= 0
            && is_volume_up_pressed(&caps, &pressed)
        {
            return (true, true);
        }
    }
    (found_device, false)
}

/// Returns true once at least one evdev node advertises KEY_VOLUMEUP capability.
pub fn has_volume_up_device() -> bool {
    scan_evdev_volume_up(false).0
}

/// Returns true once sample_pressed reports Volume Up held at least VOLUME_UP_REQUIRED_HITS
/// times within VOLUME_UP_SAMPLE_COUNT polls, exiting early as soon as the outcome is decided.
pub fn confirm_volume_up_held(
    mut sample_pressed: impl FnMut() -> bool,
    mut pause: impl FnMut(),
) -> bool {
    let mut hits = 0_usize;
    for sample in 0..VOLUME_UP_SAMPLE_COUNT {
        if sample_pressed() {
            hits += 1;
            if hits >= VOLUME_UP_REQUIRED_HITS {
                return true;
            }
        }
        let remaining = VOLUME_UP_SAMPLE_COUNT - 1 - sample;
        if hits + remaining < VOLUME_UP_REQUIRED_HITS {
            return false;
        }
        pause();
    }
    false
}

pub fn detect_volume_up_held() -> bool {
    // 40 ms spacing exceeds typical gpio-keys debounce-interval (15 ms) while keeping boot fast.
    confirm_volume_up_held(|| scan_evdev_volume_up(true).1, || sleep_ms(40))
}
