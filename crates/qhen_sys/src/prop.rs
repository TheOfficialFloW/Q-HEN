//! Android system property, key-value prop, and sysfs read helpers.

use std::collections::BTreeMap;
#[cfg(target_os = "android")]
use std::ffi::CString;
use std::fs;
use std::path::Path;

pub const DEFAULT_BATTERY_CAPACITY_PATH: &str = "/sys/class/power_supply/battery/capacity";
pub const MIN_SAFE_BATTERY_PCT: u32 = 30;

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __system_property_find(name: *const libc::c_char) -> *const libc::c_void;
    fn __system_property_read_callback(
        pi: *const libc::c_void,
        callback: unsafe extern "C" fn(
            cookie: *mut libc::c_void,
            name: *const libc::c_char,
            value: *const libc::c_char,
            serial: u32,
        ),
        cookie: *mut libc::c_void,
    );
}

/// Read an Android system property (returns empty string on non-Android hosts).
pub fn read_prop(key: &str) -> String {
    #[cfg(target_os = "android")]
    {
        unsafe extern "C" fn copy_prop_value(
            cookie: *mut libc::c_void,
            _name: *const libc::c_char,
            value: *const libc::c_char,
            _serial: u32,
        ) {
            if cookie.is_null() || value.is_null() {
                return;
            }
            // SAFETY: cookie points to a live String across the callback and value is NUL-terminated.
            unsafe {
                let out = &mut *cookie.cast::<String>();
                let bytes = std::ffi::CStr::from_ptr(value).to_bytes();
                *out = String::from_utf8_lossy(bytes).into_owned();
            }
        }

        let Ok(c_key) = CString::new(key) else {
            return String::new();
        };
        let mut result = String::new();
        // SAFETY: c_key is NUL-terminated and result outlives the callback.
        unsafe {
            let prop_info = __system_property_find(c_key.as_ptr());
            if !prop_info.is_null() {
                __system_property_read_callback(
                    prop_info,
                    copy_prop_value,
                    (&raw mut result).cast::<libc::c_void>(),
                );
            }
        }
        result
    }

    #[cfg(not(target_os = "android"))]
    {
        let _ = key;
        String::new()
    }
}

/// Read a sysfs attribute and strip trailing ASCII whitespace and NUL padding.
pub fn sysfs_read_trimmed(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim_end_matches(|ch: char| ch.is_ascii_whitespace() || ch == '\0');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn parse_leading_u32(text: &str) -> Option<u32> {
    let trimmed = text.trim_start();
    let digits = trimmed
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(trimmed.len());
    (digits > 0)
        .then(|| trimmed[..digits].parse().ok())
        .flatten()
}

pub fn read_battery_capacity_pct(path: &Path) -> Option<u32> {
    parse_leading_u32(&sysfs_read_trimmed(path)?)
}

/// Check battery capacity against MIN_SAFE_BATTERY_PCT.
///
/// Returns Ok(None) when sysfs capacity is unavailable, Ok(Some(pct)) when safe,
/// or Err(pct) when below threshold.
pub fn check_battery_safe_at(path: &Path) -> Result<Option<u32>, u32> {
    let Some(pct) = read_battery_capacity_pct(path) else {
        return Ok(None);
    };
    if pct < MIN_SAFE_BATTERY_PCT {
        Err(pct)
    } else {
        Ok(Some(pct))
    }
}

/// Look up a single key=value entry while ignoring blank lines and # comments.
pub fn lookup_kv_line<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|raw| {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            return None;
        }
        let (lhs, rhs) = line.split_once('=')?;
        (lhs.trim() == key).then(|| rhs.trim())
    })
}

/// Parse key=value lines into a sorted map, optionally ignoring # comment lines.
pub fn parse_kv_map(text: &str, skip_comments: bool) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || (skip_comments && line.starts_with('#')) {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            map.insert(key.trim().to_owned(), val.trim().to_owned());
        }
    }
    map
}

/// Normalize a version string such as " 15.1.0 " down to its major release ("15").
pub fn major_android_release(raw: &str) -> &str {
    raw.trim().split('.').next().unwrap_or("")
}

/// Extract the normalized Android major release from parsed build.prop entries.
pub fn props_android_release(props: &BTreeMap<String, String>) -> &str {
    let raw = props
        .get("ro.build.version.release")
        .map(String::as_str)
        .unwrap_or("");
    major_android_release(raw)
}
