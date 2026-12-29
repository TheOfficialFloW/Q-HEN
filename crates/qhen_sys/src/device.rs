//! Hardware platform identifiers, DT compatible matching, and boot_devices filtering.

use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;

/// Static identity metadata for a single compiled-in hardware platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformSpec {
    pub name: &'static str,
    pub vendor_device: &'static str,
    pub board_platform: &'static str,
    pub dt_compatibles: &'static [&'static [u8]],
}

include!(concat!(env!("OUT_DIR"), "/platforms.rs"));

fn join_or_list(items: &[String]) -> String {
    match items {
        [] => "none".to_owned(),
        [only] => only.clone(),
        [first, second] => format!("{first} or {second}"),
        _ => {
            let head = items[..items.len() - 1].join(", ");
            format!("{head}, or {}", items[items.len() - 1])
        }
    }
}

impl Platform {
    /// Canonical short platform name used in CLI flags and build profiles.
    pub const fn as_str(self) -> &'static str {
        self.spec().name
    }

    /// Expected ro.product.vendor.device and OTA pre-device identifier.
    pub const fn vendor_device(self) -> &'static str {
        self.spec().vendor_device
    }

    /// Expected ro.board.platform identifier.
    pub const fn board_platform(self) -> &'static str {
        self.spec().board_platform
    }

    /// Formats all compiled-in short platform names for diagnostics (e.g. "bengal").
    pub fn format_supported_names() -> String {
        let items: Vec<String> = Self::ALL
            .iter()
            .map(|platform| platform.as_str().to_owned())
            .collect();
        join_or_list(&items)
    }

    /// Formats all compiled-in vendor device names for diagnostics.
    pub fn format_supported_vendor_devices() -> String {
        let items: Vec<String> = Self::ALL
            .iter()
            .map(|platform| platform.vendor_device().to_owned())
            .collect();
        join_or_list(&items)
    }

    /// Resolve a platform from an exact ro.product.vendor.device value.
    pub fn from_vendor_device(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|platform| platform.vendor_device() == trimmed)
    }

    /// Resolve a platform from an exact ro.board.platform value.
    pub fn from_board_platform(value: &str) -> Option<Self> {
        let trimmed = value.trim();
        Self::ALL
            .iter()
            .copied()
            .find(|platform| platform.board_platform() == trimmed)
    }

    /// Resolve a platform from a raw NUL-separated devicetree root compatible property.
    ///
    /// Matches exact SoC compatible tokens only and returns None if no platform matches
    /// or if tokens from multiple platforms are present in the same property.
    pub fn from_dt_compatible(raw: &[u8]) -> Option<Self> {
        let mut matched: Option<Self> = None;
        for token in raw.split(|&byte| byte == 0) {
            for &platform in Self::ALL {
                if !platform.spec().dt_compatibles.contains(&token) {
                    continue;
                }
                if let Some(prev) = matched
                    && prev != platform
                {
                    return None;
                }
                matched = Some(platform);
            }
        }
        matched
    }
}

impl FromStr for Platform {
    type Err = String;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        let trimmed = spec.trim();
        if let Some(platform) = Self::ALL
            .iter()
            .copied()
            .find(|platform| platform.as_str() == trimmed || platform.vendor_device() == trimmed)
        {
            return Ok(platform);
        }
        Err(format!(
            "unknown platform '{trimmed}' (expected {})",
            Self::format_supported_names()
        ))
    }
}

impl fmt::Display for Platform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

pub const DEFAULT_QHEN_RC_PATH: &str = "/system/etc/init/qhen.rc";

pub fn is_qhen_installed() -> bool {
    std::path::Path::new(DEFAULT_QHEN_RC_PATH).exists()
}

/// Match a canonical sysfs device path against a comma-separated androidboot.boot_devices list.
///
/// Each token has surrounding whitespace, quotes (for bootconfig array entries such as
/// key = "a", "b"), and slashes stripped, and is matched strictly on path-segment boundaries
/// so partial substring hits cannot match unrelated controllers. Returns false when the filter
/// contains no non-empty tokens.
pub fn sysfs_path_matches_boot_devices(sysfs_path: &Path, boot_devices: &str) -> bool {
    let device_str = sysfs_path.to_string_lossy();
    let device_trimmed = device_str.trim_matches('/');
    for raw_token in boot_devices.split(',') {
        let token = raw_token
            .trim()
            .trim_matches(|ch| ch == '"' || ch == '\'')
            .trim()
            .trim_matches('/');
        if token.is_empty() {
            continue;
        }
        if device_trimmed == token
            || device_trimmed.ends_with(&format!("/{token}"))
            || device_trimmed.starts_with(&format!("{token}/"))
            || device_trimmed.contains(&format!("/{token}/"))
        {
            return true;
        }
    }
    false
}

/// Reads sector count (size) and read-only flag (ro) from a Linux /sys/block/<dev> directory,
/// returning None when the device has 0 sectors or an unreadable size attribute.
pub fn read_sysfs_block_sectors_and_ro(sysfs_dir: &Path) -> Option<(u64, bool)> {
    let sectors: u64 = fs::read_to_string(sysfs_dir.join("size"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    if sectors == 0 {
        return None;
    }
    let read_only = fs::read_to_string(sysfs_dir.join("ro"))
        .ok()
        .is_some_and(|text| text.trim() != "0");
    Some((sectors, read_only))
}
