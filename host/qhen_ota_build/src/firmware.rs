//! Stock firmware reader for unslotted raw ext4 partition images extracted from an OTA zip.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use qhen_ext4::Ext4Fs;

use crate::gsi::config::SUPPORTED_GSI_ANDROID_RELEASE;
use crate::platform::DeviceProfile;

/// Stock firmware partitions consulted during GSI compilation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FwPartition {
    Product,
    System,
    SystemExt,
    Vendor,
}

impl FwPartition {
    /// Canonical Android partition name without slot suffix or extension.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::System => "system",
            Self::SystemExt => "system_ext",
            Self::Vendor => "vendor",
        }
    }
}

/// Stock firmware partitions required and extracted from an input OTA during GSI compilation.
pub const REQUIRED_FW_PARTITIONS: &[FwPartition] = &[FwPartition::System, FwPartition::Vendor];

/// Optional stock firmware partitions extracted from an input OTA when present.
pub const OPTIONAL_FW_PARTITIONS: &[FwPartition] = &[FwPartition::Product, FwPartition::SystemExt];

/// Relative paths inside system_ext for the stock PlayStation Link adapter firmware bundle.
pub const PSW_FIRMWARE_INFO_REL: &str = "priv-app/ota_package/psw/firmware_info.json";
pub const PSW_ADAPTER_BIN_REL: &str = "priv-app/ota_package/psw/psw_adapter.cfs.bin";
pub const PSW_ADAPTER_AUTH_REL: &str = "priv-app/ota_package/psw/psw_adapter.cfs.auth.der";

/// Stock PlayStation Link adapter firmware bundle extracted from system_ext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PswFirmwareBundle {
    pub firmware_info_json: Vec<u8>,
    pub adapter_bin: Vec<u8>,
    pub adapter_auth_der: Vec<u8>,
}

/// Stock firmware assets loaded according to a target DeviceProfile.
#[derive(Clone, Debug, Default)]
pub struct FirmwareExtras {
    /// Raw stock vendor VINTF manifest bytes (at profile.vendor_vintf_manifest_rel).
    pub vendor_manifest: Option<Vec<u8>>,
    /// Raw bytes for each entry in profile.vendor_overrides, keyed by staged_path.
    pub vendor_overrides: BTreeMap<&'static str, Vec<u8>>,
}

/// Reads files from unslotted raw ext4 partition images (<part>.img) in a directory.
#[derive(Clone, Debug)]
pub struct FirmwareSource {
    root: PathBuf,
}

impl FirmwareSource {
    /// Creates a firmware source anchored at firmware_dir.
    pub fn new(firmware_dir: &Path) -> Self {
        Self {
            root: firmware_dir.to_path_buf(),
        }
    }

    /// Returns the resolved firmware root directory path.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves the raw ext4 image path (<part>.img) for partition if present.
    pub fn resolve_partition_image(&self, partition: FwPartition) -> Option<PathBuf> {
        let img_path = self.root.join(format!("{}.img", partition.name()));
        img_path.is_file().then_some(img_path)
    }

    /// Reads an optional file relative to the partition root (for System, relative to /system).
    pub fn read_file(&self, partition: FwPartition, rel_path: &str) -> Option<Vec<u8>> {
        let trimmed = rel_path.trim_start_matches('/');
        let img_path = self.resolve_partition_image(partition)?;
        let ext4_path = match partition {
            FwPartition::System => format!("/system/{trimmed}"),
            FwPartition::Product | FwPartition::SystemExt | FwPartition::Vendor => {
                format!("/{trimmed}")
            }
        };
        read_ext4_file(&img_path, &ext4_path)
    }

    /// Loads and validates the stock PlayStation Link adapter firmware bundle from
    /// system_ext/priv-app/ota_package/psw when present.
    pub fn load_psw_firmware(&self) -> Result<Option<PswFirmwareBundle>> {
        let info = self.read_file(FwPartition::SystemExt, PSW_FIRMWARE_INFO_REL);
        let bin = self.read_file(FwPartition::SystemExt, PSW_ADAPTER_BIN_REL);
        let auth = self.read_file(FwPartition::SystemExt, PSW_ADAPTER_AUTH_REL);
        if info.is_none() && bin.is_none() && auth.is_none() {
            return Ok(None);
        }
        let firmware_info_json = info
            .filter(|bytes| !bytes.is_empty())
            .with_context(|| format!("Missing or empty system_ext/{PSW_FIRMWARE_INFO_REL}"))?;
        let adapter_bin = bin
            .filter(|bytes| !bytes.is_empty())
            .with_context(|| format!("Missing or empty system_ext/{PSW_ADAPTER_BIN_REL}"))?;
        let adapter_auth_der = auth
            .filter(|bytes| !bytes.is_empty())
            .with_context(|| format!("Missing or empty system_ext/{PSW_ADAPTER_AUTH_REL}"))?;

        let version = parse_psw_firmware_info_version(&firmware_info_json).with_context(|| {
            format!("Invalid PSW firmware info in system_ext/{PSW_FIRMWARE_INFO_REL}")
        })?;
        let hex_digits = version
            .strip_prefix("0x")
            .or_else(|| version.strip_prefix("0X"))
            .unwrap_or(version);
        if u16::from_str_radix(hex_digits, 16).is_err() {
            bail!("Invalid PSW firmware version '{version}' in system_ext/{PSW_FIRMWARE_INFO_REL}");
        }

        Ok(Some(PswFirmwareBundle {
            firmware_info_json,
            adapter_bin,
            adapter_auth_der,
        }))
    }

    /// Reads and parses a key-value property file from partition, returning an empty map when
    /// absent.
    pub fn read_prop_map(
        &self,
        partition: FwPartition,
        rel_path: &str,
    ) -> BTreeMap<String, String> {
        let Some(raw_bytes) = self.read_file(partition, rel_path) else {
            return BTreeMap::new();
        };
        qhen_sys::parse_kv_map(&String::from_utf8_lossy(&raw_bytes), true)
    }

    /// Reads stock /system/build.prop from system.img.
    pub fn read_system_build_props(&self) -> BTreeMap<String, String> {
        self.read_prop_map(FwPartition::System, "build.prop")
    }

    /// Reads stock /vendor/build.prop.
    pub fn read_vendor_build_props(&self) -> BTreeMap<String, String> {
        self.read_prop_map(FwPartition::Vendor, "build.prop")
    }

    /// Loads the stock vendor VINTF manifest and profile vendor overrides from this firmware
    /// source.
    pub fn load_extras(&self, profile: &DeviceProfile) -> FirmwareExtras {
        let mut extras = FirmwareExtras {
            vendor_manifest: self.read_file(FwPartition::Vendor, profile.vendor_vintf_manifest_rel),
            ..FirmwareExtras::default()
        };
        for spec in profile.vendor_overrides {
            if let Some(bytes) = self.read_file(spec.partition, spec.src_rel_path) {
                extras.vendor_overrides.insert(spec.staged_path, bytes);
            }
        }
        extras
    }
}

/// Extracts the string value of `"Version"` from PSW `firmware_info.json`.
fn parse_psw_firmware_info_version(raw_json: &[u8]) -> Result<&str> {
    let text = std::str::from_utf8(raw_json).context("firmware_info.json is not valid UTF-8")?;
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        bail!("firmware_info.json must be a JSON object");
    }
    let key_idx = trimmed
        .find("\"Version\"")
        .context("missing \"Version\" key")?;
    let after_key = trimmed[key_idx + "\"Version\"".len()..].trim_start();
    let after_colon = after_key
        .strip_prefix(':')
        .context("missing ':' after \"Version\"")?
        .trim_start();
    let after_quote = after_colon
        .strip_prefix('"')
        .context("\"Version\" value must be a JSON string")?;
    let end_quote = after_quote
        .find('"')
        .context("unterminated \"Version\" string")?;
    let version = after_quote[..end_quote].trim();
    if version.is_empty() {
        bail!("empty \"Version\" value");
    }
    Ok(version)
}

/// Reads a single file from a read-only ext4 image.
fn read_ext4_file(img_path: &Path, ext4_path: &str) -> Option<Vec<u8>> {
    if !img_path.is_file() {
        return None;
    }
    Ext4Fs::open_read_only(img_path)
        .ok()?
        .read_file(ext4_path)
        .ok()
}

/// Reads /system/build.prop from an ext4 image and verifies it contains ro.build.* metadata.
pub fn read_ext4_build_props(img_path: &Path) -> BTreeMap<String, String> {
    let Some(raw_bytes) = read_ext4_file(img_path, "/system/build.prop") else {
        return BTreeMap::new();
    };
    let props = qhen_sys::parse_kv_map(&String::from_utf8_lossy(&raw_bytes), true);
    if props.keys().any(|key| key.starts_with("ro.build.")) {
        return props;
    }
    BTreeMap::new()
}

/// Loads stock firmware extras for profile from firmware_dir.
pub fn load_firmware_extras(firmware_dir: &Path, profile: &DeviceProfile) -> FirmwareExtras {
    FirmwareSource::new(firmware_dir).load_extras(profile)
}

/// Validates that a stock firmware directory matches the supported Android major release.
/// Returns (android_release, display_id).
pub fn verify_stock_firmware_android_release(firmware_dir: &Path) -> Result<(String, String)> {
    let source = FirmwareSource::new(firmware_dir);
    if !source.root().is_dir() {
        bail!(
            "Stock firmware directory not found: {}",
            source.root().display()
        );
    }
    let props = source.read_system_build_props();
    let release = qhen_sys::props_android_release(&props).to_owned();
    if release.is_empty() {
        bail!(
            "Could not determine stock Android release from {} \
             (missing system.img or /system/build.prop)",
            source.root().display()
        );
    }
    let display_id = props
        .get("ro.build.display.id")
        .map_or("unknown", String::as_str)
        .to_owned();
    if release != SUPPORTED_GSI_ANDROID_RELEASE {
        bail!(
            "Unsupported stock firmware Android release: {} is Android {release} ({display_id}); \
             expected Android {SUPPORTED_GSI_ANDROID_RELEASE}",
            source.root().display()
        );
    }
    Ok((release, display_id))
}

/// Validates that the GSI ext4 image matches the supported Android major release.
/// Returns (android_release, display_id).
pub fn verify_gsi_android_release(img_path: &Path) -> Result<(String, String)> {
    let props = read_ext4_build_props(img_path);
    let release = qhen_sys::props_android_release(&props).to_owned();
    if release.is_empty() {
        bail!(
            "Could not determine Android release from GSI image: {}",
            img_path.display()
        );
    }
    let display_id = props
        .get("ro.build.display.id")
        .map_or("unknown", String::as_str)
        .to_owned();
    if release != SUPPORTED_GSI_ANDROID_RELEASE {
        let img_name = img_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("system.img");
        bail!(
            "Unsupported GSI Android release: {img_name} is Android {release} ({display_id}); \
             expected Android {SUPPORTED_GSI_ANDROID_RELEASE}"
        );
    }
    Ok((release, display_id))
}
