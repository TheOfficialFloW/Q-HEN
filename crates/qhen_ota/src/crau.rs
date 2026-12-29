//! CrAU v2 header parsing, install op codes, and property/name validation helpers.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use qhen_sys::{read_be32, read_be64};

use crate::error::{OtaError, OtaResult};

pub const OTA_MAX_PARTITIONS: usize = 64;

/// Returns true when a single, comma-separated, or pipe-separated Android OTA pre-device value
/// lists any entry in allowed.
pub fn pre_device_matches(pre_device: &str, allowed: &[&str]) -> bool {
    pre_device
        .split([',', '|'])
        .map(str::trim)
        .any(|token| !token.is_empty() && allowed.contains(&token))
}

pub const CRAU_MAGIC: &[u8; 4] = b"CrAU";
pub const CRAU_HEADER_BYTES: usize = 24;
pub const CRAU_SUPPORTED_VERSION: u64 = 2;
pub const CRAU_MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
pub const CRAU_MAX_META_SIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallOpType {
    Replace = 0,
    ReplaceBz = 1,
    Zero = 6,
    ReplaceXz = 8,
}

impl InstallOpType {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Replace),
            1 => Some(Self::ReplaceBz),
            6 => Some(Self::Zero),
            8 => Some(Self::ReplaceXz),
            _ => None,
        }
    }
}

/// Parsed 24-byte CrAU v2 payload.bin header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrauHeader {
    pub version: u64,
    pub manifest_size: u64,
    pub metadata_signature_size: u32,
}

impl CrauHeader {
    /// Header + manifest protobuf bytes, excluding trailing metadata signature.
    pub fn metadata_size(&self) -> OtaResult<u64> {
        (CRAU_HEADER_BYTES as u64)
            .checked_add(self.manifest_size)
            .ok_or_else(|| OtaError::InvalidManifest("CrAU metadata_size overflow".to_owned()))
    }

    /// Total prefix size preceding the compressed operation blobs inside payload.bin.
    pub fn metadata_with_sig_size(&self) -> OtaResult<u64> {
        self.metadata_size()?
            .checked_add(u64::from(self.metadata_signature_size))
            .ok_or_else(|| {
                OtaError::InvalidManifest("CrAU metadata_with_sig_size overflow".to_owned())
            })
    }
}

/// Validates a slotless Android partition name (<= 35 ASCII alnum/_/- chars, no _a/_b).
pub fn is_valid_part_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 35
        && !name.ends_with("_a")
        && !name.ends_with("_b")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Decodes a base64 SHA-256 value from payload_properties.txt.
pub fn decode_b64_sha256(encoded: &str) -> OtaResult<[u8; 32]> {
    let raw = BASE64_STANDARD
        .decode(encoded.trim().as_bytes())
        .map_err(|err| OtaError::InvalidArg(format!("invalid base64 digest: {err}")))?;
    raw.try_into().map_err(|bytes: Vec<u8>| {
        OtaError::InvalidArg(format!("decoded SHA-256 length {} != 32", bytes.len()))
    })
}

/// Parses and validates the 24-byte big-endian CrAU v2 header against payload_size.
pub fn parse_crau_header(hdr: &[u8], payload_size: u64) -> OtaResult<CrauHeader> {
    if hdr.len() < CRAU_HEADER_BYTES {
        return Err(OtaError::InvalidManifest(format!(
            "CrAU header truncated ({} < {CRAU_HEADER_BYTES} bytes)",
            hdr.len()
        )));
    }
    if &hdr[..4] != CRAU_MAGIC {
        return Err(OtaError::InvalidManifest(
            "payload.bin does not begin with CrAU magic".to_owned(),
        ));
    }

    let version = read_be64(hdr, 4);
    let manifest_size = read_be64(hdr, 12);
    let metadata_signature_size = read_be32(hdr, 20);

    if version != CRAU_SUPPORTED_VERSION {
        return Err(OtaError::InvalidManifest(format!(
            "unsupported CrAU version {version} (expected {CRAU_SUPPORTED_VERSION})"
        )));
    }
    if manifest_size == 0 || manifest_size > CRAU_MAX_MANIFEST_BYTES {
        return Err(OtaError::InvalidManifest(format!(
            "invalid CrAU manifest size {manifest_size}"
        )));
    }
    if u64::from(metadata_signature_size) > CRAU_MAX_META_SIG_BYTES {
        return Err(OtaError::InvalidManifest(format!(
            "invalid CrAU metadata signature size {metadata_signature_size}"
        )));
    }

    let crau = CrauHeader {
        version,
        manifest_size,
        metadata_signature_size,
    };
    let meta_with_sig = crau.metadata_with_sig_size()?;
    if meta_with_sig > payload_size {
        return Err(OtaError::InvalidManifest(format!(
            "CrAU metadata+signature ({meta_with_sig} B) exceeds payload.bin ({payload_size} B)"
        )));
    }
    Ok(crau)
}
