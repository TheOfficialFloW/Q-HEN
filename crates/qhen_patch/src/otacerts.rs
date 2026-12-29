//! Helpers for inspecting, normalizing, and merging Android otacerts.zip archives.

use std::collections::BTreeSet;
use std::io::{Cursor, Read, Write};

use qhen_avb::{ct_eq, sha256_mem};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::error::{PatchError, PatchResult};

pub const RECOVERY_OTACERTS_CPIO_PATH: &str = "system/etc/security/otacerts.zip";
pub const TESTKEY_OTACERT_ZIP_NAME: &str = "testkey.x509.pem";

struct ParsedOtacert {
    name: String,
    raw: Vec<u8>,
    sha256: [u8; 32],
}

fn read_zip_cert_entries(zip_bytes: &[u8]) -> PatchResult<Vec<ParsedOtacert>> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes))
        .map_err(|err| PatchError::InvalidArg(format!("failed opening otacerts.zip: {err}")))?;
    let mut out = Vec::new();
    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).map_err(|err| {
            PatchError::InvalidArg(format!("failed reading otacerts.zip member #{idx}: {err}"))
        })?;
        if entry.is_dir() {
            continue;
        }
        let name = entry
            .name()
            .map_err(|err| PatchError::InvalidArg(format!("invalid otacerts.zip name: {err}")))?
            .into_owned();
        let mut raw = Vec::new();
        entry.read_to_end(&mut raw).map_err(|err| {
            PatchError::InvalidArg(format!("failed reading '{name}' in otacerts.zip: {err}"))
        })?;
        let sha256 = sha256_mem(&normalize_cert_pem(&raw)?);
        out.push(ParsedOtacert { name, raw, sha256 });
    }
    Ok(out)
}

/// Normalizes line endings and validates PEM header/footer markers for an X.509 certificate.
pub fn normalize_cert_pem(raw: &[u8]) -> PatchResult<Vec<u8>> {
    let text = std::str::from_utf8(raw).map_err(|err| {
        PatchError::InvalidArg(format!("certificate is not valid UTF-8 PEM: {err}"))
    })?;
    let normalized = text.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    if !trimmed.contains("-----BEGIN CERTIFICATE-----")
        || !trimmed.contains("-----END CERTIFICATE-----")
    {
        return Err(PatchError::InvalidArg(
            "certificate is missing PEM BEGIN/END CERTIFICATE markers".to_owned(),
        ));
    }
    let mut out = trimmed.as_bytes().to_vec();
    out.push(b'\n');
    Ok(out)
}

pub fn zip_contains_cert_sha256(
    zip_bytes: &[u8],
    target_cert_sha256: &[u8; 32],
) -> PatchResult<bool> {
    Ok(read_zip_cert_entries(zip_bytes)?
        .iter()
        .any(|ent| ct_eq(&ent.sha256, target_cert_sha256)))
}

fn aosp_zip_file_options() -> PatchResult<SimpleFileOptions> {
    // Match AOSP's fixed 2008-01-01 ZIP epoch so rebuilt otacerts.zip archives are deterministic.
    let epoch = DateTime::from_date_and_time(2008, 1, 1, 0, 0, 0)
        .map_err(|err| PatchError::InvalidArg(format!("invalid ZIP timestamp: {err}")))?;
    Ok(SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o100644)
        .last_modified_time(epoch))
}

/// Rebuilds otacerts.zip with custom_cert_pem so recovery and update_engine accept OTA packages
/// signed with that certificate. When keep_existing is true, unique existing certificates are
/// retained (renaming a colliding filename to stock_<name>) so stock OTAs stay verifiable too.
///
/// Deduplication uses a BTreeSet rather than HashSet for deterministic, getrandom-free behavior.
pub fn merge_otacerts_zip(
    existing_zip: Option<&[u8]>,
    custom_cert_pem: &[u8],
    custom_cert_name: &str,
    keep_existing: bool,
) -> PatchResult<(Vec<u8>, bool)> {
    let norm_custom = normalize_cert_pem(custom_cert_pem)?;
    let custom_sha = sha256_mem(&norm_custom);

    if custom_cert_name.is_empty() || custom_cert_name.contains('/') {
        return Err(PatchError::InvalidArg(format!(
            "invalid otacerts member name '{custom_cert_name}'"
        )));
    }

    let mut seen_hashes = BTreeSet::new();
    let mut staged: Vec<(String, Vec<u8>)> = Vec::new();
    let mut already_present = false;

    if let Some(raw_zip) = existing_zip {
        for ent in read_zip_cert_entries(raw_zip)? {
            let is_custom = ct_eq(&ent.sha256, &custom_sha);
            already_present |= is_custom;
            if keep_existing && seen_hashes.insert(ent.sha256) {
                let stored_name = if ent.name == custom_cert_name && !is_custom {
                    format!("stock_{custom_cert_name}")
                } else {
                    ent.name
                };
                staged.push((stored_name, ent.raw));
            }
        }
    }

    if seen_hashes.insert(custom_sha) {
        staged.push((custom_cert_name.to_owned(), norm_custom));
    }

    let mut out_cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut out_cursor);
        let opts = aosp_zip_file_options()?;
        for (name, data) in &staged {
            writer.start_file(name, opts).map_err(|err| {
                PatchError::InvalidArg(format!("failed starting otacerts.zip entry {name}: {err}"))
            })?;
            writer
                .write_all(data)
                .map_err(|err| PatchError::Io(err.raw_os_error().unwrap_or(libc::EIO)))?;
        }
        writer.finish().map_err(|err| {
            PatchError::InvalidArg(format!("failed finalizing otacerts.zip: {err}"))
        })?;
    }

    let out_bytes = out_cursor.into_inner();
    if !zip_contains_cert_sha256(&out_bytes, &custom_sha)? {
        return Err(PatchError::BadMessage(
            "merged otacerts.zip failed certificate readback check".to_owned(),
        ));
    }
    Ok((out_bytes, already_present))
}
