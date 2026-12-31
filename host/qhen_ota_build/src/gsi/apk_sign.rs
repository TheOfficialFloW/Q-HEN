//! In-memory APK signing identity, alignment, and v1/v2/v3 APK Signing Block signer.

use std::io::{Cursor, Read, Write};

use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use flate2::{Compression, write::DeflateEncoder};
use qhen_avb::{AvbSigningKey, TESTKEY_X509_PEM};
use rsa::pkcs8::EncodePublicKey;
use rsa::{Pkcs1v15Sign, PrivateKey};
use sha2::{Digest, Sha256};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

use crate::ota::zip_sign::{CmsDigestAlg, build_cms_detached_signature, decode_pem_der};

#[doc(hidden)]
pub const APK_SIG_BLOCK_V2_ID: u32 = 0x7109_871A;
#[doc(hidden)]
pub const APK_SIG_BLOCK_V3_ID: u32 = 0xF053_68C0;
const APK_VERITY_PADDING_ID: u32 = 0x4272_6577;
#[doc(hidden)]
pub const APK_SIG_ALG_RSA_PKCS1_SHA256: u32 = 0x0103;
#[doc(hidden)]
pub const APK_MIN_SDK_VERSION: u32 = 29;
#[doc(hidden)]
pub const APK_MAX_SDK_VERSION: u32 = i32::MAX as u32;
const APK_CHUNK_SIZE: usize = 1024 * 1024;
#[doc(hidden)]
pub const APK_SIG_MAGIC: &[u8; 16] = b"APK Sig Block 42";

#[derive(Clone)]
pub struct QHenSigner {
    pub priv_key: PrivateKey,
    pub cert_der: Vec<u8>,
}

impl QHenSigner {
    /// Loads the embedded AOSP RSA-2048 testkey and X.509 certificate used by Q-HEN.
    pub fn embedded_testkey() -> Result<Self> {
        let key = AvbSigningKey::aosp_ota_testkey()
            .context("Failed loading embedded AOSP testkey RSA-2048")?;
        let cert_der = decode_pem_der(TESTKEY_X509_PEM)
            .context("Failed decoding embedded AOSP testkey X.509 PEM")?;
        Ok(Self {
            priv_key: key.priv_key,
            cert_der,
        })
    }

    pub fn cert_hex(&self) -> String {
        hex::encode(&self.cert_der)
    }
}

struct ZipEntryData {
    name: String,
    data: Vec<u8>,
    method: CompressionMethod,
    last_modified: Option<zip::DateTime>,
    external_attr: Option<u32>,
}

fn is_jar_signature_entry(name: &str) -> bool {
    let Some(leaf) = name.strip_prefix("META-INF/") else {
        return false;
    };
    if leaf.is_empty() || leaf.contains('/') {
        return false;
    }
    let upper = leaf.to_ascii_uppercase();
    upper == "MANIFEST.MF"
        || upper.starts_with("SIG-")
        || upper.ends_with(".SF")
        || upper.ends_with(".RSA")
        || upper.ends_with(".DSA")
        || upper.ends_with(".EC")
}

fn read_zip_entries<F>(zip_bytes: &[u8], mut transform: F) -> Result<Vec<ZipEntryData>>
where
    F: FnMut(&str, Vec<u8>, CompressionMethod) -> Result<Vec<u8>>,
{
    let mut archive =
        ZipArchive::new(Cursor::new(zip_bytes)).context("Failed opening APK ZIP archive")?;
    let mut entries = Vec::with_capacity(archive.len());
    for idx in 0..archive.len() {
        let mut file = archive.by_index(idx)?;
        let name = file.name()?.into_owned();
        if is_jar_signature_entry(&name) {
            continue;
        }
        let method = match file.compression() {
            CompressionMethod::Stored => CompressionMethod::Stored,
            _ => CompressionMethod::Deflated,
        };
        let last_modified = file.last_modified();
        let external_attr = file.unix_mode().map(|mode| mode << 16);
        let mut data = Vec::with_capacity(file.size() as usize);
        file.read_to_end(&mut data)?;
        let data = transform(&name, data, method)?;
        entries.push(ZipEntryData {
            name,
            data,
            method,
            last_modified,
            external_attr,
        });
    }
    Ok(entries)
}

fn wrap_manifest_line(line: &str) -> String {
    if line.len() <= 70 {
        return format!("{line}\r\n");
    }
    let mut out = String::new();
    let mut first = true;
    let mut start = 0usize;
    while start < line.len() {
        let max_bytes = if first { 70 } else { 69 };
        let mut end = (start + max_bytes).min(line.len());
        while end > start && !line.is_char_boundary(end) {
            end -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&line[start..end]);
        out.push_str("\r\n");
        first = false;
        start = end;
    }
    out
}

fn should_store_uncompressed(data: &[u8], requested: CompressionMethod) -> bool {
    if requested == CompressionMethod::Stored {
        return true;
    }
    if data.len() < 256 {
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        if encoder.write_all(data).is_ok()
            && let Ok(deflated) = encoder.finish()
        {
            return deflated.len() >= data.len();
        }
    }
    false
}

fn build_aligned_v1_zip(
    entries: &[ZipEntryData],
    manifest_bytes: &[u8],
    cert_sf_bytes: &[u8],
    cert_rsa_bytes: &[u8],
) -> Result<(Vec<u8>, u32, u32)> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));

    let mut write_entry = |name: &str,
                           data: &[u8],
                           requested_method: CompressionMethod,
                           last_modified: Option<zip::DateTime>,
                           external_attr: Option<u32>|
     -> Result<()> {
        let method = if should_store_uncompressed(data, requested_method) {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        };
        let mut opts = SimpleFileOptions::default().compression_method(method);
        if method == CompressionMethod::Stored {
            let align = if name.ends_with(".so") { 4096 } else { 4 };
            opts = opts.with_android_alignment(align);
        }
        if let Some(mod_time) = last_modified {
            opts = opts.last_modified_time(mod_time);
        }
        if let Some(attr) = external_attr {
            opts = opts.external_attributes(attr);
        }
        writer.start_file(name, opts)?;
        writer.write_all(data)?;
        Ok(())
    };

    for entry in entries {
        write_entry(
            &entry.name,
            &entry.data,
            entry.method,
            entry.last_modified,
            entry.external_attr,
        )?;
    }
    for (name, bytes) in [
        ("META-INF/MANIFEST.MF", manifest_bytes),
        ("META-INF/CERT.SF", cert_sf_bytes),
        ("META-INF/CERT.RSA", cert_rsa_bytes),
    ] {
        write_entry(name, bytes, CompressionMethod::Deflated, None, None)?;
    }

    let archive = writer.finish_into_readable()?;
    let cd_offset = u32::try_from(archive.central_directory_start())?;
    let v1_zip = archive.into_inner().into_inner();
    let eocd_start = v1_zip
        .len()
        .checked_sub(22)
        .context("Generated ZIP missing EOCD record")?;
    let cd_size = u32::try_from(eocd_start - (cd_offset as usize))?;
    Ok((v1_zip, cd_offset, cd_size))
}

fn len_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

#[doc(hidden)]
pub fn compute_apk_chunked_sha256(sections: &[&[u8]]) -> [u8; 32] {
    let mut chunk_digests = Vec::new();
    let mut total_chunks = 0_u32;
    for section in sections {
        let mut offset = 0usize;
        while offset < section.len() {
            let end = (offset + APK_CHUNK_SIZE).min(section.len());
            let chunk = &section[offset..end];
            let mut hasher = Sha256::new();
            hasher.update([0xA5_u8]);
            hasher.update((chunk.len() as u32).to_le_bytes());
            hasher.update(chunk);
            chunk_digests.extend_from_slice(&hasher.finalize());
            total_chunks += 1;
            offset = end;
        }
    }
    let mut root_hasher = Sha256::new();
    root_hasher.update([0x5A_u8]);
    root_hasher.update(total_chunks.to_le_bytes());
    root_hasher.update(&chunk_digests);
    root_hasher.finalize().into()
}

fn build_v2_v3_signer_block(
    digest: &[u8; 32],
    cert_der: &[u8],
    priv_key: &PrivateKey,
    sdk_range: Option<(u32, u32)>,
) -> Result<Vec<u8>> {
    let mut digest_body = Vec::new();
    digest_body.extend_from_slice(&APK_SIG_ALG_RSA_PKCS1_SHA256.to_le_bytes());
    digest_body.extend_from_slice(&len_prefixed(digest));
    let digest_entry = len_prefixed(&digest_body);
    let certs_block = len_prefixed(&len_prefixed(cert_der));

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&len_prefixed(&digest_entry));
    signed_data.extend_from_slice(&certs_block);
    if let Some((min_sdk, max_sdk)) = sdk_range {
        signed_data.extend_from_slice(&min_sdk.to_le_bytes());
        signed_data.extend_from_slice(&max_sdk.to_le_bytes());
    }
    signed_data.extend_from_slice(&0_u32.to_le_bytes());

    let msg_hash = Sha256::digest(&signed_data);
    let sig = priv_key.sign(Pkcs1v15Sign::new::<Sha256>(), &msg_hash)?;
    let mut sig_body = Vec::new();
    sig_body.extend_from_slice(&APK_SIG_ALG_RSA_PKCS1_SHA256.to_le_bytes());
    sig_body.extend_from_slice(&len_prefixed(&sig));
    let sig_entry = len_prefixed(&sig_body);
    let spki = priv_key.to_public_key().to_public_key_der()?;

    let mut signer = Vec::new();
    signer.extend_from_slice(&len_prefixed(&signed_data));
    if let Some((min_sdk, max_sdk)) = sdk_range {
        signer.extend_from_slice(&min_sdk.to_le_bytes());
        signer.extend_from_slice(&max_sdk.to_le_bytes());
    }
    signer.extend_from_slice(&len_prefixed(&sig_entry));
    signer.extend_from_slice(&len_prefixed(spki.as_bytes()));
    Ok(len_prefixed(&len_prefixed(&signer)))
}

fn build_apk_signing_block(pairs: &[(u32, &[u8])]) -> Vec<u8> {
    let mut pairs_buf = Vec::new();
    for &(pair_id, val) in pairs {
        let entry_len = (4 + val.len()) as u64;
        pairs_buf.extend_from_slice(&entry_len.to_le_bytes());
        pairs_buf.extend_from_slice(&pair_id.to_le_bytes());
        pairs_buf.extend_from_slice(val);
    }
    let unpadded_total = 8 + pairs_buf.len() + 8 + 16;
    let rem = unpadded_total % 4096;
    if rem != 0 {
        let mut need = 4096 - rem;
        if need < 12 {
            need += 4096;
        }
        let pair_len = (need - 8) as u64;
        let pad_bytes = need - 12;
        pairs_buf.extend_from_slice(&pair_len.to_le_bytes());
        pairs_buf.extend_from_slice(&APK_VERITY_PADDING_ID.to_le_bytes());
        pairs_buf.resize(pairs_buf.len() + pad_bytes, 0);
    }

    let size_of_block = (pairs_buf.len() + 8 + 16) as u64;
    let mut block = Vec::with_capacity(8 + size_of_block as usize);
    block.extend_from_slice(&size_of_block.to_le_bytes());
    block.extend_from_slice(&pairs_buf);
    block.extend_from_slice(&size_of_block.to_le_bytes());
    block.extend_from_slice(APK_SIG_MAGIC);
    block
}

pub fn align_and_sign_apk_bytes(unsigned_apk: &[u8], signer: &QHenSigner) -> Result<Vec<u8>> {
    transform_and_sign_apk_bytes(unsigned_apk, signer, |_name, data, _method| Ok(data))
}

/// Filters/transforms APK entries in a single pass, aligns stored files (4096B for `.so`, 4B otherwise),
/// and attaches JAR v1 + APK v2 + APK v3 signatures.
pub fn transform_and_sign_apk_bytes<F>(
    unsigned_apk: &[u8],
    signer: &QHenSigner,
    transform: F,
) -> Result<Vec<u8>>
where
    F: FnMut(&str, Vec<u8>, CompressionMethod) -> Result<Vec<u8>>,
{
    let priv_key = &signer.priv_key;
    let cert_der = &signer.cert_der;
    let entries = read_zip_entries(unsigned_apk, transform)?;

    let mut manifest = String::from("Manifest-Version: 1.0\r\nCreated-By: 1.0 (Q-HEN)\r\n\r\n");
    let mut sf_sections = Vec::with_capacity(entries.len());
    for entry in &entries {
        let digest_b64 = BASE64.encode(Sha256::digest(&entry.data));
        let mut section = String::new();
        section.push_str(&wrap_manifest_line(&format!("Name: {}", entry.name)));
        section.push_str(&wrap_manifest_line(&format!("SHA-256-Digest: {digest_b64}")));
        section.push_str("\r\n");
        manifest.push_str(&section);

        let sec_hash_b64 = BASE64.encode(Sha256::digest(section.as_bytes()));
        let mut sf_sec = String::new();
        sf_sec.push_str(&wrap_manifest_line(&format!("Name: {}", entry.name)));
        sf_sec.push_str(&wrap_manifest_line(&format!("SHA-256-Digest: {sec_hash_b64}")));
        sf_sec.push_str("\r\n");
        sf_sections.push(sf_sec);
    }

    let manifest_bytes = manifest.as_bytes();
    let main_end = manifest
        .find("\r\n\r\n")
        .map(|pos| pos + 4)
        .unwrap_or(manifest_bytes.len());
    let manifest_digest_b64 = BASE64.encode(Sha256::digest(manifest_bytes));
    let main_attrs_b64 = BASE64.encode(Sha256::digest(&manifest_bytes[..main_end]));

    let mut sf_text = String::from("Signature-Version: 1.0\r\nCreated-By: 1.0 (Q-HEN)\r\n");
    sf_text.push_str(&wrap_manifest_line(&format!(
        "SHA-256-Digest-Manifest: {manifest_digest_b64}"
    )));
    sf_text.push_str(&wrap_manifest_line(&format!(
        "SHA-256-Digest-Manifest-Main-Attributes: {main_attrs_b64}"
    )));
    sf_text.push_str("X-Android-APK-Signed: 2, 3\r\n\r\n");
    for sf_sec in &sf_sections {
        sf_text.push_str(sf_sec);
    }

    let cert_rsa =
        build_cms_detached_signature(sf_text.as_bytes(), cert_der, priv_key, CmsDigestAlg::Sha256)?;
    let (v1_zip, cd_offset, cd_size) =
        build_aligned_v1_zip(&entries, manifest_bytes, sf_text.as_bytes(), &cert_rsa)?;

    let cd_start = cd_offset as usize;
    let cd_end = cd_start + cd_size as usize;
    let content_sec = &v1_zip[..cd_start];
    let cd_sec = &v1_zip[cd_start..cd_end];
    let eocd_sec = &v1_zip[cd_end..];

    let content_digest = compute_apk_chunked_sha256(&[content_sec, cd_sec, eocd_sec]);
    let v2_val = build_v2_v3_signer_block(&content_digest, cert_der, priv_key, None)?;
    let v3_val = build_v2_v3_signer_block(
        &content_digest,
        cert_der,
        priv_key,
        Some((APK_MIN_SDK_VERSION, APK_MAX_SDK_VERSION)),
    )?;
    let sig_block = build_apk_signing_block(&[
        (APK_SIG_BLOCK_V2_ID, &v2_val),
        (APK_SIG_BLOCK_V3_ID, &v3_val),
    ]);

    let new_cd_offset = u32::try_from(cd_start + sig_block.len())?;
    let mut final_eocd = eocd_sec.to_vec();
    final_eocd[16..20].copy_from_slice(&new_cd_offset.to_le_bytes());

    let mut final_apk = Vec::with_capacity(v1_zip.len() + sig_block.len());
    final_apk.extend_from_slice(content_sec);
    final_apk.extend_from_slice(&sig_block);
    final_apk.extend_from_slice(cd_sec);
    final_apk.extend_from_slice(&final_eocd);
    Ok(final_apk)
}
