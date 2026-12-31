//! Whole-file SignApk ZIP signing (META-INF/com/android/otacert + PKCS#7 EOCD comment footer).

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::db::{rfc5911, rfc5912};
use der::asn1::{OctetString, SetOfVec};
use der::{Any, Decode as _, Encode as _};
use qhen_avb::normalize_x509_cert_pem_strict;
use rsa::Pkcs1v15Sign;
use rsa::PrivateKey;
use sha1::{Digest, Sha1};
use sha2::Sha256;
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

const ZIP_EOCD_MAGIC: &[u8; 4] = b"PK\x05\x06";
const ZIP_EOCD_BASE_LEN: usize = 22;
const OTACERT_ENTRY_NAME: &str = "META-INF/com/android/otacert";
const SIGNAPK_COMMENT_PREFIX: &[u8] = b"signed by SignApk\0";
const STREAM_BUF_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum CmsDigestAlg {
    Sha1,
    Sha256,
}

/// Strips PEM boundary lines and whitespace and base64-decodes the DER body.
pub(crate) fn decode_pem_der(pem_text: &str) -> Result<Vec<u8>> {
    let b64: String = pem_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    Ok(base64::engine::general_purpose::STANDARD.decode(&b64)?)
}

fn parse_certificate_from_pem(cert_pem: &[u8]) -> Result<(Vec<u8>, Certificate, CmsDigestAlg)> {
    let norm_pem =
        normalize_x509_cert_pem_strict(cert_pem).context("invalid X.509 OTA certificate PEM")?;
    let pem_text =
        std::str::from_utf8(&norm_pem).context("normalized certificate PEM is not UTF-8")?;
    let cert_der =
        decode_pem_der(pem_text).context("failed decoding X.509 certificate base64 body")?;
    let cert = Certificate::from_der(&cert_der).context("failed parsing X.509 certificate DER")?;

    let sig_oid = &cert.signature_algorithm().oid;
    let alg = if *sig_oid == rfc5912::SHA_1_WITH_RSA_ENCRYPTION {
        CmsDigestAlg::Sha1
    } else if *sig_oid == rfc5912::SHA_256_WITH_RSA_ENCRYPTION {
        CmsDigestAlg::Sha256
    } else {
        bail!("unsupported OTA certificate signature algorithm OID {sig_oid}");
    };
    Ok((norm_pem, cert, alg))
}

/// Writes the normalized X.509 certificate as META-INF/com/android/otacert using a fixed
/// timestamp and Deflated compression.
pub(crate) fn write_otacert_entry<W: Write + Seek>(
    writer: &mut ZipWriter<W>,
    cert_pem: &[u8],
) -> Result<()> {
    let norm_cert_pem =
        normalize_x509_cert_pem_strict(cert_pem).context("invalid X.509 OTA certificate PEM")?;
    let fixed_time =
        DateTime::from_date_and_time(2008, 1, 1, 0, 0, 0).context("invalid ZIP timestamp")?;
    let otacert_opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o100644)
        .last_modified_time(fixed_time);
    writer.start_file(OTACERT_ENTRY_NAME, otacert_opts)?;
    writer.write_all(&norm_cert_pem)?;
    Ok(())
}

fn hash_file_prefix<Hasher: Digest>(path: &Path, byte_count: u64) -> Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut remaining = byte_count;
    let mut buf = vec![0_u8; STREAM_BUF_BYTES];
    let mut hasher = Hasher::new();
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let read = file.read(&mut buf[..want])?;
        if read == 0 {
            bail!("unexpected EOF while hashing unsigned ZIP prefix");
        }
        hasher.update(&buf[..read]);
        remaining -= read as u64;
    }
    Ok(hasher.finalize().to_vec())
}

fn encode_cms_signature_from_digest(
    cert: Certificate,
    priv_key: &PrivateKey,
    alg: CmsDigestAlg,
    digest: &[u8],
) -> Result<Vec<u8>> {
    let (sig_bytes, digest_oid) = match alg {
        CmsDigestAlg::Sha1 => (
            priv_key
                .sign(Pkcs1v15Sign::new::<Sha1>(), digest)
                .context("RSA PKCS#1 v1.5 SHA-1 CMS signing failed")?,
            rfc5912::ID_SHA_1,
        ),
        CmsDigestAlg::Sha256 => (
            priv_key
                .sign(Pkcs1v15Sign::new::<Sha256>(), digest)
                .context("RSA PKCS#1 v1.5 SHA-256 CMS signing failed")?,
            rfc5912::ID_SHA_256,
        ),
    };

    let null_any = Any::null();
    let digest_alg = AlgorithmIdentifierOwned {
        oid: digest_oid,
        parameters: Some(null_any.clone()),
    };
    let sig_alg = AlgorithmIdentifierOwned {
        oid: rfc5912::RSA_ENCRYPTION,
        parameters: Some(null_any),
    };

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate().issuer().clone(),
        serial_number: cert.tbs_certificate().serial_number().clone(),
    });
    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: digest_alg.clone(),
        signed_attrs: None,
        signature_algorithm: sig_alg,
        signature: OctetString::new(sig_bytes).context("CMS signature octet encoding failed")?,
        unsigned_attrs: None,
    };

    let mut digest_algs = SetOfVec::new();
    digest_algs.insert(digest_alg).context("CMS digest_algs")?;
    let mut certs = SetOfVec::new();
    certs
        .insert(CertificateChoices::Certificate(cert))
        .context("CMS certificates")?;
    let mut signers = SetOfVec::new();
    signers.insert(signer_info).context("CMS signer_infos")?;

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: digest_algs,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: rfc5911::ID_DATA,
            econtent: None,
        },
        certificates: Some(CertificateSet(certs)),
        crls: None,
        signer_infos: SignerInfos(signers),
    };
    let content_info = ContentInfo {
        content_type: rfc5911::ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).context("failed encoding CMS SignedData")?,
    };
    content_info
        .to_der()
        .context("failed encoding CMS ContentInfo DER")
}

/// Builds a detached PKCS#7/CMS SignedData block over raw `data` using `cert_der` and `priv_key`.
pub(crate) fn build_cms_detached_signature(
    data: &[u8],
    cert_der: &[u8],
    priv_key: &PrivateKey,
    alg: CmsDigestAlg,
) -> Result<Vec<u8>> {
    let cert = Certificate::from_der(cert_der).context("failed parsing X.509 certificate DER")?;
    let digest = match alg {
        CmsDigestAlg::Sha1 => Sha1::digest(data).to_vec(),
        CmsDigestAlg::Sha256 => Sha256::digest(data).to_vec(),
    };
    encode_cms_signature_from_digest(cert, priv_key, alg, &digest)
}

/// Signs an unsigned ZIP archive in place with an Android SignApk whole-file PKCS#7 EOCD comment
/// footer. The archive must already contain META-INF/com/android/otacert matching cert_pem and
/// have a zero-length EOCD comment.
pub fn sign_ota_zip_in_place(
    zip_path: &Path,
    cert_pem: &[u8],
    priv_key: &PrivateKey,
) -> Result<()> {
    let (norm_cert_pem, cert, alg) = parse_certificate_from_pem(cert_pem)?;
    {
        let file = File::open(zip_path)
            .with_context(|| format!("failed opening {}", zip_path.display()))?;
        let mut archive = ZipArchive::new(BufReader::new(file))
            .with_context(|| format!("invalid unsigned ZIP {}", zip_path.display()))?;
        let mut entry = archive
            .by_name(OTACERT_ENTRY_NAME)
            .with_context(|| format!("unsigned ZIP missing {OTACERT_ENTRY_NAME}"))?;
        let mut embedded = Vec::new();
        entry.read_to_end(&mut embedded)?;
        if embedded != norm_cert_pem {
            bail!("embedded {OTACERT_ENTRY_NAME} does not match signing certificate");
        }
    }
    append_signapk_footer(zip_path, cert, alg, priv_key)
}

fn append_signapk_footer(
    final_zip: &Path,
    cert: Certificate,
    alg: CmsDigestAlg,
    priv_key: &PrivateKey,
) -> Result<()> {
    let mut out_file = File::options()
        .read(true)
        .write(true)
        .open(final_zip)
        .with_context(|| format!("failed opening {}", final_zip.display()))?;
    let total_len = out_file.metadata()?.len();
    if total_len < ZIP_EOCD_BASE_LEN as u64 {
        bail!("unsigned ZIP too small for EOCD ({total_len} B)");
    }

    let eocd_off = total_len - (ZIP_EOCD_BASE_LEN as u64);
    out_file.seek(SeekFrom::Start(eocd_off))?;
    let mut eocd = [0_u8; ZIP_EOCD_BASE_LEN];
    out_file.read_exact(&mut eocd)?;
    if &eocd[..4] != ZIP_EOCD_MAGIC {
        bail!("staged ZIP missing base EOCD magic at {eocd_off}");
    }
    let existing_comment_len = u16::from_le_bytes([eocd[20], eocd[21]]);
    if existing_comment_len != 0 {
        bail!("expected zero-length initial EOCD comment, got {existing_comment_len}");
    }

    let signed_prefix_len = total_len - 2;
    drop(out_file);
    let digest = match alg {
        CmsDigestAlg::Sha1 => hash_file_prefix::<Sha1>(final_zip, signed_prefix_len)?,
        CmsDigestAlg::Sha256 => hash_file_prefix::<Sha256>(final_zip, signed_prefix_len)?,
    };
    let cms_der = encode_cms_signature_from_digest(cert, priv_key, alg, &digest)?;

    let sig_start = u16::try_from(cms_der.len() + 6)
        .context("whole-file SignApk CMS signature exceeds 64 KiB comment limit")?;
    let comment_len = u16::try_from(SIGNAPK_COMMENT_PREFIX.len() + cms_der.len() + 6)
        .context("whole-file SignApk ZIP comment exceeds 64 KiB limit")?;

    let mut out_file = File::options().read(true).write(true).open(final_zip)?;
    out_file.seek(SeekFrom::Start(signed_prefix_len))?;
    out_file.write_all(&comment_len.to_le_bytes())?;
    out_file.write_all(SIGNAPK_COMMENT_PREFIX)?;
    out_file.write_all(&cms_der)?;
    out_file.write_all(&sig_start.to_le_bytes())?;
    out_file.write_all(&[0xFF, 0xFF])?;
    out_file.write_all(&comment_len.to_le_bytes())?;
    out_file.flush()?;
    Ok(())
}
