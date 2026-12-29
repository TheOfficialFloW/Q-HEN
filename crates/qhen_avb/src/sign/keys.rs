//! RSA key loading, AvbRSAPublicKeyHeader encoding, and signature verification.

use std::sync::OnceLock;

use der::pem::LineEnding;
use der::{Decode as _, Encode as _};
use qhen_sys::{read_be32, read_be64, sha256_pair};
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{BoxedUint, Pkcs1v15Sign, PrivateKey, PublicKey};
use sha2::Sha256;
use x509_cert::Certificate;

use crate::error::{AvbError, AvbResult};
use crate::header::parse_avb_sections;
use crate::testkeys::{TESTKEY_PK8_DER, TESTKEY_RSA4096_AVB_PUBKEY, TESTKEY_RSA4096_PK8_DER};
use crate::{AVB_HEADER_SIZE, ct_eq};

const RSA_PUB_EXP: u64 = 65537;

static RSA4096_KEY: OnceLock<AvbResult<AvbSigningKey>> = OnceLock::new();
static OTA_KEY: OnceLock<AvbResult<AvbSigningKey>> = OnceLock::new();

fn uint_from_be_exact(bytes: &[u8]) -> AvbResult<BoxedUint> {
    let bits = u32::try_from(bytes.len() * 8).map_err(|_| AvbError::InvalidArg)?;
    BoxedUint::from_be_slice(bytes, bits).map_err(|_| AvbError::InvalidArg)
}

fn build_pubkey(avb_pubkey: &[u8], mod_bytes: usize) -> AvbResult<PublicKey> {
    let modulus = uint_from_be_exact(&avb_pubkey[8..8 + mod_bytes])?;
    PublicKey::new(modulus, BoxedUint::from(RSA_PUB_EXP)).map_err(|_| AvbError::InvalidArg)
}

/// Normalize a PEM X.509 certificate into canonical single-block PEM bytes.
pub fn normalize_x509_cert_pem_strict(raw: &[u8]) -> AvbResult<Vec<u8>> {
    let begin = raw
        .windows(b"-----BEGIN ".len())
        .position(|window| window == b"-----BEGIN ")
        .ok_or(AvbError::InvalidArg)?;
    let (_label, der_bytes) =
        der::pem::decode_vec(&raw[begin..]).map_err(|_| AvbError::InvalidArg)?;
    let cert = Certificate::from_der(&der_bytes).map_err(|_| AvbError::InvalidArg)?;
    let canonical_der = cert.to_der().map_err(|_| AvbError::InvalidArg)?;
    der::pem::encode_string("CERTIFICATE", LineEnding::LF, &canonical_der)
        .map(String::into_bytes)
        .map_err(|_| AvbError::InvalidArg)
}

/// Encode an RSA public key into AvbRSAPublicKeyHeader format:
/// [key_num_bits: u32 BE][n0inv: u32 BE][n: mod_bytes BE][rr: mod_bytes BE].
pub fn encode_avb_pubkey_from_rsa(pubkey: &PublicKey) -> AvbResult<Vec<u8>> {
    let mod_bytes = pubkey.size();
    let key_num_bits = match mod_bytes {
        256 => 2048_u32,
        512 => 4096_u32,
        1024 => 8192_u32,
        _ => return Err(AvbError::InvalidArg),
    };
    let n_be = pubkey.n().to_be_bytes();
    if n_be.len() != mod_bytes {
        return Err(AvbError::InvalidArg);
    }

    let n0_le = u32::from_le_bytes([
        n_be[mod_bytes - 1],
        n_be[mod_bytes - 2],
        n_be[mod_bytes - 3],
        n_be[mod_bytes - 4],
    ]);
    let mut inv = n0_le;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2_u32.wrapping_sub(n0_le.wrapping_mul(inv)));
    }
    let n0inv = 0_u32.wrapping_sub(inv);

    // Compute R^2 mod n = 2^(2 * key_num_bits) mod n (public modulus, so variable-time is safe).
    let shift = key_num_bits * 2;
    let r_squared = BoxedUint::one_with_precision(shift + 1)
        .shl_vartime(shift)
        .ok_or(AvbError::InvalidArg)?;
    let rr_be = r_squared.rem_vartime(pubkey.n()).to_be_bytes();
    if rr_be.len() != mod_bytes {
        return Err(AvbError::InvalidArg);
    }

    let mut out = Vec::with_capacity(8 + mod_bytes * 2);
    out.extend_from_slice(&key_num_bits.to_be_bytes());
    out.extend_from_slice(&n0inv.to_be_bytes());
    out.extend_from_slice(&n_be);
    out.extend_from_slice(&rr_be);
    Ok(out)
}

pub fn avb_algorithm_for_pubkey(pubkey: &PublicKey) -> AvbResult<(&'static str, u32, usize)> {
    match pubkey.size() {
        256 => Ok(("SHA256_RSA2048", 1, 256)),
        512 => Ok(("SHA256_RSA4096", 2, 512)),
        1024 => Ok(("SHA256_RSA8192", 3, 1024)),
        _ => Err(AvbError::InvalidArg),
    }
}

#[derive(Clone)]
pub struct AvbSigningKey {
    pub priv_key: PrivateKey,
    pub pubkey_blob: Vec<u8>,
    pub algorithm_name: &'static str,
    pub algorithm_type: u32,
    pub signature_size: usize,
}

impl AvbSigningKey {
    pub fn from_private_key(priv_key: PrivateKey) -> AvbResult<Self> {
        let pub_key = priv_key.to_public_key();
        let pubkey_blob = encode_avb_pubkey_from_rsa(&pub_key)?;
        let (algorithm_name, algorithm_type, signature_size) = avb_algorithm_for_pubkey(&pub_key)?;
        Ok(Self {
            priv_key,
            pubkey_blob,
            algorithm_name,
            algorithm_type,
            signature_size,
        })
    }

    fn from_pkcs8_der(der: &[u8]) -> AvbResult<Self> {
        let priv_key = PrivateKey::from_pkcs8_der(der).map_err(|_| AvbError::InvalidArg)?;
        Self::from_private_key(priv_key)
    }

    pub fn aosp_testkey_rsa4096() -> AvbResult<Self> {
        RSA4096_KEY
            .get_or_init(|| Self::from_pkcs8_der(TESTKEY_RSA4096_PK8_DER))
            .clone()
    }

    /// Load the embedded AOSP OTA/APK testkey (RSA-2048, public exponent 3).
    ///
    /// Use this only for OTA/APK signing; AVB verification requires public exponent 65537.
    pub fn aosp_ota_testkey() -> AvbResult<Self> {
        OTA_KEY
            .get_or_init(|| Self::from_pkcs8_der(&TESTKEY_PK8_DER))
            .clone()
    }
}

/// Verify an AVB0 vbmeta blob's SHA-256 + RSA PKCS#1 v1.5 signature against expected_pubkey.
pub fn verify_vbmeta_blob_with_avbpubkey(blob: &[u8], expected_pubkey: &[u8]) -> AvbResult<()> {
    let (expected_alg, mod_bytes) = match expected_pubkey.len() {
        520 => (1_u32, 256_usize),
        1032 => (2_u32, 512_usize),
        2056 => (3_u32, 1024_usize),
        _ => return Err(AvbError::InvalidArg),
    };
    if read_be32(expected_pubkey, 0) as usize != mod_bytes * 8 {
        return Err(AvbError::InvalidArg);
    }
    let sections = parse_avb_sections(blob)?;
    if sections.alg_type != expected_alg {
        return Err(AvbError::InvalidArg);
    }

    let pk_off = usize::try_from(read_be64(blob, 64)).map_err(|_| AvbError::InvalidArg)?;
    let pk_sz = usize::try_from(read_be64(blob, 72)).map_err(|_| AvbError::InvalidArg)?;
    let pk_end = pk_off.checked_add(pk_sz).ok_or(AvbError::InvalidArg)?;
    if pk_sz != expected_pubkey.len()
        || pk_end > sections.aux.len()
        || !ct_eq(&sections.aux[pk_off..pk_end], expected_pubkey)
    {
        return Err(AvbError::KeyRejected);
    }

    let hash_off = usize::try_from(read_be64(blob, 32)).map_err(|_| AvbError::InvalidArg)?;
    let hash_sz = usize::try_from(read_be64(blob, 40)).map_err(|_| AvbError::InvalidArg)?;
    let hash_end = hash_off.checked_add(hash_sz).ok_or(AvbError::InvalidArg)?;
    let sig_off = usize::try_from(read_be64(blob, 48)).map_err(|_| AvbError::InvalidArg)?;
    let sig_sz = usize::try_from(read_be64(blob, 56)).map_err(|_| AvbError::InvalidArg)?;
    let sig_end = sig_off.checked_add(sig_sz).ok_or(AvbError::InvalidArg)?;
    let non_overlapping = hash_end <= sig_off || sig_end <= hash_off;
    if hash_sz != 32
        || sig_sz != mod_bytes
        || hash_end > sections.auth.len()
        || sig_end > sections.auth.len()
        || !non_overlapping
    {
        return Err(AvbError::InvalidArg);
    }

    let digest = sha256_pair(&blob[..AVB_HEADER_SIZE], sections.aux);
    if !ct_eq(&digest, &sections.auth[hash_off..hash_end]) {
        return Err(AvbError::CorruptData);
    }

    let key = build_pubkey(expected_pubkey, mod_bytes)?;
    key.verify(
        Pkcs1v15Sign::new::<Sha256>(),
        &digest,
        &sections.auth[sig_off..sig_end],
    )
    .map_err(|_| AvbError::CorruptData)
}

pub fn avb_is_top_vbmeta_testkey_signed(vb_buf: &[u8]) -> bool {
    verify_vbmeta_blob_with_avbpubkey(vb_buf, &TESTKEY_RSA4096_AVB_PUBKEY).is_ok()
}
