//! Embedded AOSP testkey_rsa4096, OTA X.509 certificate, and Sony stock key SHA-256 fingerprints.

pub mod stock_keys {
    include!(concat!(env!("OUT_DIR"), "/stock_keys.rs"));
}
pub use stock_keys::*;

pub const AOSP_TESTKEY_RSA4096_SHA256: &str =
    "7728e30f50bfa5cea165f473175a08803f6a8346642b5aa10913e9d9e6defef6";
pub const AOSP_TESTKEY_X509_SHA256: &str =
    "a4384ba815b9499a5ce349b4e33c1755278873fe2eac150a068823f526e6dbde";

pub const TESTKEY_X509_PEM: &str = include_str!("../data/testkey.x509.pem");

pub const TESTKEY_RSA4096_AVB_PUBKEY: [u8; 1032] =
    *include_bytes!("../data/testkey_rsa4096.avbpubkey");

#[cfg(feature = "sign")]
pub(crate) const TESTKEY_RSA4096_PK8_DER: &[u8] = include_bytes!("../data/testkey_rsa4096.pk8");
#[cfg(feature = "sign")]
pub const TESTKEY_PK8_DER: [u8; 1217] = *include_bytes!("../data/testkey.pk8");

pub fn describe_avb_pubkey(sha_hex: &str) -> &'static str {
    if sha_hex.is_empty() {
        return "unknown key";
    }
    const AOSP_KNOWN: &[(&str, &str)] = &[(AOSP_TESTKEY_RSA4096_SHA256, "AOSP testkey_rsa4096")];
    KNOWN_STOCK_VBMETA_PUBKEYS
        .iter()
        .chain(AOSP_KNOWN.iter())
        .find_map(|&(fp, label)| sha_hex.eq_ignore_ascii_case(fp).then_some(label))
        .unwrap_or("custom/unknown key")
}
