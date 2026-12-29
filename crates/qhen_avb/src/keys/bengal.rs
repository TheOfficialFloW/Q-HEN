//! Sony stock AVB and OTA key SHA-256 fingerprints for bengal.

pub const BENGAL_STOCK_VBMETA_PUBKEY_SHA256: &str =
    "3dd93505a504ef36227c547cb3d09dc9f8db5b64172cd6d4b073fb9cbcdcf09e";
pub const BENGAL_OTA_RELEASEKEY_X509_SHA256: &str =
    "ed8df2ef4d64ba49d17403ad82e776d31d7ce1efbefc39d6164ed6a421c9919f";

pub(super) const VBMETA_PUBKEY_ENTRY: (&str, &str) = (
    BENGAL_STOCK_VBMETA_PUBKEY_SHA256,
    "Sony stock release-keys AVB RSA-4096 (bengal)",
);

pub(super) const OTA_RELEASEKEY_ENTRY: (&str, &str) =
    (BENGAL_OTA_RELEASEKEY_X509_SHA256, "Sony bengal releasekey");
