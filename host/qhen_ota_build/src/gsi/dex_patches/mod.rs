//! In-place ZIP/DEX patchers for Android 15 GSI framework and system APKs.
//!
//! All mutations preserve every uncompressed ZIP entry length and refresh DEX SHA-1/Adler-32
//! headers plus ZIP local/central-directory CRC-32 fields without shifting archive offsets.
//! Patching in place avoids external smali/aapt2 tooling, keeps stored DEX alignment and the
//! existing APK Signing Block intact on preinstalled system APKs, and leaves DEX identifier tables
//! unchanged so sibling ART .prof files remain valid after refreshing their CRC-32 entries.

#[doc(hidden)]
pub mod dex;
mod profile;
#[doc(hidden)]
pub mod services;
mod stored_zip;

pub use profile::refresh_art_profile_dex_checksums;
pub use services::{
    SURFACE_ROTATION_90, patch_launcher3_apk, patch_services_jar, patch_services_jar_for_qmaster,
    patch_settings_apk,
};
