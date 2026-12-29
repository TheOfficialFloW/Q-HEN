//! Shared, feature-gated integration test fixtures for workspace crates.

#[cfg(feature = "avb")]
pub mod avb;
#[cfg(feature = "bootimg")]
pub mod bootimg;
#[cfg(feature = "elf")]
pub mod elf;
#[cfg(feature = "ext4")]
pub mod ext4;
#[cfg(feature = "gpt")]
pub mod gpt;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "lp")]
pub mod lp;
#[cfg(feature = "ota")]
pub mod ota;
