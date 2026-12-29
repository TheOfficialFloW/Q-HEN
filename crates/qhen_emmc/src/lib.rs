//! eMMC whole-disk discovery and optional Linux MMC RPMB ioctl access.

pub mod discover;
pub use discover::*;

#[cfg(feature = "rpmb")]
pub mod rpmb;
#[cfg(feature = "rpmb")]
pub use rpmb::*;
