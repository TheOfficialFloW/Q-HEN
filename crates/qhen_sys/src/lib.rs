//! Shared Linux/Android OS, block I/O, property, and misc helpers.

#[cfg(feature = "crc")]
pub mod crc;
pub mod device;
pub mod endian;
pub mod io;
pub mod misc_dm;
pub mod prop;
pub mod rpmb;
#[cfg(feature = "sha")]
pub mod sha;
pub mod sig;
pub mod size;
pub mod slot;
pub mod wakelock;

#[cfg(feature = "crc")]
pub use crc::crc32_ieee;
pub use device::*;
pub use endian::*;
pub use io::*;
pub use misc_dm::*;
pub use prop::*;
pub use rpmb::*;
#[cfg(feature = "sha")]
pub use sha::*;
pub use sig::*;
pub use size::*;
pub use slot::BootSlot;
pub use wakelock::*;
