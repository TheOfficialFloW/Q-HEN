//! Target image patchers for PlayStation Portal recovery and otacerts.zip.

pub mod elf64;
pub mod error;
#[cfg(feature = "otacerts")]
pub mod otacerts;
mod props_rc;
#[cfg(feature = "otacerts")]
mod recovery_patch;
mod recovery_unlock;

pub use error::{PatchError, PatchResult};
#[cfg(feature = "otacerts")]
pub use otacerts::*;
pub use props_rc::{apply_prop_overrides, verify_prop_overrides};
#[cfg(feature = "otacerts")]
pub use recovery_patch::*;
pub use recovery_unlock::*;
