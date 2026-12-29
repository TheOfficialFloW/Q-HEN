//! Shared Android A/B OTA constants, CrAU v2 parsing, update_metadata protobufs, and streaming playback.

pub mod crau;
pub mod error;
pub mod package;
pub mod proto;

pub use crau::*;
pub use error::{OtaError, OtaResult};
pub use package::{OtaInstallOp, OtaPackage, OtaPartitionManifest};
