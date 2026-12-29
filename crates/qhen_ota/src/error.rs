//! Typed errors for Android OTA .zip, CrAU v2 payload, and AVB header inspection.

use qhen_avb::AvbError;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum OtaError {
    #[error("{0}")]
    InvalidArg(String),
    #[error("{0}")]
    InvalidManifest(String),
    #[error("{0}")]
    Integrity(String),
    #[error("{0}")]
    Decompression(String),
    #[error("{0}")]
    Zip(String),
    #[error("invalid AVB metadata in partition '{part}': {source}")]
    Avb { part: String, source: AvbError },
    #[error("{0}")]
    Io(String),
}

pub type OtaResult<T> = Result<T, OtaError>;
