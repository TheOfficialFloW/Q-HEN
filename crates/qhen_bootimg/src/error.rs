//! Error types for Boot Header v4, CPIO newc, and LZ4 legacy ramdisk operations.

use qhen_avb::AvbError;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum BootImgError {
    #[error("{label}: {detail}")]
    InvalidBootHeader { label: String, detail: String },
    #[error("{0}")]
    InvalidCpio(String),
    #[error("{0}")]
    Lz4(String),
    #[error("{label}: AVB error: {source}")]
    Avb { label: String, source: AvbError },
    #[error("{label}: patched image ({needed} B) exceeds capacity ({capacity} B)")]
    TooLarge {
        label: String,
        needed: usize,
        capacity: usize,
    },
}

impl BootImgError {
    pub(crate) fn header(label: &str, detail: impl Into<String>) -> Self {
        Self::InvalidBootHeader {
            label: label.to_owned(),
            detail: detail.into(),
        }
    }

    pub fn errno(&self) -> i32 {
        match self {
            Self::InvalidBootHeader { .. } | Self::InvalidCpio(_) | Self::Lz4(_) => libc::EINVAL,
            Self::Avb { source, .. } => source.errno(),
            Self::TooLarge { .. } => libc::ENOSPC,
        }
    }
}

pub type BootImgResult<T> = Result<T, BootImgError>;
