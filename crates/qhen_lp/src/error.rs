//! Error types for Android liblp super metadata parsing and extent I/O.

use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum LpError {
    #[error("liblp I/O error (errno {0})")]
    Io(i32),
    #[error("invalid liblp geometry or metadata table")]
    InvalidMetadata,
    #[error("liblp SHA-256 checksum mismatch")]
    ChecksumMismatch,
    #[error("serialized liblp metadata exceeds slot capacity")]
    OutOfSpace,
    #[error("dynamic partition not found in liblp metadata")]
    NotFound,
    #[error("liblp sector/offset arithmetic overflow")]
    Overflow,
}

impl LpError {
    pub fn errno(self) -> i32 {
        match self {
            Self::Io(err) => err,
            Self::InvalidMetadata => libc::EINVAL,
            Self::ChecksumMismatch => libc::EBADMSG,
            Self::OutOfSpace => libc::ENOSPC,
            Self::NotFound => libc::ENOENT,
            Self::Overflow => libc::EOVERFLOW,
        }
    }
}

impl From<i32> for LpError {
    fn from(err: i32) -> Self {
        Self::Io(err)
    }
}

pub type LpResult<T> = Result<T, LpError>;
