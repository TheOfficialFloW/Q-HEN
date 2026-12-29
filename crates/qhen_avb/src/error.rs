//! Error types for AVB 1.x parsing, verification, signing, and RPMB state checks.

use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AvbError {
    #[error("AVB I/O error (errno {0})")]
    Io(i32),
    #[error("invalid AVB argument or parameter")]
    InvalidArg,
    #[error("corrupt AVB header, descriptor, or signature")]
    CorruptData,
    #[error("AVB public key mismatch or rejected")]
    KeyRejected,
    #[error("requested AVB descriptor not found")]
    NotFound,
    #[error("AVB metadata exceeds partition capacity")]
    OutOfSpace,
    #[error("AVB offset arithmetic overflow")]
    Overflow,
}

impl AvbError {
    pub fn errno(self) -> i32 {
        match self {
            Self::Io(err) => err,
            Self::InvalidArg => libc::EINVAL,
            Self::CorruptData => libc::EBADMSG,
            Self::KeyRejected => libc::EKEYREJECTED,
            Self::NotFound => libc::ENOENT,
            Self::OutOfSpace => libc::ENOSPC,
            Self::Overflow => libc::EOVERFLOW,
        }
    }
}

impl From<i32> for AvbError {
    fn from(err: i32) -> Self {
        Self::Io(err)
    }
}

pub type AvbResult<T> = Result<T, AvbError>;
