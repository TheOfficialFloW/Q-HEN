//! Typed errors for recovery and otacerts patching operations.

use qhen_avb::AvbError;
use qhen_bootimg::BootImgError;
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PatchError {
    #[error("AVB error ({0:?}, errno {errno})", errno = .0.errno())]
    Avb(#[from] AvbError),
    #[error("{0}")]
    BootImg(#[from] BootImgError),
    #[error("I/O error (errno {0})")]
    Io(i32),
    #[error("{0}")]
    InvalidArg(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadMessage(String),
    #[error("{0}")]
    OutOfSpace(String),
}

pub type PatchResult<T> = Result<T, PatchError>;

impl PatchError {
    /// Returns a POSIX errno corresponding to this patching failure.
    pub fn errno(&self) -> i32 {
        match self {
            Self::Avb(err) => err.errno(),
            Self::BootImg(err) => err.errno(),
            Self::Io(errno) => *errno,
            Self::InvalidArg(_) => libc::EINVAL,
            Self::NotFound(_) => libc::ENOENT,
            Self::BadMessage(_) => libc::EBADMSG,
            Self::OutOfSpace(_) => libc::ENOSPC,
        }
    }
}

impl From<i32> for PatchError {
    fn from(errno: i32) -> Self {
        Self::Io(errno)
    }
}
