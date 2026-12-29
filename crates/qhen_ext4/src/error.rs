//! Error types for ext4 filesystem parsing, mutation, and staged patching.

use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Ext4Error {
    #[error("ext4 I/O error (errno {0})")]
    Io(i32),
    #[error("invalid ext4 parameter or corrupt metadata")]
    InvalidArg,
    #[error("ext4 path or entry not found")]
    NotFound,
    #[error("expected ext4 directory")]
    NotDir,
    #[error("expected ext4 non-directory")]
    IsDir,
    #[error("ext4 directory is not empty")]
    NotEmpty,
    #[error("ext4 inode busy")]
    Busy,
    #[error("no space left on ext4 filesystem")]
    NoSpace,
    #[error("file size or extent depth exceeds ext4 limits")]
    TooBig,
    #[error("unsupported ext4 feature or inode flags")]
    Unsupported,
    #[error("ext4 filesystem opened read-only")]
    ReadOnly,
    #[error("ext4 arithmetic overflow")]
    Overflow,
    #[error("invalid UTF-8 in ext4 string")]
    BadUtf8,
}

impl Ext4Error {
    pub fn errno(self) -> i32 {
        match self {
            Self::Io(err) => err,
            Self::InvalidArg => libc::EINVAL,
            Self::NotFound => libc::ENOENT,
            Self::NotDir => libc::ENOTDIR,
            Self::IsDir => libc::EISDIR,
            Self::NotEmpty => libc::ENOTEMPTY,
            Self::Busy => libc::EBUSY,
            Self::NoSpace => libc::ENOSPC,
            Self::TooBig => libc::EFBIG,
            Self::Unsupported => libc::EOPNOTSUPP,
            Self::ReadOnly => libc::EROFS,
            Self::Overflow => libc::EOVERFLOW,
            Self::BadUtf8 => libc::EILSEQ,
        }
    }
}

impl From<i32> for Ext4Error {
    fn from(err: i32) -> Self {
        match err {
            libc::ENOENT => Self::NotFound,
            libc::ENOTDIR => Self::NotDir,
            libc::EISDIR => Self::IsDir,
            libc::ENOTEMPTY => Self::NotEmpty,
            libc::EBUSY => Self::Busy,
            libc::ENOSPC => Self::NoSpace,
            libc::EFBIG => Self::TooBig,
            libc::EOPNOTSUPP => Self::Unsupported,
            libc::EROFS => Self::ReadOnly,
            libc::EOVERFLOW => Self::Overflow,
            libc::EILSEQ => Self::BadUtf8,
            libc::EINVAL => Self::InvalidArg,
            other => Self::Io(other),
        }
    }
}

pub type Ext4Result<T> = Result<T, Ext4Error>;
