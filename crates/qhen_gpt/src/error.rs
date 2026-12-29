//! Error types for dual-GPT parsing, verification, and atomic updates.

use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum GptError {
    /// Underlying OS/block I/O failure with raw errno.
    #[error("GPT I/O error (errno {0})")]
    Io(i32),
    /// Header signature, CRC, geometry, or verify-mode invariants failed.
    #[error("corrupt or inconsistent GPT header/entries")]
    CorruptTable,
    /// Caller supplied invalid partition indices, mismatched tables, or missing slots.
    #[error("invalid GPT slot layout or parameters")]
    InvalidLayout,
    /// Partition extents overlap or escape usable LBA bounds.
    #[error("GPT partition entries overlap or exceed usable LBAs")]
    OverlapOrOutOfBounds,
    /// Supplied prefix buffer does not cover the full primary entry array.
    #[error("prefix buffer too small for GPT entry array")]
    BufferTooSmall,
    /// Readback after commit did not match the expected partition entries.
    #[error("GPT post-commit readback mismatch")]
    VerifyMismatch,
}

impl GptError {
    pub fn errno(self) -> i32 {
        match self {
            Self::Io(err) => err,
            Self::CorruptTable | Self::OverlapOrOutOfBounds => libc::EBADMSG,
            Self::InvalidLayout => libc::EINVAL,
            Self::BufferTooSmall => libc::ENOBUFS,
            Self::VerifyMismatch => libc::EIO,
        }
    }
}

impl From<i32> for GptError {
    fn from(err: i32) -> Self {
        Self::Io(err)
    }
}

pub type GptResult<T> = Result<T, GptError>;
