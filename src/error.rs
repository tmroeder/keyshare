//! Error type for the whole crate.

use std::fmt;

/// Everything that can go wrong in keyshare.
#[derive(Debug)]
pub enum Error {
    /// The ciphertext was modified, or the shares don't belong to it.
    Authentication,
    /// The ciphertext is a pre-fix Go file (format version 0), which has no
    /// integrity protection; it can only be opened with the legacy option.
    LegacyFormat,
    /// Too few shares to recover the key.
    NotEnoughShares { have: usize, need: usize },
    /// The shares don't lie on one polynomial and too many are corrupted to
    /// say which.
    InconsistentShares,
    /// Too many lines of a printed file are missing or unreadable.
    Unrecoverable(String),
    /// Malformed input.
    Format(String),
    /// Invalid parameters.
    Invalid(String),
    /// I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Authentication => write!(
                f,
                "authentication failed: the ciphertext was modified or the shares belong to a different file"
            ),
            Error::LegacyFormat => write!(
                f,
                "this is a file from the original Go keyshare (format version 0), whose integrity \
                 can't be checked; decrypt it with --legacy and re-encrypt it"
            ),
            Error::NotEnoughShares { have, need } => {
                write!(f, "not enough shares: have {have}, need {need}")
            }
            Error::InconsistentShares => write!(
                f,
                "the shares are inconsistent and too many are corrupted to repair"
            ),
            Error::Unrecoverable(m) => write!(f, "{m}"),
            Error::Format(m) => write!(f, "{m}"),
            Error::Invalid(m) => write!(f, "{m}"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// Result alias.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn format_err<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Format(msg.into()))
}
