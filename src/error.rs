//! Error types for the SM9 crate.

use core::fmt;
use sec1::der;

/// Errors returned by SM9 operations.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A key is malformed, has an unexpected PEM label, or is not a valid group element.
    InvalidKey,
    /// A user identity is empty.
    InvalidUserId,
    /// A signature is malformed.
    InvalidSignature,
    /// A ciphertext is malformed (too short or not a valid curve point).
    InvalidCiphertext,
    /// Ciphertext integrity verification failed.
    DecryptionFailed,
    /// A requested output or secret length is invalid.
    InvalidLength,
    /// A key exchange operation was called before its prerequisite step.
    InvalidState,
    /// PEM, DER or file I/O error.
    Encoding(der::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("invalid SM9 key"),
            Self::InvalidUserId => f.write_str("invalid SM9 user identity"),
            Self::InvalidSignature => f.write_str("invalid SM9 signature"),
            Self::InvalidCiphertext => f.write_str("invalid SM9 ciphertext"),
            Self::DecryptionFailed => f.write_str("SM9 decryption failed"),
            Self::InvalidLength => f.write_str("invalid SM9 output length"),
            Self::InvalidState => f.write_str("SM9 key exchange called out of order"),
            Self::Encoding(e) => write!(f, "SM9 key encoding error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Encoding(e) => Some(e),
            _ => None,
        }
    }
}

impl From<der::Error> for Error {
    fn from(err: der::Error) -> Self {
        Self::Encoding(err)
    }
}
