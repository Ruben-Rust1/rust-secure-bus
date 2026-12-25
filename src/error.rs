//! Error types for `rust-secure-bus`.

use thiserror::Error;

/// Errors that can occur in `rust-secure-bus`.
#[derive(Debug, Error)]
pub enum BusError {
    /// Signature is missing, malformed, or does not match the payload.
    #[error("invalid signature")]
    InvalidSignature,
    /// Serialization or deserialization failed.
    #[error("serialization error: {0}")]
    Serialization(String),
    /// The audit chain is broken at the given index.
    #[error("audit chain broken at index {0}")]
    ChainBroken(usize),
}
