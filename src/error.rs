use thiserror::Error;

#[derive(Debug, Error)]
pub enum BusError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("audit chain broken at index {0}")]
    ChainBroken(usize),
}
