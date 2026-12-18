//! rust-secure-bus — Signed message passing with a Blake3 audit chain.
//!
//! Two primitives:
//! - `Tuple`: a signed message (source, topic, payload, timestamp, signature).
//! - `AuditChain`: an append-only Blake3 hash chain.
//!
//! Both are intentionally minimal. This crate is a demonstration of
//! secure-systems design: every input is verified, every state change is
//! journaled.

pub mod audit;
pub mod error;
pub mod tuple;

pub use audit::AuditChain;
pub use error::BusError;
pub use tuple::Tuple;
