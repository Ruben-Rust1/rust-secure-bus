//! rust-secure-bus — Signed message passing with a Blake3 audit chain.
//!
//! # Primitives
//!
//! This crate exposes two primitives:
//!
//! - [`Tuple`]: a signed message (source, topic, payload, timestamp, signature).
//! - [`AuditChain`]: an append-only Blake3 hash chain.
//!
//! # Design
//!
//! Every input is verified before use. Every state change is journaled.
//! Unsigned tuples are rejected. Tampered payloads are rejected.
//!
//! # Examples
//!
//! ```
//! use ed25519_dalek::SigningKey;
//! use rust_secure_bus::Tuple;
//!
//! let key = SigningKey::generate(&mut rand::rngs::OsRng);
//! let mut t = Tuple::new("forge", "proposal", b"hello");
//! t.sign(&key);
//! assert!(t.verify().is_ok());
//! ```

#![warn(missing_docs)]
#![warn(rustdoc::broken_intra_doc_links)]

pub mod audit;
pub mod error;
pub mod tuple;

pub use audit::AuditChain;
pub use error::BusError;
pub use tuple::Tuple;
