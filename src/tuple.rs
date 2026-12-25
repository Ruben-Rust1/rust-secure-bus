//! Signed message structure.
//!
//! A [`Tuple`] carries a source, a topic, a payload, a timestamp, a public
//! key, and a signature. Sign with [`Tuple::sign`], verify with
//! [`Tuple::verify`].

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::BusError;

/// A signed message on the bus.
///
/// Every tuple carries its sender, topic, payload, timestamp, public key,
/// and signature. Use [`Tuple::sign`] to attach a signature, and
/// [`Tuple::verify`] to verify it before processing.
///
/// # Examples
///
/// ```
/// use rust_secure_bus::Tuple;
///
/// let t = Tuple::new("forge", "proposal", b"hello");
/// assert!(t.signature.is_empty());
/// ```
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Tuple {
    /// Logical source of the message (e.g. `"forge"`, `"inquisitor"`).
    pub source: String,
    /// Logical topic of the message (e.g. `"proposal"`, `"verdict"`).
    pub topic: String,
    /// Raw payload bytes.
    pub payload: Vec<u8>,
    /// Creation timestamp (UTC).
    pub timestamp: DateTime<Utc>,
    /// Public key of the signer (Ed25519, 32 bytes). All zeros if unsigned.
    pub public_key: [u8; 32],
    /// Signature over the canonical bytes. Empty if unsigned.
    pub signature: Vec<u8>,
}

impl Tuple {
    /// Creates a new unsigned tuple.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_secure_bus::Tuple;
    ///
    /// let t = Tuple::new("forge", "proposal", b"hello");
    /// assert_eq!(t.source, "forge");
    /// assert_eq!(t.topic, "proposal");
    /// assert!(t.signature.is_empty());
    /// ```
    pub fn new(source: &str, topic: &str, payload: &[u8]) -> Self {
        Self {
            source: source.to_string(),
            topic: topic.to_string(),
            payload: payload.to_vec(),
            timestamp: Utc::now(),
            public_key: [0u8; 32],
            signature: Vec::new(),
        }
    }

    /// Canonical bytes to sign: length-prefixed fields.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        let fields: [&[u8]; 3] = [
            self.source.as_bytes(),
            self.topic.as_bytes(),
            self.payload.as_slice(),
        ];
        for field in fields {
            buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
            buf.extend_from_slice(field);
        }
        buf.extend_from_slice(&self.timestamp.timestamp_nanos_opt().unwrap_or(0).to_be_bytes());
        buf
    }

    /// Signs the tuple with the given key.
    ///
    /// This sets [`Tuple::public_key`] and [`Tuple::signature`]. Calling
    /// `sign` a second time overwrites the previous signature.
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use rust_secure_bus::Tuple;
    ///
    /// let key = SigningKey::generate(&mut rand::rngs::OsRng);
    /// let mut t = Tuple::new("forge", "proposal", b"hello");
    /// t.sign(&key);
    /// assert!(!t.signature.is_empty());
    /// ```
    pub fn sign(&mut self, key: &SigningKey) {
        self.public_key = key.verifying_key().to_bytes();
        self.signature = key.sign(&self.canonical_bytes()).to_bytes().to_vec();
    }

    /// Verifies the signature.
    ///
    /// Returns `Ok(())` if and only if:
    /// - the signature is exactly 64 bytes,
    /// - the public key is a valid Ed25519 point,
    /// - the signature is valid over the canonical bytes.
    ///
    /// # Errors
    ///
    /// - [`BusError::InvalidSignature`] if the signature is missing,
    ///   malformed, or does not match the payload.
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use rust_secure_bus::Tuple;
    ///
    /// let key = SigningKey::generate(&mut rand::rngs::OsRng);
    /// let mut t = Tuple::new("forge", "proposal", b"hello");
    /// t.sign(&key);
    /// assert!(t.verify().is_ok());
    /// ```
    pub fn verify(&self) -> Result<(), BusError> {
        if self.signature.len() != 64 {
            return Err(BusError::InvalidSignature);
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&self.signature);
        let signature = Signature::from_bytes(&sig);
        let vk = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| BusError::InvalidSignature)?;
        vk.verify(&self.canonical_bytes(), &signature)
            .map_err(|_| BusError::InvalidSignature)
    }
}
