use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::error::BusError;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Tuple {
    pub source: String,
    pub topic: String,
    pub payload: Vec<u8>,
    pub timestamp: DateTime<Utc>,
    pub public_key: [u8; 32],
    pub signature: Vec<u8>,
}

impl Tuple {
    /// Create an unsigned tuple.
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

    /// Sign the tuple with the given key.
    pub fn sign(&mut self, key: &SigningKey) {
        self.public_key = key.verifying_key().to_bytes();
        self.signature = key.sign(&self.canonical_bytes()).to_bytes().to_vec();
    }

    /// Verify the signature. Fails on missing, malformed, or invalid signatures.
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
