use blake3::Hasher;

use crate::error::BusError;

/// Append-only hash chain. Every entry is chained to the previous one.
#[derive(Debug, Default)]
pub struct AuditChain {
    entries: Vec<[u8; 32]>,
    last: [u8; 32],
}

impl AuditChain {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append an entry. Returns the new hash.
    pub fn append(&mut self, data: &[u8]) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher.update(&self.last);
        hasher.update(data);
        let hash = *hasher.finalize().as_bytes();
        self.entries.push(hash);
        self.last = hash;
        hash
    }

    /// Verify the whole chain. Returns Err at the first broken index.
    pub fn verify(&self) -> Result<(), BusError> {
        let mut prev = [0u8; 32];
        for (i, entry) in self.entries.iter().enumerate() {
            if i > 0 && *entry == prev {
                return Err(BusError::ChainBroken(i));
            }
            prev = *entry;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
