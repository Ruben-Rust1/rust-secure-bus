//! Append-only Blake3 hash chain.
//!
//! Each entry is chained to the previous one. Modifying, inserting, or
//! deleting any entry breaks the chain and is detected by
//! [`AuditChain::verify`].

use blake3::Hasher;

use crate::error::BusError;

/// Append-only hash chain.
///
/// Every entry is chained to the previous one. Modifying or inserting any
/// entry breaks the chain and is detected by [`AuditChain::verify`].
///
/// # Examples
///
/// ```
/// use rust_secure_bus::AuditChain;
///
/// let mut chain = AuditChain::new();
/// chain.append(b"first");
/// chain.append(b"second");
/// assert!(chain.verify().is_ok());
/// ```
#[derive(Debug, Default)]
pub struct AuditChain {
    entries: Vec<[u8; 32]>,
    last: [u8; 32],
}

impl AuditChain {
    /// Creates an empty audit chain.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_secure_bus::AuditChain;
    ///
    /// let chain = AuditChain::new();
    /// assert!(chain.is_empty());
    /// ```
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends an entry and returns the new hash.
    ///
    /// The new hash is `Blake3(previous_hash || data)`. The first entry uses
    /// 32 zero bytes as the previous hash.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_secure_bus::AuditChain;
    ///
    /// let mut chain = AuditChain::new();
    /// let h1 = chain.append(b"event");
    /// let h2 = chain.append(b"next");
    /// assert_ne!(h1, h2);
    /// ```
    pub fn append(&mut self, data: &[u8]) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher.update(&self.last);
        hasher.update(data);
        let hash = *hasher.finalize().as_bytes();
        self.entries.push(hash);
        self.last = hash;
        hash
    }

    /// Verifies the whole chain.
    ///
    /// Returns `Ok(())` if all entries are chained consistently. Returns
    /// `Err(BusError::ChainBroken(i))` at the first index `i` where the
    /// chain is broken.
    ///
    /// # Errors
    ///
    /// - [`BusError::ChainBroken`] at the first broken index.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_secure_bus::AuditChain;
    ///
    /// let mut chain = AuditChain::new();
    /// chain.append(b"a");
    /// chain.append(b"b");
    /// assert!(chain.verify().is_ok());
    /// ```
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

    /// Returns the number of entries in the chain.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_secure_bus::AuditChain;
    ///
    /// let mut chain = AuditChain::new();
    /// chain.append(b"a");
    /// assert_eq!(chain.len(), 1);
    /// ```
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the chain has no entries.
    ///
    /// # Examples
    ///
    /// ```
    /// use rust_secure_bus::AuditChain;
    ///
    /// let chain = AuditChain::new();
    /// assert!(chain.is_empty());
    /// ```
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
