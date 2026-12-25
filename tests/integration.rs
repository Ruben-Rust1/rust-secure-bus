use chrono::Duration;
use ed25519_dalek::SigningKey;
use rust_secure_bus::{AuditChain, BusError, Tuple};

#[test]
fn signed_tuple_verifies() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key);
    assert!(t.verify().is_ok());
}

#[test]
fn unsigned_tuple_is_rejected() {
    let t = Tuple::new("forge", "proposal", b"hello");
    assert!(matches!(t.verify(), Err(BusError::InvalidSignature)));
}

#[test]
fn tampered_payload_is_rejected() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key);
    t.payload = b"tampered".to_vec();
    assert!(matches!(t.verify(), Err(BusError::InvalidSignature)));
}

#[test]
fn audit_chain_appends_and_verifies() {
    let mut chain = AuditChain::new();
    chain.append(b"event 1");
    chain.append(b"event 2");
    assert_eq!(chain.len(), 2);
    assert!(chain.verify().is_ok());
}

#[test]
fn signature_from_wrong_key_is_rejected() {
    let key_a = SigningKey::generate(&mut rand::rngs::OsRng);
    let key_b = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key_a);
    // Replace the public key with a different one. The signature was
    // produced by key_a, so verification with key_b must fail.
    t.public_key = key_b.verifying_key().to_bytes();
    assert!(matches!(t.verify(), Err(BusError::InvalidSignature)));
}

#[test]
fn payload_length_variation_is_signed() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);

    // Empty payload
    let mut t = Tuple::new("forge", "proposal", b"");
    t.sign(&key);
    assert!(t.verify().is_ok());

    // Large payload (10 KB)
    let large = vec![0xABu8; 10_000];
    let mut t = Tuple::new("forge", "proposal", &large);
    t.sign(&key);
    assert!(t.verify().is_ok());

    // All 256 byte values
    let binary: Vec<u8> = (0..=255).collect();
    let mut t = Tuple::new("forge", "proposal", &binary);
    t.sign(&key);
    assert!(t.verify().is_ok());
}

#[test]
fn timestamp_changes_invalidate_signature() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key);
    assert!(t.verify().is_ok());
    t.timestamp = t.timestamp + Duration::seconds(1);
    assert!(matches!(t.verify(), Err(BusError::InvalidSignature)));
}

#[test]
fn source_or_topic_changes_invalidate_signature() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);

    // Modify source
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key);
    t.source = "evil".to_string();
    assert!(matches!(t.verify(), Err(BusError::InvalidSignature)));

    // Modify topic
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key);
    t.topic = "other".to_string();
    assert!(matches!(t.verify(), Err(BusError::InvalidSignature)));
}

#[test]
fn audit_chain_empty_is_valid() {
    let chain = AuditChain::new();
    assert!(chain.is_empty());
    assert_eq!(chain.len(), 0);
    assert!(chain.verify().is_ok());
}

#[test]
fn audit_chain_hashes_are_deterministic() {
    let mut chain1 = AuditChain::new();
    let mut chain2 = AuditChain::new();

    // Same data + same initial state -> same hash
    let h1 = chain1.append(b"first");
    let h2 = chain2.append(b"first");
    assert_eq!(h1, h2, "same input must produce same hash");

    // Continue in lockstep
    let h3 = chain1.append(b"second");
    let h4 = chain2.append(b"second");
    assert_eq!(h3, h4);
}
