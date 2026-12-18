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
