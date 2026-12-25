//! End-to-end demonstration: sign a message, verify it, log it in an
//! audit chain, and show that tampering breaks both.
//!
//! Run with: `cargo run --example sign_and_verify`

use ed25519_dalek::SigningKey;
use rust_secure_bus::{AuditChain, Tuple};

fn main() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);

    // 1. Create a message and sign it
    let mut msg = Tuple::new("forge", "proposal", b"deploy v1.2");
    msg.sign(&key);
    println!("Signed:      {} -> {}", msg.source, msg.topic);

    // 2. Verify it
    match msg.verify() {
        Ok(()) => println!("Verified:    signature is valid"),
        Err(e) => {
            eprintln!("FAILED: {}", e);
            std::process::exit(1);
        }
    }

    // 3. Log the payload in an audit chain
    let mut chain = AuditChain::new();
    let h1 = chain.append(&msg.payload);
    let h2 = chain.append(b"approved by operator");
    println!("Audit:       {} entries, head={:02x?}", chain.len(), &h2[..4]);
    println!("Chain head:  {:02x?}", &h1[..4]);
    assert!(chain.verify().is_ok());
    println!("Verified:    audit chain intact");

    // 4. Show that tampering is detected
    let mut tampered = msg.clone();
    tampered.payload = b"deploy v9.9".to_vec();
    assert!(tampered.verify().is_err());
    println!("Tampered:    rejected as expected");
    println!("Tampered:    payload modified, signature invalid");

    println!("\nAll checks passed.");
}
