# rust-secure-bus

A minimal Rust library for **signed message passing** with a **Blake3 audit chain**.

## What it does

- `Tuple` — a message with source, topic, payload, timestamp, and Ed25519 signature.
- `AuditChain` — an append-only Blake3 hash chain for tamper-evident logging.

Every tuple is verified before use. Every audit entry is chained to the previous one.

## Why it exists

Most message buses trust the network. This one trusts nothing:

- unsigned tuples are rejected;
- tampered payloads are rejected;
- the audit chain detects any insertion, deletion, or modification.

## Usage

```rust
use ed25519_dalek::SigningKey;
use rust_secure_bus::Tuple;

let key = SigningKey::generate(&mut rand::rngs::OsRng);
let mut t = Tuple::new("forge", "proposal", b"hello");
t.sign(&key);
assert!(t.verify().is_ok());


```

## Tests

```bash
cargo test
```

## License

MIT
