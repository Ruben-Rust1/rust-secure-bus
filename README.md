# rust-secure-bus

[![Crates.io](https://img.shields.io/crates/v/rust-secure-bus?logo=rust)](https://crates.io/crates/rust-secure-bus)
[![Downloads](https://img.shields.io/crates/d/rust-secure-bus)](https://crates.io/crates/rust-secure-bus)
[![Docs.rs](https://img.shields.io/docsrs/rust-secure-bus)](https://docs.rs/rust-secure-bus)
[![License](https://img.shields.io/crates/l/rust-secure-bus)](LICENSE)

A minimal Rust library for **signed message passing** with a **Blake3 audit chain**.

[Documentation](https://docs.rs/rust-secure-bus) | [GitHub](https://github.com/Ruben-Rust1/rust-secure-bus)

## What it does

- `Tuple` - a message with source, topic, payload, timestamp, and Ed25519 signature.
- `AuditChain` - an append-only Blake3 hash chain for tamper-evident logging.

Every tuple is verified before use. Every audit entry is chained to the previous one.

## Why it exists

Most message buses trust the network. This one trusts nothing:

- unsigned tuples are rejected;
- tampered payloads are rejected;
- the audit chain detects any insertion, deletion, or modification.

## Installation

    cargo add rust-secure-bus

Or add to your `Cargo.toml`:

    [dependencies]
    rust-secure-bus = "0.1"

## Usage

    use ed25519_dalek::SigningKey;
    use rust_secure_bus::Tuple;

    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut t = Tuple::new("forge", "proposal", b"hello");
    t.sign(&key);
    assert!(t.verify().is_ok());

## Examples

An end-to-end example is in `examples/sign_and_verify.rs`:

    cargo run --example sign_and_verify

It demonstrates signing a message, verifying it, logging it in an audit chain, and detecting tampering.

## Tests

    cargo test

## Production Use

This crate is a **minimal reference implementation**. It shows the design
principles - signed messages, verified entrypoints, tamper-evident audit
chain - but it is not meant to be dropped into production as-is.

For a real deployment, three things change:

- **Key management** becomes the core problem (not the code).
- **Performance** constraints dictate the audit chain design.
- **Operational requirements** (logs, alerts, incident response) shape
  what gets verified and what gets dropped.

If you need this done properly, in your own environment, with your own
constraints - contact me. I do not sell the module; I sell the integration.

magestedeco92@gmail.com

## License

MIT
