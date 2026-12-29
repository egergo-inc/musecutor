//! Shared protocol types and verification for musecutor.
//!
//! This crate will own the capability-token claims, dual-signature JWS
//! signing and verification, verifier policy, proof-of-possession payloads,
//! and purpose validation shared by the server, executors, and client.
//! It intentionally contains no behaviour yet; each piece lands with its
//! own issue and tests. The ML-DSA implementation dependency is pinned
//! here and exercised by known-answer tests before any API wraps it.

/// The pinned ML-DSA implementation, re-exported so every component uses
/// exactly the version the protocol crate was tested against.
pub use ml_dsa;

pub mod allowlist;
pub mod binary_transfer;
pub mod channel;
pub mod chunking;
pub mod helper;
pub mod jws;
pub mod key_file;
pub mod noise_channel;
pub mod pop;
pub mod priority;
pub mod stream;
pub mod transfer;
pub mod types;
pub mod version;
