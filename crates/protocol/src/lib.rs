//! Shared protocol types and verification for musecutor.
//!
//! This crate will own the capability-token claims, dual-signature JWS
//! signing and verification, verifier policy, proof-of-possession payloads,
//! and purpose validation shared by the server, sub-executors, and client.
//! It intentionally contains no behaviour yet; each piece lands with its
//! own issue and tests.
