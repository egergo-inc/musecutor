//! Known-answer tests pinning the chosen ML-DSA-65 implementation.
//!
//! The fixture bytes were cross-checked against the independent `fips204`
//! 0.5.2 implementation: same seed, same deterministic signature, byte for
//! byte. Any `ml-dsa` version bump must keep these fixtures valid or
//! explain, with evidence, why they changed.

use ml_dsa::{Keypair, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};

const MESSAGE: &[u8] = b"musecutor ML-DSA-65 known-answer test";
const EXPECTED_PK: &[u8] = include_bytes!("fixtures/ml_dsa_65_pk.bin");
const EXPECTED_SIG: &[u8] = include_bytes!("fixtures/ml_dsa_65_sig.bin");

fn signing_key() -> SigningKey<MlDsa65> {
    let seed = Seed::from(core::array::from_fn(|i| u8::try_from(i).unwrap()));
    SigningKey::<MlDsa65>::from_seed(&seed)
}

#[test]
fn keygen_matches_known_answer() {
    let pk = signing_key().verifying_key().encode();
    assert_eq!(pk.len(), 1952);
    assert_eq!(pk.as_slice(), EXPECTED_PK);
}

#[test]
fn deterministic_sign_matches_known_answer() {
    let sig = signing_key()
        .expanded_key()
        .sign_deterministic(MESSAGE, b"")
        .unwrap()
        .encode();
    assert_eq!(sig.len(), 3309);
    assert_eq!(sig.as_slice(), EXPECTED_SIG);
}

#[test]
fn known_answer_signature_verifies_and_tampering_fails() {
    let pk = VerifyingKey::<MlDsa65>::decode(EXPECTED_PK.try_into().unwrap());
    let sig = Signature::<MlDsa65>::try_from(EXPECTED_SIG).unwrap();
    assert!(pk.verify_with_context(MESSAGE, b"", &sig));
    assert!(!pk.verify_with_context(b"tampered message", b"", &sig));
    assert!(!pk.verify_with_context(MESSAGE, b"other-context", &sig));
}
