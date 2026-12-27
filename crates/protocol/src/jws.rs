//! Dual-signature JWS General JSON Serialization for capability tokens.
//!
//! Exactly two signatures are produced and required: `EdDSA` and
//! ML-DSA-65, both over the same payload. This deliberately overrides
//! RFC 7515's default "at least one signature validates" rule.

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{
    Signature as EdSignature, Signer, SigningKey as EdSigningKey, VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    Keypair, MlDsa65, Signature as MlSignature, SigningKey as MlSigningKey,
    VerifyingKey as MlVerifyingKey,
};
use serde::{Deserialize, Serialize};

use crate::types::{Claims, ClaimsError, Cnf, Scope};

const ALG_EDDSA: &str = "EdDSA";
const ALG_ML_DSA_65: &str = "ML-DSA-65";

/// Hybrid issuer signing key: both halves are required to mint a token.
pub struct IssuerSigningKey {
    /// Key identifier placed in both protected headers.
    pub kid: String,
    /// Ed25519 signing key.
    pub ed25519: EdSigningKey,
    /// ML-DSA-65 signing key.
    pub ml_dsa_65: MlSigningKey<MlDsa65>,
}

impl IssuerSigningKey {
    /// Derive the matching verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> IssuerVerifyingKey {
        IssuerVerifyingKey {
            kid: self.kid.clone(),
            ed25519: self.ed25519.verifying_key(),
            ml_dsa_65: self.ml_dsa_65.verifying_key(),
            previous: None,
        }
    }
}

/// Hybrid issuer verifying key: both halves are required to accept a token.
pub struct IssuerVerifyingKey {
    /// Expected key identifier in both protected headers.
    pub kid: String,
    /// Ed25519 verifying key.
    pub ed25519: EdVerifyingKey,
    /// ML-DSA-65 verifying key.
    pub ml_dsa_65: MlVerifyingKey<MlDsa65>,
    /// Previous issuer key trusted only during a planned
    /// rotation overlap; minting never uses it, and removing
    /// it (or never configuring it) is the hard cutover.
    /// Private (#697): [`IssuerVerifyingKey::with_previous`]
    /// is the only way to set it, so a chained previous key
    /// cannot be constructed through the public API.
    previous: Option<Box<IssuerVerifyingKey>>,
}

impl IssuerVerifyingKey {
    /// Build from raw public-key bytes (Ed25519 32 bytes,
    /// ML-DSA-65 1952 bytes); `None` on wrong lengths or an
    /// invalid Ed25519 point.
    #[must_use]
    pub fn from_public_bytes(
        kid: &str,
        ed25519_public_key: &[u8],
        ml_dsa_65_public_key: &[u8],
    ) -> Option<Self> {
        let ed_bytes: [u8; 32] = ed25519_public_key.try_into().ok()?;
        let ml_bytes: [u8; 1952] = ml_dsa_65_public_key.try_into().ok()?;
        let encoded_ml: ml_dsa::EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
        Some(Self {
            kid: kid.to_owned(),
            ed25519: EdVerifyingKey::from_bytes(&ed_bytes).ok()?,
            ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
            previous: None,
        })
    }

    /// Trust `previous` alongside this key for planned
    /// rotation overlap. `None` when the kids collide or
    /// `previous` itself carries a previous key: overlap is
    /// exactly two kids, never a chain.
    #[must_use]
    pub fn with_previous(mut self, previous: Self) -> Option<Self> {
        if previous.kid == self.kid || previous.previous.is_some() {
            return None;
        }
        self.previous = Some(Box::new(previous));
        Some(self)
    }

    fn key_for_kid(&self, kid: &str) -> Option<&Self> {
        if kid == self.kid {
            Some(self)
        } else {
            self.previous
                .as_deref()
                .filter(|previous| kid == previous.kid)
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    kid: String,
    typ: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureEntry {
    protected: String,
    signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GeneralJws {
    payload: String,
    signatures: Vec<SignatureEntry>,
}

/// Strict claims shape for verification: exactly the claims in
/// `.llms/protocol.md`, no unknown or duplicate fields. `Claims` itself
/// flattens `Scope`, and serde cannot combine `flatten` with
/// `deny_unknown_fields`, so the verifier decodes through this shadow
/// shape and converts. Decoding happens only after both signatures pass.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictClaims {
    iss: String,
    aud: String,
    machine: String,
    user: String,
    sudo: bool,
    iat: i64,
    exp: i64,
    jti: String,
    cnf: StrictCnf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCnf {
    hybrid_thumbprint: String,
}

impl From<StrictClaims> for Claims {
    fn from(strict: StrictClaims) -> Self {
        Self {
            iss: strict.iss,
            aud: strict.aud,
            scope: Scope {
                machine: strict.machine,
                user: strict.user,
                sudo: strict.sudo,
            },
            iat: strict.iat,
            exp: strict.exp,
            jti: strict.jti,
            cnf: Cnf {
                hybrid_thumbprint: strict.cnf.hybrid_thumbprint,
            },
        }
    }
}

/// Why signing or verification failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JwsError {
    /// Claims are not structurally well-formed.
    Claims(ClaimsError),
    /// Serialization failed.
    Serialize,
    /// Token is not valid JWS General JSON Serialization for this policy.
    Malformed,
    /// Signature count is not exactly two.
    SignatureCount,
    /// An algorithm is missing, duplicated, or unexpected.
    Algorithm,
    /// A `kid` does not match the expected issuer key.
    KeyId,
    /// A signature does not verify.
    Signature,
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, JwsError> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| JwsError::Malformed)
}

fn protected_header(alg: &str, kid: &str) -> Result<String, JwsError> {
    let header = ProtectedHeader {
        alg: alg.to_owned(),
        kid: kid.to_owned(),
        typ: "JWT".to_owned(),
    };
    let json = serde_json::to_vec(&header).map_err(|_| JwsError::Serialize)?;
    Ok(b64(&json))
}

fn signing_input(protected: &str, payload: &str) -> Vec<u8> {
    format!("{protected}.{payload}").into_bytes()
}

/// Sign claims into a dual-signature JWS General JSON Serialization token.
///
/// # Errors
///
/// Returns [`JwsError`] if the claims are malformed or signing fails.
pub fn sign_claims(key: &IssuerSigningKey, claims: &Claims) -> Result<String, JwsError> {
    claims.validate().map_err(JwsError::Claims)?;
    let payload_json = serde_json::to_vec(claims).map_err(|_| JwsError::Serialize)?;
    let payload = b64(&payload_json);

    let ed_protected = protected_header(ALG_EDDSA, &key.kid)?;
    let ed_signature = key.ed25519.sign(&signing_input(&ed_protected, &payload));

    let ml_protected = protected_header(ALG_ML_DSA_65, &key.kid)?;
    let ml_signature = key
        .ml_dsa_65
        .expanded_key()
        .sign_deterministic(&signing_input(&ml_protected, &payload), b"")
        .map_err(|_| JwsError::Signature)?;

    let token = GeneralJws {
        payload,
        signatures: vec![
            SignatureEntry {
                protected: ed_protected,
                signature: b64(&ed_signature.to_bytes()),
            },
            SignatureEntry {
                protected: ml_protected,
                signature: b64(ml_signature.encode().as_slice()),
            },
        ],
    };
    serde_json::to_string(&token).map_err(|_| JwsError::Serialize)
}

/// Verify a dual-signature token and only then decode its claims.
///
/// Policy: exactly two signature entries, one `EdDSA` and one
/// `ML-DSA-65`, both with the same `kid` naming the current key
/// or, during planned rotation overlap, the previous key, no
/// unprotected headers or
/// extra fields anywhere, and both signatures valid over the same payload.
///
/// # Errors
///
/// Returns [`JwsError`] describing the first failed check.
pub fn verify_claims(key: &IssuerVerifyingKey, token: &str) -> Result<Claims, JwsError> {
    let jws: GeneralJws = serde_json::from_str(token).map_err(|_| JwsError::Malformed)?;
    if jws.signatures.len() != 2 {
        return Err(JwsError::SignatureCount);
    }

    let mut ed_entry: Option<&SignatureEntry> = None;
    let mut ml_entry: Option<&SignatureEntry> = None;
    let mut selected: Option<&IssuerVerifyingKey> = None;
    for entry in &jws.signatures {
        let header_bytes = unb64(&entry.protected)?;
        let header: ProtectedHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| JwsError::Malformed)?;
        if header.typ != "JWT" {
            return Err(JwsError::Malformed);
        }
        let Some(entry_key) = key.key_for_kid(&header.kid) else {
            return Err(JwsError::KeyId);
        };
        match selected {
            None => selected = Some(entry_key),
            Some(chosen) if chosen.kid == entry_key.kid => {}
            Some(_) => return Err(JwsError::KeyId),
        }
        match header.alg.as_str() {
            ALG_EDDSA if ed_entry.is_none() => ed_entry = Some(entry),
            ALG_ML_DSA_65 if ml_entry.is_none() => ml_entry = Some(entry),
            _ => return Err(JwsError::Algorithm),
        }
    }
    let ed_entry = ed_entry.ok_or(JwsError::Algorithm)?;
    let ml_entry = ml_entry.ok_or(JwsError::Algorithm)?;
    let key = selected.ok_or(JwsError::KeyId)?;

    // Both halves are always evaluated, even when the first fails, so
    // response timing does not reveal which signature was wrong.
    let ed_ok = unb64(&ed_entry.signature)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .is_some_and(|bytes| {
            key.ed25519
                .verify_strict(
                    &signing_input(&ed_entry.protected, &jws.payload),
                    &EdSignature::from_bytes(&bytes),
                )
                .is_ok()
        });
    let ml_ok = unb64(&ml_entry.signature)
        .ok()
        .and_then(|bytes| MlSignature::<MlDsa65>::try_from(bytes.as_slice()).ok())
        .is_some_and(|signature| {
            key.ml_dsa_65.verify_with_context(
                &signing_input(&ml_entry.protected, &jws.payload),
                b"",
                &signature,
            )
        });
    if !(ed_ok & ml_ok) {
        return Err(JwsError::Signature);
    }

    // Claims are decoded only after both signatures verify.
    let payload_bytes = unb64(&jws.payload)?;
    let claims: Claims = serde_json::from_slice::<StrictClaims>(&payload_bytes)
        .map_err(|_| JwsError::Malformed)?
        .into();
    claims.validate().map_err(JwsError::Claims)?;
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use ml_dsa::Seed;
    use serde_json::Value;

    use super::*;
    use crate::types::{Cnf, HybridPublicKey, Scope};

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    fn claims() -> Claims {
        let hybrid = HybridPublicKey {
            ed25519: [1; 32],
            ml_dsa_65: Box::new([2; 1952]),
        };
        Claims {
            iss: "musecutor".to_owned(),
            aud: "host-b".to_owned(),
            scope: Scope {
                machine: "host-b".to_owned(),
                user: "carol".to_owned(),
                sudo: true,
            },
            iat: 1_700_000_000,
            exp: 1_700_001_800,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(hybrid.thumbprint()),
        }
    }

    fn token_value() -> Value {
        // Cached: ML-DSA signing per mutated copy would dominate the suite.
        static TOKEN: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
        TOKEN
            .get_or_init(|| {
                serde_json::from_str(&sign_claims(&issuer(), &claims()).unwrap()).unwrap()
            })
            .clone()
    }

    fn verify_value(value: &Value) -> Result<Claims, JwsError> {
        verify_claims(
            &issuer().verifying_key(),
            &serde_json::to_string(value).unwrap(),
        )
    }

    fn header_value(value: &Value, index: usize) -> Value {
        let protected = value["signatures"][index]["protected"].as_str().unwrap();
        serde_json::from_slice(&unb64(protected).unwrap()).unwrap()
    }

    fn set_header(value: &mut Value, index: usize, header: &Value) {
        value["signatures"][index]["protected"] =
            Value::String(b64(&serde_json::to_vec(header).unwrap()));
    }

    fn set_header_field(value: &mut Value, index: usize, field: &str, field_value: Value) {
        let mut header = header_value(value, index);
        header[field] = field_value;
        set_header(value, index, &header);
    }

    fn remove_header_field(value: &mut Value, index: usize, field: &str) {
        let mut header = header_value(value, index);
        header.as_object_mut().unwrap().remove(field);
        set_header(value, index, &header);
    }

    /// Dual-sign an arbitrary payload, bypassing `sign_claims` validation,
    /// so tests can mint correctly signed but structurally invalid claims.
    fn sign_payload(payload: &[u8]) -> Value {
        let key = issuer();
        let payload = b64(payload);
        let ed_protected = protected_header(ALG_EDDSA, &key.kid).unwrap();
        let ed_signature = key.ed25519.sign(&signing_input(&ed_protected, &payload));
        let ml_protected = protected_header(ALG_ML_DSA_65, &key.kid).unwrap();
        let ml_signature = key
            .ml_dsa_65
            .expanded_key()
            .sign_deterministic(&signing_input(&ml_protected, &payload), b"")
            .unwrap();
        serde_json::json!({
            "payload": payload,
            "signatures": [
                {"protected": ed_protected, "signature": b64(&ed_signature.to_bytes())},
                {"protected": ml_protected, "signature": b64(ml_signature.encode().as_slice())},
            ],
        })
    }

    /// Dual-sign an arbitrary payload *string*, so tests can mint a
    /// correctly signed token whose payload is not unpadded base64url.
    fn sign_payload_string(payload: &str) -> Value {
        let key = issuer();
        let ed_protected = protected_header(ALG_EDDSA, &key.kid).unwrap();
        let ed_signature = key.ed25519.sign(&signing_input(&ed_protected, payload));
        let ml_protected = protected_header(ALG_ML_DSA_65, &key.kid).unwrap();
        let ml_signature = key
            .ml_dsa_65
            .expanded_key()
            .sign_deterministic(&signing_input(&ml_protected, payload), b"")
            .unwrap();
        serde_json::json!({
            "payload": payload,
            "signatures": [
                {"protected": ed_protected, "signature": b64(&ed_signature.to_bytes())},
                {"protected": ml_protected, "signature": b64(ml_signature.encode().as_slice())},
            ],
        })
    }

    fn other_issuer() -> IssuerSigningKey {
        // Same `kid` as `issuer()`, different key material in both halves.
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[8; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([10; 32])),
        }
    }

    #[test]
    fn round_trip() {
        let key = issuer();
        let token = sign_claims(&key, &claims()).unwrap();
        assert_eq!(
            verify_claims(&key.verifying_key(), &token).unwrap(),
            claims()
        );
    }

    #[test]
    fn previous_kid_verifies_only_during_overlap() {
        let old = issuer();
        let new = IssuerSigningKey {
            kid: "issuer-2".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[11; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([12; 32])),
        };
        let old_token = sign_claims(&old, &claims()).unwrap();
        let new_token = sign_claims(&new, &claims()).unwrap();
        let overlap = new
            .verifying_key()
            .with_previous(old.verifying_key())
            .unwrap();
        assert_eq!(verify_claims(&overlap, &old_token).unwrap(), claims());
        assert_eq!(verify_claims(&overlap, &new_token).unwrap(), claims());
        // Post-overlap / emergency cutover: previous removed.
        assert_eq!(
            verify_claims(&new.verifying_key(), &old_token),
            Err(JwsError::KeyId)
        );
        // Same kid is not an overlap.
        assert!(
            new.verifying_key()
                .with_previous(new.verifying_key())
                .is_none()
        );
        // A chain is not an overlap either (#697): a key
        // already carrying a previous key cannot become
        // another key's previous, and the field is private
        // so there is no other construction path.
        let third = IssuerSigningKey {
            kid: "issuer-3".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[15; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([16; 32])),
        };
        assert!(third.verifying_key().with_previous(overlap).is_none());
    }

    #[test]
    fn rejects_overlong_lifetime_even_when_correctly_signed() {
        use crate::types::ClaimsError;
        // Sudo claims at the 30-minute cap verify; one second past
        // is refused at verification even with both signatures
        // valid, and minting refuses it too. This is the bound on
        // a token minted outside the approval flow.
        assert!(verify_value(&sign_payload(&serde_json::to_vec(&claims()).unwrap())).is_ok());
        let mut overlong = claims();
        overlong.exp += 1;
        assert_eq!(
            verify_value(&sign_payload(&serde_json::to_vec(&overlong).unwrap())),
            Err(JwsError::Claims(ClaimsError::LifetimeTooLong))
        );
        assert_eq!(
            sign_claims(&issuer(), &overlong),
            Err(JwsError::Claims(ClaimsError::LifetimeTooLong))
        );
        // Plain claims get the 2-hour cap, not the sudo cap.
        let mut plain = claims();
        plain.scope.sudo = false;
        plain.exp = plain.iat + crate::types::MAX_SESSION_LIFETIME_SECS + 1;
        assert_eq!(
            verify_value(&sign_payload(&serde_json::to_vec(&plain).unwrap())),
            Err(JwsError::Claims(ClaimsError::LifetimeTooLong))
        );
    }

    #[test]
    fn rejects_signature_count_changes() {
        let mut value = token_value();
        value["signatures"].as_array_mut().unwrap().pop();
        assert_eq!(verify_value(&value), Err(JwsError::SignatureCount));

        let mut value = token_value();
        let extra = value["signatures"][0].clone();
        value["signatures"].as_array_mut().unwrap().push(extra);
        assert_eq!(verify_value(&value), Err(JwsError::SignatureCount));
    }

    #[test]
    fn rejects_unprotected_header_and_extra_fields() {
        let mut value = token_value();
        value["signatures"][0]["header"] = serde_json::json!({"kid": "x"});
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));

        let mut value = token_value();
        value["extra"] = serde_json::json!(true);
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));
    }

    #[test]
    fn rejects_forbidden_header_parameters() {
        for param in ["jku", "x5u", "jwk", "crit"] {
            let mut value = token_value();
            let protected = value["signatures"][0]["protected"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut header: Value = serde_json::from_slice(&unb64(&protected).unwrap()).unwrap();
            header[param] = serde_json::json!("x");
            value["signatures"][0]["protected"] =
                Value::String(b64(&serde_json::to_vec(&header).unwrap()));
            assert_eq!(verify_value(&value), Err(JwsError::Malformed), "{param}");
        }
    }

    #[test]
    fn rejects_wrong_alg_and_kid() {
        let mut value = token_value();
        let protected = value["signatures"][1]["protected"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut header: Value = serde_json::from_slice(&unb64(&protected).unwrap()).unwrap();
        header["alg"] = Value::String("EdDSA".to_owned());
        value["signatures"][1]["protected"] =
            Value::String(b64(&serde_json::to_vec(&header).unwrap()));
        assert_eq!(verify_value(&value), Err(JwsError::Algorithm));

        let mut value = token_value();
        let protected = value["signatures"][0]["protected"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut header: Value = serde_json::from_slice(&unb64(&protected).unwrap()).unwrap();
        header["kid"] = Value::String("other".to_owned());
        value["signatures"][0]["protected"] =
            Value::String(b64(&serde_json::to_vec(&header).unwrap()));
        assert_eq!(verify_value(&value), Err(JwsError::KeyId));
    }

    #[test]
    fn rejects_tampered_payload_and_signatures() {
        let mut value = token_value();
        let mut payload = unb64(value["payload"].as_str().unwrap()).unwrap();
        payload[10] ^= 1;
        value["payload"] = Value::String(b64(&payload));
        assert_eq!(verify_value(&value), Err(JwsError::Signature));

        for index in [0, 1] {
            let mut value = token_value();
            let mut signature =
                unb64(value["signatures"][index]["signature"].as_str().unwrap()).unwrap();
            signature[10] ^= 1;
            value["signatures"][index]["signature"] = Value::String(b64(&signature));
            assert_eq!(verify_value(&value), Err(JwsError::Signature));
        }
    }
    #[test]
    fn accepts_reordered_signature_entries() {
        let mut value = token_value();
        value["signatures"].as_array_mut().unwrap().reverse();
        assert_eq!(verify_value(&value).unwrap(), claims());
    }

    #[test]
    fn rejects_zero_and_single_signature_tokens() {
        for keep in [None, Some(0), Some(1)] {
            let mut value = token_value();
            let entries = value["signatures"].as_array().unwrap().clone();
            value["signatures"] = Value::Array(match keep {
                Some(index) => vec![entries[index].clone()],
                None => Vec::new(),
            });
            assert_eq!(
                verify_value(&value),
                Err(JwsError::SignatureCount),
                "keep={keep:?}"
            );
        }
    }

    #[test]
    fn rejects_wrong_kid_on_either_entry() {
        for index in [0, 1] {
            for kid in ["other", "", "Issuer-1", "issuer-1 "] {
                let mut value = token_value();
                set_header_field(&mut value, index, "kid", Value::String(kid.to_owned()));
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::KeyId),
                    "index={index} kid={kid:?}"
                );
            }
            let mut value = token_value();
            remove_header_field(&mut value, index, "kid");
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );

            let mut value = token_value();
            set_header_field(&mut value, index, "kid", serde_json::json!(1));
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );
        }
    }

    #[test]
    fn rejects_forbidden_header_parameters_on_either_entry() {
        // Realistic shapes: key-redirecting URLs, an embedded key, and a
        // critical-extension list, on the ML-DSA entry as well as EdDSA.
        let params = [
            (
                "jku",
                serde_json::json!("https://attacker.example/jwks.json"),
            ),
            (
                "x5u",
                serde_json::json!("https://attacker.example/cert.pem"),
            ),
            (
                "jwk",
                serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}),
            ),
            ("crit", serde_json::json!(["exp"])),
            ("x5c", serde_json::json!(["MIIB"])),
            ("x5t", serde_json::json!("AAAA")),
        ];
        for index in [0, 1] {
            for (param, param_value) in &params {
                let mut value = token_value();
                set_header_field(&mut value, index, param, param_value.clone());
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Malformed),
                    "index={index} param={param}"
                );
            }
        }
    }

    #[test]
    fn rejects_unprotected_header_and_entry_shape_changes_on_either_entry() {
        for index in [0, 1] {
            let mut value = token_value();
            value["signatures"][index]["header"] = serde_json::json!({"kid": "issuer-1"});
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );

            let mut value = token_value();
            value["signatures"][index]["extra"] = serde_json::json!(true);
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );

            for field in ["protected", "signature"] {
                let mut value = token_value();
                value["signatures"][index]
                    .as_object_mut()
                    .unwrap()
                    .remove(field);
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Malformed),
                    "index={index} field={field}"
                );
            }
        }
    }

    #[test]
    fn rejects_alg_confusion() {
        for index in [0, 1] {
            for alg in [
                "none",
                "HS256",
                "RS256",
                "ES256",
                "ML-DSA-44",
                "ML-DSA-87",
                "eddsa",
                "EdDSA ",
                "",
            ] {
                let mut value = token_value();
                set_header_field(&mut value, index, "alg", Value::String(alg.to_owned()));
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Algorithm),
                    "index={index} alg={alg:?}"
                );
            }
            let mut value = token_value();
            remove_header_field(&mut value, index, "alg");
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );

            let mut value = token_value();
            set_header_field(&mut value, index, "alg", serde_json::json!(null));
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );
        }

        // Duplicate ML-DSA-65 entries (duplicate EdDSA is covered above).
        let mut value = token_value();
        set_header_field(
            &mut value,
            0,
            "alg",
            Value::String(ALG_ML_DSA_65.to_owned()),
        );
        assert_eq!(verify_value(&value), Err(JwsError::Algorithm));

        // Swapped algorithm labels: each signature is then checked as the
        // other algorithm and must not verify.
        let mut value = token_value();
        set_header_field(
            &mut value,
            0,
            "alg",
            Value::String(ALG_ML_DSA_65.to_owned()),
        );
        set_header_field(&mut value, 1, "alg", Value::String(ALG_EDDSA.to_owned()));
        assert_eq!(verify_value(&value), Err(JwsError::Signature));
    }

    #[test]
    fn rejects_wrong_typ_on_either_entry() {
        for index in [0, 1] {
            for typ in ["jwt", "at+jwt", "JOSE", ""] {
                let mut value = token_value();
                set_header_field(&mut value, index, "typ", Value::String(typ.to_owned()));
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Malformed),
                    "index={index} typ={typ:?}"
                );
            }
            let mut value = token_value();
            remove_header_field(&mut value, index, "typ");
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );
        }
    }

    #[test]
    fn rejects_malformed_signature_encodings_on_either_entry() {
        for index in [0, 1] {
            let original = token_value()["signatures"][index]["signature"]
                .as_str()
                .unwrap()
                .to_owned();
            let mut truncated = unb64(&original).unwrap();
            truncated.pop();
            let mut extended = unb64(&original).unwrap();
            extended.push(0);
            for signature in [
                String::new(),
                "!!!".to_owned(),
                format!("{original}="),
                b64(&truncated),
                b64(&extended),
            ] {
                let mut value = token_value();
                value["signatures"][index]["signature"] = Value::String(signature);
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Signature),
                    "index={index}"
                );
            }
        }
    }

    #[test]
    fn rejects_swapped_and_foreign_signatures() {
        // Signatures swapped between the two entries.
        let mut value = token_value();
        let ed_signature = value["signatures"][0]["signature"].clone();
        let ml_signature = value["signatures"][1]["signature"].clone();
        value["signatures"][0]["signature"] = ml_signature;
        value["signatures"][1]["signature"] = ed_signature;
        assert_eq!(verify_value(&value), Err(JwsError::Signature));

        // One half transplanted from a token minted by different keys
        // under the same `kid`: neither half alone is sufficient.
        let foreign: Value =
            serde_json::from_str(&sign_claims(&other_issuer(), &claims()).unwrap()).unwrap();
        for index in [0, 1] {
            let mut value = token_value();
            value["signatures"][index]["signature"] =
                foreign["signatures"][index]["signature"].clone();
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Signature),
                "index={index}"
            );
        }
    }

    #[test]
    fn either_half_failing_is_the_same_signature_error() {
        // Both halves are evaluated unconditionally in `verify_claims`
        // (two bindings combined with bitwise `&`); that is not observable
        // through the API without a timing test, so this pins the
        // observable part: every failure combination, including a
        // malformed second half behind a failing first half, collapses to
        // the same `Signature` error and never to a claims error.
        for tamper in [[true, false], [false, true], [true, true]] {
            let mut value = token_value();
            for (index, do_tamper) in tamper.iter().enumerate() {
                if *do_tamper {
                    let mut signature =
                        unb64(value["signatures"][index]["signature"].as_str().unwrap()).unwrap();
                    signature[10] ^= 1;
                    value["signatures"][index]["signature"] = Value::String(b64(&signature));
                }
            }
            assert_eq!(verify_value(&value), Err(JwsError::Signature), "{tamper:?}");
        }

        let mut value = token_value();
        let mut signature = unb64(value["signatures"][0]["signature"].as_str().unwrap()).unwrap();
        signature[10] ^= 1;
        value["signatures"][0]["signature"] = Value::String(b64(&signature));
        value["signatures"][1]["signature"] = Value::String("!!!".to_owned());
        assert_eq!(verify_value(&value), Err(JwsError::Signature));
    }

    #[test]
    fn claims_are_checked_only_after_both_signatures_verify() {
        let mut invalid = claims();
        invalid.aud = "host-a".to_owned();
        let invalid_json = serde_json::to_vec(&invalid).unwrap();

        // Correctly dual-signed but structurally invalid claims reach the
        // claims check; a non-JSON payload reaches claims decoding.
        assert_eq!(
            verify_value(&sign_payload(&invalid_json)),
            Err(JwsError::Claims(ClaimsError::AudienceMismatch))
        );
        assert_eq!(
            verify_value(&sign_payload(b"not json")),
            Err(JwsError::Malformed)
        );
        assert_eq!(
            verify_value(&sign_payload(br#"{"iss":"musecutor"}"#)),
            Err(JwsError::Malformed)
        );

        // The same payloads without valid signatures must fail as
        // `Signature`, proving claims are not decoded or validated first:
        // swap in the invalid payload under the original signatures, and
        // tamper one signature half at a time over the invalid payload.
        for payload in [&invalid_json[..], b"not json".as_slice()] {
            let mut value = token_value();
            value["payload"] = Value::String(b64(payload));
            assert_eq!(verify_value(&value), Err(JwsError::Signature));

            for index in [0, 1] {
                let mut value = sign_payload(payload);
                let mut signature =
                    unb64(value["signatures"][index]["signature"].as_str().unwrap()).unwrap();
                signature[10] ^= 1;
                value["signatures"][index]["signature"] = Value::String(b64(&signature));
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Signature),
                    "index={index}"
                );
            }
        }
    }

    #[test]
    fn rejects_unknown_claims_fields_in_dual_signed_payload() {
        let mut payload: Value = serde_json::to_value(claims()).unwrap();
        payload["admin"] = serde_json::json!(true);
        let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));

        let mut payload: Value = serde_json::to_value(claims()).unwrap();
        payload["cnf"]["extra"] = serde_json::json!(true);
        let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));
    }

    #[test]
    fn rejects_duplicate_json_keys() {
        // Duplicate `alg` in a protected header, where the second value
        // would change which algorithm the entry claims.
        let mut value = token_value();
        let header = br#"{"alg":"EdDSA","alg":"ML-DSA-65","kid":"issuer-1","typ":"JWT"}"#;
        value["signatures"][0]["protected"] = Value::String(b64(header));
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));

        // Duplicate `payload` and duplicate entry fields in the token
        // object itself need raw JSON, since `Value` collapses duplicates.
        let token = serde_json::to_string(&token_value()).unwrap();
        let payload = token_value()["payload"].as_str().unwrap().to_owned();
        let duplicate_payload = token.replacen(
            &format!(r#""payload":"{payload}""#),
            &format!(r#""payload":"{payload}","payload":"{payload}""#),
            1,
        );
        assert_eq!(
            verify_claims(&issuer().verifying_key(), &duplicate_payload),
            Err(JwsError::Malformed)
        );

        let signature = token_value()["signatures"][0]["signature"]
            .as_str()
            .unwrap()
            .to_owned();
        let duplicate_signature = token.replacen(
            &format!(r#""signature":"{signature}""#),
            &format!(r#""signature":"{signature}","signature":"{signature}""#),
            1,
        );
        assert_eq!(
            verify_claims(&issuer().verifying_key(), &duplicate_signature),
            Err(JwsError::Malformed)
        );
    }
    #[test]
    fn rejects_duplicate_claims_keys_in_dual_signed_payload() {
        let payload = serde_json::to_string(&claims()).unwrap();
        let duplicate = payload.replacen(r#""sudo":true"#, r#""sudo":false,"sudo":true"#, 1);
        assert_ne!(duplicate, payload);
        let value = sign_payload(duplicate.as_bytes());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));
    }

    #[test]
    fn rejects_compact_and_non_object_token_shapes() {
        // Compact JWS is not used, and neither is any non-object or
        // trailing-garbage token shape.
        let token = serde_json::to_string(&token_value()).unwrap();
        for bad in [
            "aaa.bbb.ccc".to_owned(),
            String::new(),
            "not json".to_owned(),
            "[]".to_owned(),
            "null".to_owned(),
            "\"token\"".to_owned(),
            format!("{token} {{}}"),
            format!("{token} garbage"),
        ] {
            assert_eq!(
                verify_claims(&issuer().verifying_key(), &bad),
                Err(JwsError::Malformed),
                "token={bad:.40?}"
            );
        }

        // Missing or wrongly typed top-level fields and entries.
        for field in ["payload", "signatures"] {
            let mut value = token_value();
            value.as_object_mut().unwrap().remove(field);
            assert_eq!(verify_value(&value), Err(JwsError::Malformed), "{field}");
        }
        for (field, bad) in [
            ("payload", serde_json::json!(1)),
            ("payload", serde_json::json!(null)),
            ("signatures", serde_json::json!("x")),
            ("signatures", serde_json::json!({"protected": "x"})),
        ] {
            let mut value = token_value();
            value[field] = bad;
            assert_eq!(verify_value(&value), Err(JwsError::Malformed), "{field}");
        }
        for index in [0, 1] {
            for bad in [serde_json::json!("x"), serde_json::json!(null)] {
                let mut value = token_value();
                value["signatures"][index] = bad;
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Malformed),
                    "index={index}"
                );
            }
            for field in ["protected", "signature"] {
                let mut value = token_value();
                value["signatures"][index][field] = serde_json::json!(1);
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Malformed),
                    "index={index} field={field}"
                );
            }
        }
    }

    #[test]
    fn rejects_malformed_protected_header_encodings_on_either_entry() {
        for index in [0, 1] {
            let original = token_value()["signatures"][index]["protected"]
                .as_str()
                .unwrap()
                .to_owned();
            for protected in [
                String::new(),
                "!!!".to_owned(),
                format!("{original}="),
                b64(b"not json"),
                b64(b"[]"),
                b64(b"\"JWT\""),
                b64(b"null"),
            ] {
                let mut value = token_value();
                value["signatures"][index]["protected"] = Value::String(protected);
                assert_eq!(
                    verify_value(&value),
                    Err(JwsError::Malformed),
                    "index={index}"
                );
            }
            // Non-string `typ` and the SHA-256 thumbprint header
            // parameter are rejected like every other extra parameter.
            let mut value = token_value();
            set_header_field(&mut value, index, "typ", serde_json::json!(1));
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );
            let mut value = token_value();
            set_header_field(
                &mut value,
                index,
                "x5t#S256",
                Value::String("AAAA".to_owned()),
            );
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Malformed),
                "index={index}"
            );
        }
    }

    #[test]
    fn rejects_malformed_payload_encoding_even_when_dual_signed() {
        // Both signatures verify over these payload strings, so the
        // rejection must come from payload decoding after signature
        // verification, not from a signature failure.
        let payload = token_value()["payload"].as_str().unwrap().to_owned();
        for bad in [
            String::new(),
            "!!!".to_owned(),
            "AB+/".to_owned(),
            format!("{payload}="),
        ] {
            assert_eq!(
                verify_value(&sign_payload_string(&bad)),
                Err(JwsError::Malformed),
                "payload={bad:.40?}"
            );
        }
    }

    #[test]
    fn rejects_signatures_over_different_payloads() {
        // Each half is a genuine issuer signature, but over a different
        // payload than the token carries: both must cover the same one.
        let mut other = claims();
        other.jti = "jti-2".to_owned();
        let other_token: Value =
            serde_json::from_str(&sign_claims(&issuer(), &other).unwrap()).unwrap();
        for index in [0, 1] {
            let mut value = token_value();
            value["signatures"][index] = other_token["signatures"][index].clone();
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Signature),
                "index={index}"
            );
        }
        let mut value = token_value();
        value["signatures"] = other_token["signatures"].clone();
        assert_eq!(verify_value(&value), Err(JwsError::Signature));
    }

    #[test]
    fn rejects_missing_and_wrongly_typed_claims_in_dual_signed_payload() {
        let base: Value = serde_json::to_value(claims()).unwrap();
        for field in [
            "iss", "aud", "machine", "user", "sudo", "iat", "exp", "jti", "cnf",
        ] {
            let mut payload = base.clone();
            payload.as_object_mut().unwrap().remove(field);
            let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
            assert_eq!(verify_value(&value), Err(JwsError::Malformed), "{field}");
        }
        for (field, bad) in [
            ("iss", serde_json::json!(1)),
            ("sudo", serde_json::json!("true")),
            ("sudo", serde_json::json!(1)),
            ("iat", serde_json::json!("1700000000")),
            ("exp", serde_json::json!(1_700_001_800.5)),
            ("jti", serde_json::json!(null)),
            ("cnf", serde_json::json!("thumbprint")),
        ] {
            let mut payload = base.clone();
            payload[field] = bad;
            let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
            assert_eq!(verify_value(&value), Err(JwsError::Malformed), "{field}");
        }
        let mut payload = base.clone();
        payload["cnf"]
            .as_object_mut()
            .unwrap()
            .remove("hybrid_thumbprint");
        let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));

        let mut payload = base;
        payload["cnf"]["hybrid_thumbprint"] = serde_json::json!(1);
        let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));
    }

    #[test]
    fn rejects_structurally_invalid_claims_in_dual_signed_payload() {
        let base: Value = serde_json::to_value(claims()).unwrap();
        for field in ["iss", "aud", "machine", "user", "jti"] {
            let mut payload = base.clone();
            payload[field] = Value::String(String::new());
            let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Claims(ClaimsError::EmptyString)),
                "{field}"
            );
        }
        for exp in [1_700_000_000_i64, 1_699_999_999] {
            let mut payload = base.clone();
            payload["exp"] = serde_json::json!(exp);
            let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Claims(ClaimsError::ExpiryNotAfterIssuedAt)),
                "exp={exp}"
            );
        }
        let thumbprint = base["cnf"]["hybrid_thumbprint"]
            .as_str()
            .unwrap()
            .to_owned();
        for bad in [
            "!!!".to_owned(),
            format!("{thumbprint}="),
            b64(&[0_u8; 47]),
            b64(&[0_u8; 49]),
        ] {
            let mut payload = base.clone();
            payload["cnf"]["hybrid_thumbprint"] = Value::String(bad);
            let value = sign_payload(&serde_json::to_vec(&payload).unwrap());
            assert_eq!(
                verify_value(&value),
                Err(JwsError::Claims(ClaimsError::BadThumbprint))
            );
        }
    }

    #[test]
    fn rejects_duplicate_cnf_keys_in_dual_signed_payload() {
        let payload = serde_json::to_string(&claims()).unwrap();
        let cnf = serde_json::to_string(&claims().cnf).unwrap();
        let duplicate_cnf = payload.replacen(
            &format!(r#""cnf":{cnf}"#),
            &format!(r#""cnf":{cnf},"cnf":{cnf}"#),
            1,
        );
        assert_ne!(duplicate_cnf, payload);
        let value = sign_payload(duplicate_cnf.as_bytes());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));

        let thumbprint = claims().cnf.hybrid_thumbprint;
        let duplicate_thumbprint = payload.replacen(
            &format!(r#""hybrid_thumbprint":"{thumbprint}""#),
            &format!(r#""hybrid_thumbprint":"{thumbprint}","hybrid_thumbprint":"{thumbprint}""#),
            1,
        );
        assert_ne!(duplicate_thumbprint, payload);
        let value = sign_payload(duplicate_thumbprint.as_bytes());
        assert_eq!(verify_value(&value), Err(JwsError::Malformed));
    }
}
