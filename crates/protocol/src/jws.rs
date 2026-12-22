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

use crate::types::{Claims, ClaimsError};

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
/// `ML-DSA-65`, both with the expected `kid`, no unprotected headers or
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
    for entry in &jws.signatures {
        let header_bytes = unb64(&entry.protected)?;
        let header: ProtectedHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| JwsError::Malformed)?;
        if header.typ != "JWT" {
            return Err(JwsError::Malformed);
        }
        if header.kid != key.kid {
            return Err(JwsError::KeyId);
        }
        match header.alg.as_str() {
            ALG_EDDSA if ed_entry.is_none() => ed_entry = Some(entry),
            ALG_ML_DSA_65 if ml_entry.is_none() => ml_entry = Some(entry),
            _ => return Err(JwsError::Algorithm),
        }
    }
    let ed_entry = ed_entry.ok_or(JwsError::Algorithm)?;
    let ml_entry = ml_entry.ok_or(JwsError::Algorithm)?;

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
    let claims: Claims = serde_json::from_slice(&payload_bytes).map_err(|_| JwsError::Malformed)?;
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
            aud: "moshke".to_owned(),
            scope: Scope {
                machine: "moshke".to_owned(),
                user: "egergo".to_owned(),
                sudo: true,
            },
            iat: 1_700_000_000,
            exp: 1_700_001_800,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(hybrid.thumbprint()),
        }
    }

    fn token_value() -> Value {
        let key = issuer();
        serde_json::from_str(&sign_claims(&key, &claims()).unwrap()).unwrap()
    }

    fn verify_value(value: &Value) -> Result<Claims, JwsError> {
        verify_claims(
            &issuer().verifying_key(),
            &serde_json::to_string(value).unwrap(),
        )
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
}
