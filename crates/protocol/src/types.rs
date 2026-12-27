//! Shared claim, scope, and hybrid session-key binding types.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

/// Ed25519 public-key length in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
/// ML-DSA-65 public-key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Hybrid thumbprint length in bytes before base64url encoding.
pub const HYBRID_THUMBPRINT_LEN: usize = 48;
/// Maximum capability-token lifetime (`exp - iat`) in seconds.
/// Enforced on the claims themselves at minting and at every
/// verifier, not only at session-request intake, so a token
/// minted outside the approval flow (server RCE, leaked issuer
/// seeds) still cannot outlive this bound.
pub const MAX_SESSION_LIFETIME_SECS: i64 = 2 * 60 * 60;
/// Maximum sudo capability-token lifetime (`exp - iat`) in seconds.
pub const MAX_SUDO_SESSION_LIFETIME_SECS: i64 = 30 * 60;
/// Clock-skew allowance for timestamps dated slightly in the
/// future, shared by proofs of possession and token `iat`.
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;
/// Hard cap on one command's timeout, enforced identically by
/// client, coordinator, and executor (#545). The coordinator
/// relay deadline is this cap plus a small grace, so a longer
/// advertised timeout could never be honoured end to end;
/// work that runs longer uses a background process on the
/// executor plus polling commands.
pub const MAX_COMMAND_TIMEOUT_SECS: u64 = 120;
/// Hard cap on the serialized command JSON (argv, cwd, env,
/// timeout) accepted at intake (#545). A dispatch frame also
/// carries the dual-signed token, the dual-signed proof, and
/// both session public keys inside the 32 KiB Noise frame cap,
/// which leaves well under 32 KiB for the command itself;
/// 16 KiB keeps every accepted command dispatchable. Checked
/// before the proof nonce is recorded, so a refused command
/// does not burn its single-use proof.
pub const MAX_COMMAND_JSON_BYTES: usize = 16 * 1024;

/// Why a command payload is refused at intake before any
/// nonce is recorded, or `None` when it is within limits.
/// The timeout must be present as an integer in
/// `1..=MAX_COMMAND_TIMEOUT_SECS`; anything else is refused
/// here rather than at the executor after dispatch.
#[must_use]
pub fn command_intake_refusal(
    command_json: &[u8],
    command: &serde_json::Value,
) -> Option<&'static str> {
    if command_json.len() > MAX_COMMAND_JSON_BYTES {
        return Some("command_too_large");
    }
    match command
        .get("timeout_secs")
        .and_then(serde_json::Value::as_u64)
    {
        Some(secs) if (1..=MAX_COMMAND_TIMEOUT_SECS).contains(&secs) => {}
        _ => return Some("timeout_out_of_range"),
    }
    // Detached jobs were removed (#793): a command carrying
    // the old `job` field refuses explicitly here, before
    // the proof nonce is recorded, instead of being silently
    // ignored or executed as a plain attached command.
    if command.get("job").is_some() {
        return Some("job_unsupported");
    }
    None
}

const HYBRID_THUMBPRINT_DOMAIN: &[u8] = b"musecutor/hybrid-session-key/v1";

/// The complete authorization scope. There are deliberately no finer
/// capability bits: a general shell already implies them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Scope {
    /// Target machine name.
    pub machine: String,
    /// Unix user on the target machine.
    pub user: String,
    /// Whether the session may use sudo.
    pub sudo: bool,
}

/// Both ephemeral session public keys. A token is bound to the pair, never
/// to either key alone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridPublicKey {
    /// Raw Ed25519 public key.
    pub ed25519: [u8; ED25519_PUBLIC_KEY_LEN],
    /// Raw ML-DSA-65 public key.
    pub ml_dsa_65: Box<[u8; ML_DSA_65_PUBLIC_KEY_LEN]>,
}

impl HybridPublicKey {
    /// Compute the single hybrid thumbprint construction:
    /// SHA-384 over a domain separator, algorithm labels, big-endian
    /// lengths, and both raw public keys, in that order.
    #[must_use]
    pub fn thumbprint(&self) -> HybridThumbprint {
        let mut hasher = Sha384::new();
        hasher.update(HYBRID_THUMBPRINT_DOMAIN);
        hasher.update([0]);
        hasher.update(b"Ed25519");
        hasher.update([0]);
        hasher.update(
            u32::try_from(self.ed25519.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        hasher.update(self.ed25519);
        hasher.update(b"ML-DSA-65");
        hasher.update([0]);
        hasher.update(
            u32::try_from(self.ml_dsa_65.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        hasher.update(self.ml_dsa_65.as_slice());
        HybridThumbprint(hasher.finalize().into())
    }
}

/// SHA-384 thumbprint of a [`HybridPublicKey`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct HybridThumbprint(pub [u8; HYBRID_THUMBPRINT_LEN]);

impl HybridThumbprint {
    /// Encode as unpadded base64url, the form carried in the `cnf` claim.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.0)
    }
}

/// The JWT `cnf` confirmation claim binding a token to one hybrid
/// ephemeral session key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Cnf {
    /// Unpadded base64url hybrid thumbprint.
    pub hybrid_thumbprint: String,
}

impl From<HybridThumbprint> for Cnf {
    fn from(thumbprint: HybridThumbprint) -> Self {
        Self {
            hybrid_thumbprint: thumbprint.to_base64url(),
        }
    }
}

/// Capability-token claims. Scope fields are flattened so the JWT carries
/// exactly `machine`, `user`, and `sudo`, with no extra capability bits.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Claims {
    /// Issuer identifier.
    pub iss: String,
    /// Audience: the target machine.
    pub aud: String,
    /// Authorization scope, flattened into the claims object.
    #[serde(flatten)]
    pub scope: Scope,
    /// Issued-at time, seconds since the Unix epoch.
    pub iat: i64,
    /// Expiry time, seconds since the Unix epoch.
    pub exp: i64,
    /// Unique token identifier generated by the server at approval time.
    pub jti: String,
    /// Confirmation claim binding the token to the session key.
    pub cnf: Cnf,
}

/// Why a [`Claims`] value is not well-formed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClaimsError {
    /// A required string claim is empty.
    EmptyString,
    /// `aud` does not equal the scope machine.
    AudienceMismatch,
    /// `exp` is not after `iat`.
    ExpiryNotAfterIssuedAt,
    /// `exp - iat` exceeds the session lifetime cap (the sudo cap
    /// when `sudo` is set).
    LifetimeTooLong,
    /// `iat` is further in the future than the clock-skew allowance.
    IssuedInFuture,
    /// `exp` has been reached.
    Expired,
    /// The `cnf` thumbprint is not unpadded base64url for 48 bytes.
    BadThumbprint,
}

impl Claims {
    /// Check structural well-formedness and the lifetime cap. This
    /// does not authenticate the claims; signature and registry
    /// checks happen before claims are read. The lifetime cap lives
    /// here so minting and every verifier enforce the same bound: a
    /// correctly signed token minted outside the approval flow
    /// cannot carry a longer lifetime than an approved one.
    ///
    /// # Errors
    ///
    /// Returns [`ClaimsError`] describing the first failed check.
    pub fn validate(&self) -> Result<(), ClaimsError> {
        if self.iss.is_empty()
            || self.aud.is_empty()
            || self.scope.machine.is_empty()
            || self.scope.user.is_empty()
            || self.jti.is_empty()
        {
            return Err(ClaimsError::EmptyString);
        }
        if self.aud != self.scope.machine {
            return Err(ClaimsError::AudienceMismatch);
        }
        if self.exp <= self.iat {
            return Err(ClaimsError::ExpiryNotAfterIssuedAt);
        }
        let cap = if self.scope.sudo {
            MAX_SUDO_SESSION_LIFETIME_SECS
        } else {
            MAX_SESSION_LIFETIME_SECS
        };
        match self.exp.checked_sub(self.iat) {
            Some(lifetime) if lifetime <= cap => {}
            _ => return Err(ClaimsError::LifetimeTooLong),
        }
        let decoded = Base64UrlUnpadded::decode_vec(&self.cnf.hybrid_thumbprint)
            .map_err(|_| ClaimsError::BadThumbprint)?;
        if decoded.len() != HYBRID_THUMBPRINT_LEN {
            return Err(ClaimsError::BadThumbprint);
        }
        Ok(())
    }

    /// Check the claims against the verifier's clock: well-formed
    /// and within the lifetime cap ([`Claims::validate`]), not
    /// expired, and not issued further in the future than the
    /// clock-skew allowance. The future-`iat` bound matters with
    /// the lifetime cap: without it a token minted outside the
    /// approval flow could be future-dated and usable from now
    /// until its far-off `exp`, defeating the cap.
    ///
    /// # Errors
    ///
    /// Returns [`ClaimsError`] describing the first failed check.
    pub fn validate_at(&self, now: i64) -> Result<(), ClaimsError> {
        self.validate()?;
        if self.iat > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(ClaimsError::IssuedInFuture);
        }
        if now >= self.exp {
            return Err(ClaimsError::Expired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_intake_refusal_bounds_timeout_and_size() {
        let ok = serde_json::json!({"argv": ["true"], "timeout_secs": 120});
        let ok_bytes = serde_json::to_vec(&ok).unwrap();
        assert_eq!(command_intake_refusal(&ok_bytes, &ok), None);
        for bad in [0, 121, 3600] {
            let command = serde_json::json!({"argv": ["true"], "timeout_secs": bad});
            let bytes = serde_json::to_vec(&command).unwrap();
            assert_eq!(
                command_intake_refusal(&bytes, &command),
                Some("timeout_out_of_range"),
                "timeout {bad}"
            );
        }
        let missing = serde_json::json!({"argv": ["true"]});
        let bytes = serde_json::to_vec(&missing).unwrap();
        assert_eq!(
            command_intake_refusal(&bytes, &missing),
            Some("timeout_out_of_range")
        );
        // At the size cap passes; one byte over refuses.
        let filler = "x".repeat(MAX_COMMAND_JSON_BYTES);
        let big = serde_json::json!({"argv": [filler], "timeout_secs": 120});
        let bytes = serde_json::to_vec(&big).unwrap();
        assert!(bytes.len() > MAX_COMMAND_JSON_BYTES);
        assert_eq!(
            command_intake_refusal(&bytes, &big),
            Some("command_too_large")
        );
        assert_eq!(
            command_intake_refusal(&bytes[..MAX_COMMAND_JSON_BYTES], &ok),
            None
        );
        // Detached jobs were removed (#793): the old `job`
        // field refuses explicitly, whatever its shape.
        for job in [
            serde_json::json!({"op": "start"}),
            serde_json::json!({"op": "status", "id": "0123456789abcdef0123456789abcdef"}),
            serde_json::json!(null),
        ] {
            let command = serde_json::json!({
                "argv": ["true"], "timeout_secs": 120, "job": job,
            });
            let bytes = serde_json::to_vec(&command).unwrap();
            assert_eq!(
                command_intake_refusal(&bytes, &command),
                Some("job_unsupported"),
                "job {job}"
            );
        }
    }

    fn hybrid_key(ed_byte: u8, ml_byte: u8) -> HybridPublicKey {
        HybridPublicKey {
            ed25519: [ed_byte; ED25519_PUBLIC_KEY_LEN],
            ml_dsa_65: Box::new([ml_byte; ML_DSA_65_PUBLIC_KEY_LEN]),
        }
    }

    fn claims() -> Claims {
        Claims {
            iss: "musecutor".to_owned(),
            aud: "host-b".to_owned(),
            scope: Scope {
                machine: "host-b".to_owned(),
                user: "carol".to_owned(),
                sudo: false,
            },
            iat: 1_700_000_000,
            exp: 1_700_001_800,
            jti: "test-jti".to_owned(),
            cnf: hybrid_key(1, 2).thumbprint().into(),
        }
    }

    #[test]
    fn claims_json_round_trip_is_flat() {
        let claims = claims();
        let json = serde_json::to_string(&claims).unwrap();
        assert!(json.contains("\"machine\":\"host-b\""));
        assert!(json.contains("\"sudo\":false"));
        assert!(!json.contains("\"scope\""));
        let decoded: Claims = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, claims);
        assert_eq!(decoded.validate(), Ok(()));
    }

    #[test]
    fn thumbprint_covers_both_keys() {
        let base = hybrid_key(1, 2).thumbprint();
        assert_ne!(base, hybrid_key(9, 2).thumbprint());
        assert_ne!(base, hybrid_key(1, 9).thumbprint());
        assert_eq!(base.to_base64url().len(), 64);
    }

    #[test]
    fn validation_rejects_bad_claims() {
        let mut bad = claims();
        bad.aud = "host-a".to_owned();
        assert_eq!(bad.validate(), Err(ClaimsError::AudienceMismatch));

        let mut bad = claims();
        bad.exp = bad.iat;
        assert_eq!(bad.validate(), Err(ClaimsError::ExpiryNotAfterIssuedAt));

        let mut bad = claims();
        bad.cnf.hybrid_thumbprint = "not-a-thumbprint".to_owned();
        assert_eq!(bad.validate(), Err(ClaimsError::BadThumbprint));

        let mut bad = claims();
        bad.scope.user.clear();
        assert_eq!(bad.validate(), Err(ClaimsError::EmptyString));
    }

    #[test]
    fn lifetime_caps_bound_claims() {
        // Exactly at the plain cap is accepted, one second past refused.
        let mut at_cap = claims();
        at_cap.exp = at_cap.iat + MAX_SESSION_LIFETIME_SECS;
        assert_eq!(at_cap.validate(), Ok(()));
        at_cap.exp += 1;
        assert_eq!(at_cap.validate(), Err(ClaimsError::LifetimeTooLong));

        // Sudo claims get the tighter cap, well under the plain cap.
        let mut sudo = claims();
        sudo.scope.sudo = true;
        sudo.exp = sudo.iat + MAX_SUDO_SESSION_LIFETIME_SECS;
        assert_eq!(sudo.validate(), Ok(()));
        sudo.exp += 1;
        assert_eq!(sudo.validate(), Err(ClaimsError::LifetimeTooLong));

        // Extreme timestamps cannot wrap past the cap.
        let mut extreme = claims();
        extreme.iat = i64::MIN;
        extreme.exp = i64::MAX;
        assert_eq!(extreme.validate(), Err(ClaimsError::LifetimeTooLong));
    }

    #[test]
    fn validate_at_bounds_future_iat_and_expiry() {
        let claims = claims();
        // Issued exactly one skew allowance ahead is accepted.
        assert_eq!(claims.validate_at(claims.iat - MAX_CLOCK_SKEW_SECS), Ok(()));
        assert_eq!(
            claims.validate_at(claims.iat - MAX_CLOCK_SKEW_SECS - 1),
            Err(ClaimsError::IssuedInFuture)
        );
        assert_eq!(claims.validate_at(claims.exp - 1), Ok(()));
        assert_eq!(claims.validate_at(claims.exp), Err(ClaimsError::Expired));
    }
}
