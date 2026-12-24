//! Signed file-transfer manifest (issue #58).
//!
//! Authentication for a transfer is one dual-signed manifest, not
//! per-chunk signatures: the ephemeral hybrid session key signs the
//! transfer ID, direction, machine, user, path, size, SHA-384, mode,
//! overwrite flag, and one-sentence purpose. Chunks then travel
//! inside the Noise channel carrying only transfer ID and offset,
//! and the whole-file hash is verified before the file lands at its
//! destination, so a tampering coordinator cannot land a wrong file.
//!
//! This module is the manifest type plus sign/verify only. The
//! transfer routes, channel frames, executor temp-write/rename, and
//! client transport are the remaining #58 slices; nothing here opens
//! a file or moves a chunk.
//!
//! Direction decides which fields exist. An upload knows its size
//! and hash up front, so both are required, `mode` is optional
//! (absent means the executor umask decides), and `overwrite` must
//! be explicit to replace an existing file. A download cannot know
//! size or hash before the executor reads the file, so those fields
//! (and `mode`) must be absent and `overwrite` must be false; the
//! executor reports the actual size and hash in a trailer after
//! streaming, and the client verifies before renaming.
//!
//! File transfer as root is refused in v1 (decided): a manifest
//! naming `root` is refused at signing and again at verification,
//! even when validly signed. The root helper executes commands
//! only and never receives file chunks.

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature as EdSignature, Signer};
use ml_dsa::{MlDsa65, Signature as MlSignature};
use serde::{Deserialize, Serialize};

use crate::pop::{SessionSigningKey, SessionVerifyingKey, validate_purpose};

const MANIFEST_DOMAIN: &[u8] = b"musecutor/transfer-manifest/v1\0";
/// Minimum transfer-ID length in bytes, before base64url encoding.
/// The client generates the ID; resume is by transfer ID plus
/// offset, so the ID must be unguessable enough that another
/// session cannot claim the retained upload temp file.
pub const MIN_TRANSFER_ID_LEN: usize = 16;
/// SHA-384 digest length in bytes.
pub const SHA384_LEN: usize = 48;
/// Largest accepted manifest mode: permission bits only. Setuid,
/// setgid, and sticky bits are refused; ownership is the executor
/// user, so a transferred file never needs them.
pub const MAX_TRANSFER_MODE: u32 = 0o777;

/// Which way the file moves, relative to the executor.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    /// Client to executor: the file lands at `path` on the executor.
    Upload,
    /// Executor to client: the file is read from `path` on the
    /// executor.
    Download,
}

/// The signed transfer manifest payload. Every field is inside both
/// signatures; there is no unsigned side channel for any of them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferManifest {
    /// Client-generated transfer identifier, unpadded base64url for
    /// at least [`MIN_TRANSFER_ID_LEN`] random bytes. Resume and
    /// chunk frames name the transfer by this ID.
    pub transfer_id: String,
    /// Upload or download, relative to the executor.
    pub direction: TransferDirection,
    /// Target machine; must match the session scope at verification.
    pub machine: String,
    /// Unix user on the target machine; must match the session
    /// scope at verification and must not be `root` in v1.
    pub user: String,
    /// Absolute path of the single regular file on the executor.
    pub path: String,
    /// Total file size in bytes. Required for upload, absent for
    /// download (the trailer reports the actual size).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Unpadded base64url SHA-384 of the whole file. Required for
    /// upload, absent for download (the trailer reports the actual
    /// hash, computed while streaming).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha384: Option<String>,
    /// Permission bits for the landed file, at most
    /// [`MAX_TRANSFER_MODE`]. Upload only; absent means the
    /// executor umask decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Whether an upload may replace an existing file at `path`.
    /// Default refuse: absent means false. Always false for
    /// download.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overwrite: bool,
    /// Mandatory one-sentence purpose summary, inside both
    /// signatures like the command proof purpose.
    pub purpose: String,
}

/// A dual-signed transfer manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTransferManifest {
    /// Signed manifest payload.
    pub manifest: TransferManifest,
    /// Unpadded base64url Ed25519 signature.
    pub ed25519_signature: String,
    /// Unpadded base64url ML-DSA-65 signature.
    pub ml_dsa_65_signature: String,
}

/// Why manifest creation or verification failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferManifestError {
    /// Purpose is missing, empty, multi-line, or too long.
    Purpose,
    /// Manifest fields are malformed or inconsistent with the
    /// direction.
    Malformed,
    /// Manifest machine or user differs from the expected session
    /// scope.
    ScopeMismatch,
    /// File transfer as root is refused in v1.
    RootRefused,
    /// A signature does not verify.
    Signature,
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, TransferManifestError> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| TransferManifestError::Malformed)
}

/// Structural validation shared by signing and verification. This
/// does not authenticate the manifest and does not check it against
/// a session scope; [`verify_transfer_manifest`] does both.
fn validate_manifest(manifest: &TransferManifest) -> Result<(), TransferManifestError> {
    validate_purpose(&manifest.purpose).map_err(|_| TransferManifestError::Purpose)?;
    if unb64(&manifest.transfer_id)?.len() < MIN_TRANSFER_ID_LEN {
        return Err(TransferManifestError::Malformed);
    }
    if manifest.machine.is_empty() || manifest.user.is_empty() {
        return Err(TransferManifestError::Malformed);
    }
    // One absolute path to one regular file. Relative paths are
    // refused because the executor working directory is not part of
    // the signed agreement; the destination directory itself is
    // not a file. Parent existence and regular-file checks need
    // the executor filesystem and belong to the transfer slice.
    if !manifest.path.starts_with('/')
        || manifest.path == "/"
        || manifest.path.ends_with('/')
        || manifest.path.contains('\0')
    {
        return Err(TransferManifestError::Malformed);
    }
    match manifest.direction {
        TransferDirection::Upload => {
            if manifest.size.is_none() {
                return Err(TransferManifestError::Malformed);
            }
            let sha384 = manifest
                .sha384
                .as_deref()
                .ok_or(TransferManifestError::Malformed)?;
            if unb64(sha384)?.len() != SHA384_LEN {
                return Err(TransferManifestError::Malformed);
            }
            if manifest.mode.is_some_and(|mode| mode > MAX_TRANSFER_MODE) {
                return Err(TransferManifestError::Malformed);
            }
        }
        TransferDirection::Download => {
            // Size, hash, and mode are executor-side facts reported
            // in the trailer; a download manifest asserting them
            // (or an overwrite flag, which is meaningless when
            // reading) is malformed, not merely ignored.
            if manifest.size.is_some()
                || manifest.sha384.is_some()
                || manifest.mode.is_some()
                || manifest.overwrite
            {
                return Err(TransferManifestError::Malformed);
            }
        }
    }
    Ok(())
}

fn signing_input(manifest: &TransferManifest) -> Result<Vec<u8>, TransferManifestError> {
    let json = serde_json::to_vec(manifest).map_err(|_| TransferManifestError::Malformed)?;
    let mut input = MANIFEST_DOMAIN.to_vec();
    input.extend_from_slice(&json);
    Ok(input)
}

/// Dual-sign a transfer manifest with the ephemeral hybrid session
/// key. Signing refuses a malformed manifest and a `root` user, so
/// the client fails before sending; verification re-checks both
/// and is authoritative.
///
/// # Errors
///
/// Returns [`TransferManifestError`] if the manifest is malformed,
/// names `root`, or signing fails.
pub fn sign_transfer_manifest(
    key: &SessionSigningKey,
    manifest: &TransferManifest,
) -> Result<SignedTransferManifest, TransferManifestError> {
    validate_manifest(manifest)?;
    if manifest.user == "root" {
        return Err(TransferManifestError::RootRefused);
    }
    let input = signing_input(manifest)?;
    let ed_signature = key.ed25519.sign(&input);
    let ml_signature = key
        .ml_dsa_65
        .expanded_key()
        .sign_deterministic(&input, b"")
        .map_err(|_| TransferManifestError::Signature)?;
    Ok(SignedTransferManifest {
        manifest: manifest.clone(),
        ed25519_signature: b64(&ed_signature.to_bytes()),
        ml_dsa_65_signature: b64(ml_signature.encode().as_slice()),
    })
}

/// Verify a signed transfer manifest against the session verifying
/// key (itself bound to the token by the `cnf` thumbprint, checked
/// by the caller alongside the JWT) and the expected session scope.
///
/// The executor calls this, with the JWT checks, before opening
/// anything: structure and purpose first, then root refusal and
/// scope match, then both signatures. Both signature halves are
/// always evaluated, even when the first fails, so response timing
/// does not reveal which signature was wrong.
///
/// # Errors
///
/// Returns [`TransferManifestError`] describing the first failed
/// check.
pub fn verify_transfer_manifest(
    key: &SessionVerifyingKey,
    signed: &SignedTransferManifest,
    expected_machine: &str,
    expected_user: &str,
) -> Result<(), TransferManifestError> {
    validate_manifest(&signed.manifest)?;
    if signed.manifest.user == "root" {
        return Err(TransferManifestError::RootRefused);
    }
    if signed.manifest.machine != expected_machine || signed.manifest.user != expected_user {
        return Err(TransferManifestError::ScopeMismatch);
    }
    let input = signing_input(&signed.manifest)?;
    let ed_ok = unb64(&signed.ed25519_signature)
        .ok()
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .is_some_and(|bytes| {
            key.ed25519
                .verify_strict(&input, &EdSignature::from_bytes(&bytes))
                .is_ok()
        });
    let ml_ok = unb64(&signed.ml_dsa_65_signature)
        .ok()
        .and_then(|bytes| MlSignature::<MlDsa65>::try_from(bytes.as_slice()).ok())
        .is_some_and(|signature| key.ml_dsa_65.verify_with_context(&input, b"", &signature));
    if ed_ok & ml_ok {
        Ok(())
    } else {
        Err(TransferManifestError::Signature)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use sha2::{Digest, Sha384};

    use super::*;

    const FILE: &[u8] = b"hello musecutor\n";

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([4; 32])),
        }
    }

    fn other_session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[13; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([14; 32])),
        }
    }

    fn upload() -> TransferManifest {
        TransferManifest {
            transfer_id: b64(&[7; 16]),
            direction: TransferDirection::Upload,
            machine: "host-b".to_owned(),
            user: "egergo".to_owned(),
            path: "/home/egergo/report.txt".to_owned(),
            size: Some(u64::try_from(FILE.len()).unwrap()),
            sha384: Some(b64(&Sha384::digest(FILE))),
            mode: Some(0o640),
            overwrite: false,
            purpose: "Upload the report for review.".to_owned(),
        }
    }

    fn download() -> TransferManifest {
        TransferManifest {
            direction: TransferDirection::Download,
            size: None,
            sha384: None,
            mode: None,
            purpose: "Download the report to compare locally.".to_owned(),
            ..upload()
        }
    }

    fn signed(manifest: &TransferManifest) -> SignedTransferManifest {
        sign_transfer_manifest(&session(), manifest).unwrap()
    }

    /// Sign without the signing-side refusals, to prove verification
    /// refuses even a validly signed unacceptable manifest.
    fn signed_raw(manifest: &TransferManifest) -> SignedTransferManifest {
        let key = session();
        let input = signing_input(manifest).unwrap();
        let ml_signature = key
            .ml_dsa_65
            .expanded_key()
            .sign_deterministic(&input, b"")
            .unwrap();
        SignedTransferManifest {
            manifest: manifest.clone(),
            ed25519_signature: b64(&key.ed25519.sign(&input).to_bytes()),
            ml_dsa_65_signature: b64(ml_signature.encode().as_slice()),
        }
    }

    fn verify(signed: &SignedTransferManifest) -> Result<(), TransferManifestError> {
        verify_transfer_manifest(&session().verifying_key(), signed, "host-b", "egergo")
    }

    #[test]
    fn upload_and_download_round_trip() {
        assert_eq!(verify(&signed(&upload())), Ok(()));
        assert_eq!(verify(&signed(&download())), Ok(()));
        // Mode absent (executor umask) and explicit overwrite are
        // both ordinary uploads.
        let mut manifest = upload();
        manifest.mode = None;
        manifest.overwrite = true;
        assert_eq!(verify(&signed(&manifest)), Ok(()));
        // Zero-byte upload: size 0 with the empty-file hash.
        let mut manifest = upload();
        manifest.size = Some(0);
        manifest.sha384 = Some(b64(&Sha384::digest(b"")));
        assert_eq!(verify(&signed(&manifest)), Ok(()));
    }

    #[test]
    fn manifest_json_shape_is_exact() {
        let json = serde_json::to_string(&signed(&upload())).unwrap();
        for field in [
            "\"transfer_id\"",
            "\"direction\":\"upload\"",
            "\"machine\"",
            "\"user\"",
            "\"path\"",
            "\"size\"",
            "\"sha384\"",
            "\"mode\"",
            "\"purpose\"",
            "\"ed25519_signature\"",
            "\"ml_dsa_65_signature\"",
        ] {
            assert!(json.contains(field), "missing {field} in {json}");
        }
        // Absent means false for overwrite, and download omits the
        // executor-side facts entirely rather than sending nulls.
        assert!(!json.contains("\"overwrite\""));
        let json = serde_json::to_string(&signed(&download())).unwrap();
        assert!(json.contains("\"direction\":\"download\""));
        for absent in ["\"size\"", "\"sha384\"", "\"mode\"", "\"overwrite\""] {
            assert!(!json.contains(absent), "unexpected {absent} in {json}");
        }
        // Unknown fields and a missing purpose do not deserialize.
        let mut value = serde_json::to_value(signed(&upload())).unwrap();
        value["manifest"]["elevate"] = serde_json::json!(true);
        assert!(serde_json::from_value::<SignedTransferManifest>(value).is_err());
        let mut value = serde_json::to_value(signed(&upload())).unwrap();
        value["manifest"].as_object_mut().unwrap().remove("purpose");
        assert!(serde_json::from_value::<SignedTransferManifest>(value).is_err());
    }

    #[test]
    fn every_signed_field_is_inside_both_signatures() {
        // Tampering with any field after signing is a signature
        // failure. Scope fields are verified against the tampered
        // expectation so the scope check cannot mask the signature
        // check; purpose stays well-formed so it cannot mask it
        // either.
        let base = signed(&upload());
        let mut variants: Vec<(SignedTransferManifest, &str, &str)> = Vec::new();
        let mut tampered = base.clone();
        tampered.manifest.transfer_id = b64(&[8; 16]);
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.machine = "host-a".to_owned();
        variants.push((tampered, "host-a", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.user = "alice".to_owned();
        variants.push((tampered, "host-b", "alice"));
        let mut tampered = base.clone();
        tampered.manifest.path = "/home/egergo/other.txt".to_owned();
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.size = Some(999);
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.sha384 = Some(b64(&Sha384::digest(b"other file")));
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.mode = Some(0o777);
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.mode = None;
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.overwrite = true;
        variants.push((tampered, "host-b", "egergo"));
        let mut tampered = base.clone();
        tampered.manifest.purpose = "A different purpose entirely.".to_owned();
        variants.push((tampered, "host-b", "egergo"));
        for (tampered, machine, user) in variants {
            assert_eq!(
                verify_transfer_manifest(&session().verifying_key(), &tampered, machine, user),
                Err(TransferManifestError::Signature)
            );
        }
        // Flipping direction alone makes the manifest inconsistent
        // (an upload's size/hash on a download) and is refused as
        // malformed before signatures are even checked.
        let mut tampered = base;
        tampered.manifest.direction = TransferDirection::Download;
        assert_eq!(verify(&tampered), Err(TransferManifestError::Malformed));
    }

    #[test]
    fn wrong_session_key_halves_are_rejected() {
        let correct = session().verifying_key();
        let other = other_session().verifying_key();
        let wrong_keys = [
            SessionVerifyingKey {
                ed25519: other.ed25519,
                ml_dsa_65: session().verifying_key().ml_dsa_65,
            },
            SessionVerifyingKey {
                ed25519: correct.ed25519,
                ml_dsa_65: other.ml_dsa_65,
            },
            other_session().verifying_key(),
        ];
        for key in &wrong_keys {
            assert_eq!(
                verify_transfer_manifest(key, &signed(&upload()), "host-b", "egergo"),
                Err(TransferManifestError::Signature)
            );
        }
        // A manifest signed by a different session key entirely.
        let foreign = sign_transfer_manifest(&other_session(), &upload()).unwrap();
        assert_eq!(verify(&foreign), Err(TransferManifestError::Signature));
    }

    #[test]
    fn scope_mismatch_is_refused() {
        let signed = signed(&upload());
        let key = session().verifying_key();
        assert_eq!(
            verify_transfer_manifest(&key, &signed, "host-a", "egergo"),
            Err(TransferManifestError::ScopeMismatch)
        );
        assert_eq!(
            verify_transfer_manifest(&key, &signed, "host-b", "alice"),
            Err(TransferManifestError::ScopeMismatch)
        );
    }

    #[test]
    fn root_transfer_is_refused() {
        let mut manifest = upload();
        manifest.user = "root".to_owned();
        // Signing refuses early...
        assert_eq!(
            sign_transfer_manifest(&session(), &manifest),
            Err(TransferManifestError::RootRefused)
        );
        // ...and verification refuses even a validly signed root
        // manifest whose scope expectation is root itself.
        assert_eq!(
            verify_transfer_manifest(
                &session().verifying_key(),
                &signed_raw(&manifest),
                "host-b",
                "root"
            ),
            Err(TransferManifestError::RootRefused)
        );
        let mut manifest = download();
        manifest.user = "root".to_owned();
        assert_eq!(
            sign_transfer_manifest(&session(), &manifest),
            Err(TransferManifestError::RootRefused)
        );
    }

    #[test]
    fn malformed_manifests_are_refused_at_signing_and_verification() {
        let mut cases: Vec<TransferManifest> = Vec::new();
        let mut manifest = upload();
        manifest.transfer_id = b64(&[7; 15]);
        cases.push(manifest);
        let mut manifest = upload();
        manifest.transfer_id = "not base64url!".to_owned();
        cases.push(manifest);
        let mut manifest = upload();
        manifest.machine.clear();
        cases.push(manifest);
        let mut manifest = upload();
        manifest.user.clear();
        cases.push(manifest);
        for path in ["relative.txt", "", "/", "/home/egergo/", "/a\0b"] {
            let mut manifest = upload();
            manifest.path = path.to_owned();
            cases.push(manifest);
        }
        let mut manifest = upload();
        manifest.size = None;
        cases.push(manifest);
        let mut manifest = upload();
        manifest.sha384 = None;
        cases.push(manifest);
        let mut manifest = upload();
        manifest.sha384 = Some(b64(&[0; 32]));
        cases.push(manifest);
        let mut manifest = upload();
        manifest.mode = Some(0o1000);
        cases.push(manifest);
        let mut manifest = upload();
        manifest.mode = Some(0o100_644);
        cases.push(manifest);
        // Download asserting executor-side facts.
        let mut manifest = download();
        manifest.size = Some(1);
        cases.push(manifest);
        let mut manifest = download();
        manifest.sha384 = Some(b64(&Sha384::digest(FILE)));
        cases.push(manifest);
        let mut manifest = download();
        manifest.mode = Some(0o644);
        cases.push(manifest);
        let mut manifest = download();
        manifest.overwrite = true;
        cases.push(manifest);
        for manifest in cases {
            assert_eq!(
                sign_transfer_manifest(&session(), &manifest),
                Err(TransferManifestError::Malformed),
                "{manifest:?}"
            );
            assert_eq!(
                verify(&signed_raw(&manifest)),
                Err(TransferManifestError::Malformed),
                "{manifest:?}"
            );
        }
    }

    #[test]
    fn purpose_is_mandatory() {
        for purpose in ["", "   ", "two\nlines", "two\rlines"] {
            let mut manifest = upload();
            manifest.purpose = purpose.to_owned();
            assert_eq!(
                sign_transfer_manifest(&session(), &manifest),
                Err(TransferManifestError::Purpose)
            );
            assert_eq!(
                verify(&signed_raw(&manifest)),
                Err(TransferManifestError::Purpose)
            );
        }
        let mut manifest = upload();
        manifest.purpose = "x".repeat(crate::pop::MAX_PURPOSE_CHARS + 1);
        assert_eq!(
            sign_transfer_manifest(&session(), &manifest),
            Err(TransferManifestError::Purpose)
        );
        manifest.purpose = "x".repeat(crate::pop::MAX_PURPOSE_CHARS);
        assert_eq!(verify(&signed(&manifest)), Ok(()));
    }
}
