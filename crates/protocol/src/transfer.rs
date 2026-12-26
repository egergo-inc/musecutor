//! File-transfer start authentication and frame payloads (#58, #549).
//!
//! Upload authentication is one dual-signed manifest, not
//! per-chunk signatures: the ephemeral hybrid session key signs the
//! transfer ID, direction, machine, user, path, size, SHA-384, mode,
//! overwrite flag, and one-sentence purpose. Chunks then travel
//! inside the Noise channel carrying only transfer ID and offset,
//! and the whole-file hash is verified before the file lands at its
//! destination, so a tampering coordinator cannot land a wrong file.
//!
//! Download start is command-shaped instead (#549): the body is
//! only `{transfer_id, path, offset}` and a dual-signed proof of
//! possession binds it to the session `jti`, `POST`, the transfer
//! start route, and the one-sentence purpose, with the usual
//! freshness window and single-use nonce. Machine and user come
//! from the token claims; size and hash are executor-side facts
//! reported in the trailer after streaming. A captured download
//! start therefore cannot be replayed, unlike the manifest it
//! replaced. Continuation is a new start at a larger offset under
//! a fresh proof; the transfer ID is correlation and dedup only,
//! never authority by itself. The manifest remains upload-only
//! until the upload start takes the same shape.
//!
//! File transfer as root is refused in v1 (decided): a manifest
//! naming `root` is refused at signing and again at verification,
//! and a download whose claims name `root` is refused at both
//! verifiers, even when validly signed. The root helper executes
//! commands only and never receives file chunks.

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::{Signature as EdSignature, Signer};
use ml_dsa::{MlDsa65, Signature as MlSignature};
use serde::{Deserialize, Serialize};

use crate::pop::{ProofOfPossession, SessionSigningKey, SessionVerifyingKey, validate_purpose};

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

/// One upload as forwarded to the executor: the capability
/// token, the dual-signed manifest, and the session public keys
/// (bound to the token by its `cnf` thumbprint, checked by the
/// executor alongside the JWT, exactly as for a command). The
/// coordinator is a courier, never an authority on scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferRequest {
    /// Dual-signed capability token (JWS General JSON).
    pub token: String,
    /// Dual-signed transfer manifest.
    pub signed_manifest: SignedTransferManifest,
    /// Session Ed25519 public key, base64url. Bound by token `cnf`.
    pub session_ed25519_public_key: String,
    /// Session ML-DSA-65 public key, base64url. Bound by token `cnf`.
    pub session_ml_dsa_65_public_key: String,
}

/// Route a download start proof is bound to, exactly like a
/// command proof binds its route.
pub const TRANSFER_START_PATH: &str = "/v1/transfers";

/// Body of one download start (#549): the whole signed
/// agreement, hashed into the proof of possession. Offset is
/// the receiver's durably received byte count, so continuation
/// after an interruption is a fresh start naming the larger
/// offset under a fresh proof.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadStart {
    /// Client-generated transfer identifier, unpadded base64url
    /// for at least [`MIN_TRANSFER_ID_LEN`] random bytes.
    /// Correlation and dedup only, never authority.
    pub transfer_id: String,
    /// Absolute path of the single regular file on the executor.
    pub path: String,
    /// Byte offset to stream from: `0` fresh, the retained
    /// temp length on resume.
    pub offset: u64,
}

impl DownloadStart {
    /// Canonical bytes the proof of possession hashes: the
    /// struct's own JSON serialization, so client, coordinator,
    /// and executor hash identical bytes for identical fields.
    ///
    /// # Errors
    ///
    /// Returns [`TransferManifestError::Malformed`] if
    /// serialization fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TransferManifestError> {
        serde_json::to_vec(self).map_err(|_| TransferManifestError::Malformed)
    }
}

/// Structural validation of a download start body. This does
/// not authenticate it; the proof of possession does, and the
/// verifiers check the claims scope (including the root
/// refusal) separately.
///
/// # Errors
///
/// Returns [`TransferManifestError::Malformed`] for a short or
/// undecodable transfer ID or a non-absolute, root, trailing-
/// slash, or NUL-carrying path.
pub fn validate_download_start(start: &DownloadStart) -> Result<(), TransferManifestError> {
    if unb64(&start.transfer_id)?.len() < MIN_TRANSFER_ID_LEN {
        return Err(TransferManifestError::Malformed);
    }
    if !start.path.starts_with('/')
        || start.path == "/"
        || start.path.ends_with('/')
        || start.path.contains('\0')
    {
        return Err(TransferManifestError::Malformed);
    }
    Ok(())
}

/// One download as presented to the coordinator and forwarded
/// to the executor: the capability token, the dual-signed
/// proof of possession over the [`DownloadStart`] body, and
/// the session public keys (bound to the token by its `cnf`
/// thumbprint, checked alongside the JWT, exactly as for a
/// command). The coordinator is a courier, never an authority
/// on scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadRequest {
    /// Dual-signed capability token (JWS General JSON).
    pub token: String,
    /// Dual-signed proof of possession over `body`.
    pub proof: ProofOfPossession,
    /// The download start body the proof hashes.
    pub body: DownloadStart,
    /// Session Ed25519 public key, base64url. Bound by token `cnf`.
    pub session_ed25519_public_key: String,
    /// Session ML-DSA-65 public key, base64url. Bound by token `cnf`.
    pub session_ml_dsa_65_public_key: String,
}

/// One file-transfer chunk inside the Noise channel. Chunks carry
/// only the transfer ID and byte offset: authentication is the
/// verified start sent once at transfer start, and the whole-file
/// SHA-384 is verified before the file lands, so a chunk needs no
/// signature of its own. The offset is the dedup and resume key
/// (#181): a duplicate carries an already-seen offset, a gap is
/// answered with an acknowledgement naming the expected offset.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferChunk {
    /// Transfer this chunk belongs to, from the verified start.
    pub transfer_id: String,
    /// Byte offset of this chunk within the file, starting at 0.
    pub offset: u64,
    /// Chunk bytes, unpadded base64url (binary-safe), at most
    /// [`crate::chunking::CHUNK_RAW_BYTES`] raw bytes so the
    /// enclosing channel frame fits the frame cap.
    pub data: String,
}

impl TransferChunk {
    /// Build a chunk from raw bytes at `offset` within the file.
    #[must_use]
    pub fn new(transfer_id: String, offset: u64, data: &[u8]) -> Self {
        Self {
            transfer_id,
            offset,
            data: b64(data),
        }
    }

    /// Decode the chunk bytes, refusing anything over the raw
    /// chunk cap so a peer cannot make the receiver buffer an
    /// unbounded chunk.
    ///
    /// # Errors
    ///
    /// Returns [`TransferManifestError::Malformed`] when `data` is
    /// not unpadded base64url or decodes past the chunk cap.
    pub fn data_bytes(&self) -> Result<Vec<u8>, TransferManifestError> {
        let bytes = unb64(&self.data)?;
        if bytes.len() > crate::chunking::CHUNK_RAW_BYTES {
            return Err(TransferManifestError::Malformed);
        }
        Ok(bytes)
    }

    /// Offset one past this chunk's last byte, or `None` when the
    /// data does not decode, exceeds the cap, or the offset
    /// arithmetic overflows.
    #[must_use]
    pub fn next_offset(&self) -> Option<u64> {
        let len = u64::try_from(self.data_bytes().ok()?.len()).ok()?;
        self.offset.checked_add(len)
    }
}

/// Receiver acknowledgement for one transfer: every byte below
/// `next_offset` is durably received, so after a channel drop the
/// sender resumes from `next_offset` and the receiver dedups
/// anything below it. A gap is answered with the expected offset,
/// never past it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferAck {
    /// Transfer being acknowledged.
    pub transfer_id: String,
    /// Offset one past the last acknowledged byte.
    pub next_offset: u64,
}

/// End-of-transfer trailer: the actual size and whole-file
/// SHA-384. For a download the executor reports both after
/// streaming (the start cannot know them) and the client
/// verifies before renaming; for an upload the executor confirms
/// the landed file matches the manifest it verified.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferTrailer {
    /// Transfer this trailer ends.
    pub transfer_id: String,
    /// Total file size in bytes.
    pub size: u64,
    /// Unpadded base64url SHA-384 of the whole file.
    pub sha384: String,
}

impl TransferTrailer {
    /// Whether the trailer hash is well-formed: unpadded base64url
    /// for exactly [`SHA384_LEN`] bytes.
    #[must_use]
    pub fn sha384_well_formed(&self) -> bool {
        unb64(&self.sha384).is_ok_and(|bytes| bytes.len() == SHA384_LEN)
    }
}

/// Why a transfer was aborted before completion. The receiver
/// deletes its retained temp file on abort; resume is only for
/// channel drops, never for an aborted transfer.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferAbortReason {
    /// The client disconnected or cancelled explicitly.
    Cancelled,
    /// Purpose missing, empty, multi-line, or over the cap.
    PurposeInvalid,
    /// File transfer as root is refused.
    RootRefused,
    /// Path is not one absolute regular-file path.
    PathInvalid,
    /// Permission mode exceeds `0o777`.
    ModeInvalid,
    /// Destination parent directory is missing or not a
    /// directory; nothing creates directories.
    ParentMissing,
    /// Source path does not exist on the executor.
    PathNotFound,
    /// Destination exists and overwrite was not explicit.
    DestinationExists,
    /// Declared or streamed size exceeds the executor cap.
    SizeCapExceeded,
    /// Executor has no transfer limits configured, so every
    /// transfer is refused.
    TransfersNotConfigured,
    /// Executor concurrency cap for transfers is reached.
    ConcurrencyLimit,
    /// Path exists but is not a regular file (or is a link).
    NotRegularFile,
    /// Local policy or protocol violation without a more
    /// specific enumerated reason.
    Policy,
    /// The whole-file hash did not match at completion.
    HashMismatch,
    /// The file changed while it was being read for download.
    ChangedWhileReading,
    /// An I/O error ended the transfer.
    Io,
}

impl TransferAbortReason {
    /// Stable `snake_case` wire code, matching the serialized
    /// form; clients print it verbatim so an operator (or an
    /// LLM) can branch on it without parsing prose.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::PurposeInvalid => "purpose_invalid",
            Self::RootRefused => "root_refused",
            Self::PathInvalid => "path_invalid",
            Self::ModeInvalid => "mode_invalid",
            Self::ParentMissing => "parent_missing",
            Self::PathNotFound => "path_not_found",
            Self::DestinationExists => "destination_exists",
            Self::SizeCapExceeded => "size_cap_exceeded",
            Self::TransfersNotConfigured => "transfers_not_configured",
            Self::ConcurrencyLimit => "concurrency_limit",
            Self::NotRegularFile => "not_regular_file",
            Self::Policy => "policy",
            Self::HashMismatch => "hash_mismatch",
            Self::ChangedWhileReading => "changed_while_reading",
            Self::Io => "io",
        }
    }

    /// Operator message naming the cause and, where one
    /// exists, the remedy. Never carries path or file
    /// content; the caller already knows what it asked for.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled: the client disconnected or cancelled",
            Self::PurposeInvalid => {
                "purpose_invalid: purpose must be one non-empty line within the length cap; shorten it and retry"
            }
            Self::RootRefused => {
                "root_refused: file transfer as root is refused; use a session for the file-owning user"
            }
            Self::PathInvalid => {
                "path_invalid: path must be one absolute regular-file path; fix the path and retry"
            }
            Self::ModeInvalid => {
                "mode_invalid: mode must be octal permission bits at most 777; fix --mode and retry"
            }
            Self::ParentMissing => {
                "parent_missing: destination parent directory does not exist; create it first, nothing creates directories"
            }
            Self::PathNotFound => {
                "path_not_found: source path does not exist on the executor; check the path and retry"
            }
            Self::DestinationExists => {
                "destination_exists: destination exists; pass --overwrite to replace it"
            }
            Self::SizeCapExceeded => {
                "size_cap_exceeded: file exceeds the executor transfer size cap; split it or raise the executor limit"
            }
            Self::TransfersNotConfigured => {
                "transfers_not_configured: executor has no transfer limits configured; configure transfer limits on the executor"
            }
            Self::ConcurrencyLimit => {
                "concurrency_limit: executor transfer concurrency cap reached; retry when a transfer finishes"
            }
            Self::NotRegularFile => {
                "not_regular_file: path is not a regular file (or is a symbolic link); name the file directly"
            }
            Self::Policy => "policy: refused by executor local policy",
            Self::HashMismatch => "hash_mismatch: received bytes do not match the signed SHA-384",
            Self::ChangedWhileReading => {
                "changed_while_reading: file changed while being read; retry"
            }
            Self::Io => "io: filesystem I/O failed on the executor",
        }
    }
}

/// Why manifest creation or verification failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferManifestError {
    /// Purpose is missing, empty, multi-line, or too long.
    Purpose,
    /// Manifest fields are malformed or inconsistent with the
    /// direction.
    Malformed,
    /// Path is not one absolute regular-file path.
    PathInvalid,
    /// Permission mode exceeds [`MAX_TRANSFER_MODE`].
    ModeInvalid,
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
        return Err(TransferManifestError::PathInvalid);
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
                return Err(TransferManifestError::ModeInvalid);
            }
        }
        TransferDirection::Download => {
            // Download start is a command-shaped proof, not a
            // manifest (#549). A download-direction manifest is
            // malformed at signing and at verification, so the
            // replayable signed start cannot come back through
            // the upload shape.
            return Err(TransferManifestError::Malformed);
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
            user: "carol".to_owned(),
            path: "/home/carol/report.txt".to_owned(),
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
        verify_transfer_manifest(&session().verifying_key(), signed, "host-b", "carol")
    }

    #[test]
    fn upload_round_trip_and_download_manifest_refused() {
        assert_eq!(verify(&signed(&upload())), Ok(()));
        // Download start is a command-shaped proof (#549): a
        // download-direction manifest refuses at signing and at
        // verification even when validly signed.
        assert_eq!(
            sign_transfer_manifest(&session(), &download()),
            Err(TransferManifestError::Malformed)
        );
        assert_eq!(
            verify(&signed_raw(&download())),
            Err(TransferManifestError::Malformed)
        );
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
        // Absent means false for overwrite.
        assert!(!json.contains("\"overwrite\""));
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
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.machine = "host-a".to_owned();
        variants.push((tampered, "host-a", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.user = "alice".to_owned();
        variants.push((tampered, "host-b", "alice"));
        let mut tampered = base.clone();
        tampered.manifest.path = "/home/carol/other.txt".to_owned();
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.size = Some(999);
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.sha384 = Some(b64(&Sha384::digest(b"other file")));
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.mode = Some(0o777);
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.mode = None;
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.overwrite = true;
        variants.push((tampered, "host-b", "carol"));
        let mut tampered = base.clone();
        tampered.manifest.purpose = "A different purpose entirely.".to_owned();
        variants.push((tampered, "host-b", "carol"));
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
                verify_transfer_manifest(key, &signed(&upload()), "host-b", "carol"),
                Err(TransferManifestError::Signature)
            );
        }
        // A manifest signed by a different session key entirely.
        let foreign = sign_transfer_manifest(&other_session(), &upload()).unwrap();
        assert_eq!(verify(&foreign), Err(TransferManifestError::Signature));
    }

    #[test]
    fn malformed_signature_encodings_on_either_half_are_rejected() {
        // Mirrors the JWS verifier negatives (#205): every malformed
        // encoding on either half collapses to the same signature
        // error, so the response does not reveal which half failed.
        for half in [0, 1] {
            let original = if half == 0 {
                signed(&upload()).ed25519_signature
            } else {
                signed(&upload()).ml_dsa_65_signature
            };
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
                let mut tampered = signed(&upload());
                if half == 0 {
                    tampered.ed25519_signature = signature;
                } else {
                    tampered.ml_dsa_65_signature = signature;
                }
                assert_eq!(
                    verify(&tampered),
                    Err(TransferManifestError::Signature),
                    "half={half}"
                );
            }
        }
    }

    #[test]
    fn swapped_and_transplanted_signature_halves_are_rejected() {
        // Halves swapped between the two fields.
        let mut swapped = signed(&upload());
        std::mem::swap(
            &mut swapped.ed25519_signature,
            &mut swapped.ml_dsa_65_signature,
        );
        assert_eq!(verify(&swapped), Err(TransferManifestError::Signature));
        // One half transplanted from a manifest over the identical
        // payload signed by a different session key: neither half
        // alone is sufficient, the combination rule is AND.
        let foreign = sign_transfer_manifest(&other_session(), &upload()).unwrap();
        let mut ed_transplanted = signed(&upload());
        ed_transplanted.ed25519_signature = foreign.ed25519_signature;
        let mut ml_transplanted = signed(&upload());
        ml_transplanted.ml_dsa_65_signature = foreign.ml_dsa_65_signature;
        for tampered in [ed_transplanted, ml_transplanted] {
            assert_eq!(verify(&tampered), Err(TransferManifestError::Signature));
        }
    }

    #[test]
    fn scope_mismatch_is_refused() {
        let signed = signed(&upload());
        let key = session().verifying_key();
        assert_eq!(
            verify_transfer_manifest(&key, &signed, "host-a", "carol"),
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
        // A root download manifest is malformed before the root
        // check: downloads do not use manifests at all (#549).
        let mut manifest = download();
        manifest.user = "root".to_owned();
        assert_eq!(
            sign_transfer_manifest(&session(), &manifest),
            Err(TransferManifestError::Malformed)
        );
    }

    #[test]
    fn malformed_manifests_are_refused_at_signing_and_verification() {
        let mut cases: Vec<(TransferManifest, TransferManifestError)> = Vec::new();
        let mut manifest = upload();
        manifest.transfer_id = b64(&[7; 15]);
        cases.push((manifest, TransferManifestError::Malformed));
        let mut manifest = upload();
        manifest.transfer_id = "not base64url!".to_owned();
        cases.push((manifest, TransferManifestError::Malformed));
        let mut manifest = upload();
        manifest.machine.clear();
        cases.push((manifest, TransferManifestError::Malformed));
        let mut manifest = upload();
        manifest.user.clear();
        cases.push((manifest, TransferManifestError::Malformed));
        for path in ["relative.txt", "", "/", "/home/carol/", "/a\0b"] {
            let mut manifest = upload();
            manifest.path = path.to_owned();
            cases.push((manifest, TransferManifestError::PathInvalid));
        }
        let mut manifest = upload();
        manifest.size = None;
        cases.push((manifest, TransferManifestError::Malformed));
        let mut manifest = upload();
        manifest.sha384 = None;
        cases.push((manifest, TransferManifestError::Malformed));
        let mut manifest = upload();
        manifest.sha384 = Some(b64(&[0; 32]));
        cases.push((manifest, TransferManifestError::Malformed));
        let mut manifest = upload();
        manifest.mode = Some(0o1000);
        cases.push((manifest, TransferManifestError::ModeInvalid));
        let mut manifest = upload();
        manifest.mode = Some(0o100_644);
        cases.push((manifest, TransferManifestError::ModeInvalid));
        // Any download-direction manifest (#549).
        cases.push((download(), TransferManifestError::Malformed));
        for (manifest, expected) in cases {
            assert_eq!(
                sign_transfer_manifest(&session(), &manifest),
                Err(expected),
                "{manifest:?}"
            );
            assert_eq!(
                verify(&signed_raw(&manifest)),
                Err(expected),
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

    #[test]
    fn download_start_shape_and_validation() {
        let start = DownloadStart {
            transfer_id: b64(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            offset: 41,
        };
        assert_eq!(validate_download_start(&start), Ok(()));
        // Canonical bytes are the exact JSON the proof hashes.
        assert_eq!(
            start.canonical_bytes().unwrap(),
            format!(
                "{{\"transfer_id\":\"{}\",\"path\":\"/home/carol/report.txt\",\"offset\":41}}",
                start.transfer_id
            )
            .into_bytes()
        );
        for bad in [
            DownloadStart {
                transfer_id: b64(&[7; 15]),
                ..start.clone()
            },
            DownloadStart {
                path: "relative.txt".to_owned(),
                ..start.clone()
            },
            DownloadStart {
                path: "/".to_owned(),
                ..start.clone()
            },
            DownloadStart {
                path: "/home/carol/".to_owned(),
                ..start.clone()
            },
        ] {
            assert_eq!(
                validate_download_start(&bad),
                Err(TransferManifestError::Malformed)
            );
        }
        // Unknown fields do not deserialize.
        assert!(
            serde_json::from_str::<DownloadStart>(
                r#"{"transfer_id":"x","path":"/a","offset":0,"size":1}"#
            )
            .is_err()
        );
    }

    #[test]
    fn transfer_frames_round_trip_and_reject_unknown_fields() {
        let chunk = TransferChunk::new(b64(&[7; 16]), 5, b"hello");
        assert_eq!(chunk.data_bytes().unwrap(), b"hello");
        assert_eq!(chunk.next_offset(), Some(10));
        let back: TransferChunk =
            serde_json::from_str(&serde_json::to_string(&chunk).unwrap()).unwrap();
        assert_eq!(back, chunk);
        assert!(
            serde_json::from_str::<TransferChunk>(
                r#"{"transfer_id":"x","offset":0,"data":"","extra":1}"#
            )
            .is_err()
        );

        let ack = TransferAck {
            transfer_id: b64(&[7; 16]),
            next_offset: 10,
        };
        let back: TransferAck =
            serde_json::from_str(&serde_json::to_string(&ack).unwrap()).unwrap();
        assert_eq!(back, ack);

        let trailer = TransferTrailer {
            transfer_id: b64(&[7; 16]),
            size: 5,
            sha384: b64(&Sha384::digest(b"hello")),
        };
        assert!(trailer.sha384_well_formed());
        let back: TransferTrailer =
            serde_json::from_str(&serde_json::to_string(&trailer).unwrap()).unwrap();
        assert_eq!(back, trailer);
        let bad = TransferTrailer {
            sha384: b64(&[0; 32]),
            ..trailer
        };
        assert!(!bad.sha384_well_formed());

        for (reason, json) in [
            (TransferAbortReason::Cancelled, "\"cancelled\""),
            (TransferAbortReason::PurposeInvalid, "\"purpose_invalid\""),
            (TransferAbortReason::RootRefused, "\"root_refused\""),
            (TransferAbortReason::PathInvalid, "\"path_invalid\""),
            (TransferAbortReason::ModeInvalid, "\"mode_invalid\""),
            (TransferAbortReason::ParentMissing, "\"parent_missing\""),
            (TransferAbortReason::PathNotFound, "\"path_not_found\""),
            (
                TransferAbortReason::DestinationExists,
                "\"destination_exists\"",
            ),
            (
                TransferAbortReason::SizeCapExceeded,
                "\"size_cap_exceeded\"",
            ),
            (
                TransferAbortReason::TransfersNotConfigured,
                "\"transfers_not_configured\"",
            ),
            (
                TransferAbortReason::ConcurrencyLimit,
                "\"concurrency_limit\"",
            ),
            (TransferAbortReason::NotRegularFile, "\"not_regular_file\""),
            (TransferAbortReason::Policy, "\"policy\""),
            (TransferAbortReason::HashMismatch, "\"hash_mismatch\""),
            (
                TransferAbortReason::ChangedWhileReading,
                "\"changed_while_reading\"",
            ),
            (TransferAbortReason::Io, "\"io\""),
        ] {
            assert_eq!(serde_json::to_string(&reason).unwrap(), json);
            assert_eq!(reason.code(), json.trim_matches('"'));
            assert!(reason.message().starts_with(reason.code()));
            assert_eq!(
                serde_json::from_str::<TransferAbortReason>(json).unwrap(),
                reason
            );
        }
    }

    #[test]
    fn oversized_or_undecodable_chunk_data_is_refused() {
        let oversized = TransferChunk::new(
            b64(&[7; 16]),
            0,
            &vec![0_u8; crate::chunking::CHUNK_RAW_BYTES + 1],
        );
        assert_eq!(
            oversized.data_bytes(),
            Err(TransferManifestError::Malformed)
        );
        assert_eq!(oversized.next_offset(), None);

        let undecodable = TransferChunk {
            transfer_id: b64(&[7; 16]),
            offset: 0,
            data: "not base64url!".to_owned(),
        };
        assert_eq!(
            undecodable.data_bytes(),
            Err(TransferManifestError::Malformed)
        );
        assert_eq!(undecodable.next_offset(), None);
    }
}
