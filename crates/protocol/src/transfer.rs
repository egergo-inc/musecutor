//! File-transfer start authentication and frame payloads (#58, #549, #550).
//!
//! Both directions start command-shaped: the body is the whole
//! signed agreement and a dual-signed proof of possession binds
//! it to the session `jti`, `POST`, the transfer start route,
//! and the one-sentence purpose, with the usual freshness
//! window and single-use nonce. Download body is
//! `{transfer_id, path, offset}`; upload body is
//! `{transfer_id, path, size, sha384, mode, overwrite}`.
//! Machine and user come from the token claims. A captured
//! start therefore cannot be replayed in either direction.
//! Continuation is a new start under a fresh proof (download
//! at a larger offset, upload re-presenting the identical
//! body, under a fresh session too); the transfer ID is
//! correlation and dedup only, never authority by itself.
//! Chunks then travel inside the Noise channel carrying only
//! transfer ID and offset, and the whole-file hash is
//! verified before an upload lands at its destination, so a
//! tampering coordinator cannot land a wrong file. No signed
//! manifest format remains: token and proof are the only
//! signed objects.
//!
//! File transfer as root is refused in v1 (decided): a start
//! whose claims name `root` is refused at both verifiers, even
//! when validly signed. The root helper executes commands
//! only and never receives file chunks.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};

use crate::pop::ProofOfPossession;
/// Minimum transfer-ID length in bytes, before base64url encoding.
/// The client generates the ID; resume is by transfer ID plus
/// offset, so the ID must be unguessable enough that another
/// session cannot claim the retained upload temp file.
pub const MIN_TRANSFER_ID_LEN: usize = 16;
/// Maximum transfer-ID length in bytes, before base64url
/// encoding (#704). The client generates 16 bytes; the cap
/// leaves headroom while keeping every frame carrying the ID
/// (start, chunk, ack, trailer) inside the channel frame cap.
pub const MAX_TRANSFER_ID_LEN: usize = 32;
/// Maximum transfer path length in bytes (#704): the usual
/// `PATH_MAX`, and small enough that a start frame carrying
/// the path stays inside the channel frame cap.
pub const MAX_TRANSFER_PATH_BYTES: usize = 4096;
/// SHA-384 digest length in bytes.
pub const SHA384_LEN: usize = 48;
/// Largest accepted upload mode: permission bits only. Setuid,
/// setgid, and sticky bits are refused; ownership is the executor
/// user, so a transferred file never needs them.
pub const MAX_TRANSFER_MODE: u32 = 0o777;

/// Landed mode for a transfer naming no mode: `0o666` masked
/// by the process umask, read from `/proc/self/status`
/// without creating a group/other-readable temp file to
/// capture it and without the process-global race of the
/// `umask(2)` set-and-restore dance (#686). Falls back to
/// owner-only `0o600` when the umask cannot be read, never
/// wider than the umask would have produced.
#[must_use]
pub fn umask_landed_mode() -> u32 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| parse_umask_landed_mode(&status))
        .unwrap_or(0o600)
}

fn parse_umask_landed_mode(status: &str) -> Option<u32> {
    let line = status.lines().find(|line| line.starts_with("Umask:"))?;
    let umask = u32::from_str_radix(line["Umask:".len()..].trim(), 8).ok()?;
    Some(0o666 & !umask)
}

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

/// Route a transfer start proof is bound to, exactly like a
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
    /// for [`MIN_TRANSFER_ID_LEN`]..=[`MAX_TRANSFER_ID_LEN`] random bytes.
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
    /// Returns [`TransferStartError::Malformed`] if
    /// serialization fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TransferStartError> {
        serde_json::to_vec(self).map_err(|_| TransferStartError::Malformed)
    }
}

/// Validate one transfer ID (#704): canonical unpadded
/// base64url decoding to [`MIN_TRANSFER_ID_LEN`]..=
/// [`MAX_TRANSFER_ID_LEN`] bytes. The encoded-length check
/// runs before decoding, so a multi-KB ID is refused without
/// allocating its decode, and re-encoding rejects
/// non-canonical variants (padding, non-zero trailing bits).
///
/// # Errors
///
/// Returns [`TransferStartError::Malformed`] for any ID
/// outside that shape.
pub fn validate_transfer_id(transfer_id: &str) -> Result<(), TransferStartError> {
    // 32 bytes encode to 43 unpadded base64url characters.
    if transfer_id.len() > 43 {
        return Err(TransferStartError::Malformed);
    }
    let decoded = unb64(transfer_id)?;
    if !(MIN_TRANSFER_ID_LEN..=MAX_TRANSFER_ID_LEN).contains(&decoded.len())
        || b64(&decoded) != transfer_id
    {
        return Err(TransferStartError::Malformed);
    }
    Ok(())
}

fn validate_transfer_path(path: &str) -> Result<(), TransferStartError> {
    if path.len() > MAX_TRANSFER_PATH_BYTES
        || !path.starts_with('/')
        || path == "/"
        || path.ends_with('/')
        || path.contains('\0')
    {
        return Err(TransferStartError::PathInvalid);
    }
    Ok(())
}

/// Structural validation of a download start body. This does
/// not authenticate it; the proof of possession does, and the
/// verifiers check the claims scope (including the root
/// refusal) separately.
///
/// # Errors
///
/// Returns [`TransferStartError::Malformed`] for a transfer
/// ID outside [`validate_transfer_id`]'s shape and
/// [`TransferStartError::PathInvalid`] for a path over
/// [`MAX_TRANSFER_PATH_BYTES`] or non-absolute, root,
/// trailing-slash, or NUL-carrying. Both bounds are checked
/// before proof verification at every verifier, so an
/// oversized start refuses with an enumerated reason and
/// never burns the proof nonce (#704).
pub fn validate_download_start(start: &DownloadStart) -> Result<(), TransferStartError> {
    validate_transfer_id(&start.transfer_id)?;
    validate_transfer_path(&start.path)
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

/// Body of one upload start (#550): the whole signed
/// agreement, hashed into the proof of possession. Resume
/// re-presents the identical body under a fresh proof, under
/// a fresh session too; a changed body under a retained
/// transfer ID is refused, never merged into the retained
/// temp file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UploadStart {
    /// Client-generated transfer identifier, unpadded base64url
    /// for [`MIN_TRANSFER_ID_LEN`]..=[`MAX_TRANSFER_ID_LEN`] random bytes.
    /// Correlation and dedup only, never authority.
    pub transfer_id: String,
    /// Absolute path of the single regular file on the executor.
    pub path: String,
    /// Total file size in bytes.
    pub size: u64,
    /// Unpadded base64url SHA-384 of the whole file.
    pub sha384: String,
    /// Permission bits for the landed file, at most
    /// [`MAX_TRANSFER_MODE`]. Absent means the executor umask
    /// decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Whether the upload may replace an existing file at
    /// `path`. Default refuse: absent means false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overwrite: bool,
}

impl UploadStart {
    /// Canonical bytes the proof of possession hashes: the
    /// struct's own JSON serialization, so client, coordinator,
    /// and executor hash identical bytes for identical fields.
    ///
    /// # Errors
    ///
    /// Returns [`TransferStartError::Malformed`] if
    /// serialization fails.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TransferStartError> {
        serde_json::to_vec(self).map_err(|_| TransferStartError::Malformed)
    }
}

/// Structural validation of an upload start body. This does
/// not authenticate it; the proof of possession does, and the
/// verifiers check the claims scope (including the root
/// refusal) separately.
///
/// # Errors
///
/// Returns [`TransferStartError::PathInvalid`] for a path
/// over [`MAX_TRANSFER_PATH_BYTES`] or non-absolute, root,
/// trailing-slash, or NUL-carrying,
/// [`TransferStartError::ModeInvalid`] for a mode past
/// [`MAX_TRANSFER_MODE`], and
/// [`TransferStartError::Malformed`] for a transfer ID
/// outside [`validate_transfer_id`]'s shape or a SHA-384
/// that is not exactly [`SHA384_LEN`] bytes. Bounds are
/// checked before proof verification at every verifier, so
/// an oversized start never burns the proof nonce (#704).
pub fn validate_upload_start(start: &UploadStart) -> Result<(), TransferStartError> {
    validate_transfer_id(&start.transfer_id)?;
    validate_transfer_path(&start.path)?;
    if unb64(&start.sha384)?.len() != SHA384_LEN {
        return Err(TransferStartError::Malformed);
    }
    if start.mode.is_some_and(|mode| mode > MAX_TRANSFER_MODE) {
        return Err(TransferStartError::ModeInvalid);
    }
    Ok(())
}

/// One upload as presented to the coordinator and forwarded
/// to the executor: the capability token, the dual-signed
/// proof of possession over the [`UploadStart`] body, and
/// the session public keys (bound to the token by its `cnf`
/// thumbprint, checked alongside the JWT, exactly as for a
/// command). The coordinator is a courier, never an authority
/// on scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UploadRequest {
    /// Dual-signed capability token (JWS General JSON).
    pub token: String,
    /// Dual-signed proof of possession over `body`.
    pub proof: ProofOfPossession,
    /// The upload start body the proof hashes.
    pub body: UploadStart,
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
    ///
    /// # Panics
    ///
    /// Panics when `data` exceeds the raw chunk cap: a chunk
    /// that cannot fit the enclosing channel frame is a
    /// programming error at construction, not a wire value
    /// (#708).
    #[must_use]
    pub fn new(transfer_id: String, offset: u64, data: &[u8]) -> Self {
        assert!(
            data.len() <= crate::chunking::CHUNK_RAW_BYTES,
            "transfer chunk exceeds the raw chunk cap"
        );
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
    /// Returns [`TransferStartError::Malformed`] when `data` is
    /// not unpadded base64url or decodes past the chunk cap.
    pub fn data_bytes(&self) -> Result<Vec<u8>, TransferStartError> {
        // Encoded-length check before decoding (#708): an
        // oversized payload is refused without allocating its
        // decode, so the cap is provided by this function and
        // not by whatever frame or body cap carried it here.
        if self.data.len() > crate::chunking::MAX_CHUNK_DATA_CHARS {
            return Err(TransferStartError::Malformed);
        }
        let bytes = unb64(&self.data)?;
        if bytes.len() > crate::chunking::CHUNK_RAW_BYTES {
            return Err(TransferStartError::Malformed);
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
/// the landed file matches the start body it verified.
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
    /// A retained upload under this transfer ID was admitted
    /// with a different start body (hash, size, path, mode,
    /// or overwrite); the retained temp file is kept.
    TransferIdConflict,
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
            Self::TransferIdConflict => "transfer_id_conflict",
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
            Self::HashMismatch => {
                "hash_mismatch: received bytes do not match the start body SHA-384"
            }
            Self::ChangedWhileReading => {
                "changed_while_reading: file changed while being read; retry"
            }
            Self::Io => "io: filesystem I/O failed on the executor",
            Self::TransferIdConflict => {
                "transfer_id_conflict: a retained upload under this transfer ID was admitted with a different file; use a fresh transfer ID (the retained temp file is kept for the original upload)"
            }
        }
    }
}

/// Why transfer start body validation failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferStartError {
    /// Start body fields are malformed.
    Malformed,
    /// Path is not one absolute regular-file path.
    PathInvalid,
    /// Permission mode exceeds [`MAX_TRANSFER_MODE`].
    ModeInvalid,
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, TransferStartError> {
    Base64UrlUnpadded::decode_vec(text).map_err(|_| TransferStartError::Malformed)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha384};

    use super::*;

    const FILE: &[u8] = b"hello musecutor\n";

    fn upload() -> UploadStart {
        UploadStart {
            transfer_id: b64(&[7; 16]),
            path: "/home/carol/report.txt".to_owned(),
            size: u64::try_from(FILE.len()).unwrap(),
            sha384: b64(&Sha384::digest(FILE)),
            mode: Some(0o640),
            overwrite: false,
        }
    }

    #[test]
    fn upload_start_shape_and_validation() {
        assert_eq!(validate_upload_start(&upload()), Ok(()));
        // Exact JSON shape: absent mode and false overwrite
        // are omitted, unknown fields do not deserialize.
        let json = serde_json::to_string(&upload()).unwrap();
        for field in [
            "\"transfer_id\"",
            "\"path\"",
            "\"size\"",
            "\"sha384\"",
            "\"mode\"",
        ] {
            assert!(json.contains(field), "missing {field} in {json}");
        }
        assert!(!json.contains("\"overwrite\""));
        assert!(!json.contains("\"purpose\""));
        assert!(!json.contains("\"machine\""));
        let mut value = serde_json::to_value(upload()).unwrap();
        value["elevate"] = serde_json::json!(true);
        assert!(serde_json::from_value::<UploadStart>(value).is_err());
        // Canonical bytes are the struct JSON, stable for the
        // proof hash on all three sides.
        assert_eq!(
            upload().canonical_bytes().unwrap(),
            serde_json::to_vec(&upload()).unwrap()
        );
        // Mode absent (executor umask), explicit overwrite,
        // and zero-byte uploads are ordinary.
        let mut start = upload();
        start.mode = None;
        start.overwrite = true;
        assert_eq!(validate_upload_start(&start), Ok(()));
        let mut start = upload();
        start.size = 0;
        start.sha384 = b64(&Sha384::digest(b""));
        assert_eq!(validate_upload_start(&start), Ok(()));
    }

    #[test]
    fn malformed_upload_starts_are_refused() {
        let cases: Vec<(UploadStart, TransferStartError)> = vec![
            (
                UploadStart {
                    transfer_id: b64(&[7; 8]),
                    ..upload()
                },
                TransferStartError::Malformed,
            ),
            (
                UploadStart {
                    transfer_id: "not!base64".to_owned(),
                    ..upload()
                },
                TransferStartError::Malformed,
            ),
            (
                UploadStart {
                    path: "relative.txt".to_owned(),
                    ..upload()
                },
                TransferStartError::PathInvalid,
            ),
            (
                UploadStart {
                    path: "/".to_owned(),
                    ..upload()
                },
                TransferStartError::PathInvalid,
            ),
            (
                UploadStart {
                    path: "/home/carol/".to_owned(),
                    ..upload()
                },
                TransferStartError::PathInvalid,
            ),
            (
                UploadStart {
                    sha384: b64(&[1; 32]),
                    ..upload()
                },
                TransferStartError::Malformed,
            ),
            (
                UploadStart {
                    mode: Some(0o1000),
                    ..upload()
                },
                TransferStartError::ModeInvalid,
            ),
            (
                UploadStart {
                    mode: Some(0o7777),
                    ..upload()
                },
                TransferStartError::ModeInvalid,
            ),
        ];
        for (start, expected) in cases {
            assert_eq!(validate_upload_start(&start), Err(expected), "{start:?}");
        }
    }

    #[test]
    fn transfer_id_and_path_bounds_are_exact() {
        // ID boundaries: 15/33 bytes refuse, 16/32 accept, for
        // both start bodies; a multi-KB ID refuses by encoded
        // length, and non-canonical variants refuse.
        for (len, ok) in [(15, false), (16, true), (32, true), (33, false)] {
            let id = b64(&vec![7_u8; len]);
            assert_eq!(validate_transfer_id(&id).is_ok(), ok, "id len {len}");
            let mut start = upload();
            start.transfer_id = id;
            assert_eq!(
                validate_upload_start(&start).is_ok(),
                ok,
                "upload id len {len}"
            );
        }
        assert_eq!(
            validate_transfer_id(&"A".repeat(4096)),
            Err(TransferStartError::Malformed)
        );
        // Padded and non-canonical trailing-bit variants of a
        // valid 16-byte ID refuse.
        let valid = b64(&[7_u8; 16]);
        assert_eq!(
            validate_transfer_id(&format!("{valid}==")),
            Err(TransferStartError::Malformed)
        );
        let mut non_canonical = valid.clone();
        non_canonical.replace_range(21..22, "B");
        assert_eq!(
            validate_transfer_id(&non_canonical),
            Err(TransferStartError::Malformed)
        );
        // Path boundaries: exactly the cap accepts, one byte
        // past refuses as path_invalid in both directions.
        let at_cap = format!("/{}", "a".repeat(MAX_TRANSFER_PATH_BYTES - 1));
        let past_cap = format!("/{}", "a".repeat(MAX_TRANSFER_PATH_BYTES));
        let mut start = upload();
        start.path = at_cap.clone();
        assert_eq!(validate_upload_start(&start), Ok(()));
        start.path = past_cap.clone();
        assert_eq!(
            validate_upload_start(&start),
            Err(TransferStartError::PathInvalid)
        );
        let download = DownloadStart {
            transfer_id: b64(&[7; 16]),
            path: at_cap,
            offset: 0,
        };
        assert_eq!(validate_download_start(&download), Ok(()));
        let download = DownloadStart {
            path: past_cap,
            ..download
        };
        assert_eq!(
            validate_download_start(&download),
            Err(TransferStartError::PathInvalid)
        );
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
        assert_eq!(
            validate_download_start(&DownloadStart {
                transfer_id: b64(&[7; 15]),
                ..start.clone()
            }),
            Err(TransferStartError::Malformed)
        );
        for path in ["relative.txt", "/", "/home/carol/"] {
            assert_eq!(
                validate_download_start(&DownloadStart {
                    path: path.to_owned(),
                    ..start.clone()
                }),
                Err(TransferStartError::PathInvalid)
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
    #[should_panic(expected = "transfer chunk exceeds the raw chunk cap")]
    fn oversized_chunk_construction_panics() {
        let _ = TransferChunk::new(
            b64(&[7; 16]),
            0,
            &vec![0_u8; crate::chunking::CHUNK_RAW_BYTES + 1],
        );
    }

    #[test]
    fn oversized_or_undecodable_chunk_data_is_refused() {
        // At the cap exactly: accepted.
        let at_cap = TransferChunk::new(
            b64(&[7; 16]),
            0,
            &vec![0_u8; crate::chunking::CHUNK_RAW_BYTES],
        );
        assert_eq!(
            at_cap.data_bytes().unwrap().len(),
            crate::chunking::CHUNK_RAW_BYTES
        );
        // One raw byte past, as a wire value: refused.
        let oversized = TransferChunk {
            transfer_id: b64(&[7; 16]),
            offset: 0,
            data: b64(&vec![0_u8; crate::chunking::CHUNK_RAW_BYTES + 1]),
        };
        assert_eq!(oversized.data_bytes(), Err(TransferStartError::Malformed));
        assert_eq!(oversized.next_offset(), None);
        // Encoded length past the cap refuses before decode,
        // however large the payload claims to be.
        let huge = TransferChunk {
            transfer_id: b64(&[7; 16]),
            offset: 0,
            data: "A".repeat(crate::chunking::MAX_CHUNK_DATA_CHARS + 4),
        };
        assert_eq!(huge.data_bytes(), Err(TransferStartError::Malformed));

        let undecodable = TransferChunk {
            transfer_id: b64(&[7; 16]),
            offset: 0,
            data: "not base64url!".to_owned(),
        };
        assert_eq!(undecodable.data_bytes(), Err(TransferStartError::Malformed));
        assert_eq!(undecodable.next_offset(), None);
    }

    #[test]
    fn umask_landed_mode_parses_proc_status() {
        assert_eq!(
            parse_umask_landed_mode("Name:\tx\nUmask:\t0022\nState:\tR\n"),
            Some(0o644)
        );
        assert_eq!(parse_umask_landed_mode("Umask:\t0077\n"), Some(0o600));
        assert_eq!(parse_umask_landed_mode("Umask:\t0002\n"), Some(0o664));
        assert_eq!(parse_umask_landed_mode("Name:\tx\n"), None);
        assert_eq!(parse_umask_landed_mode("Umask:\tnope\n"), None);
        // The live read never widens past owner write/read.
        assert_eq!(umask_landed_mode() & 0o600, 0o600);
    }
}
