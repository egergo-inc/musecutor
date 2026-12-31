//! Client-side transfers (#58, #799): client-driven
//! sequential chunks with a dumb executor.
//!
//! Preparing an upload streams the local source through
//! SHA-384 (never buffering it whole, refusing past the
//! 4 GiB cap) and dual-signs the start body. Preparing a
//! download dual-signs `{transfer_id, path}` and opens a
//! fresh local temp file; the start answer then names the
//! whole-file size and SHA-384 the executor measured and
//! hashed, and the client verifies that hash before the
//! atomic landing.
//!
//! The client drives chunks of at most 4 MiB sequentially
//! to `POST /v1/transfers/{transfer_id}/chunks`, each
//! dual-signed fresh over its metadata. An upload offer is
//! answered with the executor's wanted offset (pushback
//! when it differs); a download range is answered with
//! exactly those bytes. Executor-offline and timeout
//! answers retry the same chunk with backoff until the
//! 60-second idle timeout, when both sides' state expires.
//! After a download's hash verifies and the file lands,
//! the client signals completion so both sides release
//! the slot at once (#811); there is no resume identity —
//! a failed transfer starts fresh.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use musecutor_protocol::pop::{PopError, sign_pop};
use musecutor_protocol::transfer::{
    DownloadChunkRequest, DownloadRequest, DownloadStart, MAX_CLIENT_CHUNK_BYTES,
    MAX_TRANSFER_BYTES, MAX_TRANSFER_MODE, TRANSFER_IDLE_TIMEOUT_SECS, TRANSFER_START_PATH,
    TransferAbortReason, TransferAck, TransferStartError, TransferStarted,
    UPLOAD_CHUNK_CONTENT_TYPE, UPLOAD_CHUNK_PREFIX_LEN_BYTES, UploadChunkMeta, UploadRequest,
    UploadStart, validate_download_start, validate_upload_start,
};
use sha2::{Digest as _, Sha384};

use crate::{ClientError, Session};

const HASH_BLOCK_BYTES: usize = 64 * 1024;

/// Inputs for one upload preparation.
pub struct UploadParams<'a> {
    /// Approved session identifier the proof binds to.
    pub jti: &'a str,
    /// Proof issued-at time, seconds since the Unix epoch.
    pub iat: i64,
    /// Unix user on the target machine; `root` is refused.
    pub user: &'a str,
    /// Absolute destination path on the executor.
    pub path: &'a str,
    /// Local source file to upload.
    pub source: &'a Path,
    /// Permission bits for the landed file, at most `0o777`.
    pub mode: Option<u32>,
    /// Whether an existing destination may be replaced.
    pub overwrite: bool,
    /// Mandatory one-sentence purpose summary.
    pub purpose: &'a str,
}

/// One prepared upload: signed start plus local source.
pub struct PreparedUpload {
    request: UploadRequest,
    source: PathBuf,
    purpose: String,
}

impl PreparedUpload {
    /// The signed upload request.
    #[must_use]
    pub const fn request(&self) -> &UploadRequest {
        &self.request
    }
    /// Client-generated transfer identifier.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.request.body.transfer_id
    }
    /// Whole-file size named in the signed start.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.request.body.size
    }
    /// Read the chunk at `offset`, at most the client cap
    /// and never past the signed size.
    fn read_chunk(&self, offset: u64) -> Result<Vec<u8>, ClientError> {
        let length = MAX_CLIENT_CHUNK_BYTES.min(self.size().saturating_sub(offset));
        let mut file = File::open(&self.source).map_err(|_| ClientError::Io)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| ClientError::Io)?;
        let mut data = vec![0_u8; usize::try_from(length).unwrap_or(0)];
        file.read_exact(&mut data).map_err(|_| ClientError::Io)?;
        Ok(data)
    }
}

fn generate_transfer_id() -> Result<String, ClientError> {
    let mut id = [0_u8; 16];
    getrandom::fill(&mut id).map_err(|_| ClientError::Random)?;
    Ok(Base64UrlUnpadded::encode_string(&id))
}

/// Prepare one upload: hash the source, refuse root and
/// over-cap sources before anything is sent, dual-sign.
///
/// # Errors
/// Enumerated [`ClientError::Refused`] for root, a
/// non-regular or over-cap source, and invalid path/mode.
pub fn prepare_upload(
    session: &Session,
    token: &str,
    params: &UploadParams<'_>,
) -> Result<PreparedUpload, ClientError> {
    if params.user == "root" {
        return Err(ClientError::Refused(
            TransferAbortReason::RootRefused.message().to_owned(),
        ));
    }
    let mut file = File::open(params.source).map_err(|_| ClientError::Io)?;
    let meta = file.metadata().map_err(|_| ClientError::Io)?;
    if !meta.is_file() {
        return Err(ClientError::Refused(
            TransferAbortReason::NotRegularFile.message().to_owned(),
        ));
    }
    if meta.len() == 0 {
        return Err(ClientError::Refused(
            "empty_upload: upload size must be greater than 0; an empty file needs no transfer"
                .to_owned(),
        ));
    }
    if meta.len() > MAX_TRANSFER_BYTES {
        return Err(ClientError::Refused(
            TransferAbortReason::SizeCapExceeded.message().to_owned(),
        ));
    }
    let mut hasher = Sha384::new();
    let mut size: u64 = 0;
    let mut block = vec![0_u8; HASH_BLOCK_BYTES];
    loop {
        let read = file.read(&mut block).map_err(|_| ClientError::Io)?;
        if read == 0 {
            break;
        }
        hasher.update(&block[..read]);
        size = size.checked_add(read as u64).ok_or(ClientError::Invalid)?;
        if size > MAX_TRANSFER_BYTES {
            return Err(ClientError::Refused(
                TransferAbortReason::SizeCapExceeded.message().to_owned(),
            ));
        }
    }
    let body = UploadStart {
        transfer_id: generate_transfer_id()?,
        path: params.path.to_owned(),
        size,
        sha384: Base64UrlUnpadded::encode_string(&hasher.finalize()),
        mode: params.mode,
        overwrite: params.overwrite,
    };
    validate_upload_start(&body).map_err(|error| {
        ClientError::Refused(
            match error {
                TransferStartError::PathInvalid => TransferAbortReason::PathInvalid.message(),
                TransferStartError::ModeInvalid => TransferAbortReason::ModeInvalid.message(),
                TransferStartError::SizeCapExceeded => {
                    TransferAbortReason::SizeCapExceeded.message()
                }
                _ => "malformed: upload start body is malformed",
            }
            .to_owned(),
        )
    })?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ClientError::Random)?;
    let proof = sign_pop(
        &session.signing_key,
        params.jti,
        "POST",
        TRANSFER_START_PATH,
        &body.canonical_bytes().map_err(|_| ClientError::Invalid)?,
        params.iat,
        &nonce,
        params.purpose,
    )
    .map_err(crate::proof_error(params.purpose))?;
    let public = session.signing_key.verifying_key().public_key();
    Ok(PreparedUpload {
        request: UploadRequest {
            token: token.to_owned(),
            proof,
            body,
            session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
            session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
        },
        source: params.source.to_path_buf(),
        purpose: params.purpose.to_owned(),
    })
}

/// Inputs for one download preparation.
pub struct DownloadParams<'a> {
    /// Approved session identifier the proof binds to.
    pub jti: &'a str,
    /// Proof issued-at time, seconds since the Unix epoch.
    pub iat: i64,
    /// Unix user on the target machine; `root` is refused.
    pub user: &'a str,
    /// Absolute source path on the executor.
    pub path: &'a str,
    /// Local destination file; parent must exist.
    pub destination: &'a Path,
    /// Permission bits for the landed file, at most `0o777`.
    pub mode: Option<u32>,
    /// Whether an existing destination may be replaced.
    pub overwrite: bool,
    /// Largest download accepted; the start answer's size
    /// is checked against it before any chunk flows.
    pub max_bytes: Option<u64>,
    /// Mandatory one-sentence purpose summary.
    pub purpose: &'a str,
}

/// Why a download was refused or failed locally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadReceiveError {
    /// Random generation failed.
    Random,
    /// Start, chunk, or started answer is malformed.
    Malformed,
    /// Destination exists without explicit overwrite.
    Exists,
    /// Purpose invalid.
    PurposeInvalid,
    /// Root refused.
    RootRefused,
    /// Path invalid.
    PathInvalid,
    /// Mode invalid.
    ModeInvalid,
    /// Destination parent missing.
    ParentMissing,
    /// Started size crosses the caller's cap or the 4 GiB
    /// transfer cap; temp deleted.
    TooLarge,
    /// Received bytes do not match the started size/hash;
    /// temp deleted.
    HashMismatch,
    /// Finish before all bytes arrived.
    Incomplete {
        /// Bytes received so far.
        received: u64,
        /// Started total size.
        size: u64,
    },
    /// Filesystem failure.
    Io,
}

impl std::fmt::Display for DownloadReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Random => write!(f, "random generation failed"),
            Self::Malformed => write!(
                f,
                "malformed: download start, chunk, or started answer is malformed"
            ),
            Self::Exists => write!(
                f,
                "destination_exists: download destination exists; pass --overwrite to replace it"
            ),
            Self::PurposeInvalid => write!(
                f,
                "purpose_invalid: purpose must be one non-empty line within the length cap; shorten it and retry"
            ),
            Self::RootRefused => write!(f, "{}", TransferAbortReason::RootRefused.message()),
            Self::PathInvalid => write!(f, "{}", TransferAbortReason::PathInvalid.message()),
            Self::ModeInvalid => write!(f, "{}", TransferAbortReason::ModeInvalid.message()),
            Self::ParentMissing => write!(f, "{}", TransferAbortReason::ParentMissing.message()),
            Self::TooLarge => write!(
                f,
                "size_cap_exceeded: download size exceeds the accepted cap; temp file deleted"
            ),
            Self::HashMismatch => write!(
                f,
                "hash_mismatch: received bytes do not match the started size and SHA-384; temp file deleted"
            ),
            Self::Incomplete { received, size } => {
                write!(f, "download incomplete: {received} of {size} bytes")
            }
            Self::Io => write!(f, "download I/O failed"),
        }
    }
}

impl std::error::Error for DownloadReceiveError {}

fn download_io<T>(result: std::io::Result<T>) -> Result<T, DownloadReceiveError> {
    result.map_err(|_| DownloadReceiveError::Io)
}

/// One prepared download: signed start plus fresh temp.
pub struct PreparedDownload {
    request: DownloadRequest,
    destination: PathBuf,
    temp_path: PathBuf,
    file: File,
    mode: Option<u32>,
    landed_mode: u32,
    overwrite: bool,
    max_bytes: Option<u64>,
    purpose: String,
    received: u64,
    hasher: Sha384,
    finished: bool,
}

impl PreparedDownload {
    /// The signed download request.
    #[must_use]
    pub const fn request(&self) -> &DownloadRequest {
        &self.request
    }
    /// Client-generated transfer identifier.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.request.body.transfer_id
    }
    /// Local destination.
    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.destination
    }
    /// Bytes received so far.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Append one chunk at exactly the expected offset.
    ///
    /// # Errors
    /// Malformed for a wrong offset or empty chunk; the
    /// temp file is deleted on cap/hash failures in
    /// [`Self::finish`], not here.
    pub fn write_chunk(&mut self, offset: u64, data: &[u8]) -> Result<(), DownloadReceiveError> {
        if self.finished || offset != self.received || data.is_empty() {
            return Err(DownloadReceiveError::Malformed);
        }
        download_io(self.file.write_all(data))?;
        self.hasher.update(data);
        self.received += data.len() as u64;
        Ok(())
    }

    /// Verify received bytes against the started size and
    /// SHA-384, apply mode, land atomically. Landing does
    /// not fsync (#851): completion means the verified
    /// bytes were handed to the operating system, not
    /// that they survive power loss. Without
    /// overwrite the landing is a hard link that fails if
    /// the destination appeared meanwhile.
    ///
    /// # Errors
    /// HashMismatch/TooLarge delete the temp file.
    pub fn finish(&mut self, started: &TransferStarted) -> Result<PathBuf, DownloadReceiveError> {
        if self.finished
            || started.transfer_id != self.transfer_id()
            || !started.sha384_well_formed()
        {
            return Err(DownloadReceiveError::Malformed);
        }
        if started.size > MAX_TRANSFER_BYTES || self.max_bytes.is_some_and(|max| started.size > max)
        {
            let _ = std::fs::remove_file(&self.temp_path);
            self.finished = true;
            return Err(DownloadReceiveError::TooLarge);
        }
        if self.received < started.size {
            return Err(DownloadReceiveError::Incomplete {
                received: self.received,
                size: started.size,
            });
        }
        let expected = Base64UrlUnpadded::decode_vec(&started.sha384)
            .map_err(|_| DownloadReceiveError::Malformed)?;
        if self.received != started.size
            || self.hasher.clone().finalize().as_slice() != expected.as_slice()
        {
            let _ = std::fs::remove_file(&self.temp_path);
            self.finished = true;
            return Err(DownloadReceiveError::HashMismatch);
        }
        check_download_destination(&self.destination, self.overwrite)?;
        let mode = self.mode.unwrap_or(self.landed_mode);
        download_io(
            self.file
                .set_permissions(std::fs::Permissions::from_mode(mode)),
        )?;
        if self.overwrite {
            download_io(std::fs::rename(&self.temp_path, &self.destination))?;
        } else {
            match std::fs::hard_link(&self.temp_path, &self.destination) {
                Ok(()) => download_io(std::fs::remove_file(&self.temp_path))?,
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(DownloadReceiveError::Exists);
                }
                Err(_) => return Err(DownloadReceiveError::Io),
            }
        }
        self.finished = true;
        Ok(self.destination.clone())
    }

    /// Delete the temp file; no resume state survives.
    ///
    /// # Errors
    /// Io when removal fails.
    pub fn abort(mut self) -> Result<(), DownloadReceiveError> {
        self.finished = true;
        match std::fs::remove_file(&self.temp_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(DownloadReceiveError::Io),
        }
    }
}

fn check_download_destination(
    destination: &Path,
    overwrite: bool,
) -> Result<(), DownloadReceiveError> {
    match std::fs::symlink_metadata(destination) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(DownloadReceiveError::PathInvalid);
            }
            if overwrite {
                Ok(())
            } else {
                Err(DownloadReceiveError::Exists)
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(DownloadReceiveError::Io),
    }
}

/// Prepare one download: dual-sign and open a fresh temp.
///
/// # Errors
/// Enumerated refusal per cause; nothing is created for a
/// refused preparation.
pub fn prepare_download(
    session: &Session,
    token: &str,
    params: &DownloadParams<'_>,
) -> Result<PreparedDownload, DownloadReceiveError> {
    if params.user == "root" {
        return Err(DownloadReceiveError::RootRefused);
    }
    if params.mode.is_some_and(|mode| mode > MAX_TRANSFER_MODE) {
        return Err(DownloadReceiveError::ModeInvalid);
    }
    if params.destination.file_name().is_none() {
        return Err(DownloadReceiveError::PathInvalid);
    }
    let transfer_id = generate_transfer_id().map_err(|_| DownloadReceiveError::Random)?;
    let destination = params.destination.to_path_buf();
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    match std::fs::metadata(&parent) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(DownloadReceiveError::ParentMissing),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(DownloadReceiveError::ParentMissing);
        }
        Err(_) => return Err(DownloadReceiveError::Io),
    }
    check_download_destination(&destination, params.overwrite)?;
    let body = DownloadStart {
        transfer_id: transfer_id.clone(),
        path: params.path.to_owned(),
    };
    validate_download_start(&body).map_err(|error| match error {
        TransferStartError::PathInvalid => DownloadReceiveError::PathInvalid,
        _ => DownloadReceiveError::Malformed,
    })?;
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| DownloadReceiveError::Random)?;
    let proof = sign_pop(
        &session.signing_key,
        params.jti,
        "POST",
        TRANSFER_START_PATH,
        &body
            .canonical_bytes()
            .map_err(|_| DownloadReceiveError::Malformed)?,
        params.iat,
        &nonce,
        params.purpose,
    )
    .map_err(|error| match error {
        PopError::Purpose => DownloadReceiveError::PurposeInvalid,
        _ => DownloadReceiveError::Malformed,
    })?;
    let public = session.signing_key.verifying_key().public_key();
    let request = DownloadRequest {
        token: token.to_owned(),
        proof,
        body,
        session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
        session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
    };
    let temp_path = parent.join(format!(".musecutor-download-{transfer_id}.part"));
    let file = download_io(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path),
    )?;
    download_io(file.set_permissions(std::fs::Permissions::from_mode(0o600)))?;
    Ok(PreparedDownload {
        request,
        destination,
        temp_path,
        file,
        mode: params.mode,
        landed_mode: musecutor_protocol::transfer::umask_landed_mode(),
        overwrite: params.overwrite,
        max_bytes: params.max_bytes,
        purpose: params.purpose.to_owned(),
        received: 0,
        hasher: Sha384::new(),
        finished: false,
    })
}

/// `POST /v1/transfers` body for an upload start.
#[must_use]
pub fn upload_start_body(request: &UploadRequest) -> serde_json::Value {
    serde_json::json!({"kind": "upload", "request": request})
}

/// `POST /v1/transfers` body for a download start.
#[must_use]
pub fn download_start_body(request: &DownloadRequest) -> serde_json::Value {
    serde_json::json!({"kind": "download", "request": request})
}

/// One coordinator transfer request (#821, #833): a JSON
/// body for start, download chunk, and completion
/// signal, or an upload chunk as two streamed segments —
/// the length-prefixed proof envelope, then the raw
/// chunk bytes — so the transport sends the body as a
/// stream instead of one buffered copy and the
/// coordinator can answer pushback before the piece
/// bytes are consumed. The transport sends
/// `content_type`, every header, and an explicit content
/// length of exactly the segment total.
pub struct Post<'a> {
    /// Request content type.
    pub content_type: &'a str,
    /// Extra request headers, name and value.
    pub headers: Vec<(&'static str, String)>,
    /// Request body segments, sent in order as one
    /// stream.
    pub segments: Vec<&'a [u8]>,
}

impl<'a> Post<'a> {
    fn json(body: &'a [u8]) -> Self {
        Self {
            content_type: "application/json",
            headers: Vec::new(),
            segments: vec![body],
        }
    }

    /// Total body length across segments: the explicit
    /// content length the transport declares.
    #[must_use]
    pub fn body_len(&self) -> usize {
        self.segments.iter().map(|segment| segment.len()).sum()
    }

    /// The segments collected into one buffer. Tests and
    /// diagnostics only; the transport streams.
    #[must_use]
    pub fn body_bytes(&self) -> Vec<u8> {
        self.segments.concat()
    }

    /// A reader yielding the segments in order, so the
    /// transport streams the body without a second
    /// whole-body copy (#833). The declared content
    /// length keeps the stream length-delimited, never
    /// chunked.
    #[must_use]
    pub fn reader(&self) -> SegmentReader<'a> {
        SegmentReader {
            segments: self.segments.clone(),
            index: 0,
            pos: 0,
        }
    }
}

/// [`std::io::Read`] over a [`Post`]'s segments in
/// order.
pub struct SegmentReader<'a> {
    segments: Vec<&'a [u8]>,
    index: usize,
    pos: usize,
}

impl std::io::Read for SegmentReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.index < self.segments.len() {
            let segment = self.segments[self.index];
            if self.pos < segment.len() {
                let take = (segment.len() - self.pos).min(buf.len());
                buf[..take].copy_from_slice(&segment[self.pos..self.pos + take]);
                self.pos += take;
                return Ok(take);
            }
            self.index += 1;
            self.pos = 0;
        }
        Ok(0)
    }
}

/// One coordinator transfer answer (#808): a JSON record
/// for start, ack, abort, and error answers, or the raw
/// range bytes of a successful download chunk, told apart
/// by the response content type at the transport layer.
pub enum Answer {
    /// One JSON answer record.
    Json(serde_json::Value),
    /// Raw download chunk bytes at `offset`, exactly the
    /// requested range length; no base64 envelope.
    Chunk {
        /// File offset the bytes start at.
        offset: u64,
        /// The range bytes.
        data: Vec<u8>,
    },
}

/// One coordinator JSON answer record.
enum Record {
    Completed,
    Started(TransferStarted),
    Ack(TransferAck),
    Abort(TransferAbortReason),
    Error(String),
}

fn parse_answer(answer: Answer, transfer_id: &str) -> Result<Record, ClientError> {
    match answer {
        Answer::Json(value) => parse_record(&value, transfer_id),
        Answer::Chunk { .. } => Err(ClientError::Transport(
            "malformed transfer answer record".to_owned(),
        )),
    }
}

fn parse_record(value: &serde_json::Value, transfer_id: &str) -> Result<Record, ClientError> {
    let malformed = || ClientError::Transport("malformed transfer answer record".to_owned());
    match value.get("type").and_then(serde_json::Value::as_str) {
        Some("completed") => {
            if value.get("transfer_id").and_then(serde_json::Value::as_str) != Some(transfer_id) {
                return Err(malformed());
            }
            Ok(Record::Completed)
        }
        Some("started") => {
            let started: TransferStarted =
                serde_json::from_value(value.get("started").cloned().ok_or_else(malformed)?)
                    .map_err(|_| malformed())?;
            if started.transfer_id != transfer_id || !started.sha384_well_formed() {
                return Err(malformed());
            }
            Ok(Record::Started(started))
        }
        Some("ack") => {
            let ack: TransferAck =
                serde_json::from_value(value.get("ack").cloned().ok_or_else(malformed)?)
                    .map_err(|_| malformed())?;
            if ack.transfer_id != transfer_id {
                return Err(malformed());
            }
            Ok(Record::Ack(ack))
        }
        Some("abort") => {
            let reason: TransferAbortReason =
                serde_json::from_value(value.get("reason").cloned().ok_or_else(malformed)?)
                    .map_err(|_| malformed())?;
            Ok(Record::Abort(reason))
        }
        Some("error") => Ok(Record::Error(
            value
                .get("error")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("malformed")
                .to_owned(),
        )),
        _ => Err(malformed()),
    }
}

fn retryable(code: &str) -> bool {
    matches!(
        code,
        "executor_offline"
            | "executor_timeout"
            | "dispatch_queue_full"
            | "transfer_busy"
            // The streamed chunk body ended short of its
            // signed length (#833); pieces already fed
            // reconcile by pushback on the retry.
            | "chunk_truncated"
    )
}

/// Retry state for one chunk: backoff until the idle
/// timeout since the last successful chunk.
struct Retry {
    last_success: Instant,
    delay: Duration,
}

impl Retry {
    fn new() -> Self {
        Self {
            last_success: Instant::now(),
            delay: Duration::from_millis(200),
        }
    }
    fn succeeded(&mut self) {
        self.last_success = Instant::now();
        self.delay = Duration::from_millis(200);
    }
    /// Sleep one backoff step, or error when the idle
    /// timeout has run out.
    fn backoff(&mut self, what: &str) -> Result<(), ClientError> {
        let deadline = self.last_success + Duration::from_secs(TRANSFER_IDLE_TIMEOUT_SECS as u64);
        if Instant::now() + self.delay >= deadline {
            return Err(ClientError::Transport(format!(
                "idle_timeout: {what} did not succeed within the 60s idle timeout; start a fresh transfer"
            )));
        }
        std::thread::sleep(self.delay);
        self.delay = (self.delay * 2).min(Duration::from_secs(5));
        Ok(())
    }
}

fn chunk_proof(
    session: &Session,
    jti: &str,
    transfer_id: &str,
    purpose: &str,
    proof_bytes: &[u8],
    now_secs: i64,
) -> Result<musecutor_protocol::pop::ProofOfPossession, ClientError> {
    transfer_proof(
        session,
        jti,
        &format!("/v1/transfers/{transfer_id}/chunks"),
        purpose,
        proof_bytes,
        now_secs,
    )
}

/// Fresh proof for one transfer route (chunk or
/// completion signal), bound to the session, route, and
/// start purpose.
fn transfer_proof(
    session: &Session,
    jti: &str,
    path: &str,
    purpose: &str,
    proof_bytes: &[u8],
    now_secs: i64,
) -> Result<musecutor_protocol::pop::ProofOfPossession, ClientError> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ClientError::Random)?;
    sign_pop(
        &session.signing_key,
        jti,
        "POST",
        path,
        proof_bytes,
        now_secs,
        &nonce,
        purpose,
    )
    .map_err(crate::proof_error(purpose))
}

/// Drive one upload: start, then sequential chunks
/// following pushback, retrying offline/timeout answers
/// with backoff until the idle timeout. `post` sends one
/// request to a path and returns the answer: a JSON
/// record, or raw chunk bytes for a download range (#808).
/// Upload chunks are raw bodies streamed as envelope
/// and data segments (#821, #833); every other request
/// is a JSON body.
///
/// # Errors
/// Abort reasons and non-retryable errors are terminal;
/// expiry after the idle timeout names the fresh-start
/// remedy.
#[allow(clippy::too_many_lines)]
pub fn drive_upload(
    session: &Session,
    jti: &str,
    prepared: &PreparedUpload,
    now_secs: impl Fn() -> i64,
    mut post: impl FnMut(&str, &Post<'_>) -> Result<Answer, ClientError>,
) -> Result<TransferStarted, ClientError> {
    let transfer_id = prepared.transfer_id().to_owned();
    let body = serde_json::to_vec(&upload_start_body(prepared.request()))
        .map_err(|_| ClientError::Serialize)?;
    let started = match parse_answer(post("/v1/transfers", &Post::json(&body))?, &transfer_id)? {
        Record::Started(started) => started,
        Record::Abort(reason) => {
            return Err(ClientError::Refused(reason.message().to_owned()));
        }
        Record::Error(code) => {
            return Err(ClientError::Transport(format!(
                "{code}: upload start was not answered; retry the transfer"
            )));
        }
        Record::Ack(_) | Record::Completed => {
            return Err(ClientError::Transport(
                "malformed upload start answer".into(),
            ));
        }
    };
    if started.size != prepared.size() || started.sha384 != prepared.request.body.sha384 {
        return Err(ClientError::Transport(
            "malformed: started answer does not echo the signed upload".into(),
        ));
    }
    let chunks_path = format!("/v1/transfers/{transfer_id}/chunks");
    let mut offset: u64 = 0;
    let mut retry = Retry::new();
    loop {
        let data = prepared.read_chunk(offset)?;
        let meta = UploadChunkMeta {
            transfer_id: transfer_id.clone(),
            offset,
            length: data.len() as u64,
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(&data)),
        };
        let proof = chunk_proof(
            session,
            jti,
            &transfer_id,
            &prepared.purpose,
            &meta.canonical_bytes().map_err(|_| ClientError::Invalid)?,
            now_secs(),
        )?;
        // Raw chunk body (#821, #833): length-prefixed
        // envelope JSON (proof + chunk metadata, the same
        // envelope shape as other requests), then exactly
        // the chunk bytes, as two streamed segments with
        // no framed copy and no metadata headers. The
        // coordinator verifies the envelope and answers
        // pushback before consuming piece bytes, so an
        // answer can arrive while the chunk is still
        // sending; the transport drains that early answer
        // once the send completes.
        let envelope = serde_json::json!({"proof": proof, "chunk": meta});
        let envelope_json = serde_json::to_vec(&envelope).map_err(|_| ClientError::Serialize)?;
        let envelope_len =
            u32::try_from(envelope_json.len()).map_err(|_| ClientError::Serialize)?;
        let mut prefix = Vec::with_capacity(UPLOAD_CHUNK_PREFIX_LEN_BYTES + envelope_json.len());
        prefix.extend_from_slice(&envelope_len.to_be_bytes());
        prefix.extend_from_slice(&envelope_json);
        let request = Post {
            content_type: UPLOAD_CHUNK_CONTENT_TYPE,
            headers: Vec::new(),
            segments: vec![&prefix, &data],
        };
        let answer = match post(&chunks_path, &request) {
            Ok(value) => parse_answer(value, &transfer_id)?,
            Err(error) if error.is_transient() => {
                retry.backoff("upload chunk")?;
                continue;
            }
            Err(error) => return Err(error),
        };
        match answer {
            Record::Ack(ack) if ack.landed => {
                if ack.next_offset != prepared.size() {
                    return Err(ClientError::Transport(
                        "malformed: landed offset does not match the signed size".into(),
                    ));
                }
                return Ok(started);
            }
            Record::Ack(ack) => {
                if ack.next_offset > prepared.size() {
                    return Err(ClientError::Transport(
                        "malformed: wanted offset past the signed size".into(),
                    ));
                }
                // Pushback or progress: send from the wanted
                // offset next. A wanted offset equal to the
                // offered one without landing would loop, so
                // it is malformed (accept answers only
                // precede pieces inside the coordinator).
                if ack.next_offset == offset {
                    return Err(ClientError::Transport(
                        "malformed: upload chunk made no progress".into(),
                    ));
                }
                offset = ack.next_offset;
                retry.succeeded();
            }
            Record::Abort(reason) => {
                return Err(ClientError::Refused(reason.message().to_owned()));
            }
            Record::Error(code) if retryable(&code) => {
                retry.backoff("upload chunk")?;
            }
            Record::Error(code) => {
                return Err(ClientError::Transport(format!(
                    "{code}: upload chunk refused; start a fresh transfer"
                )));
            }
            Record::Started(_) | Record::Completed => {
                return Err(ClientError::Transport(
                    "malformed upload chunk answer".into(),
                ));
            }
        }
    }
}

/// Drive one download: start (size and SHA-384 answer),
/// sequential ranges, hash verification, atomic landing.
/// Retry and expiry semantics mirror [`drive_upload`].
///
/// # Errors
/// As [`drive_upload`], plus local receiver refusals.
pub fn drive_download(
    session: &Session,
    jti: &str,
    prepared: &mut PreparedDownload,
    now_secs: impl Fn() -> i64,
    mut post: impl FnMut(&str, &Post<'_>) -> Result<Answer, ClientError>,
) -> Result<(PathBuf, TransferStarted), ClientError> {
    let transfer_id = prepared.transfer_id().to_owned();
    let body = serde_json::to_vec(&download_start_body(prepared.request()))
        .map_err(|_| ClientError::Serialize)?;
    let started = match parse_answer(post("/v1/transfers", &Post::json(&body))?, &transfer_id)? {
        Record::Started(started) => started,
        Record::Abort(reason) => {
            return Err(ClientError::Refused(reason.message().to_owned()));
        }
        Record::Error(code) => {
            return Err(ClientError::Transport(format!(
                "{code}: download start was not answered; retry the transfer"
            )));
        }
        Record::Ack(_) | Record::Completed => {
            return Err(ClientError::Transport(
                "malformed download start answer".into(),
            ));
        }
    };
    if started.size > MAX_TRANSFER_BYTES || prepared.max_bytes.is_some_and(|max| started.size > max)
    {
        let _ = std::fs::remove_file(&prepared.temp_path);
        prepared.finished = true;
        return Err(ClientError::Refused(
            DownloadReceiveError::TooLarge.to_string(),
        ));
    }
    let chunks_path = format!("/v1/transfers/{transfer_id}/chunks");
    let mut retry = Retry::new();
    while prepared.received() < started.size {
        let offset = prepared.received();
        let length = MAX_CLIENT_CHUNK_BYTES.min(started.size - offset);
        let request = DownloadChunkRequest {
            transfer_id: transfer_id.clone(),
            offset,
            length,
        };
        let proof = chunk_proof(
            session,
            jti,
            &transfer_id,
            &prepared.purpose,
            &request
                .canonical_bytes()
                .map_err(|_| ClientError::Invalid)?,
            now_secs(),
        )?;
        let envelope = serde_json::json!({"proof": proof, "chunk": request});
        let body = serde_json::to_vec(&envelope).map_err(|_| ClientError::Serialize)?;
        let answer = match post(&chunks_path, &Post::json(&body)) {
            Ok(answer) => answer,
            Err(error) if error.is_transient() => {
                retry.backoff("download chunk")?;
                continue;
            }
            Err(error) => return Err(error),
        };
        match answer {
            Answer::Chunk {
                offset: chunk_offset,
                data,
            } => {
                if chunk_offset != offset || data.len() as u64 != length {
                    return Err(ClientError::Transport(
                        "malformed: download chunk does not match the requested range".into(),
                    ));
                }
                prepared
                    .write_chunk(offset, &data)
                    .map_err(|error| ClientError::Refused(error.to_string()))?;
                retry.succeeded();
            }
            Answer::Json(value) => match parse_record(&value, &transfer_id)? {
                Record::Abort(reason) => {
                    return Err(ClientError::Refused(reason.message().to_owned()));
                }
                Record::Error(code) if retryable(&code) => {
                    retry.backoff("download chunk")?;
                }
                Record::Error(code) => {
                    return Err(ClientError::Transport(format!(
                        "{code}: download chunk refused; start a fresh transfer"
                    )));
                }
                Record::Started(_) | Record::Ack(_) | Record::Completed => {
                    return Err(ClientError::Transport(
                        "malformed download chunk answer".into(),
                    ));
                }
            },
        }
    }
    let landed = prepared
        .finish(&started)
        .map_err(|error| ClientError::Refused(error.to_string()))?;
    // The file is hash-verified and landed locally; signal
    // completion so both sides release the transfer slot
    // now instead of at idle expiry (#811). Best-effort:
    // retryable answers retry with backoff inside the
    // idle window, an unknown transfer means an earlier
    // signal already released it, and any other failure
    // leaves the 60-second timeout as the closure — the
    // download itself never fails on the signal.
    signal_download_complete(session, jti, prepared, &now_secs, &mut post);
    Ok((landed, started))
}

/// Best-effort download completion signal (#811), as
/// described at its call site in [`drive_download`].
fn signal_download_complete(
    session: &Session,
    jti: &str,
    prepared: &PreparedDownload,
    now_secs: &impl Fn() -> i64,
    post: &mut impl FnMut(&str, &Post<'_>) -> Result<Answer, ClientError>,
) {
    let transfer_id = prepared.transfer_id();
    let complete = musecutor_protocol::transfer::DownloadComplete {
        transfer_id: transfer_id.to_owned(),
    };
    let Ok(proof_bytes) = complete.canonical_bytes() else {
        return;
    };
    let path = format!("/v1/transfers/{transfer_id}/complete");
    let mut retry = Retry::new();
    loop {
        let Ok(proof) = transfer_proof(
            session,
            jti,
            &path,
            &prepared.purpose,
            &proof_bytes,
            now_secs(),
        ) else {
            return;
        };
        let envelope = serde_json::json!({"proof": proof, "complete": complete});
        let Ok(body) = serde_json::to_vec(&envelope) else {
            return;
        };
        match post(&path, &Post::json(&body)) {
            Ok(answer) => {
                // Completed, refused, or malformed all end
                // the signal; only a retryable error record
                // loops for another attempt.
                let retryable_error = matches!(
                    parse_answer(answer, transfer_id),
                    Ok(Record::Error(code)) if retryable(&code)
                );
                if !retryable_error || retry.backoff("download completion signal").is_err() {
                    return;
                }
            }
            Err(error) if error.is_transient() => {
                if retry.backoff("download completion signal").is_err() {
                    return;
                }
            }
            // Unknown transfer: an earlier signal already
            // released it. Any other refusal leaves the
            // idle timeout as the closure.
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let mut bytes = [0_u8; 8];
        getrandom::fill(&mut bytes).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "musecutor-client-transfer-{}",
            Base64UrlUnpadded::encode_string(&bytes)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn upload_params(source: &Path) -> UploadParams<'_> {
        UploadParams {
            jti: "jti-1",
            iat: 1_700_000_000,
            user: "alice",
            path: "/srv/file.bin",
            source,
            mode: None,
            overwrite: false,
            purpose: "upload the file",
        }
    }

    #[test]
    fn drive_upload_pushback_and_offline_retry_land_once() {
        let dir = temp_dir();
        let source = dir.join("source.bin");
        std::fs::write(&source, b"hello world").unwrap();
        let session = Session::generate().unwrap();
        let prepared = prepare_upload(&session, "token", &upload_params(&source)).unwrap();
        let transfer_id = prepared.transfer_id().to_owned();
        let mut calls = 0;
        let mut offsets = Vec::new();
        let started =
            drive_upload(&session, "jti-1", &prepared, || 1_700_000_000, |path, request| {
                calls += 1;
                if path == "/v1/transfers" {
                    return Ok(Answer::Json(serde_json::json!({"type":"started","started":{
                    "transfer_id": transfer_id, "size": 11,
                    "sha384": prepared.request.body.sha384, "next_offset": 0}})));
                }
                // Raw chunk (#821): length-prefixed envelope
                // JSON, then exactly the chunk bytes.
                assert_eq!(request.content_type, UPLOAD_CHUNK_CONTENT_TYPE);
                assert_eq!(request.headers.len(), 0);
                let wire_body = request.body_bytes();
                let envelope_len = u32::from_be_bytes(
                    wire_body[..UPLOAD_CHUNK_PREFIX_LEN_BYTES]
                        .try_into()
                        .unwrap(),
                ) as usize;
                assert!(envelope_len > 3_309, "envelope carries the ML-DSA-65 signature");
                let envelope: serde_json::Value = serde_json::from_slice(
                    &wire_body[UPLOAD_CHUNK_PREFIX_LEN_BYTES
                        ..UPLOAD_CHUNK_PREFIX_LEN_BYTES + envelope_len],
                )
                .unwrap();
                assert!(envelope.get("proof").is_some());
                let meta: UploadChunkMeta =
                    serde_json::from_value(envelope["chunk"].clone()).unwrap();
                assert_eq!(meta.transfer_id, transfer_id);
                let offset = meta.offset;
                let chunk = &wire_body[UPLOAD_CHUNK_PREFIX_LEN_BYTES + envelope_len..];
                assert_eq!(meta.length, chunk.len() as u64);
                assert_eq!(
                    meta.sha384,
                    Base64UrlUnpadded::encode_string(&Sha384::digest(chunk))
                );
                assert_eq!(chunk, &b"hello world"[usize::try_from(offset).unwrap()..]);
                offsets.push(offset);
                Ok(Answer::Json(match calls {
                    // Simulated offline, then pushback to 5
                    // (executor already holds 5 bytes), then land.
                    2 => serde_json::json!({"type":"error","error":"executor_offline","transfer_id":transfer_id}),
                    3 => serde_json::json!({"type":"ack","ack":{"transfer_id":transfer_id,"next_offset":5}}),
                    _ => serde_json::json!({"type":"ack","ack":{"transfer_id":transfer_id,"next_offset":11,"landed":true}}),
                }))
            })
            .unwrap();
        assert_eq!(started.size, 11);
        // Start, offline chunk, chunk, completion signal.
        assert_eq!(calls, 4);
        assert_eq!(offsets, vec![0, 0, 5]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn drive_download_verifies_started_hash_and_lands() {
        let dir = temp_dir();
        let destination = dir.join("out.bin");
        let session = Session::generate().unwrap();
        let params = DownloadParams {
            jti: "jti-1",
            iat: 1_700_000_000,
            user: "alice",
            path: "/srv/file.bin",
            destination: &destination,
            mode: Some(0o640),
            overwrite: false,
            max_bytes: None,
            purpose: "download the file",
        };
        let mut prepared = prepare_download(&session, "token", &params).unwrap();
        let transfer_id = prepared.transfer_id().to_owned();
        let bytes = b"hello world";
        let sha384 = Base64UrlUnpadded::encode_string(&Sha384::digest(bytes));
        let mut calls = 0;
        let (landed, started) =
            drive_download(&session, "jti-1", &mut prepared, || 1_700_000_000, |path, _| {
                calls += 1;
                Ok(if path == "/v1/transfers" {
                    Answer::Json(serde_json::json!({"type":"started","started":{
                        "transfer_id": transfer_id, "size": 11,
                        "sha384": sha384, "next_offset": 0}}))
                } else if path.ends_with("/complete") {
                    Answer::Json(serde_json::json!({"type":"completed","transfer_id":transfer_id}))
                } else if calls == 2 {
                    Answer::Json(serde_json::json!({"type":"error","error":"executor_offline","transfer_id":transfer_id}))
                } else {
                    Answer::Chunk { offset: 0, data: bytes.to_vec() }
                })
            })
            .unwrap();
        assert_eq!(started.size, 11);
        assert_eq!(std::fs::read(&landed).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&landed).unwrap().permissions().mode() & 0o777,
            0o640
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn prepare_upload_refuses_over_cap_sparse_source() {
        let dir = temp_dir();
        let source = dir.join("big.bin");
        let file = File::create(&source).unwrap();
        file.set_len(MAX_TRANSFER_BYTES + 1).unwrap();
        drop(file);
        let session = Session::generate().unwrap();
        let error = prepare_upload(&session, "token", &upload_params(&source))
            .err()
            .unwrap();
        assert!(error.to_string().contains("size_cap_exceeded"), "{error}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn empty_download_lands_zero_bytes() {
        let dir = temp_dir();
        let destination = dir.join("empty.bin");
        let session = Session::generate().unwrap();
        let params = DownloadParams {
            jti: "jti-1",
            iat: 1_700_000_000,
            user: "alice",
            path: "/srv/empty.bin",
            destination: &destination,
            mode: None,
            overwrite: false,
            max_bytes: None,
            purpose: "download the file",
        };
        let mut prepared = prepare_download(&session, "token", &params).unwrap();
        let transfer_id = prepared.transfer_id().to_owned();
        let sha384 = Base64UrlUnpadded::encode_string(&Sha384::digest(b""));
        let (landed, _) = drive_download(
            &session,
            "jti-1",
            &mut prepared,
            || 1_700_000_000,
            |_, _| {
                Ok(Answer::Json(
                    serde_json::json!({"type":"started","started":{
                    "transfer_id": transfer_id, "size": 0,
                    "sha384": sha384, "next_offset": 0}}),
                ))
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(landed).unwrap(), b"");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
