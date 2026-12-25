//! Client-side transfer preparation (#58).
//!
//! Preparing an upload hashes the local source file by
//! streaming it (never buffering it whole), dual-signs the
//! transfer manifest with the ephemeral session key, and
//! yields offset-tagged chunks on demand. The signed
//! manifest is the authentication; chunks carry only the
//! transfer ID and offset, and the executor verifies the
//! whole-file SHA-384 before the file lands, so a source
//! file changed between hashing and sending fails the
//! executor hash check instead of landing wrong bytes.
//!
//! Preparing a download dual-signs a manifest with no size,
//! hash, mode, or overwrite assertion (those are executor
//! facts reported in the trailer) and opens the local
//! receiver: bytes land in a temp file in the destination
//! directory, sequential chunks append, exact resends dedup
//! against the stored bytes, gaps name the expected offset,
//! and the trailer size and whole-file SHA-384 verify
//! before the atomic landing. A retained temp file plus the
//! same transfer ID is the resume state; abort and hash
//! mismatch delete it, dropping the receiver retains it.
//!
//! This is the library half only: no HTTP transport sends
//! either request or moves chunks yet, and the coordinator
//! transfer route is a later #58 slice. Upload chunk
//! iteration starts at any acknowledged offset, and the
//! download receiver reports its received offset, which are
//! the client halves of resume by transfer ID plus offset.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use musecutor_protocol::chunking::CHUNK_RAW_BYTES;
use musecutor_protocol::transfer::{
    MAX_TRANSFER_MODE, MIN_TRANSFER_ID_LEN, TransferAck, TransferChunk, TransferDirection,
    TransferManifest, TransferRequest, TransferTrailer, sign_transfer_manifest,
};
use sha2::{Digest as _, Sha384};

use crate::{ClientError, Session};

/// Hash read block size; hashing streams, so this bounds
/// memory regardless of file size.
const HASH_BLOCK_BYTES: usize = 64 * 1024;

/// Inputs for one upload preparation. `path` is the
/// destination on the executor; `source` is the local file
/// whose bytes and hash the manifest signs.
pub struct UploadParams<'a> {
    /// Target machine; must match the session scope.
    pub machine: &'a str,
    /// Unix user on the target machine; must match the
    /// session scope and must not be `root` in v1.
    pub user: &'a str,
    /// Absolute destination path on the executor.
    pub path: &'a str,
    /// Local source file to upload.
    pub source: &'a Path,
    /// Permission bits for the landed file, at most
    /// `0o777`; `None` lets the executor umask decide.
    pub mode: Option<u32>,
    /// Whether an existing destination may be replaced.
    /// Default refuse: `false` unless the caller decided.
    pub overwrite: bool,
    /// Mandatory one-sentence purpose summary, inside both
    /// manifest signatures.
    pub purpose: &'a str,
}

/// One prepared upload: the signed request ready for the
/// transfer route, plus the local source the chunks are
/// read from. The transfer ID inside the manifest names
/// the transfer for acknowledgements and resume.
pub struct PreparedUpload {
    request: TransferRequest,
    source: PathBuf,
    size: u64,
}

impl PreparedUpload {
    /// The signed transfer request: capability token,
    /// dual-signed manifest, and session public keys.
    #[must_use]
    pub const fn request(&self) -> &TransferRequest {
        &self.request
    }

    /// Client-generated transfer identifier from the signed
    /// manifest.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.request.signed_manifest.manifest.transfer_id
    }

    /// Source file size in bytes, as signed in the manifest.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Iterate chunks from `offset`, the acknowledged
    /// resume point (`0` for a fresh upload). Each chunk
    /// carries at most the protocol raw chunk size; an
    /// empty file, or an offset exactly at end of file,
    /// yields no chunks.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Invalid`] when `offset` is
    /// past the signed size, and [`ClientError::Io`] when
    /// the source cannot be opened or sought.
    pub fn chunks_from(&self, offset: u64) -> Result<UploadChunks, ClientError> {
        if offset > self.size {
            return Err(ClientError::Invalid);
        }
        let mut file = File::open(&self.source).map_err(|_| ClientError::Io)?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| ClientError::Io)?;
        Ok(UploadChunks {
            file,
            transfer_id: self.transfer_id().to_owned(),
            offset,
            remaining: self.size - offset,
        })
    }
}

/// Offset-tagged upload chunks read from the source file
/// on demand. A source that shrank after preparation
/// yields one [`ClientError::Io`] item instead of a short
/// chunk the executor would reject as a gap.
pub struct UploadChunks {
    file: File,
    transfer_id: String,
    offset: u64,
    remaining: u64,
}

impl Iterator for UploadChunks {
    type Item = Result<TransferChunk, ClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let want =
            usize::try_from(self.remaining.min(CHUNK_RAW_BYTES as u64)).unwrap_or(CHUNK_RAW_BYTES);
        let mut data = vec![0_u8; want];
        if self.file.read_exact(&mut data).is_err() {
            self.remaining = 0;
            return Some(Err(ClientError::Io));
        }
        let chunk = TransferChunk::new(self.transfer_id.clone(), self.offset, &data);
        self.offset += want as u64;
        self.remaining -= want as u64;
        Some(Ok(chunk))
    }
}

/// Prepare one upload: stream-hash the local source,
/// generate the transfer ID, and dual-sign the manifest
/// with the session key. Signing refuses a malformed
/// manifest and a `root` user before anything is sent;
/// executor verification re-checks both and is
/// authoritative.
///
/// # Errors
///
/// Returns [`ClientError::Invalid`] when the source is not
/// a regular file or the manifest is malformed,
/// [`ClientError::Io`] on source read failure, and
/// [`ClientError::Random`] when transfer-ID generation
/// fails.
pub fn prepare_upload(
    session: &Session,
    token: &str,
    params: &UploadParams<'_>,
) -> Result<PreparedUpload, ClientError> {
    let mut file = File::open(params.source).map_err(|_| ClientError::Io)?;
    if !file.metadata().map_err(|_| ClientError::Io)?.is_file() {
        return Err(ClientError::Invalid);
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
    }
    let manifest = TransferManifest {
        transfer_id: generate_transfer_id().map_err(|_| ClientError::Random)?,
        direction: TransferDirection::Upload,
        machine: params.machine.to_owned(),
        user: params.user.to_owned(),
        path: params.path.to_owned(),
        size: Some(size),
        sha384: Some(Base64UrlUnpadded::encode_string(&hasher.finalize())),
        mode: params.mode,
        overwrite: params.overwrite,
        purpose: params.purpose.to_owned(),
    };
    Ok(PreparedUpload {
        request: transfer_request(session, token, &manifest).map_err(|_| ClientError::Invalid)?,
        source: params.source.to_path_buf(),
        size,
    })
}

fn generate_transfer_id() -> Result<String, DownloadReceiveError> {
    let mut transfer_id = [0_u8; 16];
    getrandom::fill(&mut transfer_id).map_err(|_| DownloadReceiveError::Random)?;
    Ok(Base64UrlUnpadded::encode_string(&transfer_id))
}

fn transfer_request(
    session: &Session,
    token: &str,
    manifest: &TransferManifest,
) -> Result<TransferRequest, DownloadReceiveError> {
    let signed_manifest = sign_transfer_manifest(&session.signing_key, manifest)
        .map_err(|_| DownloadReceiveError::Malformed)?;
    let public = session.signing_key.verifying_key().public_key();
    Ok(TransferRequest {
        token: token.to_owned(),
        signed_manifest,
        session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
        session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
    })
}

/// Inputs for one download preparation. `path` is the source
/// on the executor; `destination` is the local file the
/// verified bytes land at.
pub struct DownloadParams<'a> {
    /// Target machine; must match the session scope.
    pub machine: &'a str,
    /// Unix user on the target machine; must match the
    /// session scope and must not be `root` in v1.
    pub user: &'a str,
    /// Absolute source path on the executor.
    pub path: &'a str,
    /// Local destination file. Its parent must already
    /// exist; nothing creates directories.
    pub destination: &'a Path,
    /// Permission bits for the landed local file, at most
    /// `0o777`; `None` lets the local umask decide at temp
    /// creation. This is a local decision only and never
    /// enters the signed manifest, whose mode is upload-only.
    pub mode: Option<u32>,
    /// Whether an existing local destination may be
    /// replaced. Default refuse: `false` unless the caller
    /// decided. Local only; the manifest overwrite flag is
    /// always false for a download.
    pub overwrite: bool,
    /// Largest download the caller accepts, in bytes. A
    /// chunk crossing the cap aborts and deletes the temp
    /// file, so an unbounded sender cannot fill the disk
    /// before the trailer arrives. `None` is the caller's
    /// explicit decision to accept any size; there is no
    /// invented default.
    pub max_bytes: Option<u64>,
    /// Existing transfer ID to resume a retained temp file
    /// under, or `None` to generate a fresh one. A supplied
    /// ID must be unpadded base64url for at least 16 bytes,
    /// exactly as a generated one is.
    pub transfer_id: Option<&'a str>,
    /// Mandatory one-sentence purpose summary, inside both
    /// manifest signatures.
    pub purpose: &'a str,
}

/// Outcome of offering one download chunk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadChunkOutcome {
    /// Chunk appended; acknowledge `next_offset`.
    Accepted {
        /// Next expected byte offset.
        next_offset: u64,
    },
    /// Chunk resends already-received bytes exactly; nothing
    /// was written, acknowledge `next_offset`.
    Duplicate {
        /// Next expected byte offset.
        next_offset: u64,
    },
    /// Chunk starts past the expected offset; nothing was
    /// written, resume from `expected_offset`.
    Gap {
        /// Offset the receiver is waiting for.
        expected_offset: u64,
    },
}

/// Why a download was refused or failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownloadReceiveError {
    /// Random generation for a fresh transfer ID failed.
    Random,
    /// The manifest is malformed (including a `root` user),
    /// the destination parent is missing or not a directory,
    /// the destination or retained temp file is not a
    /// regular file, the supplied transfer ID or local mode
    /// is malformed, or a chunk or trailer names another
    /// transfer or is empty, partially overlapping,
    /// inconsistent with stored bytes, or undecodable.
    Malformed,
    /// Destination exists and the caller did not explicitly
    /// overwrite it.
    Exists,
    /// A chunk would cross the caller's `max_bytes` cap;
    /// the temp file was deleted.
    TooLarge,
    /// Received bytes do not match the trailer size and
    /// SHA-384; the temp file was deleted.
    HashMismatch,
    /// Finish was called before every trailer byte arrived;
    /// the temp file is retained for resume.
    Incomplete {
        /// Bytes received so far.
        received: u64,
        /// Trailer total size.
        size: u64,
    },
    /// Filesystem operation failed.
    Io,
}

impl std::fmt::Display for DownloadReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Random => write!(f, "random generation failed"),
            Self::Malformed => write!(f, "malformed download"),
            Self::Exists => write!(f, "download destination exists"),
            Self::TooLarge => write!(f, "download exceeds the accepted size"),
            Self::HashMismatch => write!(f, "download hash mismatch"),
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

/// One prepared download: the signed request ready for the
/// transfer route, plus the local temp file chunks land in
/// until the trailer verifies. The transfer ID inside the
/// manifest names the transfer for acknowledgements and
/// resume.
pub struct PreparedDownload {
    request: TransferRequest,
    destination: PathBuf,
    temp_path: PathBuf,
    file: File,
    mode: Option<u32>,
    overwrite: bool,
    max_bytes: Option<u64>,
    received: u64,
    hasher: Sha384,
    finished: bool,
}

impl PreparedDownload {
    /// The signed transfer request: capability token,
    /// dual-signed manifest, and session public keys.
    #[must_use]
    pub const fn request(&self) -> &TransferRequest {
        &self.request
    }

    /// Client-generated transfer identifier from the signed
    /// manifest.
    #[must_use]
    pub fn transfer_id(&self) -> &str {
        &self.request.signed_manifest.manifest.transfer_id
    }

    /// Local destination the verified bytes land at.
    #[must_use]
    pub fn destination(&self) -> &Path {
        &self.destination
    }

    /// Retained temp file holding the bytes received so
    /// far, in the destination directory.
    #[must_use]
    pub fn temp_path(&self) -> &Path {
        &self.temp_path
    }

    /// Next expected byte offset: bytes received so far,
    /// which is also the resume offset after a channel drop.
    #[must_use]
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Acknowledgement naming the next expected offset, for
    /// the sender to resume from.
    #[must_use]
    pub fn ack(&self) -> TransferAck {
        TransferAck {
            transfer_id: self.transfer_id().to_owned(),
            next_offset: self.received,
        }
    }

    /// Offer one chunk. Only the next expected chunk
    /// appends; duplicates are verified byte-for-byte
    /// against the temp file before being acknowledged, and
    /// a gap is answered with the expected offset.
    ///
    /// # Errors
    ///
    /// [`DownloadReceiveError::Malformed`] for a chunk
    /// naming another transfer or an empty, partially
    /// overlapping, inconsistent, or undecodable chunk (a
    /// malformed chunk writes nothing),
    /// [`DownloadReceiveError::TooLarge`] when the chunk
    /// crosses the caller's cap (the temp file is deleted),
    /// and [`DownloadReceiveError::Io`] on filesystem
    /// failure.
    pub fn write_chunk(
        &mut self,
        chunk: &TransferChunk,
    ) -> Result<DownloadChunkOutcome, DownloadReceiveError> {
        if self.finished || chunk.transfer_id != self.transfer_id() {
            return Err(DownloadReceiveError::Malformed);
        }
        let data = chunk
            .data_bytes()
            .map_err(|_| DownloadReceiveError::Malformed)?;
        if data.is_empty() {
            return Err(DownloadReceiveError::Malformed);
        }
        let len = u64::try_from(data.len()).map_err(|_| DownloadReceiveError::Malformed)?;
        let end = chunk
            .offset
            .checked_add(len)
            .ok_or(DownloadReceiveError::Malformed)?;
        if chunk.offset > self.received {
            return Ok(DownloadChunkOutcome::Gap {
                expected_offset: self.received,
            });
        }
        if chunk.offset < self.received {
            if end > self.received {
                return Err(DownloadReceiveError::Malformed);
            }
            // Duplicate: prove the resend matches what is
            // stored instead of trusting the offset alone.
            download_io(self.file.seek(SeekFrom::Start(chunk.offset)))?;
            let mut stored = vec![0_u8; data.len()];
            download_io(self.file.read_exact(&mut stored))?;
            download_io(self.file.seek(SeekFrom::End(0)))?;
            if stored != data {
                return Err(DownloadReceiveError::Malformed);
            }
            return Ok(DownloadChunkOutcome::Duplicate {
                next_offset: self.received,
            });
        }
        if self.max_bytes.is_some_and(|max| end > max) {
            let _ = std::fs::remove_file(&self.temp_path);
            self.finished = true;
            return Err(DownloadReceiveError::TooLarge);
        }
        download_io(self.file.write_all(&data))?;
        self.hasher.update(&data);
        self.received = end;
        Ok(DownloadChunkOutcome::Accepted { next_offset: end })
    }

    /// Verify the trailer size and whole-file SHA-384
    /// against the received bytes, fsync, apply any local
    /// mode, and atomically land the file at the
    /// destination. Without explicit overwrite the landing
    /// is a hard link that fails if the destination appeared
    /// meanwhile, never a replacing rename.
    ///
    /// # Errors
    ///
    /// [`DownloadReceiveError::Malformed`] for a trailer
    /// naming another transfer or with a malformed hash,
    /// [`DownloadReceiveError::Incomplete`] before all
    /// trailer bytes arrive (temp retained),
    /// [`DownloadReceiveError::HashMismatch`] when the
    /// received bytes do not match the trailer (temp
    /// deleted), [`DownloadReceiveError::Exists`] when the
    /// destination appeared without overwrite, and
    /// [`DownloadReceiveError::Io`] on filesystem failure. A
    /// second finish is
    /// [`DownloadReceiveError::Malformed`].
    pub fn finish(&mut self, trailer: &TransferTrailer) -> Result<PathBuf, DownloadReceiveError> {
        if self.finished
            || trailer.transfer_id != self.transfer_id()
            || !trailer.sha384_well_formed()
        {
            return Err(DownloadReceiveError::Malformed);
        }
        if self.received < trailer.size {
            return Err(DownloadReceiveError::Incomplete {
                received: self.received,
                size: trailer.size,
            });
        }
        let expected = Base64UrlUnpadded::decode_vec(&trailer.sha384)
            .map_err(|_| DownloadReceiveError::Malformed)?;
        if self.received != trailer.size
            || self.hasher.clone().finalize().as_slice() != expected.as_slice()
        {
            let _ = std::fs::remove_file(&self.temp_path);
            self.finished = true;
            return Err(DownloadReceiveError::HashMismatch);
        }
        check_download_destination(&self.destination, self.overwrite)?;
        download_io(self.file.sync_all())?;
        if let Some(mode) = self.mode {
            download_io(std::fs::set_permissions(
                &self.temp_path,
                std::fs::Permissions::from_mode(mode),
            ))?;
        }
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
        // Make the landing itself durable, not just the bytes.
        if let Some(parent) = self.destination.parent()
            && let Ok(dir) = File::open(if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            })
        {
            let _ = dir.sync_all();
        }
        Ok(self.destination.clone())
    }

    /// Abandon the download and delete the temp file, so no
    /// resume state survives a cancel.
    ///
    /// # Errors
    ///
    /// [`DownloadReceiveError::Io`] when the temp file
    /// cannot be removed.
    pub fn abort(mut self) -> Result<(), DownloadReceiveError> {
        self.finished = true;
        match std::fs::remove_file(&self.temp_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(DownloadReceiveError::Io),
        }
    }
}

/// Refuse a destination that exists without explicit
/// overwrite, and any existing destination that is not a
/// regular file (a symlink is never followed into place).
fn check_download_destination(
    destination: &Path,
    overwrite: bool,
) -> Result<(), DownloadReceiveError> {
    match std::fs::symlink_metadata(destination) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(DownloadReceiveError::Malformed);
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

/// Open and rehash a retained download temp file, resuming
/// from its length. Absent temp file is a fresh download.
fn open_retained_download_temp(
    temp_path: &Path,
    max_bytes: Option<u64>,
) -> Result<Option<(File, u64, Sha384)>, DownloadReceiveError> {
    let meta = match std::fs::symlink_metadata(temp_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(DownloadReceiveError::Io),
    };
    if !meta.file_type().is_file() {
        return Err(DownloadReceiveError::Malformed);
    }
    if max_bytes.is_some_and(|max| meta.len() > max) {
        return Err(DownloadReceiveError::TooLarge);
    }
    let mut file = download_io(OpenOptions::new().read(true).write(true).open(temp_path))?;
    let mut hasher = Sha384::new();
    let mut received: u64 = 0;
    let mut block = vec![0_u8; HASH_BLOCK_BYTES];
    loop {
        let read = download_io(file.read(&mut block))?;
        if read == 0 {
            break;
        }
        hasher.update(&block[..read]);
        received = received
            .checked_add(read as u64)
            .ok_or(DownloadReceiveError::Malformed)?;
    }
    if received != meta.len() {
        return Err(DownloadReceiveError::Malformed);
    }
    Ok(Some((file, received, hasher)))
}

/// Prepare one download: dual-sign the manifest with the
/// session key and open the local receiver. Signing refuses
/// a malformed manifest and a `root` user before any temp
/// file is created; executor verification re-checks both
/// and is authoritative. A retained temp file under a
/// supplied transfer ID is rehashed and resumed from its
/// length.
///
/// # Errors
///
/// Returns [`DownloadReceiveError::Malformed`] for a
/// malformed manifest, transfer ID, or local mode, a
/// missing destination parent, or a non-regular destination
/// or retained temp file,
/// [`DownloadReceiveError::Exists`] when the destination
/// exists without explicit overwrite,
/// [`DownloadReceiveError::TooLarge`] when a retained temp
/// file already crosses the caller's cap,
/// [`DownloadReceiveError::Random`] when transfer-ID
/// generation fails, and [`DownloadReceiveError::Io`] on
/// filesystem failure.
pub fn prepare_download(
    session: &Session,
    token: &str,
    params: &DownloadParams<'_>,
) -> Result<PreparedDownload, DownloadReceiveError> {
    if params.mode.is_some_and(|mode| mode > MAX_TRANSFER_MODE)
        || params.destination.file_name().is_none()
    {
        return Err(DownloadReceiveError::Malformed);
    }
    let transfer_id = match params.transfer_id {
        Some(id) => {
            let decoded =
                Base64UrlUnpadded::decode_vec(id).map_err(|_| DownloadReceiveError::Malformed)?;
            if decoded.len() < MIN_TRANSFER_ID_LEN
                || id
                    .chars()
                    .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            {
                return Err(DownloadReceiveError::Malformed);
            }
            id.to_owned()
        }
        None => generate_transfer_id()?,
    };
    let destination = params.destination.to_path_buf();
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let parent_meta = match std::fs::metadata(&parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(DownloadReceiveError::Malformed);
        }
        Err(_) => return Err(DownloadReceiveError::Io),
    };
    if !parent_meta.is_dir() {
        return Err(DownloadReceiveError::Malformed);
    }
    check_download_destination(&destination, params.overwrite)?;
    let temp_path = parent.join(format!(".musecutor-download-{transfer_id}.part"));

    // Validate and rehash any retained temp file before
    // signing, so a refused preparation mutates nothing.
    let retained = open_retained_download_temp(&temp_path, params.max_bytes)?;

    let manifest = TransferManifest {
        transfer_id,
        direction: TransferDirection::Download,
        machine: params.machine.to_owned(),
        user: params.user.to_owned(),
        path: params.path.to_owned(),
        size: None,
        sha384: None,
        mode: None,
        overwrite: false,
        purpose: params.purpose.to_owned(),
    };
    let request = transfer_request(session, token, &manifest)?;

    let (mut file, received, hasher) = if let Some(retained) = retained {
        retained
    } else {
        // A local mode is applied at finish, so the temp
        // file stays private until then; without a mode
        // the kernel umask decides at creation.
        let create_mode = if params.mode.is_some() { 0o600 } else { 0o666 };
        let file = download_io(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(create_mode)
                .open(&temp_path),
        )?;
        (file, 0, Sha384::new())
    };
    download_io(file.seek(SeekFrom::End(0)))?;
    Ok(PreparedDownload {
        request,
        destination,
        temp_path,
        file,
        mode: params.mode,
        overwrite: params.overwrite,
        max_bytes: params.max_bytes,
        received,
        hasher,
        finished: false,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use musecutor_protocol::transfer::verify_transfer_manifest;

    use super::*;

    fn temp_source(bytes: &[u8]) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "musecutor-client-transfer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        path
    }

    fn params<'a>(source: &'a Path, user: &'a str) -> UploadParams<'a> {
        UploadParams {
            machine: "host-b",
            user,
            path: "/home/carol/report.bin",
            source,
            mode: Some(0o640),
            overwrite: false,
            purpose: "Upload the report for review.",
        }
    }

    #[test]
    fn prepared_upload_signs_manifest_and_streams_chunks() {
        // Binary content past one chunk, so chunk offsets
        // and reassembly are exercised, not just one frame.
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 5)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let source = temp_source(&bytes);
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();

        assert_eq!(prepared.size(), bytes.len() as u64);
        let manifest = &prepared.request().signed_manifest.manifest;
        assert_eq!(manifest.size, Some(bytes.len() as u64));
        assert_eq!(
            manifest.sha384.as_deref(),
            Some(Base64UrlUnpadded::encode_string(&Sha384::digest(&bytes)).as_str())
        );
        verify_transfer_manifest(
            &session.signing_key.verifying_key(),
            &prepared.request().signed_manifest,
            "host-b",
            "carol",
        )
        .unwrap();

        let chunks: Vec<TransferChunk> = prepared
            .chunks_from(0)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].offset, 0);
        assert_eq!(chunks[1].offset, CHUNK_RAW_BYTES as u64);
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.transfer_id == prepared.transfer_id())
        );
        let reassembled: Vec<u8> = chunks
            .iter()
            .flat_map(|chunk| chunk.data_bytes().unwrap())
            .collect();
        assert_eq!(reassembled, bytes);

        // Resume from the acknowledged offset yields only
        // the unacknowledged tail.
        let tail: Vec<TransferChunk> = prepared
            .chunks_from(CHUNK_RAW_BYTES as u64)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].data_bytes().unwrap(), &bytes[CHUNK_RAW_BYTES..]);
        std::fs::remove_file(&source).unwrap();
    }

    #[test]
    fn prepared_upload_refuses_root_directory_and_past_end_offset() {
        let source = temp_source(b"hello");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        assert!(matches!(
            prepare_upload(&session, "token", &params(&source, "root")),
            Err(ClientError::Invalid)
        ));
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        assert!(matches!(
            prepared.chunks_from(prepared.size() + 1),
            Err(ClientError::Invalid)
        ));
        assert_eq!(prepared.chunks_from(prepared.size()).unwrap().count(), 0);
        std::fs::remove_file(&source).unwrap();

        let directory = std::env::temp_dir();
        assert!(matches!(
            prepare_upload(&session, "token", &params(&directory, "carol")),
            Err(ClientError::Invalid)
        ));
    }

    #[test]
    fn empty_upload_signs_zero_size_and_yields_no_chunks() {
        let source = temp_source(b"");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let prepared = prepare_upload(&session, "token", &params(&source, "carol")).unwrap();
        assert_eq!(prepared.size(), 0);
        assert_eq!(prepared.chunks_from(0).unwrap().count(), 0);
        std::fs::remove_file(&source).unwrap();
    }
    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "musecutor-client-download-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn download_params<'a>(
        destination: &'a Path,
        user: &'a str,
        transfer_id: Option<&'a str>,
    ) -> DownloadParams<'a> {
        DownloadParams {
            machine: "host-b",
            user,
            path: "/home/carol/report.bin",
            destination,
            mode: Some(0o640),
            overwrite: false,
            max_bytes: None,
            transfer_id,
            purpose: "Download the report for review.",
        }
    }

    fn trailer(prepared: &PreparedDownload, bytes: &[u8]) -> TransferTrailer {
        TransferTrailer {
            transfer_id: prepared.transfer_id().to_owned(),
            size: bytes.len() as u64,
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(bytes)),
        }
    }

    fn chunk(prepared: &PreparedDownload, offset: u64, bytes: &[u8]) -> TransferChunk {
        TransferChunk::new(prepared.transfer_id().to_owned(), offset, bytes)
    }

    #[test]
    fn prepared_download_signs_manifest_receives_and_lands() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        std::fs::write(&destination, b"old").unwrap();
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let mut params = download_params(&destination, "carol", None);
        params.overwrite = true;
        let mut prepared = prepare_download(&session, "token", &params).unwrap();

        let manifest = &prepared.request().signed_manifest.manifest;
        assert_eq!(manifest.direction, TransferDirection::Download);
        assert_eq!(manifest.size, None);
        assert_eq!(manifest.sha384, None);
        assert_eq!(manifest.mode, None);
        assert!(!manifest.overwrite);
        verify_transfer_manifest(
            &session.signing_key.verifying_key(),
            &prepared.request().signed_manifest,
            "host-b",
            "carol",
        )
        .unwrap();
        assert_eq!(prepared.received(), 0);
        assert_eq!(prepared.ack().next_offset, 0);

        // Binary content past one chunk, with a gap and an
        // exact duplicate before the tail lands.
        let bytes: Vec<u8> = (0..CHUNK_RAW_BYTES + 5)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        assert_eq!(
            prepared
                .write_chunk(&chunk(
                    &prepared,
                    CHUNK_RAW_BYTES as u64,
                    &bytes[CHUNK_RAW_BYTES..],
                ))
                .unwrap(),
            DownloadChunkOutcome::Gap { expected_offset: 0 }
        );
        assert_eq!(
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..CHUNK_RAW_BYTES]))
                .unwrap(),
            DownloadChunkOutcome::Accepted {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        assert_eq!(
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..CHUNK_RAW_BYTES]))
                .unwrap(),
            DownloadChunkOutcome::Duplicate {
                next_offset: CHUNK_RAW_BYTES as u64,
            }
        );
        assert!(matches!(
            prepared.write_chunk(&chunk(&prepared, 0, b"wrong")),
            Err(DownloadReceiveError::Malformed)
        ));
        assert!(matches!(
            prepared.write_chunk(&chunk(
                &prepared,
                CHUNK_RAW_BYTES as u64 - 1,
                &bytes[CHUNK_RAW_BYTES - 1..],
            )),
            Err(DownloadReceiveError::Malformed)
        ));
        // Incomplete finish retains the temp file for resume.
        assert!(matches!(
            prepared.finish(&trailer(&prepared, &bytes)),
            Err(DownloadReceiveError::Incomplete { .. })
        ));
        assert!(prepared.temp_path().exists());

        prepared
            .write_chunk(&chunk(
                &prepared,
                CHUNK_RAW_BYTES as u64,
                &bytes[CHUNK_RAW_BYTES..],
            ))
            .unwrap();
        let landed = prepared.finish(&trailer(&prepared, &bytes)).unwrap();
        assert_eq!(landed, destination);
        assert_eq!(std::fs::read(&destination).unwrap(), bytes);
        assert!(!prepared.temp_path().exists());
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepared_download_resumes_retained_temp_by_transfer_id() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let transfer_id = Base64UrlUnpadded::encode_string(&[9; 16]);
        let bytes = b"resume me please";
        {
            let mut prepared = prepare_download(
                &session,
                "token",
                &download_params(&destination, "carol", Some(&transfer_id)),
            )
            .unwrap();
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..6]))
                .unwrap();
            // Dropping without finishing retains the temp file.
        }
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", Some(&transfer_id)),
        )
        .unwrap();
        assert_eq!(prepared.received(), 6);
        assert_eq!(prepared.ack().next_offset, 6);
        assert_eq!(
            prepared
                .write_chunk(&chunk(&prepared, 0, &bytes[..6]))
                .unwrap(),
            DownloadChunkOutcome::Duplicate { next_offset: 6 }
        );
        prepared
            .write_chunk(&chunk(&prepared, 6, &bytes[6..]))
            .unwrap();
        prepared.finish(&trailer(&prepared, bytes)).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), bytes);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepared_download_refusals_and_abort() {
        let dir = temp_dir();
        let destination = dir.join("report.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);

        // Root is refused before any temp file is created.
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&destination, "root", None),
            ),
            Err(DownloadReceiveError::Malformed)
        ));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        // Existing destination without explicit overwrite,
        // a missing parent, a malformed transfer ID, and a
        // malformed local mode are all refused.
        std::fs::write(&destination, b"old").unwrap();
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&destination, "carol", None),
            ),
            Err(DownloadReceiveError::Exists)
        ));
        assert_eq!(std::fs::read(&destination).unwrap(), b"old");
        let missing = dir.join("nope/report.bin");
        assert!(matches!(
            prepare_download(&session, "token", &download_params(&missing, "carol", None),),
            Err(DownloadReceiveError::Malformed)
        ));
        let other = dir.join("other.bin");
        assert!(matches!(
            prepare_download(
                &session,
                "token",
                &download_params(&other, "carol", Some("short")),
            ),
            Err(DownloadReceiveError::Malformed)
        ));
        let mut params = download_params(&other, "carol", None);
        params.mode = Some(0o1000);
        assert!(matches!(
            prepare_download(&session, "token", &params),
            Err(DownloadReceiveError::Malformed)
        ));

        // Abort deletes the temp file and lands nothing.
        let mut prepared =
            prepare_download(&session, "token", &download_params(&other, "carol", None)).unwrap();
        prepared
            .write_chunk(&chunk(&prepared, 0, b"partial"))
            .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        prepared.abort().unwrap();
        assert!(!temp_path.exists());
        assert!(!other.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prepared_download_hash_mismatch_and_cap_delete_temp() {
        let dir = temp_dir();
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);

        let destination = dir.join("report.bin");
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        prepared
            .write_chunk(&chunk(&prepared, 0, b"hello"))
            .unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        assert!(matches!(
            prepared.finish(&trailer(&prepared, b"world")),
            Err(DownloadReceiveError::HashMismatch)
        ));
        assert!(!temp_path.exists());
        assert!(!destination.exists());

        let capped = dir.join("capped.bin");
        let mut params = download_params(&capped, "carol", None);
        params.max_bytes = Some(5);
        let mut prepared = prepare_download(&session, "token", &params).unwrap();
        let temp_path = prepared.temp_path().to_path_buf();
        assert!(matches!(
            prepared.write_chunk(&chunk(&prepared, 0, b"123456")),
            Err(DownloadReceiveError::TooLarge)
        ));
        assert!(!temp_path.exists());
        assert!(!capped.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_download_lands_zero_bytes() {
        let dir = temp_dir();
        let destination = dir.join("empty.bin");
        let session = Session::from_seeds("request".to_owned(), [3; 32], [4; 32]);
        let mut prepared = prepare_download(
            &session,
            "token",
            &download_params(&destination, "carol", None),
        )
        .unwrap();
        prepared.finish(&trailer(&prepared, b"")).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
