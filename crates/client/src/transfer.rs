//! Client-side upload preparation (#58).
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
//! This is the library half only: no HTTP transport sends
//! the request or the chunks yet, and the coordinator
//! transfer route is a later #58 slice. Chunk iteration
//! starts at any acknowledged offset, which is the client
//! half of resume by transfer ID plus offset.

use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use musecutor_protocol::chunking::CHUNK_RAW_BYTES;
use musecutor_protocol::transfer::{
    TransferChunk, TransferDirection, TransferManifest, TransferRequest, sign_transfer_manifest,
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
    let mut transfer_id = [0_u8; 16];
    getrandom::fill(&mut transfer_id).map_err(|_| ClientError::Random)?;
    let manifest = TransferManifest {
        transfer_id: Base64UrlUnpadded::encode_string(&transfer_id),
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
    let signed_manifest = sign_transfer_manifest(&session.signing_key, &manifest)
        .map_err(|_| ClientError::Invalid)?;
    let public = session.signing_key.verifying_key().public_key();
    Ok(PreparedUpload {
        request: TransferRequest {
            token: token.to_owned(),
            signed_manifest,
            session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
            session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
        },
        source: params.source.to_path_buf(),
        size,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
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
}
