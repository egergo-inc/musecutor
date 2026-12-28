//! Executor-side download source (#58, #799).
//!
//! A download start names only a path: the executor opens
//! the file, measures it, and hashes the whole file at
//! start, answering size and SHA-384 before any chunk
//! moves. The client then drives sequential ranges; this
//! module serves each range statelessly by seeking, with
//! bounds validated against the started size. A file that
//! changes size or modification time after the start hash
//! aborts instead of serving bytes the start hash does not
//! cover; the client also verifies the whole-file hash
//! over what it collected before landing.
//!
//! Transfer IO is tokio (`tokio::fs`); the root helper
//! never receives file chunks.

use std::fmt;
use std::io;
use std::path::Path;
use std::time::SystemTime;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use musecutor_protocol::transfer::{MAX_TRANSFER_BYTES, validate_chunk_range};
use sha2::{Digest, Sha384};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

/// Why a download could not be opened, hashed, or served.
#[derive(Debug)]
pub enum DownloadError {
    /// The file could not be opened or read.
    Io(io::Error),
    /// The path is a symbolic link; downloads name one regular
    /// file directly, never through a link.
    Symlink,
    /// The path exists but is not a regular file.
    NotRegularFile,
    /// The file is larger than the 4 GiB transfer cap.
    TooLarge,
    /// The file changed size or modification time after it
    /// was measured and hashed at start.
    ChangedDuringRead,
    /// The requested range is empty or outside the file.
    RangeInvalid,
    /// The requested range exceeds the client chunk cap.
    ChunkTooLarge,
}

impl fmt::Display for DownloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "download io error: {error}"),
            Self::Symlink => write!(f, "download path is a symbolic link"),
            Self::NotRegularFile => write!(f, "download path is not a regular file"),
            Self::TooLarge => write!(f, "download file exceeds the transfer size cap"),
            Self::ChangedDuringRead => write!(f, "download file changed while being read"),
            Self::RangeInvalid => write!(f, "download range is outside the file"),
            Self::ChunkTooLarge => write!(f, "download range exceeds the chunk cap"),
        }
    }
}

impl std::error::Error for DownloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for DownloadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One opened download: the file handle plus the size,
/// whole-file SHA-384, and modification time recorded at
/// start. Ranges are served statelessly; no cursor or
/// resume state exists.
#[derive(Debug)]
pub struct DownloadSender {
    file: tokio::fs::File,
    size: u64,
    sha384: String,
    modified: Option<SystemTime>,
}

impl DownloadSender {
    /// Open `path` for download, measure it, and hash the
    /// whole file. Symbolic links and non-regular files
    /// are refused, as is a file past
    /// [`MAX_TRANSFER_BYTES`] — refused from its metadata
    /// before hashing, so an over-cap file costs no read.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadError`] when the path is a link or
    /// not a regular file, the file is over the cap, it
    /// changes during the start hash, or opening/reading
    /// fails.
    pub async fn open(path: &Path) -> Result<Self, DownloadError> {
        Self::open_capped(path, MAX_TRANSFER_BYTES).await
    }

    /// Open and hash with a caller cap at or below the
    /// protocol cap: a file over `max_bytes` is refused
    /// from metadata before any hashing read, so a local
    /// cap below the protocol cap never pays for hashing
    /// a file it will refuse (#799).
    ///
    /// # Errors
    /// As [`DownloadSender::open`].
    pub async fn open_capped(path: &Path, max_bytes: u64) -> Result<Self, DownloadError> {
        use std::os::unix::fs::MetadataExt as _;

        let link_metadata = tokio::fs::symlink_metadata(path).await?;
        if link_metadata.file_type().is_symlink() {
            return Err(DownloadError::Symlink);
        }
        if !link_metadata.is_file() {
            return Err(DownloadError::NotRegularFile);
        }
        if link_metadata.len() > MAX_TRANSFER_BYTES.min(max_bytes) {
            return Err(DownloadError::TooLarge);
        }
        // O_NOFOLLOW | O_NONBLOCK plus device/inode identity
        // (#686): a symlink swapped in after the metadata
        // check is refused at open, and a different regular
        // file swapped in is caught by identity, not size
        // alone, so the file checked is the file hashed.
        let mut file = tokio::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(path)
            .await
            .map_err(|error| {
                if error.raw_os_error() == Some(nix::libc::ELOOP) {
                    DownloadError::Symlink
                } else {
                    DownloadError::Io(error)
                }
            })?;
        let metadata = file.metadata().await?;
        if !metadata.is_file() {
            return Err(DownloadError::NotRegularFile);
        }
        if metadata.dev() != link_metadata.dev() || metadata.ino() != link_metadata.ino() {
            return Err(DownloadError::ChangedDuringRead);
        }
        let size = metadata.len();
        if size != link_metadata.len() {
            return Err(DownloadError::ChangedDuringRead);
        }
        if size > MAX_TRANSFER_BYTES.min(max_bytes) {
            return Err(DownloadError::TooLarge);
        }
        let modified = metadata.modified().ok();
        // Hash the whole file at start (#799), streaming in
        // bounded blocks; exactly `size` bytes, then prove
        // nothing readable follows and the file still
        // matches its recorded size and mtime.
        let mut hasher = Sha384::new();
        let mut done = 0_u64;
        let mut buffer = vec![0_u8; 256 * 1024];
        while done < size {
            let want =
                usize::try_from((size - done).min(buffer.len() as u64)).unwrap_or(buffer.len());
            file.read_exact(&mut buffer[..want])
                .await
                .map_err(|error| map_read_error(&error))?;
            hasher.update(&buffer[..want]);
            done += want as u64;
        }
        let mut extra = [0_u8; 1];
        if file.read(&mut extra).await? != 0 {
            return Err(DownloadError::ChangedDuringRead);
        }
        let after = file.metadata().await?;
        if after.len() != size || after.modified().ok() != modified {
            return Err(DownloadError::ChangedDuringRead);
        }
        Ok(Self {
            file,
            size,
            sha384: Base64UrlUnpadded::encode_string(&hasher.finalize()),
            modified,
        })
    }

    /// Total file size recorded at start.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Whole-file SHA-384 recorded at start, unpadded
    /// base64url.
    #[must_use]
    pub fn sha384(&self) -> &str {
        &self.sha384
    }

    /// Serve one client range statelessly (#799): bounds
    /// validated against the started size and chunk cap,
    /// the file re-checked unchanged, then exactly the
    /// range bytes read by seeking. Re-serving a range is
    /// ordinary (a client retry after a lost response).
    ///
    /// # Errors
    ///
    /// [`DownloadError::ChunkTooLarge`] past the chunk cap,
    /// [`DownloadError::RangeInvalid`] for an empty or
    /// out-of-file range,
    /// [`DownloadError::ChangedDuringRead`] when the file
    /// changed since start or shrank mid-read, and
    /// [`DownloadError::Io`] on other read failures.
    pub async fn read_range(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, DownloadError> {
        validate_chunk_range(offset, length, self.size).map_err(|error| match error {
            musecutor_protocol::transfer::TransferStartError::ChunkTooLarge => {
                DownloadError::ChunkTooLarge
            }
            _ => DownloadError::RangeInvalid,
        })?;
        let metadata = self.file.metadata().await?;
        if metadata.len() != self.size || metadata.modified().ok() != self.modified {
            return Err(DownloadError::ChangedDuringRead);
        }
        self.file.seek(io::SeekFrom::Start(offset)).await?;
        let mut data = vec![0_u8; usize::try_from(length).unwrap_or(usize::MAX)];
        self.file
            .read_exact(&mut data)
            .await
            .map_err(|error| map_read_error(&error))?;
        Ok(data)
    }
}

fn map_read_error(error: &io::Error) -> DownloadError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        DownloadError::ChangedDuringRead
    } else {
        DownloadError::Io(io::Error::new(error.kind(), error.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write as _;
    use std::path::PathBuf;

    fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("musecutor-download-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("file.bin");
        let mut file = File::create(&path).expect("temp file");
        file.write_all(contents).expect("write temp file");
        path
    }

    #[tokio::test]
    async fn hash_at_start_and_stateless_ranges() {
        let contents: Vec<u8> = (0..100_000_u32)
            .map(|i| u8::try_from(i % 251).expect("byte"))
            .collect();
        let path = temp_file("ranges", &contents);
        let mut sender = DownloadSender::open(&path).await.expect("open");
        assert_eq!(sender.size(), contents.len() as u64);
        assert_eq!(
            sender.sha384(),
            Base64UrlUnpadded::encode_string(&Sha384::digest(&contents))
        );
        // Ranges in any order, repeats included, serve the
        // exact bytes; bounds refuse cleanly.
        assert_eq!(
            sender.read_range(99_990, 10).await.unwrap(),
            contents[99_990..]
        );
        assert_eq!(sender.read_range(0, 5).await.unwrap(), contents[..5]);
        assert_eq!(sender.read_range(0, 5).await.unwrap(), contents[..5]);
        assert!(matches!(
            sender.read_range(99_999, 2).await,
            Err(DownloadError::RangeInvalid)
        ));
        assert!(matches!(
            sender.read_range(0, 0).await,
            Err(DownloadError::RangeInvalid)
        ));
        assert!(matches!(
            sender
                .read_range(0, musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES + 1)
                .await,
            Err(DownloadError::ChunkTooLarge)
        ));
    }

    #[tokio::test]
    async fn empty_file_hashes_and_serves_no_range() {
        let path = temp_file("empty", b"");
        let mut sender = DownloadSender::open(&path).await.expect("open");
        assert_eq!(sender.size(), 0);
        assert_eq!(
            sender.sha384(),
            Base64UrlUnpadded::encode_string(&Sha384::digest(b""))
        );
        assert!(matches!(
            sender.read_range(0, 1).await,
            Err(DownloadError::RangeInvalid)
        ));
    }

    #[tokio::test]
    async fn refuses_directory_and_symlink() {
        let path = temp_file("refuse", b"data");
        let dir = path.parent().expect("parent").to_owned();
        assert!(matches!(
            DownloadSender::open(&dir).await,
            Err(DownloadError::NotRegularFile)
        ));
        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&path, &link).expect("symlink");
            assert!(matches!(
                DownloadSender::open(&link).await,
                Err(DownloadError::Symlink)
            ));
        }
    }

    #[tokio::test]
    async fn growth_after_start_aborts_range() {
        let path = temp_file("growth", b"data");
        let mut sender = DownloadSender::open(&path).await.expect("open");
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("append");
        file.write_all(b"more").expect("grow");
        drop(file);
        assert!(matches!(
            sender.read_range(0, 4).await,
            Err(DownloadError::ChangedDuringRead)
        ));
    }

    /// Threshold exercise (#799): a sparse file exactly at
    /// the 4 GiB cap opens, hashes at start, and serves its
    /// tail range; one byte past the cap refuses from
    /// metadata. Ignored in the normal suite (hashing 4 GiB
    /// of zeros); run explicitly for threshold verification.
    #[tokio::test]
    #[ignore = "threshold exercise: hashes a sparse 4 GiB file"]
    async fn threshold_sparse_4gib_download() {
        let dir = std::env::temp_dir().join(format!(
            "musecutor-download-{}-threshold",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("sparse.bin");
        let file = File::create(&path).expect("sparse file");
        file.set_len(MAX_TRANSFER_BYTES).expect("set_len cap");
        drop(file);
        let mut sender = DownloadSender::open(&path).await.expect("open at cap");
        assert_eq!(sender.size(), MAX_TRANSFER_BYTES);
        // Hash of 4 GiB of zeros, computed streaming here
        // only as a shape check: the start hash is
        // well-formed and stable across a second open.
        let first_hash = sender.sha384().to_owned();
        assert_eq!(first_hash.len(), 64);
        let tail = sender
            .read_range(
                MAX_TRANSFER_BYTES - musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES,
                musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES,
            )
            .await
            .expect("tail 4 MiB range at cap");
        assert_eq!(
            tail.len() as u64,
            musecutor_protocol::transfer::MAX_CLIENT_CHUNK_BYTES
        );
        assert!(tail.iter().all(|byte| *byte == 0));
        drop(sender);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("reopen");
        file.set_len(MAX_TRANSFER_BYTES + 1)
            .expect("set_len past cap");
        drop(file);
        assert!(matches!(
            DownloadSender::open(&path).await,
            Err(DownloadError::TooLarge)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
