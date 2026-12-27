//! Executor-side download sender (issue #58).
//!
//! A download start cannot assert size or hash up front: the
//! executor reads the file, streams offset-tagged chunks, and
//! reports the actual size and whole-file SHA-384 in a trailer the
//! client verifies before renaming. This module is that reading
//! half only; channel frames, coordinator relay, client transport,
//! and audit are the remaining #58 slices, so nothing here knows
//! about sessions or the wire.
//!
//! Resume is by byte offset: opening at a nonzero offset re-reads
//! and hashes the prefix without emitting it, so the trailer hash
//! always covers the whole file, never only the resumed tail.
//! A file that changes size or modification time while being read
//! aborts instead of producing a trailer for bytes that never
//! coexisted; the caller discards the partial download.
//!
//! Transfer IO is tokio (`tokio::fs`), per the #223 event-loop
//! decision; the root helper never receives file chunks.

use std::fmt;
use std::io;
use std::path::Path;
use std::time::SystemTime;

use musecutor_protocol::chunking::CHUNK_RAW_BYTES;
use sha2::{Digest, Sha384};
use tokio::io::AsyncReadExt as _;

/// One offset-tagged chunk of a download. Offsets are contiguous
/// from the resume offset, so the receiver can dedup by offset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadChunk {
    /// Byte offset of `data` in the file.
    pub offset: u64,
    /// Chunk bytes, at most the protocol chunk size, never empty.
    pub data: Vec<u8>,
}

/// The trailer reported after the last chunk: the actual size and
/// whole-file SHA-384 the client verifies before renaming.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DownloadTrailer {
    /// Total file size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-384 of the whole file.
    pub sha384_hex: String,
}

/// Why a download could not be opened, streamed, or finished.
#[derive(Debug)]
pub enum DownloadError {
    /// The file could not be opened or read.
    Io(io::Error),
    /// The path is a symbolic link; downloads name one regular
    /// file directly, never through a link.
    Symlink,
    /// The path exists but is not a regular file.
    NotRegularFile,
    /// The resume offset is past the end of the file.
    OffsetBeyondEnd,
    /// The file changed size or modification time while being
    /// read; the partial download must be discarded.
    ChangedDuringRead,
    /// `finish` was called before every byte was streamed.
    Incomplete,
}

impl fmt::Display for DownloadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "download io error: {error}"),
            Self::Symlink => write!(f, "download path is a symbolic link"),
            Self::NotRegularFile => write!(f, "download path is not a regular file"),
            Self::OffsetBeyondEnd => write!(f, "download resume offset is past end of file"),
            Self::ChangedDuringRead => write!(f, "download file changed while being read"),
            Self::Incomplete => write!(f, "download finished before all bytes streamed"),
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

/// Streaming reader for one download. Chunks come out in offset
/// order through [`DownloadSender::next_chunk`]; the trailer from
/// [`DownloadSender::finish`] is only produced for a file that
/// stayed unchanged for the whole read.
#[derive(Debug)]
pub struct DownloadSender {
    file: tokio::fs::File,
    size: u64,
    modified: Option<SystemTime>,
    offset: u64,
    hasher: Sha384,
}

impl DownloadSender {
    /// Open `path` for download, resuming at `resume_offset`.
    ///
    /// The prefix before `resume_offset` is read and hashed but
    /// not emitted, keeping the trailer hash whole-file. Symbolic
    /// links and non-regular files are refused.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadError`] when the path is a link or not a
    /// regular file, the offset is past the end, the file changes
    /// during the prefix read, or opening/reading fails.
    pub async fn open(path: &Path, resume_offset: u64) -> Result<Self, DownloadError> {
        use std::os::unix::fs::MetadataExt as _;

        let link_metadata = tokio::fs::symlink_metadata(path).await?;
        if link_metadata.file_type().is_symlink() {
            return Err(DownloadError::Symlink);
        }
        if !link_metadata.is_file() {
            return Err(DownloadError::NotRegularFile);
        }
        // O_NOFOLLOW | O_NONBLOCK plus device/inode identity
        // (#686): a symlink swapped in after the metadata
        // check is refused at open, and a different regular
        // file swapped in is caught by identity, not size
        // alone, so the file checked is the file sent.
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
        if resume_offset > size {
            return Err(DownloadError::OffsetBeyondEnd);
        }
        let mut hasher = Sha384::new();
        let mut prefix_done = 0_u64;
        let mut buffer = vec![0_u8; CHUNK_RAW_BYTES];
        while prefix_done < resume_offset {
            let want = usize::try_from((resume_offset - prefix_done).min(CHUNK_RAW_BYTES as u64))
                .unwrap_or(CHUNK_RAW_BYTES);
            file.read_exact(&mut buffer[..want])
                .await
                .map_err(|error| map_read_error(&error))?;
            hasher.update(&buffer[..want]);
            prefix_done += want as u64;
        }
        Ok(Self {
            file,
            size,
            modified: metadata.modified().ok(),
            offset: resume_offset,
            hasher,
        })
    }

    /// Total file size recorded at open.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Offset the next chunk will carry; equals the size once
    /// every byte has streamed.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Read the next chunk, or `None` once every byte has
    /// streamed. A short read means the file shrank mid-download
    /// and is reported as a change, never as a short final chunk.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadError::ChangedDuringRead`] on a short
    /// read and [`DownloadError::Io`] on other read failures.
    pub async fn next_chunk(&mut self) -> Result<Option<DownloadChunk>, DownloadError> {
        if self.offset >= self.size {
            return Ok(None);
        }
        let want = usize::try_from((self.size - self.offset).min(CHUNK_RAW_BYTES as u64))
            .unwrap_or(CHUNK_RAW_BYTES);
        let mut data = vec![0_u8; want];
        self.file
            .read_exact(&mut data)
            .await
            .map_err(|error| map_read_error(&error))?;
        self.hasher.update(&data);
        let chunk = DownloadChunk {
            offset: self.offset,
            data,
        };
        self.offset += want as u64;
        Ok(Some(chunk))
    }

    /// Finish the download and produce the trailer. Every byte
    /// must have streamed, and the file must still have the size
    /// and modification time recorded at open, with nothing
    /// readable past the recorded size.
    ///
    /// # Errors
    ///
    /// Returns [`DownloadError::Incomplete`] before the last
    /// chunk, [`DownloadError::ChangedDuringRead`] when the file
    /// changed, and [`DownloadError::Io`] on stat/read failure.
    pub async fn finish(mut self) -> Result<DownloadTrailer, DownloadError> {
        if self.offset != self.size {
            return Err(DownloadError::Incomplete);
        }
        let metadata = self.file.metadata().await?;
        if metadata.len() != self.size || metadata.modified().ok() != self.modified {
            return Err(DownloadError::ChangedDuringRead);
        }
        let mut extra = [0_u8; 1];
        if self.file.read(&mut extra).await? != 0 {
            return Err(DownloadError::ChangedDuringRead);
        }
        Ok(DownloadTrailer {
            size: self.size,
            sha384_hex: hex(&self.hasher.finalize()),
        })
    }
}

fn map_read_error(error: &io::Error) -> DownloadError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        DownloadError::ChangedDuringRead
    } else {
        DownloadError::Io(io::Error::new(error.kind(), error.to_string()))
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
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

    async fn drain(sender: &mut DownloadSender) -> Vec<DownloadChunk> {
        let mut chunks = Vec::new();
        while let Some(chunk) = sender.next_chunk().await.expect("chunk") {
            chunks.push(chunk);
        }
        chunks
    }

    #[tokio::test]
    async fn streams_offset_chunks_and_whole_file_trailer() {
        let contents: Vec<u8> = (0..CHUNK_RAW_BYTES * 2 + 5)
            .map(|i| u8::try_from(i % 251).expect("byte"))
            .collect();
        let path = temp_file("chunks", &contents);
        let mut sender = DownloadSender::open(&path, 0).await.expect("open");
        assert_eq!(sender.size(), contents.len() as u64);
        let chunks = drain(&mut sender).await;
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].offset, 0);
        assert_eq!(chunks[1].offset, CHUNK_RAW_BYTES as u64);
        assert_eq!(chunks[2].data.len(), 5);
        let joined: Vec<u8> = chunks.into_iter().flat_map(|chunk| chunk.data).collect();
        assert_eq!(joined, contents);
        let trailer = sender.finish().await.expect("finish");
        assert_eq!(trailer.size, contents.len() as u64);
        assert_eq!(trailer.sha384_hex, hex(&Sha384::digest(&contents)));
    }

    #[tokio::test]
    async fn resume_hashes_prefix_without_emitting_it() {
        let contents = b"0123456789abcdef".repeat(64);
        let path = temp_file("resume", &contents);
        let mut sender = DownloadSender::open(&path, 100).await.expect("open");
        assert_eq!(sender.offset(), 100);
        let chunks = drain(&mut sender).await;
        assert_eq!(chunks[0].offset, 100);
        let joined: Vec<u8> = chunks.into_iter().flat_map(|chunk| chunk.data).collect();
        assert_eq!(joined, contents[100..]);
        let trailer = sender.finish().await.expect("finish");
        assert_eq!(trailer.sha384_hex, hex(&Sha384::digest(&contents)));
    }

    #[tokio::test]
    async fn empty_file_finishes_with_empty_hash() {
        let path = temp_file("empty", b"");
        let mut sender = DownloadSender::open(&path, 0).await.expect("open");
        assert_eq!(sender.next_chunk().await.expect("chunk"), None);
        let trailer = sender.finish().await.expect("finish");
        assert_eq!(trailer.size, 0);
        assert_eq!(trailer.sha384_hex, hex(&Sha384::digest(b"")));
    }

    #[tokio::test]
    async fn refuses_directory_symlink_and_offset_past_end() {
        let path = temp_file("refuse", b"data");
        let dir = path.parent().expect("parent").to_owned();
        assert!(matches!(
            DownloadSender::open(&dir, 0).await,
            Err(DownloadError::NotRegularFile)
        ));
        assert!(matches!(
            DownloadSender::open(&path, 5).await,
            Err(DownloadError::OffsetBeyondEnd)
        ));
        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&path, &link).expect("symlink");
            assert!(matches!(
                DownloadSender::open(&link, 0).await,
                Err(DownloadError::Symlink)
            ));
        }
    }

    #[tokio::test]
    async fn finish_before_last_chunk_is_incomplete() {
        let path = temp_file("incomplete", b"data");
        let sender = DownloadSender::open(&path, 0).await.expect("open");
        assert!(matches!(
            sender.finish().await,
            Err(DownloadError::Incomplete)
        ));
    }

    #[tokio::test]
    async fn growth_during_read_aborts_at_finish() {
        let path = temp_file("growth", b"data");
        let mut sender = DownloadSender::open(&path, 0).await.expect("open");
        let _ = drain(&mut sender).await;
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("append");
        file.write_all(b"more").expect("grow");
        drop(file);
        assert!(matches!(
            sender.finish().await,
            Err(DownloadError::ChangedDuringRead)
        ));
    }
}
