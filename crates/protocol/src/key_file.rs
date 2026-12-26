//! Owner-only private key file reading (#386).
//!
//! Keygens write private keys mode `0600`. A group- or
//! world-readable private key file is operator error that exposes
//! the key to other local users, so readers refuse it at startup
//! instead of silently using it, matching the client session
//! file's permission check.

use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

/// Largest private key file accepted. Every real key read through
/// here is a 32-byte seed; the cap leaves generous headroom while
/// refusing a misconfigured path before it is read into memory.
pub const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 1024;

/// Read a private key file, refusing anything that is not a
/// regular file with no group or other permission bits.
///
/// Permissions are checked on the opened handle, not the path,
/// so the file checked is the file read.
///
/// # Errors
/// Returns the underlying I/O error when the file cannot be
/// opened or read, `PermissionDenied` when it is not a regular
/// file or carries group/other permission bits, and
/// `InvalidData` when it exceeds [`MAX_PRIVATE_KEY_FILE_BYTES`].
pub fn read_owner_only(path: &Path) -> io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private key file must be a regular file with owner-only permissions (0600)",
        ));
    }
    if metadata.len() > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private key file exceeds the maximum accepted size",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_PRIVATE_KEY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "private key file exceeds the maximum accepted size",
        ));
    }
    Ok(bytes)
}

/// Write a new key file and fsync it before returning (#544).
///
/// Refuses to overwrite. Secret files are created mode `0600`.
/// The fsync is the point: without it a crash can leave a
/// zero-filled or truncated key file behind, and an all-zero
/// seed is a known key. Callers fsync the containing directory
/// with [`sync_directory`] after writing the whole set, and
/// remove the files they already wrote when a later write
/// fails, so a partial set never blocks a retry.
///
/// # Errors
/// Returns the underlying I/O error when the file exists or
/// cannot be written and synced.
pub fn write_new_key_file(path: &Path, bytes: &[u8], secret: bool) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    if secret {
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Fsync a directory so the entries created in it are durable.
///
/// # Errors
/// Returns the underlying I/O error when the directory cannot
/// be opened or synced.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use super::{MAX_PRIVATE_KEY_FILE_BYTES, read_owner_only, sync_directory, write_new_key_file};

    fn key_file(name: &str, mode: u32) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("musecutor-key-file-{}-{name}", std::process::id()));
        std::fs::write(&path, [7_u8; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn owner_only_key_file_reads() {
        let path = key_file("ok", 0o600);
        assert_eq!(read_owner_only(&path).unwrap(), [7_u8; 32]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn group_or_world_readable_key_file_is_refused() {
        for (name, mode) in [("group", 0o640), ("world", 0o644)] {
            let path = key_file(name, mode);
            let error = read_owner_only(&path).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn oversize_key_file_is_refused() {
        let path = std::env::temp_dir().join(format!(
            "musecutor-key-file-{}-oversize",
            std::process::id()
        ));
        std::fs::write(
            &path,
            vec![7_u8; usize::try_from(MAX_PRIVATE_KEY_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = read_owner_only(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_key_file_is_an_error() {
        let path = std::env::temp_dir().join("musecutor-key-file-absent");
        assert!(read_owner_only(&path).is_err());
    }

    #[test]
    fn write_new_key_file_refuses_overwrite_and_syncs() {
        let dir = std::env::temp_dir().join(format!(
            "musecutor-key-file-{}-write-new",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("channel-private.key");
        write_new_key_file(&path, &[7_u8; 32], true).unwrap();
        assert_eq!(read_owner_only(&path).unwrap(), [7_u8; 32]);
        // Refuses to overwrite, leaving the original intact.
        assert!(write_new_key_file(&path, &[9_u8; 32], true).is_err());
        assert_eq!(read_owner_only(&path).unwrap(), [7_u8; 32]);
        sync_directory(&dir).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
