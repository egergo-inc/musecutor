//! Capped key file reading at startup.
//!
//! Keygens write private keys mode `0600`. A group- or
//! world-readable private key file is operator error that exposes
//! the key to other local users, so readers refuse it at startup
//! instead of silently using it, matching the client session
//! file's permission check (#386). Public key files carry no
//! secrecy, so they are read without a permission check, but
//! still through an explicit size cap so a huge or hostile file
//! at a configured path is not buffered unboundedly (#488).

use std::io::{self, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

/// Largest private key file accepted. Every real key read through
/// here is a 32-byte seed; the cap leaves generous headroom while
/// refusing a misconfigured path before it is read into memory.
pub const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 1024;

/// Largest public key file accepted. The largest real public key
/// read through here is a 1,952-byte ML-DSA-65 verifying key; the
/// cap leaves generous headroom while refusing a misconfigured
/// path before it is read into memory.
pub const MAX_PUBLIC_KEY_FILE_BYTES: u64 = 4096;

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
    read_capped(file, &metadata, MAX_PRIVATE_KEY_FILE_BYTES, "private")
}

/// Read a public key file through the size cap, refusing
/// anything that is not a regular file or exceeds
/// [`MAX_PUBLIC_KEY_FILE_BYTES`]. No permission check: public
/// material is not secret and keygens write it world-readable.
///
/// # Errors
/// Returns the underlying I/O error when the file cannot be
/// opened or read, `PermissionDenied` when it is not a regular
/// file, and `InvalidData` when it exceeds the cap.
pub fn read_public_key(path: &Path) -> io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "public key file must be a regular file",
        ));
    }
    read_capped(file, &metadata, MAX_PUBLIC_KEY_FILE_BYTES, "public")
}

/// Read at most `cap` bytes from an opened key file, refusing a
/// file that is or grows past the cap instead of truncating it.
/// The metadata length is checked first so an oversize file is
/// refused before any of it is read; the bounded read then
/// covers a file that grows between the check and the read.
fn read_capped(
    file: std::fs::File,
    metadata: &std::fs::Metadata,
    cap: u64,
    kind: &str,
) -> io::Result<Vec<u8>> {
    if metadata.len() > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{kind} key file exceeds the maximum accepted size"),
        ));
    }
    let mut bytes = Vec::new();
    file.take(cap + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{kind} key file exceeds the maximum accepted size"),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;

    use super::{
        MAX_PRIVATE_KEY_FILE_BYTES, MAX_PUBLIC_KEY_FILE_BYTES, read_owner_only, read_public_key,
    };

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
    fn public_key_file_at_cap_reads() {
        let path = std::env::temp_dir().join(format!(
            "musecutor-key-file-{}-public-at-cap",
            std::process::id()
        ));
        let contents = vec![7_u8; usize::try_from(MAX_PUBLIC_KEY_FILE_BYTES).unwrap()];
        std::fs::write(&path, &contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_public_key(&path).unwrap(), contents);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn oversize_public_key_file_is_refused() {
        let path = std::env::temp_dir().join(format!(
            "musecutor-key-file-{}-public-oversize",
            std::process::id()
        ));
        std::fs::write(
            &path,
            vec![7_u8; usize::try_from(MAX_PUBLIC_KEY_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = read_public_key(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_file(path).unwrap();
    }
}
