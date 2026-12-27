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

/// Parsed keygen command line (#703).
#[derive(Debug, PartialEq, Eq)]
pub enum KeygenArgs {
    /// `--help` or `-h` as the sole argument: print usage, write nothing.
    Help,
    /// `--version` or `-V` as the sole argument: print version, write nothing.
    Version,
    /// Exactly the expected positional arguments, none flag-like.
    Positional(Vec<String>),
}

/// Strictly parse a keygen command line (#703).
///
/// `--help`/`-h` and `--version`/`-V` are accepted only as the
/// sole argument. Unknown flags, flag-like positionals, and
/// missing or excess arguments are refused, so a mistyped
/// invocation never writes live seed material (for example
/// into a directory literally named `--help`).
///
/// # Errors
/// Returns a usage-shaped message naming the refusal; the
/// caller prints its usage line after it.
pub fn parse_keygen_args(args: &[String], expected: usize) -> Result<KeygenArgs, &'static str> {
    match args {
        [only] if only == "--help" || only == "-h" => return Ok(KeygenArgs::Help),
        [only] if only == "--version" || only == "-V" => return Ok(KeygenArgs::Version),
        _ => {}
    }
    if args.len() != expected {
        return Err("wrong number of arguments");
    }
    if args.iter().any(|arg| arg.starts_with('-')) {
        return Err("unknown flag");
    }
    Ok(KeygenArgs::Positional(args.to_vec()))
}

/// Write a new key file and fsync it before returning (#544).
///
/// Refuses to overwrite. Secret files are created mode `0600`.
/// The fsync is the point: without it a crash can leave a
/// zero-filled or truncated key file behind, and an all-zero
/// seed is a known key. Callers fsync the containing directory
/// with [`sync_directory`] after writing the whole set, and
/// remove the files they already wrote when a later write
/// fails, so a partial set never blocks a retry. A failed
/// write or fsync of this file removes the partial file this
/// call created (#703); a pre-existing file is never touched.
///
/// # Errors
/// Returns the underlying I/O error when the file exists or
/// cannot be written and synced.
pub fn write_new_key_file(path: &Path, bytes: &[u8], secret: bool) -> io::Result<()> {
    write_new_key_file_with(path, secret, |file| {
        file.write_all(bytes)?;
        file.sync_all()
    })
}

fn write_new_key_file_with(
    path: &Path,
    secret: bool,
    write: impl FnOnce(&mut std::fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    if secret {
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    match write(&mut file) {
        Ok(()) => Ok(()),
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(path);
            Err(error)
        }
    }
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

    use super::{
        KeygenArgs, MAX_PRIVATE_KEY_FILE_BYTES, parse_keygen_args, read_owner_only, sync_directory,
        write_new_key_file, write_new_key_file_with,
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

    #[test]
    fn failed_write_removes_partial_file_so_retry_works() {
        let dir =
            std::env::temp_dir().join(format!("musecutor-key-file-{}-partial", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("issuer-ed25519.seed");
        let error = write_new_key_file_with(&path, true, |file| {
            use std::io::Write as _;
            file.write_all(&[7_u8; 16])?;
            Err(std::io::Error::other("simulated fsync failure"))
        })
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Other);
        assert!(!path.exists(), "partial file must be removed");
        // Retry is not blocked by the partial file.
        write_new_key_file(&path, &[7_u8; 32], true).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keygen_args_are_strict_for_both_arities() {
        let args = |items: &[&str]| {
            items
                .iter()
                .map(|item| (*item).to_owned())
                .collect::<Vec<_>>()
        };
        // Channel keygen takes one positional, issuer keygen two.
        for expected in [1_usize, 2] {
            assert_eq!(
                parse_keygen_args(&args(&["--help"]), expected).unwrap(),
                KeygenArgs::Help
            );
            assert_eq!(
                parse_keygen_args(&args(&["-h"]), expected).unwrap(),
                KeygenArgs::Help
            );
            assert_eq!(
                parse_keygen_args(&args(&["--version"]), expected).unwrap(),
                KeygenArgs::Version
            );
            // Unknown flags and excess arguments refuse.
            assert!(parse_keygen_args(&args(&["--bogus"]), expected).is_err());
            let mut excess = vec!["out"; expected];
            excess.push("extra");
            assert!(parse_keygen_args(&args(&excess), expected).is_err());
            assert!(parse_keygen_args(&[], expected).is_err());
            // Help/version mixed with positionals refuse, never write.
            let mut mixed = vec!["--help"];
            mixed.extend(vec!["x"; expected]);
            assert!(parse_keygen_args(&args(&mixed), expected).is_err());
        }
        assert_eq!(
            parse_keygen_args(&args(&["out"]), 1).unwrap(),
            KeygenArgs::Positional(args(&["out"]))
        );
        assert_eq!(
            parse_keygen_args(&args(&["out", "kid-1"]), 2).unwrap(),
            KeygenArgs::Positional(args(&["out", "kid-1"]))
        );
        // A flag-like kid or directory refuses.
        assert!(parse_keygen_args(&args(&["out", "--help"]), 2).is_err());
    }
}
