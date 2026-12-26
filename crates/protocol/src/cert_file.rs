//! Bounded `SSL_CERT_FILE` reading (#489).
//!
//! The client transport and the executor channel both trust
//! every PEM certificate in the file named by `SSL_CERT_FILE`
//! in addition to the webpki roots. A CA bundle is tens to
//! hundreds of kilobytes; reading it unbounded would let a
//! misconfigured path (a disk image, a log file) be buffered
//! whole into memory at startup. Both readers share this cap
//! and helper so the bound cannot drift between them.

use std::io::{self, Read as _};
use std::path::Path;

/// Largest `SSL_CERT_FILE` accepted. Real CA bundles are tens
/// to hundreds of kilobytes; 4 MiB leaves generous headroom
/// for corporate bundles while refusing a misconfigured path
/// before it is read into memory.
pub const MAX_SSL_CERT_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Read an `SSL_CERT_FILE` bundle, refusing anything over
/// [`MAX_SSL_CERT_FILE_BYTES`].
///
/// The size is checked on the opened handle and the read
/// itself is capped at one byte past the bound, so a file
/// that grows between the check and the read is still refused
/// instead of buffered whole.
///
/// # Errors
/// Returns the underlying I/O error when the file cannot be
/// opened or read, and `InvalidData` when it exceeds
/// [`MAX_SSL_CERT_FILE_BYTES`].
pub fn read_ssl_cert_file(path: &Path) -> io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_SSL_CERT_FILE_BYTES {
        return Err(over_cap());
    }
    let mut bytes = Vec::new();
    file.take(MAX_SSL_CERT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SSL_CERT_FILE_BYTES {
        return Err(over_cap());
    }
    Ok(bytes)
}

fn over_cap() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("exceeds the {MAX_SSL_CERT_FILE_BYTES} byte SSL_CERT_FILE cap"),
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{MAX_SSL_CERT_FILE_BYTES, read_ssl_cert_file};

    fn cert_file(name: &str, contents: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("musecutor-cert-file-{}-{name}", std::process::id()));
        std::fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn bundle_under_the_cap_reads() {
        let path = cert_file("ok", b"-----BEGIN CERTIFICATE-----\n");
        assert_eq!(
            read_ssl_cert_file(&path).unwrap(),
            b"-----BEGIN CERTIFICATE-----\n"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn bundle_at_the_cap_reads_and_over_the_cap_is_refused() {
        let cap = usize::try_from(MAX_SSL_CERT_FILE_BYTES).unwrap();
        let path = cert_file("at-cap", &vec![b'x'; cap]);
        assert_eq!(read_ssl_cert_file(&path).unwrap().len(), cap);
        std::fs::write(&path, vec![b'x'; cap + 1]).unwrap();
        let error = read_ssl_cert_file(&path).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn missing_bundle_is_an_error() {
        let path = std::env::temp_dir().join("musecutor-cert-file-absent");
        assert!(read_ssl_cert_file(&path).is_err());
    }
}
