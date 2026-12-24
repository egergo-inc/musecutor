//! File-backed persistent proof-of-possession nonce store.
//!
//! The executor and the root helper each own one store file, so a
//! restart inside the proof freshness window does not forget seen
//! nonces and reopen replay. A nonce is appended and fsynced before
//! [`NonceStore::check_and_record`] reports it as new, and therefore
//! before the command it authorizes can execute.
//!
//! Format: one line per nonce, `<expiry-unix-secs>\t<jti>\t<nonce>`
//! with `jti` and nonce as unpadded base64url. Entries expire after
//! [`NONCE_RETENTION_SECS`] and are pruned by atomic compaction
//! (write temp file in the same directory, fsync, rename, fsync
//! the directory) on open and when a later record finds expired
//! entries. A complete line that does not parse refuses to open:
//! forgetting recorded nonces silently would reopen replay. An
//! incomplete trailing line (no newline) is a torn append from a
//! crash before fsync returned, so that proof never executed and
//! the fragment is discarded by compaction.
//!
//! One process owns one file: executor instances and the helper
//! must not share a path. Any I/O failure fails closed — the nonce
//! is reported as already seen and the command is rejected.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64ct::{Base64UrlUnpadded, Encoding};
use musecutor_protocol::pop::{MAX_CLOCK_SKEW_SECS, MIN_NONCE_LEN, NonceStore};

/// How long a recorded nonce is retained. A proof accepted now may
/// be dated up to [`MAX_CLOCK_SKEW_SECS`] in the future and stays
/// fresh for [`crate::POP_MAX_AGE_SECS`] after its issued-at time,
/// so retention must exceed their sum; the extra minute is margin.
pub const NONCE_RETENTION_SECS: i64 = crate::POP_MAX_AGE_SECS + MAX_CLOCK_SKEW_SECS + 60;

fn now_secs() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

/// Persistent [`NonceStore`] backed by one append-only file.
pub struct FileNonceStore {
    path: PathBuf,
    seen: HashMap<(String, Vec<u8>), i64>,
    file: std::fs::File,
    file_len: u64,
    poisoned: bool,
}

impl FileNonceStore {
    /// Open (creating if needed, mode 0600 on Unix) the store at
    /// `path`, loading unexpired nonces and pruning expired ones.
    /// The parent directory must already exist and be on storage
    /// that survives the restart this store protects against.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the file cannot be read, created,
    /// compacted, or parsed; callers must refuse to start rather
    /// than fall back to forgetting nonces.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let now = now_secs().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "system clock before epoch")
        })?;
        Self::open_at(path, now)
    }

    fn open_at(path: &Path, now: i64) -> std::io::Result<Self> {
        let mut seen = HashMap::new();
        match std::fs::read(path) {
            Ok(bytes) => {
                // Only newline-terminated lines are complete records;
                // a trailing fragment is a torn append (see module
                // docs) and compaction below removes it.
                let complete_len = bytes
                    .iter()
                    .rposition(|byte| *byte == b'\n')
                    .map_or(0, |index| index + 1);
                let text = std::str::from_utf8(&bytes[..complete_len]).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "nonce store not UTF-8")
                })?;
                for line in text.lines() {
                    let (key, expiry) = parse_line(line)?;
                    if expiry > now {
                        seen.insert(key, expiry);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        let mut store = Self {
            path: path.to_owned(),
            seen,
            // Placeholder replaced by compact(); /dev/null is never
            // written through because compact runs before return.
            file: std::fs::File::open("/dev/null")?,
            file_len: 0,
            poisoned: false,
        };
        store.compact()?;
        Ok(store)
    }

    /// Atomically rewrite the file with exactly the in-memory
    /// entries, then reopen it for appending.
    fn compact(&mut self) -> std::io::Result<()> {
        let mut entries: Vec<(&(String, Vec<u8>), &i64)> = self.seen.iter().collect();
        entries.sort();
        let mut content = Vec::new();
        for ((jti, nonce), expiry) in entries {
            content.extend_from_slice(format_line(*expiry, jti, nonce).as_bytes());
        }
        let parent = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = self
            .path
            .file_name()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?
            .to_string_lossy();
        let temp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
        let write_temp = |temp_path: &Path| -> std::io::Result<()> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut temp = options.open(temp_path)?;
            temp.write_all(&content)?;
            temp.sync_all()
        };
        if let Err(err) = write_temp(&temp_path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&temp_path, &self.path) {
            let _ = std::fs::remove_file(&temp_path);
            return Err(err);
        }
        // Fsync the directory so the rename itself survives a crash.
        std::fs::File::open(parent)?.sync_all()?;
        let mut options = std::fs::OpenOptions::new();
        options.append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        self.file = options.open(&self.path)?;
        self.file_len = u64::try_from(content.len()).unwrap_or(u64::MAX);
        Ok(())
    }

    fn check_and_record_at(&mut self, jti: &str, nonce: &[u8], now: i64) -> bool {
        if self.poisoned {
            return false;
        }
        let key = (jti.to_owned(), nonce.to_vec());
        if self.seen.get(&key).is_some_and(|expiry| *expiry > now) {
            return false;
        }
        // Prune expired entries before appending, so the file does
        // not grow without bound between restarts.
        let before = self.seen.len();
        self.seen.retain(|_, expiry| *expiry > now);
        if self.seen.len() != before && self.compact().is_err() {
            self.poisoned = true;
            return false;
        }
        let expiry = now.saturating_add(NONCE_RETENTION_SECS);
        let line = format_line(expiry, jti, nonce);
        let appended = self
            .file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_all());
        if appended.is_err() {
            // Roll back a torn append so the next record does not
            // concatenate onto it; if even that fails, fail closed
            // until restart discards the fragment.
            if self.file.set_len(self.file_len).is_err() || self.file.sync_all().is_err() {
                self.poisoned = true;
            }
            return false;
        }
        self.file_len = self
            .file_len
            .saturating_add(u64::try_from(line.len()).unwrap_or(u64::MAX));
        self.seen.insert(key, expiry);
        true
    }
}

impl NonceStore for FileNonceStore {
    fn check_and_record(&mut self, jti: &str, nonce: &[u8]) -> bool {
        // No usable clock means freshness cannot be reasoned about;
        // fail closed.
        now_secs().is_some_and(|now| self.check_and_record_at(jti, nonce, now))
    }
}

fn format_line(expiry: i64, jti: &str, nonce: &[u8]) -> String {
    format!(
        "{expiry}\t{}\t{}\n",
        Base64UrlUnpadded::encode_string(jti.as_bytes()),
        Base64UrlUnpadded::encode_string(nonce)
    )
}

fn parse_line(line: &str) -> std::io::Result<((String, Vec<u8>), i64)> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt nonce line");
    let mut fields = line.split('\t');
    let expiry: i64 = fields
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let jti_bytes =
        Base64UrlUnpadded::decode_vec(fields.next().ok_or_else(invalid)?).map_err(|_| invalid())?;
    let nonce =
        Base64UrlUnpadded::decode_vec(fields.next().ok_or_else(invalid)?).map_err(|_| invalid())?;
    if fields.next().is_some() || nonce.len() < MIN_NONCE_LEN {
        return Err(invalid());
    }
    let jti = String::from_utf8(jti_bytes).map_err(|_| invalid())?;
    if jti.is_empty() {
        return Err(invalid());
    }
    Ok(((jti, nonce), expiry))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn temp_store(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "musecutor-nonce-store-{}-{test}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("nonces.log")
    }

    #[test]
    fn nonce_survives_reopen() {
        let path = temp_store("reopen");
        let mut store = FileNonceStore::open_at(&path, NOW).unwrap();
        assert!(store.check_and_record_at("jti-1", &[5; 16], NOW));
        assert!(!store.check_and_record_at("jti-1", &[5; 16], NOW));
        // Same nonce under another jti is a different record.
        assert!(store.check_and_record_at("jti-2", &[5; 16], NOW));
        drop(store);
        // Simulated restart inside the freshness window.
        let mut reopened = FileNonceStore::open_at(&path, NOW + 60).unwrap();
        assert!(!reopened.check_and_record_at("jti-1", &[5; 16], NOW + 60));
        assert!(reopened.check_and_record_at("jti-1", &[6; 16], NOW + 60));
    }

    #[test]
    fn expired_entries_pruned_on_open_and_on_record() {
        let path = temp_store("prune");
        let mut store = FileNonceStore::open_at(&path, NOW).unwrap();
        assert!(store.check_and_record_at("jti-1", &[5; 16], NOW));
        drop(store);
        let later = NOW + NONCE_RETENTION_SECS + 1;
        let mut reopened = FileNonceStore::open_at(&path, later).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        assert!(reopened.check_and_record_at("jti-1", &[5; 16], later));
        // Pruning also happens without a restart.
        let even_later = later + NONCE_RETENTION_SECS + 1;
        assert!(reopened.check_and_record_at("jti-1", &[6; 16], even_later));
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.lines().count(), 1);
        assert!(content.contains(&Base64UrlUnpadded::encode_string(&[6; 16])));
    }

    #[test]
    fn torn_trailing_append_discarded_but_corrupt_line_refuses_open() {
        let path = temp_store("torn");
        let mut store = FileNonceStore::open_at(&path, NOW).unwrap();
        assert!(store.check_and_record_at("jti-1", &[5; 16], NOW));
        drop(store);
        // Crash mid-append: fragment without newline.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"999\tpartial").unwrap();
        drop(file);
        let mut reopened = FileNonceStore::open_at(&path, NOW).unwrap();
        assert!(!reopened.check_and_record_at("jti-1", &[5; 16], NOW));
        drop(reopened);
        // A complete but unparseable line must not be forgotten.
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(b"not-a-record\n").unwrap();
        drop(file);
        assert!(FileNonceStore::open_at(&path, NOW).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn store_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_store("mode");
        let _store = FileNonceStore::open_at(&path, NOW).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
