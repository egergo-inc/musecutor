//! Detached job registry (#670 core, #671 wire surface).
//!
//! The command-shaped job operations in
//! `musecutor_protocol::job` reach this registry through the
//! executor (and, for elevated jobs, the root helper). A job is spawned in its own
//! process group with stdin closed and stdout/stderr redirected
//! to one capped on-disk log; a persisted record beside the log
//! carries the identity, scope, and terminal state, so a later
//! executor process over the same directory can report status,
//! resume output from a byte offset, and kill a job it did not
//! spawn. A new session (`setsid`) would need `pre_exec`, which
//! the workspace unsafe ban forbids, so jobs use a new process
//! group like attached execution; whether a self-re-exec
//! supervisor is needed for a true session is a follow-up
//! decision recorded in `.llms/`.

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha384};

/// Default maximum number of concurrently running jobs.
pub const DEFAULT_MAX_CONCURRENT_JOBS: usize = 16;
/// Default per-job log size cap in bytes. The monitor kills the
/// process group once the log grows past the cap; the exact cap
/// is a follow-up decision, so this is a configurable default,
/// not a protocol constant.
pub const DEFAULT_MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// Default retention for finished job records and logs, in
/// seconds (seven days).
pub const DEFAULT_RETENTION_SECS: i64 = 7 * 24 * 60 * 60;
/// Default maximum number of finished jobs retained.
pub const DEFAULT_MAX_FINISHED_JOBS: usize = 128;
/// Maximum bytes one output read returns; callers resume from
/// the returned next offset.
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

const MONITOR_POLL: std::time::Duration = std::time::Duration::from_millis(10);
const LOG_CAP_MARKER: &[u8] = b"\n[musecutor: log cap exceeded; job killed]\n";
const MAX_PURPOSE_LEN: usize = 4096;
const MAX_SESSION_ID_LEN: usize = 256;

/// Bounds for one registry. Every bound is enforced with a
/// clear [`JobError`] rather than silent truncation or growth.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobRegistryConfig {
    /// Maximum concurrently running jobs.
    pub max_concurrent_jobs: usize,
    /// Per-job log size cap in bytes.
    pub max_log_bytes: u64,
    /// Seconds a finished record and log are retained.
    pub retention_secs: i64,
    /// Maximum finished jobs retained, oldest pruned first.
    pub max_finished_jobs: usize,
}

impl Default for JobRegistryConfig {
    fn default() -> Self {
        Self {
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            retention_secs: DEFAULT_RETENTION_SECS,
            max_finished_jobs: DEFAULT_MAX_FINISHED_JOBS,
        }
    }
}

/// What to run detached. Environment pairs are passed to the
/// child but never persisted in the record: they can carry
/// secrets, and the record is not the audit log.
#[derive(Clone, Debug)]
pub struct JobSpec {
    /// Program and arguments; first element is the program.
    pub argv: Vec<String>,
    /// Working directory; executor default when `None`.
    pub cwd: Option<String>,
    /// Extra environment variables, added to a minimal base.
    pub env: Vec<(String, String)>,
    /// One-sentence purpose recorded with the job.
    pub purpose: String,
    /// Session identifier that started the job.
    pub session_id: String,
    /// Unix user the job runs as; polling operations must
    /// present the same user, which is what keeps one user's
    /// jobs unreachable from another user's session on a
    /// multi-user registry (the root helper's).
    pub user: String,
    /// Whether the job runs elevated through the root
    /// helper; polling operations must present the same
    /// elevation, so a non-sudo session cannot reach an
    /// elevated job's record, output, or kill.
    pub sudo: bool,
}

/// Lifecycle state of one job. `Unknown` means no exit state was
/// recorded and no process matching the recorded pid and process
/// start time exists; an exit is never fabricated for it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Process group is running, or adopted after a restart and
    /// still matching the recorded pid and start time.
    Running,
    /// Process exited with a code.
    Exited,
    /// Process was terminated by a signal.
    Signaled,
    /// No recorded exit and no matching process.
    Unknown,
}

impl JobState {
    fn is_finished(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Persisted record for one job, one JSON file per job beside
/// its log in the owner-only registry directory.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    /// Job identifier: 32 lowercase hex characters.
    pub id: String,
    /// Process identifier, also the process-group identifier.
    pub pid: u32,
    /// Process-group identifier killed as a unit.
    pub pgid: u32,
    /// Kernel process start time (`/proc/<pid>/stat` field 22),
    /// distinguishing a reused pid from the recorded process.
    pub process_start_time: u64,
    /// Exact argv as presented.
    pub argv: Vec<String>,
    /// Exact working directory as presented, if any.
    pub cwd: Option<String>,
    /// One-sentence purpose recorded with the job.
    pub purpose: String,
    /// Session identifier that started the job.
    pub session_id: String,
    /// Unix user the job runs as. Defaults to empty for
    /// records persisted before this field existed; an empty
    /// owner matches only the single-user executor registry,
    /// never the helper's.
    #[serde(default)]
    pub user: String,
    /// Whether the job runs elevated through the root helper.
    pub sudo: bool,
    /// Start time, Unix seconds.
    pub started_at: i64,
    /// Exit time, Unix seconds; `None` while running and for
    /// `Unknown`, whose end was never observed.
    pub finished_at: Option<i64>,
    /// Lifecycle state.
    pub state: JobState,
    /// Exit code when `state` is `Exited`.
    pub exit_code: Option<i32>,
    /// Terminating signal when `state` is `Signaled`.
    pub signal: Option<i32>,
    /// Stored log length in bytes at exit, marker included.
    pub byte_total: Option<u64>,
    /// SHA-384 hex of the stored log at exit.
    pub log_sha384_hex: Option<String>,
    /// A kill was successfully signalled through the registry.
    pub killed: bool,
    /// The log cap fired and the monitor killed the job.
    pub log_capped: bool,
}

/// One output read from a byte offset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobOutput {
    /// Log bytes starting at the requested offset, at most
    /// [`MAX_OUTPUT_CHUNK_BYTES`].
    pub bytes: Vec<u8>,
    /// Offset the next read resumes from.
    pub next_offset: u64,
    /// Current stored log length in bytes.
    pub log_len: u64,
    /// Job state at the time of the read.
    pub state: JobState,
}

/// Why a registry operation was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JobError {
    /// No job with that identifier is recorded.
    NotFound,
    /// The concurrent-job bound is already reached.
    TooManyJobs {
        /// Configured maximum concurrent jobs.
        max: usize,
    },
    /// The spec or configuration is invalid; carries the reason.
    Invalid(&'static str),
    /// The requested output offset is past the stored log.
    InvalidOffset {
        /// Requested offset.
        offset: u64,
        /// Stored log length.
        log_len: u64,
    },
    /// The job is not running, so it cannot be killed.
    NotRunning,
    /// Filesystem or spawn failure; carries the OS error.
    Io(String),
}

impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "no such job"),
            Self::TooManyJobs { max } => {
                write!(f, "maximum of {max} concurrent detached jobs reached")
            }
            Self::Invalid(reason) => write!(f, "invalid detached job: {reason}"),
            Self::InvalidOffset { offset, log_len } => {
                write!(f, "output offset {offset} is past log length {log_len}")
            }
            Self::NotRunning => write!(f, "job is not running"),
            Self::Io(err) => write!(f, "detached job registry I/O error: {err}"),
        }
    }
}

impl std::error::Error for JobError {}

fn io_err(err: &std::io::Error) -> JobError {
    JobError::Io(err.to_string())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Kernel start time of `pid`, or `None` when no such process
/// exists. The comm field in parentheses can contain spaces and
/// parentheses, so fields are counted after the last `)`.
fn process_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    // Tokens after comm start at field 3 (state); starttime is
    // field 22, token index 19.
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

fn valid_job_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn new_job_id() -> Result<String, JobError> {
    let mut bytes = [0_u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|err| io_err(&err))?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(id, "{byte:02x}");
    }
    Ok(id)
}

struct Inner {
    dir: PathBuf,
    config: JobRegistryConfig,
    records: Mutex<HashMap<String, JobRecord>>,
    /// Jobs this process spawned and monitors; every other
    /// running record is adopted and refreshed by pid matching.
    owned: Mutex<HashSet<String>>,
    /// Called with the terminal record when an owned job's
    /// exit is observed, for the audit log's job-exited
    /// record. Adopted jobs have no observer, so their end
    /// is reported `unknown`, never through this hook.
    on_exit: Mutex<Option<ExitHook>>,
}

/// Terminal-record callback; see [`JobRegistry::set_exit_hook`].
pub type ExitHook = Arc<dyn Fn(&JobRecord) + Send + Sync>;

impl Inner {
    fn record_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    fn log_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.log"))
    }

    /// Persist one record atomically: owner-only temp file in
    /// the same directory, fsync, rename over the record.
    fn persist(&self, record: &JobRecord) -> Result<(), JobError> {
        // The temp name is unique per process and call: two
        // registries over one directory (a restarted executor
        // beside a dying one) must not interleave writes into
        // one temp file and rename a torn record into place.
        static PERSIST_COUNTER: AtomicU64 = AtomicU64::new(0);
        let tmp = self.dir.join(format!(
            "{}.json.tmp-{}-{}",
            record.id,
            std::process::id(),
            PERSIST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let body = serde_json::to_string(record).map_err(|err| JobError::Io(err.to_string()))?;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|err| io_err(&err))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|err| io_err(&err))?;
        file.write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|err| io_err(&err))?;
        drop(file);
        std::fs::rename(&tmp, self.record_path(&record.id)).map_err(|err| io_err(&err))
    }

    fn lock_records(&self) -> std::sync::MutexGuard<'_, HashMap<String, JobRecord>> {
        self.records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Refresh one adopted running record against the live
    /// process table. Owned jobs are refreshed by their monitor
    /// thread instead, which alone can observe the exit status.
    fn refresh(&self, records: &mut HashMap<String, JobRecord>, id: &str) {
        let owned = self
            .owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(id);
        if owned {
            return;
        }
        let Some(record) = records.get_mut(id) else {
            return;
        };
        if record.state == JobState::Running
            && process_start_time(record.pid) != Some(record.process_start_time)
        {
            record.state = JobState::Unknown;
            let snapshot = record.clone();
            let _ = self.persist(&snapshot);
        }
    }

    fn refresh_all(&self, records: &mut HashMap<String, JobRecord>) {
        let ids: Vec<String> = records.keys().cloned().collect();
        for id in ids {
            self.refresh(records, &id);
        }
    }

    fn prune_locked(&self, records: &mut HashMap<String, JobRecord>, now: i64) {
        self.refresh_all(records);
        let cutoff = now.saturating_sub(self.config.retention_secs);
        let mut finished: Vec<(i64, String)> = records
            .values()
            .filter(|record| record.state.is_finished())
            .map(|record| {
                (
                    record.finished_at.unwrap_or(record.started_at),
                    record.id.clone(),
                )
            })
            .collect();
        finished.sort();
        let excess = finished.len().saturating_sub(self.config.max_finished_jobs);
        let mut remove: Vec<String> = Vec::new();
        for (index, (reference, id)) in finished.into_iter().enumerate() {
            if reference <= cutoff || index < excess {
                remove.push(id);
            }
        }
        for id in remove {
            records.remove(&id);
            let _ = std::fs::remove_file(self.record_path(&id));
            let _ = std::fs::remove_file(self.log_path(&id));
        }
    }
}

/// Detached job registry over one owner-only directory. Cheap
/// to clone; every clone shares the same records and monitors.
#[derive(Clone)]
pub struct JobRegistry {
    inner: Arc<Inner>,
}

impl JobRegistry {
    /// Open or create the registry directory, load persisted
    /// records, reconcile adopted running jobs against the
    /// process table, and prune finished jobs past retention.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::Invalid`] for a zero bound or a
    /// symlinked/non-directory registry path, and
    /// [`JobError::Io`] when the directory or a record cannot
    /// be read; a corrupt record fails the open rather than
    /// being silently dropped.
    pub fn open(dir: &Path, config: JobRegistryConfig) -> Result<Self, JobError> {
        if config.max_concurrent_jobs == 0
            || config.max_log_bytes == 0
            || config.retention_secs < 0
            || config.max_finished_jobs == 0
        {
            return Err(JobError::Invalid("registry bounds must be positive"));
        }
        match std::fs::symlink_metadata(dir) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(JobError::Invalid("registry path is not a real directory"));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir_all(dir).map_err(|err| io_err(&err))?;
            }
            Err(err) => return Err(io_err(&err)),
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|err| io_err(&err))?;

        let mut records = HashMap::new();
        for entry in std::fs::read_dir(dir).map_err(|err| io_err(&err))? {
            let entry = entry.map_err(|err| io_err(&err))?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(id) = name.strip_suffix(".json") else {
                continue;
            };
            if !valid_job_id(id) {
                continue;
            }
            let body = std::fs::read_to_string(entry.path()).map_err(|err| io_err(&err))?;
            let record: JobRecord =
                serde_json::from_str(&body).map_err(|err| JobError::Io(err.to_string()))?;
            if record.id != id {
                return Err(JobError::Invalid("job record id does not match its file"));
            }
            records.insert(record.id.clone(), record);
        }
        let registry = Self {
            inner: Arc::new(Inner {
                dir: dir.to_path_buf(),
                config,
                records: Mutex::new(records),
                owned: Mutex::new(HashSet::new()),
                on_exit: Mutex::new(None),
            }),
        };
        registry.prune();
        Ok(registry)
    }

    /// Install the callback invoked with the terminal record
    /// when a job this process spawned is observed to exit.
    /// The executor and helper use it for the audit log's
    /// job-exited record; replacing the hook affects only
    /// exits observed afterwards.
    pub fn set_exit_hook(&self, hook: ExitHook) {
        *self
            .inner
            .on_exit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Spawn `spec` detached and return its record immediately.
    /// The monitor thread owns the child, enforces the log cap,
    /// and records the terminal state when the job ends.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::TooManyJobs`] at the concurrent
    /// bound, [`JobError::Invalid`] for an empty argv or
    /// overlong purpose/session identifier, and
    /// [`JobError::Io`] when the log or spawn fails.
    pub fn spawn(&self, spec: &JobSpec) -> Result<JobRecord, JobError> {
        let (program, args) = spec
            .argv
            .split_first()
            .ok_or(JobError::Invalid("argv must not be empty"))?;
        if spec.purpose.len() > MAX_PURPOSE_LEN {
            return Err(JobError::Invalid("purpose is too long"));
        }
        if spec.session_id.is_empty() || spec.session_id.len() > MAX_SESSION_ID_LEN {
            return Err(JobError::Invalid("session identifier is empty or too long"));
        }
        self.prune();

        // The records lock is held across the spawn so the
        // concurrent bound cannot be raced by parallel spawns.
        let mut records = self.inner.lock_records();
        self.inner.refresh_all(&mut records);
        let running = records
            .values()
            .filter(|record| record.state == JobState::Running)
            .count();
        if running >= self.inner.config.max_concurrent_jobs {
            return Err(JobError::TooManyJobs {
                max: self.inner.config.max_concurrent_jobs,
            });
        }
        let mut id = new_job_id()?;
        while records.contains_key(&id) {
            id = new_job_id()?;
        }
        let log = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(self.inner.log_path(&id))
            .map_err(|err| io_err(&err))?;
        let log_err = log.try_clone().map_err(|err| io_err(&err))?;

        let mut command = std::process::Command::new(program);
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(log))
            .stderr(std::process::Stdio::from(log_err))
            .process_group(0);
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        let child = match command.spawn() {
            Ok(child) => child,
            Err(err) => {
                let _ = std::fs::remove_file(self.inner.log_path(&id));
                return Err(io_err(&err));
            }
        };
        let pid = child.id();
        let record = JobRecord {
            id: id.clone(),
            pid,
            pgid: pid,
            process_start_time: process_start_time(pid).unwrap_or(0),
            argv: spec.argv.clone(),
            cwd: spec.cwd.clone(),
            purpose: spec.purpose.clone(),
            session_id: spec.session_id.clone(),
            user: spec.user.clone(),
            sudo: spec.sudo,
            started_at: now_secs(),
            finished_at: None,
            state: JobState::Running,
            exit_code: None,
            signal: None,
            byte_total: None,
            log_sha384_hex: None,
            killed: false,
            log_capped: false,
        };
        if let Err(err) = self.inner.persist(&record) {
            let group = nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap_or(i32::MAX));
            let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
            let _ = std::fs::remove_file(self.inner.log_path(&id));
            return Err(err);
        }
        records.insert(id.clone(), record.clone());
        self.inner
            .owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone());
        drop(records);

        let inner = Arc::clone(&self.inner);
        std::thread::spawn(move || monitor(&inner, &id, child));
        Ok(record)
    }

    /// Current record for `id`, refreshing an adopted job
    /// against the process table first.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::NotFound`] for an unknown identifier.
    pub fn status(&self, id: &str) -> Result<JobRecord, JobError> {
        let mut records = self.inner.lock_records();
        self.inner.refresh(&mut records, id);
        records.get(id).cloned().ok_or(JobError::NotFound)
    }

    /// Every recorded job, oldest first, adopted jobs refreshed.
    #[must_use]
    pub fn list(&self) -> Vec<JobRecord> {
        let mut records = self.inner.lock_records();
        self.inner.refresh_all(&mut records);
        let mut all: Vec<JobRecord> = records.values().cloned().collect();
        all.sort_by(|a, b| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
        all
    }

    /// Read stored log bytes from `offset`, resuming exactly
    /// where a previous read stopped.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::NotFound`] for an unknown identifier
    /// and [`JobError::InvalidOffset`] past the stored log.
    pub fn output(&self, id: &str, offset: u64) -> Result<JobOutput, JobError> {
        let record = self.status(id)?;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(self.inner.log_path(id))
            .map_err(|err| io_err(&err))?;
        let log_len = file.metadata().map_err(|err| io_err(&err))?.len();
        if offset > log_len {
            return Err(JobError::InvalidOffset { offset, log_len });
        }
        file.seek(SeekFrom::Start(offset))
            .map_err(|err| io_err(&err))?;
        let mut bytes = vec![0_u8; MAX_OUTPUT_CHUNK_BYTES];
        let mut read = 0;
        while read < bytes.len() {
            match file.read(&mut bytes[read..]) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(err) => return Err(io_err(&err)),
            }
        }
        bytes.truncate(read);
        Ok(JobOutput {
            next_offset: offset + u64::try_from(read).unwrap_or(u64::MAX),
            bytes,
            log_len,
            state: record.state,
        })
    }

    /// Signal the job's whole process group: `SIGTERM`, or
    /// `SIGKILL` when `force` is set. Works for adopted jobs
    /// after a restart, whose pid and start time still match.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::NotFound`] for an unknown identifier
    /// and [`JobError::NotRunning`] when the job already ended
    /// or its process no longer matches the record.
    pub fn kill(&self, id: &str, force: bool) -> Result<JobRecord, JobError> {
        let mut records = self.inner.lock_records();
        self.inner.refresh(&mut records, id);
        let record = records.get(id).cloned().ok_or(JobError::NotFound)?;
        if record.state != JobState::Running {
            return Err(JobError::NotRunning);
        }
        // Re-verify identity at signal time for adopted jobs: a
        // pid reused since the refresh must not be signalled.
        let owned = self
            .inner
            .owned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(id);
        if !owned && process_start_time(record.pid) != Some(record.process_start_time) {
            self.inner.refresh(&mut records, id);
            return Err(JobError::NotRunning);
        }
        let signal = if force {
            nix::sys::signal::Signal::SIGKILL
        } else {
            nix::sys::signal::Signal::SIGTERM
        };
        let pgid = nix::unistd::Pid::from_raw(i32::try_from(record.pgid).unwrap_or(i32::MAX));
        nix::sys::signal::killpg(pgid, signal).map_err(|err| JobError::Io(err.to_string()))?;
        let entry = records.get_mut(id).ok_or(JobError::NotFound)?;
        entry.killed = true;
        let snapshot = entry.clone();
        self.inner.persist(&snapshot)?;
        Ok(snapshot)
    }

    /// Prune finished jobs past the retention age or count
    /// bound, deleting record and log together.
    pub fn prune(&self) {
        let mut records = self.inner.lock_records();
        self.inner.prune_locked(&mut records, now_secs());
    }
}

/// Monitor one owned child: enforce the log cap, then record
/// the terminal state, byte total, and log hash truthfully.
fn monitor(inner: &Arc<Inner>, id: &str, mut child: std::process::Child) {
    let log_path = inner.log_path(id);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                let capped = std::fs::metadata(&log_path)
                    .is_ok_and(|metadata| metadata.len() > inner.config.max_log_bytes);
                if capped {
                    let pgid =
                        nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX));
                    let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
                    let mut records = inner.lock_records();
                    if let Some(record) = records.get_mut(id) {
                        record.log_capped = true;
                        record.killed = true;
                        let snapshot = record.clone();
                        let _ = inner.persist(&snapshot);
                    }
                    drop(records);
                    break child.wait().ok();
                }
                std::thread::sleep(MONITOR_POLL);
            }
            Err(_) => break child.wait().ok(),
        }
    };

    let capped = {
        let records = inner.lock_records();
        records.get(id).is_some_and(|record| record.log_capped)
    };
    if capped
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&log_path)
    {
        let _ = file.write_all(LOG_CAP_MARKER);
    }
    let (byte_total, log_sha384_hex) = hash_log(&log_path);
    let mut records = inner.lock_records();
    let terminal = if let Some(record) = records.get_mut(id) {
        record.finished_at = Some(now_secs());
        record.byte_total = byte_total;
        record.log_sha384_hex = log_sha384_hex;
        match status {
            Some(status) if status.code().is_some() => {
                record.state = JobState::Exited;
                record.exit_code = status.code();
            }
            Some(status) => {
                record.state = JobState::Signaled;
                record.signal = status.signal();
            }
            None => {
                record.state = JobState::Unknown;
            }
        }
        let snapshot = record.clone();
        let _ = inner.persist(&snapshot);
        Some(snapshot)
    } else {
        None
    };
    if let Some(record) = terminal {
        let hook = inner
            .on_exit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(&record);
        }
    }
    inner
        .owned
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(id);
}

fn hash_log(path: &Path) -> (Option<u64>, Option<String>) {
    let Ok(mut file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    else {
        return (None, None);
    };
    let mut hasher = Sha384::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 8192];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buffer[..n]);
                total += u64::try_from(n).unwrap_or(u64::MAX);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return (None, None),
        }
    }
    let mut hex = String::with_capacity(96);
    for byte in hasher.finalize() {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    (Some(total), Some(hex))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "musecutor-jobs-{name}-{}-{}",
            std::process::id(),
            new_job_id().unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn spec(argv: &[&str]) -> JobSpec {
        JobSpec {
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            purpose: "Test detached job.".to_owned(),
            session_id: "session-1".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
        }
    }

    fn wait_finished(registry: &JobRegistry, id: &str) -> JobRecord {
        for _ in 0..500 {
            let record = registry.status(id).unwrap();
            if record.state != JobState::Running {
                return record;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("job {id} did not finish");
    }

    #[test]
    fn spawn_to_exit_with_output_offset_resume() {
        let dir = test_dir("exit");
        let registry = JobRegistry::open(&dir, JobRegistryConfig::default()).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let record = registry
            .spawn(&spec(&["sh", "-c", "printf 'hello '; printf 'world' >&2"]))
            .unwrap();
        assert!(valid_job_id(&record.id));
        assert_eq!(record.pid, record.pgid);
        let finished = wait_finished(&registry, &record.id);
        assert_eq!(finished.state, JobState::Exited);
        assert_eq!(finished.exit_code, Some(0));
        assert_eq!(finished.byte_total, Some(11));
        assert!(finished.log_sha384_hex.is_some());
        assert!(finished.finished_at.is_some());
        assert_eq!(
            std::fs::metadata(dir.join(format!("{}.log", record.id)))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(dir.join(format!("{}.json", record.id)))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let first = registry.output(&record.id, 0).unwrap();
        assert_eq!(first.bytes, b"hello world");
        assert_eq!(first.next_offset, 11);
        let resumed = registry.output(&record.id, 6).unwrap();
        assert_eq!(resumed.bytes, b"world");
        assert_eq!(
            registry.output(&record.id, 12).unwrap_err(),
            JobError::InvalidOffset {
                offset: 12,
                log_len: 11
            }
        );
        assert_eq!(
            registry
                .status("00000000000000000000000000000000")
                .unwrap_err(),
            JobError::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn kill_signals_the_process_group() {
        let dir = test_dir("kill");
        let registry = JobRegistry::open(&dir, JobRegistryConfig::default()).unwrap();
        let record = registry.spawn(&spec(&["sleep", "30"])).unwrap();
        let killed = registry.kill(&record.id, false).unwrap();
        assert!(killed.killed);
        let finished = wait_finished(&registry, &record.id);
        assert_eq!(finished.state, JobState::Signaled);
        assert_eq!(finished.signal, Some(15));
        assert!(finished.killed);
        assert_eq!(
            registry.kill(&record.id, true).unwrap_err(),
            JobError::NotRunning
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_bound_refuses_with_clear_error() {
        let dir = test_dir("bound");
        let config = JobRegistryConfig {
            max_concurrent_jobs: 1,
            ..JobRegistryConfig::default()
        };
        let registry = JobRegistry::open(&dir, config).unwrap();
        let record = registry.spawn(&spec(&["sleep", "30"])).unwrap();
        assert_eq!(
            registry.spawn(&spec(&["true"])).unwrap_err(),
            JobError::TooManyJobs { max: 1 }
        );
        registry.kill(&record.id, true).unwrap();
        let _ = wait_finished(&registry, &record.id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_cap_kills_and_marks_the_record() {
        let dir = test_dir("cap");
        let config = JobRegistryConfig {
            max_log_bytes: 1024,
            ..JobRegistryConfig::default()
        };
        let registry = JobRegistry::open(&dir, config).unwrap();
        let record = registry
            .spawn(&spec(&["sh", "-c", "while :; do printf 0123456789; done"]))
            .unwrap();
        let finished = wait_finished(&registry, &record.id);
        assert_eq!(finished.state, JobState::Signaled);
        assert_eq!(finished.signal, Some(9));
        assert!(finished.log_capped);
        assert!(finished.killed);
        let output = registry.output(&record.id, 0).unwrap();
        assert!(output.log_len > 1024);
        let log = std::fs::read(dir.join(format!("{}.log", record.id))).unwrap();
        assert!(log.ends_with(LOG_CAP_MARKER));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retention_prunes_finished_jobs() {
        let dir = test_dir("retention");
        let config = JobRegistryConfig {
            retention_secs: 0,
            ..JobRegistryConfig::default()
        };
        let registry = JobRegistry::open(&dir, config).unwrap();
        let record = registry.spawn(&spec(&["true"])).unwrap();
        let _ = wait_finished(&registry, &record.id);
        registry.prune();
        assert_eq!(registry.status(&record.id).unwrap_err(), JobError::NotFound);
        assert!(!dir.join(format!("{}.log", record.id)).exists());
        assert!(!dir.join(format!("{}.json", record.id)).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_adopts_still_running_and_reports_unknown() {
        let dir = test_dir("restart");
        let registry = JobRegistry::open(&dir, JobRegistryConfig::default()).unwrap();
        let record = registry.spawn(&spec(&["sleep", "30"])).unwrap();

        // A second registry over the same directory is the
        // restarted executor: pid and start time still match,
        // so the job reports running and stays killable.
        let restarted = JobRegistry::open(&dir, JobRegistryConfig::default()).unwrap();
        let adopted = restarted.status(&record.id).unwrap();
        assert_eq!(adopted.state, JobState::Running);
        assert_eq!(adopted.pid, record.pid);
        restarted.kill(&record.id, false).unwrap();
        let finished = wait_finished(&registry, &record.id);
        assert_eq!(finished.state, JobState::Signaled);

        // A record with no exit state and no matching process
        // reports unknown, never a fabricated exit.
        let ghost = JobRecord {
            id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            pid: u32::MAX - 1,
            pgid: u32::MAX - 1,
            process_start_time: 1,
            argv: vec!["sleep".to_owned(), "30".to_owned()],
            cwd: None,
            purpose: "Ghost job.".to_owned(),
            session_id: "session-1".to_owned(),
            user: "carol".to_owned(),
            sudo: false,
            started_at: now_secs(),
            finished_at: None,
            state: JobState::Running,
            exit_code: None,
            signal: None,
            byte_total: None,
            log_sha384_hex: None,
            killed: false,
            log_capped: false,
        };
        std::fs::write(
            dir.join(format!("{}.json", ghost.id)),
            serde_json::to_string(&ghost).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(format!("{}.log", ghost.id)), b"partial").unwrap();
        let reopened = JobRegistry::open(&dir, JobRegistryConfig::default()).unwrap();
        let unknown = reopened.status(&ghost.id).unwrap();
        assert_eq!(unknown.state, JobState::Unknown);
        assert_eq!(unknown.exit_code, None);
        assert_eq!(unknown.signal, None);
        assert_eq!(unknown.finished_at, None);
        assert_eq!(reopened.output(&ghost.id, 0).unwrap().bytes, b"partial");
        assert_eq!(
            reopened.kill(&ghost.id, false).unwrap_err(),
            JobError::NotRunning
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
