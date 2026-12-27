//! Detached job registry (#670 core, #671 wire surface,
//! in-memory since #788).
//!
//! The command-shaped job operations in
//! `musecutor_protocol::job` reach this registry through the
//! executor. A job is spawned in its own process group with
//! stdin closed and stdout/stderr captured into one capped
//! in-memory buffer; the record and buffer live only in this
//! process, so a job outlives its session and revocation but
//! not an executor restart, which loses jobs and their output
//! by design. Nothing is persisted and no directory is
//! configured or opened, so job support cannot fail executor
//! startup. A new session (`setsid`) would need `pre_exec`,
//! which the workspace unsafe ban forbids, so jobs use a new
//! process group like attached execution; whether a
//! self-re-exec supervisor is needed for a true session is a
//! follow-up decision recorded in `.llms/`.

use std::collections::HashMap;
use std::io::Read;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use sha2::{Digest as _, Sha384};

/// Default maximum number of concurrently running jobs.
pub const DEFAULT_MAX_CONCURRENT_JOBS: usize = 16;
/// Default per-job output size cap in bytes. The reader
/// threads kill the process group once captured output grows
/// past the cap; the exact cap is a follow-up decision, so
/// this is a configurable default, not a protocol constant.
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum number of finished jobs retained in memory.
pub const DEFAULT_MAX_FINISHED_JOBS: usize = 128;
/// Maximum bytes one output read returns; callers resume from
/// the returned next offset.
pub const MAX_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

const OUTPUT_CAP_MARKER: &[u8] = b"\n[musecutor: log cap exceeded; job killed]\n";
const MAX_PURPOSE_LEN: usize = 4096;
const MAX_SESSION_ID_LEN: usize = 256;

/// Bounds for one registry. Every bound is enforced with a
/// clear [`JobError`] rather than silent truncation or growth;
/// zero bounds are clamped to one at construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobRegistryConfig {
    /// Maximum concurrently running jobs.
    pub max_concurrent_jobs: usize,
    /// Per-job captured-output cap in bytes.
    pub max_output_bytes: u64,
    /// Maximum finished jobs retained, oldest evicted first.
    pub max_finished_jobs: usize,
}

impl Default for JobRegistryConfig {
    fn default() -> Self {
        Self {
            max_concurrent_jobs: DEFAULT_MAX_CONCURRENT_JOBS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_finished_jobs: DEFAULT_MAX_FINISHED_JOBS,
        }
    }
}

/// What to run detached. Environment pairs are passed to the
/// child but never recorded: they can carry secrets, and the
/// record is not the audit log.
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
    /// jobs unreachable from another user's session.
    pub user: String,
    /// Whether the job runs elevated; polling operations must
    /// present the same elevation, so a non-sudo session
    /// cannot reach an elevated job's record, output, or kill.
    /// Elevated jobs are refused before the registry in
    /// practice (#672); the field keeps the scope check exact.
    pub sudo: bool,
}

/// Lifecycle state of one job. The executor holds every job's
/// child handle, so the terminal state is always observed,
/// never inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Process group is running.
    Running,
    /// Process exited with a code.
    Exited,
    /// Process was terminated by a signal.
    Signaled,
}

impl JobState {
    fn is_finished(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Record for one job, held in memory beside its captured
/// output for the executor process's lifetime.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct JobRecord {
    /// Job identifier: 32 lowercase hex characters.
    pub id: String,
    /// Process identifier, also the process-group identifier.
    pub pid: u32,
    /// Process-group identifier killed as a unit.
    pub pgid: u32,
    /// Exact argv as presented.
    pub argv: Vec<String>,
    /// Exact working directory as presented, if any.
    pub cwd: Option<String>,
    /// One-sentence purpose recorded with the job.
    pub purpose: String,
    /// Session identifier that started the job.
    pub session_id: String,
    /// Unix user the job runs as.
    pub user: String,
    /// Whether the job runs elevated through the root helper.
    pub sudo: bool,
    /// Start time, Unix seconds.
    pub started_at: i64,
    /// Exit time, Unix seconds; `None` while running.
    pub finished_at: Option<i64>,
    /// Lifecycle state.
    pub state: JobState,
    /// Exit code when `state` is `Exited`.
    pub exit_code: Option<i32>,
    /// Terminating signal when `state` is `Signaled`.
    pub signal: Option<i32>,
    /// Captured output length in bytes at exit, marker included.
    pub byte_total: Option<u64>,
    /// SHA-384 hex of the captured output at exit.
    pub log_sha384_hex: Option<String>,
    /// A kill was successfully signalled through the registry.
    pub killed: bool,
    /// The output cap fired and the job was killed.
    pub log_capped: bool,
}

/// One output read from a byte offset.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JobOutput {
    /// Captured bytes starting at the requested offset, at
    /// most [`MAX_OUTPUT_CHUNK_BYTES`].
    pub bytes: Vec<u8>,
    /// Offset the next read resumes from.
    pub next_offset: u64,
    /// Current captured output length in bytes.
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
    /// The spec is invalid; carries the reason.
    Invalid(&'static str),
    /// The requested output offset is past the captured output.
    InvalidOffset {
        /// Requested offset.
        offset: u64,
        /// Captured output length.
        log_len: u64,
    },
    /// The job is not running, so it cannot be killed.
    NotRunning,
    /// Spawn or signal failure; carries the OS error.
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

struct Entry {
    /// Spawn order, so finished eviction is oldest-first
    /// even within one timestamp second.
    seq: u64,
    record: JobRecord,
    output: Arc<Mutex<Vec<u8>>>,
}

/// Terminal-record callback; see [`JobRegistry::set_exit_hook`].
pub type ExitHook = Arc<dyn Fn(&JobRecord) + Send + Sync>;

struct Inner {
    config: JobRegistryConfig,
    jobs: Mutex<HashMap<String, Entry>>,
    next_seq: AtomicU64,
    /// Called with the terminal record when a job's exit is
    /// observed, for the audit log's job-exited record.
    on_exit: Mutex<Option<ExitHook>>,
}

impl Inner {
    fn lock_jobs(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.jobs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Evict oldest finished jobs past the finished bound.
    /// Running jobs are never evicted.
    fn evict_finished(&self, jobs: &mut HashMap<String, Entry>) {
        let mut finished: Vec<(u64, String)> = jobs
            .values()
            .filter(|entry| entry.record.state.is_finished())
            .map(|entry| (entry.seq, entry.record.id.clone()))
            .collect();
        finished.sort();
        let excess = finished.len().saturating_sub(self.config.max_finished_jobs);
        for (_, id) in finished.into_iter().take(excess) {
            jobs.remove(&id);
        }
    }
}

/// In-memory detached job registry. Cheap to clone; every
/// clone shares the same jobs and monitors. A fresh registry
/// is an executor restart: jobs from a previous registry are
/// gone, records and output alike.
#[derive(Clone)]
pub struct JobRegistry {
    inner: Arc<Inner>,
}

impl JobRegistry {
    /// Create an empty registry. Infallible and touches no
    /// filesystem, so job support cannot fail startup.
    #[must_use]
    pub fn new(mut config: JobRegistryConfig) -> Self {
        config.max_concurrent_jobs = config.max_concurrent_jobs.max(1);
        config.max_output_bytes = config.max_output_bytes.max(1);
        config.max_finished_jobs = config.max_finished_jobs.max(1);
        Self {
            inner: Arc::new(Inner {
                config,
                jobs: Mutex::new(HashMap::new()),
                next_seq: AtomicU64::new(0),
                on_exit: Mutex::new(None),
            }),
        }
    }

    /// Install the callback invoked with the terminal record
    /// when a job is observed to exit. The executor uses it
    /// for the audit log's job-exited record; replacing the
    /// hook affects only exits observed afterwards.
    pub fn set_exit_hook(&self, hook: ExitHook) {
        *self
            .inner
            .on_exit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Spawn `spec` detached and return its record immediately.
    /// A reader thread captures stdout and stderr into the
    /// job's capped in-memory buffer and kill the process
    /// group past the cap; the monitor thread owns the child
    /// and records the terminal state when the job ends.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::TooManyJobs`] at the concurrent
    /// bound, [`JobError::Invalid`] for an empty argv or
    /// overlong purpose/session identifier, and
    /// [`JobError::Io`] when the spawn fails.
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

        // The jobs lock is held across the spawn so the
        // concurrent bound cannot be raced by parallel spawns.
        let mut jobs = self.inner.lock_jobs();
        self.inner.evict_finished(&mut jobs);
        let running = jobs
            .values()
            .filter(|entry| entry.record.state == JobState::Running)
            .count();
        if running >= self.inner.config.max_concurrent_jobs {
            return Err(JobError::TooManyJobs {
                max: self.inner.config.max_concurrent_jobs,
            });
        }
        let mut id = new_job_id()?;
        while jobs.contains_key(&id) {
            id = new_job_id()?;
        }

        // One socketpair carries both streams, so captured
        // output keeps the child's write order across stdout
        // and stderr, as the single on-disk log did before.
        let (reader_end, writer_end) =
            std::os::unix::net::UnixStream::pair().map_err(|err| io_err(&err))?;
        let writer_clone = writer_end.try_clone().map_err(|err| io_err(&err))?;
        let mut command = std::process::Command::new(program);
        command
            .args(args)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(std::os::fd::OwnedFd::from(
                writer_end,
            )))
            .stderr(std::process::Stdio::from(std::os::fd::OwnedFd::from(
                writer_clone,
            )))
            .process_group(0);
        if let Some(cwd) = &spec.cwd {
            command.current_dir(cwd);
        }
        for (key, value) in &spec.env {
            command.env(key, value);
        }
        let child = command.spawn().map_err(|err| io_err(&err))?;
        // Close the parent's writer ends so the reader sees
        // EOF when the job's process group is done writing.
        drop(command);
        let pid = child.id();
        let record = JobRecord {
            id: id.clone(),
            pid,
            pgid: pid,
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
        let output = Arc::new(Mutex::new(Vec::new()));
        jobs.insert(
            id.clone(),
            Entry {
                seq: self.inner.next_seq.fetch_add(1, Ordering::Relaxed),
                record: record.clone(),
                output: Arc::clone(&output),
            },
        );
        drop(jobs);

        let readers_done = Arc::new(AtomicUsize::new(0));
        spawn_reader(
            &self.inner,
            &id,
            pid,
            reader_end,
            Arc::clone(&output),
            Arc::clone(&readers_done),
        );
        let inner = Arc::clone(&self.inner);
        std::thread::spawn(move || monitor(&inner, &id, &output, &readers_done, child));
        Ok(record)
    }

    /// Current record for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::NotFound`] for an unknown identifier.
    pub fn status(&self, id: &str) -> Result<JobRecord, JobError> {
        self.inner
            .lock_jobs()
            .get(id)
            .map(|entry| entry.record.clone())
            .ok_or(JobError::NotFound)
    }

    /// Every recorded job, oldest first.
    #[must_use]
    pub fn list(&self) -> Vec<JobRecord> {
        let jobs = self.inner.lock_jobs();
        let mut all: Vec<JobRecord> = jobs.values().map(|entry| entry.record.clone()).collect();
        all.sort_by(|a, b| (a.started_at, &a.id).cmp(&(b.started_at, &b.id)));
        all
    }

    /// Read captured output bytes from `offset`, resuming
    /// exactly where a previous read stopped.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::NotFound`] for an unknown identifier
    /// and [`JobError::InvalidOffset`] past the captured output.
    pub fn output(&self, id: &str, offset: u64) -> Result<JobOutput, JobError> {
        let (state, output) = {
            let jobs = self.inner.lock_jobs();
            let entry = jobs.get(id).ok_or(JobError::NotFound)?;
            (entry.record.state, Arc::clone(&entry.output))
        };
        let buffer = output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let log_len = u64::try_from(buffer.len()).unwrap_or(u64::MAX);
        if offset > log_len {
            return Err(JobError::InvalidOffset { offset, log_len });
        }
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let end = start
            .saturating_add(MAX_OUTPUT_CHUNK_BYTES)
            .min(buffer.len());
        let bytes = buffer[start..end].to_vec();
        Ok(JobOutput {
            next_offset: offset + u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            bytes,
            log_len,
            state,
        })
    }

    /// Signal the job's whole process group: `SIGTERM`, or
    /// `SIGKILL` when `force` is set. The executor spawned
    /// every recorded job, so no identity re-verification is
    /// needed before signalling.
    ///
    /// # Errors
    ///
    /// Returns [`JobError::NotFound`] for an unknown identifier
    /// and [`JobError::NotRunning`] when the job already ended.
    pub fn kill(&self, id: &str, force: bool) -> Result<JobRecord, JobError> {
        let mut jobs = self.inner.lock_jobs();
        let entry = jobs.get_mut(id).ok_or(JobError::NotFound)?;
        if entry.record.state != JobState::Running {
            return Err(JobError::NotRunning);
        }
        let signal = if force {
            nix::sys::signal::Signal::SIGKILL
        } else {
            nix::sys::signal::Signal::SIGTERM
        };
        let pgid = nix::unistd::Pid::from_raw(i32::try_from(entry.record.pgid).unwrap_or(i32::MAX));
        match nix::sys::signal::killpg(pgid, signal) {
            Ok(()) => {}
            // The process group ended between the state check
            // and the signal; the monitor records the exit.
            Err(nix::errno::Errno::ESRCH) => return Err(JobError::NotRunning),
            Err(err) => return Err(JobError::Io(err.to_string())),
        }
        entry.record.killed = true;
        Ok(entry.record.clone())
    }
}

/// Capture the merged stream into the job's buffer until EOF,
/// enforcing the output cap: past the cap the buffer stops
/// growing, the record is marked, and the process group is
/// killed; excess bytes are drained and discarded so the
/// child never blocks on a full pipe while dying.
fn spawn_reader<R: Read + Send + 'static>(
    inner: &Arc<Inner>,
    id: &str,
    pid: u32,
    mut stream: R,
    output: Arc<Mutex<Vec<u8>>>,
    readers_done: Arc<AtomicUsize>,
) {
    let inner = Arc::clone(inner);
    let id = id.to_owned();
    std::thread::spawn(move || {
        let cap = usize::try_from(inner.config.max_output_bytes).unwrap_or(usize::MAX);
        let mut chunk = [0_u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let mut buffer = output
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if buffer.len() >= cap {
                        drop(buffer);
                        mark_capped_and_kill(&inner, &id, pid);
                    } else {
                        let room = cap - buffer.len();
                        buffer.extend_from_slice(&chunk[..n.min(room)]);
                        let over = n > room;
                        drop(buffer);
                        if over {
                            mark_capped_and_kill(&inner, &id, pid);
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        readers_done.fetch_add(1, Ordering::SeqCst);
    });
}

fn mark_capped_and_kill(inner: &Arc<Inner>, id: &str, pid: u32) {
    let first = {
        let mut jobs = inner.lock_jobs();
        match jobs.get_mut(id) {
            Some(entry) if !entry.record.log_capped => {
                entry.record.log_capped = true;
                entry.record.killed = true;
                true
            }
            _ => false,
        }
    };
    if first {
        let group = nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap_or(i32::MAX));
        let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
    }
}

/// Monitor one child: wait for its exit, let the readers
/// drain, then record the terminal state, byte total, and
/// output hash truthfully and fire the exit hook.
fn monitor(
    inner: &Arc<Inner>,
    id: &str,
    output: &Arc<Mutex<Vec<u8>>>,
    readers_done: &Arc<AtomicUsize>,
    mut child: std::process::Child,
) {
    let status = child.wait().ok();
    // Readers finish at pipe EOF, normally with the child; a
    // grandchild inheriting the pipes can hold them open past
    // the exit, so draining is bounded and the record is
    // finalized with what was captured.
    for _ in 0..100 {
        if readers_done.load(Ordering::SeqCst) >= 1 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let capped = {
        let jobs = inner.lock_jobs();
        jobs.get(id).is_some_and(|entry| entry.record.log_capped)
    };
    let (byte_total, log_sha384_hex) = {
        let mut buffer = output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if capped && !buffer.ends_with(OUTPUT_CAP_MARKER) {
            buffer.extend_from_slice(OUTPUT_CAP_MARKER);
        }
        let mut hasher = Sha384::new();
        hasher.update(&*buffer);
        let mut hex = String::with_capacity(96);
        for byte in hasher.finalize() {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        (
            Some(u64::try_from(buffer.len()).unwrap_or(u64::MAX)),
            Some(hex),
        )
    };
    let terminal = {
        let mut jobs = inner.lock_jobs();
        let terminal = jobs.get_mut(id).map(|entry| {
            let record = &mut entry.record;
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
                // wait() itself failed; the exit was not
                // observed, so no code or signal is recorded.
                None => {
                    record.state = JobState::Signaled;
                }
            }
            record.clone()
        });
        inner.evict_finished(&mut jobs);
        terminal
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let registry = JobRegistry::new(JobRegistryConfig::default());
        let record = registry
            .spawn(&spec(&["sh", "-c", "printf 'hello '; printf 'world' >&2"]))
            .unwrap();
        assert_eq!(record.id.len(), 32);
        assert_eq!(record.pid, record.pgid);
        let finished = wait_finished(&registry, &record.id);
        assert_eq!(finished.state, JobState::Exited);
        assert_eq!(finished.exit_code, Some(0));
        assert_eq!(finished.byte_total, Some(11));
        assert!(finished.log_sha384_hex.is_some());
        assert!(finished.finished_at.is_some());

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
    }

    #[test]
    fn kill_signals_the_process_group() {
        let registry = JobRegistry::new(JobRegistryConfig::default());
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
    }

    #[test]
    fn concurrent_bound_refuses_with_clear_error() {
        let config = JobRegistryConfig {
            max_concurrent_jobs: 1,
            ..JobRegistryConfig::default()
        };
        let registry = JobRegistry::new(config);
        let record = registry.spawn(&spec(&["sleep", "30"])).unwrap();
        assert_eq!(
            registry.spawn(&spec(&["true"])).unwrap_err(),
            JobError::TooManyJobs { max: 1 }
        );
        registry.kill(&record.id, true).unwrap();
        let _ = wait_finished(&registry, &record.id);
    }

    #[test]
    fn output_cap_kills_and_marks_the_record() {
        let config = JobRegistryConfig {
            max_output_bytes: 1024,
            ..JobRegistryConfig::default()
        };
        let registry = JobRegistry::new(config);
        let record = registry
            .spawn(&spec(&["sh", "-c", "while :; do printf 0123456789; done"]))
            .unwrap();
        let finished = wait_finished(&registry, &record.id);
        assert_eq!(finished.state, JobState::Signaled);
        assert_eq!(finished.signal, Some(9));
        assert!(finished.log_capped);
        assert!(finished.killed);
        let output = registry.output(&record.id, 0).unwrap();
        assert_eq!(output.log_len, 1024 + OUTPUT_CAP_MARKER.len() as u64);
        assert!(output.bytes.ends_with(OUTPUT_CAP_MARKER));
    }

    #[test]
    fn finished_bound_evicts_oldest() {
        let config = JobRegistryConfig {
            max_finished_jobs: 1,
            ..JobRegistryConfig::default()
        };
        let registry = JobRegistry::new(config);
        let first = registry.spawn(&spec(&["true"])).unwrap();
        let _ = wait_finished(&registry, &first.id);
        let second = registry.spawn(&spec(&["true"])).unwrap();
        let _ = wait_finished(&registry, &second.id);
        assert_eq!(registry.status(&first.id).unwrap_err(), JobError::NotFound);
        assert_eq!(registry.list().len(), 1);
    }

    #[test]
    fn fresh_registry_loses_jobs_like_an_executor_restart() {
        let registry = JobRegistry::new(JobRegistryConfig::default());
        let record = registry.spawn(&spec(&["sleep", "30"])).unwrap();
        // A fresh registry is a restarted executor: the job is
        // not adopted, reported, or killable through it.
        let restarted = JobRegistry::new(JobRegistryConfig::default());
        assert_eq!(
            restarted.status(&record.id).unwrap_err(),
            JobError::NotFound
        );
        assert_eq!(
            restarted.output(&record.id, 0).unwrap_err(),
            JobError::NotFound
        );
        assert_eq!(
            restarted.kill(&record.id, false).unwrap_err(),
            JobError::NotFound
        );
        registry.kill(&record.id, true).unwrap();
        let _ = wait_finished(&registry, &record.id);
    }
}
