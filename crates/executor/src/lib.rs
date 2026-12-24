//! Per-host executor verification, local policy, and audit.
//!
//! The executor independently verifies the capability token and proof
//! of possession; it never trusts scope asserted by the taipei server.

use std::collections::HashSet;

pub mod backoff;
pub mod dial_out;
pub mod helper_client;
pub mod network_watch;
pub mod result_buffer;
pub mod user_lookup;

use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey as MlVerifyingKey};
use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
use musecutor_protocol::pop::{NonceStore, ProofOfPossession, SessionVerifyingKey, verify_pop};
use musecutor_protocol::types::Claims;
use serde::{Deserialize, Serialize};

/// Maximum proof-of-possession age accepted by the executor.
pub const POP_MAX_AGE_SECS: i64 = 5 * 60;

/// Build the hybrid issuer verifying key from raw public-key bytes
/// (Ed25519 32 bytes, ML-DSA-65 1952 bytes). Executors hold only
/// public material; forging requires the server-side seeds.
///
/// # Errors
///
/// Returns [`ExecutorError::Unauthorized`] on wrong lengths or an
/// invalid Ed25519 point.
pub fn issuer_verifying_key(
    kid: &str,
    ed25519_public_key: &[u8],
    ml_dsa_65_public_key: &[u8],
) -> Result<IssuerVerifyingKey, ExecutorError> {
    let ed_bytes: [u8; 32] = ed25519_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_bytes: [u8; 1952] = ml_dsa_65_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    Ok(IssuerVerifyingKey {
        kid: kid.to_owned(),
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ExecutorError::Unauthorized)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    })
}

/// Local policy for this host. The executor may refuse `sudo: true`
/// outright even when a token carries it.
#[derive(Clone, Debug)]
pub struct Policy {
    /// This host's machine name; token `aud`/`machine` must equal it.
    pub machine: String,
    /// Unix users commands may run as.
    pub allowed_users: HashSet<String>,
    /// Whether root execution is allowed on this host at all.
    pub allow_sudo: bool,
}

/// Why a command was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutorError {
    /// Token, proof, or binding verification failed.
    Unauthorized,
    /// Verified claims violate local policy.
    Policy,
}

/// One audit-log entry: who, what scope, which session, stated purpose.
#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    /// Token identifier.
    pub jti: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// One-sentence purpose from the proof of possession.
    pub purpose: String,
    /// Command as presented, for the audit log.
    pub command: String,
    /// Time, Unix seconds.
    pub at: i64,
}

impl AuditEntry {
    /// Render as one JSON line for append-only audit logs.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutorError::Unauthorized`] if serialization fails.
    pub fn to_json_line(&self) -> Result<String, ExecutorError> {
        serde_json::to_string(self).map_err(|_| ExecutorError::Unauthorized)
    }
}

/// Append one audit entry as a JSON line, creating the file if
/// needed, and fsync before returning so the record survives a crash
/// after execution.
///
/// # Errors
///
/// Returns [`ExecutorError::Unauthorized`] on any I/O or
/// serialization failure; callers must not execute when this fails.
pub fn append_audit(path: &std::path::Path, entry: &AuditEntry) -> Result<(), ExecutorError> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|_| ExecutorError::Unauthorized)?;
    writeln!(file, "{}", entry.to_json_line()?).map_err(|_| ExecutorError::Unauthorized)?;
    file.sync_all().map_err(|_| ExecutorError::Unauthorized)
}

/// Handle one forwarded command end to end: verify token and
/// proof against local policy, append the audit entry (failure
/// blocks execution), execute, and build the response plus audit
/// report for the server.
///
/// # Errors
///
/// Returns [`ExecutorError`] on verification, policy, audit, or
/// command-spec failure. Nothing executes on error.
#[allow(clippy::too_many_arguments)]
pub fn handle_command(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    audit_path: &std::path::Path,
    request: &musecutor_protocol::channel::CommandRequest,
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<
    (
        musecutor_protocol::channel::CommandResponse,
        musecutor_protocol::channel::AuditReport,
    ),
    ExecutorError,
> {
    use base64ct::{Base64UrlUnpadded, Encoding};
    let ed_key = Base64UrlUnpadded::decode_vec(&request.session_ed25519_public_key)
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_key = Base64UrlUnpadded::decode_vec(&request.session_ml_dsa_65_public_key)
        .map_err(|_| ExecutorError::Unauthorized)?;
    let body = serde_json::to_vec(&request.command).map_err(|_| ExecutorError::Unauthorized)?;
    let claims = verify_command(
        policy,
        issuer,
        &request.token,
        &ed_key,
        &ml_key,
        &request.proof,
        &body,
        now,
        nonces,
    )?;
    let spec: CommandSpec =
        serde_json::from_value(request.command.clone()).map_err(|_| ExecutorError::Policy)?;
    let entry = AuditEntry {
        jti: claims.jti.clone(),
        machine: claims.scope.machine.clone(),
        user: claims.scope.user.clone(),
        sudo: claims.scope.sudo,
        purpose: request.proof.payload.purpose.clone(),
        command: spec.argv.join(" "),
        at: now,
    };
    append_audit(audit_path, &entry)?;
    let output = execute(&spec)?;
    Ok((
        musecutor_protocol::channel::CommandResponse {
            jti: claims.jti.clone(),
            exit_code: output.exit_code,
            stdout: output.stdout,
            stderr: output.stderr,
            timed_out: output.timed_out,
        },
        musecutor_protocol::channel::AuditReport {
            jti: entry.jti,
            machine: entry.machine,
            user: entry.user,
            sudo: entry.sudo,
            purpose: entry.purpose,
            command: entry.command,
            at: entry.at,
        },
    ))
}

/// Verify one command at the executor, independently of the proxy.
///
/// Checks both issuer signatures, expiry, `aud`/`machine` equals this
/// host, local policy (allowed user, sudo allowed), session-key
/// binding against token `cnf`, and dual-signed proof of possession
/// with mandatory purpose and replay-checked nonce.
///
/// # Errors
///
/// Returns [`ExecutorError`] on any failed check.
#[allow(clippy::too_many_arguments)]
pub fn verify_command(
    policy: &Policy,
    issuer: &IssuerVerifyingKey,
    token: &str,
    session_ed25519_public_key: &[u8],
    session_ml_dsa_65_public_key: &[u8],
    proof: &ProofOfPossession,
    body: &[u8],
    now: i64,
    nonces: &mut dyn NonceStore,
) -> Result<Claims, ExecutorError> {
    let claims = verify_claims(issuer, token).map_err(|_| ExecutorError::Unauthorized)?;
    if now >= claims.exp
        || claims.aud != policy.machine
        || claims.scope.machine != policy.machine
        || proof.payload.jti != claims.jti
    {
        return Err(ExecutorError::Unauthorized);
    }
    if !policy.allowed_users.contains(&claims.scope.user)
        || (claims.scope.sudo && !policy.allow_sudo)
        || (proof.payload.elevate && !claims.scope.sudo)
    {
        return Err(ExecutorError::Policy);
    }
    let ed_bytes: [u8; 32] = session_ed25519_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let ml_bytes: [u8; 1952] = session_ml_dsa_65_public_key
        .try_into()
        .map_err(|_| ExecutorError::Unauthorized)?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    let session_key = SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ExecutorError::Unauthorized)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    };
    if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
        return Err(ExecutorError::Unauthorized);
    }
    verify_pop(&session_key, proof, body, now, POP_MAX_AGE_SECS, nonces)
        .map_err(|_| ExecutorError::Unauthorized)?;
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
    use musecutor_protocol::pop::{MemoryNonceStore, SessionSigningKey, sign_pop};
    use musecutor_protocol::types::{Cnf, Scope};

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([5; 32])),
        }
    }

    fn token(sudo: bool, machine: &str) -> String {
        let claims = Claims {
            iss: "musecutor".to_owned(),
            aud: machine.to_owned(),
            scope: Scope {
                machine: machine.to_owned(),
                user: "egergo".to_owned(),
                sudo,
            },
            iat: NOW,
            exp: NOW + 900,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        sign_claims(&issuer(), &claims).unwrap()
    }

    fn policy(allow_sudo: bool) -> Policy {
        Policy {
            machine: "moshke".to_owned(),
            allowed_users: HashSet::from(["egergo".to_owned()]),
            allow_sudo,
        }
    }

    #[test]
    fn verifies_and_enforces_local_policy() {
        let body = br#"{"argv":["true"]}"#;
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[1; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let public = session().verifying_key().public_key();
        let mut nonces = MemoryNonceStore::default();
        let claims = verify_command(
            &policy(false),
            &issuer().verifying_key(),
            &token(false, "moshke"),
            &public.ed25519,
            &*public.ml_dsa_65,
            &proof,
            body,
            NOW,
            &mut nonces,
        )
        .unwrap();
        assert_eq!(claims.scope.user, "egergo");

        // Wrong machine is refused even with a valid token.
        assert_eq!(
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(false, "taipei"),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            ),
            Err(ExecutorError::Unauthorized)
        );

        // Sudo token refused where local policy disallows sudo.
        assert_eq!(
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(true, "moshke"),
                &public.ed25519,
                &*public.ml_dsa_65,
                &proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            ),
            Err(ExecutorError::Policy)
        );
    }
}

/// What to run: argv form only, never a shell string. Callers that
/// want a shell pass `["sh", "-c", ...]` explicitly, so the audit log
/// shows exactly what executed.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// Program and arguments; first element is the program.
    pub argv: Vec<String>,
    /// Working directory; executor default when `None`.
    pub cwd: Option<String>,
    /// Extra environment variables, added to a minimal base.
    pub env: Vec<(String, String)>,
    /// Kill the command after this many seconds.
    pub timeout_secs: u64,
}

/// Captured result of a finished command.
#[derive(Clone, Debug, Serialize)]
pub struct CommandOutput {
    /// Exit code, or `None` when killed by a signal or timeout.
    pub exit_code: Option<i32>,
    /// Standard output, lossy UTF-8.
    pub stdout: String,
    /// Standard error, lossy UTF-8.
    pub stderr: String,
    /// Whether the timeout killed the command.
    pub timed_out: bool,
}

/// Default command timeout when the caller does not specify one.
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
/// Hard cap on command timeout.
pub const MAX_TIMEOUT_SECS: u64 = 3600;

/// Execute a verified command as the current user. Privilege
/// switching (`sudo: true`, running as `claims.user`) is the root
/// helper's job under issue #14; this core runs in-process.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] for an empty argv or a timeout
/// above the cap, and [`ExecutorError::Unauthorized`] when spawning
/// fails.
pub fn execute(spec: &CommandSpec) -> Result<CommandOutput, ExecutorError> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let (program, args) = spec.argv.split_first().ok_or(ExecutorError::Policy)?;
    if spec.timeout_secs > MAX_TIMEOUT_SECS {
        return Err(ExecutorError::Policy);
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(|_| ExecutorError::Unauthorized)?;
    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().map_err(|_| ExecutorError::Unauthorized)?;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(ExecutorError::Unauthorized),
        }
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        let _ = pipe.read_to_string(&mut stdout);
    }
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    Ok(CommandOutput {
        exit_code: status.code(),
        stdout,
        stderr,
        timed_out,
    })
}

#[cfg(test)]
mod execute_tests {
    use super::*;

    fn spec(argv: &[&str]) -> CommandSpec {
        CommandSpec {
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: None,
            env: Vec::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    #[test]
    fn runs_argv_and_captures_output() {
        let out = execute(&spec(&["echo", "hello"])).unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert_eq!(out.stdout, "hello\n");
        assert!(!out.timed_out);
    }

    #[test]
    fn empty_argv_and_long_timeout_refused() {
        assert_eq!(execute(&spec(&[])).unwrap_err(), ExecutorError::Policy);
        let mut long = spec(&["true"]);
        long.timeout_secs = MAX_TIMEOUT_SECS + 1;
        assert_eq!(execute(&long).unwrap_err(), ExecutorError::Policy);
    }

    #[test]
    fn timeout_kills_command() {
        let mut slow = spec(&["sleep", "5"]);
        slow.timeout_secs = 1;
        let out = execute(&slow).unwrap();
        assert!(out.timed_out);
    }
}

/// One streamed output chunk from a running command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OutputChunk {
    /// Standard output bytes.
    Stdout(Vec<u8>),
    /// Standard error bytes.
    Stderr(Vec<u8>),
}

/// Execute a command, streaming output chunks to `sink` as they
/// arrive instead of buffering until exit. Same policy, environment,
/// and timeout rules as [`execute`].
///
/// # Errors
///
/// Returns [`ExecutorError`] on policy refusal or spawn failure.
pub fn execute_streaming(
    spec: &CommandSpec,
    sink: &dyn Fn(OutputChunk),
) -> Result<(Option<i32>, bool), ExecutorError> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let (program, args) = spec.argv.split_first().ok_or(ExecutorError::Policy)?;
    if spec.timeout_secs > MAX_TIMEOUT_SECS {
        return Err(ExecutorError::Policy);
    }
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    let mut child = command.spawn().map_err(|_| ExecutorError::Unauthorized)?;
    let (sender, receiver) = mpsc::channel::<OutputChunk>();
    let mut readers = Vec::new();
    if let Some(mut pipe) = child.stdout.take() {
        let sender = sender.clone();
        readers.push(std::thread::spawn(move || {
            let mut buffer = [0_u8; 8192];
            while let Ok(read) = pipe.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                let _ = sender.send(OutputChunk::Stdout(buffer[..read].to_vec()));
            }
        }));
    }
    if let Some(mut pipe) = child.stderr.take() {
        let sender = sender.clone();
        readers.push(std::thread::spawn(move || {
            let mut buffer = [0_u8; 8192];
            while let Ok(read) = pipe.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                let _ = sender.send(OutputChunk::Stderr(buffer[..read].to_vec()));
            }
        }));
    }
    drop(sender);
    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        while let Ok(chunk) = receiver.try_recv() {
            sink(chunk);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().map_err(|_| ExecutorError::Unauthorized)?;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(ExecutorError::Unauthorized),
        }
    };
    for reader in readers {
        let _ = reader.join();
    }
    while let Ok(chunk) = receiver.try_recv() {
        sink(chunk);
    }
    Ok((status.code(), timed_out))
}

/// Receive one file chunk into a temporary sibling file, verifying
/// offset continuity. When the final chunk lands, verify the
/// whole-file SHA-384 and rename into place. Returns `true` when
/// the file is complete.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] on offset mismatch, oversize,
/// or hash mismatch (temporary file removed), and
/// [`ExecutorError::Unauthorized`] on I/O failure.
pub fn receive_file_chunk(
    chunk: &musecutor_protocol::channel::FileChunk,
    data: &[u8],
) -> Result<bool, ExecutorError> {
    use sha2::{Digest, Sha384};
    use std::io::{Read, Seek, SeekFrom, Write};

    let destination = std::path::Path::new(&chunk.path);
    let temporary = destination.with_extension("musecutor-part");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .read(true)
        .open(&temporary)
        .map_err(|_| ExecutorError::Unauthorized)?;
    let current = file
        .metadata()
        .map_err(|_| ExecutorError::Unauthorized)?
        .len();
    if current != chunk.offset || chunk.offset + data.len() as u64 > chunk.total_bytes {
        return Err(ExecutorError::Policy);
    }
    file.seek(SeekFrom::Start(chunk.offset))
        .map_err(|_| ExecutorError::Unauthorized)?;
    file.write_all(data)
        .map_err(|_| ExecutorError::Unauthorized)?;
    file.sync_all().map_err(|_| ExecutorError::Unauthorized)?;
    if chunk.offset + data.len() as u64 != chunk.total_bytes {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| ExecutorError::Unauthorized)?;
    let mut hasher = Sha384::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|_| ExecutorError::Unauthorized)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::new();
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    if hex != chunk.file_sha384_hex {
        let _ = std::fs::remove_file(&temporary);
        return Err(ExecutorError::Policy);
    }
    std::fs::rename(&temporary, destination).map_err(|_| ExecutorError::Unauthorized)?;
    Ok(true)
}
