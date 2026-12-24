//! Per-host executor verification, local policy, and audit.
//!
//! The executor independently verifies the capability token and proof
//! of possession; it never trusts scope asserted by the coordinator server.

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
use musecutor_protocol::pop::{
    MAX_PROOF_AGE_SECS, NonceStore, ProofOfPossession, SessionVerifyingKey, verify_pop,
};
use musecutor_protocol::types::Claims;
use serde::{Deserialize, Serialize};

/// Maximum proof-of-possession age accepted by the executor and
/// root helper; the protocol-wide freshness window.
pub const POP_MAX_AGE_SECS: i64 = MAX_PROOF_AGE_SECS;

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

/// Local policy for one executor instance or the root helper.
///
/// An executor runs as the user it executes as: `user` is that
/// process user and `claims.user` must equal it. The helper has no
/// instance user; instead it requires elevation and checks
/// `claims.user` against its root-owned sudo allowlist.
#[derive(Clone, Debug)]
pub struct Policy {
    /// This host's machine name; token `aud`/`machine` must equal it.
    pub machine: String,
    /// Executor instance user; `None` only for the root helper.
    pub user: Option<String>,
    /// Users permitted to elevate; enforced by the root helper.
    pub sudo_allowed_users: HashSet<String>,
    /// Whether `sudo: true` sessions are accepted at all. For an
    /// executor this means a helper socket is configured; hosts
    /// without a helper refuse sudo sessions.
    pub allow_sudo: bool,
    /// Whether every command must be elevate-flagged (helper only).
    pub require_elevate: bool,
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
    validate_execution_identity(
        request.proof.payload.elevate,
        &claims.scope.user,
        current_ids(),
    )?;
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
/// host, local policy (instance user or helper sudo allowlist,
/// sudo/elevate flags), session-key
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
    if policy
        .user
        .as_deref()
        .is_some_and(|user| user != claims.scope.user)
        || (claims.scope.sudo && !policy.allow_sudo)
        || (proof.payload.elevate && !claims.scope.sudo)
        || (policy.require_elevate && !proof.payload.elevate)
        || (policy.require_elevate && !policy.sudo_allowed_users.contains(&claims.scope.user))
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
    use musecutor_protocol::pop::{
        MemoryNonceStore, SessionSigningKey, sign_pop, sign_pop_elevated,
    };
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

    fn other_session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[13; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([14; 32])),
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
            machine: "host-b".to_owned(),
            user: Some("egergo".to_owned()),
            sudo_allowed_users: HashSet::new(),
            allow_sudo,
            require_elevate: false,
        }
    }

    fn helper_policy(allowed: &[&str]) -> Policy {
        Policy {
            machine: "host-b".to_owned(),
            user: None,
            sudo_allowed_users: allowed.iter().map(|user| (*user).to_owned()).collect(),
            allow_sudo: true,
            require_elevate: true,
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
            &token(false, "host-b"),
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
                &token(false, "host-a"),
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
                &token(true, "host-b"),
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

    #[test]
    fn instance_user_and_helper_allowlist_enforced() {
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        let plain = sign_pop(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[2; 16],
            "Check the host is alive.",
        )
        .unwrap();
        let elevated = sign_pop_elevated(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[3; 16],
            "Restart the service.",
            true,
        )
        .unwrap();
        let verify = |policy: &Policy, sudo: bool, proof: &ProofOfPossession| {
            verify_command(
                policy,
                &issuer().verifying_key(),
                &token(sudo, "host-b"),
                &public.ed25519,
                &*public.ml_dsa_65,
                proof,
                body,
                NOW,
                &mut MemoryNonceStore::default(),
            )
            .map(|claims| claims.scope.user)
        };
        // Executor instance for another user refuses fail-fast.
        let mut other = policy(true);
        other.user = Some("shana".to_owned());
        assert_eq!(verify(&other, false, &plain), Err(ExecutorError::Policy));
        // Helper accepts only elevate-flagged, allowlisted users.
        assert!(verify(&helper_policy(&["egergo"]), true, &elevated).is_ok());
        assert_eq!(
            verify(&helper_policy(&["shana"]), true, &elevated),
            Err(ExecutorError::Policy)
        );
        assert_eq!(
            verify(&helper_policy(&["egergo"]), true, &plain),
            Err(ExecutorError::Policy)
        );
        // Elevation without sudo scope is refused everywhere.
        assert_eq!(
            verify(&helper_policy(&["egergo"]), false, &elevated),
            Err(ExecutorError::Policy)
        );
    }
    #[test]
    fn pop_negative_cases_do_not_burn_the_nonce() {
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        let plain = |jti: &str, iat: i64, nonce: &[u8]| {
            sign_pop(
                &session(),
                jti,
                "POST",
                "/v1/commands",
                body,
                iat,
                nonce,
                "Check the host is alive.",
            )
            .unwrap()
        };
        let mut nonces = MemoryNonceStore::default();
        let mut verify = |sudo: bool, proof: &ProofOfPossession, presented: &[u8], now: i64| {
            verify_command(
                &policy(true),
                &issuer().verifying_key(),
                &token(sudo, "host-b"),
                &public.ed25519,
                &*public.ml_dsa_65,
                proof,
                presented,
                now,
                &mut nonces,
            )
            .map(|claims| claims.scope.user)
        };

        // A validly signed proof for another session's jti is refused
        // against this token; the correct proof may reuse the nonce.
        assert_eq!(
            verify(false, &plain("jti-2", NOW, &[10; 16]), body, NOW),
            Err(ExecutorError::Unauthorized)
        );
        let correct = plain("jti-1", NOW, &[10; 16]);
        assert!(verify(false, &correct, body, NOW).is_ok());
        // Replaying that accepted proof is refused.
        assert_eq!(
            verify(false, &correct, body, NOW),
            Err(ExecutorError::Unauthorized)
        );

        // Elevate without sudo scope is refused by a plain executor
        // instance too, not only by the helper.
        let elevated = sign_pop_elevated(
            &session(),
            "jti-1",
            "POST",
            "/v1/commands",
            body,
            NOW,
            &[11; 16],
            "Restart the service.",
            true,
        )
        .unwrap();
        assert_eq!(
            verify(false, &elevated, body, NOW),
            Err(ExecutorError::Policy)
        );
        assert!(verify(false, &plain("jti-1", NOW, &[11; 16]), body, NOW).is_ok());

        // Body-hash binding: the proof does not authorize another body.
        let bound = plain("jti-1", NOW, &[12; 16]);
        assert_eq!(
            verify(false, &bound, br#"{"argv":["false"]}"#, NOW),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &bound, body, NOW).is_ok());

        // Mandatory purpose is enforced at the executor, not only by
        // the signing client.
        let mut purposeless = plain("jti-1", NOW, &[13; 16]);
        let original = purposeless.clone();
        purposeless.payload.purpose = String::new();
        assert_eq!(
            verify(false, &purposeless, body, NOW),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &original, body, NOW).is_ok());

        // Freshness edges use the executor's maximum proof age:
        // exactly that old passes, one second older does not.
        let aging = plain("jti-1", NOW, &[14; 16]);
        assert_eq!(
            verify(false, &aging, body, NOW + POP_MAX_AGE_SECS + 1),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &aging, body, NOW + POP_MAX_AGE_SECS).is_ok());
        // Exactly the clock-skew allowance ahead passes; more does not,
        // and the refused proof passes once its time arrives.
        assert!(verify(false, &plain("jti-1", NOW + 60, &[15; 16]), body, NOW).is_ok());
        let future = plain("jti-1", NOW + 61, &[16; 16]);
        assert_eq!(
            verify(false, &future, body, NOW),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(false, &future, body, NOW + 61).is_ok());
    }

    #[test]
    fn wrong_session_key_is_rejected() {
        let body = br#"{"argv":["true"]}"#;
        let public = session().verifying_key().public_key();
        let other_public = other_session().verifying_key().public_key();
        let signed_by = |key: &SessionSigningKey, nonce: &[u8]| {
            sign_pop(
                key,
                "jti-1",
                "POST",
                "/v1/commands",
                body,
                NOW,
                nonce,
                "Check the host is alive.",
            )
            .unwrap()
        };
        let mut nonces = MemoryNonceStore::default();
        let mut verify = |ed: &[u8], ml: &[u8], proof: &ProofOfPossession| {
            verify_command(
                &policy(false),
                &issuer().verifying_key(),
                &token(false, "host-b"),
                ed,
                ml,
                proof,
                body,
                NOW,
                &mut nonces,
            )
            .map(|claims| claims.scope.user)
        };

        // Proof signed by another session key, presented with the
        // bound public keys: signatures do not verify.
        let forged = signed_by(&other_session(), &[17; 16]);
        assert_eq!(
            verify(&public.ed25519, &*public.ml_dsa_65, &forged),
            Err(ExecutorError::Unauthorized)
        );
        // The forged attempt did not burn the nonce.
        assert!(
            verify(
                &public.ed25519,
                &*public.ml_dsa_65,
                &signed_by(&session(), &[17; 16]),
            )
            .is_ok()
        );

        // Presenting the other keypair wholesale fails the token
        // cnf thumbprint binding, even though its proof verifies
        // under its own keys.
        assert_eq!(
            verify(
                &other_public.ed25519,
                &*other_public.ml_dsa_65,
                &signed_by(&other_session(), &[18; 16]),
            ),
            Err(ExecutorError::Unauthorized)
        );
        // Swapping either half alone also breaks the binding.
        let correct = signed_by(&session(), &[19; 16]);
        assert_eq!(
            verify(&other_public.ed25519, &*public.ml_dsa_65, &correct),
            Err(ExecutorError::Unauthorized)
        );
        assert_eq!(
            verify(&public.ed25519, &*other_public.ml_dsa_65, &correct),
            Err(ExecutorError::Unauthorized)
        );
        assert!(verify(&public.ed25519, &*public.ml_dsa_65, &correct).is_ok());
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

/// Current process uid/gid via `getuid`/`getgid`.
#[must_use]
pub fn current_ids() -> user_lookup::UserIds {
    user_lookup::UserIds {
        uid: nix::unistd::getuid().as_raw(),
        gid: nix::unistd::getgid().as_raw(),
    }
}

/// Refuse unless this process already is the execution identity:
/// root for elevate-flagged commands (the helper), `claims.user`
/// otherwise (the executor instance). No privilege switching and
/// no helper-drops-for-all: a mismatch is a routing/config error.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] on mismatch or unknown user.
pub fn validate_execution_identity(
    elevate: bool,
    claims_user: &str,
    current: user_lookup::UserIds,
) -> Result<(), ExecutorError> {
    let wanted = if elevate {
        user_lookup::UserIds { uid: 0, gid: 0 }
    } else {
        user_lookup::lookup(claims_user).ok_or(ExecutorError::Policy)?
    };
    if current == wanted {
        Ok(())
    } else {
        Err(ExecutorError::Policy)
    }
}

/// Kill the child's whole process group on timeout, so
/// grandchildren do not survive the command. Children are
/// spawned as process-group leaders (`process_group(0)`).
fn kill_process_group(child: &mut std::process::Child) {
    let pid = nix::unistd::Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX));
    let _ = nix::sys::signal::killpg(pid, nix::sys::signal::Signal::SIGKILL);
    let _ = child.kill();
}

/// Drain one ready nonblocking pipe, bounded per round.
fn drain<R: std::io::Read>(
    pipe: &mut Option<R>,
    output: &mut Vec<u8>,
    events: Option<nix::poll::PollFlags>,
) {
    let Some(events) = events else { return };
    if events.is_empty() {
        return;
    }
    let Some(reader) = pipe.as_mut() else { return };
    let mut closed = false;
    // Bounded per round so a flooding stream cannot
    // starve the other stream or the deadline check.
    for _ in 0..16 {
        let mut buffer = [0_u8; 8192];
        match reader.read(&mut buffer) {
            Ok(0) => {
                closed = true;
                break;
            }
            Ok(read) => output.extend_from_slice(&buffer[..read]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => {
                closed = true;
                break;
            }
        }
    }
    if events.contains(nix::poll::PollFlags::POLLHUP) && !closed {
        // Writer closed; one last nonblocking drain above
        // already ran, so EOF is next or data is gone.
        let mut buffer = [0_u8; 8192];
        match reader.read(&mut buffer) {
            Ok(0) | Err(_) => closed = true,
            Ok(read) => output.extend_from_slice(&buffer[..read]),
        }
    }
    if closed {
        *pipe = None;
    }
}

/// Validate `spec` and spawn it as a process-group leader with
/// piped stdout/stderr, cleared environment, and null stdin.
fn spawn_command(spec: &CommandSpec) -> Result<std::process::Child, ExecutorError> {
    use std::os::unix::process::CommandExt as _;
    use std::process::{Command, Stdio};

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
        .stderr(Stdio::piped())
        .process_group(0);
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    command.spawn().map_err(|_| ExecutorError::Unauthorized)
}

/// Execute a verified command as the current user. Identity was
/// validated by [`validate_execution_identity`]; this core never
/// switches uid/gid.
///
/// # Errors
///
/// Returns [`ExecutorError::Policy`] for an empty argv or a timeout
/// above the cap, and [`ExecutorError::Unauthorized`] when spawning
/// fails.
pub fn execute(spec: &CommandSpec) -> Result<CommandOutput, ExecutorError> {
    use std::os::fd::{AsFd, AsRawFd};
    use std::time::{Duration, Instant};

    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

    let mut child = spawn_command(spec)?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    // Drain both pipes from this one thread with poll(2) over
    // nonblocking fds, as std itself does internally for two
    // pipes: reading only after exit deadlocks once output
    // exceeds the pipe buffer, stalling until the timeout kill.
    for fd in [
        stdout_pipe.as_ref().map(AsRawFd::as_raw_fd),
        stderr_pipe.as_ref().map(AsRawFd::as_raw_fd),
    ]
    .into_iter()
    .flatten()
    {
        let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|_| ExecutorError::Unauthorized)?;
        let flags = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
        fcntl(fd, FcntlArg::F_SETFL(flags)).map_err(|_| ExecutorError::Unauthorized)?;
    }
    let deadline = Instant::now() + Duration::from_secs(spec.timeout_secs.max(1));
    let mut timed_out = false;
    let mut status = None;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        if status.is_none() {
            match child.try_wait() {
                Ok(found) => status = found,
                Err(_) => return Err(ExecutorError::Unauthorized),
            }
            if status.is_none() && Instant::now() >= deadline {
                timed_out = true;
                kill_process_group(&mut child);
                status = Some(child.wait().map_err(|_| ExecutorError::Unauthorized)?);
            }
        }
        if stdout_pipe.is_none() && stderr_pipe.is_none() {
            if status.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        let mut poll_fds = Vec::new();
        if let Some(pipe) = &stdout_pipe {
            poll_fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
        }
        if let Some(pipe) = &stderr_pipe {
            poll_fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
        }
        // Wake periodically to check exit and the deadline even
        // when the child is silent.
        let ready = match poll(&mut poll_fds, PollTimeout::from(10_u16)) {
            Ok(ready) => ready,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return Err(ExecutorError::Unauthorized),
        };
        let mut revents = poll_fds
            .iter()
            .map(|fd| fd.revents().unwrap_or_else(PollFlags::empty));
        let stdout_ready = stdout_pipe
            .as_ref()
            .map(|_| revents.next().unwrap_or_else(PollFlags::empty));
        let stderr_ready = stderr_pipe
            .as_ref()
            .map(|_| revents.next().unwrap_or_else(PollFlags::empty));
        drop(poll_fds);
        if ready == 0 {
            // Child exited and nothing is buffered: any writer
            // left is a grandchild holding the pipe; do not hang
            // on it past the command's own lifetime.
            if status.is_some() {
                break;
            }
            continue;
        }
        drain(&mut stdout_pipe, &mut stdout, stdout_ready);
        drain(&mut stderr_pipe, &mut stderr, stderr_ready);
    }
    let status = status.ok_or(ExecutorError::Unauthorized)?;
    Ok(CommandOutput {
        exit_code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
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
    fn execution_identity_must_already_match() {
        let root = user_lookup::UserIds { uid: 0, gid: 0 };
        let other = user_lookup::UserIds {
            uid: 1000,
            gid: 1000,
        };
        assert!(validate_execution_identity(true, "egergo", root).is_ok());
        assert_eq!(
            validate_execution_identity(true, "egergo", other),
            Err(ExecutorError::Policy)
        );
        assert!(validate_execution_identity(false, "root", root).is_ok());
        assert_eq!(
            validate_execution_identity(false, "root", other),
            Err(ExecutorError::Policy)
        );
        assert_eq!(
            validate_execution_identity(false, "musecutor-no-such-user", root),
            Err(ExecutorError::Policy)
        );
    }

    #[test]
    fn large_output_does_not_deadlock() {
        // 1 MiB on each stream, far beyond the pipe buffer.
        let out = execute(&spec(&[
            "sh",
            "-c",
            "head -c 1048576 /dev/zero | tr '\\0' a; head -c 1048576 /dev/zero | tr '\\0' b >&2",
        ]))
        .unwrap();
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.timed_out);
        assert_eq!(out.stdout.len(), 1_048_576);
        assert_eq!(out.stderr.len(), 1_048_576);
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
    fn timeout_kills_whole_process_group() {
        let pid_file =
            std::env::temp_dir().join(format!("musecutor-grandchild-{}", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let mut slow = spec(&[
            "sh",
            "-c",
            "sleep 30 & echo $! > \"$1\"; wait",
            "sh",
            pid_file.to_str().unwrap(),
        ]);
        slow.timeout_secs = 1;
        let out = execute(&slow).unwrap();
        assert!(out.timed_out);
        let grandchild: i32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&pid_file);
        // Grandchild must be gone, not just the direct child.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match nix::sys::signal::kill(nix::unistd::Pid::from_raw(grandchild), None) {
                Err(nix::errno::Errno::ESRCH) => break,
                _ if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => panic!("grandchild {grandchild} survived timeout kill: {other:?}"),
            }
        }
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
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let mut child = spawn_command(spec)?;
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
                    kill_process_group(&mut child);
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
