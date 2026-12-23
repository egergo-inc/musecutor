//! Server core: configuration, session-request store, and policy.
//!
//! HTTP routing, approval, minting, and command proxying live in later
//! layers. Nothing in this crate can mint a token or assert approval.

use std::collections::HashSet;
use std::path::Path;

use base64ct::{Base64UrlUnpadded, Encoding};
use ed25519_dalek::VerifyingKey as EdVerifyingKey;
use ml_dsa::{EncodedVerifyingKey, MlDsa65, VerifyingKey as MlVerifyingKey};
use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
use musecutor_protocol::pop::{
    MemoryNonceStore, ProofOfPossession, SessionVerifyingKey, validate_purpose, verify_pop,
};
use musecutor_protocol::types::{Claims, Cnf, HybridPublicKey, Scope};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};

/// Default session TTL in seconds.
pub const DEFAULT_TTL_SECS: i64 = 30 * 60;
/// Maximum session TTL in seconds.
pub const MAX_TTL_SECS: i64 = 2 * 60 * 60;
/// Maximum sudo session TTL in seconds.
pub const SUDO_MAX_TTL_SECS: i64 = 30 * 60;
/// Pending session-request lifetime in seconds.
pub const PENDING_EXPIRY_SECS: i64 = 5 * 60;
/// Minimum interval between accepted create attempts.
pub const CREATE_RATE_LIMIT_SECS: i64 = 10;
/// Maximum proof-of-possession age for session requests.
pub const POP_MAX_AGE_SECS: i64 = 5 * 60;

/// Server configuration. The master token itself is never stored; only
/// its SHA-384 hash.
#[derive(Clone, Debug)]
pub struct Config {
    /// SHA-384 of the master token.
    pub master_token_sha384: [u8; 48],
    /// Machines a session may target.
    pub allowed_machines: HashSet<String>,
    /// Unix users a session may target.
    pub allowed_users: HashSet<String>,
}

impl Config {
    /// Build a config from a plaintext master token, hashing it
    /// immediately. Callers should drop the plaintext afterwards.
    #[must_use]
    pub fn new(
        master_token: &str,
        allowed_machines: HashSet<String>,
        allowed_users: HashSet<String>,
    ) -> Self {
        Self {
            master_token_sha384: Sha384::digest(master_token.as_bytes()).into(),
            allowed_machines,
            allowed_users,
        }
    }

    /// Constant-time master-token check against the stored hash.
    #[must_use]
    pub fn master_token_ok(&self, presented: &str) -> bool {
        let digest: [u8; 48] = Sha384::digest(presented.as_bytes()).into();
        let mut diff = 0_u8;
        for (a, b) in digest.iter().zip(self.master_token_sha384.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

/// A client session request. The proof of possession is dual-signed by
/// the session keys over the canonical JSON of [`SessionRequestBody`].
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    /// Request fields covered by the proof.
    pub body: SessionRequestBody,
    /// Dual-signed proof of possession.
    pub proof: ProofOfPossession,
}

/// Session-request fields.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequestBody {
    /// Client-chosen unique request identifier; also the proof `jti`.
    pub request_id: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution is requested.
    pub sudo: bool,
    /// Requested TTL in seconds; `None` means the default.
    pub ttl_secs: Option<i64>,
    /// One-sentence purpose, shown to the approver.
    pub purpose: String,
    /// Unpadded base64url Ed25519 session public key.
    pub ed25519_public_key: String,
    /// Unpadded base64url ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: String,
}

/// Lifecycle status of a stored session request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestStatus {
    /// Awaiting approval.
    Pending,
    /// Denied by the approver.
    Denied,
    /// Pending lifetime elapsed.
    Expired,
    /// Approved and minted.
    Approved,
}

impl RequestStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Approved => "approved",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "pending" => Some(Self::Pending),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            "approved" => Some(Self::Approved),
            _ => None,
        }
    }
}

/// A stored session request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct StoredRequest {
    /// Client-chosen request identifier.
    pub request_id: String,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was requested.
    pub sudo: bool,
    /// Effective TTL after policy.
    pub ttl_secs: i64,
    /// One-sentence purpose.
    pub purpose: String,
    /// Raw Ed25519 session public key.
    pub ed25519_public_key: Vec<u8>,
    /// Raw ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: Vec<u8>,
    /// Current status.
    pub status: RequestStatus,
    /// Creation time, Unix seconds.
    pub created_at: i64,
    /// Pending expiry time, Unix seconds.
    pub expires_at: i64,
    /// Requestor IP as seen by the server, if known.
    pub requestor_ip: Option<String>,
    /// Discord message identifier for status edits, if notified.
    pub discord_message_id: Option<String>,
}

/// Why a session request was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerError {
    /// Master token missing or wrong.
    Unauthorized,
    /// Request fields or proof are malformed.
    Malformed,
    /// Machine or user is not allowed.
    Policy,
    /// TTL exceeds policy caps.
    Ttl,
    /// Create rate limit hit.
    RateLimited,
    /// Request identifier already exists.
    Duplicate,
    /// Storage failure.
    Store,
}

/// Poll result: the request, plus the minted token once approved.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PollOutcome {
    /// Stored request.
    pub request: StoredRequest,
    /// Dual-signed capability token, present only after approval.
    pub token: Option<String>,
}

/// Approved-session registry record, keyed by `jti`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryRecord {
    /// Token identifier generated at approval.
    pub jti: String,
    /// Approved request identifier.
    pub request_id: String,
    /// SHA-384 of the approved request fields.
    pub request_hash: Vec<u8>,
    /// Target machine.
    pub machine: String,
    /// Target Unix user.
    pub user: String,
    /// Whether root execution was approved.
    pub sudo: bool,
    /// Hybrid session-key thumbprint from the token `cnf` claim.
    pub cnf_thumbprint: String,
    /// Raw Ed25519 session public key.
    pub ed25519_public_key: Vec<u8>,
    /// Raw ML-DSA-65 session public key.
    pub ml_dsa_65_public_key: Vec<u8>,
    /// `active` or `revoked`.
    pub status: String,
    /// Mint time, Unix seconds.
    pub issued_at: i64,
    /// Expiry time, Unix seconds.
    pub expires_at: i64,
}

/// SQLite-backed session-request store.
pub struct Store {
    conn: Connection,
    last_create_attempt: Option<i64>,
}

/// Versioned schema migrations, applied in order. The database
/// `user_version` pragma records the applied version; each migration
/// runs in its own transaction. Never edit a shipped migration;
/// append a new one.
const MIGRATIONS: &[&str] = &[
    // v1: session requests, approved-session registry, seen nonces.
    "CREATE TABLE IF NOT EXISTS session_requests (
        request_id TEXT PRIMARY KEY,
        machine TEXT NOT NULL,
        user TEXT NOT NULL,
        sudo INTEGER NOT NULL,
        ttl_secs INTEGER NOT NULL,
        purpose TEXT NOT NULL,
        ed25519_public_key BLOB NOT NULL,
        ml_dsa_65_public_key BLOB NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        denied_at INTEGER,
        requestor_ip TEXT
    );
    CREATE TABLE IF NOT EXISTS approved_sessions (
        jti TEXT PRIMARY KEY,
        request_id TEXT NOT NULL UNIQUE,
        request_hash BLOB NOT NULL,
        machine TEXT NOT NULL,
        user TEXT NOT NULL,
        sudo INTEGER NOT NULL,
        cnf_thumbprint TEXT NOT NULL,
        ed25519_public_key BLOB NOT NULL,
        ml_dsa_65_public_key BLOB NOT NULL,
        token TEXT NOT NULL,
        status TEXT NOT NULL,
        issued_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS seen_nonces (
        jti TEXT NOT NULL,
        nonce BLOB NOT NULL,
        seen_at INTEGER NOT NULL,
        PRIMARY KEY (jti, nonce)
    );",
    // v2: Discord message identifier for status edits.
    "ALTER TABLE session_requests ADD COLUMN discord_message_id TEXT;",
];

fn migrate(conn: &mut Connection) -> Result<(), ServerError> {
    let current: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| ServerError::Store)?;
    let current = usize::try_from(current).map_err(|_| ServerError::Store)?;
    if current > MIGRATIONS.len() {
        return Err(ServerError::Store);
    }
    for (index, migration) in MIGRATIONS.iter().enumerate().skip(current) {
        let tx = conn.transaction().map_err(|_| ServerError::Store)?;
        tx.execute_batch(migration)
            .map_err(|_| ServerError::Store)?;
        tx.pragma_update(
            None,
            "user_version",
            i64::try_from(index + 1).unwrap_or(i64::MAX),
        )
        .map_err(|_| ServerError::Store)?;
        tx.commit().map_err(|_| ServerError::Store)?;
    }
    Ok(())
}

impl Store {
    /// Open or create the store at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] if the database cannot be opened
    /// or migrated.
    pub fn open(path: &Path) -> Result<Self, ServerError> {
        let conn = Connection::open(path).map_err(|_| ServerError::Store)?;
        Self::init(conn)
    }

    /// In-memory store for tests.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] if initialization fails.
    pub fn in_memory() -> Result<Self, ServerError> {
        let conn = Connection::open_in_memory().map_err(|_| ServerError::Store)?;
        Self::init(conn)
    }

    fn init(mut conn: Connection) -> Result<Self, ServerError> {
        migrate(&mut conn)?;
        Ok(Self {
            conn,
            last_create_attempt: None,
        })
    }

    pub(crate) fn check_and_record_nonce(&mut self, jti: &str, nonce: &[u8]) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let inserted = self.conn.execute(
            "INSERT INTO seen_nonces (jti, nonce, seen_at) VALUES (?1, ?2, ?3)",
            params![jti, nonce, now],
        );
        matches!(inserted, Ok(1))
    }

    fn record_nonce(&mut self, proof: &ProofOfPossession, now: i64) -> Result<(), ServerError> {
        let nonce = Base64UrlUnpadded::decode_vec(&proof.payload.nonce)
            .map_err(|_| ServerError::Malformed)?;
        self.conn
            .execute(
                "DELETE FROM seen_nonces WHERE seen_at < ?1",
                params![now - POP_MAX_AGE_SECS - 60],
            )
            .map_err(|_| ServerError::Store)?;
        let inserted = self.conn.execute(
            "INSERT INTO seen_nonces (jti, nonce, seen_at) VALUES (?1, ?2, ?3)",
            params![proof.payload.jti, nonce, now],
        );
        match inserted {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(ServerError::Malformed)
            }
            Err(_) => Err(ServerError::Store),
        }
    }

    fn expire_pending(&mut self, now: i64) -> Result<(), ServerError> {
        self.conn
            .execute(
                "UPDATE session_requests SET status = 'expired'
                 WHERE status = 'pending' AND expires_at <= ?1",
                params![now],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(())
    }

    /// Validate and store a new pending session request.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] describing the first failed check:
    /// master token, rate limit, policy, TTL, purpose, proof of
    /// possession, pending/cooldown state, or duplicate identifier.
    pub fn create_request(
        &mut self,
        config: &Config,
        master_token: &str,
        request: &SessionRequest,
        requestor_ip: Option<&str>,
        now: i64,
    ) -> Result<StoredRequest, ServerError> {
        if !config.master_token_ok(master_token) {
            return Err(ServerError::Unauthorized);
        }
        if let Some(last) = self.last_create_attempt
            && now - last < CREATE_RATE_LIMIT_SECS
        {
            return Err(ServerError::RateLimited);
        }
        self.last_create_attempt = Some(now);
        self.expire_pending(now)?;

        let body = &request.body;
        if body.request_id.is_empty()
            || !config.allowed_machines.contains(&body.machine)
            || !config.allowed_users.contains(&body.user)
        {
            return Err(ServerError::Policy);
        }
        let ttl = body.ttl_secs.unwrap_or(DEFAULT_TTL_SECS);
        let cap = if body.sudo {
            SUDO_MAX_TTL_SECS
        } else {
            MAX_TTL_SECS
        };
        if ttl <= 0 || ttl > cap {
            return Err(ServerError::Ttl);
        }
        validate_purpose(&body.purpose).map_err(|_| ServerError::Malformed)?;

        let ed_bytes: [u8; 32] = decode_key(&body.ed25519_public_key)?;
        let ml_bytes: [u8; 1952] = decode_key(&body.ml_dsa_65_public_key)?;
        verify_request_proof(request, &ed_bytes, &ml_bytes, now)?;

        self.record_nonce(&request.proof, now)?;

        let stored = StoredRequest {
            request_id: body.request_id.clone(),
            machine: body.machine.clone(),
            user: body.user.clone(),
            sudo: body.sudo,
            ttl_secs: ttl,
            purpose: body.purpose.clone(),
            ed25519_public_key: ed_bytes.to_vec(),
            ml_dsa_65_public_key: ml_bytes.to_vec(),
            status: RequestStatus::Pending,
            created_at: now,
            expires_at: now + PENDING_EXPIRY_SECS,
            requestor_ip: requestor_ip.map(str::to_owned),
            discord_message_id: None,
        };
        let inserted = self.conn.execute(
            "INSERT INTO session_requests
             (request_id, machine, user, sudo, ttl_secs, purpose,
              ed25519_public_key, ml_dsa_65_public_key, status,
              created_at, expires_at, requestor_ip)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                stored.request_id,
                stored.machine,
                stored.user,
                stored.sudo,
                stored.ttl_secs,
                stored.purpose,
                stored.ed25519_public_key,
                stored.ml_dsa_65_public_key,
                stored.status.as_str(),
                stored.created_at,
                stored.expires_at,
                stored.requestor_ip,
            ],
        );
        match inserted {
            Ok(_) => Ok(stored),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(ServerError::Duplicate)
            }
            Err(_) => Err(ServerError::Store),
        }
    }

    /// Fetch a request by identifier, applying pending expiry first.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn get_request(
        &mut self,
        request_id: &str,
        now: i64,
    ) -> Result<Option<StoredRequest>, ServerError> {
        self.expire_pending(now)?;
        self.conn
            .query_row(
                "SELECT request_id, machine, user, sudo, ttl_secs, purpose,
                        ed25519_public_key, ml_dsa_65_public_key, status,
                        created_at, expires_at, requestor_ip, discord_message_id
                 FROM session_requests WHERE request_id = ?1",
                params![request_id],
                |row| {
                    let status: String = row.get(8)?;
                    Ok(StoredRequest {
                        request_id: row.get(0)?,
                        machine: row.get(1)?,
                        user: row.get(2)?,
                        sudo: row.get(3)?,
                        ttl_secs: row.get(4)?,
                        purpose: row.get(5)?,
                        ed25519_public_key: row.get(6)?,
                        ml_dsa_65_public_key: row.get(7)?,
                        status: RequestStatus::parse(&status).unwrap_or(RequestStatus::Expired),
                        created_at: row.get(9)?,
                        expires_at: row.get(10)?,
                        requestor_ip: row.get(11)?,
                        discord_message_id: row.get(12)?,
                    })
                },
            )
            .optional()
            .map_err(|_| ServerError::Store)
    }

    /// Poll a request: master token plus dual-signed proof against the
    /// stored session keys.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for a wrong master token, unknown
    /// request, bad proof, or storage failure.
    pub fn poll_request(
        &mut self,
        config: &Config,
        master_token: &str,
        request_id: &str,
        proof: &ProofOfPossession,
        now: i64,
    ) -> Result<PollOutcome, ServerError> {
        if !config.master_token_ok(master_token) {
            return Err(ServerError::Unauthorized);
        }
        let stored = self
            .get_request(request_id, now)?
            .ok_or(ServerError::Malformed)?;
        let ed_bytes: [u8; 32] = stored
            .ed25519_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let ml_bytes: [u8; 1952] = stored
            .ml_dsa_65_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let path = format!("/v1/session-requests/{request_id}/poll");
        if proof.payload.jti != request_id
            || proof.payload.method != "POST"
            || proof.payload.path != path
        {
            return Err(ServerError::Malformed);
        }
        let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
        let key = SessionVerifyingKey {
            ed25519: EdVerifyingKey::from_bytes(&ed_bytes).map_err(|_| ServerError::Malformed)?,
            ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
        };
        let mut nonces = MemoryNonceStore::default();
        verify_pop(
            &key,
            proof,
            request_id.as_bytes(),
            now,
            POP_MAX_AGE_SECS,
            &mut nonces,
        )
        .map_err(|_| ServerError::Malformed)?;
        self.record_nonce(proof, now)?;
        let token = if stored.status == RequestStatus::Approved {
            self.conn
                .query_row(
                    "SELECT token FROM approved_sessions
                     WHERE request_id = ?1 AND status = 'active'",
                    params![request_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|_| ServerError::Store)?
        } else {
            None
        };
        Ok(PollOutcome {
            request: stored,
            token,
        })
    }

    /// The current pending request, if any, applying expiry first.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn pending_request(&mut self, now: i64) -> Result<Option<StoredRequest>, ServerError> {
        self.expire_pending(now)?;
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT request_id FROM session_requests
                 WHERE status = 'pending' ORDER BY created_at LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| ServerError::Store)?;
        match id {
            Some(id) => self.get_request(&id, now),
            None => Ok(None),
        }
    }

    /// Approve a pending request and mint its capability token:
    /// `jti` generation, registry insertion, request status flip, and
    /// signing happen together, so there is no approved record without
    /// a token and no token without a record.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] if the request is not pending, the
    /// intent widens the request, signing fails, or storage fails.
    pub fn approve_and_mint(
        &mut self,
        intent: &crate::ui::ApprovalIntent,
        issuer: &IssuerSigningKey,
        iss: &str,
        now: i64,
        notifier: Option<&dyn crate::notify::Notifier>,
    ) -> Result<(String, String), ServerError> {
        let request = self
            .get_request(&intent.request_id, now)?
            .ok_or(ServerError::Malformed)?;
        if request.status != RequestStatus::Pending
            || intent.ttl_secs <= 0
            || intent.ttl_secs > request.ttl_secs
            || (intent.sudo && !request.sudo)
        {
            return Err(ServerError::Policy);
        }
        let mut jti_bytes = [0_u8; 16];
        getrandom::fill(&mut jti_bytes).map_err(|_| ServerError::Store)?;
        let jti = Base64UrlUnpadded::encode_string(&jti_bytes);
        let ed: [u8; 32] = request
            .ed25519_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let ml: [u8; 1952] = request
            .ml_dsa_65_public_key
            .clone()
            .try_into()
            .map_err(|_| ServerError::Store)?;
        let hybrid = HybridPublicKey {
            ed25519: ed,
            ml_dsa_65: Box::new(ml),
        };
        let cnf = Cnf::from(hybrid.thumbprint());
        let claims = Claims {
            iss: iss.to_owned(),
            aud: request.machine.clone(),
            scope: Scope {
                machine: request.machine.clone(),
                user: request.user.clone(),
                sudo: intent.sudo,
            },
            iat: now,
            exp: now + intent.ttl_secs,
            jti: jti.clone(),
            cnf: cnf.clone(),
        };
        let token = sign_claims(issuer, &claims).map_err(|_| ServerError::Store)?;
        let request_hash =
            Sha384::digest(serde_json::to_vec(&request).map_err(|_| ServerError::Store)?).to_vec();
        let tx = self.conn.transaction().map_err(|_| ServerError::Store)?;
        tx.execute(
            "INSERT INTO approved_sessions
             (jti, request_id, request_hash, machine, user, sudo,
              cnf_thumbprint, ed25519_public_key, ml_dsa_65_public_key,
              token, status, issued_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'active', ?11, ?12)",
            params![
                jti,
                request.request_id,
                request_hash,
                request.machine,
                request.user,
                intent.sudo,
                cnf.hybrid_thumbprint,
                request.ed25519_public_key,
                request.ml_dsa_65_public_key,
                token,
                now,
                now + intent.ttl_secs,
            ],
        )
        .map_err(|_| ServerError::Store)?;
        let changed = tx
            .execute(
                "UPDATE session_requests SET status = 'approved'
                 WHERE request_id = ?1 AND status = 'pending'",
                params![request.request_id],
            )
            .map_err(|_| ServerError::Store)?;
        if changed != 1 {
            return Err(ServerError::Policy);
        }
        tx.commit().map_err(|_| ServerError::Store)?;
        if let Some(notifier) = notifier {
            if let Ok(Some(record)) = self.registry_record(&jti) {
                let _ = notifier.send(&crate::notify::mint_message(&record));
            }
            if let Some(message_id) = &request.discord_message_id {
                let _ = notifier.edit(
                    message_id,
                    &crate::notify::status_message(&request, "approved"),
                );
            }
        }
        Ok((jti, token))
    }

    /// Fetch a registry record by `jti`.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn registry_record(&self, jti: &str) -> Result<Option<RegistryRecord>, ServerError> {
        self.conn
            .query_row(
                "SELECT jti, request_id, request_hash, machine, user, sudo,
                        cnf_thumbprint, ed25519_public_key,
                        ml_dsa_65_public_key, status, issued_at, expires_at
                 FROM approved_sessions WHERE jti = ?1",
                params![jti],
                |row| {
                    Ok(RegistryRecord {
                        jti: row.get(0)?,
                        request_id: row.get(1)?,
                        request_hash: row.get(2)?,
                        machine: row.get(3)?,
                        user: row.get(4)?,
                        sudo: row.get(5)?,
                        cnf_thumbprint: row.get(6)?,
                        ed25519_public_key: row.get(7)?,
                        ml_dsa_65_public_key: row.get(8)?,
                        status: row.get(9)?,
                        issued_at: row.get(10)?,
                        expires_at: row.get(11)?,
                    })
                },
            )
            .optional()
            .map_err(|_| ServerError::Store)
    }

    /// Revoke an approved session by `jti`, effective immediately.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn revoke(&mut self, jti: &str) -> Result<bool, ServerError> {
        let changed = self
            .conn
            .execute(
                "UPDATE approved_sessions SET status = 'revoked'
                 WHERE jti = ?1 AND status = 'active'",
                params![jti],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(changed > 0)
    }

    /// Record the Discord message identifier for status edits.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn set_discord_message_id(
        &mut self,
        request_id: &str,
        message_id: &str,
    ) -> Result<(), ServerError> {
        self.conn
            .execute(
                "UPDATE session_requests SET discord_message_id = ?2
                 WHERE request_id = ?1",
                params![request_id, message_id],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(())
    }

    /// Mark a pending request denied. Approval is not implemented in
    /// this layer.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError::Store`] on storage failure.
    pub fn deny_request(&mut self, request_id: &str, now: i64) -> Result<bool, ServerError> {
        let changed = self
            .conn
            .execute(
                "UPDATE session_requests SET status = 'denied', denied_at = ?2
                 WHERE request_id = ?1 AND status = 'pending'",
                params![request_id, now],
            )
            .map_err(|_| ServerError::Store)?;
        Ok(changed > 0)
    }
}

fn decode_key<const N: usize>(text: &str) -> Result<[u8; N], ServerError> {
    Base64UrlUnpadded::decode_vec(text)
        .map_err(|_| ServerError::Malformed)?
        .try_into()
        .map_err(|_| ServerError::Malformed)
}

fn verify_request_proof(
    request: &SessionRequest,
    ed_bytes: &[u8; 32],
    ml_bytes: &[u8; 1952],
    now: i64,
) -> Result<(), ServerError> {
    let body_json = serde_json::to_vec(&request.body).map_err(|_| ServerError::Malformed)?;
    if request.proof.payload.jti != request.body.request_id
        || request.proof.payload.method != "POST"
        || request.proof.payload.path != "/v1/session-requests"
        || request.proof.payload.purpose != request.body.purpose
    {
        return Err(ServerError::Malformed);
    }
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = (*ml_bytes).into();
    let key = SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(ed_bytes).map_err(|_| ServerError::Malformed)?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    };
    let mut nonces = MemoryNonceStore::default();
    verify_pop(
        &key,
        &request.proof,
        &body_json,
        now,
        POP_MAX_AGE_SECS,
        &mut nonces,
    )
    .map_err(|_| ServerError::Malformed)
}

#[cfg(test)]
pub(crate) mod tests {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::pop::{SessionSigningKey, sign_pop};

    use super::*;

    pub(crate) const NOW: i64 = 1_700_000_000;
    pub(crate) const TOKEN: &str = "master-token-for-tests";

    pub(crate) fn config() -> Config {
        Config::new(
            TOKEN,
            HashSet::from(["host-b".to_owned()]),
            HashSet::from(["carol".to_owned()]),
        )
    }

    pub(crate) fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([4; 32])),
        }
    }

    pub(crate) fn request(sudo: bool, ttl_secs: Option<i64>) -> SessionRequest {
        let key = session();
        let verifying = key.verifying_key();
        let body = SessionRequestBody {
            request_id: "req-1".to_owned(),
            machine: "host-b".to_owned(),
            user: "carol".to_owned(),
            sudo,
            ttl_secs,
            purpose: "Check host-b uptime before deciding on a reboot.".to_owned(),
            ed25519_public_key: Base64UrlUnpadded::encode_string(&verifying.ed25519.to_bytes()),
            ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(
                verifying.ml_dsa_65.encode().as_slice(),
            ),
        };
        let body_json = serde_json::to_vec(&body).unwrap();
        let proof = sign_pop(
            &key,
            &body.request_id,
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW,
            &[5; 16],
            &body.purpose,
        )
        .unwrap();
        SessionRequest { body, proof }
    }

    #[test]
    fn creates_pending_request_and_expires_it() {
        let mut store = Store::in_memory().unwrap();
        let stored = store
            .create_request(&config(), TOKEN, &request(false, None), None, NOW)
            .unwrap();
        assert_eq!(stored.ttl_secs, DEFAULT_TTL_SECS);
        assert_eq!(stored.status, RequestStatus::Pending);
        let fetched = store
            .get_request("req-1", NOW + PENDING_EXPIRY_SECS + 1)
            .unwrap()
            .unwrap();
        assert_eq!(fetched.status, RequestStatus::Expired);
    }

    #[test]
    fn rejects_wrong_master_token_and_policy_violations() {
        let mut store = Store::in_memory().unwrap();
        assert_eq!(
            store.create_request(&config(), "wrong", &request(false, None), None, NOW),
            Err(ServerError::Unauthorized)
        );
        assert_eq!(
            store.create_request(&config(), TOKEN, &request(true, Some(3600)), None, NOW),
            Err(ServerError::Ttl)
        );
        let mut bad = request(false, None);
        bad.body.machine = "unknown".to_owned();
        assert_eq!(
            store.create_request(&config(), TOKEN, &bad, Some("192.0.2.1"), NOW + 60),
            Err(ServerError::Policy)
        );
    }

    #[test]
    fn multiple_pending_and_no_denial_cooldown() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, NOW)
            .unwrap();
        let mut second = request(false, None);
        second.body.request_id = "req-2".to_owned();
        // Re-sign for the new identifier.
        let body_json = serde_json::to_vec(&second.body).unwrap();
        second.proof = sign_pop(
            &session(),
            "req-2",
            "POST",
            "/v1/session-requests",
            &body_json,
            NOW + 60,
            &[6; 16],
            &second.body.purpose,
        )
        .unwrap();
        // A second pending request is allowed.
        assert!(
            store
                .create_request(&config(), TOKEN, &second, Some("192.0.2.2"), NOW + 60)
                .is_ok()
        );
        assert!(store.deny_request("req-1", NOW + 120).unwrap());
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let mut store = Store::in_memory().unwrap();
        let mut req = request(false, None);
        req.body.sudo = true;
        assert_eq!(
            store.create_request(&config(), TOKEN, &req, None, NOW),
            Err(ServerError::Malformed)
        );
    }
}

/// HTTP routing for the public session-request API.
pub mod http {
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::extract::{ConnectInfo, Form, Path, State};
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use musecutor_protocol::pop::ProofOfPossession;
    use serde::{Deserialize, Serialize};

    use crate::{Config, PollOutcome, ServerError, SessionRequest, Store};

    /// Shared HTTP state.
    #[derive(Clone)]
    pub struct AppState {
        /// Server configuration.
        pub config: Arc<Config>,
        /// Session-request store.
        pub store: Arc<Mutex<Store>>,
        /// Optional Discord notifier.
        pub notifier: Option<Arc<dyn crate::notify::Notifier>>,
        /// Base URL for approval links.
        pub approval_base: String,
        /// Issuer verifying key for command verification, once
        /// configured.
        pub issuer: Option<Arc<musecutor_protocol::jws::IssuerVerifyingKey>>,
        /// Approval UI sessions, created by the OIDC callback.
        pub ui_sessions: Arc<Mutex<crate::ui::Sessions>>,
        /// Issuer signing key for minting on approval, once configured.
        pub issuer_signing: Option<Arc<musecutor_protocol::jws::IssuerSigningKey>>,
        /// Issuer name stamped into minted tokens.
        pub iss: String,
    }

    /// Poll request body: dual-signed proof against the stored keys.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct PollRequest {
        /// Dual-signed proof of possession.
        pub proof: ProofOfPossession,
    }

    #[derive(Serialize)]
    struct ErrorBody {
        error: &'static str,
    }

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }

    fn bearer(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(header::AUTHORIZATION)?
            .to_str()
            .ok()?
            .strip_prefix("Bearer ")
    }

    fn error_response(err: ServerError) -> Response {
        let (status, error) = match err {
            ServerError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized"),
            ServerError::Malformed => (StatusCode::BAD_REQUEST, "malformed"),
            ServerError::Policy => (StatusCode::FORBIDDEN, "policy"),
            ServerError::Ttl => (StatusCode::BAD_REQUEST, "ttl"),
            ServerError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            ServerError::Duplicate => (StatusCode::CONFLICT, "duplicate"),
            ServerError::Store => (StatusCode::INTERNAL_SERVER_ERROR, "store"),
        };
        (status, Json(ErrorBody { error })).into_response()
    }

    async fn create(
        State(state): State<AppState>,
        ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
        headers: HeaderMap,
        Json(request): Json<SessionRequest>,
    ) -> Response {
        let Some(token) = bearer(&headers) else {
            return error_response(ServerError::Unauthorized);
        };
        let result = state
            .store
            .lock()
            .map_err(|_| ServerError::Store)
            .and_then(|mut store| {
                store.create_request(
                    &state.config,
                    token,
                    &request,
                    Some(&addr.ip().to_string()),
                    now(),
                )
            });
        match result {
            Ok(stored) => {
                if let Some(notifier) = &state.notifier {
                    let notifier = Arc::clone(notifier);
                    let store = Arc::clone(&state.store);
                    let message =
                        crate::notify::session_request_message(&stored, &state.approval_base);
                    let request_id = stored.request_id.clone();
                    tokio::task::spawn_blocking(move || {
                        if let Ok(Some(message_id)) = notifier.send_with_id(&message)
                            && let Ok(mut store) = store.lock()
                        {
                            let _ = store.set_discord_message_id(&request_id, &message_id);
                        }
                    });
                }
                (StatusCode::CREATED, Json(stored)).into_response()
            }
            Err(err) => error_response(err),
        }
    }

    async fn poll(
        State(state): State<AppState>,
        Path(request_id): Path<String>,
        headers: HeaderMap,
        Json(poll): Json<PollRequest>,
    ) -> Response {
        let Some(token) = bearer(&headers) else {
            return error_response(ServerError::Unauthorized);
        };
        let result: Result<PollOutcome, ServerError> = state
            .store
            .lock()
            .map_err(|_| ServerError::Store)
            .and_then(|mut store| {
                store.poll_request(&state.config, token, &request_id, &poll.proof, now())
            });
        match result {
            Ok(stored) => Json(stored).into_response(),
            Err(err) => error_response(err),
        }
    }

    /// Command request body: capability token, proof, and command.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct CommandBody {
        /// Dual-signed capability token.
        pub token: String,
        /// Dual-signed proof of possession.
        pub proof: musecutor_protocol::pop::ProofOfPossession,
        /// Command payload, forwarded to the executor verbatim.
        pub command: serde_json::Value,
    }

    async fn command(State(state): State<AppState>, body: axum::body::Bytes) -> impl IntoResponse {
        let Some(issuer) = &state.issuer else {
            return error_response(ServerError::Store);
        };
        let Ok(parsed) = serde_json::from_slice::<CommandBody>(&body) else {
            return error_response(ServerError::Malformed);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        let Ok(command_json) = serde_json::to_vec(&parsed.command) else {
            return error_response(ServerError::Malformed);
        };
        let result = {
            let mut store = state.store.lock().expect("store mutex poisoned");
            crate::proxy::verify_command(
                &mut store,
                issuer,
                &crate::proxy::CommandRequest {
                    token: &parsed.token,
                    proof: &parsed.proof,
                    method: "POST",
                    path: "/v1/commands",
                    body: &command_json,
                },
                now,
            )
        };
        match result {
            // Executor forwarding lands with the authenticated
            // channel (#15); until then a verified command is
            // acknowledged with its claims and not executed.
            Ok(claims) => (
                StatusCode::ACCEPTED,
                Json(serde_json::json!({
                    "verified": true,
                    "machine": claims.scope.machine,
                    "user": claims.scope.user,
                    "sudo": claims.scope.sudo,
                    "jti": claims.jti,
                })),
            )
                .into_response(),
            Err(err) => error_response(err),
        }
    }

    fn session_from_cookie(state: &AppState, headers: &HeaderMap) -> Option<crate::ui::Session> {
        let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
        let token = cookie
            .split(';')
            .find_map(|part| part.trim().strip_prefix("musecutor_session="))?;
        let sessions = state.ui_sessions.lock().ok()?;
        sessions.get(token, now()).cloned()
    }

    async fn ui_request_page(
        State(state): State<AppState>,
        Path(request_id): Path<String>,
        headers: HeaderMap,
    ) -> Response {
        let Some(session) = session_from_cookie(&state, &headers) else {
            return (StatusCode::UNAUTHORIZED, "login required").into_response();
        };
        let Ok(mut store) = state.store.lock() else {
            return error_response(ServerError::Store);
        };
        match store.get_request(&request_id, now()) {
            Ok(Some(request)) => {
                axum::response::Html(crate::ui::render_pending(&request, &session.csrf_token))
                    .into_response()
            }
            Ok(None) => (StatusCode::NOT_FOUND, "no such request").into_response(),
            Err(err) => error_response(err),
        }
    }

    #[derive(Deserialize)]
    struct ApproveForm {
        csrf: String,
        ttl_secs: i64,
        sudo: Option<String>,
    }

    #[derive(Deserialize)]
    struct DenyForm {
        csrf: String,
    }

    async fn ui_approve(
        State(state): State<AppState>,
        Path(request_id): Path<String>,
        headers: HeaderMap,
        Form(form): Form<ApproveForm>,
    ) -> Response {
        let Some(session) = session_from_cookie(&state, &headers) else {
            return (StatusCode::UNAUTHORIZED, "login required").into_response();
        };
        let Some(issuer) = &state.issuer_signing else {
            return error_response(ServerError::Store);
        };
        let Ok(mut store) = state.store.lock() else {
            return error_response(ServerError::Store);
        };
        let intent = match crate::ui::approve(
            &mut store,
            &session,
            &form.csrf,
            &request_id,
            form.ttl_secs,
            form.sudo.is_some(),
            now(),
        ) {
            Ok(intent) => intent,
            Err(err) => return error_response(err),
        };
        match store.approve_and_mint(
            &intent,
            issuer,
            &state.iss,
            now(),
            state.notifier.as_deref(),
        ) {
            Ok(_) => (StatusCode::OK, "approved").into_response(),
            Err(err) => error_response(err),
        }
    }

    async fn ui_deny(
        State(state): State<AppState>,
        Path(request_id): Path<String>,
        headers: HeaderMap,
        Form(form): Form<DenyForm>,
    ) -> Response {
        let Some(session) = session_from_cookie(&state, &headers) else {
            return (StatusCode::UNAUTHORIZED, "login required").into_response();
        };
        let Ok(mut store) = state.store.lock() else {
            return error_response(ServerError::Store);
        };
        match crate::ui::deny(&mut store, &session, &form.csrf, &request_id, now()) {
            Ok(_) => (StatusCode::OK, "denied").into_response(),
            Err(err) => error_response(err),
        }
    }

    /// Build the public API router. No route can mint a token or assert
    /// approval; approval and command routes land in later issues.
    pub fn router(state: AppState) -> Router {
        Router::new()
            .route("/v1/session-requests", post(create))
            .route("/v1/session-requests/{request_id}/poll", post(poll))
            .route("/v1/commands", post(command))
            .route("/ui/requests/{request_id}", get(ui_request_page))
            .route("/ui/requests/{request_id}/approve", post(ui_approve))
            .route("/ui/requests/{request_id}/deny", post(ui_deny))
            .with_state(state)
    }

    #[cfg(test)]
    pub(crate) mod tests {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        use super::*;
        use crate::tests::{TOKEN, config, request};

        #[tokio::test]
        async fn create_requires_bearer_and_accepts_valid() {
            let state = AppState {
                config: Arc::new(config()),
                store: Arc::new(Mutex::new(Store::in_memory().unwrap())),
                notifier: None,
                approval_base: "https://musecutor.example".to_owned(),
                issuer: None,
                ui_sessions: Arc::new(Mutex::new(crate::ui::Sessions::default())),
                issuer_signing: None,
                iss: "musecutor".to_owned(),
            };
            let app = router(state);
            let body = serde_json::to_string(&request(false, None)).unwrap();

            let response = app
                .clone()
                .oneshot(
                    Request::post("/v1/session-requests")
                        .header("content-type", "application/json")
                        .extension(ConnectInfo(
                            "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                        ))
                        .body(Body::from(body.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

            // The fixture proof is dated at the test epoch, so a valid
            // create is exercised at store level; here a stale proof
            // must be rejected, not stored.
            let response = app
                .oneshot(
                    Request::post("/v1/session-requests")
                        .header("content-type", "application/json")
                        .extension(ConnectInfo(
                            "192.0.2.1:1234".parse::<std::net::SocketAddr>().unwrap(),
                        ))
                        .header("authorization", format!("Bearer {TOKEN}"))
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }
}

/// Approval UI core: principal checks, sessions, CSRF, and actions.
///
/// OIDC transport (#9) produces [`ui::Principal`] values; minting and
/// the registry (#10) consume [`ui::ApprovalIntent`].
pub mod ui {
    use std::collections::{HashMap, HashSet};

    use base64ct::{Base64UrlUnpadded, Encoding};
    use musecutor_protocol::types::HybridPublicKey;

    use crate::{RequestStatus, ServerError, Store, StoredRequest};

    /// Application session lifetime in seconds.
    pub const SESSION_TTL_SECS: i64 = 15 * 60;
    /// Maximum age of second-factor authentication for sudo approval.
    pub const SUDO_FRESH_AUTH_SECS: i64 = 5 * 60;
    /// Group required for approval access.
    pub const ADMIN_GROUP: &str = "admins";

    /// Authenticated principal from the OIDC layer.
    #[derive(Clone, Debug)]
    pub struct Principal {
        /// Subject identifier.
        pub subject: String,
        /// Group memberships.
        pub groups: HashSet<String>,
        /// Authentication time, Unix seconds.
        pub auth_time: i64,
        /// Authentication method references, e.g. `pwd`, `totp`, `webauthn`.
        pub amr: HashSet<String>,
    }

    impl Principal {
        fn is_admin(&self) -> bool {
            self.groups.contains(ADMIN_GROUP)
        }

        fn has_fresh_second_factor(&self, now: i64) -> bool {
            now - self.auth_time <= SUDO_FRESH_AUTH_SECS
                && (self.amr.contains("totp")
                    || self.amr.contains("webauthn")
                    || self.amr.contains("mfa"))
        }
    }

    /// One application session.
    #[derive(Clone, Debug)]
    pub struct Session {
        /// Authenticated principal.
        pub principal: Principal,
        /// CSRF token required on action POSTs.
        pub csrf_token: String,
        /// Expiry time, Unix seconds.
        pub expires_at: i64,
    }

    /// In-memory application sessions.
    #[derive(Default)]
    pub struct Sessions {
        by_token: HashMap<String, Session>,
    }

    fn random_token() -> Result<String, ServerError> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|_| ServerError::Store)?;
        Ok(Base64UrlUnpadded::encode_string(&bytes))
    }

    impl Sessions {
        /// Create a session for an admin principal. Returns the cookie
        /// value and the `Set-Cookie` header value.
        ///
        /// # Errors
        ///
        /// Returns [`ServerError::Unauthorized`] for non-admins.
        pub fn create(
            &mut self,
            principal: Principal,
            now: i64,
        ) -> Result<(String, String), ServerError> {
            if !principal.is_admin() {
                return Err(ServerError::Unauthorized);
            }
            let token = random_token()?;
            let session = Session {
                principal,
                csrf_token: random_token()?,
                expires_at: now + SESSION_TTL_SECS,
            };
            self.by_token.insert(token.clone(), session);
            let cookie = format!(
                "musecutor_session={token}; Secure; HttpOnly; SameSite=Lax; Path=/ui; Max-Age={SESSION_TTL_SECS}"
            );
            Ok((token, cookie))
        }

        /// Look up a live session by cookie value.
        #[must_use]
        pub fn get(&self, token: &str, now: i64) -> Option<&Session> {
            self.by_token
                .get(token)
                .filter(|session| session.expires_at > now && session.principal.is_admin())
        }
    }

    /// Hybrid session-key fingerprint shown to the approver.
    #[must_use]
    pub fn fingerprint(request: &StoredRequest) -> String {
        let ed: [u8; 32] = request
            .ed25519_public_key
            .clone()
            .try_into()
            .unwrap_or([0; 32]);
        let ml: [u8; 1952] = request
            .ml_dsa_65_public_key
            .clone()
            .try_into()
            .unwrap_or([0; 1952]);
        HybridPublicKey {
            ed25519: ed,
            ml_dsa_65: Box::new(ml),
        }
        .thumbprint()
        .to_base64url()
    }

    /// Approval page template, auto-escaped by minijinja.
    const APPROVAL_TEMPLATE: &str = "<!doctype html><title>Approve session</title>\
        <h1>Approve session</h1><dl>\
        <dt>Machine</dt><dd>{{ machine }}</dd>\
        <dt>User</dt><dd>{{ user }}</dd>\
        <dt>Sudo</dt><dd>{{ sudo }}</dd>\
        <dt>TTL seconds</dt><dd>{{ ttl_secs }}</dd>\
        <dt>Purpose</dt><dd>{{ purpose }}</dd>\
        <dt>Session key fingerprint</dt><dd>{{ fingerprint }}</dd>\
        <dt>Requestor IP</dt><dd>{{ requestor_ip }}</dd></dl>\
        <form method=\"post\" action=\"/ui/requests/{{ request_id }}/approve\">\
        <input type=\"hidden\" name=\"csrf\" value=\"{{ csrf_token }}\">\
        <label>TTL seconds <input name=\"ttl_secs\" type=\"number\" value=\"{{ ttl_secs }}\"></label>\
        <label>Sudo <input name=\"sudo\" type=\"checkbox\"{% if sudo %} checked{% endif %}></label>\
        <button type=\"submit\">Approve</button></form>\
        <form method=\"post\" action=\"/ui/requests/{{ request_id }}/deny\">\
        <input type=\"hidden\" name=\"csrf\" value=\"{{ csrf_token }}\">\
        <button type=\"submit\">Deny</button></form>";

    /// Render the pending-request approval page.
    #[must_use]
    pub fn render_pending(request: &StoredRequest, csrf_token: &str) -> String {
        let mut env = minijinja::Environment::new();
        env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
        env.render_str(
            APPROVAL_TEMPLATE,
            minijinja::context!(
                machine => &request.machine,
                user => &request.user,
                sudo => request.sudo,
                ttl_secs => request.ttl_secs,
                purpose => &request.purpose,
                fingerprint => fingerprint(request),
                requestor_ip => request.requestor_ip.as_deref().unwrap_or("unknown"),
                request_id => &request.request_id,
                csrf_token => csrf_token,
            ),
        )
        .unwrap_or_else(|_| "<!doctype html><title>Error</title>rendering failed".to_owned())
    }

    /// A validated approval, possibly narrowed. Minting consumes this.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct ApprovalIntent {
        /// Request being approved.
        pub request_id: String,
        /// Effective TTL after narrowing.
        pub ttl_secs: i64,
        /// Effective sudo flag after narrowing.
        pub sudo: bool,
    }

    fn check_csrf(session: &Session, presented: &str) -> Result<(), ServerError> {
        let mut diff = session.csrf_token.len() ^ presented.len();
        for (a, b) in session.csrf_token.bytes().zip(presented.bytes()) {
            diff |= usize::from(a ^ b);
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(ServerError::Unauthorized)
        }
    }

    /// Validate an approve action: CSRF, pending state, narrowing only,
    /// and fresh second factor when the effective scope has sudo.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for CSRF failure, non-pending request,
    /// widening, or missing fresh second factor.
    pub fn approve(
        store: &mut Store,
        session: &Session,
        csrf: &str,
        request_id: &str,
        ttl_secs: i64,
        sudo: bool,
        now: i64,
    ) -> Result<ApprovalIntent, ServerError> {
        check_csrf(session, csrf)?;
        let request = store
            .get_request(request_id, now)?
            .ok_or(ServerError::Malformed)?;
        if request.status != RequestStatus::Pending {
            return Err(ServerError::Malformed);
        }
        if ttl_secs <= 0 || ttl_secs > request.ttl_secs || (sudo && !request.sudo) {
            return Err(ServerError::Policy);
        }
        if sudo && !session.principal.has_fresh_second_factor(now) {
            return Err(ServerError::Unauthorized);
        }
        Ok(ApprovalIntent {
            request_id: request_id.to_owned(),
            ttl_secs,
            sudo,
        })
    }

    /// Apply a deny action after CSRF validation.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] for CSRF failure or storage failure.
    pub fn deny(
        store: &mut Store,
        session: &Session,
        csrf: &str,
        request_id: &str,
        now: i64,
    ) -> Result<bool, ServerError> {
        check_csrf(session, csrf)?;
        store.deny_request(request_id, now)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::tests::{NOW, TOKEN, config, request};

        fn principal(groups: &[&str], amr: &[&str], auth_time: i64) -> Principal {
            Principal {
                subject: "carol".to_owned(),
                groups: groups.iter().map(|g| (*g).to_owned()).collect(),
                auth_time,
                amr: amr.iter().map(|a| (*a).to_owned()).collect(),
            }
        }

        fn store_with_pending(sudo: bool) -> Store {
            let mut store = Store::in_memory().unwrap();
            store
                .create_request(&config(), TOKEN, &request(sudo, None), None, NOW)
                .unwrap();
            store
        }

        #[test]
        fn sessions_require_admins_and_set_cookie_flags() {
            let mut sessions = Sessions::default();
            assert_eq!(
                sessions.create(principal(&["users"], &["pwd"], NOW), NOW),
                Err(ServerError::Unauthorized)
            );
            let (token, cookie) = sessions
                .create(principal(&["admins"], &["pwd"], NOW), NOW)
                .unwrap();
            assert!(cookie.contains("Secure"));
            assert!(cookie.contains("HttpOnly"));
            assert!(cookie.contains("SameSite=Lax"));
            assert!(sessions.get(&token, NOW).is_some());
            assert!(sessions.get(&token, NOW + SESSION_TTL_SECS + 1).is_none());
        }

        #[test]
        fn approve_narrows_but_never_widens() {
            let mut store = store_with_pending(true);
            let mut sessions = Sessions::default();
            let (token, _) = sessions
                .create(principal(&["admins"], &["pwd", "totp"], NOW), NOW)
                .unwrap();
            let session = sessions.get(&token, NOW).unwrap().clone();
            let intent = approve(
                &mut store,
                &session,
                &session.csrf_token.clone(),
                "req-1",
                900,
                false,
                NOW,
            )
            .unwrap();
            assert_eq!(intent.ttl_secs, 900);
            assert!(!intent.sudo);
            assert_eq!(
                approve(
                    &mut store,
                    &session,
                    &session.csrf_token.clone(),
                    "req-1",
                    7200,
                    true,
                    NOW,
                ),
                Err(ServerError::Policy)
            );
            assert_eq!(
                approve(&mut store, &session, "wrong", "req-1", 900, false, NOW),
                Err(ServerError::Unauthorized)
            );
        }

        #[test]
        fn sudo_approval_requires_fresh_second_factor() {
            let mut store = store_with_pending(true);
            let mut sessions = Sessions::default();
            let (token, _) = sessions
                .create(principal(&["admins"], &["pwd"], NOW), NOW)
                .unwrap();
            let session = sessions.get(&token, NOW).unwrap().clone();
            assert_eq!(
                approve(
                    &mut store,
                    &session,
                    &session.csrf_token.clone(),
                    "req-1",
                    1800,
                    true,
                    NOW,
                ),
                Err(ServerError::Unauthorized)
            );
        }

        #[test]
        fn page_shows_scope_purpose_and_fingerprint() {
            let mut store = store_with_pending(false);
            let pending = store.pending_request(NOW).unwrap().unwrap();
            let page = render_pending(&pending, "csrf-1");
            assert!(page.contains("host-b"));
            assert!(page.contains("Check host-b uptime"));
            assert!(page.contains(&fingerprint(&pending)));
            assert!(page.contains("/ui/requests/req-1/approve"));
            assert!(page.contains("/ui/requests/req-1/deny"));
            assert!(page.contains("csrf-1"));
        }

        #[test]
        fn page_escapes_html_in_request_fields() {
            let mut store = store_with_pending(false);
            let mut pending = store.pending_request(NOW).unwrap().unwrap();
            pending.purpose = "<script>alert(1)</script>".to_owned();
            pending.machine = "\"><img src=x>".to_owned();
            let page = render_pending(&pending, "csrf-1");
            assert!(!page.contains("<script>"));
            assert!(page.contains("&lt;script&gt;"));
            assert!(!page.contains("\"><img"));
        }
    }
}

#[cfg(test)]
mod registry_tests {
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, verify_claims};
    use musecutor_protocol::pop::sign_pop;

    use super::tests::{NOW, TOKEN, config, request, session};
    use super::*;
    use crate::ui::ApprovalIntent;

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    #[test]
    fn approve_mints_polls_and_revokes() {
        let mut store = Store::in_memory().unwrap();
        store
            .create_request(&config(), TOKEN, &request(false, None), None, NOW)
            .unwrap();
        let intent = ApprovalIntent {
            request_id: "req-1".to_owned(),
            ttl_secs: 900,
            sudo: false,
        };
        let (jti, token) = store
            .approve_and_mint(&intent, &issuer(), "musecutor", NOW, None)
            .unwrap();
        let claims = verify_claims(&issuer().verifying_key(), &token).unwrap();
        assert_eq!(claims.jti, jti);
        assert_eq!(claims.exp, NOW + 900);
        assert_eq!(claims.scope.machine, "host-b");

        let record = store.registry_record(&jti).unwrap().unwrap();
        assert_eq!(record.status, "active");
        assert_eq!(record.cnf_thumbprint, claims.cnf.hybrid_thumbprint);

        // Second approval of the same request fails.
        assert!(
            store
                .approve_and_mint(&intent, &issuer(), "musecutor", NOW, None)
                .is_err()
        );

        let proof = sign_pop(
            &session(),
            "req-1",
            "POST",
            "/v1/session-requests/req-1/poll",
            b"req-1",
            NOW,
            &[8; 16],
            "Poll for the approved session token.",
        )
        .unwrap();
        let outcome = store
            .poll_request(&config(), TOKEN, "req-1", &proof, NOW)
            .unwrap();
        assert_eq!(outcome.token.as_deref(), Some(token.as_str()));

        assert!(store.revoke(&jti).unwrap());
        assert_eq!(
            store.registry_record(&jti).unwrap().unwrap().status,
            "revoked"
        );
    }
}

/// Discord notifications for session requests and mints.
///
/// Messages carry no token and no approval capability; approval only
/// ever happens in the authenticated UI.
pub mod notify {
    use crate::{RegistryRecord, StoredRequest};

    /// Notification sink.
    pub trait Notifier: Send + Sync {
        /// Send one plain-text message.
        ///
        /// # Errors
        ///
        /// Returns an error string when delivery fails. Failure never
        /// approves or mints anything.
        fn send(&self, message: &str) -> Result<(), String>;

        /// Send and return the message identifier, if the sink has one.
        ///
        /// # Errors
        ///
        /// Returns an error string when delivery fails.
        fn send_with_id(&self, message: &str) -> Result<Option<String>, String> {
            self.send(message)?;
            Ok(None)
        }

        /// Edit a previously sent message in place.
        ///
        /// # Errors
        ///
        /// Returns an error string when the edit fails. Failure never
        /// blocks approval, denial, or expiry.
        fn edit(&self, _message_id: &str, _message: &str) -> Result<(), String> {
            Err("edit not supported".to_owned())
        }
    }

    /// Discord webhook notifier. The webhook URL is configuration
    /// (`MUSECUTOR_DISCORD_WEBHOOK_URL`), never recorded in the repo.
    pub struct DiscordNotifier {
        /// Webhook URL.
        pub webhook_url: String,
    }

    impl Notifier for DiscordNotifier {
        fn send(&self, message: &str) -> Result<(), String> {
            self.send_with_id(message)?;
            Ok(())
        }

        fn send_with_id(&self, message: &str) -> Result<Option<String>, String> {
            let separator = if self.webhook_url.contains('?') {
                '&'
            } else {
                '?'
            };
            let url = format!("{}{separator}wait=true", self.webhook_url);
            let mut response = ureq::post(&url)
                .send_json(serde_json::json!({ "content": message }))
                .map_err(|err| err.to_string())?;
            let body: serde_json::Value = response
                .body_mut()
                .read_json()
                .map_err(|err| err.to_string())?;
            Ok(body
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned))
        }

        fn edit(&self, message_id: &str, message: &str) -> Result<(), String> {
            let url = format!(
                "{}/messages/{message_id}",
                self.webhook_url.trim_end_matches('/')
            );
            ureq::patch(&url)
                .send_json(serde_json::json!({ "content": message }))
                .map_err(|err| err.to_string())?;
            Ok(())
        }
    }

    /// Session-request ping: machine, user, sudo, purpose, approval
    /// link, and requestor IP. No token, no approval capability.
    #[must_use]
    pub fn session_request_message(request: &StoredRequest, approval_base: &str) -> String {
        format!(
            "musecutor session request: {}@{} sudo={} ttl={}s from {}\nPurpose: {}\nApprove: {}/ui/requests/{}",
            request.user,
            request.machine,
            request.sudo,
            request.ttl_secs,
            request.requestor_ip.as_deref().unwrap_or("unknown"),
            request.purpose,
            approval_base.trim_end_matches('/'),
            request.request_id,
        )
    }

    /// Status edit for the original request message on approval,
    /// denial, or timeout.
    #[must_use]
    pub fn status_message(request: &StoredRequest, outcome: &str) -> String {
        format!(
            "musecutor session request {outcome}: {}@{} sudo={} ttl={}s\nPurpose: {}",
            request.user, request.machine, request.sudo, request.ttl_secs, request.purpose,
        )
    }

    /// Mint ping, fired on every mint so a rogue mint is visible.
    #[must_use]
    pub fn mint_message(record: &RegistryRecord) -> String {
        format!(
            "musecutor session minted: {}@{} sudo={} jti={} expires={}",
            record.user, record.machine, record.sudo, record.jti, record.expires_at,
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::RequestStatus;

        #[test]
        fn request_message_has_scope_and_link_but_no_token() {
            let request = StoredRequest {
                request_id: "req-1".to_owned(),
                machine: "host-b".to_owned(),
                user: "carol".to_owned(),
                sudo: true,
                ttl_secs: 1800,
                purpose: "Restart the stuck service.".to_owned(),
                ed25519_public_key: vec![0; 32],
                ml_dsa_65_public_key: vec![0; 1952],
                status: RequestStatus::Pending,
                created_at: 0,
                expires_at: 300,
                requestor_ip: Some("192.0.2.1".to_owned()),
                discord_message_id: None,
            };
            let message = session_request_message(&request, "https://musecutor.example/");
            assert!(message.contains("carol@host-b"));
            assert!(message.contains("sudo=true"));
            assert!(message.contains("Restart the stuck service."));
            assert!(message.contains("https://musecutor.example/ui/requests/req-1"));
        }
    }
}

/// Nonce store backed by the server SQLite store.
pub(crate) struct StoreNonceStore<'a> {
    /// Server store.
    pub store: &'a mut Store,
}

impl musecutor_protocol::pop::NonceStore for StoreNonceStore<'_> {
    fn check_and_record(&mut self, jti: &str, nonce: &[u8]) -> bool {
        self.store.check_and_record_nonce(jti, nonce)
    }
}

pub(crate) fn session_verifying_key(ed: &[u8], ml: &[u8]) -> Option<SessionVerifyingKey> {
    let ed_bytes: [u8; 32] = ed.try_into().ok()?;
    let ml_bytes: [u8; 1952] = ml.try_into().ok()?;
    let encoded_ml: EncodedVerifyingKey<MlDsa65> = ml_bytes.into();
    Some(SessionVerifyingKey {
        ed25519: EdVerifyingKey::from_bytes(&ed_bytes).ok()?,
        ml_dsa_65: MlVerifyingKey::<MlDsa65>::decode(&encoded_ml),
    })
}

/// Command-proxy verification: the host-a server checks the capability
/// token, the approved-session registry, and proof of possession
/// before anything reaches an executor.
pub mod proxy {
    use musecutor_protocol::jws::{IssuerVerifyingKey, verify_claims};
    use musecutor_protocol::pop::{ProofOfPossession, verify_pop};
    use musecutor_protocol::types::Claims;

    use crate::{POP_MAX_AGE_SECS, ServerError, Store};

    /// One command request as presented to the proxy.
    pub struct CommandRequest<'a> {
        /// Capability token.
        pub token: &'a str,
        /// Dual-signed proof of possession.
        pub proof: &'a ProofOfPossession,
        /// HTTP method.
        pub method: &'a str,
        /// HTTP path.
        pub path: &'a str,
        /// Exact request body.
        pub body: &'a [u8],
    }

    /// Verify one command request end to end at the proxy.
    ///
    /// Checks, in order: both issuer signatures, expiry, active
    /// registry record matching the claims exactly, session-key
    /// binding, and dual-signed proof of possession with mandatory
    /// purpose and replay-checked nonce. The executor repeats the
    /// signature and binding checks independently.
    ///
    /// # Errors
    ///
    /// Returns [`ServerError`] on any failed check.
    pub fn verify_command(
        store: &mut Store,
        issuer: &IssuerVerifyingKey,
        request: &CommandRequest<'_>,
        now: i64,
    ) -> Result<Claims, ServerError> {
        let (token, proof, method, path, body) = (
            request.token,
            request.proof,
            request.method,
            request.path,
            request.body,
        );
        let claims = verify_claims(issuer, token).map_err(|_| ServerError::Unauthorized)?;
        if now >= claims.exp
            || proof.payload.jti != claims.jti
            || proof.payload.method != method
            || proof.payload.path != path
        {
            return Err(ServerError::Unauthorized);
        }
        let record = store
            .registry_record(&claims.jti)?
            .ok_or(ServerError::Unauthorized)?;
        if record.status != "active"
            || record.machine != claims.scope.machine
            || record.user != claims.scope.user
            || record.sudo != claims.scope.sudo
            || record.cnf_thumbprint != claims.cnf.hybrid_thumbprint
            || record.expires_at != claims.exp
        {
            return Err(ServerError::Unauthorized);
        }
        let session_key =
            crate::session_verifying_key(&record.ed25519_public_key, &record.ml_dsa_65_public_key)
                .ok_or(ServerError::Unauthorized)?;
        if session_key.public_key().thumbprint().to_base64url() != claims.cnf.hybrid_thumbprint {
            return Err(ServerError::Unauthorized);
        }
        verify_pop(
            &session_key,
            proof,
            body,
            now,
            POP_MAX_AGE_SECS,
            &mut crate::StoreNonceStore { store },
        )
        .map_err(|_| ServerError::Unauthorized)?;
        Ok(claims)
    }

    #[cfg(test)]
    mod tests {
        use ed25519_dalek::SigningKey as EdSigningKey;
        use ml_dsa::{Seed, SigningKey as MlSigningKey};
        use musecutor_protocol::jws::IssuerSigningKey;
        use musecutor_protocol::pop::sign_pop;

        use super::*;
        use crate::Store;
        use crate::tests::{NOW, TOKEN, config, request, session};
        use crate::ui::ApprovalIntent;

        fn issuer() -> IssuerSigningKey {
            IssuerSigningKey {
                kid: "issuer-1".to_owned(),
                ed25519: EdSigningKey::from_bytes(&[7; 32]),
                ml_dsa_65: MlSigningKey::<musecutor_protocol::ml_dsa::MlDsa65>::from_seed(
                    &Seed::from([9; 32]),
                ),
            }
        }

        #[test]
        fn verified_command_and_replay_rejection() {
            let mut store = Store::in_memory().unwrap();
            store
                .create_request(&config(), TOKEN, &request(false, None), None, NOW)
                .unwrap();
            let intent = ApprovalIntent {
                request_id: "req-1".to_owned(),
                ttl_secs: 900,
                sudo: false,
            };
            let (jti, token) = store
                .approve_and_mint(&intent, &issuer(), "musecutor", NOW, None)
                .unwrap();
            let body = br#"{"argv":["true"]}"#;
            let proof = sign_pop(
                &session(),
                &jti,
                "POST",
                "/v1/commands",
                body,
                NOW,
                &[3; 16],
                "Check the host is alive.",
            )
            .unwrap();
            let claims = verify_command(
                &mut store,
                &issuer().verifying_key(),
                &CommandRequest {
                    token: &token,
                    proof: &proof,
                    method: "POST",
                    path: "/v1/commands",
                    body,
                },
                NOW,
            )
            .unwrap();
            assert_eq!(claims.scope.machine, "host-b");
            // Replay of the same proof fails.
            assert!(
                verify_command(
                    &mut store,
                    &issuer().verifying_key(),
                    &CommandRequest {
                        token: &token,
                        proof: &proof,
                        method: "POST",
                        path: "/v1/commands",
                        body,
                    },
                    NOW,
                )
                .is_err()
            );
            // Revocation blocks further commands.
            store.revoke(&jti).unwrap();
            let proof2 = sign_pop(
                &session(),
                &jti,
                "POST",
                "/v1/commands",
                body,
                NOW,
                &[4; 16],
                "Check the host is alive again.",
            )
            .unwrap();
            assert!(
                verify_command(
                    &mut store,
                    &issuer().verifying_key(),
                    &CommandRequest {
                        token: &token,
                        proof: &proof2,
                        method: "POST",
                        path: "/v1/commands",
                        body,
                    },
                    NOW,
                )
                .is_err()
            );
        }
    }
}

/// OIDC provider OIDC flow core for the approval UI.
///
/// Authorization-code flow with PKCE, `state`, and `nonce`. ID-token
/// signature verification against OIDC provider JWKS and HTTP route wiring
/// remain in issue #9; claims mapping to [`crate::ui::Principal`] is
/// here so it is testable without a live OIDC provider.
pub mod oidc {
    use std::collections::HashSet;
    use std::fmt::Write as _;

    use base64ct::{Base64UrlUnpadded, Encoding};
    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    use crate::ui::Principal;

    /// OIDC client configuration. The client secret is configuration,
    /// never recorded in the repo.
    #[derive(Clone, Debug)]
    pub struct OidcConfig {
        /// Issuer base URL, e.g. `https://oidc.example.com`.
        pub issuer: String,
        /// Client identifier registered in OIDC provider.
        pub client_id: String,
        /// Redirect URI registered in OIDC provider.
        pub redirect_uri: String,
    }

    /// One in-flight authorization request.
    #[derive(Clone, Debug)]
    pub struct AuthRequest {
        /// CSRF state value to compare on callback.
        pub state: String,
        /// Nonce to compare in the ID token.
        pub nonce: String,
        /// PKCE code verifier, sent only to the token endpoint.
        pub code_verifier: String,
        /// Authorization URL to redirect the browser to.
        pub authorize_url: String,
    }

    fn random_token() -> Result<String, String> {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).map_err(|err| err.to_string())?;
        Ok(Base64UrlUnpadded::encode_string(&bytes))
    }

    fn url_encode(value: &str) -> String {
        let mut out = String::new();
        for byte in value.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(char::from(byte));
                }
                _ => {
                    let _ = write!(out, "%{byte:02X}");
                }
            }
        }
        out
    }

    /// Start an authorization-code flow with PKCE S256.
    ///
    /// `fresh_second_factor` adds `prompt=login` and `acr_values`
    /// requesting two-factor authentication, for sudo approval.
    ///
    /// # Errors
    ///
    /// Returns an error string if the OS RNG fails.
    pub fn begin_auth(
        config: &OidcConfig,
        fresh_second_factor: bool,
    ) -> Result<AuthRequest, String> {
        let state = random_token()?;
        let nonce = random_token()?;
        let code_verifier = random_token()?;
        let challenge = Base64UrlUnpadded::encode_string(&Sha256::digest(code_verifier.as_bytes()));
        let mut url = format!(
            "{}/api/oidc/authorization?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            config.issuer.trim_end_matches('/'),
            url_encode(&config.client_id),
            url_encode(&config.redirect_uri),
            url_encode("openid profile groups"),
            url_encode(&state),
            url_encode(&nonce),
            url_encode(&challenge),
        );
        if fresh_second_factor {
            url.push_str("&prompt=login&acr_values=");
            url.push_str(&url_encode("urn:oidc-provider:level:two_factor"));
        }
        Ok(AuthRequest {
            state,
            nonce,
            code_verifier,
            authorize_url: url,
        })
    }

    /// Discover OIDC provider metadata and build the authorization URL
    /// through the `openidconnect` crate: discovery, PKCE, state, and
    /// nonce come from the library. Blocking; call on a blocking
    /// thread. Token exchange and JWKS verification use the same
    /// client in the callback route (#9).
    ///
    /// # Errors
    ///
    /// Returns an error string on discovery or configuration failure.
    pub fn library_authorize_url(
        config: &OidcConfig,
        client_secret: &str,
        fresh_second_factor: bool,
    ) -> Result<AuthRequest, String> {
        use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
        use openidconnect::{
            ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge, RedirectUrl,
            Scope,
        };

        let http_client = openidconnect::ureq::AgentBuilder::new()
            .redirects(0)
            .build();
        let metadata = CoreProviderMetadata::discover(
            &IssuerUrl::new(config.issuer.clone()).map_err(|err| err.to_string())?,
            &http_client,
        )
        .map_err(|err| err.to_string())?;
        let client = CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(config.client_id.clone()),
            Some(ClientSecret::new(client_secret.to_owned())),
        )
        .set_redirect_uri(
            RedirectUrl::new(config.redirect_uri.clone()).map_err(|err| err.to_string())?,
        );
        let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("profile".to_owned()))
            .add_scope(Scope::new("groups".to_owned()))
            .set_pkce_challenge(pkce_challenge);
        if fresh_second_factor {
            request = request
                .add_extra_param("prompt", "login")
                .add_extra_param("acr_values", "urn:oidc-provider:level:two_factor");
        }
        let (url, csrf_token, nonce) = request.url();
        Ok(AuthRequest {
            state: csrf_token.secret().clone(),
            nonce: nonce.secret().clone(),
            code_verifier: pkce_verifier.secret().clone(),
            authorize_url: url.to_string(),
        })
    }

    /// ID-token claims this server consumes.
    #[derive(Clone, Debug, Deserialize)]
    pub struct IdTokenClaims {
        /// Subject.
        pub sub: String,
        /// Audience; must contain the client identifier.
        pub aud: serde_json::Value,
        /// Issuer; must equal the configured issuer.
        pub iss: String,
        /// Expiry, Unix seconds.
        pub exp: i64,
        /// Nonce echoed from the authorization request.
        pub nonce: Option<String>,
        /// Authentication time, Unix seconds.
        pub auth_time: Option<i64>,
        /// Authentication methods references.
        pub amr: Option<Vec<String>>,
        /// Group memberships.
        pub groups: Option<Vec<String>>,
    }

    /// Validate claims and map them to a UI principal.
    ///
    /// Signature verification happens before this is called; this
    /// checks issuer, audience, expiry, and nonce, then maps
    /// subject, groups, `auth_time`, and `amr`.
    ///
    /// # Errors
    ///
    /// Returns an error string naming the failed check.
    pub fn principal_from_claims(
        config: &OidcConfig,
        claims: &IdTokenClaims,
        expected_nonce: &str,
        now: i64,
    ) -> Result<Principal, String> {
        if claims.iss.trim_end_matches('/') != config.issuer.trim_end_matches('/') {
            return Err("issuer mismatch".to_owned());
        }
        let audience_ok = match &claims.aud {
            serde_json::Value::String(aud) => aud == &config.client_id,
            serde_json::Value::Array(auds) => auds
                .iter()
                .any(|aud| aud.as_str() == Some(&config.client_id)),
            _ => false,
        };
        if !audience_ok {
            return Err("audience mismatch".to_owned());
        }
        if now >= claims.exp {
            return Err("id token expired".to_owned());
        }
        if claims.nonce.as_deref() != Some(expected_nonce) {
            return Err("nonce mismatch".to_owned());
        }
        Ok(Principal {
            subject: claims.sub.clone(),
            groups: claims
                .groups
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect::<HashSet<_>>(),
            auth_time: claims.auth_time.unwrap_or(0),
            amr: claims
                .amr
                .clone()
                .unwrap_or_default()
                .into_iter()
                .collect::<HashSet<_>>(),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn config() -> OidcConfig {
            OidcConfig {
                issuer: "https://oidc.example".to_owned(),
                client_id: "musecutor".to_owned(),
                redirect_uri: "https://musecutor.example/ui/callback".to_owned(),
            }
        }

        #[test]
        fn authorize_url_carries_pkce_state_and_nonce() {
            let auth = begin_auth(&config(), true).unwrap();
            assert!(auth.authorize_url.contains("code_challenge_method=S256"));
            assert!(
                auth.authorize_url
                    .contains(&format!("state={}", auth.state))
            );
            assert!(
                auth.authorize_url
                    .contains(&format!("nonce={}", auth.nonce))
            );
            assert!(auth.authorize_url.contains("prompt=login"));
            assert!(!auth.authorize_url.contains(&auth.code_verifier));
        }

        #[test]
        fn claims_map_to_principal_and_reject_bad_nonce() {
            let claims = IdTokenClaims {
                sub: "carol".to_owned(),
                aud: serde_json::json!("musecutor"),
                iss: "https://oidc.example".to_owned(),
                exp: 1_800_000_900,
                nonce: Some("n-1".to_owned()),
                auth_time: Some(1_800_000_000),
                amr: Some(vec!["totp".to_owned()]),
                groups: Some(vec!["admins".to_owned()]),
            };
            let principal =
                principal_from_claims(&config(), &claims, "n-1", 1_800_000_100).unwrap();
            assert_eq!(principal.subject, "carol");
            assert!(principal.groups.contains("admins"));
            assert!(principal_from_claims(&config(), &claims, "other", 1_800_000_100).is_err());
        }
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    #[test]
    fn migrations_apply_and_are_idempotent() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&mut conn).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 2);
        // Reopening an up-to-date database is a no-op.
        migrate(&mut conn).unwrap();
        let tables: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 3);
    }
}
