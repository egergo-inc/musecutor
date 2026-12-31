//! Executor file-transfer channel dispatch (#58, #799).
//!
//! The dial-out loop feeds `UploadStart`, `DownloadStart`,
//! `TransferRange`, `TransferOffer`, binary upload pieces
//! (#830), `TransferAbort`, and
//! `TransferComplete` here. Download ranges answer with
//! exact-fill binary pieces (#831) followed by the range
//! acknowledgement. Both directions start with
//! the signed, verified start (audit entry appended before
//! anything opens) and answer `TransferStarted` with the
//! whole-file size and SHA-384 — measured and hashed at
//! download start, echoed from the signed upload body.
//! The client then drives sequential chunks through the
//! coordinator: download ranges are served statelessly as
//! internal pieces, upload chunks are offered first and
//! either accepted at the offered offset or pushed back
//! with the wanted offset before any piece flows. There is
//! no retained resume state: the
//! download start hash runs in a spawned task under the
//! start deadline, never inline in the channel loop, and
//! 60 seconds without chunk activity expires the transfer
//! (upload temp deleted, incomplete outcome audited
//! aborted/timed-out with bytes moved), and completion is
//! the last byte — for an upload, after the whole-file
//! hash verifies and the file atomically lands. A
//! download's state is dropped on the client's explicit
//! completion signal (#811), releasing its concurrency
//! slot at once; without a signal the idle timeout
//! releases it. An upload needs no signal: landing is
//! authoritative here, so the final byte stored, hash
//! verified, and file landed drops the state and
//! releases the slot immediately (#825), and the idle
//! timeout is only the fallback for an upload that
//! never completes.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use musecutor_protocol::binary_transfer::{BinaryTransferPiece, exact_fill_tail_len};
use musecutor_protocol::channel::{ChannelFrame, ChannelMessage};
use musecutor_protocol::jws::IssuerVerifyingKey;
use musecutor_protocol::pop::NonceStore;
use musecutor_protocol::transfer::{
    DownloadRequest, MAX_CLIENT_CHUNK_BYTES, TRANSFER_IDLE_TIMEOUT_SECS,
    TRANSFER_START_TIMEOUT_SECS, TransferAbortReason, TransferAck, TransferStarted, UploadRequest,
    validate_chunk_range,
};

use crate::transfer_policy::{TransferPermit, TransferPolicy};
use crate::transfer_receiver::{UploadError, UploadReceiver};
use crate::transfer_sender::{DownloadError, DownloadSender};
use crate::{Policy, PreparedTransfer};

/// Idle cap for a started transfer, re-exported for the
/// dial-out sweep: no chunk activity for this long expires
/// the transfer and releases its permit (#799).
pub const TRANSFER_IDLE_SECS: i64 = TRANSFER_IDLE_TIMEOUT_SECS;

struct ActiveUpload {
    prepared: PreparedTransfer,
    receiver: UploadReceiver,
    /// Next offset the executor wants (pushback value).
    expected: u64,
    /// Bytes still to arrive in the accepted client chunk.
    offer_remaining: u64,
    last_activity: i64,
    _permit: TransferPermit,
}

struct ActiveDownload {
    prepared: PreparedTransfer,
    sender: DownloadSender,
    /// Highest byte served so far; reaching the size is
    /// completion.
    highest: u64,
    audit_done: bool,
    last_activity: i64,
    _permit: TransferPermit,
}

enum ActiveTransfer {
    Upload(Box<ActiveUpload>),
    Download(Box<ActiveDownload>),
}

impl ActiveTransfer {
    fn last_activity(&self) -> i64 {
        match self {
            Self::Upload(upload) => upload.last_activity,
            Self::Download(download) => download.last_activity,
        }
    }

    fn expires_at(&self) -> i64 {
        match self {
            Self::Upload(upload) => upload.prepared.claims.exp,
            Self::Download(download) => download.prepared.claims.exp,
        }
    }

    fn bytes_moved(&self) -> u64 {
        match self {
            Self::Upload(upload) => upload.expected,
            Self::Download(download) => download.highest,
        }
    }

    fn audit_done(&self) -> bool {
        match self {
            // An upload audits completion as it lands and
            // its state drops in the same step (#825), so
            // a live upload never has a recorded outcome.
            Self::Upload(_) => false,
            Self::Download(download) => download.audit_done,
        }
    }
}

/// Why a transfer is past its deadline at `now`, if it is:
/// the idle timeout is the designed closure (#799); the session
/// expiry is the hard bound regardless of activity.
fn deadline_reason(active: &ActiveTransfer, now: i64) -> Option<TransferAbortReason> {
    if now >= active.expires_at() {
        Some(TransferAbortReason::Policy)
    } else if now.saturating_sub(active.last_activity()) > TRANSFER_IDLE_SECS {
        Some(TransferAbortReason::IdleTimeout)
    } else {
        None
    }
}

/// Outcome of one spawned download-start hash task,
/// delivered to the channel loop for insertion and the
/// `TransferStarted` (or abort) answer. The permit rides
/// along so the concurrency slot is held across the hash.
pub struct DownloadStartOutcome {
    transfer_id: String,
    prepared: PreparedTransfer,
    permit: TransferPermit,
    audit_log: std::path::PathBuf,
    result: Result<DownloadSender, TransferAbortReason>,
}

/// Transfers currently open on this executor instance, by
/// transfer ID. No retained state survives expiry.
/// Download starts whose hash task is still running are
/// tracked by ID so a duplicate start refuses and an
/// abort during hashing is honoured when the task lands;
/// their outcomes arrive on `start_rx`, which the channel
/// loop selects on alongside inbound frames, so hashing
/// never blocks ping, cancel, commands, or other
/// transfers (#799).
pub struct Transfers {
    active: HashMap<String, ActiveTransfer>,
    starting: HashSet<String>,
    cancelled_starts: HashMap<String, TransferAbortReason>,
    start_tx: tokio::sync::mpsc::Sender<DownloadStartOutcome>,
    start_rx: tokio::sync::mpsc::Receiver<DownloadStartOutcome>,
}

impl Default for Transfers {
    fn default() -> Self {
        // Bounded by the executor concurrency cap in
        // practice: every starting transfer holds a permit.
        let (start_tx, start_rx) = tokio::sync::mpsc::channel(64);
        Self {
            active: HashMap::new(),
            starting: HashSet::new(),
            cancelled_starts: HashMap::new(),
            start_tx,
            start_rx,
        }
    }
}

fn ack(transfer_id: &str, next_offset: u64, landed: bool) -> ChannelFrame {
    ChannelFrame::TransferAck {
        ack: TransferAck {
            transfer_id: transfer_id.to_owned(),
            next_offset,
            landed,
        },
    }
}

fn abort(transfer_id: &str, reason: TransferAbortReason) -> ChannelFrame {
    ChannelFrame::TransferAbort {
        transfer_id: transfer_id.to_owned(),
        reason,
    }
}

fn started(transfer_id: &str, size: u64, sha384: String) -> ChannelFrame {
    ChannelFrame::TransferStarted {
        started: TransferStarted {
            transfer_id: transfer_id.to_owned(),
            size,
            sha384,
            next_offset: 0,
        },
    }
}

fn upload_reason(error: UploadError) -> TransferAbortReason {
    match error {
        UploadError::HashMismatch => TransferAbortReason::HashMismatch,
        UploadError::Io => TransferAbortReason::Io,
        UploadError::Exists => TransferAbortReason::DestinationExists,
        UploadError::ParentMissing => TransferAbortReason::ParentMissing,
        UploadError::ModeInvalid => TransferAbortReason::ModeInvalid,
        UploadError::Malformed | UploadError::Incomplete { .. } => TransferAbortReason::Policy,
    }
}

fn download_reason(error: &DownloadError) -> TransferAbortReason {
    match error {
        DownloadError::ChangedDuringRead => TransferAbortReason::ChangedWhileReading,
        DownloadError::Io(err) if err.kind() == std::io::ErrorKind::NotFound => {
            TransferAbortReason::PathNotFound
        }
        DownloadError::Io(_) => TransferAbortReason::Io,
        DownloadError::Symlink | DownloadError::NotRegularFile => {
            TransferAbortReason::NotRegularFile
        }
        DownloadError::TooLarge => TransferAbortReason::SizeCapExceeded,
        DownloadError::RangeInvalid => TransferAbortReason::RangeInvalid,
        DownloadError::ChunkTooLarge => TransferAbortReason::ChunkTooLarge,
    }
}

fn record_outcome(audit_log: &std::path::Path, entry: &crate::AuditTransferOutcome) {
    if crate::append_audit_transfer_outcome(audit_log, entry).is_err() {
        eprintln!("transfer outcome audit append failed; start entry remains the record");
    }
}

impl Transfers {
    /// Transfers currently holding state (a landed
    /// upload and a signalled download have already
    /// dropped theirs).
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Whether any download-start hash is still running;
    /// the channel loop enables its outcome arm only then.
    #[must_use]
    pub fn has_starting(&self) -> bool {
        !self.starting.is_empty()
    }

    /// Await the next download-start hash outcome. Only
    /// called while [`Transfers::has_starting`]; a closed
    /// channel (never in practice: the sender lives here)
    /// pends forever rather than spinning the loop.
    pub async fn next_start_outcome(&mut self) -> DownloadStartOutcome {
        match self.start_rx.recv().await {
            Some(outcome) => outcome,
            None => std::future::pending().await,
        }
    }

    /// Insert one finished download start and answer it:
    /// `TransferStarted` with size and hash, or the abort
    /// the hash, a cancellation during hashing, or a
    /// session that expired during hashing dictates. The
    /// idle clock starts at insertion, so a hash slower
    /// than the idle timeout never inserts stale state.
    pub fn finish_download_start(
        &mut self,
        outcome: DownloadStartOutcome,
        now: i64,
    ) -> ChannelFrame {
        let DownloadStartOutcome {
            transfer_id,
            mut prepared,
            permit,
            audit_log,
            result,
        } = outcome;
        self.starting.remove(&transfer_id);
        if let Some(reason) = self.cancelled_starts.remove(&transfer_id) {
            record_outcome(&audit_log, &prepared.abort_entry(now, reason, 0));
            return abort(&transfer_id, reason);
        }
        let sender = match result {
            Ok(sender) => sender,
            Err(reason) => {
                record_outcome(&audit_log, &prepared.abort_entry(now, reason, 0));
                return abort(&transfer_id, reason);
            }
        };
        if now >= prepared.claims.exp {
            record_outcome(
                &audit_log,
                &prepared.abort_entry(now, TransferAbortReason::Policy, 0),
            );
            return abort(&transfer_id, TransferAbortReason::Policy);
        }
        let size = sender.size();
        let sha384 = sender.sha384().to_owned();
        prepared.admitted.size = Some(size);
        prepared.admitted.sha384 = Some(sha384.clone());
        let mut audit_done = false;
        if size == 0 {
            if let Ok(entry) = prepared.completion_entry(now, size, &sha384) {
                record_outcome(&audit_log, &entry);
            }
            audit_done = true;
        }
        self.active.insert(
            transfer_id.clone(),
            ActiveTransfer::Download(Box::new(ActiveDownload {
                prepared,
                sender,
                highest: 0,
                audit_done,
                last_activity: now,
                _permit: permit,
            })),
        );
        started(&transfer_id, size, sha384)
    }

    /// Expire every transfer past its idle timeout or
    /// session expiry (#799): upload temp deleted, permit
    /// released, and an incomplete transfer audited
    /// aborted/timed-out with the bytes moved. No frame is
    /// sent — expiry is the fallback closure, each side
    /// expires its own state. Called on the channel keepalive tick
    /// and before handling a frame for a stale transfer.
    pub async fn expire(&mut self, audit_log: &std::path::Path, now: i64) {
        let stale: Vec<(String, TransferAbortReason)> = self
            .active
            .iter()
            .filter_map(|(id, active)| {
                deadline_reason(active, now).map(|reason| (id.clone(), reason))
            })
            .collect();
        for (id, reason) in stale {
            self.end(audit_log, &id, reason, now).await;
        }
    }

    /// End one transfer terminally: delete any upload temp,
    /// audit the abort outcome unless completion already
    /// recorded, and drop the state (releasing the permit).
    async fn end(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        reason: TransferAbortReason,
        now: i64,
    ) {
        if let Some(active) = self.active.remove(transfer_id) {
            let bytes = active.bytes_moved();
            let audit_done = active.audit_done();
            match active {
                ActiveTransfer::Upload(upload) => {
                    let _ = upload.receiver.abort().await;
                    if !audit_done {
                        record_outcome(audit_log, &upload.prepared.abort_entry(now, reason, bytes));
                    }
                }
                ActiveTransfer::Download(download) => {
                    if !audit_done {
                        record_outcome(
                            audit_log,
                            &download.prepared.abort_entry(now, reason, bytes),
                        );
                    }
                }
            }
        }
    }

    /// If `transfer_id` is past its deadline, expire it and
    /// return the abort frame answering the frame that
    /// found it stale.
    async fn expire_if_stale(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        now: i64,
    ) -> Option<ChannelFrame> {
        let reason = self
            .active
            .get(transfer_id)
            .and_then(|active| deadline_reason(active, now))?;
        self.end(audit_log, transfer_id, reason, now).await;
        Some(abort(transfer_id, reason))
    }

    /// Admit one verified start against local limits.
    fn admit(
        limits: Option<&TransferPolicy>,
        prepared: &PreparedTransfer,
    ) -> Result<TransferPermit, TransferAbortReason> {
        let Some(limits) = limits else {
            return Err(TransferAbortReason::TransfersNotConfigured);
        };
        limits
            .admit(&prepared.admitted)
            .map_err(|error| match error {
                crate::transfer_policy::TransferPolicyError::TooLarge { .. } => {
                    TransferAbortReason::SizeCapExceeded
                }
                crate::transfer_policy::TransferPolicyError::ConcurrencyLimit { .. } => {
                    TransferAbortReason::ConcurrencyLimit
                }
                _ => TransferAbortReason::Policy,
            })
    }

    /// Handle one `UploadStart` (#550, #799): verify the
    /// token, binding, root refusal, and proof over the
    /// start body, admit against local limits (the 4 GiB
    /// protocol cap is in body validation), append the
    /// audit start entry, open a fresh receiver, and answer
    /// `TransferStarted` echoing size and hash. A transfer
    /// ID already live refuses; there is no resume.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_upload_start(
        &mut self,
        policy: &Policy,
        issuer: &IssuerVerifyingKey,
        audit_log: &std::path::Path,
        limits: Option<&TransferPolicy>,
        request: &UploadRequest,
        nonces: &Arc<std::sync::Mutex<Box<dyn NonceStore + Send>>>,
        now: i64,
    ) -> Option<ChannelFrame> {
        let transfer_id = request.body.transfer_id.clone();
        let prepared = {
            let mut nonces = nonces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::prepare_upload(
                policy,
                issuer,
                &request.token,
                &request.session_ed25519_public_key,
                &request.session_ml_dsa_65_public_key,
                &request.proof,
                &request.body,
                now,
                &mut **nonces,
            )
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(crate::ExecutorError::TransferRefused(reason)) => {
                return Some(abort(&transfer_id, reason));
            }
            Err(_) => return Some(abort(&transfer_id, TransferAbortReason::Policy)),
        };
        if self.active.contains_key(&transfer_id) || self.starting.contains(&transfer_id) {
            return Some(abort(&transfer_id, TransferAbortReason::Policy));
        }
        let permit = match Self::admit(limits, &prepared) {
            Ok(permit) => permit,
            Err(reason) => return Some(abort(&transfer_id, reason)),
        };
        if crate::append_audit(audit_log, &prepared.entry).is_err() {
            return Some(abort(&transfer_id, TransferAbortReason::Io));
        }
        let receiver = match UploadReceiver::open(&prepared.admitted).await {
            Ok(receiver) => receiver,
            Err(error) => {
                let reason = upload_reason(error);
                record_outcome(audit_log, &prepared.abort_entry(now, reason, 0));
                return Some(abort(&transfer_id, reason));
            }
        };
        let size = prepared.admitted.size.unwrap_or(0);
        let sha384 = prepared.admitted.sha384.clone().unwrap_or_default();
        self.active.insert(
            transfer_id.clone(),
            ActiveTransfer::Upload(Box::new(ActiveUpload {
                prepared,
                receiver,
                expected: 0,
                offer_remaining: 0,
                last_activity: now,
                _permit: permit,
            })),
        );
        Some(started(&transfer_id, size, sha384))
    }

    /// Handle one `DownloadStart` (#549, #799): verify,
    /// admit, append the audit start entry, then spawn the
    /// open/measure/hash work as a task under the start
    /// deadline and answer nothing yet — the channel loop
    /// delivers `TransferStarted` (or the abort) when
    /// [`Transfers::finish_download_start`] runs on the
    /// outcome, so hashing up to 4 GiB never blocks ping,
    /// cancel, commands, or other transfers. A refusal
    /// before spawning answers its abort immediately. A
    /// transfer ID already live or starting refuses;
    /// there is no resume identity.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_download_start(
        &mut self,
        policy: &Policy,
        issuer: &IssuerVerifyingKey,
        audit_log: &std::path::Path,
        limits: Option<&TransferPolicy>,
        request: &DownloadRequest,
        nonces: &Arc<std::sync::Mutex<Box<dyn NonceStore + Send>>>,
        now: i64,
    ) -> Option<ChannelFrame> {
        let transfer_id = request.body.transfer_id.clone();
        let prepared = {
            let mut nonces = nonces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            crate::prepare_download(
                policy,
                issuer,
                &request.token,
                &request.session_ed25519_public_key,
                &request.session_ml_dsa_65_public_key,
                &request.proof,
                &request.body,
                now,
                &mut **nonces,
            )
        };
        let prepared = match prepared {
            Ok(prepared) => prepared,
            Err(crate::ExecutorError::TransferRefused(reason)) => {
                return Some(abort(&transfer_id, reason));
            }
            Err(_) => return Some(abort(&transfer_id, TransferAbortReason::Policy)),
        };
        if self.active.contains_key(&transfer_id) || self.starting.contains(&transfer_id) {
            return Some(abort(&transfer_id, TransferAbortReason::Policy));
        }
        let permit = match Self::admit(limits, &prepared) {
            Ok(permit) => permit,
            Err(reason) => return Some(abort(&transfer_id, reason)),
        };
        if crate::append_audit(audit_log, &prepared.entry).is_err() {
            return Some(abort(&transfer_id, TransferAbortReason::Io));
        }
        self.starting.insert(transfer_id.clone());
        let path = std::path::PathBuf::from(&prepared.admitted.path);
        let max_bytes = permit.max_file_bytes();
        let start_tx = self.start_tx.clone();
        let audit_log = audit_log.to_path_buf();
        tokio::spawn(async move {
            // The local cap is checked from metadata inside
            // open_capped, before the hashing read.
            let hashed = tokio::time::timeout(
                std::time::Duration::from_secs(TRANSFER_START_TIMEOUT_SECS as u64),
                DownloadSender::open_capped(&path, max_bytes),
            )
            .await;
            let result = match hashed {
                Ok(Ok(sender)) => Ok(sender),
                Ok(Err(error)) => Err(download_reason(&error)),
                Err(_elapsed) => Err(TransferAbortReason::StartTimeout),
            };
            let _ = start_tx
                .send(DownloadStartOutcome {
                    transfer_id,
                    prepared,
                    permit,
                    audit_log,
                    result,
                })
                .await;
        });
        None
    }

    /// Handle one `TransferRange` (#799, #831): validate
    /// bounds against the started size and chunk cap,
    /// serve the range statelessly as exact-fill binary
    /// pieces (each full piece one 65,519-byte maximum
    /// Noise plaintext, its raw tail
    /// `65,519 - 3 - envelope_len` bytes, the final piece
    /// of a ragged range carrying the remainder), record
    /// the highest byte (completion and its audit at the
    /// last byte), and end with an acknowledgement naming
    /// the offset one past the range. The pieces rank
    /// above `transfer_ack` in the outbound priority
    /// queue, so the acknowledgement never overtakes
    /// them. An invalid range or a changed file aborts
    /// the transfer.
    pub async fn handle_range(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        offset: u64,
        length: u64,
        now: i64,
    ) -> Vec<ChannelMessage> {
        if let Some(frame) = self.expire_if_stale(audit_log, transfer_id, now).await {
            return vec![frame.into()];
        }
        let Some(ActiveTransfer::Download(download)) = self.active.get_mut(transfer_id) else {
            return vec![abort(transfer_id, TransferAbortReason::Policy).into()];
        };
        download.last_activity = now;
        let data = match download.sender.read_range(offset, length).await {
            Ok(data) => data,
            Err(error) => {
                let reason = download_reason(&error);
                self.end(audit_log, transfer_id, reason, now).await;
                return vec![abort(transfer_id, reason).into()];
            }
        };
        let end = offset + length;
        let mut frames: Vec<ChannelMessage> = Vec::new();
        let mut pos = 0_usize;
        while pos < data.len() {
            let remaining = data.len() - pos;
            let piece_offset = offset + u64::try_from(pos).unwrap_or(u64::MAX);
            // The transfer ID came from a verified start
            // and fits the envelope cap; if it ever did
            // not, the remainder rides as one piece and
            // encode refuses it instead of truncating.
            let tail_len =
                exact_fill_tail_len(transfer_id, piece_offset, remaining).unwrap_or(remaining);
            frames.push(ChannelMessage::Binary(BinaryTransferPiece {
                transfer_id: transfer_id.to_owned(),
                offset: piece_offset,
                data: data[pos..pos + tail_len].to_vec(),
            }));
            pos += tail_len;
        }
        if let Some(ActiveTransfer::Download(download)) = self.active.get_mut(transfer_id) {
            download.highest = download.highest.max(end);
            if download.highest >= download.sender.size() && !download.audit_done {
                let size = download.sender.size();
                let sha384 = download.sender.sha384().to_owned();
                if let Ok(entry) = download.prepared.completion_entry(now, size, &sha384) {
                    record_outcome(audit_log, &entry);
                }
                download.audit_done = true;
            }
        }
        frames.push(ack(transfer_id, end, false).into());
        frames
    }

    /// Handle one `TransferOffer` (#799): bounds-validate
    /// the offered chunk, then either accept it (answer
    /// naming the offered offset; pieces follow) or push
    /// back with the wanted offset (no pieces flow, the
    /// client adjusts). Uploads are never empty, so every
    /// offer is non-empty. An offer naming a landed
    /// upload finds no state — landing dropped it
    /// (#825) — and aborts `policy` like any unknown
    /// transfer; the coordinator answers a retried final
    /// chunk from its completed entry instead.
    pub async fn handle_offer(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        offset: u64,
        length: u64,
        now: i64,
    ) -> Option<ChannelFrame> {
        if let Some(frame) = self.expire_if_stale(audit_log, transfer_id, now).await {
            return Some(frame);
        }
        let Some(ActiveTransfer::Upload(upload)) = self.active.get_mut(transfer_id) else {
            return Some(abort(transfer_id, TransferAbortReason::Policy));
        };
        upload.last_activity = now;
        let size = upload.prepared.admitted.size.unwrap_or(0);
        if length > MAX_CLIENT_CHUNK_BYTES {
            self.end(
                audit_log,
                transfer_id,
                TransferAbortReason::ChunkTooLarge,
                now,
            )
            .await;
            return Some(abort(transfer_id, TransferAbortReason::ChunkTooLarge));
        }
        if validate_chunk_range(offset, length, size).is_err() {
            self.end(
                audit_log,
                transfer_id,
                TransferAbortReason::RangeInvalid,
                now,
            )
            .await;
            return Some(abort(transfer_id, TransferAbortReason::RangeInvalid));
        }
        let Some(ActiveTransfer::Upload(upload)) = self.active.get_mut(transfer_id) else {
            return Some(abort(transfer_id, TransferAbortReason::Policy));
        };
        if offset != upload.expected {
            // Pushback: name the wanted offset, accept no
            // pieces for this offer.
            upload.offer_remaining = 0;
            return Some(ack(transfer_id, upload.expected, false));
        }
        upload.offer_remaining = length;
        Some(ack(transfer_id, offset, false))
    }

    /// Handle one binary internal upload piece (#830):
    /// its raw tail feeds the exact-offset receiver.
    /// Malformed
    /// binary framing never reaches here — the channel
    /// message decode refuses it and drops the connection
    /// before anything is dispatched or written.
    pub async fn handle_binary_piece(
        &mut self,
        audit_log: &std::path::Path,
        piece: &BinaryTransferPiece,
        now: i64,
    ) -> Option<ChannelFrame> {
        if let Some(frame) = self
            .expire_if_stale(audit_log, &piece.transfer_id, now)
            .await
        {
            return Some(frame);
        }
        self.handle_piece_bytes(
            audit_log,
            &piece.transfer_id,
            piece.offset,
            &piece.data,
            now,
        )
        .await
    }

    /// Handle one internal upload piece's bytes (#799):
    /// it must continue the accepted chunk at the exact
    /// expected offset and fit the offer's remaining
    /// length. Intermediate pieces answer nothing; the
    /// piece completing the client chunk answers the next
    /// wanted offset, landing and auditing when it was the
    /// final byte and the hash verifies. Anything else is
    /// a protocol violation and aborts the transfer.
    async fn handle_piece_bytes(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        offset: u64,
        data: &[u8],
        now: i64,
    ) -> Option<ChannelFrame> {
        let transfer_id = transfer_id.to_owned();
        let Some(ActiveTransfer::Upload(upload)) = self.active.get_mut(&transfer_id) else {
            return Some(abort(&transfer_id, TransferAbortReason::Policy));
        };
        upload.last_activity = now;
        let piece_len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if upload.offer_remaining == 0
            || offset != upload.expected
            || piece_len > upload.offer_remaining
        {
            self.end(audit_log, &transfer_id, TransferAbortReason::Policy, now)
                .await;
            return Some(abort(&transfer_id, TransferAbortReason::Policy));
        }
        match upload.receiver.write_piece(offset, data).await {
            Ok(_) => {}
            Err(error) => {
                let reason = upload_reason(error);
                self.end(audit_log, &transfer_id, reason, now).await;
                return Some(abort(&transfer_id, reason));
            }
        }
        let Some(ActiveTransfer::Upload(upload)) = self.active.get_mut(&transfer_id) else {
            return Some(abort(&transfer_id, TransferAbortReason::Policy));
        };
        upload.expected += piece_len;
        upload.offer_remaining -= piece_len;
        if upload.offer_remaining > 0 {
            return None;
        }
        let size = upload.prepared.admitted.size.unwrap_or(0);
        if upload.expected >= size {
            return Some(self.finish_upload(audit_log, &transfer_id, now).await);
        }
        Some(ack(&transfer_id, upload.expected, false))
    }

    /// Land a fully received upload (#825): take the
    /// state out first so the concurrency permit drops
    /// with it the moment landing resolves, verify the
    /// whole-file hash and rename atomically through the
    /// receiver, audit completion exactly once, and
    /// answer the landed acknowledgement. Failure audits
    /// the abort, deletes the temp, and answers the
    /// abort. Either way nothing lingers for the idle
    /// timeout: the upload is done on the last byte
    /// stored, not 60 seconds later.
    async fn finish_upload(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        now: i64,
    ) -> ChannelFrame {
        let Some(ActiveTransfer::Upload(mut upload)) = self.active.remove(transfer_id) else {
            return abort(transfer_id, TransferAbortReason::Policy);
        };
        match upload.receiver.finish().await {
            Ok(_) => {
                let size = upload.prepared.admitted.size.unwrap_or(0);
                let sha384 = upload.prepared.admitted.sha384.clone().unwrap_or_default();
                if let Ok(entry) = upload.prepared.completion_entry(now, size, &sha384) {
                    record_outcome(audit_log, &entry);
                }
                ack(transfer_id, size, true)
            }
            Err(error) => {
                let reason = upload_reason(error);
                let bytes = upload.expected;
                let _ = upload.receiver.abort().await;
                record_outcome(audit_log, &upload.prepared.abort_entry(now, reason, bytes));
                abort(transfer_id, reason)
            }
        }
    }

    /// Handle one inbound `TransferComplete` (#811): the
    /// client received the final byte and verified the
    /// whole-file hash, so drop the download state and
    /// release its concurrency permit immediately.
    /// Completion already audited at the last byte, so
    /// nothing records here. Unknown, upload, and
    /// not-yet-complete transfers are ignored — the idle
    /// timeout remains their closure — which makes a
    /// repeated signal harmless.
    pub fn handle_complete(&mut self, transfer_id: &str) {
        let complete = matches!(
            self.active.get(transfer_id),
            Some(ActiveTransfer::Download(download))
                if download.highest >= download.sender.size()
        );
        if complete {
            self.active.remove(transfer_id);
        }
    }

    /// Handle one inbound `TransferAbort` (session
    /// revocation): delete any upload temp and audit the
    /// abort with bytes moved, unless completion already
    /// recorded. Unknown transfers are ignored; no frame
    /// answers an abort. Idle expiry never arrives here —
    /// it needs no frame.
    pub async fn handle_abort(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        reason: TransferAbortReason,
        now: i64,
    ) {
        if self.starting.contains(transfer_id) {
            // Hash still running: remember the abort and
            // honour it when the outcome lands, instead of
            // inserting a transfer nobody wants.
            self.cancelled_starts.insert(transfer_id.to_owned(), reason);
            return;
        }
        self.end(audit_log, transfer_id, reason, now).await;
    }
}

#[cfg(test)]
mod tests {
    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
    use musecutor_protocol::pop::{MemoryNonceStore, SessionSigningKey, sign_pop};
    use musecutor_protocol::transfer::{
        DownloadRequest, DownloadStart, TRANSFER_START_PATH, UploadRequest, UploadStart,
    };
    use musecutor_protocol::types::{Claims, Cnf, Scope};
    use sha2::{Digest, Sha384};

    use super::*;
    use crate::transfer_policy::TransferLimits;

    const NOW: i64 = 1_800_000_000;
    const CONTENTS: &[u8] = b"transfer bytes\n";

    fn issuer() -> IssuerSigningKey {
        IssuerSigningKey {
            kid: "issuer-1".to_owned(),
            ed25519: EdSigningKey::from_bytes(&[7; 32]),
            ml_dsa_65: MlSigningKey::<ml_dsa::MlDsa65>::from_seed(&Seed::from([9; 32])),
        }
    }

    fn session() -> SessionSigningKey {
        SessionSigningKey {
            ed25519: EdSigningKey::from_bytes(&[3; 32]),
            ml_dsa_65: MlSigningKey::<ml_dsa::MlDsa65>::from_seed(&Seed::from([5; 32])),
        }
    }

    fn fixture(
        dir: &std::path::Path,
        contents: &[u8],
        exp: i64,
    ) -> (String, String, String, Policy) {
        let me = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap()
            .name;
        let claims = Claims {
            iss: "musecutor".to_owned(),
            aud: "host-b".to_owned(),
            scope: Scope {
                machine: "host-b".to_owned(),
                user: me.clone(),
                sudo: false,
            },
            iat: NOW,
            exp,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        let public = session().verifying_key().public_key();
        let _ = contents;
        let _ = dir;
        (
            sign_claims(&issuer(), &claims).unwrap(),
            Base64UrlUnpadded::encode_string(&public.ed25519),
            Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
            Policy {
                machine: "host-b".to_owned(),
                user: Some(me),
                sudo_allowed_users: std::collections::HashSet::new(),
                allow_sudo: false,
                require_elevate: false,
            },
        )
    }

    fn upload_request(
        dir: &std::path::Path,
        contents: &[u8],
        nonce: u8,
    ) -> (UploadRequest, Policy) {
        upload_request_exp(dir, contents, nonce, NOW + 900)
    }

    fn upload_request_exp(
        dir: &std::path::Path,
        contents: &[u8],
        nonce: u8,
        exp: i64,
    ) -> (UploadRequest, Policy) {
        let (token, ed, ml, policy) = fixture(dir, contents, exp);
        let body = UploadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            size: u64::try_from(contents.len()).unwrap(),
            sha384: Base64UrlUnpadded::encode_string(&Sha384::digest(contents)),
            mode: None,
            overwrite: false,
        };
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[nonce; 16],
            "Move the report for review.",
        )
        .unwrap();
        (
            UploadRequest {
                token,
                proof,
                body,
                session_ed25519_public_key: ed,
                session_ml_dsa_65_public_key: ml,
            },
            policy,
        )
    }

    fn download_request(dir: &std::path::Path, nonce: u8) -> (DownloadRequest, Policy) {
        let (token, ed, ml, policy) = fixture(dir, CONTENTS, NOW + 900);
        let body = DownloadStart {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
        };
        let proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            TRANSFER_START_PATH,
            &body.canonical_bytes().unwrap(),
            NOW,
            &[nonce; 16],
            "Move the report for review.",
        )
        .unwrap();
        (
            DownloadRequest {
                token,
                proof,
                body,
                session_ed25519_public_key: ed,
                session_ml_dsa_65_public_key: ml,
            },
            policy,
        )
    }

    fn nonce_store() -> Arc<std::sync::Mutex<Box<dyn NonceStore + Send>>> {
        Arc::new(std::sync::Mutex::new(Box::new(MemoryNonceStore::default())))
    }

    fn limits() -> TransferPolicy {
        TransferPolicy::new(TransferLimits {
            max_file_bytes: 1024 * 1024,
            max_concurrent: 2,
        })
        .unwrap()
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("musecutor-dispatch-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ack_of(frame: &ChannelFrame) -> (u64, bool) {
        match frame {
            ChannelFrame::TransferAck { ack } => (ack.next_offset, ack.landed),
            other => panic!("expected transfer ack, got {other:?}"),
        }
    }

    fn ack_of_message(message: &ChannelMessage) -> (u64, bool) {
        match message {
            ChannelMessage::Json(frame) => ack_of(frame),
            other @ ChannelMessage::Binary(_) => {
                panic!("expected transfer ack message, got {other:?}")
            }
        }
    }

    fn abort_reason(frame: &ChannelFrame) -> TransferAbortReason {
        match frame {
            ChannelFrame::TransferAbort { reason, .. } => *reason,
            other => panic!("expected transfer abort, got {other:?}"),
        }
    }

    fn abort_reason_of_message(message: &ChannelMessage) -> TransferAbortReason {
        match message {
            ChannelMessage::Json(frame) => abort_reason(frame),
            other @ ChannelMessage::Binary(_) => {
                panic!("expected transfer abort message, got {other:?}")
            }
        }
    }

    /// Drive one download start through the spawned hash
    /// task, finishing the outcome at `finish_now` (which
    /// may be far past the start, simulating a slow hash).
    async fn start_download(
        transfers: &mut Transfers,
        policy: &Policy,
        audit: &std::path::Path,
        request: &DownloadRequest,
        finish_now: i64,
    ) -> ChannelFrame {
        if let Some(frame) = transfers.handle_download_start(
            policy,
            &issuer().verifying_key(),
            audit,
            Some(&limits()),
            request,
            &nonce_store(),
            NOW,
        ) {
            frame
        } else {
            let outcome = transfers.next_start_outcome().await;
            transfers.finish_download_start(outcome, finish_now)
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn upload_offer_pushback_pieces_land_and_audit() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("upload");
        let audit = dir.join("audit.jsonl");
        let (request, policy) = upload_request(&dir, CONTENTS, 1);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&limits()),
                &request,
                &nonce_store(),
                NOW,
            )
            .await
            .unwrap();
        match frame {
            ChannelFrame::TransferStarted { started } => {
                assert_eq!(started.size, CONTENTS.len() as u64);
                assert_eq!(started.next_offset, 0);
                assert_eq!(
                    started.sha384,
                    Base64UrlUnpadded::encode_string(&Sha384::digest(CONTENTS))
                );
            }
            other => panic!("expected started, got {other:?}"),
        }
        // Offer past the wanted offset: pushback names 0 and
        // no pieces are accepted for that offer.
        let frame = transfers
            .handle_offer(&audit, &id, 5, 5, NOW)
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (0, false));
        // Offer at the wanted offset accepts; pieces append
        // silently until the chunk completes.
        let frame = transfers
            .handle_offer(&audit, &id, 0, 6, NOW)
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (0, false));
        assert!(
            transfers
                .handle_binary_piece(
                    &audit,
                    &BinaryTransferPiece {
                        transfer_id: id.clone(),
                        offset: 0,
                        data: CONTENTS[..3].to_vec(),
                    },
                    NOW,
                )
                .await
                .is_none()
        );
        let frame = transfers
            .handle_binary_piece(
                &audit,
                &BinaryTransferPiece {
                    transfer_id: id.clone(),
                    offset: 3,
                    data: CONTENTS[3..6].to_vec(),
                },
                NOW,
            )
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (6, false));
        // Final chunk lands, hash-verified, audits
        // completion, and drops the state at once (#825).
        let frame = transfers
            .handle_offer(&audit, &id, 6, CONTENTS.len() as u64 - 6, NOW)
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (6, false));
        let frame = transfers
            .handle_binary_piece(
                &audit,
                &BinaryTransferPiece {
                    transfer_id: id.clone(),
                    offset: 6,
                    data: CONTENTS[6..].to_vec(),
                },
                NOW,
            )
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (CONTENTS.len() as u64, true));
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), CONTENTS);
        assert_eq!(transfers.active_count(), 0, "landing releases the slot");
        // A retried offer after landing finds no state.
        let frame = transfers
            .handle_offer(&audit, &id, 6, CONTENTS.len() as u64 - 6, NOW)
            .await
            .unwrap();
        assert_eq!(abort_reason(&frame), TransferAbortReason::Policy);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );
        assert!(logged.contains("Move the report for review."), "{logged}");
        // Expiry after landing finds nothing and records
        // no second outcome.
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS + 1).await;
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(std::fs::read_to_string(&audit).unwrap(), logged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn binary_upload_pieces_exact_offset_pushback_and_landing() {
        use musecutor_protocol::binary_transfer::{BinaryTransferPiece, exact_fill_tail_len};

        if nix::unistd::getuid().is_root() {
            return;
        }
        // Full exact-fill binary pieces and a ragged final piece
        // in one accepted client chunk.
        let contents: Vec<u8> = (0..600_000_u32)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        let dir = temp_dir("binary-upload");
        let audit = dir.join("audit.jsonl");
        let (request, policy) = upload_request(&dir, &contents, 21);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        transfers
            .handle_upload_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&limits()),
                &request,
                &nonce_store(),
                NOW,
            )
            .await
            .unwrap();
        // Pushback first: no pieces accepted for that offer.
        let frame = transfers
            .handle_offer(&audit, &id, 5, 5, NOW)
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (0, false));
        let frame = transfers
            .handle_offer(&audit, &id, 0, contents.len() as u64, NOW)
            .await
            .unwrap();
        assert_eq!(ack_of(&frame), (0, false));
        let mut pieces: Vec<&[u8]> = Vec::new();
        let mut split_pos = 0_usize;
        while split_pos < contents.len() {
            let tail =
                exact_fill_tail_len(&id, split_pos as u64, contents.len() - split_pos).unwrap();
            pieces.push(&contents[split_pos..split_pos + tail]);
            split_pos += tail;
        }
        assert!(pieces.len() > 2);
        assert!(
            pieces[..pieces.len() - 1]
                .iter()
                .all(|piece| piece.len() > 60_000)
        );
        let mut offset = 0_u64;
        for (index, data) in pieces.iter().enumerate() {
            let answer = transfers
                .handle_binary_piece(
                    &audit,
                    &BinaryTransferPiece {
                        transfer_id: id.clone(),
                        offset,
                        data: data.to_vec(),
                    },
                    NOW,
                )
                .await;
            offset += data.len() as u64;
            if index + 1 < pieces.len() {
                assert!(answer.is_none(), "intermediate piece answers nothing");
            } else {
                // Final byte: hash-verified landing, slot
                // released at once (#825).
                assert_eq!(ack_of(&answer.unwrap()), (contents.len() as u64, true));
            }
        }
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), contents);
        assert_eq!(transfers.active_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);

        // Exact-offset and offer-remaining violations abort
        // without landing anything.
        for (tag, piece_offset, piece_len) in [("gap", 3_u64, 3_usize), ("overrun", 0, 7)] {
            let dir = temp_dir(tag);
            let audit = dir.join("audit.jsonl");
            let (request, policy) = upload_request(&dir, CONTENTS, 22);
            let id = request.body.transfer_id.clone();
            let mut transfers = Transfers::default();
            transfers
                .handle_upload_start(
                    &policy,
                    &issuer().verifying_key(),
                    &audit,
                    Some(&limits()),
                    &request,
                    &nonce_store(),
                    NOW,
                )
                .await
                .unwrap();
            transfers
                .handle_offer(&audit, &id, 0, 6, NOW)
                .await
                .unwrap();
            let frame = transfers
                .handle_binary_piece(
                    &audit,
                    &BinaryTransferPiece {
                        transfer_id: id.clone(),
                        offset: piece_offset,
                        data: vec![b'x'; piece_len],
                    },
                    NOW,
                )
                .await
                .unwrap();
            assert_eq!(abort_reason(&frame), TransferAbortReason::Policy, "{tag}");
            assert!(!dir.join("report.txt").exists(), "{tag} lands nothing");
            assert_eq!(transfers.active_count(), 0, "{tag}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn download_started_hash_ranges_bounds_and_audit() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("download");
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let (request, policy) = download_request(&dir, 2);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        let frame = start_download(&mut transfers, &policy, &audit, &request, NOW).await;
        match frame {
            ChannelFrame::TransferStarted { started } => {
                assert_eq!(started.size, CONTENTS.len() as u64);
                assert_eq!(
                    started.sha384,
                    Base64UrlUnpadded::encode_string(&Sha384::digest(CONTENTS))
                );
            }
            other => panic!("expected started, got {other:?}"),
        }
        // Sequential ranges serve exact bytes as binary
        // pieces and end with an ack; the last byte
        // completes and audits.
        let frames = transfers.handle_range(&audit, &id, 0, 6, NOW).await;
        assert_eq!(frames.len(), 2);
        match &frames[0] {
            ChannelMessage::Binary(piece) => {
                assert_eq!(piece.transfer_id, id);
                assert_eq!(piece.offset, 0);
                assert_eq!(piece.data, CONTENTS[..6]);
            }
            other @ ChannelMessage::Json(_) => panic!("expected binary piece, got {other:?}"),
        }
        assert_eq!(ack_of_message(&frames[1]), (6, false));
        let frames = transfers
            .handle_range(&audit, &id, 6, CONTENTS.len() as u64 - 6, NOW)
            .await;
        assert_eq!(
            ack_of_message(frames.last().unwrap()),
            (CONTENTS.len() as u64, false)
        );
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );
        // A retried range after completion still serves.
        let frames = transfers.handle_range(&audit, &id, 0, 6, NOW).await;
        assert_eq!(ack_of_message(frames.last().unwrap()), (6, false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_idle_timeout_audits_idle_timeout_with_bytes() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        // #879: a download that ran, moved bytes, then sat
        // idle past the timeout audits idle_timeout, not
        // expired and not a rejection.
        let dir = temp_dir("download-idle");
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let (request, policy) = download_request(&dir, 31);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        start_download(&mut transfers, &policy, &audit, &request, NOW).await;
        let frames = transfers.handle_range(&audit, &id, 0, 6, NOW).await;
        assert_eq!(ack_of_message(frames.last().unwrap()), (6, false));
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS).await;
        assert_eq!(transfers.active_count(), 1);
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS + 1).await;
        assert_eq!(transfers.active_count(), 0);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        assert!(
            logged.contains("\"abort_reason\":\"idle_timeout\""),
            "{logged}"
        );
        assert!(logged.contains("\"bytes_transferred\":6"), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn download_complete_signal_releases_slot_beyond_cap() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("complete");
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let one_slot = TransferPolicy::new(TransferLimits {
            max_file_bytes: 1024 * 1024,
            max_concurrent: 1,
        })
        .unwrap();
        let (request, policy) = download_request(&dir, 21);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        // Start through the spawned hash with the one-slot
        // policy, then serve the whole file.
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer().verifying_key(),
                    &audit,
                    Some(&one_slot),
                    &request,
                    &nonce_store(),
                    NOW,
                )
                .is_none()
        );
        let outcome = transfers.next_start_outcome().await;
        transfers.finish_download_start(outcome, NOW);
        // Premature signal releases nothing.
        transfers.handle_complete(&id);
        assert_eq!(transfers.active_count(), 1);
        let frames = transfers
            .handle_range(&audit, &id, 0, CONTENTS.len() as u64, NOW)
            .await;
        assert_eq!(
            ack_of_message(frames.last().unwrap()),
            (CONTENTS.len() as u64, false)
        );
        // Completed but unsignalled: the slot is still
        // held, so a second download hits the cap.
        let (mut second, _) = download_request(&dir, 22);
        second.body.transfer_id = Base64UrlUnpadded::encode_string(&[8; 16]);
        second.proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            TRANSFER_START_PATH,
            &second.body.canonical_bytes().unwrap(),
            NOW,
            &[22; 16],
            "Move the report for review.",
        )
        .unwrap();
        let frame = transfers
            .handle_download_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&one_slot),
                &second,
                &nonce_store(),
                NOW,
            )
            .unwrap();
        assert_eq!(abort_reason(&frame), TransferAbortReason::ConcurrencyLimit);
        // The completion signal frees the slot at once;
        // repeating it is harmless, and the second
        // download is now admitted.
        transfers.handle_complete(&id);
        assert_eq!(transfers.active_count(), 0);
        transfers.handle_complete(&id);
        assert_eq!(transfers.active_count(), 0);
        let (mut second, _) = download_request(&dir, 23);
        second.body.transfer_id = Base64UrlUnpadded::encode_string(&[8; 16]);
        second.proof = sign_pop(
            &session(),
            "jti-1",
            "POST",
            TRANSFER_START_PATH,
            &second.body.canonical_bytes().unwrap(),
            NOW,
            &[23; 16],
            "Move the report for review.",
        )
        .unwrap();
        assert!(
            transfers
                .handle_download_start(
                    &policy,
                    &issuer().verifying_key(),
                    &audit,
                    Some(&one_slot),
                    &second,
                    &nonce_store(),
                    NOW,
                )
                .is_none()
        );
        let outcome = transfers.next_start_outcome().await;
        transfers.finish_download_start(outcome, NOW);
        assert_eq!(transfers.active_count(), 1);
        // Completion audited exactly once across signal
        // and expiry.
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(logged.matches("transfer_completion").count(), 1, "{logged}");
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS + 1).await;
        assert_eq!(transfers.active_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_landing_releases_slot_for_successive_uploads_beyond_cap() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("upload-slot");
        let audit = dir.join("audit.jsonl");
        let one_slot = TransferPolicy::new(TransferLimits {
            max_file_bytes: 1024 * 1024,
            max_concurrent: 1,
        })
        .unwrap();
        let mut transfers = Transfers::default();
        // Three uploads back to back against a one-slot
        // cap, with no idle wait between them (#825):
        // each landing frees the slot for the next start,
        // where lingering state would refuse the second
        // start with `concurrency_limit`.
        for index in 0..3_u8 {
            let (mut request, policy) = upload_request(&dir, CONTENTS, 31 + index);
            request.body.transfer_id = Base64UrlUnpadded::encode_string(&[8 + index; 16]);
            request.body.path = dir
                .join(format!("report{index}.txt"))
                .to_str()
                .unwrap()
                .to_owned();
            request.proof = sign_pop(
                &session(),
                "jti-1",
                "POST",
                TRANSFER_START_PATH,
                &request.body.canonical_bytes().unwrap(),
                NOW,
                &[31 + index; 16],
                "Move the report for review.",
            )
            .unwrap();
            let id = request.body.transfer_id.clone();
            let frame = transfers
                .handle_upload_start(
                    &policy,
                    &issuer().verifying_key(),
                    &audit,
                    Some(&one_slot),
                    &request,
                    &nonce_store(),
                    NOW,
                )
                .await
                .unwrap();
            assert!(
                matches!(frame, ChannelFrame::TransferStarted { .. }),
                "upload {index} admitted: {frame:?}"
            );
            let frame = transfers
                .handle_offer(&audit, &id, 0, CONTENTS.len() as u64, NOW)
                .await
                .unwrap();
            assert_eq!(ack_of(&frame), (0, false));
            let frame = transfers
                .handle_binary_piece(
                    &audit,
                    &BinaryTransferPiece {
                        transfer_id: id.clone(),
                        offset: 0,
                        data: CONTENTS.to_vec(),
                    },
                    NOW,
                )
                .await
                .unwrap();
            assert_eq!(ack_of(&frame), (CONTENTS.len() as u64, true));
            assert_eq!(transfers.active_count(), 0);
            assert_eq!(
                std::fs::read(dir.join(format!("report{index}.txt"))).unwrap(),
                CONTENTS
            );
        }
        // Completion audited exactly once per upload,
        // across landing and later expiry.
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(logged.matches("transfer_completion").count(), 3, "{logged}");
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS + 1).await;
        assert_eq!(std::fs::read_to_string(&audit).unwrap(), logged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_range_serves_exact_fill_binary_pieces_then_ack() {
        use musecutor_protocol::binary_transfer::{
            MAX_BINARY_TRANSFER_PLAINTEXT_BYTES, exact_fill_tail_len,
        };

        if nix::unistd::getuid().is_root() {
            return;
        }

        // A range past two full pieces with a ragged tail:
        // full pieces fill the 65,519-byte maximum Noise
        // plaintext exactly (one Noise message, one
        // WebSocket binary message), offsets continue
        // exactly, reassembly is byte-exact, and the ack
        // follows the pieces it terminates.
        let dir = temp_dir("exact-fill");
        let contents: Vec<u8> = (0..200_000_u32)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect();
        std::fs::write(dir.join("report.txt"), &contents).unwrap();
        let audit = dir.join("audit.jsonl");
        let (request, policy) = download_request(&dir, 31);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        start_download(&mut transfers, &policy, &audit, &request, NOW).await;
        let frames = transfers
            .handle_range(&audit, &id, 0, contents.len() as u64, NOW)
            .await;
        assert_eq!(frames.len(), 5, "four pieces plus the ack");
        let mut received = Vec::new();
        for (index, frame) in frames[..4].iter().enumerate() {
            let ChannelMessage::Binary(piece) = frame else {
                panic!("expected binary piece, got {frame:?}");
            };
            assert_eq!(piece.transfer_id, id);
            assert_eq!(piece.offset, received.len() as u64);
            if index < 3 {
                assert_eq!(
                    piece.data.len(),
                    exact_fill_tail_len(&id, piece.offset, usize::MAX).unwrap()
                );
                assert_eq!(
                    piece.encode_plaintext().unwrap().len(),
                    MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
                );
            }
            received.extend_from_slice(&piece.data);
        }
        assert_eq!(received, contents);
        assert_eq!(
            ack_of_message(frames.last().unwrap()),
            (contents.len() as u64, false)
        );
        // The last byte completed and audited exactly once,
        // with the whole-file hash from the start.
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(logged.matches("transfer_completion").count(), 1, "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn range_and_chunk_cap_bounds_abort_cleanly() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("bounds");
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let (request, policy) = download_request(&dir, 3);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        start_download(&mut transfers, &policy, &audit, &request, NOW).await;
        // Over the 4 MiB chunk cap.
        let frames = transfers
            .handle_range(&audit, &id, 0, MAX_CLIENT_CHUNK_BYTES + 1, NOW)
            .await;
        assert_eq!(
            abort_reason_of_message(&frames[0]),
            TransferAbortReason::ChunkTooLarge
        );
        assert_eq!(transfers.active_count(), 0);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(
            logged.contains("\"abort_reason\":\"chunk_too_large\""),
            "{logged}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn idle_expiry_deletes_temp_and_audits_aborted() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("expiry");
        let audit = dir.join("audit.jsonl");
        let (request, policy) = upload_request(&dir, CONTENTS, 4);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        transfers
            .handle_upload_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&limits()),
                &request,
                &nonce_store(),
                NOW,
            )
            .await
            .unwrap();
        transfers
            .handle_offer(&audit, &id, 0, 6, NOW)
            .await
            .unwrap();
        transfers
            .handle_binary_piece(
                &audit,
                &BinaryTransferPiece {
                    transfer_id: id.clone(),
                    offset: 0,
                    data: CONTENTS[..6].to_vec(),
                },
                NOW,
            )
            .await
            .unwrap();
        let temp = dir.join(format!(".musecutor-upload-{id}.part"));
        assert!(temp.exists());
        // At exactly the timeout the transfer still lives;
        // one second past, the injected-clock sweep expires
        // it: temp deleted, aborted/timed-out audit with the
        // bytes moved, slot released.
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS).await;
        assert_eq!(transfers.active_count(), 1);
        transfers.expire(&audit, NOW + TRANSFER_IDLE_SECS + 1).await;
        assert_eq!(transfers.active_count(), 0);
        assert!(!temp.exists());
        assert!(!dir.join("report.txt").exists());
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        assert!(
            logged.contains("\"abort_reason\":\"idle_timeout\""),
            "{logged}"
        );
        assert!(logged.contains("\"bytes_transferred\":6"), "{logged}");
        // A chunk after expiry answers policy (unknown), it
        // does not resurrect retained state.
        let frame = transfers
            .handle_offer(&audit, &id, 6, 5, NOW + 120)
            .await
            .unwrap();
        assert_eq!(abort_reason(&frame), TransferAbortReason::Policy);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn empty_upload_refused_and_empty_download_completes() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("empty");
        let audit = dir.join("audit.jsonl");
        // Upload size must be greater than 0: the signed
        // zero-size start refuses and nothing lands.
        let (request, policy) = upload_request(&dir, b"", 5);
        let mut transfers = Transfers::default();
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&limits()),
                &request,
                &nonce_store(),
                NOW,
            )
            .await
            .unwrap();
        assert_eq!(abort_reason(&frame), TransferAbortReason::Policy);
        assert_eq!(transfers.active_count(), 0);
        assert!(!dir.join("report.txt").exists());
        // An empty download still completes at start.
        std::fs::write(dir.join("report.txt"), b"").unwrap();
        let (request, policy) = download_request(&dir, 8);
        let frame = start_download(&mut transfers, &policy, &audit, &request, NOW).await;
        match frame {
            ChannelFrame::TransferStarted { started } => assert_eq!(started.size, 0),
            other => panic!("expected started, got {other:?}"),
        }
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn slow_hash_finish_inserts_fresh_state() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("slowhash");
        std::fs::write(dir.join("report.txt"), CONTENTS).unwrap();
        let audit = dir.join("audit.jsonl");
        let (request, policy) = download_request(&dir, 9);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        // Hash finishes 120s after the start: past the 60s
        // idle timeout, inside the 180s start deadline.
        // The inserted state must be fresh, not stale.
        let frame = start_download(&mut transfers, &policy, &audit, &request, NOW + 120).await;
        assert!(matches!(frame, ChannelFrame::TransferStarted { .. }));
        transfers
            .expire(&audit, NOW + 120 + TRANSFER_IDLE_SECS)
            .await;
        assert_eq!(transfers.active_count(), 1);
        let frames = transfers.handle_range(&audit, &id, 0, 6, NOW + 180).await;
        assert_eq!(ack_of_message(frames.last().unwrap()), (6, false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn duplicate_start_and_abort() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = temp_dir("dup");
        let audit = dir.join("audit.jsonl");
        let (request, policy) = upload_request(&dir, CONTENTS, 6);
        let id = request.body.transfer_id.clone();
        let mut transfers = Transfers::default();
        transfers
            .handle_upload_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&limits()),
                &request,
                &nonce_store(),
                NOW,
            )
            .await
            .unwrap();
        // A second start under the live ID (fresh proof)
        // refuses and leaves the first transfer untouched.
        let (again, _) = upload_request(&dir, CONTENTS, 7);
        let frame = transfers
            .handle_upload_start(
                &policy,
                &issuer().verifying_key(),
                &audit,
                Some(&limits()),
                &again,
                &nonce_store(),
                NOW,
            )
            .await
            .unwrap();
        assert_eq!(abort_reason(&frame), TransferAbortReason::Policy);
        assert_eq!(transfers.active_count(), 1);
        // Explicit abort (revocation) deletes the temp and
        // audits cancelled.
        transfers
            .handle_abort(&audit, &id, TransferAbortReason::Cancelled, NOW)
            .await;
        assert_eq!(transfers.active_count(), 0);
        assert!(!dir.join(format!(".musecutor-upload-{id}.part")).exists());
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(
            logged.contains("\"abort_reason\":\"cancelled\""),
            "{logged}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
