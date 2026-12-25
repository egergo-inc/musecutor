//! Executor upload-transfer channel dispatch (issues #58/#181).
//!
//! The dial-out loop feeds `TransferStart`, `TransferChunk`,
//! `TransferComplete`, and `TransferAbort` frames here. Uploads
//! are verified and admitted before anything opens, chunks are
//! acknowledged by next expected offset (accepted, duplicate,
//! and gap alike), completion lands the file through the upload
//! receiver, and every terminal outcome appends its audit
//! record. Download starts are refused as policy until the
//! download channel wiring lands; no download file opens here.
//!
//! Active uploads live across channel reconnects in the
//! dial-out loop, so a repeated start for the same verified
//! manifest after a drop answers with the received offset
//! instead of double-admitting or re-auditing the transfer.

use std::collections::HashMap;

use musecutor_protocol::channel::ChannelFrame;
use musecutor_protocol::jws::IssuerVerifyingKey;
use musecutor_protocol::transfer::{
    TransferAbortReason, TransferAck, TransferChunk, TransferDirection, TransferRequest,
    TransferTrailer,
};

use crate::transfer_policy::{TransferPermit, TransferPolicy};
use crate::transfer_receiver::{UploadChunkOutcome, UploadError, UploadReceiver};
use crate::{Policy, PreparedTransfer};

struct ActiveUpload {
    prepared: PreparedTransfer,
    receiver: UploadReceiver,
    // Held for the transfer's life; dropping releases the
    // local-policy slot and frees the transfer ID for resume.
    _permit: TransferPermit,
}

/// Upload transfers currently open on this executor instance,
/// by transfer ID.
#[derive(Default)]
pub struct UploadTransfers {
    active: HashMap<String, ActiveUpload>,
}

fn ack(transfer_id: &str, next_offset: u64) -> ChannelFrame {
    ChannelFrame::TransferAck {
        ack: TransferAck {
            transfer_id: transfer_id.to_owned(),
            next_offset,
        },
    }
}

fn abort(transfer_id: &str, reason: TransferAbortReason) -> ChannelFrame {
    ChannelFrame::TransferAbort {
        transfer_id: transfer_id.to_owned(),
        reason,
    }
}

fn upload_reason(error: UploadError) -> TransferAbortReason {
    match error {
        UploadError::HashMismatch => TransferAbortReason::HashMismatch,
        UploadError::Io => TransferAbortReason::Io,
        UploadError::Malformed | UploadError::Exists | UploadError::Incomplete { .. } => {
            TransferAbortReason::Policy
        }
    }
}

fn record_outcome(audit_log: &std::path::Path, entry: &crate::AuditTransferOutcome) {
    if crate::append_audit_transfer_outcome(audit_log, entry).is_err() {
        eprintln!("transfer outcome audit append failed; start entry remains the record");
    }
}

impl UploadTransfers {
    /// Transfers currently holding an open receiver.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Handle one `TransferStart`: verify, admit against the
    /// explicit local limits, append the audit start entry,
    /// then open the upload receiver and acknowledge the
    /// received offset (non-zero when a retained temp file
    /// resumes). Refusals answer `TransferAbort` naming only
    /// the failure class; a refused start opens nothing and
    /// writes no audit entry. A repeated start for an active
    /// transfer with the identical verified manifest is the
    /// reconnect-resume path and acknowledges the current
    /// offset without a second admission or audit entry.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_start(
        &mut self,
        policy: &Policy,
        issuer: &IssuerVerifyingKey,
        audit_log: &std::path::Path,
        limits: Option<&TransferPolicy>,
        request: &TransferRequest,
        now: i64,
    ) -> ChannelFrame {
        let transfer_id = request.signed_manifest.manifest.transfer_id.clone();
        let Ok(prepared) = crate::prepare_transfer(
            policy,
            issuer,
            &request.token,
            &request.session_ed25519_public_key,
            &request.session_ml_dsa_65_public_key,
            &request.signed_manifest,
            now,
        ) else {
            return abort(&transfer_id, TransferAbortReason::Policy);
        };
        if prepared.manifest.direction != TransferDirection::Upload {
            return abort(&transfer_id, TransferAbortReason::Policy);
        }
        if let Some(active) = self.active.get(&transfer_id) {
            return if active.prepared.manifest == prepared.manifest {
                ack(&transfer_id, active.receiver.received())
            } else {
                abort(&transfer_id, TransferAbortReason::Policy)
            };
        }
        let Some(limits) = limits else {
            return abort(&transfer_id, TransferAbortReason::Policy);
        };
        let Ok(permit) = limits.admit(&prepared.manifest) else {
            return abort(&transfer_id, TransferAbortReason::Policy);
        };
        if crate::append_audit(audit_log, &prepared.entry).is_err() {
            return abort(&transfer_id, TransferAbortReason::Io);
        }
        let receiver = match UploadReceiver::open(&prepared.manifest).await {
            Ok(receiver) => receiver,
            Err(error) => {
                let reason = upload_reason(error);
                record_outcome(audit_log, &prepared.abort_entry(now, reason, 0));
                return abort(&transfer_id, reason);
            }
        };
        let next_offset = receiver.received();
        self.active.insert(
            transfer_id.clone(),
            ActiveUpload {
                prepared,
                receiver,
                _permit: permit,
            },
        );
        ack(&transfer_id, next_offset)
    }

    /// Handle one `TransferChunk`: accepted, duplicate, and
    /// gap chunks all answer with the next expected offset
    /// (#181), so the sender resumes from exactly there. A
    /// malformed or undecodable chunk, or a chunk for an
    /// unknown transfer, aborts; a malformed chunk on an
    /// active transfer deletes its temp file and records the
    /// abort, per the explicit-abort semantics.
    pub async fn handle_chunk(
        &mut self,
        audit_log: &std::path::Path,
        chunk: &TransferChunk,
        now: i64,
    ) -> ChannelFrame {
        let Ok(data) = chunk.data_bytes() else {
            return self
                .terminate(
                    audit_log,
                    &chunk.transfer_id,
                    TransferAbortReason::Policy,
                    now,
                )
                .await;
        };
        let Some(active) = self.active.get_mut(&chunk.transfer_id) else {
            return abort(&chunk.transfer_id, TransferAbortReason::Policy);
        };
        match active.receiver.write_chunk(chunk.offset, &data).await {
            Ok(
                UploadChunkOutcome::Accepted { next_offset }
                | UploadChunkOutcome::Duplicate { next_offset }
                | UploadChunkOutcome::Gap {
                    expected_offset: next_offset,
                },
            ) => ack(&chunk.transfer_id, next_offset),
            Err(error) => {
                let reason = upload_reason(error);
                self.terminate(audit_log, &chunk.transfer_id, reason, now)
                    .await
            }
        }
    }

    /// Handle one `TransferComplete`: the trailer must match
    /// the signed manifest, then the receiver verifies the
    /// whole-file hash and lands the file. An incomplete
    /// upload answers with the received offset and stays open
    /// for resume; terminal failures abort, delete the temp
    /// file, and record the abort. Success records completion
    /// and acknowledges the full size.
    pub async fn handle_complete(
        &mut self,
        audit_log: &std::path::Path,
        trailer: &TransferTrailer,
        now: i64,
    ) -> ChannelFrame {
        let Some(active) = self.active.get_mut(&trailer.transfer_id) else {
            return abort(&trailer.transfer_id, TransferAbortReason::Policy);
        };
        let manifest = &active.prepared.manifest;
        if Some(trailer.size) != manifest.size || Some(&trailer.sha384) != manifest.sha384.as_ref()
        {
            return self
                .terminate(
                    audit_log,
                    &trailer.transfer_id,
                    TransferAbortReason::Policy,
                    now,
                )
                .await;
        }
        match active.receiver.finish().await {
            Ok(_) => {
                let Some(active) = self.active.remove(&trailer.transfer_id) else {
                    return abort(&trailer.transfer_id, TransferAbortReason::Io);
                };
                if let Ok(entry) = active.prepared.completion_entry(now, trailer) {
                    record_outcome(audit_log, &entry);
                }
                ack(&trailer.transfer_id, trailer.size)
            }
            Err(UploadError::Incomplete { received, .. }) => ack(&trailer.transfer_id, received),
            Err(error) => {
                let reason = upload_reason(error);
                self.terminate(audit_log, &trailer.transfer_id, reason, now)
                    .await
            }
        }
    }

    /// Handle one inbound `TransferAbort`: delete the temp
    /// file, record the abort with bytes received, and free
    /// the slot. Unknown transfers are ignored; no frame
    /// answers an abort.
    pub async fn handle_abort(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        reason: TransferAbortReason,
        now: i64,
    ) {
        if self.active.contains_key(transfer_id) {
            let _ = self.terminate(audit_log, transfer_id, reason, now).await;
        }
    }

    /// Remove one active transfer terminally: delete its temp
    /// file, append the abort audit record, and answer the
    /// abort frame. The permit drops with the entry.
    async fn terminate(
        &mut self,
        audit_log: &std::path::Path,
        transfer_id: &str,
        reason: TransferAbortReason,
        now: i64,
    ) -> ChannelFrame {
        if let Some(active) = self.active.remove(transfer_id) {
            let received = active.receiver.received();
            let _ = active.receiver.abort().await;
            record_outcome(
                audit_log,
                &active.prepared.abort_entry(now, reason, received),
            );
        }
        abort(transfer_id, reason)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use base64ct::{Base64UrlUnpadded, Encoding};
    use ed25519_dalek::SigningKey as EdSigningKey;
    use ml_dsa::{Seed, SigningKey as MlSigningKey};
    use musecutor_protocol::jws::{IssuerSigningKey, sign_claims};
    use musecutor_protocol::pop::SessionSigningKey;
    use musecutor_protocol::transfer::{
        TransferDirection, TransferManifest, sign_transfer_manifest,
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

    fn make_request(
        dir: &std::path::Path,
        direction: TransferDirection,
    ) -> (TransferRequest, Policy) {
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
            exp: NOW + 900,
            jti: "jti-1".to_owned(),
            cnf: Cnf::from(session().verifying_key().public_key().thumbprint()),
        };
        let upload = direction == TransferDirection::Upload;
        let manifest = TransferManifest {
            transfer_id: Base64UrlUnpadded::encode_string(&[7; 16]),
            direction,
            machine: "host-b".to_owned(),
            user: me.clone(),
            path: dir.join("report.txt").to_str().unwrap().to_owned(),
            size: upload.then(|| u64::try_from(CONTENTS.len()).unwrap()),
            sha384: upload.then(|| Base64UrlUnpadded::encode_string(&Sha384::digest(CONTENTS))),
            mode: None,
            overwrite: false,
            purpose: "Move the report for review.".to_owned(),
        };
        let public = session().verifying_key().public_key();
        (
            TransferRequest {
                token: sign_claims(&issuer(), &claims).unwrap(),
                signed_manifest: sign_transfer_manifest(&session(), &manifest).unwrap(),
                session_ed25519_public_key: Base64UrlUnpadded::encode_string(&public.ed25519),
                session_ml_dsa_65_public_key: Base64UrlUnpadded::encode_string(&*public.ml_dsa_65),
            },
            Policy {
                machine: "host-b".to_owned(),
                user: Some(me),
                sudo_allowed_users: HashSet::new(),
                allow_sudo: false,
                require_elevate: false,
            },
        )
    }

    fn limits() -> TransferPolicy {
        TransferPolicy::new(TransferLimits {
            max_file_bytes: 1024,
            max_concurrent: 2,
        })
        .unwrap()
    }

    fn ack_offset(frame: &ChannelFrame) -> u64 {
        match frame {
            ChannelFrame::TransferAck { ack } => ack.next_offset,
            other => panic!("expected transfer ack, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn upload_dispatch_acks_lands_and_audits() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_request(&dir, TransferDirection::Upload);
        let id = request.signed_manifest.manifest.transfer_id.clone();
        let limits = limits();
        let mut transfers = UploadTransfers::default();

        // No configured limits: refused before audit or open.
        let frame = transfers
            .handle_start(&policy, &issuer, &audit, None, &request, NOW)
            .await;
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        assert!(!audit.exists());

        // Start acknowledges the resume offset; a gap and a
        // duplicate both answer the expected offset (#181).
        let frame = transfers
            .handle_start(&policy, &issuer, &audit, Some(&limits), &request, NOW)
            .await;
        assert_eq!(ack_offset(&frame), 0);
        let gap = TransferChunk::new(id.clone(), 5, &CONTENTS[5..]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &gap, NOW).await),
            0
        );
        let first = TransferChunk::new(id.clone(), 0, &CONTENTS[..5]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &first, NOW).await),
            5
        );
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &first, NOW).await),
            5
        );
        // Repeated start (reconnect resume) acks received and
        // writes no second audit entry.
        let frame = transfers
            .handle_start(&policy, &issuer, &audit, Some(&limits), &request, NOW)
            .await;
        assert_eq!(ack_offset(&frame), 5);
        assert_eq!(std::fs::read_to_string(&audit).unwrap().lines().count(), 1);

        // Incomplete completion stays open at the received
        // offset; the rest lands and completes with audit.
        let trailer = TransferTrailer {
            transfer_id: id.clone(),
            size: u64::try_from(CONTENTS.len()).unwrap(),
            sha384: request.signed_manifest.manifest.sha384.clone().unwrap(),
        };
        assert_eq!(
            ack_offset(&transfers.handle_complete(&audit, &trailer, NOW).await),
            5
        );
        let rest = TransferChunk::new(id.clone(), 5, &CONTENTS[5..]);
        assert_eq!(
            ack_offset(&transfers.handle_chunk(&audit, &rest, NOW).await),
            15
        );
        assert_eq!(
            ack_offset(&transfers.handle_complete(&audit, &trailer, NOW).await),
            15
        );
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        assert_eq!(std::fs::read(dir.join("report.txt")).unwrap(), CONTENTS);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert_eq!(logged.lines().count(), 2, "{logged}");
        assert!(
            logged.contains("\"event\":\"transfer_completion\""),
            "{logged}"
        );

        // Download starts are policy-refused in this slice and
        // open nothing; unknown chunks abort.
        let (download, policy) = make_request(&dir, TransferDirection::Download);
        let frame = transfers
            .handle_start(&policy, &issuer, &audit, Some(&limits), &download, NOW)
            .await;
        assert!(matches!(
            frame,
            ChannelFrame::TransferAbort {
                reason: TransferAbortReason::Policy,
                ..
            }
        ));
        let unknown = TransferChunk::new(id, 0, b"x");
        assert!(matches!(
            transfers.handle_chunk(&audit, &unknown, NOW).await,
            ChannelFrame::TransferAbort { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_dispatch_abort_deletes_temp_and_audits() {
        if nix::unistd::getuid().is_root() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "musecutor-transfer-dispatch-abort-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let audit = dir.join("audit.jsonl");
        let issuer = issuer().verifying_key();
        let (request, policy) = make_request(&dir, TransferDirection::Upload);
        let id = request.signed_manifest.manifest.transfer_id.clone();
        let limits = limits();
        let mut transfers = UploadTransfers::default();
        transfers
            .handle_start(&policy, &issuer, &audit, Some(&limits), &request, NOW)
            .await;
        let chunk = TransferChunk::new(id.clone(), 0, &CONTENTS[..5]);
        transfers.handle_chunk(&audit, &chunk, NOW).await;
        transfers
            .handle_abort(&audit, &id, TransferAbortReason::Cancelled, NOW)
            .await;
        assert_eq!(transfers.active_count(), 0);
        assert_eq!(limits.active_count(), 0);
        assert!(!dir.join("report.txt").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let logged = std::fs::read_to_string(&audit).unwrap();
        assert!(logged.contains("\"event\":\"transfer_abort\""), "{logged}");
        assert!(logged.contains("\"bytes_transferred\":5"), "{logged}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
