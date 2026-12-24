//! Executor dial-out loop: reverse-connect to the coordinator.
//!
//! Connects wss, runs Noise XK as initiator pinning the
//! coordinator static key, sends Hello, expects Welcome, then
//! pumps frames. Reconnects with backoff forever.

use futures_util::{SinkExt, StreamExt};
use musecutor_protocol::channel::ChannelFrame;
use musecutor_protocol::noise_channel as noise;
use tokio_tungstenite::tungstenite::Message;

use crate::backoff::Backoff;

/// Dial-out configuration.
#[derive(Clone)]
pub struct DialOutConfig {
    /// Coordinator channel URL, `wss://.../v1/channel`.
    pub url: String,
    /// This machine's name.
    pub machine: String,
    /// Executor Noise static private key.
    pub private_key: [u8; 32],
    /// Pinned coordinator static public keys (primary, backup).
    pub coordinator_keys: Vec<[u8; 32]>,
    /// Local policy for dispatched commands.
    pub policy: std::sync::Arc<crate::Policy>,
    /// Issuer verifying key.
    pub issuer: std::sync::Arc<musecutor_protocol::jws::IssuerVerifyingKey>,
    /// Audit log path.
    pub audit_log: std::sync::Arc<std::path::PathBuf>,
    /// Root-helper Unix socket; required for elevated commands.
    pub helper_socket: Option<std::path::PathBuf>,
}

/// Whether a dispatched request must go to the root helper:
/// exactly when its proof of possession flags elevation. The
/// helper re-verifies everything; the executor does not consume
/// the nonce or audit elevated commands itself.
#[must_use]
pub fn needs_helper(request: &musecutor_protocol::channel::CommandRequest) -> bool {
    request.proof.payload.elevate
}

/// Run the dial-out loop forever.
pub async fn run(config: DialOutConfig) {
    let mut backoff = Backoff::default();
    let (changed_tx, mut changed_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(crate::network_watch::watch(move || {
        let _ = changed_tx.try_send(());
    }));
    // Buffer and nonce store live across connections: unacked
    // results resend on reconnect, and a proof replayed on a new
    // connection is still a replay.
    let mut buffer = crate::result_buffer::ResultBuffer::default();
    let mut nonces = musecutor_protocol::pop::MemoryNonceStore::default();
    loop {
        match connect_once(&config, &mut buffer, &mut nonces).await {
            Ok(()) => backoff.reset(),
            Err(err) => eprintln!("channel connection failed: {err}"),
        }
        // Wait out backoff, unless the network changes first.
        tokio::select! {
            () = tokio::time::sleep(backoff.next_delay()) => {}
            _ = changed_rx.recv() => {
                backoff.reset();
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn connect_once(
    config: &DialOutConfig,
    buffer: &mut crate::result_buffer::ResultBuffer,
    nonces: &mut musecutor_protocol::pop::MemoryNonceStore,
) -> Result<(), String> {
    let (mut socket, _) = tokio_tungstenite::connect_async(&config.url)
        .await
        .map_err(|err| err.to_string())?;
    let coordinator = config
        .coordinator_keys
        .first()
        .ok_or("no coordinator key pinned")?;
    let mut handshake = noise::executor_handshake(&config.private_key, coordinator)
        .map_err(|_| "handshake init failed")?;
    let mut buf = vec![0_u8; 4096];
    for step in 0..3 {
        if step % 2 == 0 {
            let written = handshake
                .write_message(&[], &mut buf)
                .map_err(|_| "handshake write failed")?;
            socket
                .send(Message::Binary(buf[..written].to_vec().into()))
                .await
                .map_err(|err| err.to_string())?;
        } else {
            let Some(Ok(Message::Binary(data))) = socket.next().await else {
                return Err("handshake read failed".to_owned());
            };
            handshake
                .read_message(&data, &mut [])
                .map_err(|_| "handshake read failed")?;
        }
    }
    if !handshake.is_handshake_finished() {
        return Err("handshake incomplete".to_owned());
    }
    let mut transport =
        noise::into_transport(handshake).map_err(|_| "transport conversion failed")?;
    let hello = ChannelFrame::Hello {
        machine: config.machine.clone(),
        user: config.policy.user.clone().unwrap_or_default(),
        elevation_available: config.helper_socket.is_some(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    send_frame(&mut socket, &mut transport, &hello).await?;
    let welcome = recv_frame(&mut socket, &mut transport).await?;
    if !matches!(welcome, ChannelFrame::Welcome { .. }) {
        return Err("expected welcome".to_owned());
    }
    // Resend everything the coordinator never acked.
    let resend: Vec<(String, crate::result_buffer::BufferedResult)> = buffer
        .pending()
        .into_iter()
        .map(|(id, result)| (id.to_owned(), result.clone()))
        .collect();
    for (command_id, result) in resend {
        let (result, bounded) = bounded_result(&command_id, result);
        if bounded {
            // Replace the oversized original so a later reconnect
            // resends the bounded result instead of failing again.
            eprintln!(
                "oversized buffered result for command {command_id} exceeded \
                 channel frame cap; output dropped, bounded result resent"
            );
            buffer.store(&command_id, result.clone());
        }
        send_frame(
            &mut socket,
            &mut transport,
            &ChannelFrame::Result {
                command_id,
                response: result.response,
                audit: result.audit,
            },
        )
        .await?;
    }
    loop {
        let frame = recv_frame(&mut socket, &mut transport).await?;
        match frame {
            ChannelFrame::Ping { sequence } => {
                send_frame(
                    &mut socket,
                    &mut transport,
                    &ChannelFrame::Pong { sequence },
                )
                .await?;
            }
            ChannelFrame::Dispatch {
                command_id,
                request,
            } => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
                let handled = if needs_helper(&request) {
                    match &config.helper_socket {
                        Some(socket) => crate::helper_client::forward_elevated(socket, &request),
                        None => Err(crate::ExecutorError::Policy),
                    }
                } else {
                    crate::handle_command(
                        &config.policy,
                        &config.issuer,
                        &config.audit_log,
                        &request,
                        now,
                        nonces,
                    )
                };
                match handled {
                    Ok((response, audit)) => {
                        // Bound before buffering: the buffer must
                        // never hold a result the channel cannot
                        // carry, or every reconnect resend fails
                        // the same way and tears the channel down.
                        let (result, bounded) = bounded_result(
                            &command_id,
                            crate::result_buffer::BufferedResult { response, audit },
                        );
                        if bounded {
                            eprintln!(
                                "oversized result for command {command_id} exceeded \
                                 channel frame cap; output dropped, bounded result sent"
                            );
                        }
                        buffer.store(&command_id, result.clone());
                        send_frame(
                            &mut socket,
                            &mut transport,
                            &ChannelFrame::Result {
                                command_id,
                                response: result.response,
                                audit: result.audit,
                            },
                        )
                        .await?;
                    }
                    Err(_) => {
                        eprintln!("dispatched command rejected");
                    }
                }
            }
            ChannelFrame::Ack { command_id } => {
                buffer.ack(&command_id);
            }
            _ => {}
        }
    }
}

/// Stderr marker replacing output that does not fit one channel
/// frame. Interim behaviour until #68 decides streaming semantics:
/// the command already ran and was audit-logged, so the waiter
/// still completes with the real exit status and this explicit
/// marker instead of timing out behind a torn-down channel.
const OVERSIZED_RESULT_STDERR: &str = "[musecutor: command output exceeded the 32 KiB \
     channel frame cap and was dropped; streaming output is tracked by issue #68]";

/// Serialized length of the `Result` frame for a buffered result,
/// or `usize::MAX` if it cannot be serialized at all.
fn result_frame_len(command_id: &str, result: &crate::result_buffer::BufferedResult) -> usize {
    serde_json::to_vec(&ChannelFrame::Result {
        command_id: command_id.to_owned(),
        response: result.response.clone(),
        audit: result.audit.clone(),
    })
    .map_or(usize::MAX, |json| json.len())
}

/// Truncate `value` to at most `max_bytes` on a char boundary,
/// appending a marker when anything was cut.
fn truncate_marked(value: &mut String, max_bytes: usize) {
    const MARKER: &str = "...[truncated]";
    if value.len() <= max_bytes {
        return;
    }
    if max_bytes <= MARKER.len() {
        let mut end = max_bytes;
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
        return;
    }
    let mut end = max_bytes - MARKER.len();
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push_str(MARKER);
}

/// Make a result fit one channel frame. Returns the result to
/// buffer and send, plus whether it had to be bounded.
///
/// A result whose serialized frame exceeds
/// [`noise::MAX_FRAME_BYTES`] can never be encrypted, so buffering
/// or sending it as-is tears the channel down and resend-loops on
/// every reconnect. Bounding drops the captured output, keeps the
/// exit status, timeout flag, and audit report (so the coordinator
/// waiter completes and the server-side audit entry is recorded),
/// and puts [`OVERSIZED_RESULT_STDERR`] in stderr. If the audit
/// report alone still overflows the frame, its command and then
/// purpose are truncated with a marker; the executor-local audit
/// log remains the untruncated ground truth.
fn bounded_result(
    command_id: &str,
    mut result: crate::result_buffer::BufferedResult,
) -> (crate::result_buffer::BufferedResult, bool) {
    if result_frame_len(command_id, &result) <= noise::MAX_FRAME_BYTES {
        return (result, false);
    }
    result.response.stdout.clear();
    OVERSIZED_RESULT_STDERR.clone_into(&mut result.response.stderr);
    // Each pass cuts at least the current excess from the longest
    // remaining audit text field, so this terminates with a frame
    // that fits or with both fields empty.
    loop {
        let len = result_frame_len(command_id, &result);
        if len <= noise::MAX_FRAME_BYTES {
            break;
        }
        let excess = len - noise::MAX_FRAME_BYTES;
        let field = if result.audit.command.len() >= result.audit.purpose.len() {
            &mut result.audit.command
        } else {
            &mut result.audit.purpose
        };
        if field.is_empty() {
            break;
        }
        let target = field.len().saturating_sub(excess);
        truncate_marked(field, target);
    }
    (result, true)
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn send_frame(
    socket: &mut Socket,
    transport: &mut noise::TransportState,
    frame: &ChannelFrame,
) -> Result<(), String> {
    let json = serde_json::to_vec(frame).map_err(|err| err.to_string())?;
    let ciphertext = noise::encrypt_frame(transport, &json).map_err(|_| "encrypt failed")?;
    socket
        .send(Message::Binary(ciphertext.into()))
        .await
        .map_err(|err| err.to_string())
}

async fn recv_frame(
    socket: &mut Socket,
    transport: &mut noise::TransportState,
) -> Result<ChannelFrame, String> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Binary(data))) => {
                let plain = noise::decrypt_frame(transport, &data).map_err(|_| "decrypt failed")?;
                return serde_json::from_slice(&plain).map_err(|err| err.to_string());
            }
            Some(Ok(Message::Ping(payload))) => {
                socket
                    .send(Message::Pong(payload))
                    .await
                    .map_err(|err| err.to_string())?;
            }
            Some(Ok(_)) => {}
            _ => return Err("connection closed".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use musecutor_protocol::channel::{AuditReport, CommandResponse};
    use musecutor_protocol::noise_channel::MAX_FRAME_BYTES;

    use super::{OVERSIZED_RESULT_STDERR, bounded_result, needs_helper, result_frame_len};
    use crate::result_buffer::BufferedResult;

    fn buffered(stdout: String, stderr: String, command: String) -> BufferedResult {
        BufferedResult {
            response: CommandResponse {
                jti: "j".to_owned(),
                exit_code: Some(3),
                stdout,
                stderr,
                timed_out: true,
            },
            audit: AuditReport {
                jti: "j".to_owned(),
                machine: "host-a".to_owned(),
                user: "alice".to_owned(),
                sudo: false,
                purpose: "Test.".to_owned(),
                command,
                at: 0,
            },
        }
    }

    #[test]
    fn small_result_is_unchanged() {
        let (result, bounded) = bounded_result(
            "c1",
            buffered("ok".to_owned(), String::new(), "true".to_owned()),
        );
        assert!(!bounded);
        assert_eq!(result.response.stdout, "ok");
        assert!(result_frame_len("c1", &result) <= MAX_FRAME_BYTES);
    }

    #[test]
    fn oversized_output_is_dropped_and_frame_fits() {
        let (result, bounded) = bounded_result(
            "c1",
            buffered(
                "x".repeat(MAX_FRAME_BYTES),
                "y".repeat(MAX_FRAME_BYTES),
                "true".to_owned(),
            ),
        );
        assert!(bounded);
        assert_eq!(result.response.stdout, "");
        assert_eq!(result.response.stderr, OVERSIZED_RESULT_STDERR);
        // Exit status, timeout flag, and audit report survive so
        // the coordinator waiter completes and audit is recorded.
        assert_eq!(result.response.exit_code, Some(3));
        assert!(result.response.timed_out);
        assert_eq!(result.audit.command, "true");
        assert!(result_frame_len("c1", &result) <= MAX_FRAME_BYTES);
    }

    #[test]
    fn json_escaping_inflation_also_bounds() {
        // Raw output under the cap, serialized frame over it:
        // every quote escapes to two bytes in JSON.
        let stdout = "\"".repeat(MAX_FRAME_BYTES / 2);
        let (result, bounded) =
            bounded_result("c1", buffered(stdout, String::new(), "true".into()));
        assert!(bounded);
        assert!(result_frame_len("c1", &result) <= MAX_FRAME_BYTES);
    }

    #[test]
    fn oversized_audit_command_is_truncated_to_fit() {
        let (result, bounded) = bounded_result(
            "c1",
            buffered(
                "x".repeat(MAX_FRAME_BYTES),
                String::new(),
                "c".repeat(MAX_FRAME_BYTES),
            ),
        );
        assert!(bounded);
        assert!(result.audit.command.ends_with("...[truncated]"));
        assert!(result_frame_len("c1", &result) <= MAX_FRAME_BYTES);
    }

    #[test]
    fn elevation_flag_routes_to_helper() {
        let mut request: musecutor_protocol::channel::CommandRequest =
            serde_json::from_value(serde_json::json!({
                "token": "t",
                "session_ed25519_public_key": "AA",
                "session_ml_dsa_65_public_key": "AA",
                "proof": {"payload": {"jti": "j", "method": "POST", "path": "/v1/commands",
                    "body_sha384": "AA", "iat": 0, "nonce": "AA", "purpose": "p"},
                    "ed25519_signature": "AA", "ml_dsa_65_signature": "AA"},
                "command": {"argv": ["true"]}
            }))
            .unwrap();
        assert!(!needs_helper(&request));
        request.proof.payload.elevate = true;
        assert!(needs_helper(&request));
    }
}
