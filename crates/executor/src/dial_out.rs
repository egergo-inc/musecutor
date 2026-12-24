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

/// Run the dial-out loop forever. `nonces` is the executor's
/// persistent nonce store, opened by the caller so a store that
/// cannot be opened fails startup instead of the loop.
pub async fn run(config: DialOutConfig, mut nonces: crate::nonce_store::FileNonceStore) {
    let mut backoff = Backoff::default();
    let (changed_tx, mut changed_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(crate::network_watch::watch(move || {
        let _ = changed_tx.try_send(());
    }));
    // Buffer and nonce store live across connections: unacked
    // results resend on reconnect, and a proof replayed on a new
    // connection is still a replay. The nonce store is also
    // file-backed, so replay stays rejected across restarts.
    let mut buffer = crate::result_buffer::ResultBuffer::default();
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
    nonces: &mut crate::nonce_store::FileNonceStore,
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
                        buffer.store(
                            &command_id,
                            crate::result_buffer::BufferedResult {
                                response: response.clone(),
                                audit: audit.clone(),
                            },
                        );
                        send_frame(
                            &mut socket,
                            &mut transport,
                            &ChannelFrame::Result {
                                command_id,
                                response,
                                audit,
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
    use super::needs_helper;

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
