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
}

/// Run the dial-out loop forever.
pub async fn run(config: DialOutConfig) {
    let mut backoff = Backoff::default();
    let mut buffer = crate::result_buffer::ResultBuffer::default();
    loop {
        match connect_once(&config, &mut buffer).await {
            Ok(()) => backoff.reset(),
            Err(err) => eprintln!("channel connection failed: {err}"),
        }
        tokio::time::sleep(backoff.next_delay()).await;
    }
}

#[allow(clippy::too_many_lines)]
async fn connect_once(
    config: &DialOutConfig,
    buffer: &mut crate::result_buffer::ResultBuffer,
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
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    send_frame(&mut socket, &mut transport, &hello).await?;
    let welcome = recv_frame(&mut socket, &mut transport).await?;
    if !matches!(welcome, ChannelFrame::Welcome { .. }) {
        return Err("expected welcome".to_owned());
    }
    let mut nonces = musecutor_protocol::pop::MemoryNonceStore::default();
    // Resume: resend unacknowledged results from before reconnect.
    for (command_id, result) in buffer.pending() {
        send_frame(
            &mut socket,
            &mut transport,
            &ChannelFrame::Result {
                command_id: command_id.to_owned(),
                response: result.response.clone(),
                audit: result.audit.clone(),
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
                match crate::handle_command(
                    &config.policy,
                    &config.issuer,
                    &config.audit_log,
                    &request,
                    now,
                    &mut nonces,
                ) {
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
