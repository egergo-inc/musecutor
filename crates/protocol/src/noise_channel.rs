//! Noise XK channel handshake core (issues #15, #100).
//!
//! Executors dial out; the executor is the Noise initiator and the
//! coordinator the responder. Raw X25519 static keys are pinned:
//! the executor pins the coordinator key (plus a backup pin), the
//! coordinator allowlists machine to executor static key, learned
//! encrypted in the XK handshake. The channel is identity only,
//! never authorization; commands still carry JWT plus proof of
//! possession, re-verified by the executor.

use curve25519_dalek::montgomery::MontgomeryPoint;
use snow::{Builder, HandshakeState};

pub use snow::TransportState;

/// Noise protocol name: XK with Curve25519, `ChaChaPoly`, `BLAKE2s`.
pub const NOISE_PARAMS: &str = "Noise_XK_25519_ChaChaPoly_BLAKE2s";

/// Deadline for the whole pre-registration channel phase at
/// both ends (#365): on the coordinator, the XK exchange, the
/// encrypted Hello, the allowlist check, and the Welcome send;
/// on the executor, the WebSocket connect, the XK exchange,
/// Hello, and Welcome. A peer that stalls inside the phase is
/// dropped (coordinator) or fails the attempt into backoff
/// (executor) instead of holding the connection indefinitely.
/// The registered pump phase has no such deadline; the 30-second
/// keepalive ping governs it.
pub const HANDSHAKE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

/// Why a channel handshake or message failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChannelError {
    /// Key material is malformed.
    Key,
    /// Handshake failed or peer key is not pinned.
    Handshake,
    /// Transport encryption or decryption failed.
    Transport,
}

/// Whether `key` is a low-order X25519 public key (#544).
///
/// A low-order point multiplied by any clamped scalar is the
/// identity, so the Diffie-Hellman result against it is the
/// all-zero value anyone can compute: pinning one (the all-zero
/// placeholder is the realistic case) collapses XK static-key
/// authentication for that identity, because no private key is
/// needed to complete the handshake. The check is the RFC 7748
/// contributory check run through the same `MontgomeryPoint`
/// code `snow` performs the handshake DH with, so non-canonical
/// encodings are judged exactly as the handshake would use them.
#[must_use]
pub fn is_low_order_x25519(key: &[u8; 32]) -> bool {
    // Any clamped scalar works: clamping makes it a multiple of
    // the cofactor, which annihilates exactly the low-order
    // points. The scalar is a fixed public constant, not key
    // material.
    MontgomeryPoint(*key).mul_clamped([0x42; 32]).to_bytes() == [0_u8; 32]
}

/// Validate a channel static private key at load time (#544):
/// an all-zero key is a known key (for example a keygen crash
/// before the file reached disk), and a key whose public half
/// is low-order authenticates nobody.
///
/// # Errors
///
/// Returns [`ChannelError::Key`] for an all-zero private key or
/// a low-order derived public key.
pub fn validate_channel_private_key(private: &[u8; 32]) -> Result<(), ChannelError> {
    if *private == [0_u8; 32]
        || is_low_order_x25519(&MontgomeryPoint::mul_base_clamped(*private).to_bytes())
    {
        return Err(ChannelError::Key);
    }
    Ok(())
}

/// Generate an X25519 static keypair. Returns (private, public),
/// 32 bytes each. Store the private key like a credential.
///
/// # Errors
///
/// Returns [`ChannelError::Key`] if key generation fails or the
/// generated keypair does not pass load-time validation.
pub fn generate_static_keypair() -> Result<([u8; 32], [u8; 32]), ChannelError> {
    let builder = Builder::new(NOISE_PARAMS.parse().map_err(|_| ChannelError::Key)?);
    let keypair = builder.generate_keypair().map_err(|_| ChannelError::Key)?;
    let private: [u8; 32] = keypair.private.try_into().map_err(|_| ChannelError::Key)?;
    let public: [u8; 32] = keypair.public.try_into().map_err(|_| ChannelError::Key)?;
    validate_channel_private_key(&private)?;
    if is_low_order_x25519(&public) {
        return Err(ChannelError::Key);
    }
    Ok((private, public))
}

/// Executor side: begin XK as initiator, pinning one
/// coordinator static key. Backup-pin failover is the
/// caller's job: a fresh handshake per pin, in order.
///
/// # Errors
///
/// Returns [`ChannelError::Handshake`] on setup failure.
pub fn executor_handshake(
    executor_private: &[u8; 32],
    coordinator_pin: &[u8; 32],
) -> Result<HandshakeState, ChannelError> {
    validate_channel_private_key(executor_private)?;
    if is_low_order_x25519(coordinator_pin) {
        return Err(ChannelError::Key);
    }
    Builder::new(NOISE_PARAMS.parse().map_err(|_| ChannelError::Key)?)
        .local_private_key(executor_private)
        .map_err(|_| ChannelError::Key)?
        .remote_public_key(coordinator_pin)
        .map_err(|_| ChannelError::Key)?
        .build_initiator()
        .map_err(|_| ChannelError::Handshake)
}

/// Coordinator side: begin XK as responder. The executor static
/// key arrives encrypted in the handshake; check it against the
/// allowlist with [`remote_static`] after the handshake completes.
///
/// # Errors
///
/// Returns [`ChannelError::Handshake`] on setup failure.
pub fn coordinator_handshake(
    coordinator_private: &[u8; 32],
) -> Result<HandshakeState, ChannelError> {
    validate_channel_private_key(coordinator_private)?;
    Builder::new(NOISE_PARAMS.parse().map_err(|_| ChannelError::Key)?)
        .local_private_key(coordinator_private)
        .map_err(|_| ChannelError::Key)?
        .build_responder()
        .map_err(|_| ChannelError::Handshake)
}

/// The peer static key learned in the handshake, if present.
#[must_use]
pub fn remote_static(handshake: &HandshakeState) -> Option<[u8; 32]> {
    handshake
        .get_remote_static()
        .and_then(|bytes| bytes.try_into().ok())
}

/// Finish a completed handshake into transport state.
///
/// # Errors
///
/// Returns [`ChannelError::Handshake`] if not complete.
pub fn into_transport(handshake: HandshakeState) -> Result<TransportState, ChannelError> {
    handshake
        .into_transport_mode()
        .map_err(|_| ChannelError::Handshake)
}

/// Maximum JSON channel-frame plaintext size (#829). The
/// cap stays on JSON frames even though one Noise message
/// can carry 65,519 plaintext bytes: it keeps control
/// frames near 32 KiB to limit head-of-line blocking, and
/// it is enforced at encode, before any Noise nonce is
/// consumed, so a refused oversize frame never
/// desynchronises the transport.
pub const MAX_JSON_FRAME_BYTES: usize = 32 * 1024;

/// `ChaChaPoly` authentication tag appended to every Noise
/// transport message.
const AEAD_TAG_BYTES: usize = 16;

/// Maximum Noise transport plaintext: 65,519 bytes, the
/// 65,535-byte maximum Noise wire message minus the
/// 16-byte tag. A maximum binary transfer piece plaintext
/// fills it exactly (#827).
pub const MAX_NOISE_PLAINTEXT_BYTES: usize = crate::binary_transfer::MAX_NOISE_PLAINTEXT_BYTES;

/// Maximum wire frame size: one maximum Noise transport
/// message, 65,535 bytes. Handshake messages and JSON
/// frames are far smaller, so no legitimate WebSocket
/// message or frame on the channel ever exceeds this;
/// both ends cap the WebSocket layer at it instead of the
/// library defaults (64 MiB message, 16 MiB frame), so an
/// unauthenticated peer cannot make either side buffer a
/// multi-megabyte message before the handshake and
/// allowlist checks run (#344, #829). The cap applies
/// before registration too, so a pre-registration peer can
/// make either side buffer one 65,535-byte message; that
/// increase over the old 32,784-byte cap is bounded by
/// the coordinator's admission gate and handshake
/// deadline, and on the executor by its single pin
/// attempt under the same deadline.
pub const MAX_WIRE_FRAME_BYTES: usize = crate::binary_transfer::MAX_NOISE_MESSAGE_BYTES;

/// Encrypt one JSON channel frame as one Noise transport
/// message for a single WebSocket binary payload (#829).
/// The pre-registration greeting frames (hello, welcome,
/// refused) travel this way; the registered pumps carry
/// [`crate::channel::ChannelMessage`]s, whose JSON form
/// is the same single Noise message. Handshake messages
/// stay bare Noise handshake messages. There is
/// no multi-message container: one WebSocket binary
/// message carries exactly one Noise message.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] when the JSON
/// plaintext is over [`MAX_JSON_FRAME_BYTES`], or on
/// encryption failure. The oversize refusal happens
/// before encryption, so it consumes no Noise nonce.
pub fn encrypt_json_frame(
    transport: &mut TransportState,
    plaintext: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    if plaintext.len() > MAX_JSON_FRAME_BYTES {
        return Err(ChannelError::Transport);
    }
    let mut out = vec![0_u8; plaintext.len() + AEAD_TAG_BYTES];
    let written = transport
        .write_message(plaintext, &mut out)
        .map_err(|_| ChannelError::Transport)?;
    out.truncate(written);
    Ok(out)
}

/// Decrypt one JSON channel frame from one Noise transport
/// message. A plaintext over [`MAX_JSON_FRAME_BYTES`]
/// refuses even though one Noise message could carry up
/// to 65,519 bytes. Used for the pre-registration
/// greeting frames, which are always JSON; the
/// registered pumps decrypt channel messages instead
/// (#830).
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] on decryption
/// failure, or when the plaintext exceeds
/// [`MAX_JSON_FRAME_BYTES`]. No partial plaintext is
/// released; the caller drops the connection, as for any
/// decrypt failure.
pub fn decrypt_json_frame(
    transport: &mut TransportState,
    ciphertext: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    if ciphertext.len() > MAX_WIRE_FRAME_BYTES {
        return Err(ChannelError::Transport);
    }
    let mut out = vec![0_u8; ciphertext.len()];
    let written = transport
        .read_message(ciphertext, &mut out)
        .map_err(|_| ChannelError::Transport)?;
    out.truncate(written);
    if out.len() > MAX_JSON_FRAME_BYTES {
        return Err(ChannelError::Transport);
    }
    Ok(out)
}

/// Encrypt one channel message as one Noise transport
/// message for a single WebSocket binary payload (#830):
/// a JSON frame under the 32 KiB JSON cap, or a binary
/// transfer piece filling at most the 65,519-byte maximum
/// Noise plaintext, encrypting to at most 65,535 wire
/// bytes. There is no multi-message container. The
/// plaintext is encoded (and refused, when oversize or
/// malformed) before any nonce is consumed.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] when the message
/// does not encode or encryption fails.
pub fn encrypt_channel_message(
    transport: &mut TransportState,
    message: &crate::channel::ChannelMessage,
) -> Result<Vec<u8>, ChannelError> {
    let plaintext = message
        .encode_plaintext()
        .map_err(|_| ChannelError::Transport)?;
    if plaintext.len() > MAX_NOISE_PLAINTEXT_BYTES {
        return Err(ChannelError::Transport);
    }
    let mut out = vec![0_u8; plaintext.len() + AEAD_TAG_BYTES];
    let written = transport
        .write_message(&plaintext, &mut out)
        .map_err(|_| ChannelError::Transport)?;
    out.truncate(written);
    Ok(out)
}

/// Decrypt one channel message from one Noise transport
/// message, classifying the plaintext as a JSON control
/// frame or a binary transfer piece (#830). Malformed
/// binary framing, oversize or unparseable JSON, and any
/// other leading byte refuse the whole message,
/// dispatching nothing; no partial plaintext is released
/// and the caller drops the connection, as for any
/// decrypt failure.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] on decryption or
/// channel-message decode failure.
pub fn decrypt_channel_message(
    transport: &mut TransportState,
    ciphertext: &[u8],
) -> Result<crate::channel::ChannelMessage, ChannelError> {
    if ciphertext.len() > MAX_WIRE_FRAME_BYTES {
        return Err(ChannelError::Transport);
    }
    let mut out = vec![0_u8; ciphertext.len()];
    let written = transport
        .read_message(ciphertext, &mut out)
        .map_err(|_| ChannelError::Transport)?;
    out.truncate(written);
    crate::channel::ChannelMessage::decode_plaintext(&out).map_err(|_| ChannelError::Transport)
}

#[cfg(test)]
mod tests {
    use super::{
        ChannelError, HANDSHAKE_DEADLINE, MAX_JSON_FRAME_BYTES, MAX_NOISE_PLAINTEXT_BYTES,
        MAX_WIRE_FRAME_BYTES, TransportState, coordinator_handshake, decrypt_channel_message,
        decrypt_json_frame, encrypt_channel_message, encrypt_json_frame, executor_handshake,
        generate_static_keypair, into_transport, is_low_order_x25519, remote_static,
        validate_channel_private_key,
    };

    #[test]
    fn low_order_public_keys_are_detected() {
        // All-zero placeholder and the order-4 point u=1.
        assert!(is_low_order_x25519(&[0_u8; 32]));
        let mut one = [0_u8; 32];
        one[0] = 1;
        assert!(is_low_order_x25519(&one));
        // Non-canonical encoding of u=0 (u = p = 2^255-19) is
        // judged as the handshake DH would use it: identity.
        let mut p = [0xff_u8; 32];
        p[0] = 0xed;
        p[31] = 0x7f;
        assert!(is_low_order_x25519(&p));
        // A generated public key and the repeated-byte pins the
        // config tests use are not low-order.
        let (_, public) = generate_static_keypair().unwrap();
        assert!(!is_low_order_x25519(&public));
        assert!(!is_low_order_x25519(&[0xab; 32]));
    }

    #[test]
    fn all_zero_private_key_is_refused_everywhere() {
        assert_eq!(
            validate_channel_private_key(&[0_u8; 32]),
            Err(ChannelError::Key)
        );
        let (private, public) = generate_static_keypair().unwrap();
        assert_eq!(validate_channel_private_key(&private), Ok(()));
        assert!(executor_handshake(&[0_u8; 32], &public).is_err());
        assert!(coordinator_handshake(&[0_u8; 32]).is_err());
        // A low-order coordinator pin never starts a handshake.
        assert!(executor_handshake(&private, &[0_u8; 32]).is_err());
    }

    #[test]
    fn handshake_deadline_is_fifteen_seconds() {
        // Both ends share this one constant; pinning the value
        // keeps a silent widening (or a zero that would break
        // every connect) a deliberate, reviewed edit.
        assert_eq!(HANDSHAKE_DEADLINE, std::time::Duration::from_secs(15));
    }

    #[test]
    fn xk_handshake_and_transport_round_trip() {
        let (exec_priv, exec_pub) = generate_static_keypair().unwrap();
        let (coord_priv, coord_pub) = generate_static_keypair().unwrap();
        let mut initiator = executor_handshake(&exec_priv, &coord_pub).unwrap();
        let mut responder = coordinator_handshake(&coord_priv).unwrap();

        let mut buf = vec![0_u8; 4096];
        let n = initiator.write_message(&[], &mut buf).unwrap();
        responder.read_message(&buf[..n], &mut []).unwrap();
        let n = responder.write_message(&[], &mut buf).unwrap();
        initiator.read_message(&buf[..n], &mut []).unwrap();
        let n = initiator.write_message(&[], &mut buf).unwrap();
        responder.read_message(&buf[..n], &mut []).unwrap();

        assert!(initiator.is_handshake_finished());
        assert!(responder.is_handshake_finished());
        assert_eq!(remote_static(&responder), Some(exec_pub));

        let mut initiator = into_transport(initiator).unwrap();
        let mut responder = into_transport(responder).unwrap();
        let n = initiator.write_message(b"hello", &mut buf).unwrap();
        let mut plain = vec![0_u8; 4096];
        let m = responder.read_message(&buf[..n], &mut plain).unwrap();
        assert_eq!(&plain[..m], b"hello");
    }

    #[test]
    fn channel_message_round_trips_json_and_binary_as_one_noise_message() {
        use crate::binary_transfer::{BinaryTransferPiece, exact_fill_tail_len};
        use crate::channel::{ChannelFrame, ChannelMessage};

        let (mut sender, mut receiver) = transport_pair();
        let ping = ChannelMessage::from(ChannelFrame::Ping { sequence: 3 });
        let payload = encrypt_channel_message(&mut sender, &ping).unwrap();
        assert!(matches!(
            decrypt_channel_message(&mut receiver, &payload).unwrap(),
            ChannelMessage::Json(frame)
                if matches!(*frame, ChannelFrame::Ping { sequence: 3 })
        ));

        // A full piece fills the 65,519-byte maximum Noise
        // plaintext exactly and is one 65,535-byte wire
        // message, with no container prefix or subdivision.
        let tail_len = exact_fill_tail_len("transfer-1", 0, usize::MAX).unwrap();
        let piece = ChannelMessage::Binary(BinaryTransferPiece {
            transfer_id: "transfer-1".to_owned(),
            offset: 0,
            data: vec![0x5a; tail_len],
        });
        let payload = encrypt_channel_message(&mut sender, &piece).unwrap();
        assert_eq!(payload.len(), MAX_WIRE_FRAME_BYTES);
        assert_eq!(payload.len(), 65_535);
        let ChannelMessage::Binary(back) =
            decrypt_channel_message(&mut receiver, &payload).unwrap()
        else {
            panic!("binary piece expected");
        };
        assert_eq!(back.data, vec![0x5a; tail_len]);

        // Malformed binary framing in a well-formed Noise
        // message refuses, dispatching nothing.
        let (mut sender, mut receiver) = transport_pair();
        let malformed = [0x00, 0x00, 0x02, b'{', b'}', b'x'];
        let mut payload = vec![0_u8; malformed.len() + 16];
        let written = sender.write_message(&malformed, &mut payload).unwrap();
        payload.truncate(written);
        assert!(decrypt_channel_message(&mut receiver, &payload).is_err());

        // An oversize JSON frame refuses at encode before
        // a nonce is consumed: the next message decrypts.
        let (mut sender, mut receiver) = transport_pair();
        let oversize = ChannelMessage::from(ChannelFrame::Cancel {
            command_id: "c".repeat(MAX_JSON_FRAME_BYTES),
        });
        assert!(encrypt_channel_message(&mut sender, &oversize).is_err());
        let payload = encrypt_channel_message(&mut sender, &ping).unwrap();
        assert!(matches!(
            decrypt_channel_message(&mut receiver, &payload).unwrap(),
            ChannelMessage::Json(frame)
                if matches!(*frame, ChannelFrame::Ping { sequence: 3 })
        ));
    }

    fn transport_pair() -> (TransportState, TransportState) {
        let (exec_priv, _) = generate_static_keypair().unwrap();
        let (coord_priv, coord_pub) = generate_static_keypair().unwrap();
        let mut initiator = executor_handshake(&exec_priv, &coord_pub).unwrap();
        let mut responder = coordinator_handshake(&coord_priv).unwrap();
        let mut buf = vec![0_u8; 4096];
        for step in 0..3 {
            if step % 2 == 0 {
                let n = initiator.write_message(&[], &mut buf).unwrap();
                responder.read_message(&buf[..n], &mut []).unwrap();
            } else {
                let n = responder.write_message(&[], &mut buf).unwrap();
                initiator.read_message(&buf[..n], &mut []).unwrap();
            }
        }
        (
            into_transport(initiator).unwrap(),
            into_transport(responder).unwrap(),
        )
    }

    #[test]
    fn json_frame_is_one_noise_message_and_oversize_refuses_at_encode() {
        // One Noise message per WebSocket binary message, no
        // container: the maximum wire frame is one maximum
        // Noise message, 65,535 bytes (65,519 plaintext +
        // 16-byte tag), and the WebSocket caps equal it.
        assert_eq!(MAX_WIRE_FRAME_BYTES, 65_535);
        assert_eq!(MAX_NOISE_PLAINTEXT_BYTES, 65_519);
        assert_eq!(MAX_JSON_FRAME_BYTES, 32_768);

        // A maximum JSON plaintext encrypts to plaintext +
        // tag, with no length prefix.
        let (mut sender, mut receiver) = transport_pair();
        let plaintext = vec![b'x'; MAX_JSON_FRAME_BYTES];
        let payload = encrypt_json_frame(&mut sender, &plaintext).unwrap();
        assert_eq!(payload.len(), MAX_JSON_FRAME_BYTES + 16);
        assert_eq!(
            decrypt_json_frame(&mut receiver, &payload).unwrap(),
            plaintext
        );

        // One byte over the JSON cap refuses at encode, before
        // a nonce is consumed: the next frame still decrypts.
        let (mut sender, mut receiver) = transport_pair();
        assert!(encrypt_json_frame(&mut sender, &vec![b'x'; MAX_JSON_FRAME_BYTES + 1]).is_err());
        let payload = encrypt_json_frame(&mut sender, br#"{"type":"ping","sequence":1}"#).unwrap();
        assert_eq!(
            decrypt_json_frame(&mut receiver, &payload).unwrap(),
            br#"{"type":"ping","sequence":1}"#
        );

        // An oversize JSON plaintext in a well-formed Noise
        // message refuses on receipt too, even though one
        // Noise message could carry it.
        let (mut sender, mut receiver) = transport_pair();
        let oversize = vec![b'x'; MAX_JSON_FRAME_BYTES + 1];
        let mut payload = vec![0_u8; oversize.len() + 16];
        let written = sender.write_message(&oversize, &mut payload).unwrap();
        payload.truncate(written);
        assert!(decrypt_json_frame(&mut receiver, &payload).is_err());

        // A maximum Noise plaintext (65,519 bytes, as a full
        // binary piece fills) is one 65,535-byte wire
        // message; one byte more cannot be one Noise
        // message at all.
        let (mut sender, mut receiver) = transport_pair();
        let full = vec![0_u8; MAX_NOISE_PLAINTEXT_BYTES];
        let mut payload = vec![0_u8; MAX_WIRE_FRAME_BYTES];
        let written = sender.write_message(&full, &mut payload).unwrap();
        assert_eq!(written, MAX_WIRE_FRAME_BYTES);
        payload.truncate(written);
        // JSON receipt still refuses it over the JSON cap.
        assert!(decrypt_json_frame(&mut receiver, &payload).is_err());
        let (mut sender, _receiver) = transport_pair();
        let mut payload = vec![0_u8; MAX_WIRE_FRAME_BYTES + 16];
        assert!(
            sender
                .write_message(&vec![0_u8; MAX_NOISE_PLAINTEXT_BYTES + 1], &mut payload)
                .is_err()
        );
    }
}
