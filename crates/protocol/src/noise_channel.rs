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

/// Maximum plaintext frame size; keeps wire frames near 32 KiB
/// to limit head-of-line blocking.
pub const MAX_FRAME_BYTES: usize = 32 * 1024;

/// `ChaChaPoly` authentication tag appended to every transport
/// frame.
const AEAD_TAG_BYTES: usize = 16;

/// Maximum wire frame size: a maximum plaintext frame plus the
/// 16-byte `ChaChaPoly` tag. Handshake messages are far smaller,
/// so no legitimate WebSocket message or frame on the channel
/// ever exceeds this; both ends cap the WebSocket layer at it
/// instead of the library defaults (64 MiB message, 16 MiB
/// frame), so an unauthenticated peer cannot make either side
/// buffer a multi-megabyte message before the handshake and
/// allowlist checks run (#344).
pub const MAX_WIRE_FRAME_BYTES: usize = MAX_FRAME_BYTES + AEAD_TAG_BYTES;

/// Encrypt one frame for the transport.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] when oversized or on
/// encryption failure.
pub fn encrypt_frame(
    transport: &mut TransportState,
    plaintext: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    if plaintext.len() > MAX_FRAME_BYTES {
        return Err(ChannelError::Transport);
    }
    let mut out = vec![0_u8; plaintext.len() + AEAD_TAG_BYTES];
    let written = transport
        .write_message(plaintext, &mut out)
        .map_err(|_| ChannelError::Transport)?;
    out.truncate(written);
    Ok(out)
}

/// Decrypt one transport frame.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] on decryption failure.
pub fn decrypt_frame(
    transport: &mut TransportState,
    ciphertext: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    let mut out = vec![0_u8; ciphertext.len()];
    let written = transport
        .read_message(ciphertext, &mut out)
        .map_err(|_| ChannelError::Transport)?;
    out.truncate(written);
    Ok(out)
}

/// Maximum plaintext in one Noise transport message: the
/// 65,535-byte Noise message cap minus the 16-byte
/// `ChaChaPoly` tag.
pub const MAX_NOISE_PLAINTEXT_BYTES: usize = 65_535 - AEAD_TAG_BYTES;

/// Bytes of big-endian length prefix before each Noise
/// message in a transport container, matching the length
/// prefixes used by the transfer framings.
pub const NOISE_CONTAINER_PREFIX_LEN_BYTES: usize = 4;

/// Maximum plaintext one transport container carries: a
/// maximum binary transfer piece (#827). Control JSON
/// frames are far smaller and travel as one-message
/// containers once the pumps adopt the container (#829).
pub const MAX_CONTAINER_PLAINTEXT_BYTES: usize =
    crate::binary_transfer::MAX_BINARY_TRANSFER_PLAINTEXT_BYTES;

/// Maximum WebSocket binary payload carrying one container:
/// a maximum plaintext plus one length prefix and AEAD tag
/// per Noise message it subdivides into. Both ends cap the
/// WebSocket layer at this bound once the pumps adopt the
/// container (#829), replacing the single-frame cap.
pub const MAX_WIRE_CONTAINER_BYTES: usize = MAX_CONTAINER_PLAINTEXT_BYTES
    + MAX_CONTAINER_PLAINTEXT_BYTES.div_ceil(MAX_NOISE_PLAINTEXT_BYTES)
        * (NOISE_CONTAINER_PREFIX_LEN_BYTES + AEAD_TAG_BYTES);

/// Encrypt one channel-message plaintext as a transport
/// container for a single WebSocket binary payload:
/// `[u32 big-endian noise_len][Noise message]...` (#824,
/// #828). Plaintext subdivides into
/// [`MAX_NOISE_PLAINTEXT_BYTES`] chunks, each encrypted
/// under the next sequential Noise nonce; a maximum piece
/// plaintext ends with a runt final message, which is
/// accepted rather than sizing pieces for alignment. A
/// control frame is a one-message container.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] when the plaintext
/// is empty or over [`MAX_CONTAINER_PLAINTEXT_BYTES`], or
/// on encryption failure.
pub fn encrypt_container(
    transport: &mut TransportState,
    plaintext: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    if plaintext.is_empty() || plaintext.len() > MAX_CONTAINER_PLAINTEXT_BYTES {
        return Err(ChannelError::Transport);
    }
    let messages = plaintext.len().div_ceil(MAX_NOISE_PLAINTEXT_BYTES);
    let mut out = Vec::with_capacity(
        plaintext.len() + messages * (NOISE_CONTAINER_PREFIX_LEN_BYTES + AEAD_TAG_BYTES),
    );
    for chunk in plaintext.chunks(MAX_NOISE_PLAINTEXT_BYTES) {
        let mut ciphertext = vec![0_u8; chunk.len() + AEAD_TAG_BYTES];
        let written = transport
            .write_message(chunk, &mut ciphertext)
            .map_err(|_| ChannelError::Transport)?;
        ciphertext.truncate(written);
        let noise_len = u32::try_from(ciphertext.len()).map_err(|_| ChannelError::Transport)?;
        out.extend_from_slice(&noise_len.to_be_bytes());
        out.extend_from_slice(&ciphertext);
    }
    Ok(out)
}

/// Decrypt one transport container from a WebSocket binary
/// payload, walking the length prefixes and decrypting in
/// order so the sequential Noise nonces line up. No
/// partial plaintext is released: any malformed prefix, a
/// dropped, reordered, or tampered message, or trailing
/// bytes refuse the whole container. A failed decrypt
/// leaves the transport nonce state unusable, so the
/// caller drops the connection, as it does for any
/// decrypt failure today.
///
/// # Errors
///
/// Returns [`ChannelError::Transport`] when the payload is
/// empty or over [`MAX_WIRE_CONTAINER_BYTES`], a message
/// length is outside the possible Noise message range, the
/// payload is truncated or has trailing bytes, the
/// reassembled plaintext exceeds
/// [`MAX_CONTAINER_PLAINTEXT_BYTES`], or decryption fails.
pub fn decrypt_container(
    transport: &mut TransportState,
    payload: &[u8],
) -> Result<Vec<u8>, ChannelError> {
    if payload.is_empty() || payload.len() > MAX_WIRE_CONTAINER_BYTES {
        return Err(ChannelError::Transport);
    }
    let mut plaintext = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let prefix: [u8; NOISE_CONTAINER_PREFIX_LEN_BYTES] = rest
            .get(..NOISE_CONTAINER_PREFIX_LEN_BYTES)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(ChannelError::Transport)?;
        let noise_len =
            usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| ChannelError::Transport)?;
        // A container message carries at least one plaintext
        // byte plus its tag, and at most a maximum Noise
        // message; anything else is malformed framing, not
        // a decrypt attempt.
        if !(AEAD_TAG_BYTES + 1..=MAX_NOISE_PLAINTEXT_BYTES + AEAD_TAG_BYTES).contains(&noise_len) {
            return Err(ChannelError::Transport);
        }
        let message = rest
            .get(NOISE_CONTAINER_PREFIX_LEN_BYTES..NOISE_CONTAINER_PREFIX_LEN_BYTES + noise_len)
            .ok_or(ChannelError::Transport)?;
        let mut chunk = vec![0_u8; noise_len];
        let written = transport
            .read_message(message, &mut chunk)
            .map_err(|_| ChannelError::Transport)?;
        chunk.truncate(written);
        plaintext.extend_from_slice(&chunk);
        if plaintext.len() > MAX_CONTAINER_PLAINTEXT_BYTES {
            return Err(ChannelError::Transport);
        }
        rest = &rest[NOISE_CONTAINER_PREFIX_LEN_BYTES + noise_len..];
    }
    if plaintext.is_empty() {
        return Err(ChannelError::Transport);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::{
        ChannelError, HANDSHAKE_DEADLINE, MAX_CONTAINER_PLAINTEXT_BYTES, MAX_FRAME_BYTES,
        MAX_NOISE_PLAINTEXT_BYTES, MAX_WIRE_CONTAINER_BYTES, MAX_WIRE_FRAME_BYTES,
        NOISE_CONTAINER_PREFIX_LEN_BYTES, TransportState, coordinator_handshake, decrypt_container,
        encrypt_container, encrypt_frame, executor_handshake, generate_static_keypair,
        into_transport, is_low_order_x25519, remote_static, validate_channel_private_key,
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
    fn max_plaintext_frame_encrypts_to_exactly_the_wire_cap() {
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
        let mut transport = into_transport(initiator).unwrap();
        let ciphertext = encrypt_frame(&mut transport, &vec![0_u8; MAX_FRAME_BYTES]).unwrap();
        assert_eq!(ciphertext.len(), MAX_WIRE_FRAME_BYTES);
        assert!(encrypt_frame(&mut transport, &vec![0_u8; MAX_FRAME_BYTES + 1]).is_err());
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

    fn container_message_lengths(payload: &[u8]) -> Vec<usize> {
        let mut lengths = Vec::new();
        let mut rest = payload;
        while !rest.is_empty() {
            let noise_len = usize::try_from(u32::from_be_bytes(
                rest[..NOISE_CONTAINER_PREFIX_LEN_BYTES].try_into().unwrap(),
            ))
            .unwrap();
            lengths.push(noise_len);
            rest = &rest[NOISE_CONTAINER_PREFIX_LEN_BYTES + noise_len..];
        }
        lengths
    }

    #[test]
    fn container_round_trips_at_subdivision_boundaries() {
        // Small control plaintext: one Noise message.
        let (mut sender, mut receiver) = transport_pair();
        let payload = encrypt_container(&mut sender, br#"{"type":"ping","sequence":1}"#).unwrap();
        assert_eq!(container_message_lengths(&payload).len(), 1);
        assert_eq!(
            decrypt_container(&mut receiver, &payload).unwrap(),
            br#"{"type":"ping","sequence":1}"#
        );
        // Exactly one maximum Noise plaintext, then one byte
        // past it splitting into a full message and a runt.
        for (size, messages) in [
            (MAX_NOISE_PLAINTEXT_BYTES, 1),
            (MAX_NOISE_PLAINTEXT_BYTES + 1, 2),
            (MAX_CONTAINER_PLAINTEXT_BYTES, 5),
        ] {
            let (mut sender, mut receiver) = transport_pair();
            let plaintext: Vec<u8> = (0..size)
                .map(|index| u8::try_from(index % 251).unwrap())
                .collect();
            let payload = encrypt_container(&mut sender, &plaintext).unwrap();
            assert!(payload.len() <= MAX_WIRE_CONTAINER_BYTES);
            let lengths = container_message_lengths(&payload);
            assert_eq!(lengths.len(), messages, "size {size}");
            assert_eq!(
                decrypt_container(&mut receiver, &payload).unwrap(),
                plaintext
            );
        }
        // A maximum piece plaintext ends with a runt final
        // message: ragged subdivision is accepted, not
        // aligned away.
        let (mut sender, _) = transport_pair();
        let payload =
            encrypt_container(&mut sender, &vec![0_u8; MAX_CONTAINER_PLAINTEXT_BYTES]).unwrap();
        let lengths = container_message_lengths(&payload);
        assert_eq!(lengths.len(), 5);
        assert!(*lengths.last().unwrap() < 2048, "{lengths:?}");
        // Empty and oversize plaintexts never encrypt.
        let (mut sender, _) = transport_pair();
        assert!(encrypt_container(&mut sender, b"").is_err());
        assert!(
            encrypt_container(&mut sender, &vec![0_u8; MAX_CONTAINER_PLAINTEXT_BYTES + 1]).is_err()
        );
    }

    #[test]
    fn malformed_containers_refuse_without_partial_plaintext() {
        let plaintext = vec![0x42_u8; MAX_NOISE_PLAINTEXT_BYTES + 100];
        // Tampering with the second message fails AEAD.
        let (mut sender, mut receiver) = transport_pair();
        let mut payload = encrypt_container(&mut sender, &plaintext).unwrap();
        *payload.last_mut().unwrap() ^= 1;
        assert!(decrypt_container(&mut receiver, &payload).is_err());
        // Reordering the two messages breaks nonce order.
        let (mut sender, mut receiver) = transport_pair();
        let payload = encrypt_container(&mut sender, &plaintext).unwrap();
        let first_len = NOISE_CONTAINER_PREFIX_LEN_BYTES + container_message_lengths(&payload)[0];
        let reordered = [&payload[first_len..], &payload[..first_len]].concat();
        assert!(decrypt_container(&mut receiver, &reordered).is_err());
        // Truncated prefix, truncated message, trailing
        // bytes, empty payload, zero and oversize message
        // lengths all refuse.
        let (mut sender, _) = transport_pair();
        let payload = encrypt_container(&mut sender, b"hello").unwrap();
        let mut trailing = payload.clone();
        trailing.push(0);
        for bad in [
            Vec::new(),
            payload[..2].to_vec(),
            payload[..payload.len() - 1].to_vec(),
            trailing,
            vec![0, 0, 0, 0],
            [65_536_u32.to_be_bytes().as_slice(), b"x"].concat(),
            vec![0_u8; MAX_WIRE_CONTAINER_BYTES + 1],
        ] {
            let (_, mut receiver) = transport_pair();
            assert!(decrypt_container(&mut receiver, &bad).is_err());
        }
    }
}
