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

#[cfg(test)]
mod tests {
    use super::{
        ChannelError, HANDSHAKE_DEADLINE, MAX_FRAME_BYTES, MAX_WIRE_FRAME_BYTES,
        coordinator_handshake, encrypt_frame, executor_handshake, generate_static_keypair,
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
}
