//! Binary transfer piece framing for the executor channel
//! (#824, #827).
//!
//! Only the transfer piece goes binary; every control frame
//! stays JSON. One piece plaintext is a length-prefixed JSON
//! envelope followed by raw bytes, the same framing pattern
//! as raw upload chunk bodies:
//!
//! ```text
//! [0x00 prefix byte]
//! [u16 big-endian envelope_len]
//! [{"type":"binary-transfer","transfer_id":"...","offset":...,"length":...}]
//! [raw tail]
//! ```
//!
//! The leading `0x00` prefix byte is the discrimination
//! rule: a piece plaintext starts with
//! [`BINARY_TRANSFER_PREFIX_BYTE`] followed by the two
//! envelope-length bytes, while a JSON control frame starts
//! with `{`. Discrimination never depends on the envelope
//! cap or the length value. Pieces carry no per-piece proof: channel membership
//! is the authentication inside, the transfer start is
//! verified by the executor itself, and the whole-file
//! SHA-384 is verified before an upload lands.
//!
//! One piece plaintext is exactly one Noise transport
//! message plaintext, carried as one WebSocket binary
//! message: there is no multi-message container. The
//! maximum Noise wire message is 65,535 bytes including
//! the 16-byte `ChaChaPoly` tag, so the maximum piece
//! plaintext is 65,535 - 16 = 65,519 bytes. The raw tail
//! is not 65,519 bytes: it fills what remains after the
//! 3-byte header and the variable-length envelope, so a
//! full piece has
//! `tail = 65,519 - 3 - envelope_len` raw bytes and
//! encrypts to exactly 65,535 wire bytes.
//!
//! Both directions send this framing: the coordinator
//! for upload pieces (#830) and the executor for
//! download pieces (#831). The JSON `transfer_chunk`
//! piece path stays accepted on both ends until #834
//! removes it, but neither end sends it.

use serde::{Deserialize, Serialize};

/// Maximum Noise transport wire message: 65,535 bytes,
/// including the 16-byte `ChaChaPoly` tag. One binary
/// transfer piece is one Noise message in one WebSocket
/// binary message; there is no multi-message container
/// (#824).
pub const MAX_NOISE_MESSAGE_BYTES: usize = 65_535;

/// `ChaChaPoly` authentication tag appended to every Noise
/// transport message.
pub const NOISE_TAG_BYTES: usize = 16;

/// Maximum Noise transport plaintext: 65,535 wire bytes
/// minus the 16-byte tag = 65,519 bytes. This caps the
/// whole piece plaintext (header, envelope, and raw tail
/// together), never the raw tail alone.
pub const MAX_NOISE_PLAINTEXT_BYTES: usize = MAX_NOISE_MESSAGE_BYTES - NOISE_TAG_BYTES;

/// Leading prefix byte of a binary transfer piece
/// plaintext, followed by the two envelope-length bytes.
/// JSON control frames start with `{` (0x7b), so this byte
/// alone selects the decoder.
pub const BINARY_TRANSFER_PREFIX_BYTE: u8 = 0x00;

/// Bytes of big-endian (u16) length prefix before the
/// envelope JSON. The 1 KiB envelope cap fits comfortably;
/// the prefix width is fixed by the framing, not derived
/// from the cap.
pub const BINARY_TRANSFER_PREFIX_LEN_BYTES: usize = 2;

/// Header bytes before the envelope JSON: the prefix byte
/// plus the length prefix.
pub const BINARY_TRANSFER_HEADER_LEN_BYTES: usize = 1 + BINARY_TRANSFER_PREFIX_LEN_BYTES;

/// Largest accepted piece envelope JSON. The envelope is
/// four small fields (about 120 bytes with a maximum-length
/// transfer ID); 1 KiB bounds the framed segment and its
/// parse cost with headroom. The cap is a bound only:
/// discrimination is the leading prefix byte, never the
/// prefix value.
pub const MAX_BINARY_TRANSFER_ENVELOPE_BYTES: usize = 1024;

/// Largest piece plaintext: exactly the maximum Noise
/// plaintext, 65,519 bytes, encrypting to a 65,535-byte
/// Noise wire message. A full piece fills it exactly:
/// 3 header bytes, the envelope, and a raw tail of
/// `65,519 - 3 - envelope_len` bytes. The envelope cap
/// still bounds the envelope itself at 1 KiB; a maximum
/// envelope therefore leaves a 64,492-byte tail.
pub const MAX_BINARY_TRANSFER_PLAINTEXT_BYTES: usize = MAX_NOISE_PLAINTEXT_BYTES;

/// Envelope `type` value naming a binary transfer piece.
const BINARY_TRANSFER_TYPE: &str = "binary-transfer";

/// Why a binary transfer piece plaintext was refused.
/// Every refusal is malformed framing: nothing is
/// dispatched from a piece that does not decode exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryTransferError {
    /// Truncated or oversize envelope, wrong envelope shape,
    /// or a `length` that does not match the raw tail.
    Malformed,
}

impl std::fmt::Display for BinaryTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed binary transfer piece"),
        }
    }
}

impl std::error::Error for BinaryTransferError {}

/// The JSON envelope prefixing one binary transfer piece.
/// Field set is exact; unknown fields refuse.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BinaryTransferEnvelope {
    #[serde(rename = "type")]
    kind: String,
    transfer_id: String,
    offset: u64,
    length: u64,
}

/// One internal file-transfer piece in either direction,
/// tagged by transfer ID and byte offset. The coordinator
/// splits a client chunk into pieces and reassembles
/// download pieces; the client never sees this framing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BinaryTransferPiece {
    /// Transfer this piece belongs to, from the verified
    /// start.
    pub transfer_id: String,
    /// Byte offset of this piece within the file.
    pub offset: u64,
    /// Raw piece bytes: at least 1, and few enough that
    /// header, envelope, and tail together fit the
    /// 65,519-byte maximum piece plaintext. An empty file
    /// moves no pieces, so an empty tail is malformed,
    /// never a terminator.
    pub data: Vec<u8>,
}

fn envelope_json(
    transfer_id: &str,
    offset: u64,
    length: u64,
) -> Result<Vec<u8>, BinaryTransferError> {
    let envelope = BinaryTransferEnvelope {
        kind: BINARY_TRANSFER_TYPE.to_owned(),
        transfer_id: transfer_id.to_owned(),
        offset,
        length,
    };
    let json = serde_json::to_vec(&envelope).map_err(|_| BinaryTransferError::Malformed)?;
    if json.len() > MAX_BINARY_TRANSFER_ENVELOPE_BYTES {
        return Err(BinaryTransferError::Malformed);
    }
    Ok(json)
}

/// Exact-fill raw tail length for the next piece of a
/// chunk: the largest tail, at most `remaining` bytes,
/// whose header, envelope, and tail together fit the
/// 65,519-byte maximum piece plaintext. When `remaining`
/// allows a full piece the result fills the plaintext
/// exactly (`3 + envelope_len + tail == 65,519`, so the
/// piece encrypts to a 65,535-byte Noise wire message);
/// otherwise it is `remaining`, a ragged final piece.
///
/// The envelope `length` field is the tail length itself,
/// so its decimal digit count is part of the sizing:
/// this solves that circularity by trying each digit
/// count the tail could have and keeping the largest
/// feasible tail, rather than assuming a fixed envelope
/// size. `offset` and `transfer_id` likewise enter
/// through the envelope bytes actually serialized.
///
/// Returns `None` when no piece can be framed: empty
/// transfer ID, `remaining` is zero, or the envelope
/// would exceed the 1 KiB envelope cap.
#[must_use]
pub fn exact_fill_tail_len(transfer_id: &str, offset: u64, remaining: usize) -> Option<usize> {
    if transfer_id.is_empty() || remaining == 0 {
        return None;
    }
    // A ragged piece that fits whole is exact already.
    if let Ok(envelope) = envelope_json(transfer_id, offset, u64::try_from(remaining).ok()?) {
        if remaining <= MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
            && BINARY_TRANSFER_HEADER_LEN_BYTES + envelope.len() + remaining
                <= MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
        {
            return Some(remaining);
        }
    } else {
        return None;
    }
    // Full piece: for each possible decimal digit count of
    // `length`, the envelope length is fixed, so the tail
    // that fills the plaintext is determined; keep it only
    // when its own digit count matches the assumption.
    // Tail lengths fit five digits (at most 65,519).
    let mut best: Option<usize> = None;
    for digits in 1..=5_u32 {
        let probe_length = if digits == 1 {
            1
        } else {
            10_u64.pow(digits - 1)
        };
        let envelope = envelope_json(transfer_id, offset, probe_length).ok()?;
        let Some(tail) = MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
            .checked_sub(BINARY_TRANSFER_HEADER_LEN_BYTES + envelope.len())
        else {
            continue;
        };
        if tail == 0 || tail > remaining {
            continue;
        }
        if u64::try_from(tail).ok()?.to_string().len() == digits as usize {
            best = Some(best.map_or(tail, |current: usize| current.max(tail)));
        }
    }
    best
}

impl BinaryTransferPiece {
    /// Encode this piece as one channel-message plaintext:
    /// prefix byte, length prefix, envelope JSON, raw tail.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryTransferError::Malformed`] when the
    /// transfer ID is empty, the tail is empty, the
    /// envelope would exceed
    /// [`MAX_BINARY_TRANSFER_ENVELOPE_BYTES`], or header,
    /// envelope, and tail together would exceed the
    /// 65,519-byte maximum piece plaintext
    /// ([`MAX_BINARY_TRANSFER_PLAINTEXT_BYTES`]).
    pub fn encode_plaintext(&self) -> Result<Vec<u8>, BinaryTransferError> {
        if self.transfer_id.is_empty() || self.data.is_empty() {
            return Err(BinaryTransferError::Malformed);
        }
        let envelope_json = envelope_json(
            &self.transfer_id,
            self.offset,
            u64::try_from(self.data.len()).map_err(|_| BinaryTransferError::Malformed)?,
        )?;
        if BINARY_TRANSFER_HEADER_LEN_BYTES + envelope_json.len() + self.data.len()
            > MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
        {
            return Err(BinaryTransferError::Malformed);
        }
        let envelope_len =
            u16::try_from(envelope_json.len()).map_err(|_| BinaryTransferError::Malformed)?;
        let mut plaintext = Vec::with_capacity(
            BINARY_TRANSFER_HEADER_LEN_BYTES + envelope_json.len() + self.data.len(),
        );
        plaintext.push(BINARY_TRANSFER_PREFIX_BYTE);
        plaintext.extend_from_slice(&envelope_len.to_be_bytes());
        plaintext.extend_from_slice(&envelope_json);
        plaintext.extend_from_slice(&self.data);
        Ok(plaintext)
    }

    /// Decode one channel-message plaintext as a binary
    /// transfer piece. The envelope `length` must match the
    /// raw tail byte count exactly; the tail is sliced, not
    /// parsed.
    ///
    /// # Errors
    ///
    /// Returns [`BinaryTransferError::Malformed`] on a
    /// plaintext over the 65,519-byte maximum
    /// ([`MAX_BINARY_TRANSFER_PLAINTEXT_BYTES`]), a
    /// missing or wrong prefix byte, a truncated prefix,
    /// envelope, or tail, an envelope
    /// length of zero or over the cap, a wrong `type`,
    /// unknown or missing envelope fields, an empty
    /// transfer ID, an empty tail, or a
    /// `length` that does not match the tail.
    pub fn decode_plaintext(plaintext: &[u8]) -> Result<Self, BinaryTransferError> {
        if plaintext.len() > MAX_BINARY_TRANSFER_PLAINTEXT_BYTES {
            return Err(BinaryTransferError::Malformed);
        }
        if plaintext.first() != Some(&BINARY_TRANSFER_PREFIX_BYTE) {
            return Err(BinaryTransferError::Malformed);
        }
        let prefix: [u8; BINARY_TRANSFER_PREFIX_LEN_BYTES] = plaintext
            .get(1..BINARY_TRANSFER_HEADER_LEN_BYTES)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(BinaryTransferError::Malformed)?;
        let envelope_len = usize::from(u16::from_be_bytes(prefix));
        if envelope_len == 0 || envelope_len > MAX_BINARY_TRANSFER_ENVELOPE_BYTES {
            return Err(BinaryTransferError::Malformed);
        }
        let envelope_end = BINARY_TRANSFER_HEADER_LEN_BYTES + envelope_len;
        let envelope_json = plaintext
            .get(BINARY_TRANSFER_HEADER_LEN_BYTES..envelope_end)
            .ok_or(BinaryTransferError::Malformed)?;
        let envelope: BinaryTransferEnvelope =
            serde_json::from_slice(envelope_json).map_err(|_| BinaryTransferError::Malformed)?;
        if envelope.kind != BINARY_TRANSFER_TYPE || envelope.transfer_id.is_empty() {
            return Err(BinaryTransferError::Malformed);
        }
        let tail = plaintext
            .get(envelope_end..)
            .ok_or(BinaryTransferError::Malformed)?;
        if tail.is_empty() {
            return Err(BinaryTransferError::Malformed);
        }
        if envelope.length != u64::try_from(tail.len()).unwrap_or(u64::MAX) {
            return Err(BinaryTransferError::Malformed);
        }
        Ok(Self {
            transfer_id: envelope.transfer_id,
            offset: envelope.offset,
            data: tail.to_vec(),
        })
    }

    /// Offset one past this piece's last byte, or `None`
    /// when the offset arithmetic overflows.
    #[must_use]
    pub fn next_offset(&self) -> Option<u64> {
        self.offset
            .checked_add(u64::try_from(self.data.len()).ok()?)
    }
}

/// Whether a channel-message plaintext is framed as a
/// binary transfer piece rather than a JSON control frame.
/// The leading `0x00` prefix byte
/// ([`BINARY_TRANSFER_PREFIX_BYTE`]) selects the decoder;
/// JSON frames start with `{`. A `true` result only
/// selects the decoder: malformed binary framing still
/// refuses in [`BinaryTransferPiece::decode_plaintext`].
#[must_use]
pub fn plaintext_is_binary_transfer(plaintext: &[u8]) -> bool {
    plaintext.first() == Some(&BINARY_TRANSFER_PREFIX_BYTE)
}

#[cfg(test)]
mod tests {
    use super::{
        BINARY_TRANSFER_HEADER_LEN_BYTES, BINARY_TRANSFER_PREFIX_BYTE, BinaryTransferError,
        BinaryTransferPiece, MAX_BINARY_TRANSFER_ENVELOPE_BYTES,
        MAX_BINARY_TRANSFER_PLAINTEXT_BYTES, MAX_NOISE_MESSAGE_BYTES, MAX_NOISE_PLAINTEXT_BYTES,
        NOISE_TAG_BYTES, exact_fill_tail_len, plaintext_is_binary_transfer,
    };

    fn piece(data: Vec<u8>) -> BinaryTransferPiece {
        BinaryTransferPiece {
            transfer_id: "transfer-1".to_owned(),
            offset: 4096,
            data,
        }
    }

    fn framed(envelope: &[u8], tail: &[u8]) -> Vec<u8> {
        let mut plaintext = vec![BINARY_TRANSFER_PREFIX_BYTE];
        plaintext.extend_from_slice(&u16::try_from(envelope.len()).unwrap().to_be_bytes());
        plaintext.extend_from_slice(envelope);
        plaintext.extend_from_slice(tail);
        plaintext
    }

    #[test]
    fn piece_round_trips_and_is_distinguishable_from_json() {
        let piece = piece(b"hello".to_vec());
        let plaintext = piece.encode_plaintext().unwrap();
        assert!(plaintext_is_binary_transfer(&plaintext));
        assert!(!plaintext_is_binary_transfer(
            br#"{"type":"ping","sequence":1}"#
        ));
        assert!(!plaintext_is_binary_transfer(b""));
        // Only the 0x00 prefix byte selects the binary
        // decoder: every other first byte, including a
        // JSON frame's opening brace, is not binary
        // transfer framing.
        for first in [0x01, 0x02, b'{'] {
            assert!(!plaintext_is_binary_transfer(&[first]));
        }
        // Byte-exact layout: 0x00 prefix byte, u16 big-endian
        // envelope length, envelope JSON, raw tail.
        assert_eq!(plaintext[0], BINARY_TRANSFER_PREFIX_BYTE);
        let envelope_len = usize::from(u16::from_be_bytes(
            plaintext[1..BINARY_TRANSFER_HEADER_LEN_BYTES]
                .try_into()
                .unwrap(),
        ));
        let envelope = &plaintext
            [BINARY_TRANSFER_HEADER_LEN_BYTES..BINARY_TRANSFER_HEADER_LEN_BYTES + envelope_len];
        assert_eq!(
            envelope,
            br#"{"type":"binary-transfer","transfer_id":"transfer-1","offset":4096,"length":5}"#
        );
        assert_eq!(
            &plaintext[BINARY_TRANSFER_HEADER_LEN_BYTES + envelope_len..],
            b"hello"
        );
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&plaintext).unwrap(),
            piece
        );
        assert_eq!(piece.next_offset(), Some(4101));
    }

    #[test]
    fn exactly_full_and_ragged_pieces_round_trip() {
        // The maximum Noise wire message is 65,535 bytes
        // including the 16-byte tag, so the maximum piece
        // plaintext is 65,519 bytes; the tail fills what
        // the 3-byte header and envelope leave, it is not
        // itself 65,519 bytes.
        assert_eq!(MAX_NOISE_MESSAGE_BYTES, 65_535);
        assert_eq!(NOISE_TAG_BYTES, 16);
        assert_eq!(MAX_NOISE_PLAINTEXT_BYTES, 65_519);
        assert_eq!(MAX_BINARY_TRANSFER_PLAINTEXT_BYTES, 65_519);
        let tail_len = exact_fill_tail_len("transfer-1", 4096, usize::MAX).unwrap();
        let full = piece(vec![0x5a; tail_len]);
        let plaintext = full.encode_plaintext().unwrap();
        assert_eq!(plaintext.len(), MAX_BINARY_TRANSFER_PLAINTEXT_BYTES);
        assert_eq!(
            plaintext.len() + NOISE_TAG_BYTES,
            MAX_NOISE_MESSAGE_BYTES,
            "a full piece encrypts to exactly one maximum Noise wire message"
        );
        assert!(tail_len < MAX_BINARY_TRANSFER_PLAINTEXT_BYTES);
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&plaintext).unwrap(),
            full
        );
        // One tail byte more is plaintext cap + 1 and
        // refuses at encode; the same oversize plaintext
        // refuses at decode even with a matching length.
        assert_eq!(
            piece(vec![0; tail_len + 1]).encode_plaintext(),
            Err(BinaryTransferError::Malformed)
        );
        let mut oversize = plaintext.clone();
        oversize.push(0);
        assert_eq!(oversize.len(), MAX_BINARY_TRANSFER_PLAINTEXT_BYTES + 1);
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&oversize),
            Err(BinaryTransferError::Malformed)
        );
        // Ragged final piece of a client chunk: any tail
        // size below the fill is a whole piece, and the
        // sizing helper returns the remainder untouched.
        assert_eq!(
            exact_fill_tail_len("transfer-1", 4096, 12_345),
            Some(12_345)
        );
        let ragged = piece(vec![0xa5; 12345]);
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&ragged.encode_plaintext().unwrap()).unwrap(),
            ragged
        );
        // Empty tails never encode and never size.
        assert_eq!(
            piece(Vec::new()).encode_plaintext(),
            Err(BinaryTransferError::Malformed)
        );
        assert_eq!(exact_fill_tail_len("transfer-1", 4096, 0), None);
        assert_eq!(exact_fill_tail_len("", 4096, 10), None);
    }

    #[test]
    fn exact_fill_sizing_solves_length_digit_circularity() {
        // Across transfer IDs and offsets (envelope sizes),
        // a full piece always fills the 65,519-byte
        // plaintext exactly: header + envelope + tail, with
        // the envelope length field naming the tail itself.
        for (transfer_id, offset) in [
            ("t", 0_u64),
            ("transfer-1", 4096),
            ("transfer-1", 4_194_304),
            ("transfer-1", u64::MAX - 1),
            (&"x".repeat(200), 65_519),
        ] {
            let tail_len = exact_fill_tail_len(transfer_id, offset, 4 * 1024 * 1024).unwrap();
            let piece = BinaryTransferPiece {
                transfer_id: transfer_id.to_owned(),
                offset,
                data: vec![0x3c; tail_len],
            };
            let plaintext = piece.encode_plaintext().unwrap();
            assert_eq!(
                plaintext.len(),
                MAX_BINARY_TRANSFER_PLAINTEXT_BYTES,
                "id len {} offset {offset}",
                transfer_id.len()
            );
            // One more tail byte would not fit: the fill is
            // maximal, not merely within the cap.
            let bigger = BinaryTransferPiece {
                data: vec![0x3c; tail_len + 1],
                ..piece.clone()
            };
            assert_eq!(
                bigger.encode_plaintext(),
                Err(BinaryTransferError::Malformed)
            );
        }
        // Digit boundary: tune the transfer ID so the fill
        // lands just under a power of ten, where assuming
        // the wrong `length` digit count would size the
        // tail one byte off in either direction. Whatever
        // the ID length, the encoded piece must be exact.
        for id_len in 1..=120_usize {
            let transfer_id = "y".repeat(id_len);
            let tail_len = exact_fill_tail_len(&transfer_id, 0, usize::MAX).unwrap();
            let piece = BinaryTransferPiece {
                transfer_id,
                offset: 0,
                data: vec![0; tail_len],
            };
            assert_eq!(
                piece.encode_plaintext().unwrap().len(),
                MAX_BINARY_TRANSFER_PLAINTEXT_BYTES,
                "id len {id_len} tail {tail_len}"
            );
        }
        // An envelope over the 1 KiB cap sizes nothing.
        assert_eq!(exact_fill_tail_len(&"z".repeat(2000), 0, usize::MAX), None);
    }

    #[test]
    fn envelope_at_cap_decodes_and_over_cap_refuses() {
        // Pad the envelope JSON with trailing whitespace to
        // exactly the cap; serde accepts it, the cap is on
        // framed bytes, not on field content.
        let mut envelope =
            br#"{"type":"binary-transfer","transfer_id":"t","offset":0,"length":1}"#.to_vec();
        envelope.resize(MAX_BINARY_TRANSFER_ENVELOPE_BYTES, b' ');
        let decoded = BinaryTransferPiece::decode_plaintext(&framed(&envelope, b"x")).unwrap();
        assert_eq!(decoded.data, b"x");
        // A maximum envelope leaves a 64,492-byte tail in a
        // full 65,519-byte plaintext (3 + 1,024 + 64,492),
        // and one tail byte more refuses as cap + 1.
        let max_tail = MAX_BINARY_TRANSFER_PLAINTEXT_BYTES
            - BINARY_TRANSFER_HEADER_LEN_BYTES
            - MAX_BINARY_TRANSFER_ENVELOPE_BYTES;
        assert_eq!(max_tail, 64_492);
        let mut full_envelope = format!(
            r#"{{"type":"binary-transfer","transfer_id":"t","offset":0,"length":{max_tail}}}"#
        )
        .into_bytes();
        full_envelope.resize(MAX_BINARY_TRANSFER_ENVELOPE_BYTES, b' ');
        let decoded =
            BinaryTransferPiece::decode_plaintext(&framed(&full_envelope, &vec![0; max_tail]))
                .unwrap();
        assert_eq!(decoded.data.len(), max_tail);
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&framed(&full_envelope, &vec![0; max_tail + 1])),
            Err(BinaryTransferError::Malformed)
        );
        envelope.push(b' ');
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&framed(&envelope, b"x")),
            Err(BinaryTransferError::Malformed)
        );
        // Zero envelope length refuses before any parsing.
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&framed(b"", b"x")),
            Err(BinaryTransferError::Malformed)
        );
    }

    #[test]
    fn malformed_pieces_refuse() {
        let good = piece(b"hello".to_vec()).encode_plaintext().unwrap();
        // Wrong prefix byte refuses, including 0x01 and a
        // JSON frame's opening brace.
        for first in [0x01, 0x02, b'{'] {
            let mut wrong = good.clone();
            wrong[0] = first;
            assert_eq!(
                BinaryTransferPiece::decode_plaintext(&wrong),
                Err(BinaryTransferError::Malformed),
                "first byte {first:#04x}"
            );
        }
        // Truncated header, envelope, and tail (the tail
        // truncation is also a length mismatch).
        for cut in [0, 1, 2, 3, 10, good.len() - 1] {
            assert_eq!(
                BinaryTransferPiece::decode_plaintext(&good[..cut]),
                Err(BinaryTransferError::Malformed),
                "cut {cut}"
            );
        }
        // Length mismatch in both directions.
        for envelope in [
            &br#"{"type":"binary-transfer","transfer_id":"t","offset":0,"length":4}"#[..],
            &br#"{"type":"binary-transfer","transfer_id":"t","offset":0,"length":6}"#[..],
            // Wrong type, unknown field, missing field,
            // empty transfer ID, empty tail.
            &br#"{"type":"transfer_chunk","transfer_id":"t","offset":0,"length":5}"#[..],
            &br#"{"type":"binary-transfer","transfer_id":"t","offset":0,"length":5,"data":"AA"}"#[..],
            &br#"{"type":"binary-transfer","transfer_id":"t","offset":0}"#[..],
            &br#"{"type":"binary-transfer","transfer_id":"","offset":0,"length":5}"#[..],
            &br#"{"type":"binary-transfer","transfer_id":"t","offset":0,"length":0}"#[..],
        ] {
            let tail: &[u8] = if envelope.ends_with(b"\"length\":0}") {
                b""
            } else {
                b"hello"
            };
            assert_eq!(
                BinaryTransferPiece::decode_plaintext(&framed(envelope, tail)),
                Err(BinaryTransferError::Malformed),
                "{}",
                String::from_utf8_lossy(envelope)
            );
        }
        // A tail that pushes the plaintext past 65,519
        // bytes refuses even with a matching length.
        let envelope = format!(
            r#"{{"type":"binary-transfer","transfer_id":"t","offset":0,"length":{MAX_BINARY_TRANSFER_PLAINTEXT_BYTES}}}"#
        );
        assert_eq!(
            BinaryTransferPiece::decode_plaintext(&framed(
                envelope.as_bytes(),
                &vec![0; MAX_BINARY_TRANSFER_PLAINTEXT_BYTES]
            )),
            Err(BinaryTransferError::Malformed)
        );
    }
}
