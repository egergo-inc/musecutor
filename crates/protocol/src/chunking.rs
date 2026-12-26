//! Split payloads to fit channel frame caps.
//!
//! Base64url expands data by 4/3; chunk raw bytes so the encoded
//! frame stays under the 32 KiB plaintext cap.

/// Raw bytes per chunk: 23 KiB encodes to about 30.7 KiB
/// base64url, leaving over 1 KiB of the 32 KiB frame cap for
/// frame JSON overhead (type tag, identifiers, offset) with
/// worst-case identifier and offset widths; 24 KiB raw would
/// encode to the full 32 KiB cap before any overhead. A
/// channel test verifies maximum-size stream and transfer
/// frames serialize under the cap (#500).
pub const CHUNK_RAW_BYTES: usize = 23 * 1024;

/// Split `data` into frame-sized raw chunks. Empty input yields
/// one empty chunk so receivers see an explicit end.
#[must_use]
pub fn split_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return vec![&[]];
    }
    data.chunks(CHUNK_RAW_BYTES).collect()
}

#[cfg(test)]
mod tests {
    use super::{CHUNK_RAW_BYTES, split_chunks};

    #[test]
    fn splits_and_handles_empty() {
        assert_eq!(split_chunks(&[]).len(), 1);
        let data = vec![7_u8; CHUNK_RAW_BYTES * 2 + 5];
        let chunks = split_chunks(&data);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[2].len(), 5);
        assert_eq!(chunks.concat(), data);
    }
}
