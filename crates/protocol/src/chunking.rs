//! Channel frame chunk sizing.
//!
//! Base64url expands data by 4/3; chunk raw bytes so the encoded
//! frame stays under the 32 KiB plaintext cap.

/// Raw bytes per chunk: 18 KiB encodes to 24 KiB base64url,
/// leaving room for frame JSON overhead.
pub const CHUNK_RAW_BYTES: usize = 18 * 1024;

/// Longest unpadded-base64url `data` string a JSON
/// stream chunk may carry: the encoding of
/// [`CHUNK_RAW_BYTES`] raw bytes. Stream chunks are
/// the only JSON frames carrying base64url data;
/// transfer pieces travel binary and fill one maximum
/// Noise plaintext instead (#830, #831, #834).
pub const MAX_CHUNK_DATA_CHARS: usize = CHUNK_RAW_BYTES.div_ceil(3) * 4;

#[cfg(test)]
mod tests {
    use super::MAX_CHUNK_DATA_CHARS;

    #[test]
    fn chunk_data_char_cap_matches_raw_cap_encoding() {
        // 18 KiB raw encodes to exactly 24 KiB unpadded
        // base64url; one raw byte more needs more chars.
        assert_eq!(MAX_CHUNK_DATA_CHARS, 24 * 1024);
    }
}
