//! Channel frame chunk sizing.
//!
//! Base64url expands data by 4/3; chunk raw bytes so the encoded
//! frame stays under the 32 KiB plaintext cap.

/// Raw bytes per chunk: 18 KiB encodes to 24 KiB base64url,
/// leaving room for frame JSON overhead.
pub const CHUNK_RAW_BYTES: usize = 18 * 1024;
