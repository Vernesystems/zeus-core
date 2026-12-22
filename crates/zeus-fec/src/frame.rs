//! `AK1\0` MTU-1400 wire framing with CRC32C packet integrity verification.
//!
//! Layout (`20 + payload_len + 4 <= 1400` bytes):
//!
//! ```text
//! [0..4]   magic: "AK1\0" (4 B)
//! [4..12]  bundle_hash_prefix (8 B)
//! [12..14] sbn: u16 LE (source block number)
//! [14..18] esi: u32 LE (encoding symbol id)
//! [18..20] payload_len: u16 LE
//! [20..20+L] symbol_bytes (L bytes)
//! [20+L..24+L] crc32c: u32 LE over bytes [0..20+L]
//! ```

use crate::{FecError, FecResult};

/// Wire magic prefix for `AIRKISS/1` FEC frames.
pub const AK1_MAGIC: [u8; 4] = *b"AK1\0";
/// Fixed header size in bytes.
pub const AK1_HEADER_BYTES: usize = 20;
/// Trailing CRC32C checksum size in bytes.
pub const AK1_TRAILER_BYTES: usize = 4;
/// Default safe UDP payload MTU (1400 bytes, safe across IPv4/IPv6/VLAN/tunnel links).
pub const DEFAULT_MTU: usize = 1400;
/// Maximum symbol payload that fits inside [`DEFAULT_MTU`] (1376 bytes).
pub const MAX_SYMBOL_SIZE: u16 = (DEFAULT_MTU - AK1_HEADER_BYTES - AK1_TRAILER_BYTES) as u16;
/// Default RaptorQ symbol size (1360 bytes; 8-byte aligned and comfortably below MTU-1400).
pub const DEFAULT_SYMBOL_SIZE: u16 = 1360;

/// One MTU-safe `AK1\0` encoded symbol packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ak1Frame {
    /// First 8 bytes of the transfer's root BLAKE3 digest.
    pub bundle_hash_prefix: [u8; 8],
    /// Source Block Number (0..=65535).
    pub sbn: u16,
    /// RFC 6330 Encoding Symbol Identifier (systematic symbols `< K`, repair symbols `>= K`).
    pub esi: u32,
    /// Raw RaptorQ symbol bytes.
    pub symbol: Vec<u8>,
}

impl Ak1Frame {
    /// Encodes the frame into wire bytes with trailing CRC32C, enforcing the MTU-1400 ceiling.
    pub fn encode(&self) -> FecResult<Vec<u8>> {
        if self.symbol.is_empty() || self.symbol.len() > usize::from(MAX_SYMBOL_SIZE) {
            return Err(FecError::MalformedFrame("symbol size exceeds MTU ceiling"));
        }
        let payload_len = self.symbol.len() as u16;
        let total = AK1_HEADER_BYTES + self.symbol.len() + AK1_TRAILER_BYTES;
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&AK1_MAGIC);
        out.extend_from_slice(&self.bundle_hash_prefix);
        out.extend_from_slice(&self.sbn.to_le_bytes());
        out.extend_from_slice(&self.esi.to_le_bytes());
        out.extend_from_slice(&payload_len.to_le_bytes());
        out.extend_from_slice(&self.symbol);
        let crc = crc32c::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Decodes and CRC32C-verifies a single wire datagram.
    pub fn decode(bytes: &[u8]) -> FecResult<Self> {
        let min_len = AK1_HEADER_BYTES + 1 + AK1_TRAILER_BYTES;
        if bytes.len() < min_len || bytes.len() > DEFAULT_MTU {
            return Err(FecError::MalformedFrame("frame length outside MTU bounds"));
        }
        if bytes[0..4] != AK1_MAGIC {
            return Err(FecError::MalformedFrame("invalid AK1 magic"));
        }
        let payload_len = u16::from_le_bytes([bytes[18], bytes[19]]) as usize;
        let expected_total = AK1_HEADER_BYTES + payload_len + AK1_TRAILER_BYTES;
        if payload_len == 0 || bytes.len() != expected_total {
            return Err(FecError::MalformedFrame("declared payload length mismatch"));
        }
        let body_end = AK1_HEADER_BYTES + payload_len;
        let expected_crc = u32::from_le_bytes(bytes[body_end..expected_total].try_into().unwrap());
        let computed_crc = crc32c::crc32c(&bytes[..body_end]);
        if computed_crc != expected_crc {
            return Err(FecError::MalformedFrame("CRC32C integrity check failed"));
        }
        let mut bundle_hash_prefix = [0u8; 8];
        bundle_hash_prefix.copy_from_slice(&bytes[4..12]);
        let sbn = u16::from_le_bytes([bytes[12], bytes[13]]);
        let esi = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        let symbol = bytes[AK1_HEADER_BYTES..body_end].to_vec();
        Ok(Self {
            bundle_hash_prefix,
            sbn,
            esi,
            symbol,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ak1_frame_round_trips_and_rejects_corruption_or_mtu_overrun() {
        let frame = Ak1Frame {
            bundle_hash_prefix: [1, 2, 3, 4, 5, 6, 7, 8],
            sbn: 42,
            esi: 1024,
            symbol: vec![0xAB; usize::from(DEFAULT_SYMBOL_SIZE)],
        };
        let wire = frame.encode().unwrap();
        assert!(wire.len() <= DEFAULT_MTU);
        assert_eq!(Ak1Frame::decode(&wire).unwrap(), frame);

        // Single bit flip in payload rejected by CRC32C.
        let mut corrupted = wire.clone();
        corrupted[40] ^= 0x01;
        assert!(matches!(
            Ak1Frame::decode(&corrupted),
            Err(FecError::MalformedFrame(_))
        ));

        // Single bit flip in header rejected by CRC32C.
        let mut hdr_corrupt = wire.clone();
        hdr_corrupt[13] ^= 0x80;
        assert!(matches!(
            Ak1Frame::decode(&hdr_corrupt),
            Err(FecError::MalformedFrame(_))
        ));

        // Wrong magic rejected.
        let mut bad_magic = wire;
        bad_magic[0] = b'X';
        assert!(Ak1Frame::decode(&bad_magic).is_err());

        // Oversized symbol exceeds MTU-1400 ceiling.
        let oversized = Ak1Frame {
            bundle_hash_prefix: [0; 8],
            sbn: 0,
            esi: 0,
            symbol: vec![0; usize::from(MAX_SYMBOL_SIZE) + 1],
        };
        assert!(oversized.encode().is_err());
    }
}
