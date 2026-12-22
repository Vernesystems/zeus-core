//! Pure-Rust RFC 6330 RaptorQ forward error correction with `AK1\0` MTU-1400 framing and
//! per-block BLAKE3 Merkle verification.
//!
//! Designed for unidirectional (`AIRKISS-RX`) optical data diodes and lossy multicast/UDP transfers
//! where no acknowledgement or retransmission channel exists:
//!
//! * [`frame`]: wire encoding/decoding for `AK1\0` MTU-1400 symbol frames with CRC32C protection.
//! * [`merkle`]: domain-separated binary BLAKE3 Merkle trees and O(log N) per-block inclusion proofs.
//! * [`codec`]: streaming RFC 6330 RaptorQ source-block encoder/decoder verifying every decoded
//!   block against its Merkle leaf proof before releasing bytes.

#![forbid(unsafe_code)]

pub mod codec;
pub mod frame;
pub mod merkle;

pub use codec::{
    BlockDecoder, BlockEncoder, DEFAULT_BLOCK_SIZE, DEFAULT_MAX_BUNDLE_BYTES,
    DEFAULT_REPAIR_OVERHEAD_PCT, FecConfig, MAX_BLOCK_SIZE, MAX_SOURCE_SYMBOLS, StreamDecoder,
    StreamEncoder,
};
pub use frame::{
    AK1_HEADER_BYTES, AK1_MAGIC, AK1_TRAILER_BYTES, Ak1Frame, DEFAULT_MTU, DEFAULT_SYMBOL_SIZE,
    MAX_SYMBOL_SIZE,
};
pub use merkle::{BlockMerkleProof, BlockMerkleTree, block_leaf_hash};

/// Errors produced by FEC framing, decoding, or block authentication.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FecError {
    /// Configuration parameters are outside safe MTU or protocol bounds.
    #[error("invalid transfer recovery configuration: {0}")]
    InvalidConfig(&'static str),
    /// Wire packet failed length, magic, or checksum checks.
    #[error("corrupted or malformed transfer packet: {0}")]
    MalformedFrame(&'static str),
    /// Packet belongs to a different bundle or unexpected source block.
    #[error("packet does not belong to this transfer session")]
    SessionMismatch,
    /// Decoded source block failed BLAKE3 Merkle proof verification.
    #[error("decoded block failed integrity verification")]
    MerkleVerificationFailed,
    /// Too many blocks or payload exceeds addressing bounds.
    #[error("transfer exceeds maximum block count")]
    BlockLimitExceeded,
}

/// Result alias for `zeus-fec`.
pub type FecResult<T> = Result<T, FecError>;
