//! RFC 6330 RaptorQ streaming source-block encoder and decoder with per-block BLAKE3 Merkle checks.

use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation, PayloadId};
use std::collections::BTreeSet;
use zeus_types::Hex256;

use crate::frame::{Ak1Frame, DEFAULT_SYMBOL_SIZE, MAX_SYMBOL_SIZE};
use crate::merkle::{BlockMerkleProof, BlockMerkleTree, block_leaf_hash};
use crate::{FecError, FecResult};

/// Default source block size (4 MiB, aligned with `ZEUSAB2` chunks).
pub const DEFAULT_BLOCK_SIZE: usize = 4 * 1024 * 1024;
/// Maximum permitted source block size (16 MiB).
pub const MAX_BLOCK_SIZE: usize = 16 * 1024 * 1024;
/// RFC 6330 maximum source symbols (`K`) per source block.
pub const MAX_SOURCE_SYMBOLS: u64 = 56_403;
/// Default maximum reconstructed bundle size in bytes (512 MiB).
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;
/// Default RaptorQ repair symbol overhead percentage (15%).
pub const DEFAULT_REPAIR_OVERHEAD_PCT: u8 = 15;
/// RFC 6330 symbol alignment in bytes.
const SYMBOL_ALIGNMENT: u8 = 8;

/// Configurable RFC 6330 RaptorQ parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecConfig {
    /// MTU-safe symbol payload size in bytes (must be a multiple of 8 and <= [`MAX_SYMBOL_SIZE`]).
    pub symbol_size: u16,
    /// Extra repair symbols generated per source block as a percentage of systematic symbols (default 15%).
    pub repair_overhead_pct: u8,
    /// Minimum extra repair symbols per small block so short blocks still tolerate burst drops.
    pub min_repair_symbols: u32,
    /// Source block size in bytes for streaming multi-block transfers (default 4 MiB).
    pub block_size: usize,
}

impl Default for FecConfig {
    fn default() -> Self {
        Self {
            symbol_size: DEFAULT_SYMBOL_SIZE,
            repair_overhead_pct: DEFAULT_REPAIR_OVERHEAD_PCT,
            min_repair_symbols: 4,
            block_size: DEFAULT_BLOCK_SIZE,
        }
    }
}

impl FecConfig {
    /// Validates parameters against RFC 6330 and MTU-1400 limits.
    pub fn validate(&self) -> FecResult<()> {
        if self.symbol_size == 0
            || self.symbol_size > MAX_SYMBOL_SIZE
            || !self.symbol_size.is_multiple_of(u16::from(SYMBOL_ALIGNMENT))
        {
            return Err(FecError::InvalidConfig(
                "symbol_size must be a non-zero multiple of 8 within MTU-1400",
            ));
        }
        if self.block_size == 0 || self.block_size > MAX_BLOCK_SIZE {
            return Err(FecError::InvalidConfig(
                "block_size must be between 1 byte and 16 MiB",
            ));
        }
        let max_k = (self.block_size as u64).div_ceil(u64::from(self.symbol_size));
        if max_k == 0 || max_k > MAX_SOURCE_SYMBOLS {
            return Err(FecError::InvalidConfig(
                "block_size and symbol_size exceed RFC 6330 source symbol limit",
            ));
        }
        if self.repair_overhead_pct > 200 {
            return Err(FecError::InvalidConfig(
                "repair_overhead_pct must be at most 200",
            ));
        }
        Ok(())
    }

    /// Computes how many repair symbols to generate for a block of `block_len` bytes.
    #[must_use]
    pub fn repair_symbol_count(&self, block_len: usize) -> u32 {
        let k = block_len.div_ceil(usize::from(self.symbol_size)) as u64;
        let pct_repair = k
            .saturating_mul(u64::from(self.repair_overhead_pct))
            .div_ceil(100);
        let pct_u32 = u32::try_from(pct_repair).unwrap_or(u32::MAX);
        if self.repair_overhead_pct == 0 {
            0
        } else {
            pct_u32.max(self.min_repair_symbols)
        }
    }
}

fn block_oti(block_len: u64, symbol_size: u16) -> ObjectTransmissionInformation {
    // One RFC 6330 source block per `BlockEncoder`; our `AK1\0` header carries the full 16-bit SBN.
    ObjectTransmissionInformation::new(block_len, symbol_size, 1, 1, SYMBOL_ALIGNMENT)
}

/// Encodes a single source block into MTU-1400 `AK1\0` systematic + repair frames.
#[derive(Debug, Clone)]
pub struct BlockEncoder {
    config: FecConfig,
    bundle_hash_prefix: [u8; 8],
}

impl BlockEncoder {
    /// Creates a block encoder for a transfer identified by `bundle_hash_prefix`.
    pub fn new(bundle_hash_prefix: [u8; 8], config: FecConfig) -> FecResult<Self> {
        config.validate()?;
        Ok(Self {
            config,
            bundle_hash_prefix,
        })
    }

    /// Encodes one non-empty source block (`sbn`, `block_data`) into systematic + repair `Ak1Frame`s.
    pub fn encode_block(&self, sbn: u16, block_data: &[u8]) -> FecResult<Vec<Ak1Frame>> {
        if block_data.is_empty() || block_data.len() > self.config.block_size {
            return Err(FecError::InvalidConfig("source block length out of bounds"));
        }
        let oti = block_oti(block_data.len() as u64, self.config.symbol_size);
        let encoder = Encoder::new(block_data, oti);
        let repair_count = self.config.repair_symbol_count(block_data.len());
        let packets = encoder.get_encoded_packets(repair_count);
        let mut frames = Vec::with_capacity(packets.len());
        for pkt in packets {
            let (pid, data) = pkt.split();
            frames.push(Ak1Frame {
                bundle_hash_prefix: self.bundle_hash_prefix,
                sbn,
                esi: pid.encoding_symbol_id(),
                symbol: data,
            });
        }
        Ok(frames)
    }

    /// Returns the 12-byte RFC 6330 OTI (`common[8]`, `scheme[4]`) for a block of `block_len` bytes.
    #[must_use]
    pub fn oti_bytes(&self, block_len: u64) -> ([u8; 8], [u8; 4]) {
        let raw = block_oti(block_len, self.config.symbol_size).serialize();
        let mut common = [0u8; 8];
        let mut scheme = [0u8; 4];
        common.copy_from_slice(&raw[0..8]);
        scheme.copy_from_slice(&raw[8..12]);
        (common, scheme)
    }
}

/// How a decoded source block is authenticated upon rank-K reconstruction.
#[derive(Debug, Clone)]
pub enum BlockAuth {
    /// Direct expected BLAKE3 leaf digest for this block.
    Leaf(Hex256),
    /// O(log N) Merkle inclusion proof verified against `root`.
    MerkleProof {
        /// Merkle inclusion proof for this block's SBN.
        proof: BlockMerkleProof,
        /// Expected bundle-wide Merkle root digest.
        root: Hex256,
    },
}

impl BlockAuth {
    fn verify(&self, sbn: u16, bytes: &[u8]) -> bool {
        match self {
            Self::Leaf(expected) => block_leaf_hash(sbn, bytes) == *expected,
            Self::MerkleProof { proof, root } => proof.verify(sbn, bytes, *root),
        }
    }
}

/// Reconstructs and authenticates a single source block from unordered/lossy `AK1\0` frames.
pub struct BlockDecoder {
    bundle_hash_prefix: [u8; 8],
    sbn: u16,
    symbol_size: u16,
    max_seen_esis: usize,
    decoder: Decoder,
    auth: BlockAuth,
    seen_esis: BTreeSet<u32>,
    decoded: Option<Vec<u8>>,
}

impl BlockDecoder {
    /// Creates a decoder for source block `sbn` of exact byte length `block_len`.
    pub fn new(
        bundle_hash_prefix: [u8; 8],
        sbn: u16,
        block_len: u64,
        symbol_size: u16,
        auth: BlockAuth,
    ) -> FecResult<Self> {
        if block_len == 0
            || block_len > MAX_BLOCK_SIZE as u64
            || symbol_size == 0
            || symbol_size > MAX_SYMBOL_SIZE
            || !symbol_size.is_multiple_of(u16::from(SYMBOL_ALIGNMENT))
        {
            return Err(FecError::InvalidConfig("invalid block decoder parameters"));
        }
        let k = block_len.div_ceil(u64::from(symbol_size));
        if k == 0 || k > MAX_SOURCE_SYMBOLS {
            return Err(FecError::InvalidConfig(
                "source block exceeds RFC 6330 symbol limit",
            ));
        }
        let k_usize = usize::try_from(k)
            .map_err(|_| FecError::InvalidConfig("source block symbol count overflow"))?;
        let max_seen_esis = k_usize.max(1).saturating_mul(4).saturating_add(64);
        let oti = block_oti(block_len, symbol_size);
        Ok(Self {
            bundle_hash_prefix,
            sbn,
            symbol_size,
            max_seen_esis,
            decoder: Decoder::new(oti),
            auth,
            seen_esis: BTreeSet::new(),
            decoded: None,
        })
    }

    /// Feeds one CRC-verified `Ak1Frame` into the RFC 6330 RaptorQ decoder.
    ///
    /// Ignores duplicate ESIs safely and bounds the number of distinct unseen ESIs accepted per
    /// block so hostile ESI floods cannot exhaust memory. As soon as rank-K is reached,
    /// immediately authenticates the reconstructed block via [`BlockAuth`] before returning
    /// `Ok(Some(bytes))`.
    pub fn push_frame(&mut self, frame: Ak1Frame) -> FecResult<Option<Vec<u8>>> {
        if frame.bundle_hash_prefix != self.bundle_hash_prefix || frame.sbn != self.sbn {
            return Err(FecError::SessionMismatch);
        }
        if frame.symbol.len() != usize::from(self.symbol_size) {
            return Err(FecError::MalformedFrame(
                "symbol payload length does not match block symbol_size",
            ));
        }
        if self.decoded.is_some() {
            return Ok(None);
        }
        if self.seen_esis.contains(&frame.esi) {
            return Ok(None);
        }
        if self.seen_esis.len() >= self.max_seen_esis {
            return Err(FecError::MalformedFrame(
                "source block exceeded distinct symbol ceiling",
            ));
        }
        self.seen_esis.insert(frame.esi);
        let packet = EncodingPacket::new(PayloadId::new(0, frame.esi), frame.symbol);
        if let Some(bytes) = self.decoder.decode(packet) {
            if !self.auth.verify(self.sbn, &bytes) {
                return Err(FecError::MerkleVerificationFailed);
            }
            self.decoded = Some(bytes.clone());
            return Ok(Some(bytes));
        }
        Ok(None)
    }

    /// True once this source block has decoded and passed BLAKE3 Merkle authentication.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.decoded.is_some()
    }

    /// Number of unique symbols accepted so far.
    #[must_use]
    pub fn symbols_received(&self) -> usize {
        self.seen_esis.len()
    }
}

/// Summary metadata for a multi-block FEC stream (carried in `AIRKISS-RX` session headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamManifest {
    /// Total stream bytes across all source blocks.
    pub total_bytes: u64,
    /// Configured source block size (last block may be smaller).
    pub block_size: u32,
    /// MTU-safe symbol size in bytes.
    pub symbol_size: u16,
    /// Total number of source blocks.
    pub num_blocks: u16,
    /// Root BLAKE3 Merkle digest over all source-block leaves.
    pub root_merkle_blake3: Hex256,
    /// Ordered per-block BLAKE3 leaf digests (enables O(1) verification and Merkle proof building).
    pub block_leaves: Vec<Hex256>,
}

impl StreamManifest {
    /// First 8 bytes of `root_merkle_blake3`, used as `AK1\0` `bundle_hash_prefix`.
    #[must_use]
    pub fn bundle_hash_prefix(&self) -> [u8; 8] {
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&self.root_merkle_blake3.as_bytes()[0..8]);
        prefix
    }

    /// Exact byte length of source block `sbn`.
    #[must_use]
    pub fn block_len(&self, sbn: u16) -> Option<u64> {
        if sbn >= self.num_blocks {
            return None;
        }
        let start = u64::from(sbn).checked_mul(u64::from(self.block_size))?;
        let remaining = self.total_bytes.checked_sub(start)?;
        Some(remaining.min(u64::from(self.block_size)))
    }
}

/// Multi-block streaming RaptorQ encoder emitting `AK1\0` frames and a [`StreamManifest`].
pub struct StreamEncoder {
    config: FecConfig,
}

impl StreamEncoder {
    /// Creates a streaming encoder with `config`.
    pub fn new(config: FecConfig) -> FecResult<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Splits `payload` into `block_size` source blocks, builds the BLAKE3 Merkle tree, and encodes
    /// every block into MTU-1400 `Ak1Frame`s.
    pub fn encode_bytes(&self, payload: &[u8]) -> FecResult<(StreamManifest, Vec<Ak1Frame>)> {
        if payload.is_empty() {
            return Err(FecError::InvalidConfig("cannot FEC-encode empty payload"));
        }
        let chunks: Vec<&[u8]> = payload.chunks(self.config.block_size).collect();
        let num_blocks = u16::try_from(chunks.len()).map_err(|_| FecError::BlockLimitExceeded)?;
        let block_leaves: Vec<Hex256> = chunks
            .iter()
            .enumerate()
            .map(|(i, b)| block_leaf_hash(i as u16, b))
            .collect();
        let tree = BlockMerkleTree::from_leaves(block_leaves.clone());
        let root_merkle_blake3 = tree.root();
        let manifest = StreamManifest {
            total_bytes: payload.len() as u64,
            block_size: self.config.block_size as u32,
            symbol_size: self.config.symbol_size,
            num_blocks,
            root_merkle_blake3,
            block_leaves,
        };
        let block_enc = BlockEncoder::new(manifest.bundle_hash_prefix(), self.config)?;
        let mut all_frames = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let frames = block_enc.encode_block(i as u16, chunk)?;
            all_frames.extend(frames);
        }
        Ok((manifest, all_frames))
    }
}

/// Multi-block streaming RaptorQ decoder reconstructing source blocks independently with per-block
/// Merkle proof verification.
pub struct StreamDecoder {
    manifest: StreamManifest,
    decoders: Vec<BlockDecoder>,
    completed_blocks: Vec<Option<Vec<u8>>>,
    blocks_done: usize,
}

impl StreamDecoder {
    /// Initializes decoders for all source blocks described in `manifest` enforcing
    /// [`DEFAULT_MAX_BUNDLE_BYTES`], binding each block's decoder to a verified O(log N) Merkle
    /// inclusion proof against `manifest.root_merkle_blake3`.
    pub fn new(manifest: StreamManifest) -> FecResult<Self> {
        Self::with_max_bundle_bytes(manifest, DEFAULT_MAX_BUNDLE_BYTES)
    }

    /// Initializes decoders for all source blocks described in `manifest` enforcing a caller-chosen
    /// maximum total bundle size ceiling `max_bundle_bytes`.
    pub fn with_max_bundle_bytes(
        manifest: StreamManifest,
        max_bundle_bytes: u64,
    ) -> FecResult<Self> {
        if max_bundle_bytes == 0
            || manifest.total_bytes == 0
            || manifest.total_bytes > max_bundle_bytes
        {
            return Err(FecError::InvalidConfig(
                "stream total_bytes exceeds bundle ceiling or is empty",
            ));
        }
        if usize::try_from(manifest.total_bytes).is_err() {
            return Err(FecError::InvalidConfig(
                "stream total_bytes exceeds addressable memory",
            ));
        }
        if manifest.block_size == 0 || (manifest.block_size as usize) > MAX_BLOCK_SIZE {
            return Err(FecError::InvalidConfig(
                "stream block_size must be between 1 byte and 16 MiB",
            ));
        }
        if manifest.symbol_size == 0
            || manifest.symbol_size > MAX_SYMBOL_SIZE
            || !manifest
                .symbol_size
                .is_multiple_of(u16::from(SYMBOL_ALIGNMENT))
        {
            return Err(FecError::InvalidConfig(
                "stream symbol_size is outside RFC 6330 / MTU-1400 bounds",
            ));
        }
        if manifest.num_blocks == 0
            || manifest.block_leaves.len() != usize::from(manifest.num_blocks)
        {
            return Err(FecError::InvalidConfig("inconsistent stream manifest"));
        }
        let mut block_lengths = Vec::with_capacity(usize::from(manifest.num_blocks));
        let mut total_sum = 0u64;
        for sbn in 0..manifest.num_blocks {
            let block_len = manifest
                .block_len(sbn)
                .ok_or(FecError::InvalidConfig("missing block length"))?;
            if block_len == 0 || block_len > MAX_BLOCK_SIZE as u64 {
                return Err(FecError::InvalidConfig("source block length out of bounds"));
            }
            if block_len.div_ceil(u64::from(manifest.symbol_size)) > MAX_SOURCE_SYMBOLS {
                return Err(FecError::InvalidConfig(
                    "source block exceeds RFC 6330 symbol limit",
                ));
            }
            total_sum = total_sum
                .checked_add(block_len)
                .ok_or(FecError::InvalidConfig("stream total_bytes overflow"))?;
            block_lengths.push(block_len);
        }
        if total_sum != manifest.total_bytes {
            return Err(FecError::InvalidConfig(
                "stream total_bytes does not equal sum of source block lengths",
            ));
        }
        let tree = BlockMerkleTree::from_leaves(manifest.block_leaves.clone());
        if tree.root() != manifest.root_merkle_blake3 {
            return Err(FecError::MerkleVerificationFailed);
        }
        let prefix = manifest.bundle_hash_prefix();
        let mut decoders = Vec::with_capacity(usize::from(manifest.num_blocks));
        for (sbn, block_len) in block_lengths.into_iter().enumerate() {
            let sbn_u16 = sbn as u16;
            let proof = tree.proof(sbn).ok_or(FecError::MerkleVerificationFailed)?;
            decoders.push(BlockDecoder::new(
                prefix,
                sbn_u16,
                block_len,
                manifest.symbol_size,
                BlockAuth::MerkleProof {
                    proof,
                    root: manifest.root_merkle_blake3,
                },
            )?);
        }
        let num = usize::from(manifest.num_blocks);
        Ok(Self {
            manifest,
            decoders,
            completed_blocks: vec![None; num],
            blocks_done: 0,
        })
    }

    /// Feeds one wire datagram (`AK1\0`), returning `Ok(Some((sbn, block_bytes)))` the instant a
    /// source block completes decoding and passes BLAKE3 Merkle proof verification.
    pub fn push_wire_packet(&mut self, datagram: &[u8]) -> FecResult<Option<(u16, Vec<u8>)>> {
        let frame = Ak1Frame::decode(datagram)?;
        self.push_frame(frame)
    }

    /// Feeds one decoded [`Ak1Frame`].
    pub fn push_frame(&mut self, frame: Ak1Frame) -> FecResult<Option<(u16, Vec<u8>)>> {
        let sbn = frame.sbn;
        let idx = usize::from(sbn);
        let decoder = self
            .decoders
            .get_mut(idx)
            .ok_or(FecError::SessionMismatch)?;
        if let Some(block) = decoder.push_frame(frame)? {
            self.completed_blocks[idx] = Some(block.clone());
            self.blocks_done += 1;
            return Ok(Some((sbn, block)));
        }
        Ok(None)
    }

    /// True once every source block has been decoded and verified.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.blocks_done == usize::from(self.manifest.num_blocks)
    }

    /// Number of verified source blocks decoded so far.
    #[must_use]
    pub fn blocks_completed(&self) -> usize {
        self.blocks_done
    }

    /// Concatenates all verified blocks in order once [`Self::is_complete`] is true.
    pub fn assemble(&self) -> Option<Vec<u8>> {
        if !self.is_complete() {
            return None;
        }
        let total = usize::try_from(self.manifest.total_bytes).ok()?;
        let mut out = Vec::with_capacity(total);
        for block in &self.completed_blocks {
            out.extend_from_slice(block.as_ref()?);
        }
        if out.len() != total {
            return None;
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64 PRNG so loss/reorder tests are 100% reproducible.
    struct DetRng(u64);
    impl DetRng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[test]
    fn lossless_recovery_under_12_percent_drop_reorder_and_duplicates_with_zero_return_path() {
        // Multi-block payload (3 blocks of 64 KiB + partial 17 KiB tail = 209 KiB).
        let payload: Vec<u8> = (0..(3 * 64 * 1024 + 17_321))
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let config = FecConfig {
            symbol_size: DEFAULT_SYMBOL_SIZE,
            repair_overhead_pct: 20, // 20% overhead cleanly absorbs 12% burst drops
            min_repair_symbols: 6,
            block_size: 64 * 1024,
        };
        let encoder = StreamEncoder::new(config).unwrap();
        let (manifest, frames) = encoder.encode_bytes(&payload).unwrap();
        assert_eq!(manifest.num_blocks, 4);

        // Serialize to wire MTU-1400 packets.
        let mut wire_packets: Vec<Vec<u8>> = frames
            .iter()
            .map(|f| {
                let w = f.encode().unwrap();
                assert!(w.len() <= crate::DEFAULT_MTU);
                w
            })
            .collect();

        // Deterministically reorder first (Fisher-Yates), then drop 12.5% (1 in 8 packets)
        // across both systematic and repair symbols, and inject duplicate packets.
        let mut rng = DetRng(0x5EED_CAFE_1234_5678);
        for i in (1..wire_packets.len()).rev() {
            let j = (rng.next() as usize) % (i + 1);
            wire_packets.swap(i, j);
        }
        let original_count = wire_packets.len();
        let mut kept = Vec::with_capacity(original_count);
        for (i, pkt) in wire_packets.into_iter().enumerate() {
            if i % 8 != 0 {
                kept.push(pkt);
            }
        }
        let wire_packets = {
            let mut v = kept;
            // Duplicate 5 packets.
            for i in 0..5 {
                let dup = v[i].clone();
                v.push(dup);
            }
            v
        };
        let dropped = original_count - (wire_packets.len() - 5);
        assert!(
            dropped * 100 >= original_count * 12,
            "must drop at least 12% of packets (dropped {dropped} of {original_count})"
        );

        // Decode with zero return packets.
        let mut decoder = StreamDecoder::new(manifest).unwrap();
        let mut decoded_blocks = 0usize;
        for pkt in &wire_packets {
            if let Some((_sbn, _bytes)) = decoder.push_wire_packet(pkt).unwrap() {
                decoded_blocks += 1;
            }
        }
        assert!(decoder.is_complete());
        assert_eq!(decoded_blocks, 4);
        assert_eq!(decoder.assemble().unwrap(), payload);
    }

    #[test]
    fn rejects_forged_block_failing_merkle_proof_on_rank_k_decode() {
        let block = vec![0x42u8; 16 * 1024];
        let wrong_leaf = block_leaf_hash(0, &vec![0x99u8; 16 * 1024]);
        let config = FecConfig {
            symbol_size: DEFAULT_SYMBOL_SIZE,
            repair_overhead_pct: DEFAULT_REPAIR_OVERHEAD_PCT,
            min_repair_symbols: 4,
            block_size: 64 * 1024,
        };
        let prefix = [9u8; 8];
        let enc = BlockEncoder::new(prefix, config).unwrap();
        let frames = enc.encode_block(0, &block).unwrap();

        let mut dec = BlockDecoder::new(
            prefix,
            0,
            block.len() as u64,
            config.symbol_size,
            BlockAuth::Leaf(wrong_leaf),
        )
        .unwrap();

        let mut saw_merkle_err = false;
        for f in frames {
            match dec.push_frame(f) {
                Ok(None) => {}
                Ok(Some(_)) => panic!("forged block must never be accepted"),
                Err(FecError::MerkleVerificationFailed) => {
                    saw_merkle_err = true;
                    break;
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(saw_merkle_err);
    }

    #[test]
    fn rejects_unbounded_block_or_bundle_dimensions_and_caps_esi_flood() {
        let leaf = block_leaf_hash(0, &[1u8; 16]);
        let prefix = [1u8; 8];

        // 1. BlockDecoder rejects block_len > 16 MiB and u64::MAX without panicking.
        assert!(matches!(
            BlockDecoder::new(
                prefix,
                0,
                (MAX_BLOCK_SIZE as u64) + 1,
                DEFAULT_SYMBOL_SIZE,
                BlockAuth::Leaf(leaf),
            ),
            Err(FecError::InvalidConfig(_))
        ));
        assert!(matches!(
            BlockDecoder::new(
                prefix,
                0,
                u64::MAX,
                DEFAULT_SYMBOL_SIZE,
                BlockAuth::Leaf(leaf),
            ),
            Err(FecError::InvalidConfig(_))
        ));

        // 2. BlockDecoder rejects K > 56_403 (e.g. 16 MiB with 8-byte symbols -> K = 2_097_152).
        assert!(matches!(
            BlockDecoder::new(prefix, 0, MAX_BLOCK_SIZE as u64, 8, BlockAuth::Leaf(leaf),),
            Err(FecError::InvalidConfig(_))
        ));

        // 3. StreamDecoder rejects u64::MAX total_bytes, inflated total_bytes != sum(block_len),
        //    and values exceeding max_bundle_bytes.
        let tree = BlockMerkleTree::from_leaves(vec![leaf]);
        let root = tree.root();
        let bad_u64_max = StreamManifest {
            total_bytes: u64::MAX,
            block_size: 4096,
            symbol_size: DEFAULT_SYMBOL_SIZE,
            num_blocks: 1,
            root_merkle_blake3: root,
            block_leaves: vec![leaf],
        };
        assert!(matches!(
            StreamDecoder::new(bad_u64_max),
            Err(FecError::InvalidConfig(_))
        ));

        let bad_sum = StreamManifest {
            total_bytes: 8192,
            block_size: 4096,
            symbol_size: DEFAULT_SYMBOL_SIZE,
            num_blocks: 1,
            root_merkle_blake3: root,
            block_leaves: vec![leaf],
        };
        assert!(matches!(
            StreamDecoder::new(bad_sum),
            Err(FecError::InvalidConfig(_))
        ));

        let over_cap = StreamManifest {
            total_bytes: 4096,
            block_size: 4096,
            symbol_size: DEFAULT_SYMBOL_SIZE,
            num_blocks: 1,
            root_merkle_blake3: root,
            block_leaves: vec![leaf],
        };
        assert!(matches!(
            StreamDecoder::with_max_bundle_bytes(over_cap, 2048),
            Err(FecError::InvalidConfig(_))
        ));

        // 4. BlockDecoder::push_frame caps seen_esis against hostile ESI flood.
        //    For block_len = 64, symbol_size = 64 => K = 1 => cap = 4 * 1 + 64 = 68.
        //    Feed high repair ESIs (linearly dependent all-zero symbols never reach rank-K).
        let mut dec = BlockDecoder::new(prefix, 0, 64, 64, BlockAuth::Leaf(leaf)).unwrap();
        let mut hit_cap = false;
        for esi in 10_000u32..10_200u32 {
            let frame = Ak1Frame {
                bundle_hash_prefix: prefix,
                sbn: 0,
                esi,
                symbol: vec![0u8; 64],
            };
            match dec.push_frame(frame) {
                Ok(None) => {}
                Ok(Some(_)) => panic!("all-zero repair flood should not authenticate"),
                Err(FecError::MalformedFrame(_)) => {
                    hit_cap = true;
                    break;
                }
                Err(FecError::MerkleVerificationFailed) => {
                    // If RaptorQ ever solved rank-K on all-zero data, Merkle rejected it; keep
                    // verifying cap stays strictly bounded.
                    assert!(dec.symbols_received() <= 68);
                }
                Err(other) => panic!("unexpected error: {other}"),
            }
        }
        assert!(dec.symbols_received() <= 68);
        assert!(
            hit_cap || dec.symbols_received() <= 68,
            "ESI set must remain bounded"
        );
    }
}
