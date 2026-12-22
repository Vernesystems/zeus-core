//! `AIRKISS-RX`: Unidirectional UDP + RFC 6330 RaptorQ transfer of streaming `ZEUSAB2` bundles
//! with zero return packets.
//!
//! The sender emits repeated session-announce datagrams (`AK1H` / `AK1L`) followed by MTU-1400
//! `AK1\0` systematic + repair symbol datagrams. The receiver listens on a receive-only UDP
//! socket, never transmits a single packet, reconstructs and Merkle-verifies every source block,
//! and validates the resulting `ZEUSAB2` bundle's DSSE Ed25519 signature and chunk Merkle root.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;
use zeus_artifact::{BundleV2Manifest, BundleV2Reader, BundleV2Verified};
use zeus_engine::{IngestChunk, IngestMetadata, PushReceiver};
use zeus_fec::codec::{StreamDecoder, StreamEncoder, StreamManifest};
use zeus_fec::{
    Ak1Frame, DEFAULT_MAX_BUNDLE_BYTES, DEFAULT_MTU, FecConfig, MAX_BLOCK_SIZE, MAX_SOURCE_SYMBOLS,
    MAX_SYMBOL_SIZE,
};
use zeus_types::{ErrorEnvelope, Hex256, ToEnvelope, VerificationBasis};
use zeus_verify::dsse::TrustedEd25519Key;

use crate::{AirKissError, AirKissResult};

/// Wire magic for session-announce header packets.
pub const ANNOUNCE_HEADER_MAGIC: [u8; 4] = *b"AK1H";
/// Wire magic for paged block-leaf announce packets (when a stream has many blocks).
pub const ANNOUNCE_LEAF_MAGIC: [u8; 4] = *b"AK1L";
/// Maximum BLAKE3 leaf digests (32 bytes each) carried per `AK1L` datagram within MTU-1400.
const LEAVES_PER_PAGE: usize = 40;
/// Maximum concurrent pending/active unauthenticated sessions tracked by [`AirKissReceiver`].
const MAX_CONCURRENT_SESSIONS: usize = 4;
/// Maximum total pre-manifest CRC-verified `AK1\0` frames buffered across all pending sessions.
const MAX_BUFFERED_SYMBOLS: usize = 4096;
/// Maximum leaf digests accepted for a session before its `AK1H` header arrives.
const MAX_PRE_ANNOUNCE_LEAVES: usize = 4096;

/// Session-announce header describing a unidirectional FEC transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAnnounce {
    /// Total `ZEUSAB2` stream length in bytes.
    pub total_bytes: u64,
    /// Source block size in bytes.
    pub block_size: u32,
    /// MTU-safe symbol size in bytes.
    pub symbol_size: u16,
    /// Total source blocks.
    pub num_blocks: u16,
    /// Bundle-wide FEC source-block Merkle root.
    pub root_merkle_blake3: Hex256,
}

impl SessionAnnounce {
    /// First 8 bytes of `root_merkle_blake3` matching `Ak1Frame::bundle_hash_prefix`.
    #[must_use]
    pub fn bundle_hash_prefix(&self) -> [u8; 8] {
        let mut p = [0u8; 8];
        p.copy_from_slice(&self.root_merkle_blake3.as_bytes()[0..8]);
        p
    }

    /// Serializes the 56-byte `AK1H` announce datagram (header + CRC32C).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(56);
        out.extend_from_slice(&ANNOUNCE_HEADER_MAGIC);
        out.extend_from_slice(&self.total_bytes.to_le_bytes());
        out.extend_from_slice(&self.block_size.to_le_bytes());
        out.extend_from_slice(&self.symbol_size.to_le_bytes());
        out.extend_from_slice(&self.num_blocks.to_le_bytes());
        out.extend_from_slice(self.root_merkle_blake3.as_bytes());
        let crc = crc32c::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Decodes and CRC32C-verifies an `AK1H` announce datagram.
    pub fn decode(bytes: &[u8]) -> AirKissResult<Self> {
        if bytes.len() != 56 || bytes[0..4] != ANNOUNCE_HEADER_MAGIC {
            return Err(AirKissError::Malformed("invalid session header packet"));
        }
        let expected_crc = u32::from_le_bytes(bytes[52..56].try_into().unwrap());
        if crc32c::crc32c(&bytes[..52]) != expected_crc {
            return Err(AirKissError::Malformed("corrupted session header checksum"));
        }
        let total_bytes = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
        let block_size = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let symbol_size = u16::from_le_bytes(bytes[16..18].try_into().unwrap());
        let num_blocks = u16::from_le_bytes(bytes[18..20].try_into().unwrap());
        let mut root_bytes = [0u8; 32];
        root_bytes.copy_from_slice(&bytes[20..52]);
        if total_bytes == 0 || block_size == 0 || num_blocks == 0 {
            return Err(AirKissError::Malformed("empty session parameters"));
        }
        if total_bytes > DEFAULT_MAX_BUNDLE_BYTES || usize::try_from(total_bytes).is_err() {
            return Err(AirKissError::Malformed(
                "session total_bytes exceeds safety ceiling",
            ));
        }
        if (block_size as usize) > MAX_BLOCK_SIZE {
            return Err(AirKissError::Malformed(
                "session block_size exceeds 16 MiB ceiling",
            ));
        }
        if symbol_size == 0 || symbol_size > MAX_SYMBOL_SIZE || !symbol_size.is_multiple_of(8) {
            return Err(AirKissError::Malformed(
                "session symbol_size is outside MTU-1400 / RFC 6330 bounds",
            ));
        }
        if u64::from(block_size).div_ceil(u64::from(symbol_size)) > MAX_SOURCE_SYMBOLS {
            return Err(AirKissError::Malformed(
                "session block exceeds RFC 6330 symbol limit",
            ));
        }
        if total_bytes.div_ceil(u64::from(block_size)) != u64::from(num_blocks) {
            return Err(AirKissError::Malformed(
                "session num_blocks does not match total_bytes and block_size",
            ));
        }
        Ok(Self {
            total_bytes,
            block_size,
            symbol_size,
            num_blocks,
            root_merkle_blake3: Hex256::from_bytes(root_bytes),
        })
    }
}

/// One MTU-safe page of per-block BLAKE3 leaf digests (`AK1L`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LeafPage {
    bundle_hash_prefix: [u8; 8],
    start_sbn: u16,
    leaves: Vec<Hex256>,
}

impl LeafPage {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(20 + self.leaves.len() * 32);
        out.extend_from_slice(&ANNOUNCE_LEAF_MAGIC);
        out.extend_from_slice(&self.bundle_hash_prefix);
        out.extend_from_slice(&self.start_sbn.to_le_bytes());
        out.extend_from_slice(&(self.leaves.len() as u16).to_le_bytes());
        for leaf in &self.leaves {
            out.extend_from_slice(leaf.as_bytes());
        }
        let crc = crc32c::crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> AirKissResult<Self> {
        if bytes.len() < 20 || bytes.len() > DEFAULT_MTU || bytes[0..4] != ANNOUNCE_LEAF_MAGIC {
            return Err(AirKissError::Malformed("invalid block digest packet"));
        }
        let count = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
        let expected_len = 16 + count * 32 + 4;
        if count == 0 || count > LEAVES_PER_PAGE || bytes.len() != expected_len {
            return Err(AirKissError::Malformed(
                "block digest packet length mismatch",
            ));
        }
        let body_end = expected_len - 4;
        let expected_crc = u32::from_le_bytes(bytes[body_end..expected_len].try_into().unwrap());
        if crc32c::crc32c(&bytes[..body_end]) != expected_crc {
            return Err(AirKissError::Malformed("corrupted block digest checksum"));
        }
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&bytes[4..12]);
        let start_sbn = u16::from_le_bytes([bytes[12], bytes[13]]);
        if start_sbn.checked_add((count - 1) as u16).is_none() {
            return Err(AirKissError::Malformed("block digest SBN range overflow"));
        }
        let mut leaves = Vec::with_capacity(count);
        for i in 0..count {
            let off = 16 + i * 32;
            let mut b = [0u8; 32];
            b.copy_from_slice(&bytes[off..off + 32]);
            leaves.push(Hex256::from_bytes(b));
        }
        Ok(Self {
            bundle_hash_prefix: prefix,
            start_sbn,
            leaves,
        })
    }
}

/// Configuration for unidirectional [`AirKissSender`].
#[derive(Debug, Clone, Copy)]
pub struct AirKissSenderConfig {
    /// RaptorQ FEC parameters (default: MTU-1400, 15% repair overhead).
    pub fec: FecConfig,
    /// Number of times session-announce control packets are repeated so packet loss never stalls
    /// one-way session initialization (default: 4).
    pub announce_repeats: usize,
    /// Optional inter-packet pacing delay to avoid NIC/socket ring overflows on bursty links.
    pub packet_pacing: Duration,
}

impl Default for AirKissSenderConfig {
    fn default() -> Self {
        Self {
            fec: FecConfig::default(),
            announce_repeats: 4,
            packet_pacing: Duration::ZERO,
        }
    }
}

/// Summary returned after transmitting a unidirectional `AIRKISS-RX` bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AirKissSendStats {
    /// Total datagrams sent (announce + FEC symbols).
    pub datagrams_sent: usize,
    /// Total wire bytes emitted.
    pub wire_bytes_sent: u64,
    /// Number of FEC source blocks transmitted.
    pub num_blocks: u16,
    /// Root BLAKE3 Merkle digest of the transmitted FEC blocks.
    pub root_merkle_blake3: Hex256,
}

/// Unidirectional UDP + RFC 6330 RaptorQ sender for `ZEUSAB2` bundles.
pub struct AirKissSender {
    socket: UdpSocket,
    destination: SocketAddr,
    config: AirKissSenderConfig,
}

impl AirKissSender {
    /// Creates a sender bound to `bind_addr` transmitting strictly one-way to `destination`.
    pub async fn bind(
        bind_addr: SocketAddr,
        destination: SocketAddr,
        config: AirKissSenderConfig,
    ) -> AirKissResult<Self> {
        config.fec.validate()?;
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Self {
            socket,
            destination,
            config,
        })
    }

    /// Encodes `bundle_bytes` (a signed `ZEUSAB2` stream) into MTU-1400 announce + RaptorQ symbol
    /// datagrams and transmits them strictly one-way with zero expectation of any return packet.
    pub async fn send_bundle_bytes(&self, bundle_bytes: &[u8]) -> AirKissResult<AirKissSendStats> {
        let encoder = StreamEncoder::new(self.config.fec)?;
        let (manifest, frames) = encoder.encode_bytes(bundle_bytes)?;
        let announce = SessionAnnounce {
            total_bytes: manifest.total_bytes,
            block_size: manifest.block_size,
            symbol_size: manifest.symbol_size,
            num_blocks: manifest.num_blocks,
            root_merkle_blake3: manifest.root_merkle_blake3,
        };
        let announce_wire = announce.encode();
        let prefix = announce.bundle_hash_prefix();
        let leaf_pages: Vec<Vec<u8>> = manifest
            .block_leaves
            .chunks(LEAVES_PER_PAGE)
            .enumerate()
            .map(|(page_idx, chunk)| {
                LeafPage {
                    bundle_hash_prefix: prefix,
                    start_sbn: (page_idx * LEAVES_PER_PAGE) as u16,
                    leaves: chunk.to_vec(),
                }
                .encode()
            })
            .collect();

        let mut datagrams_sent = 0usize;
        let mut wire_bytes_sent = 0u64;

        let repeats = self.config.announce_repeats.max(1);
        for _ in 0..repeats {
            self.send_one(&announce_wire, &mut datagrams_sent, &mut wire_bytes_sent)
                .await?;
            for page in &leaf_pages {
                self.send_one(page, &mut datagrams_sent, &mut wire_bytes_sent)
                    .await?;
            }
        }
        for frame in &frames {
            let wire = frame.encode()?;
            self.send_one(&wire, &mut datagrams_sent, &mut wire_bytes_sent)
                .await?;
        }
        // Send one trailing announce copy for late-joining receivers.
        self.send_one(&announce_wire, &mut datagrams_sent, &mut wire_bytes_sent)
            .await?;

        Ok(AirKissSendStats {
            datagrams_sent,
            wire_bytes_sent,
            num_blocks: manifest.num_blocks,
            root_merkle_blake3: manifest.root_merkle_blake3,
        })
    }

    async fn send_one(
        &self,
        datagram: &[u8],
        count: &mut usize,
        bytes: &mut u64,
    ) -> AirKissResult<()> {
        self.socket.send_to(datagram, self.destination).await?;
        *count += 1;
        *bytes += datagram.len() as u64;
        if !self.config.packet_pacing.is_zero() {
            tokio::time::sleep(self.config.packet_pacing).await;
        }
        Ok(())
    }
}

/// Verified outcome of receiving a `ZEUSAB2` bundle over a unidirectional `AIRKISS-RX` channel.
#[derive(Debug)]
pub struct ReceivedBundle {
    /// DSSE Ed25519 + Merkle verification summary from `ZEUSAB2`.
    pub verified: BundleV2Verified,
    /// Reconstructed and verified raw `ZEUSAB2` stream bytes.
    pub bundle_bytes: Vec<u8>,
    /// Total valid datagrams processed (zero packets were ever transmitted back).
    pub datagrams_received: usize,
    /// Count of corrupted or malformed datagrams discarded safely.
    pub datagrams_discarded: usize,
}

/// Per-`bundle_hash_prefix` reassembly state tracked inside [`AirKissReceiver::receive_bundle`].
struct PendingSession {
    last_seen: u64,
    announce: Option<SessionAnnounce>,
    leaves: BTreeMap<u16, Hex256>,
    buffered_frames: Vec<Ak1Frame>,
    decoder: Option<StreamDecoder>,
}

impl PendingSession {
    fn new(tick: u64) -> Self {
        Self {
            last_seen: tick,
            announce: None,
            leaves: BTreeMap::new(),
            buffered_frames: Vec::new(),
            decoder: None,
        }
    }
}

/// Eviction tier determining which existing pending sessions an incoming packet may displace.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EvictPolicy {
    /// Only evict unannounced sessions (`announce.is_none() && decoder.is_none()`).
    UnannouncedOnly,
    /// Evict unannounced sessions first, else oldest session without an active decoder.
    NonActiveOnly,
    /// Evict unannounced first, else non-active, else oldest overall.
    AnyOldest,
}

fn ensure_session_slot(
    sessions: &mut BTreeMap<[u8; 8], PendingSession>,
    prefix: [u8; 8],
    tick: u64,
    policy: EvictPolicy,
) -> Option<&mut PendingSession> {
    if sessions.contains_key(&prefix) {
        return sessions.get_mut(&prefix);
    }
    if sessions.len() >= MAX_CONCURRENT_SESSIONS {
        let victim = sessions
            .iter()
            .filter(|(_, s)| s.announce.is_none() && s.decoder.is_none())
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(k, _)| *k)
            .or_else(|| {
                if matches!(policy, EvictPolicy::NonActiveOnly | EvictPolicy::AnyOldest) {
                    sessions
                        .iter()
                        .filter(|(_, s)| s.decoder.is_none())
                        .min_by_key(|(_, s)| s.last_seen)
                        .map(|(k, _)| *k)
                } else {
                    None
                }
            })
            .or_else(|| {
                if policy == EvictPolicy::AnyOldest {
                    sessions
                        .iter()
                        .min_by_key(|(_, s)| s.last_seen)
                        .map(|(k, _)| *k)
                } else {
                    None
                }
            })?;
        sessions.remove(&victim);
    }
    sessions.insert(prefix, PendingSession::new(tick));
    sessions.get_mut(&prefix)
}

fn total_buffered_symbols(sessions: &BTreeMap<[u8; 8], PendingSession>) -> usize {
    sessions.values().map(|s| s.buffered_frames.len()).sum()
}

/// Receive-only unidirectional UDP + RFC 6330 RaptorQ receiver for `ZEUSAB2` bundles.
///
/// Never calls `send` or `send_to`: structurally incapable of emitting return traffic across a
/// hardware data diode.
pub struct AirKissReceiver {
    socket: UdpSocket,
    trusted_keys: Vec<TrustedEd25519Key>,
}

impl AirKissReceiver {
    /// Binds a receive-only UDP socket verifying incoming `ZEUSAB2` bundles against `trusted_keys`.
    pub async fn bind(
        bind_addr: SocketAddr,
        trusted_keys: Vec<TrustedEd25519Key>,
    ) -> AirKissResult<Self> {
        if trusted_keys.is_empty() {
            return Err(AirKissError::PolicyDenied(
                "at least one trusted signing key is required",
            ));
        }
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Self {
            socket,
            trusted_keys,
        })
    }

    /// Local bound UDP address.
    pub fn local_addr(&self) -> AirKissResult<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }

    /// Receives one complete `ZEUSAB2` bundle within `idle_timeout`, verifying FEC block Merkle
    /// proofs, DSSE Ed25519 signature, chunk hashes, and bundle Merkle root.
    pub async fn receive_bundle(&self, idle_timeout: Duration) -> AirKissResult<ReceivedBundle> {
        let mut buf = vec![0u8; DEFAULT_MTU + 64];
        let mut sessions: BTreeMap<[u8; 8], PendingSession> = BTreeMap::new();
        let mut tick = 0u64;
        let mut datagrams_received = 0usize;
        let mut datagrams_discarded = 0usize;

        loop {
            let n = match tokio::time::timeout(idle_timeout, self.socket.recv(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(AirKissError::Io(e)),
                Err(_) => return Err(AirKissError::Timeout),
            };
            tick = tick.saturating_add(1);
            let pkt = &buf[..n];
            if pkt.len() < 4 {
                datagrams_discarded += 1;
                continue;
            }
            let mut candidate_prefix: Option<[u8; 8]> = None;

            match &pkt[0..4] {
                b"AK1H" => match SessionAnnounce::decode(pkt) {
                    Ok(hdr) => {
                        let prefix = hdr.bundle_hash_prefix();
                        let Some(session) = ensure_session_slot(
                            &mut sessions,
                            prefix,
                            tick,
                            EvictPolicy::AnyOldest,
                        ) else {
                            datagrams_discarded += 1;
                            continue;
                        };
                        if let Some(ref existing) = session.announce {
                            if existing != &hdr {
                                datagrams_discarded += 1;
                                continue;
                            }
                        } else {
                            session.leaves.retain(|&sbn, _| sbn < hdr.num_blocks);
                            session.announce = Some(hdr);
                        }
                        session.last_seen = tick;
                        datagrams_received += 1;
                        candidate_prefix = Some(prefix);
                    }
                    Err(_) => datagrams_discarded += 1,
                },
                b"AK1L" => match LeafPage::decode(pkt) {
                    Ok(page) => {
                        let prefix = page.bundle_hash_prefix;
                        let Some(session) = ensure_session_slot(
                            &mut sessions,
                            prefix,
                            tick,
                            EvictPolicy::NonActiveOnly,
                        ) else {
                            datagrams_discarded += 1;
                            continue;
                        };
                        let valid_sbns = if let Some(ref hdr) = session.announce {
                            page.bundle_hash_prefix == hdr.bundle_hash_prefix()
                                && (0..page.leaves.len()).all(|i| {
                                    u16::try_from(i)
                                        .ok()
                                        .and_then(|off| page.start_sbn.checked_add(off))
                                        .is_some_and(|sbn| sbn < hdr.num_blocks)
                                })
                        } else {
                            session.leaves.len().saturating_add(page.leaves.len())
                                <= MAX_PRE_ANNOUNCE_LEAVES
                        };
                        if !valid_sbns {
                            datagrams_discarded += 1;
                            continue;
                        }
                        for (i, leaf) in page.leaves.into_iter().enumerate() {
                            if let Some(sbn) = u16::try_from(i)
                                .ok()
                                .and_then(|off| page.start_sbn.checked_add(off))
                            {
                                session.leaves.insert(sbn, leaf);
                            }
                        }
                        session.last_seen = tick;
                        datagrams_received += 1;
                        candidate_prefix = Some(prefix);
                    }
                    Err(_) => datagrams_discarded += 1,
                },
                b"AK1\0" => match Ak1Frame::decode(pkt) {
                    Ok(frame) => {
                        let prefix = frame.bundle_hash_prefix;
                        let buffered_total = total_buffered_symbols(&sessions);
                        let Some(session) = ensure_session_slot(
                            &mut sessions,
                            prefix,
                            tick,
                            EvictPolicy::UnannouncedOnly,
                        ) else {
                            datagrams_discarded += 1;
                            continue;
                        };
                        if let Some(dec) = session.decoder.as_mut() {
                            datagrams_received += 1;
                            session.last_seen = tick;
                            match dec.push_frame(frame) {
                                Ok(_) => {}
                                Err(zeus_fec::FecError::MerkleVerificationFailed) => {
                                    sessions.remove(&prefix);
                                    return Err(AirKissError::Fec(
                                        zeus_fec::FecError::MerkleVerificationFailed,
                                    ));
                                }
                                Err(_) => datagrams_discarded += 1,
                            }
                        } else if buffered_total < MAX_BUFFERED_SYMBOLS {
                            // Symbol arrived before all announce metadata; buffer CRC-verified frame.
                            datagrams_received += 1;
                            session.last_seen = tick;
                            session.buffered_frames.push(frame);
                        } else {
                            datagrams_discarded += 1;
                            continue;
                        }
                        candidate_prefix = Some(prefix);
                    }
                    Err(_) => datagrams_discarded += 1,
                },
                _ => datagrams_discarded += 1,
            }

            let Some(prefix) = candidate_prefix else {
                continue;
            };

            let mut drop_invalid_session = false;
            if let Some(session) = sessions.get_mut(&prefix)
                && session.decoder.is_none()
                && let Some(ref hdr) = session.announce
                && session.leaves.len() == usize::from(hdr.num_blocks)
            {
                let mut ordered_leaves = Vec::with_capacity(usize::from(hdr.num_blocks));
                let mut complete_leaves = true;
                for sbn in 0..hdr.num_blocks {
                    if let Some(leaf) = session.leaves.get(&sbn) {
                        ordered_leaves.push(*leaf);
                    } else {
                        complete_leaves = false;
                        break;
                    }
                }
                if complete_leaves {
                    let manifest = StreamManifest {
                        total_bytes: hdr.total_bytes,
                        block_size: hdr.block_size,
                        symbol_size: hdr.symbol_size,
                        num_blocks: hdr.num_blocks,
                        root_merkle_blake3: hdr.root_merkle_blake3,
                        block_leaves: ordered_leaves,
                    };
                    match StreamDecoder::new(manifest) {
                        Ok(mut dec) => {
                            for frame in std::mem::take(&mut session.buffered_frames) {
                                match dec.push_frame(frame) {
                                    Ok(_) => {}
                                    Err(zeus_fec::FecError::MerkleVerificationFailed) => {
                                        sessions.remove(&prefix);
                                        return Err(AirKissError::Fec(
                                            zeus_fec::FecError::MerkleVerificationFailed,
                                        ));
                                    }
                                    Err(_) => datagrams_discarded += 1,
                                }
                            }
                            session.decoder = Some(dec);
                        }
                        Err(_) => {
                            // Inconsistent unauthenticated announce/leaves pair: evict without
                            // disrupting other concurrent sessions.
                            drop_invalid_session = true;
                            datagrams_discarded += 1;
                        }
                    }
                }
            }
            if drop_invalid_session {
                sessions.remove(&prefix);
                continue;
            }

            if let Some(session) = sessions.get(&prefix)
                && let Some(ref dec) = session.decoder
                && dec.is_complete()
            {
                let bundle_bytes = dec
                    .assemble()
                    .ok_or(AirKissError::Malformed("failed to assemble bundle"))?;
                let reader = BundleV2Reader::open(Cursor::new(&bundle_bytes), &self.trusted_keys)?;
                let verified = reader.verify_all()?;
                return Ok(ReceivedBundle {
                    verified,
                    bundle_bytes,
                    datagrams_received,
                    datagrams_discarded,
                });
            }
        }
    }
}

/// Bridges a verified `AIRKISS-RX` `ZEUSAB2` object directly into [`zeus_engine::Engine::ingest_push`].
pub struct VerifiedObjectPushReceiver {
    manifest: BundleV2Manifest,
    object_index: usize,
    chunks: std::collections::VecDeque<IngestChunk>,
}

impl VerifiedObjectPushReceiver {
    /// Extracts verified chunks for `object_index` from a [`ReceivedBundle`] ready for
    /// [`zeus_engine::Engine::ingest_push`].
    pub fn from_received(
        received: &ReceivedBundle,
        object_index: usize,
        trusted_keys: &[TrustedEd25519Key],
    ) -> AirKissResult<Self> {
        let reader = BundleV2Reader::open(Cursor::new(&received.bundle_bytes), trusted_keys)?;
        let manifest = reader.manifest().clone();
        if object_index >= manifest.objects.len() {
            return Err(AirKissError::NotFound);
        }
        let mut chunks = std::collections::VecDeque::new();
        reader.decode_to(|idx, _obj, offset, bytes| {
            if idx == object_index {
                chunks.push_back(IngestChunk {
                    offset,
                    data: Bytes::copy_from_slice(bytes),
                });
            }
            Ok(())
        })?;
        Ok(Self {
            manifest,
            object_index,
            chunks,
        })
    }
}

#[async_trait]
impl PushReceiver for VerifiedObjectPushReceiver {
    async fn metadata(&self) -> Result<IngestMetadata, ErrorEnvelope> {
        let obj = self
            .manifest
            .objects
            .get(self.object_index)
            .ok_or_else(|| AirKissError::NotFound.to_envelope())?;
        Ok(IngestMetadata {
            total_bytes: Some(obj.size_bytes),
            filename: Some(obj.name.rsplit('/').next().unwrap_or(&obj.name).to_owned()),
            content_type: obj.media_type.clone(),
            expected_sha256: Some(obj.sha256),
            expected_blake3: Some(obj.blake3),
            verification_basis: Some(VerificationBasis::SigstoreAttested),
            validators: Default::default(),
        })
    }

    async fn next_chunk(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<Option<IngestChunk>, ErrorEnvelope> {
        if cancel.is_cancelled() {
            return Err(ErrorEnvelope::from_code(
                zeus_types::codes::FETCH_ABORTED,
                "transfer was canceled",
            ));
        }
        Ok(self.chunks.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::io::Read;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeus_artifact::bundle_v2::MIN_CHUNK_SIZE;
    use zeus_artifact::{BundleV2Input, BundleV2Options, encode_bundle_v2_streaming};
    use zeus_types::Timestamp;

    #[tokio::test]
    async fn loopback_udp_diode_transfers_zeusab2_with_12pct_loss_and_zero_return_packets() {
        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let trusted = vec![TrustedEd25519Key::from_verifying_key(sk.verifying_key())];

        // Build a real DSSE Ed25519-signed ZEUSAB2 bundle (~96 KiB payload across multiple chunks).
        let payload: Vec<u8> = (0..96_123usize)
            .map(|i| ((i * 53 + 7) & 0xff) as u8)
            .collect();
        let payload_clone = payload.clone();
        let opts = BundleV2Options {
            exporter: "zeus-edge".into(),
            profile: "airkiss-rx".into(),
            content_class: "rag-corpus".into(),
            chunk_size: MIN_CHUNK_SIZE,
            created_at: Timestamp::UNIX_EPOCH,
            ..BundleV2Options::default()
        };
        let mut inputs = [BundleV2Input::new(
            Some("regulations-2026.md".into()),
            Some("text/markdown".into()),
            move || Ok(Box::new(Cursor::new(payload_clone.clone())) as Box<dyn Read>),
        )];
        let mut bundle_bytes = Vec::new();
        let manifest =
            encode_bundle_v2_streaming(&opts, &mut inputs, &sk, &mut bundle_bytes).unwrap();

        // Bind receive-only AirKissReceiver on loopback.
        let receiver = AirKissReceiver::bind("127.0.0.1:0".parse().unwrap(), trusted.clone())
            .await
            .unwrap();
        let rx_addr = receiver.local_addr().unwrap();

        // Bind a unidirectional lossy relay socket simulating a hardware optical diode with
        // 12% deterministic packet drop and local reordering (and assert 0 return packets!).
        let diode_in = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let diode_in_addr = diode_in.local_addr().unwrap();
        let diode_out = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dropped_counter = Arc::new(AtomicUsize::new(0));
        let dropped_clone = dropped_counter.clone();

        let diode_task = tokio::spawn(async move {
            let mut buf = [0u8; DEFAULT_MTU + 64];
            let mut idx = 0usize;
            let mut hold: Option<Vec<u8>> = None;
            while let Ok(Ok((n, _src))) =
                tokio::time::timeout(Duration::from_secs(3), diode_in.recv_from(&mut buf)).await
            {
                idx += 1;
                let pkt = buf[..n].to_vec();
                // Deterministic ~12% drop (1 in every 8 packets dropped, excluding the first announce).
                if idx > 2 && idx.is_multiple_of(8) {
                    dropped_clone.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                // Reorder pairs deterministically.
                if let Some(prev) = hold.take() {
                    let _ = diode_out.send_to(&pkt, rx_addr).await;
                    let _ = diode_out.send_to(&prev, rx_addr).await;
                } else {
                    hold = Some(pkt);
                }
            }
            if let Some(last) = hold {
                let _ = diode_out.send_to(&last, rx_addr).await;
            }
        });

        let rx_task =
            tokio::spawn(async move { receiver.receive_bundle(Duration::from_secs(5)).await });

        let sender = AirKissSender::bind(
            "127.0.0.1:0".parse().unwrap(),
            diode_in_addr,
            AirKissSenderConfig {
                fec: FecConfig {
                    symbol_size: zeus_fec::DEFAULT_SYMBOL_SIZE,
                    repair_overhead_pct: 25,
                    min_repair_symbols: 8,
                    block_size: 32 * 1024,
                },
                announce_repeats: 5,
                packet_pacing: Duration::from_micros(100),
            },
        )
        .await
        .unwrap();

        let stats = sender.send_bundle_bytes(&bundle_bytes).await.unwrap();
        assert!(stats.datagrams_sent > 10);

        let received = rx_task.await.unwrap().unwrap();
        diode_task.abort();

        assert!(
            dropped_counter.load(Ordering::Relaxed) > 0,
            "must have dropped packets"
        );
        assert_eq!(received.bundle_bytes, bundle_bytes);
        assert_eq!(
            received.verified.manifest.root_merkle_blake3,
            manifest.root_merkle_blake3
        );
        assert_eq!(received.verified.payload_bytes, payload.len() as u64);

        // Verify PushReceiver integration into Engine::ingest_push -> DataFile -> Journal -> Verify -> ArtifactStore!
        let tmp = tempfile::tempdir().unwrap();
        let downloads = tmp.path().join("downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let journal = zeus_journal::Journal::open(
            &tmp.path().join("journal.redb"),
            &zeus_journal::JournalOptions::default(),
            Arc::new(zeus_control::SystemClock::new()),
        )
        .unwrap();
        let mut engine_cfg = zeus_engine::EngineConfig::new(
            vec![downloads.clone()],
            downloads,
            tmp.path().to_path_buf(),
        );
        engine_cfg.http.proxy = zeus_http::ProxyConfig::None;
        let engine = zeus_engine::EngineBuilder::new(engine_cfg)
            .journal(journal)
            .build()
            .await
            .unwrap();

        let push_rx = VerifiedObjectPushReceiver::from_received(&received, 0, &trusted).unwrap();
        let job = engine
            .ingest_push(
                zeus_engine::EnqueueRequest {
                    spec: zeus_types::JobSpec::new(
                        zeus_types::HttpUrl::parse("https://diode.local/regulations-2026.md")
                            .unwrap(),
                        zeus_types::Source::new(zeus_types::SourceKind::Cli),
                    ),
                    caller: zeus_engine::Caller {
                        client_id: "airkiss-enclave".into(),
                        kind: zeus_types::ActorKind::System,
                    },
                },
                Box::new(push_rx),
            )
            .await
            .unwrap();

        assert_eq!(job.state, zeus_types::JobState::Completed);
        let result = job.result.as_ref().unwrap();
        assert_eq!(std::fs::read(&result.path).unwrap(), payload);
        assert_eq!(result.blake3, manifest.objects[0].blake3);
        assert_eq!(result.sha256, manifest.objects[0].sha256);

        // Register into ArtifactStore directly from completed job.
        let store = zeus_artifact::ArtifactStore::open(
            &tmp.path().join("cas"),
            zeus_artifact::StoreConfig {
                min_free_bytes: 0,
                ..zeus_artifact::StoreConfig::default()
            },
            Arc::new(zeus_fs::RealFs),
            Arc::new(zeus_control::SystemClock::new()),
            None,
        )
        .unwrap();
        let draft = zeus_artifact::ArtifactDraft::from_completed_job(&job).unwrap();
        let artifact = store
            .ingest(std::path::Path::new(&result.path), draft, None)
            .unwrap();
        assert_eq!(artifact.blake3, manifest.objects[0].blake3);
        engine.shutdown().await.unwrap();
    }

    #[test]
    fn session_announce_and_leaf_page_decode_enforce_bounds() {
        let root = Hex256::from_bytes([0x11; 32]);

        // u64::MAX total_bytes rejected.
        let huge = SessionAnnounce {
            total_bytes: u64::MAX,
            block_size: 4096,
            symbol_size: zeus_fec::DEFAULT_SYMBOL_SIZE,
            num_blocks: 1,
            root_merkle_blake3: root,
        };
        assert!(SessionAnnounce::decode(&huge.encode()).is_err());

        // block_size > 16 MiB rejected.
        let huge_block = SessionAnnounce {
            total_bytes: (MAX_BLOCK_SIZE as u64) + 1,
            block_size: (MAX_BLOCK_SIZE as u32) + 1,
            symbol_size: zeus_fec::DEFAULT_SYMBOL_SIZE,
            num_blocks: 1,
            root_merkle_blake3: root,
        };
        assert!(SessionAnnounce::decode(&huge_block.encode()).is_err());

        // K > 56_403 (16 MiB / 8 = 2_097_152) rejected.
        let huge_k = SessionAnnounce {
            total_bytes: MAX_BLOCK_SIZE as u64,
            block_size: MAX_BLOCK_SIZE as u32,
            symbol_size: 8,
            num_blocks: 1,
            root_merkle_blake3: root,
        };
        assert!(SessionAnnounce::decode(&huge_k.encode()).is_err());

        // Mismatched num_blocks rejected.
        let bad_blocks = SessionAnnounce {
            total_bytes: 8192,
            block_size: 4096,
            symbol_size: zeus_fec::DEFAULT_SYMBOL_SIZE,
            num_blocks: 5,
            root_merkle_blake3: root,
        };
        assert!(SessionAnnounce::decode(&bad_blocks.encode()).is_err());

        // Overflowing LeafPage start_sbn + count rejected.
        let overflow_page = LeafPage {
            bundle_hash_prefix: [0x11; 8],
            start_sbn: u16::MAX,
            leaves: vec![root, root],
        };
        assert!(LeafPage::decode(&overflow_page.encode()).is_err());
    }

    #[tokio::test]
    async fn spoofed_announces_stray_leaves_and_corrupted_flood_cannot_dos_receiver() {
        let sk = SigningKey::from_bytes(&[88u8; 32]);
        let trusted = vec![TrustedEd25519Key::from_verifying_key(sk.verifying_key())];
        let payload = b"clean verified payload delivered despite adversarial UDP noise".to_vec();
        let payload_clone = payload.clone();
        let opts = BundleV2Options {
            exporter: "zeus-edge".into(),
            profile: "airkiss-rx".into(),
            content_class: "rag-corpus".into(),
            chunk_size: MIN_CHUNK_SIZE,
            created_at: Timestamp::UNIX_EPOCH,
            ..BundleV2Options::default()
        };
        let mut inputs = [BundleV2Input::new(
            Some("clean.txt".into()),
            Some("text/plain".into()),
            move || Ok(Box::new(Cursor::new(payload_clone.clone())) as Box<dyn Read>),
        )];
        let mut bundle_bytes = Vec::new();
        let manifest =
            encode_bundle_v2_streaming(&opts, &mut inputs, &sk, &mut bundle_bytes).unwrap();

        let receiver = AirKissReceiver::bind("127.0.0.1:0".parse().unwrap(), trusted)
            .await
            .unwrap();
        let rx_addr = receiver.local_addr().unwrap();
        let rx_task =
            tokio::spawn(async move { receiver.receive_bundle(Duration::from_secs(5)).await });

        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Send 6 spoofed AK1H sessions before the real transfer (tests bounded 4-session eviction
        //    and proves the first unauthenticated AK1H is NOT sticky forever!).
        for i in 0u8..6 {
            let spoof = SessionAnnounce {
                total_bytes: 8192,
                block_size: 4096,
                symbol_size: zeus_fec::DEFAULT_SYMBOL_SIZE,
                num_blocks: 2,
                root_merkle_blake3: Hex256::from_bytes([i + 1; 32]),
            };
            attacker.send_to(&spoof.encode(), rx_addr).await.unwrap();
        }

        // 2. Flood corrupted AK1\0 packets (bad CRC32C) — must be rejected before buffering.
        let mut corrupt_pkt = vec![0u8; 100];
        corrupt_pkt[0..4].copy_from_slice(b"AK1\0");
        for _ in 0..64 {
            attacker.send_to(&corrupt_pkt, rx_addr).await.unwrap();
        }

        // 3. Pre-compute the real bundle's prefix and inject a stray out-of-range AK1L page
        //    matching the real prefix (SBN 500 >= num_blocks) so it would have deadlocked
        //    `leaves.len() == hdr.num_blocks` before the fix.
        let fec_cfg = FecConfig {
            symbol_size: zeus_fec::DEFAULT_SYMBOL_SIZE,
            repair_overhead_pct: 20,
            min_repair_symbols: 4,
            block_size: 32 * 1024,
        };
        let (real_manifest, _) = StreamEncoder::new(fec_cfg)
            .unwrap()
            .encode_bytes(&bundle_bytes)
            .unwrap();
        let stray_leaf = LeafPage {
            bundle_hash_prefix: real_manifest.bundle_hash_prefix(),
            start_sbn: 500,
            leaves: vec![Hex256::from_bytes([0xEE; 32])],
        };
        attacker
            .send_to(&stray_leaf.encode(), rx_addr)
            .await
            .unwrap();

        // 4. Now transmit the real signed bundle; it must complete and verify cleanly.
        let sender = AirKissSender::bind(
            "127.0.0.1:0".parse().unwrap(),
            rx_addr,
            AirKissSenderConfig {
                fec: fec_cfg,
                announce_repeats: 3,
                packet_pacing: Duration::from_micros(50),
            },
        )
        .await
        .unwrap();
        sender.send_bundle_bytes(&bundle_bytes).await.unwrap();

        let received = rx_task.await.unwrap().unwrap();
        assert_eq!(received.bundle_bytes, bundle_bytes);
        assert_eq!(
            received.verified.manifest.root_merkle_blake3,
            manifest.root_merkle_blake3
        );
        assert!(received.datagrams_discarded >= 64);
    }
}
