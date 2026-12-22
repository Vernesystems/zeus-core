//! Streaming, unlimited-size `ZEUSAB2` artifact bundle format.
//!
//! Replaces RAM-buffered `ZEUSAB1` (`32 MiB` ceiling) with a streaming, chunked container suitable
//! for multi-100 GB model checkpoints, RAG corpora, and unidirectional `AIRKISS/1` optical diodes:
//!
//! * **Fail-closed DSSE Ed25519 manifest header** verified *before* reading payload chunks.
//! * **4 MiB default chunk framing** (`Z2CK`) with per-chunk BLAKE3 Merkle leaf hashes and an
//!   O(log N) streaming Merkle frontier (~1 KiB RAM even for 100+ GiB streams).
//! * **O(1) chunk buffer memory** for encode, verify, and decode (no full-bundle buffering).
//! * **Dual digests** (SHA-256 + BLAKE3) verified per object alongside per-object and bundle-wide
//!   Merkle roots.

use std::io::{Read, Write};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use zeus_types::{Hex256, IdGenerator, Timestamp};
use zeus_verify::canonical::to_jcs_bytes;
use zeus_verify::dsse::{DsseEnvelope, TrustedEd25519Key, sign_ed25519, verify_ed25519};
use zeus_verify::hash::DualHasher;

use crate::{ArtifactError, Result};

/// Leading magic bytes of a `ZEUSAB2` stream.
pub const ZEUSAB2_MAGIC: &[u8; 8] = b"ZEUSAB2\n";
/// Per-chunk frame magic bytes.
pub const ZEUSAB2_CHUNK_MAGIC: &[u8; 4] = b"Z2CK";
/// End-of-stream trailer magic bytes.
pub const ZEUSAB2_TRAILER_MAGIC: &[u8; 8] = b"Z2END00\n";
/// DSSE `payloadType` for `ZEUSAB2` manifests.
pub const ZEUSAB2_MEDIA_TYPE: &str = "application/vnd.zeus.bundle.v2+json";
/// Default streaming chunk size (4 MiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// Minimum permitted chunk size (4 KiB, useful for small-frame tests and constrained links).
pub const MIN_CHUNK_SIZE: u32 = 4 * 1024;
/// Maximum permitted chunk size (16 MiB).
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;
/// Maximum serialized DSSE envelope size (8 MiB).
pub const MAX_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;

const LEAF_DOMAIN: &[u8] = b"zeusab2:leaf\0";
const NODE_DOMAIN: &[u8] = b"zeusab2:node\0";
const EMPTY_DOMAIN: &[u8] = b"zeusab2:empty\0";

/// Computes the domain-separated BLAKE3 Merkle leaf hash for one chunk.
#[must_use]
pub fn merkle_leaf_hash(object_index: u32, chunk_index: u32, chunk: &[u8]) -> Hex256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEAF_DOMAIN);
    hasher.update(&object_index.to_le_bytes());
    hasher.update(&chunk_index.to_le_bytes());
    hasher.update(&(chunk.len() as u32).to_le_bytes());
    hasher.update(chunk);
    Hex256::from_bytes(*hasher.finalize().as_bytes())
}

/// Computes the domain-separated BLAKE3 internal Merkle node hash.
#[must_use]
pub fn merkle_node_hash(left: Hex256, right: Hex256) -> Hex256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NODE_DOMAIN);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    Hex256::from_bytes(*hasher.finalize().as_bytes())
}

/// Streaming O(log N) binary BLAKE3 Merkle-tree root accumulator.
///
/// Uses at most 64 stack slots (~2 KiB) regardless of stream size.
#[derive(Debug, Default, Clone)]
pub struct StreamingMerkleHasher {
    /// Stack of `(height, hash)` pairs; strictly decreasing heights from bottom to top.
    stack: Vec<(u8, Hex256)>,
    leaves: u64,
}

impl StreamingMerkleHasher {
    /// Creates an empty Merkle accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pushes one leaf hash and collapses any equal-height siblings immediately.
    pub fn push_leaf(&mut self, mut hash: Hex256) {
        let mut height = 0u8;
        while let Some(&(top_height, top_hash)) = self.stack.last() {
            if top_height != height {
                break;
            }
            self.stack.pop();
            hash = merkle_node_hash(top_hash, hash);
            height = height.saturating_add(1);
        }
        self.stack.push((height, hash));
        self.leaves = self.leaves.saturating_add(1);
    }

    /// Number of leaves pushed so far.
    #[must_use]
    pub const fn leaf_count(&self) -> u64 {
        self.leaves
    }

    /// Finalizes the Merkle root without allocating per-leaf storage.
    #[must_use]
    pub fn finalize(self) -> Hex256 {
        let mut iter = self.stack.into_iter().rev();
        let Some((_, mut acc)) = iter.next() else {
            return Hex256::from_bytes(*blake3::hash(EMPTY_DOMAIN).as_bytes());
        };
        for (_, left) in iter {
            acc = merkle_node_hash(left, acc);
        }
        acc
    }
}

/// Optional FEC parameters embedded in a `ZEUSAB2` manifest for unidirectional `AIRKISS-RX` links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleV2FecParams {
    /// Codec identifier (for example `"raptorq-rfc6330"`).
    pub codec: String,
    /// Configured repair symbol overhead percentage (default `15`).
    pub repair_overhead_pct: u8,
    /// MTU-safe symbol size in bytes.
    pub symbol_size: u16,
}

/// One object entry in a [`BundleV2Manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleV2Object {
    /// Logical member name (`objects/<blake3>` or normalized relative path).
    pub name: String,
    /// Full-object BLAKE3 digest.
    pub blake3: Hex256,
    /// Full-object SHA-256 digest.
    pub sha256: Hex256,
    /// Exact byte length of the object (unbounded up to `MAX_SAFE_INTEGER`).
    pub size_bytes: u64,
    /// Number of chunks emitted for this object (`ceil(size_bytes / chunk_size)`).
    pub chunk_count: u64,
    /// Per-object BLAKE3 Merkle root across all its chunks.
    pub merkle_root: Hex256,
    /// Optional media type hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

/// Signed `ZEUSAB2` bundle manifest carried inside the leading DSSE Ed25519 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleV2Manifest {
    /// Always `2` for `ZEUSAB2`.
    pub version: u32,
    /// Unique bundle identifier (ULID string).
    pub bundle_id: String,
    /// Exporting product name.
    pub exporter: String,
    /// Transfer profile (`"airkiss-rx"`, `"airkiss-lock"`, `"airkiss-fabric"`, `"offline"`).
    pub profile: String,
    /// Content class (`"rag-corpus"`, `"model-weights"`, `"lora-adapter"`, `"oci-artifact"`, `"doc-bundle"`).
    pub content_class: String,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Chunk size in bytes (default 4 MiB).
    pub chunk_size: u32,
    /// Sum of all object sizes in bytes.
    pub total_bytes: u64,
    /// Bundle-wide BLAKE3 Merkle root across every chunk of every object in order.
    pub root_merkle_blake3: Hex256,
    /// Portable artifact metadata records (may be empty for raw weight-only streams).
    #[serde(default)]
    pub records: Vec<serde_json::Value>,
    /// Ordered objects whose chunks immediately follow the DSSE header.
    pub objects: Vec<BundleV2Object>,
    /// Optional FEC hint metadata for diode transmission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fec_params: Option<BundleV2FecParams>,
}

/// Configuration for encoding a `ZEUSAB2` bundle.
#[derive(Debug, Clone)]
pub struct BundleV2Options {
    /// Exporting product name.
    pub exporter: String,
    /// Transfer profile tag.
    pub profile: String,
    /// Content class tag.
    pub content_class: String,
    /// Streaming chunk size in bytes (defaults to 4 MiB).
    pub chunk_size: u32,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Portable artifact metadata records to embed.
    pub records: Vec<serde_json::Value>,
    /// Optional FEC hint metadata.
    pub fec_params: Option<BundleV2FecParams>,
}

impl Default for BundleV2Options {
    fn default() -> Self {
        Self {
            exporter: "zeus".into(),
            profile: "offline".into(),
            content_class: "doc-bundle".into(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            created_at: Timestamp::now(),
            records: Vec::new(),
            fec_params: None,
        }
    }
}

/// Reopenable streaming object input for O(1)-memory `ZEUSAB2` encoding.
pub struct BundleV2Input {
    /// Optional logical name override; defaults to `objects/<blake3>`.
    pub name: Option<String>,
    /// Optional media type hint.
    pub media_type: Option<String>,
    /// Opens a fresh sequential reader over this object's bytes.
    pub open_reader: Box<dyn FnMut() -> std::io::Result<Box<dyn Read>>>,
}

impl BundleV2Input {
    /// Creates a streaming object input from any reopenable reader factory.
    pub fn new(
        name: Option<String>,
        media_type: Option<String>,
        open_reader: impl FnMut() -> std::io::Result<Box<dyn Read>> + 'static,
    ) -> Self {
        Self {
            name,
            media_type,
            open_reader: Box::new(open_reader),
        }
    }

    /// Creates a streaming object input backed by a file on disk.
    #[must_use]
    pub fn from_path(
        name: Option<String>,
        media_type: Option<String>,
        path: std::path::PathBuf,
    ) -> Self {
        Self::new(name, media_type, move || {
            Ok(Box::new(std::fs::File::open(&path)?) as Box<dyn Read>)
        })
    }
}

/// Summary returned after encoding or verifying a `ZEUSAB2` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleV2Verified {
    /// Verified manifest decoded from the DSSE envelope.
    pub manifest: BundleV2Manifest,
    /// Key id of the trusted Ed25519 key that verified the manifest.
    pub matched_key_id: String,
    /// Total chunks verified across all objects.
    pub chunks_verified: u64,
    /// Total payload bytes verified across all objects.
    pub payload_bytes: u64,
}

fn invalid_v2(reason: &'static str) -> ArtifactError {
    ArtifactError::RecordInvalid(reason)
}

fn validate_chunk_size(chunk_size: u32) -> Result<()> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(invalid_v2("ZEUSAB2 chunk_size out of bounds"));
    }
    Ok(())
}

/// Reads up to `buf.len()` bytes, filling `buf` unless EOF is reached.
fn read_chunk(reader: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Streams objects into a DSSE Ed25519-signed `ZEUSAB2` container using O(1) chunk memory.
///
/// Allocates a single reusable buffer of `options.chunk_size` bytes regardless of total bundle
/// size (supports multi-100 GB bundles).
pub fn encode_bundle_v2_streaming<W>(
    options: &BundleV2Options,
    inputs: &mut [BundleV2Input],
    signing_key: &SigningKey,
    mut writer: W,
) -> Result<BundleV2Manifest>
where
    W: Write,
{
    validate_chunk_size(options.chunk_size)?;
    if inputs.is_empty() {
        return Err(invalid_v2("ZEUSAB2 bundle requires at least one object"));
    }
    if options.exporter.is_empty() || options.exporter.len() > 64 {
        return Err(invalid_v2("invalid ZEUSAB2 exporter"));
    }

    let mut chunk_buf = vec![0u8; options.chunk_size as usize];
    let mut bundle_merkle = StreamingMerkleHasher::new();
    let mut objects = Vec::with_capacity(inputs.len());
    let mut total_bytes = 0u64;

    // Pass 1: streaming hash & O(log N) Merkle frontier calculation (O(1) chunk RAM).
    for (obj_idx, input) in inputs.iter_mut().enumerate() {
        let obj_u32 = u32::try_from(obj_idx).map_err(|_| invalid_v2("too many objects"))?;
        let mut reader = (input.open_reader)()?;
        let mut dual = DualHasher::new();
        let mut obj_merkle = StreamingMerkleHasher::new();
        let mut chunk_idx = 0u32;
        loop {
            let n = read_chunk(reader.as_mut(), &mut chunk_buf)?;
            if n == 0 {
                break;
            }
            let slice = &chunk_buf[..n];
            dual.update(slice);
            let leaf = merkle_leaf_hash(obj_u32, chunk_idx, slice);
            obj_merkle.push_leaf(leaf);
            bundle_merkle.push_leaf(leaf);
            chunk_idx = chunk_idx
                .checked_add(1)
                .ok_or_else(|| invalid_v2("chunk count overflow"))?;
        }
        let digests = dual.finalize();
        total_bytes = total_bytes
            .checked_add(digests.size_bytes)
            .ok_or_else(|| invalid_v2("bundle byte count overflow"))?;
        let name = input
            .name
            .clone()
            .unwrap_or_else(|| format!("objects/{}", digests.blake3));
        objects.push(BundleV2Object {
            name,
            blake3: digests.blake3,
            sha256: digests.sha256,
            size_bytes: digests.size_bytes,
            chunk_count: u64::from(chunk_idx),
            merkle_root: obj_merkle.finalize(),
            media_type: input.media_type.clone(),
        });
    }

    let root_merkle = bundle_merkle.finalize();
    let manifest = BundleV2Manifest {
        version: 2,
        bundle_id: IdGenerator::new().next_ulid().to_string(),
        exporter: options.exporter.clone(),
        profile: options.profile.clone(),
        content_class: options.content_class.clone(),
        created_at: options.created_at,
        chunk_size: options.chunk_size,
        total_bytes,
        root_merkle_blake3: root_merkle,
        records: options.records.clone(),
        objects,
        fec_params: options.fec_params.clone(),
    };

    let manifest_jcs = to_jcs_bytes(&manifest)?;
    let envelope = sign_ed25519(ZEUSAB2_MEDIA_TYPE, &manifest_jcs, signing_key);
    let envelope_jcs = to_jcs_bytes(&envelope)?;
    if envelope_jcs.len() > MAX_ENVELOPE_BYTES {
        return Err(invalid_v2("ZEUSAB2 DSSE envelope exceeds size limit"));
    }

    // Write header + DSSE envelope.
    writer.write_all(ZEUSAB2_MAGIC)?;
    writer.write_all(&(envelope_jcs.len() as u32).to_le_bytes())?;
    writer.write_all(&envelope_jcs)?;

    // Pass 2: stream chunk frames using the same single reusable chunk buffer.
    for (obj_idx, input) in inputs.iter_mut().enumerate() {
        let obj_u32 = u32::try_from(obj_idx).map_err(|_| invalid_v2("too many objects"))?;
        let mut reader = (input.open_reader)()?;
        let mut chunk_idx = 0u32;
        let mut written = 0u64;
        loop {
            let n = read_chunk(reader.as_mut(), &mut chunk_buf)?;
            if n == 0 {
                break;
            }
            let slice = &chunk_buf[..n];
            let leaf = merkle_leaf_hash(obj_u32, chunk_idx, slice);
            writer.write_all(ZEUSAB2_CHUNK_MAGIC)?;
            writer.write_all(&obj_u32.to_le_bytes())?;
            writer.write_all(&chunk_idx.to_le_bytes())?;
            writer.write_all(&(n as u32).to_le_bytes())?;
            writer.write_all(leaf.as_bytes())?;
            writer.write_all(slice)?;
            written = written.saturating_add(n as u64);
            chunk_idx = chunk_idx
                .checked_add(1)
                .ok_or_else(|| invalid_v2("chunk count overflow"))?;
        }
        if written != manifest.objects[obj_idx].size_bytes {
            return Err(ArtifactError::DigestMismatch);
        }
    }

    // Write stream trailer with root Merkle digest.
    writer.write_all(ZEUSAB2_TRAILER_MAGIC)?;
    writer.write_all(root_merkle.as_bytes())?;
    writer.flush()?;

    Ok(manifest)
}

/// Streaming fail-closed `ZEUSAB2` verifier and decoder.
///
/// Verifies the Ed25519 DSSE envelope in [`Self::open`] before reading any payload chunks, then
/// streams chunks with a single reusable `chunk_size` buffer (O(1) memory).
pub struct BundleV2Reader<R: Read> {
    reader: R,
    manifest: BundleV2Manifest,
    matched_key_id: String,
}

impl<R: Read> BundleV2Reader<R> {
    /// Reads and cryptographically verifies the `ZEUSAB2` header and DSSE Ed25519 envelope.
    pub fn open(mut reader: R, trusted_keys: &[TrustedEd25519Key]) -> Result<Self> {
        let mut magic = [0u8; 8];
        reader
            .read_exact(&mut magic)
            .map_err(|_| invalid_v2("truncated ZEUSAB2 magic"))?;
        if &magic != ZEUSAB2_MAGIC {
            return Err(invalid_v2("invalid ZEUSAB2 magic"));
        }
        let mut len_bytes = [0u8; 4];
        reader
            .read_exact(&mut len_bytes)
            .map_err(|_| invalid_v2("truncated ZEUSAB2 envelope length"))?;
        let env_len = u32::from_le_bytes(len_bytes) as usize;
        if env_len == 0 || env_len > MAX_ENVELOPE_BYTES {
            return Err(invalid_v2("ZEUSAB2 envelope length out of bounds"));
        }
        let mut env_raw = vec![0u8; env_len];
        reader
            .read_exact(&mut env_raw)
            .map_err(|_| invalid_v2("truncated ZEUSAB2 envelope"))?;
        let envelope: DsseEnvelope = serde_json::from_slice(&env_raw)?;
        let verified = verify_ed25519(&envelope, Some(ZEUSAB2_MEDIA_TYPE), trusted_keys)?;
        let manifest: BundleV2Manifest = serde_json::from_slice(&verified.payload)?;
        if manifest.version != 2 {
            return Err(ArtifactError::VersionUnsupported);
        }
        validate_chunk_size(manifest.chunk_size)?;
        if manifest.objects.is_empty() {
            return Err(invalid_v2("ZEUSAB2 manifest contains no objects"));
        }
        let declared_total = manifest
            .objects
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.size_bytes))
            .ok_or_else(|| invalid_v2("ZEUSAB2 object sizes overflow"))?;
        if declared_total != manifest.total_bytes {
            return Err(invalid_v2("ZEUSAB2 total_bytes disagrees with objects"));
        }
        Ok(Self {
            reader,
            manifest,
            matched_key_id: verified.matched_key_id,
        })
    }

    /// The DSSE-verified manifest.
    #[must_use]
    pub fn manifest(&self) -> &BundleV2Manifest {
        &self.manifest
    }

    /// Trusted Ed25519 key id that verified the manifest.
    #[must_use]
    pub fn matched_key_id(&self) -> &str {
        &self.matched_key_id
    }

    /// Streams and verifies every chunk, object digest, per-object Merkle root, bundle Merkle
    /// root, and stream trailer without retaining payload bytes in memory.
    pub fn verify_all(self) -> Result<BundleV2Verified> {
        self.decode_to(|_, _, _, _| Ok(()))
    }

    /// Streams chunks to `on_chunk(object_index, object_meta, offset, bytes)` and verifies all
    /// object digests, per-object Merkle roots, bundle Merkle root, and stream trailer before
    /// returning `Ok`.
    ///
    /// Allocates exactly one reusable buffer of `manifest.chunk_size` bytes (O(1) memory).
    ///
    /// # Security Invariant — Tentative Streaming Delivery
    ///
    /// `on_chunk` receives **tentative, not-yet-authenticated** chunk bytes as they stream off the
    /// underlying reader. Per-chunk framing (`Z2CK`) only checks each chunk against the frame's
    /// self-declared leaf hash; cryptographic authentication against the DSSE-signed
    /// `BundleV2Object` digests (`sha256`, `blake3`), per-object `merkle_root`, and bundle-wide
    /// `root_merkle_blake3` completes **only** when `decode_to` returns `Ok(BundleV2Verified)`.
    ///
    /// Callers **MUST** stage bytes received in `on_chunk` into an isolated temporary file or
    /// buffer (for example a `.zpart` staging file) and **MUST** discard/unlink all staged bytes
    /// if `decode_to` returns `Err(_)`. Never expose or publish streamed bytes until `decode_to`
    /// returns `Ok`.
    pub fn decode_to<F>(mut self, mut on_chunk: F) -> Result<BundleV2Verified>
    where
        F: FnMut(usize, &BundleV2Object, u64, &[u8]) -> Result<()>,
    {
        let chunk_cap = self.manifest.chunk_size as usize;
        let mut chunk_buf = vec![0u8; chunk_cap];
        let mut bundle_merkle = StreamingMerkleHasher::new();
        let mut chunks_verified = 0u64;
        let mut payload_bytes = 0u64;

        for (obj_idx, obj) in self.manifest.objects.iter().enumerate() {
            let expected_obj_u32 =
                u32::try_from(obj_idx).map_err(|_| invalid_v2("too many objects"))?;
            let mut dual = DualHasher::new();
            let mut obj_merkle = StreamingMerkleHasher::new();
            let mut offset = 0u64;

            for chunk_idx in 0..obj.chunk_count {
                let expected_chunk_u32 =
                    u32::try_from(chunk_idx).map_err(|_| invalid_v2("chunk index overflow"))?;
                let mut hdr = [0u8; 48];
                self.reader
                    .read_exact(&mut hdr)
                    .map_err(|_| invalid_v2("truncated ZEUSAB2 chunk header"))?;
                if &hdr[0..4] != ZEUSAB2_CHUNK_MAGIC {
                    return Err(invalid_v2("invalid ZEUSAB2 chunk magic"));
                }
                let got_obj = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
                let got_chunk = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
                let chunk_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
                let mut declared_leaf = [0u8; 32];
                declared_leaf.copy_from_slice(&hdr[16..48]);
                if got_obj != expected_obj_u32
                    || got_chunk != expected_chunk_u32
                    || chunk_len == 0
                    || chunk_len > chunk_cap
                {
                    return Err(invalid_v2("ZEUSAB2 chunk framing mismatch"));
                }
                let slice = &mut chunk_buf[..chunk_len];
                self.reader
                    .read_exact(slice)
                    .map_err(|_| invalid_v2("truncated ZEUSAB2 chunk payload"))?;

                let computed_leaf = merkle_leaf_hash(got_obj, got_chunk, slice);
                if computed_leaf.as_bytes() != &declared_leaf {
                    return Err(ArtifactError::DigestMismatch);
                }
                dual.update(slice);
                obj_merkle.push_leaf(computed_leaf);
                bundle_merkle.push_leaf(computed_leaf);

                on_chunk(obj_idx, obj, offset, slice)?;
                offset = offset
                    .checked_add(chunk_len as u64)
                    .ok_or_else(|| invalid_v2("offset overflow"))?;
                payload_bytes = payload_bytes
                    .checked_add(chunk_len as u64)
                    .ok_or_else(|| invalid_v2("payload byte overflow"))?;
                chunks_verified = chunks_verified.saturating_add(1);
            }

            let digests = dual.finalize();
            if digests.size_bytes != obj.size_bytes
                || digests.blake3 != obj.blake3
                || digests.sha256 != obj.sha256
                || obj_merkle.finalize() != obj.merkle_root
            {
                return Err(ArtifactError::DigestMismatch);
            }
        }

        // Verify trailer magic, root Merkle hash, and absence of trailing garbage.
        let mut trailer = [0u8; 40];
        self.reader
            .read_exact(&mut trailer)
            .map_err(|_| invalid_v2("truncated ZEUSAB2 trailer"))?;
        if &trailer[0..8] != ZEUSAB2_TRAILER_MAGIC {
            return Err(invalid_v2("invalid ZEUSAB2 trailer magic"));
        }
        let computed_root = bundle_merkle.finalize();
        if computed_root != self.manifest.root_merkle_blake3
            || &trailer[8..40] != computed_root.as_bytes()
        {
            return Err(ArtifactError::DigestMismatch);
        }
        let mut extra = [0u8; 1];
        if self.reader.read(&mut extra)? != 0 {
            return Err(invalid_v2("trailing bytes after ZEUSAB2 trailer"));
        }

        Ok(BundleV2Verified {
            manifest: self.manifest,
            matched_key_id: self.matched_key_id,
            chunks_verified,
            payload_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// Deterministic zero-allocation synthetic byte generator implementing `Read`.
    struct PatternReader {
        remaining: u64,
        pos: u64,
        seed: u8,
    }

    impl PatternReader {
        fn new(len: u64, seed: u8) -> Self {
            Self {
                remaining: len,
                pos: 0,
                seed,
            }
        }
    }

    impl Read for PatternReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Ok(0);
            }
            let n = (buf.len() as u64).min(self.remaining) as usize;
            for (i, b) in buf[..n].iter_mut().enumerate() {
                let idx = self.pos + i as u64;
                *b = ((idx.wrapping_mul(31) ^ u64::from(self.seed)) & 0xff) as u8;
            }
            self.pos += n as u64;
            self.remaining -= n as u64;
            Ok(n)
        }
    }

    #[test]
    fn streaming_48mib_bundle_exceeds_v1_cap_with_o1_chunk_memory() {
        // 48 MiB exceeds ZEUSAB1's 32 MiB ceiling and spans 12 full 4 MiB chunks.
        // We stream through a temporary file so the test itself never holds 48 MiB in RAM.
        let total_size: u64 = 48 * 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let bundle_path = dir.path().join("weights.zeusab2");

        let sk = signing_key(11);
        let trusted = [TrustedEd25519Key::from_verifying_key(sk.verifying_key())];
        let opts = BundleV2Options {
            exporter: "zeus-edge".into(),
            profile: "airkiss-rx".into(),
            content_class: "model-weights".into(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            created_at: Timestamp::UNIX_EPOCH,
            ..BundleV2Options::default()
        };

        let mut inputs = [BundleV2Input::new(
            Some("shard-00001.safetensors".into()),
            Some("application/octet-stream".into()),
            move || Ok(Box::new(PatternReader::new(total_size, 0x5A)) as Box<dyn Read>),
        )];

        let out_file = std::fs::File::create(&bundle_path).unwrap();
        let writer = std::io::BufWriter::with_capacity(64 * 1024, out_file);
        let manifest = encode_bundle_v2_streaming(&opts, &mut inputs, &sk, writer).unwrap();
        assert_eq!(manifest.version, 2);
        assert_eq!(manifest.total_bytes, total_size);
        assert_eq!(manifest.objects[0].chunk_count, 12);

        // Stream-decode and verify O(1) chunk sizing and bit-exact payload restoration.
        let in_file = std::fs::File::open(&bundle_path).unwrap();
        let reader = BundleV2Reader::open(std::io::BufReader::new(in_file), &trusted).unwrap();
        assert_eq!(
            reader.manifest().root_merkle_blake3,
            manifest.root_merkle_blake3
        );

        let mut max_chunk_seen = 0usize;
        let mut bytes_seen = 0u64;
        let verified = reader
            .decode_to(|obj_idx, _obj, offset, chunk| {
                assert_eq!(obj_idx, 0);
                assert_eq!(offset, bytes_seen);
                max_chunk_seen = max_chunk_seen.max(chunk.len());
                // Spot-check first and last byte of each chunk against generator formula.
                assert_eq!(chunk[0], ((offset.wrapping_mul(31) ^ 0x5A) & 0xff) as u8);
                let last_idx = offset + (chunk.len() as u64) - 1;
                assert_eq!(
                    chunk[chunk.len() - 1],
                    ((last_idx.wrapping_mul(31) ^ 0x5A) & 0xff) as u8
                );
                bytes_seen += chunk.len() as u64;
                Ok(())
            })
            .unwrap();

        assert_eq!(max_chunk_seen, DEFAULT_CHUNK_SIZE as usize);
        assert_eq!(bytes_seen, total_size);
        assert_eq!(verified.chunks_verified, 12);
        assert_eq!(verified.payload_bytes, total_size);
    }

    #[test]
    fn rejects_untrusted_key_and_detects_chunk_or_trailer_tampering() {
        let sk = signing_key(3);
        let other = signing_key(4);
        let trusted = [TrustedEd25519Key::from_verifying_key(sk.verifying_key())];
        let wrong_trusted = [TrustedEd25519Key::from_verifying_key(other.verifying_key())];

        let opts = BundleV2Options {
            chunk_size: MIN_CHUNK_SIZE,
            created_at: Timestamp::UNIX_EPOCH,
            ..BundleV2Options::default()
        };
        let mut inputs = [
            BundleV2Input::new(
                Some("doc-a.md".into()),
                Some("text/markdown".into()),
                || Ok(Box::new(PatternReader::new(10_000, 1)) as Box<dyn Read>),
            ),
            BundleV2Input::new(Some("empty.txt".into()), Some("text/plain".into()), || {
                Ok(Box::new(PatternReader::new(0, 2)) as Box<dyn Read>)
            }),
        ];

        let mut encoded = Vec::new();
        encode_bundle_v2_streaming(&opts, &mut inputs, &sk, &mut encoded).unwrap();

        // Untrusted key fails immediately at open() before reading payload.
        assert!(BundleV2Reader::open(Cursor::new(&encoded), &wrong_trusted).is_err());

        // Valid bundle verifies cleanly.
        let verified = BundleV2Reader::open(Cursor::new(&encoded), &trusted)
            .unwrap()
            .verify_all()
            .unwrap();
        assert_eq!(verified.payload_bytes, 10_000);
        assert_eq!(verified.chunks_verified, 3);

        // Flip 1 bit in payload -> DigestMismatch.
        let mut tampered_payload = encoded.clone();
        let mid = tampered_payload.len() - 100;
        tampered_payload[mid] ^= 0x01;
        assert!(matches!(
            BundleV2Reader::open(Cursor::new(&tampered_payload), &trusted)
                .unwrap()
                .verify_all(),
            Err(ArtifactError::DigestMismatch)
        ));

        // Flip 1 bit in trailer root hash -> DigestMismatch.
        let mut tampered_trailer = encoded.clone();
        let last = tampered_trailer.len() - 1;
        tampered_trailer[last] ^= 0x80;
        assert!(matches!(
            BundleV2Reader::open(Cursor::new(&tampered_trailer), &trusted)
                .unwrap()
                .verify_all(),
            Err(ArtifactError::DigestMismatch)
        ));

        // Trailing garbage rejected.
        let mut with_trailing = encoded;
        with_trailing.push(0x00);
        assert!(
            BundleV2Reader::open(Cursor::new(&with_trailing), &trusted)
                .unwrap()
                .verify_all()
                .is_err()
        );
    }
}
