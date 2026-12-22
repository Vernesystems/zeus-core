//! Domain-separated binary BLAKE3 Merkle trees and O(log N) inclusion proofs for FEC source blocks.

use serde::{Deserialize, Serialize};
use zeus_types::Hex256;

const BLOCK_LEAF_DOMAIN: &[u8] = b"ak1:block:leaf\0";
const BLOCK_NODE_DOMAIN: &[u8] = b"ak1:block:node\0";
const BLOCK_EMPTY_DOMAIN: &[u8] = b"ak1:block:empty\0";

/// Computes the domain-separated BLAKE3 leaf digest for one source block.
#[must_use]
pub fn block_leaf_hash(sbn: u16, block_bytes: &[u8]) -> Hex256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BLOCK_LEAF_DOMAIN);
    hasher.update(&sbn.to_le_bytes());
    hasher.update(&(block_bytes.len() as u32).to_le_bytes());
    hasher.update(block_bytes);
    Hex256::from_bytes(*hasher.finalize().as_bytes())
}

fn node_hash(left: Hex256, right: Hex256) -> Hex256 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(BLOCK_NODE_DOMAIN);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    Hex256::from_bytes(*hasher.finalize().as_bytes())
}

/// One step in a binary Merkle inclusion proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofStep {
    /// Sibling node digest.
    pub sibling: Hex256,
    /// True when `sibling` sits on the left (`hash(sibling, acc)`), false when on the right.
    pub sibling_is_left: bool,
}

/// O(log N) inclusion proof binding a decoded source block `(sbn, bytes)` to a Merkle root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMerkleProof {
    /// Source block number proven by this path.
    pub sbn: u16,
    /// Leaf hash of the source block.
    pub leaf: Hex256,
    /// Sibling hashes from leaf level up to the root.
    pub steps: Vec<ProofStep>,
}

impl BlockMerkleProof {
    /// Verifies that `(sbn, block_bytes)` hashes to `self.leaf` and walks to `expected_root`.
    #[must_use]
    pub fn verify(&self, sbn: u16, block_bytes: &[u8], expected_root: Hex256) -> bool {
        if self.sbn != sbn {
            return false;
        }
        let computed_leaf = block_leaf_hash(sbn, block_bytes);
        if computed_leaf != self.leaf {
            return false;
        }
        let mut acc = computed_leaf;
        for step in &self.steps {
            acc = if step.sibling_is_left {
                node_hash(step.sibling, acc)
            } else {
                node_hash(acc, step.sibling)
            };
        }
        acc == expected_root
    }
}

/// Complete binary BLAKE3 Merkle tree over a sequence of source-block leaves.
#[derive(Debug, Clone)]
pub struct BlockMerkleTree {
    levels: Vec<Vec<Hex256>>,
}

impl BlockMerkleTree {
    /// Builds a Merkle tree from ordered source-block leaf digests.
    #[must_use]
    pub fn from_leaves(leaves: Vec<Hex256>) -> Self {
        if leaves.is_empty() {
            let empty = Hex256::from_bytes(*blake3::hash(BLOCK_EMPTY_DOMAIN).as_bytes());
            return Self {
                levels: vec![vec![empty]],
            };
        }
        let mut levels = vec![leaves];
        while levels.last().is_some_and(|lvl| lvl.len() > 1) {
            let prev = levels.last().unwrap();
            let mut next = Vec::with_capacity(prev.len().div_ceil(2));
            let mut i = 0;
            while i < prev.len() {
                if i + 1 < prev.len() {
                    next.push(node_hash(prev[i], prev[i + 1]));
                } else {
                    // Promote lone odd node upward cleanly.
                    next.push(prev[i]);
                }
                i += 2;
            }
            levels.push(next);
        }
        Self { levels }
    }

    /// Builds a Merkle tree directly from source blocks.
    #[must_use]
    pub fn from_blocks<'a>(blocks: impl IntoIterator<Item = (u16, &'a [u8])>) -> Self {
        let leaves = blocks
            .into_iter()
            .map(|(sbn, data)| block_leaf_hash(sbn, data))
            .collect();
        Self::from_leaves(leaves)
    }

    /// Root BLAKE3 digest of all source blocks.
    #[must_use]
    pub fn root(&self) -> Hex256 {
        self.levels.last().unwrap()[0]
    }

    /// Generates an O(log N) inclusion proof for source block `index`.
    #[must_use]
    pub fn proof(&self, index: usize) -> Option<BlockMerkleProof> {
        let leaf = *self.levels.first()?.get(index)?;
        let sbn = u16::try_from(index).ok()?;
        let mut steps = Vec::new();
        let mut idx = index;
        for level in &self.levels[..self.levels.len().saturating_sub(1)] {
            if idx.is_multiple_of(2) {
                if idx + 1 < level.len() {
                    steps.push(ProofStep {
                        sibling: level[idx + 1],
                        sibling_is_left: false,
                    });
                }
            } else {
                steps.push(ProofStep {
                    sibling: level[idx - 1],
                    sibling_is_left: true,
                });
            }
            idx /= 2;
        }
        Some(BlockMerkleProof { sbn, leaf, steps })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_proofs_verify_and_reject_tampering_for_odd_and_even_block_counts() {
        for count in [1usize, 2, 3, 5, 8, 13] {
            let blocks: Vec<Vec<u8>> = (0..count)
                .map(|i| vec![(i as u8).wrapping_mul(17); 128 + i * 7])
                .collect();
            let tree = BlockMerkleTree::from_blocks(
                blocks
                    .iter()
                    .enumerate()
                    .map(|(i, b)| (i as u16, b.as_slice())),
            );
            let root = tree.root();
            for (i, block) in blocks.iter().enumerate() {
                let proof = tree.proof(i).unwrap();
                assert!(proof.verify(i as u16, block, root));
                // Wrong SBN fails.
                assert!(!proof.verify((i + 1) as u16, block, root));
                // Tampered payload fails.
                let mut bad = block.clone();
                bad[0] ^= 0x01;
                assert!(!proof.verify(i as u16, &bad, root));
            }
        }
    }
}
