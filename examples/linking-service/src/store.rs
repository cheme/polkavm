//! Merkle-proven external data store, ported from the `jam_public` tutorial
//! state store (`token-ledger-state-v2/src/merkle.rs`).
//!
//! Fixed-size binary tree (TREE_DEPTH = 15) with BLAKE2b-512 truncated to the
//! first 32 bytes, matching `blake2b_simd::State::new()` usage in jam_public.
//! Keys map to tree indices via `tree_index_from_key`; leaves hash the value
//! hash together with the key. Proofs are fixed-size sibling paths plus the
//! value hash, matching `src/example/store.zig` in the Zig service.
//! TODO @cheme these kind of small, target oriented, merkle collections quite usefull, a better
//! one could make sense.

use blake2b_simd::State as Blake2bState;
use std::collections::BTreeMap;

pub type Hash = [u8; 32];
pub type TreeIndex = u16;

pub const EMPTY_HASH: Hash = [0u8; 32];
pub const TREE_DEPTH: usize = 15;
pub const TREE_SIZE: usize = 1 << TREE_DEPTH;
pub const TREE_HASHES: usize = (TREE_SIZE * 2) - 1;

/// Encoded proof: 32-byte value hash followed by TREE_DEPTH 32-byte siblings.
pub const PROOF_SIZE: usize = 32 + TREE_DEPTH * 32;

/// BLAKE2b-512 over the concatenation of all parts, truncated to 32 bytes.
/// Empty input (or all-empty parts) hashes to EMPTY_HASH.
pub fn hash_multiple(parts: &[&[u8]]) -> Hash {
    if parts.is_empty() || parts.iter().all(|part| part.is_empty()) {
        return EMPTY_HASH;
    }
    let mut hasher = Blake2bState::new();
    for part in parts {
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&out.as_bytes()[..32]);
    hash
}

pub fn hash_pair(h1: &Hash, h2: &Hash) -> Hash {
    if h1 == &EMPTY_HASH && h2 == &EMPTY_HASH {
        return EMPTY_HASH;
    }
    hash_multiple(&[h1, h2])
}

pub fn tree_index_from_key(key: &[u8]) -> TreeIndex {
    let hash = hash_multiple(&[key]);
    u16::from_le_bytes([hash[0], hash[1] & 0xfe])
}

pub fn leaf_hash(value: &Hash, key: &[u8]) -> Hash {
    hash_multiple(&[value, key])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub value: Hash,
    pub siblings: [Hash; TREE_DEPTH],
}

impl Proof {
    pub fn encode(&self) -> [u8; PROOF_SIZE] {
        let mut out = [0u8; PROOF_SIZE];
        out[0..32].copy_from_slice(&self.value);
        for (i, sibling) in self.siblings.iter().enumerate() {
            let start = 32 + i * 32;
            out[start..start + 32].copy_from_slice(sibling);
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PROOF_SIZE {
            return None;
        }
        let mut value = [0u8; 32];
        value.copy_from_slice(&bytes[0..32]);
        let mut siblings = [[0u8; 32]; TREE_DEPTH];
        for (i, sibling) in siblings.iter_mut().enumerate() {
            let start = 32 + i * 32;
            sibling.copy_from_slice(&bytes[start..start + 32]);
        }
        Some(Self { value, siblings })
    }
}

/// Verify that `key` maps to `proof.value` in the tree with `root`.
pub fn verify_proof(root: &Hash, key: &[u8], proof: &Proof) -> bool {
    let mut hash = leaf_hash(&proof.value, key);
    let mut at = tree_index_from_key(key);
    for sibling in &proof.siblings {
        if at % 2 == 0 {
            hash = hash_pair(&hash, sibling);
        } else {
            hash = hash_pair(sibling, &hash);
        }
        at /= 2;
    }
    hash == *root
}

#[derive(Default)]
pub struct MerkleTree {
    hashes: BTreeMap<TreeIndex, Hash>,
}

impl MerkleTree {
    pub fn get_hash(&self, ix: TreeIndex) -> Hash {
        self.hashes.get(&ix).copied().unwrap_or(EMPTY_HASH)
    }

    pub fn root(&self) -> Hash {
        self.get_hash((TREE_HASHES - 1) as TreeIndex)
    }

    pub fn insert(&mut self, ix: TreeIndex, value_hash: Hash) {
        let mut hash = value_hash;
        let mut at = ix;
        let mut offset: TreeIndex = 0;
        for depth in 0..TREE_DEPTH {
            self.hashes.insert(offset + at, hash);
            if at % 2 == 0 {
                hash = hash_pair(&hash, &self.get_hash(offset + at + 1));
            } else {
                hash = hash_pair(&self.get_hash(offset + at - 1), &hash);
            }
            offset += 1u16 << (TREE_DEPTH - depth);
            at /= 2;
        }
        self.hashes.insert(offset + at, hash);
    }
}

struct Entry {
    key: Vec<u8>,
    value: Hash,
}

/// Full store used by the host example: entries plus merkle tree, can produce
/// proofs for registered blob names.
#[derive(Default)]
pub struct Store {
    tree: MerkleTree,
    entries: BTreeMap<TreeIndex, Entry>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update a key. Returns false on hash collision between
    /// different keys sharing a tree index.
    pub fn set(&mut self, key: &[u8], value: Hash) -> bool {
        let ix = tree_index_from_key(key);
        if let Some(entry) = self.entries.get_mut(&ix) {
            if entry.key != key {
                return false;
            }
            entry.value = value;
        } else {
            self.entries.insert(ix, Entry { key: key.to_vec(), value });
        }
        self.tree.insert(ix, leaf_hash(&value, key));
        true
    }

    pub fn get(&self, key: &[u8]) -> Option<Hash> {
        let ix = tree_index_from_key(key);
        let entry = self.entries.get(&ix)?;
        if entry.key != key {
            return None;
        }
        Some(entry.value)
    }

    pub fn root(&self) -> Hash {
        self.tree.root()
    }

    pub fn prove(&self, key: &[u8]) -> Option<Proof> {
        let ix = tree_index_from_key(key);
        let entry = self.entries.get(&ix)?;
        if entry.key != key {
            return None;
        }

        let mut siblings = [[0u8; 32]; TREE_DEPTH];
        let mut at = ix;
        let mut offset: TreeIndex = 0;
        for (depth, sibling) in siblings.iter_mut().enumerate() {
            if at % 2 == 0 {
                *sibling = self.tree.get_hash(offset + at + 1);
            } else {
                *sibling = self.tree.get_hash(offset + at - 1);
            }
            offset += 1u16 << (TREE_DEPTH - depth);
            at /= 2;
        }
        Some(Proof {
            value: entry.value,
            siblings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_store_has_empty_root() {
        let store = Store::new();
        assert_eq!(store.root(), EMPTY_HASH);
        assert!(store.prove(b"missing").is_none());
    }

    #[test]
    fn hash_matches_blake2b_simd_truncation() {
        // First 32 bytes of blake2b-512("hello"), matching Zig store test.
        let expected = [
            0xe4, 0xcf, 0xa3, 0x9a, 0x3d, 0x37, 0xbe, 0x31, 0xc5, 0x96, 0x09, 0xe8, 0x07, 0x97, 0x07, 0x99, 0xca, 0xa6, 0x8a, 0x19, 0xbf,
            0xaa, 0x15, 0x13, 0x5f, 0x16, 0x50, 0x85, 0xe0, 0x1d, 0x41, 0xa6,
        ];
        assert_eq!(hash_multiple(&[b"hello"]), expected);
        assert_eq!(hash_multiple(&[]), EMPTY_HASH);
    }

    #[test]
    fn store_proves_blob_and_updates_root_on_register() {
        let mut store = Store::new();
        assert_eq!(store.root(), EMPTY_HASH);

        let blob_hash = hash_multiple(&[b"slh-dsa-verify pvm blob bytes"]);
        assert!(store.set(b"slh-dsa-verify", blob_hash));
        let root0 = store.root();
        assert_ne!(root0, EMPTY_HASH);
        assert_eq!(store.get(b"slh-dsa-verify"), Some(blob_hash));

        let proof = store.prove(b"slh-dsa-verify").unwrap();
        assert!(verify_proof(&root0, b"slh-dsa-verify", &proof));

        let encoded = proof.encode();
        let decoded = Proof::decode(&encoded).unwrap();
        assert!(verify_proof(&root0, b"slh-dsa-verify", &decoded));
        assert!(Proof::decode(&encoded[..encoded.len() - 1]).is_none());

        // Wrong key, root, value or sibling must fail.
        assert!(!verify_proof(&root0, b"jam-render", &decoded));
        let mut bad_root = root0;
        bad_root[0] ^= 0x01;
        assert!(!verify_proof(&bad_root, b"slh-dsa-verify", &decoded));
        let mut bad_proof = decoded.clone();
        bad_proof.value[0] ^= 0x01;
        assert!(!verify_proof(&root0, b"slh-dsa-verify", &bad_proof));
        let mut bad_sibling = decoded.clone();
        bad_sibling.siblings[3][0] ^= 0x01;
        assert!(!verify_proof(&root0, b"slh-dsa-verify", &bad_sibling));

        // Registering a dependency updates the store and produces a new root.
        assert!(store.set(b"dep:slh-dsa-verify", blob_hash));
        let root1 = store.root();
        assert_ne!(root0, root1);
        // Old proof is for the old root and must not verify against the new one.
        assert!(!verify_proof(&root1, b"slh-dsa-verify", &decoded));
        let proof1 = store.prove(b"slh-dsa-verify").unwrap();
        assert!(verify_proof(&root1, b"slh-dsa-verify", &proof1));
        assert!(store.prove(b"unknown").is_none());
    }
}
