//! A Merkle mountain range over 32-byte leaves, with inclusion proofs.
//!
//! ```text
//! leaf(i)    = BLAKE3(0x00 || u64le(i) || H(i))            i = 1 .. k
//! node(l, r) = BLAKE3(0x01 || l || r)
//! peaks      = the roots of the perfect trees of the binary decomposition of k, largest first
//! root(k)    = BLAKE3(0x02 || u64le(k) || peak_1 || ... || peak_m)
//! ```
//!
//! Leaves bind their index and the root binds `k`, so a proof cannot move a
//! leaf or change the shape. The hashes are holm's block roots, byte for byte.

use serde::{Deserialize, Serialize};

/// The most hashes a proof's path or other peaks may hold: a tree of `u64` leaves is 64 high.
pub const MAX_PROOF_HASHES: usize = 64;

/// The number of bits of a leaf count.
const COUNT_BITS: u32 = u64::BITS;

const LEAF_TAG: u8 = 0;
const NODE_TAG: u8 = 1;
const ROOT_TAG: u8 = 2;

/// A 32-byte hash of the range.
pub type Hash = [u8; 32];

/// The peaks of a range, enough to extend it and to compute its root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mmr {
    count: u64,
    peaks: Vec<Hash>,
}

impl Mmr {
    /// Returns the range over `leaves`, the first being `H(1)`.
    pub fn from_leaves(leaves: &[Hash]) -> Self {
        let mut mmr = Self::default();
        for leaf in leaves {
            mmr.push(leaf);
        }
        mmr
    }

    /// Returns the number of leaves.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Appends `H(count + 1)`.
    pub fn push(&mut self, input: &Hash) {
        self.count += 1;
        let mut hash = leaf(self.count, input);
        // Each trailing one bit of the old count is a peak of the height the new node reaches.
        for _ in 0..(self.count - 1).trailing_ones() {
            let Some(left) = self.peaks.pop() else {
                break;
            };
            hash = node(&left, &hash);
        }
        self.peaks.push(hash);
    }

    /// Returns `root(count)`.
    pub fn root(&self) -> Hash {
        root_of(self.count, &self.peaks)
    }
}

/// An inclusion proof of a single leaf under `root(k)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// The siblings from the leaf up to its peak.
    pub path: Vec<Hash>,
    /// The other peaks, largest first, without the leaf's own.
    pub peaks: Vec<Hash>,
}

/// Returns the inclusion proof of leaf `i` among `leaves`, or `None` outside `1 ..= len`.
pub fn prove(leaves: &[Hash], i: u64) -> Option<Proof> {
    let k = u64::try_from(leaves.len()).ok()?;
    let (position, _, mut index) = locate(k, i)?;
    let mut path = Vec::new();
    let mut peaks = Vec::new();
    let mut rest = leaves;
    let mut first = 1;
    for (at, height) in heights(k).enumerate() {
        let (tree, after) = rest.split_at_checked(1 << height)?;
        let mut level: Vec<Hash> = (first..).zip(tree).map(|(i, h)| leaf(i, h)).collect();
        if at == position {
            while level.len() > 1 {
                path.push(*level.get(usize::try_from(index ^ 1).ok()?)?);
                level = parents(&level);
                index /= 2;
            }
        } else {
            while level.len() > 1 {
                level = parents(&level);
            }
            peaks.extend(level.first());
        }
        rest = after;
        first += 1 << height;
    }
    Some(Proof { path, peaks })
}

/// Returns `true` if `input` is leaf `i` of `root`, a root over `k` leaves, by `proof`.
pub fn verify(root: &Hash, k: u64, i: u64, input: &Hash, proof: &Proof) -> bool {
    roots(k, i, input, proof).is_some_and(|(full, _)| full == *root)
}

/// Returns `root(i - 1)` if `proof` shows `input` as leaf `i` of `root`, a root over `k` leaves.
///
/// So the proof of leaf `m + 1` under `root(n)` shows that `root(m)` is a prefix of `root(n)`.
pub fn prefix_root(root: &Hash, k: u64, i: u64, input: &Hash, proof: &Proof) -> Option<Hash> {
    let (full, before) = roots(k, i, input, proof)?;
    (full == *root).then_some(before)
}

/// Returns `root(k)` and `root(i - 1)` that `proof` gives for `input` as leaf `i`.
///
/// Refuses a proof of the wrong shape before hashing anything.
fn roots(k: u64, i: u64, input: &Hash, proof: &Proof) -> Option<(Hash, Hash)> {
    if proof.path.len() > MAX_PROOF_HASHES || proof.peaks.len() > MAX_PROOF_HASHES {
        return None;
    }
    let (position, height, mut index) = locate(k, i)?;
    let peak_count = usize::try_from(k.count_ones()).ok()?;
    if proof.path.len() != usize::try_from(height).ok()? || proof.peaks.len() + 1 != peak_count {
        return None;
    }
    let mut hash = leaf(i, input);
    // The peaks of root(i - 1): the larger peaks, then the left siblings on the path, largest first.
    let mut before = proof.peaks.get(..position)?.to_vec();
    for sibling in &proof.path {
        hash = if index & 1 == 0 {
            node(&hash, sibling)
        } else {
            before.insert(position, *sibling);
            node(sibling, &hash)
        };
        index >>= 1;
    }
    let mut peaks = proof.peaks.clone();
    peaks.insert(position, hash);
    Some((root_of(k, &peaks), root_of(i - 1, &before)))
}

/// Returns the position of leaf `i`'s tree among the peaks, its height and the leaf's index in it.
fn locate(k: u64, i: u64) -> Option<(usize, u32, u64)> {
    if i == 0 || i > k {
        return None;
    }
    let mut start = 0u64;
    for (position, height) in heights(k).enumerate() {
        let size = 1u64 << height;
        if i - 1 < start + size {
            return Some((position, height, i - 1 - start));
        }
        start += size;
    }
    None
}

/// Returns the heights of the perfect trees of `k` leaves, largest first.
fn heights(k: u64) -> impl Iterator<Item = u32> {
    (0..COUNT_BITS)
        .rev()
        .filter(move |height| k & (1 << height) != 0)
}

/// Returns the level above `level`, whose length is even.
fn parents(level: &[Hash]) -> Vec<Hash> {
    let (pairs, _) = level.as_chunks::<2>();
    pairs
        .iter()
        .map(|[left, right]| node(left, right))
        .collect()
}

/// Returns the hash of leaf `input` at index `i`.
fn leaf(i: u64, input: &Hash) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher
        .update(&[LEAF_TAG])
        .update(&i.to_le_bytes())
        .update(input);
    *hasher.finalize().as_bytes()
}

/// Returns the hash of an inner node over its children.
fn node(left: &Hash, right: &Hash) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[NODE_TAG]).update(left).update(right);
    *hasher.finalize().as_bytes()
}

/// Returns the root over `k` leaves with `peaks`, largest first.
fn root_of(k: u64, peaks: &[Hash]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[ROOT_TAG]).update(&k.to_le_bytes());
    for peak in peaks {
        hasher.update(peak);
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!("vectors/mmr.txt");

    fn input(i: u64) -> Hash {
        *blake3::hash(&i.to_le_bytes()).as_bytes()
    }

    fn inputs(k: u64) -> Vec<Hash> {
        (1..=k).map(input).collect()
    }

    fn hashes(field: &str) -> Vec<Hash> {
        let hashes = field.split(',').filter(|hash| *hash != "-");
        hashes
            .map(|hash| hex::decode(hash).unwrap().try_into().unwrap())
            .collect()
    }

    #[test]
    fn the_roots_equal_the_vectors() {
        let mut lines = VECTORS.lines();
        let mut roots = 0;
        while let Some(line) = lines.next() {
            let Some(k) = line.strip_prefix("k = ") else {
                continue;
            };
            let root = lines.next().unwrap().strip_prefix("root = ").unwrap();
            let mmr = Mmr::from_leaves(&inputs(k.parse().unwrap()));
            assert_eq!(hex::encode(mmr.root()), root, "k = {k}");
            roots += 1;
        }
        assert_eq!(roots, 6);
    }

    #[test]
    fn the_proofs_equal_the_vectors() {
        let mut proofs = 0;
        for line in VECTORS.lines().filter(|line| line.starts_with("proof ")) {
            let [_, k, i, root, path, peaks] = line.split(' ').collect::<Vec<_>>()[..] else {
                panic!("{line}");
            };
            let (k, i): (u64, u64) = (k.parse().unwrap(), i.parse().unwrap());
            let root = hashes(root)[0];
            let proof = Proof {
                path: hashes(path),
                peaks: hashes(peaks),
            };
            assert_eq!(Mmr::from_leaves(&inputs(k)).root(), root, "{line}");
            assert_eq!(prove(&inputs(k), i), Some(proof.clone()), "{line}");
            assert!(verify(&root, k, i, &input(i), &proof), "{line}");
            proofs += 1;
        }
        assert_eq!(proofs, 7);
    }

    #[test]
    fn every_leaf_proves_under_its_root() {
        for k in [1u64, 2, 3, 5, 7, 8, 13, 64, 100] {
            let leaves = inputs(k);
            let root = Mmr::from_leaves(&leaves).root();
            for i in 1..=k {
                let proof = prove(&leaves, i).unwrap();
                assert!(verify(&root, k, i, &input(i), &proof), "k {k} i {i}");
                assert!(!verify(&root, k, i, &input(i + 1), &proof));
            }
            assert!(prove(&leaves, 0).is_none());
            assert!(prove(&leaves, k + 1).is_none());
        }
    }

    #[test]
    fn a_proof_of_a_moved_leaf_fails() {
        let leaves = inputs(8);
        let root = Mmr::from_leaves(&leaves).root();
        let proof = prove(&leaves, 3).unwrap();
        for i in [1, 2, 4, 5, 8] {
            assert!(!verify(&root, 8, i, &input(3), &proof), "i {i}");
        }
    }

    #[test]
    fn a_proof_shows_every_shorter_root_as_a_prefix() {
        let leaves = inputs(13);
        let root = Mmr::from_leaves(&leaves).root();
        for m in 0..13u64 {
            let proof = prove(&leaves, m + 1).unwrap();
            let prefix = prefix_root(&root, 13, m + 1, &input(m + 1), &proof);
            let expected = Mmr::from_leaves(&leaves[..usize::try_from(m).unwrap()]).root();
            assert_eq!(prefix, Some(expected), "m {m}");
        }
    }
}
