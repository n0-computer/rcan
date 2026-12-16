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

use crate::bounded;

/// The most hashes a proof's path or other peaks may hold: a tree of `u64` leaves is 64 high.
pub const MAX_PROOF_HASHES: usize = 64;

/// The number of bits of a leaf count.
const COUNT_BITS: u32 = u64::BITS;

const LEAF_TAG: u8 = 0;
const NODE_TAG: u8 = 1;
const ROOT_TAG: u8 = 2;

/// A 32-byte hash of the range.
pub type Hash = [u8; 32];

/// A range with every node, enough to extend it, to compute its root and to prove its leaves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mmr {
    count: u64,
    // The nodes by height, from the leaf hashes up, left to right.
    levels: Vec<Vec<Hash>>,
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
        for height in 0.. {
            if self.levels.len() == height {
                self.levels.push(Vec::new());
            }
            let Some(level) = self.levels.get_mut(height) else {
                return;
            };
            level.push(hash);
            if level.len() % 2 == 1 {
                return;
            }
            let [.., left, right] = level.as_slice() else {
                return;
            };
            hash = node(left, right);
        }
    }

    /// Returns `root(count)`.
    pub fn root(&self) -> Hash {
        root_of(self.count, &self.peaks())
    }

    /// Returns the inclusion proof of leaf `i`, or `None` outside `1 ..= count`.
    pub fn prove(&self, i: u64) -> Option<Proof> {
        let (position, height, _) = locate(self.count, i)?;
        let mut index = i - 1;
        let mut path = Vec::new();
        for level in self.levels.iter().take(usize::try_from(height).ok()?) {
            path.push(*level.get(usize::try_from(index ^ 1).ok()?)?);
            index >>= 1;
        }
        let mut peaks = self.peaks();
        if position >= peaks.len() {
            return None;
        }
        peaks.remove(position);
        Some(Proof { path, peaks })
    }

    /// Returns the roots of the perfect trees, largest first.
    fn peaks(&self) -> Vec<Hash> {
        let mut start = 0u64;
        let mut peaks = Vec::new();
        for height in heights(self.count) {
            // A tree starts at a multiple of its size, so its root is at the start shifted by
            // its height.
            let level = self.levels.get(height as usize);
            let index = usize::try_from(start >> height).ok();
            peaks.extend(level.zip(index).and_then(|(level, index)| level.get(index)));
            start += 1 << height;
        }
        peaks
    }
}

/// An inclusion proof of a single leaf under `root(k)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// The siblings from the leaf up to its peak.
    #[serde(deserialize_with = "bounded::deserialize::<_, _, MAX_PROOF_HASHES>")]
    pub path: Vec<Hash>,
    /// The other peaks, largest first, without the leaf's own.
    #[serde(deserialize_with = "bounded::deserialize::<_, _, MAX_PROOF_HASHES>")]
    pub peaks: Vec<Hash>,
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
            assert_eq!(
                Mmr::from_leaves(&inputs(k)).prove(i),
                Some(proof.clone()),
                "{line}"
            );
            assert!(verify(&root, k, i, &input(i), &proof), "{line}");
            proofs += 1;
        }
        assert_eq!(proofs, 7);
    }

    #[test]
    fn every_leaf_proves_under_its_root() {
        for k in [1u64, 2, 3, 5, 7, 8, 13, 64, 100] {
            let mmr = Mmr::from_leaves(&inputs(k));
            let root = mmr.root();
            for i in 1..=k {
                let proof = mmr.prove(i).unwrap();
                assert!(verify(&root, k, i, &input(i), &proof), "k {k} i {i}");
                assert!(!verify(&root, k, i, &input(i + 1), &proof));
            }
            assert!(mmr.prove(0).is_none());
            assert!(mmr.prove(k + 1).is_none());
        }
    }

    #[test]
    fn a_proof_of_a_moved_leaf_fails() {
        let mmr = Mmr::from_leaves(&inputs(8));
        let root = mmr.root();
        let proof = mmr.prove(3).unwrap();
        for i in [1, 2, 4, 5, 8] {
            assert!(!verify(&root, 8, i, &input(3), &proof), "i {i}");
        }
    }

    #[test]
    fn a_proof_shows_every_shorter_root_as_a_prefix() {
        let leaves = inputs(13);
        let mmr = Mmr::from_leaves(&leaves);
        let root = mmr.root();
        for m in 0..13u64 {
            let proof = mmr.prove(m + 1).unwrap();
            let prefix = prefix_root(&root, 13, m + 1, &input(m + 1), &proof);
            let expected = Mmr::from_leaves(&leaves[..usize::try_from(m).unwrap()]).root();
            assert_eq!(prefix, Some(expected), "m {m}");
        }
    }

    #[test]
    fn a_proof_of_the_wrong_shape_fails() {
        let mmr = Mmr::from_leaves(&inputs(13));
        let root = mmr.root();
        let proof = mmr.prove(5).unwrap();
        assert!(verify(&root, 13, 5, &input(5), &proof));
        assert!(!verify(&root, 12, 5, &input(5), &proof));
        assert!(!verify(&root, 14, 5, &input(5), &proof));
        let mut short = proof.clone();
        short.path.pop();
        let mut long = proof.clone();
        long.path.push([0; 32]);
        let mut extra_peak = proof.clone();
        extra_peak.peaks.push([0; 32]);
        let mut missing_peak = proof.clone();
        missing_peak.peaks.pop();
        let mut swapped = proof.clone();
        swapped.peaks.swap(0, 1);
        for wrong in [short, long, extra_peak, missing_peak, swapped] {
            assert!(!verify(&root, 13, 5, &input(5), &wrong));
        }
        let oversized = Proof {
            path: vec![[0; 32]; MAX_PROOF_HASHES + 1],
            peaks: Vec::new(),
        };
        assert!(!verify(&root, 13, 5, &input(5), &oversized));
    }

    #[test]
    fn a_proof_with_too_many_hashes_does_not_deserialize() {
        let oversized = Proof {
            path: vec![[0; 32]; MAX_PROOF_HASHES + 1],
            peaks: Vec::new(),
        };
        let encoded = postcard::to_stdvec(&oversized).unwrap();
        assert!(postcard::from_bytes::<Proof>(&encoded).is_err());
        let largest = Proof {
            path: vec![[0; 32]; MAX_PROOF_HASHES],
            peaks: Vec::new(),
        };
        let encoded = postcard::to_stdvec(&largest).unwrap();
        assert_eq!(postcard::from_bytes::<Proof>(&encoded).unwrap(), largest);
    }

    proptest::proptest! {
        #[test]
        fn every_leaf_of_a_random_range_proves(k in 1u64..300, at in proptest::num::u64::ANY) {
            let i = at % k + 1;
            let mmr = Mmr::from_leaves(&inputs(k));
            let proof = mmr.prove(i).unwrap();
            proptest::prop_assert!(verify(&mmr.root(), k, i, &input(i), &proof));
            proptest::prop_assert!(!verify(&mmr.root(), k, i, &input(i + 1), &proof));
            let prefix = Mmr::from_leaves(&inputs(i - 1)).root();
            proptest::prop_assert_eq!(prefix_root(&mmr.root(), k, i, &input(i), &proof), Some(prefix));
        }
    }
}
