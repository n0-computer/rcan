//! Signer heads: a single signature over the ids of many detached v3 delegations.
//!
//! ```text
//! log     = the ids of a signer's detached delegations, seq 1 .. count, as mmr leaves
//! message = "rcan-3 signer head" || scope(32) || key(signer) || u64le(count) || root(32)
//! head    = key(signer) || scope(32) || u64le(count) || root(32) || signature
//! ```
//!
//! A [`Bundle`] carries delegations, the heads covering the detached ones, the
//! public keys that key ids stand for, and a proof per detached delegation.

use std::collections::HashMap;

use n0_error::{e, stack_error};
use rcan::{
    v3::{
        Auth, Delegation, Key, PublicKey, SecretKey, Signature, UnverifiedDelegation, VerifyError,
        ENCODED_KEY_LEN, SCOPE_LEN,
    },
    DecodeError, OpaqueCapability,
};
use serde::{Deserialize, Serialize};

use crate::{
    mmr::{self, Hash, Mmr},
    DelegationId,
};

/// The domain separation tag in front of a head's signed message.
const HEAD_DST: &[u8] = b"rcan-3 signer head";

/// The length of a head before its signature.
const BODY_LEN: usize = ENCODED_KEY_LEN + SCOPE_LEN + size_of::<u64>() + size_of::<Hash>();

/// The ids of a single signer's detached delegations, in the order they were signed.
#[derive(Debug, Clone, Default)]
pub struct SignerLog {
    leaves: Vec<Hash>,
    mmr: Mmr,
}

impl SignerLog {
    /// Appends the delegation `id` at the next seq, and returns that seq.
    pub fn push(&mut self, id: DelegationId) -> u64 {
        self.leaves.push(*id.as_bytes());
        self.mmr.push(id.as_bytes());
        self.mmr.count()
    }

    /// Returns the number of ids.
    pub fn count(&self) -> u64 {
        self.mmr.count()
    }

    /// Returns the root over the ids.
    pub fn root(&self) -> Hash {
        self.mmr.root()
    }

    /// Returns the inclusion proof of the id at `seq`, or `None` outside `1 ..= count`.
    pub fn prove(&self, seq: u64) -> Option<mmr::Proof> {
        mmr::prove(&self.leaves, seq)
    }
}

/// A signature by a single signer over the count and root of its [`SignerLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerHead {
    signer: Key,
    scope: [u8; SCOPE_LEN],
    count: u64,
    root: Hash,
    signature: Signature,
}

impl SignerHead {
    /// Signs the state of `log` with `key`, under `scope`.
    ///
    /// The scope is what an application gives meaning to, such as a namespace.
    ///
    /// # Errors
    ///
    /// If the signer fails.
    pub fn sign(
        key: &SecretKey,
        scope: [u8; SCOPE_LEN],
        log: &SignerLog,
    ) -> Result<Self, VerifyError> {
        let signer = key.public().key();
        let message = signed_message(&signer, &scope, log.count(), &log.root());
        Ok(Self {
            signer,
            scope,
            count: log.count(),
            root: log.root(),
            signature: key.sign(&message)?,
        })
    }

    /// Returns the signer.
    pub fn signer(&self) -> &Key {
        &self.signer
    }

    /// Returns the scope.
    pub fn scope(&self) -> &[u8; SCOPE_LEN] {
        &self.scope
    }

    /// Returns the number of ids the head covers.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// Returns the root over the ids.
    pub fn root(&self) -> &Hash {
        &self.root
    }

    /// Verifies the signature with `key`, the signer's public key.
    ///
    /// # Errors
    ///
    /// If `key` is not the signer's, or the signature does not verify.
    pub fn verify(&self, key: &PublicKey) -> Result<(), VerifyError> {
        if key.key() != self.signer {
            return Err(e!(VerifyError::WrongKey));
        }
        let message = signed_message(&self.signer, &self.scope, self.count, &self.root);
        key.verify(&message, &self.signature)
    }

    /// Returns `true` if `proof` shows `id` at `seq` among the ids the head covers.
    pub fn covers(&self, seq: u64, id: &DelegationId, proof: &mmr::Proof) -> bool {
        mmr::verify(&self.root, self.count, seq, id.as_bytes(), proof)
    }

    /// Returns the bytes of the head.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(BODY_LEN + self.signer.suite().signature_len());
        out.extend_from_slice(&self.signer.encode());
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.root);
        self.signature.encode_into(&mut out);
        out
    }

    /// Decodes a head.
    ///
    /// # Errors
    ///
    /// If the bytes are not a head of a known suite.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut buf = bytes;
        let signer = Key::decode(&take(&mut buf)?)?;
        let scope = take(&mut buf)?;
        let count = u64::from_le_bytes(take(&mut buf)?);
        let root = take(&mut buf)?;
        let signature = Signature::take(&mut buf, signer.suite())?;
        if !buf.is_empty() {
            return Err(decode_error("trailing bytes after the signer head"));
        }
        Ok(Self {
            signer,
            scope,
            count,
            root,
            signature,
        })
    }
}

/// The proof that a single detached delegation of a [`Bundle`] is covered by a head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// The index of the head in [`Bundle::heads`].
    pub head: u32,
    /// The position of the delegation's id in the signer's log, from 1.
    pub seq: u64,
    /// The inclusion proof of the id under the head's root.
    pub mmr: mmr::Proof,
}

/// Delegations with what authenticates them: heads, public keys and proofs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    /// The encoded delegations.
    pub delegations: Vec<Vec<u8>>,
    /// The encoded heads covering the detached delegations.
    pub heads: Vec<Vec<u8>>,
    /// The encoded public keys of the issuers and signers named by key id.
    pub keys: Vec<Vec<u8>>,
    /// A proof per delegation, `None` for an inline one, in the order of the delegations.
    pub proofs: Vec<Option<Proof>>,
}

impl Bundle {
    /// Verifies every head once and every delegation, and returns the delegations.
    ///
    /// # Errors
    ///
    /// If an item does not decode or verify, or a detached delegation is not covered.
    pub fn verify(&self) -> Result<Vec<Delegation<OpaqueCapability>>, BundleError> {
        if self.proofs.len() != self.delegations.len() {
            return Err(e!(BundleError::ProofCount {
                delegations: self.delegations.len(),
                proofs: self.proofs.len(),
            }));
        }
        let mut keys = HashMap::with_capacity(self.keys.len());
        for (at, bytes) in self.keys.iter().enumerate() {
            let key = PublicKey::decode(bytes)
                .map_err(|source| e!(BundleError::Decode { at, source }))?;
            keys.insert(key.key(), key);
        }
        let public = |at: usize, key: &Key| {
            let inline = key.public_key();
            inline
                .or_else(|| keys.get(key).cloned())
                .ok_or_else(|| e!(BundleError::UnknownKey { at }))
        };
        let mut heads = Vec::with_capacity(self.heads.len());
        for (at, bytes) in self.heads.iter().enumerate() {
            let head = SignerHead::decode(bytes)
                .map_err(|source| e!(BundleError::Decode { at, source }))?;
            let key = public(at, head.signer())?;
            head.verify(&key)
                .map_err(|source| e!(BundleError::Unverified { at, source }))?;
            heads.push(head);
        }
        let entries = self.delegations.iter().zip(&self.proofs).enumerate();
        let mut verified = Vec::with_capacity(self.delegations.len());
        for (at, (bytes, proof)) in entries {
            let delegation = Delegation::decode_unverified(bytes)
                .map_err(|source| e!(BundleError::Decode { at, source }))?;
            let delegation = match delegation.auth() {
                Auth::Inline(_) => {
                    let key = public(at, delegation.header().issuer())?;
                    delegation
                        .verify(&key)
                        .map_err(|source| e!(BundleError::Unverified { at, source }))?
                }
                Auth::Detached => verify_detached(&heads, delegation, proof.as_ref())
                    .ok_or_else(|| e!(BundleError::Uncovered { at }))?,
            };
            verified.push(delegation);
        }
        Ok(verified)
    }
}

/// Errors produced when a [`Bundle`] does not verify.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum BundleError {
    /// The bundle does not have a proof entry per delegation.
    #[error("the bundle has {proofs} proof entries for {delegations} delegations")]
    ProofCount {
        /// The number of delegations.
        delegations: usize,
        /// The number of proof entries.
        proofs: usize,
    },
    /// A key, head or delegation does not decode.
    #[error("item {at} does not decode")]
    Decode {
        /// The index of the item in its list.
        at: usize,
        /// The decode error.
        source: DecodeError,
    },
    /// No public key in the bundle stands for a key id.
    #[error("no public key for a key of item {at}")]
    UnknownKey {
        /// The index of the head or delegation in its list.
        at: usize,
    },
    /// A head or an inline delegation does not verify.
    #[error("head or delegation {at} does not verify")]
    Unverified {
        /// The index of the head or delegation in its list.
        at: usize,
        /// The verify error.
        source: VerifyError,
    },
    /// A delegation is detached and its proof is missing or does not show it under a head.
    #[error("delegation {at} is not covered by a head")]
    Uncovered {
        /// The index of the delegation.
        at: usize,
    },
}

/// Returns the delegation if `proof` shows it under a head by its issuer.
fn verify_detached(
    heads: &[SignerHead],
    delegation: UnverifiedDelegation,
    proof: Option<&Proof>,
) -> Option<Delegation> {
    let proof = proof?;
    let head = heads.get(usize::try_from(proof.head).ok()?)?;
    let id = DelegationId::from_signed_message(&delegation.header().signed_message());
    let is_covered =
        head.signer() == delegation.header().issuer() && head.covers(proof.seq, &id, &proof.mmr);
    is_covered.then(|| delegation.assume_verified())
}

/// Returns the message a head's signer signs.
fn signed_message(signer: &Key, scope: &[u8; SCOPE_LEN], count: u64, root: &Hash) -> Vec<u8> {
    [
        HEAD_DST,
        scope,
        &signer.encode(),
        &count.to_le_bytes(),
        root,
    ]
    .concat()
}

/// Takes the first `N` bytes of a head from the front of `buf`.
fn take<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    let (head, rest) = buf
        .split_first_chunk::<N>()
        .ok_or_else(|| decode_error("signer head is truncated"))?;
    *buf = rest;
    Ok(*head)
}

/// Returns a decode error with `reason`.
fn decode_error(reason: &str) -> DecodeError {
    e!(DecodeError::Malformed {
        reason: reason.to_string()
    })
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use ed25519_dalek::SigningKey;
    use rcan::{
        v3::{Origin, UnsignedDelegation},
        CapabilityEncoding, Expires,
    };

    use super::*;

    const SCOPE: [u8; SCOPE_LEN] = [7; SCOPE_LEN];

    fn ed25519(seed: u8) -> SecretKey {
        SecretKey::Ed25519(SigningKey::from_bytes(&[seed; 32]))
    }

    fn setup_unsigned(issuer: &SecretKey, audience: u8) -> UnsignedDelegation {
        let capability = OpaqueCapability::decode(&[audience]).unwrap();
        UnsignedDelegation::new(
            issuer.public().key(),
            ed25519(audience).public().key(),
            Origin::Issuer,
            &capability,
            Expires::Never,
            None,
        )
    }

    fn setup_bundle(issuer: &SecretKey, count: u8) -> Bundle {
        let mut log = SignerLog::default();
        let mut bundle = Bundle::default();
        for audience in 1..=count {
            let detached = setup_unsigned(issuer, audience).detach();
            let seq = log.push(DelegationId::from_signed_message(
                &detached.header().signed_message(),
            ));
            bundle.delegations.push(detached.assume_verified().encode());
            bundle.proofs.push(Some(Proof {
                head: 0,
                seq,
                mmr: mmr::Proof {
                    path: Vec::new(),
                    peaks: Vec::new(),
                },
            }));
        }
        for proof in bundle.proofs.iter_mut().flatten() {
            proof.mmr = log.prove(proof.seq).unwrap();
        }
        bundle
            .heads
            .push(SignerHead::sign(issuer, SCOPE, &log).unwrap().encode());
        bundle
    }

    #[test]
    fn detached_delegations_under_a_head_verify() {
        let bundle = setup_bundle(&ed25519(0), 5);
        let verified = bundle.verify().unwrap();
        assert_eq!(verified.len(), 5);
        assert!(verified.iter().all(|d| d.auth() == &Auth::Detached));
    }

    #[test]
    fn a_detached_delegation_without_a_proof_is_uncovered() {
        let mut bundle = setup_bundle(&ed25519(0), 3);
        bundle.proofs[1] = None;
        assert_matches!(
            bundle.verify().unwrap_err(),
            BundleError::Uncovered { at: 1, .. }
        );
    }

    #[test]
    fn a_delegation_outside_the_log_is_uncovered() {
        let mut bundle = setup_bundle(&ed25519(0), 3);
        bundle.delegations[2] = setup_unsigned(&ed25519(0), 9)
            .detach()
            .assume_verified()
            .encode();
        assert_matches!(
            bundle.verify().unwrap_err(),
            BundleError::Uncovered { at: 2, .. }
        );
    }

    #[test]
    fn a_head_by_another_signer_covers_nothing() {
        let mut bundle = setup_bundle(&ed25519(0), 2);
        let other = setup_bundle(&ed25519(5), 2);
        bundle.heads = other.heads;
        assert_matches!(
            bundle.verify().unwrap_err(),
            BundleError::Uncovered { at: 0, .. }
        );
    }

    #[test]
    fn a_head_with_a_bad_signature_is_refused() {
        let mut bundle = setup_bundle(&ed25519(0), 2);
        let last = bundle.heads[0].len() - 1;
        bundle.heads[0][last] ^= 1;
        assert_matches!(
            bundle.verify().unwrap_err(),
            BundleError::Unverified { at: 0, .. }
        );
    }

    #[test]
    fn an_inline_delegation_needs_no_proof() {
        let issuer = ed25519(0);
        let inline = setup_unsigned(&issuer, 1).sign(&issuer).unwrap();
        let bundle = Bundle {
            delegations: vec![inline.encode()],
            proofs: vec![None],
            ..Bundle::default()
        };
        assert_eq!(bundle.verify().unwrap(), vec![inline]);
    }

    #[test]
    fn a_head_round_trips_and_is_pinned() {
        let mut log = SignerLog::default();
        for seed in 0..3u8 {
            log.push(DelegationId::from_bytes([seed; 32]));
        }
        let head = SignerHead::sign(&ed25519(0), SCOPE, &log).unwrap();
        let encoded = head.encode();
        assert_eq!(SignerHead::decode(&encoded).unwrap(), head);
        assert_eq!(encoded.len(), BODY_LEN + 64);
        assert_eq!(
            blake3::hash(&encoded).to_hex().as_str(),
            "d66902bd50b5c928b6135b924a9d7c6217169442a87586cc6062213f2af56aa6"
        );
        assert!(SignerHead::decode(&encoded[..encoded.len() - 1]).is_err());
    }

    #[cfg(feature = "pq")]
    #[test]
    fn composite_heads_verify_with_their_keys() {
        let issuer =
            SecretKey::MlDsa65P384(Box::new(rcan::v3::pq::SigningKey::from_seed(&[1; 32])));
        let mut bundle = setup_bundle(&issuer, 4);
        assert_matches!(
            bundle.verify().unwrap_err(),
            BundleError::UnknownKey { at: 0, .. }
        );
        bundle.keys.push(issuer.public().encode());
        assert_eq!(bundle.verify().unwrap().len(), 4);
    }
}
