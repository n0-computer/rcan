//! Signer heads: a single signature over the ids of many detached v3 delegations.
//!
//! ```text
//! log     = the ids of a signer's detached delegations, seq 1 .. count, as mmr leaves
//! body    = key(signer) || scope(32) || u64le(count) || root(32)
//! message = "rcan-3 signer head" || body
//! head    = body || signature
//! ```
//!
//! A [`Bundle`] carries delegations, the heads covering the detached ones, the
//! public keys that key ids stand for, and a proof per detached delegation.

use std::collections::HashMap;

use n0_error::{e, stack_error};
use rcan::{
    v3::{
        Auth, Delegation, Header, Key, PublicKey, SecretKey, SignError, Signature, VerifyError,
        ENCODED_KEY_LEN, SCOPE_LEN,
    },
    DecodeError,
};
use serde::{Deserialize, Serialize};

use crate::{
    bounded,
    mmr::{self, Hash, Mmr},
    DelegationId,
};

mod ser;

/// The most delegations, and so proofs, a bundle may carry.
pub const MAX_BUNDLE_DELEGATIONS: usize = 1024;

/// The most heads a bundle may carry.
pub const MAX_BUNDLE_HEADS: usize = 64;

/// The most public keys a bundle may carry.
pub const MAX_BUNDLE_KEYS: usize = 64;

/// The domain separation tag in front of a head's signed message.
const HEAD_DST: &[u8] = b"rcan-3 signer head";

/// The length of a head before its signature.
const BODY_LEN: usize = ENCODED_KEY_LEN + SCOPE_LEN + size_of::<u64>() + size_of::<Hash>();

/// The ids of a single signer's detached delegations, in the order they were signed.
#[derive(Debug, Clone, Default)]
pub struct SignerLog {
    mmr: Mmr,
}

impl SignerLog {
    /// Appends the delegation `id` at the next seq, and returns that seq.
    pub fn push(&mut self, id: DelegationId) -> u64 {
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
        self.mmr.prove(seq)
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
    ) -> Result<Self, SignError> {
        let signer = key.public().key();
        let body = encode_body(&signer, &scope, log.count(), &log.root());
        Ok(Self {
            signer,
            scope,
            count: log.count(),
            root: log.root(),
            signature: key.sign(&[HEAD_DST, &body].concat())?,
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
        let body = encode_body(&self.signer, &self.scope, self.count, &self.root);
        key.verify(&[HEAD_DST, &body].concat(), &self.signature)
    }

    /// Returns `true` if `proof` shows `id` at `seq` among the ids the head covers.
    pub fn covers(&self, seq: u64, id: &DelegationId, proof: &mmr::Proof) -> bool {
        mmr::verify(&self.root, self.count, seq, id.as_bytes(), proof)
    }

    /// Returns the bytes of the head.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = encode_body(&self.signer, &self.scope, self.count, &self.root);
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
            return Err(DecodeError::malformed(
                "trailing bytes after the signer head",
            ));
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

/// A detached delegation of a [`Bundle`] with the verified head covering it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveredHeader {
    header: Header,
    head: u32,
    seq: u64,
}

impl CoveredHeader {
    /// Returns the header of the delegation.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Returns the index of the head in [`Bundle::heads`].
    pub fn head(&self) -> u32 {
        self.head
    }

    /// Returns the position of the delegation's id in the signer's log.
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

/// A verified delegation of a [`Bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "a verified item is matched at once"
)]
pub enum BundleItem {
    /// A delegation with a verified inline signature.
    Inline(Delegation),
    /// A detached delegation covered by a head.
    Covered(CoveredHeader),
}

/// Delegations with what authenticates them: heads, public keys and proofs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    /// The bytes of the delegations, inline or detached.
    #[serde(deserialize_with = "bounded::deserialize::<_, _, MAX_BUNDLE_DELEGATIONS>")]
    pub delegations: Vec<Vec<u8>>,
    /// The heads covering the detached delegations.
    #[serde(deserialize_with = "bounded::deserialize::<_, _, MAX_BUNDLE_HEADS>")]
    pub heads: Vec<SignerHead>,
    /// The public keys of the issuers and signers named by key id.
    #[serde(deserialize_with = "bounded::deserialize::<_, _, MAX_BUNDLE_KEYS>")]
    pub keys: Vec<PublicKey>,
    /// A proof per delegation, `None` for an inline one, in the order of the delegations.
    #[serde(deserialize_with = "bounded::deserialize::<_, _, MAX_BUNDLE_DELEGATIONS>")]
    pub proofs: Vec<Option<Proof>>,
}

impl Bundle {
    /// Verifies every delegation, and each head a proof refers to once, under `scope`.
    ///
    /// # Errors
    ///
    /// If a delegation or a head does not verify, a head has another scope, a
    /// signer signed two roots at one count, or a detached delegation is not
    /// covered.
    pub fn verify(&self, scope: &[u8; SCOPE_LEN]) -> Result<Vec<BundleItem>, BundleError> {
        self.check_sizes()?;
        let keys: HashMap<Key, &PublicKey> = self.keys.iter().map(|key| (key.key(), key)).collect();
        let public = |at: usize, key: &Key| {
            let inline = key.public_key();
            inline
                .or_else(|| keys.get(key).map(|key| (*key).clone()))
                .ok_or_else(|| e!(BundleError::UnknownKey { at }))
        };
        let mut is_referenced = vec![false; self.heads.len()];
        for proof in self.proofs.iter().flatten() {
            let at = usize::try_from(proof.head).ok();
            if let Some(slot) = at.and_then(|at| is_referenced.get_mut(at)) {
                *slot = true;
            }
        }
        let mut roots = HashMap::new();
        let referenced = self.heads.iter().zip(is_referenced).enumerate();
        for (at, head) in
            referenced.filter_map(|(at, (head, is_used))| is_used.then_some((at, head)))
        {
            if head.scope() != scope {
                return Err(e!(BundleError::ForeignScope { at }));
            }
            head.verify(&public(at, head.signer())?)
                .map_err(|source| e!(BundleError::Unverified { at, source }))?;
            let (first, root) = *roots
                .entry((*head.signer(), head.count()))
                .or_insert((at, *head.root()));
            if root != *head.root() {
                return Err(e!(BundleError::Equivocation { first, second: at }));
            }
        }
        let entries = self.delegations.iter().zip(&self.proofs).enumerate();
        let mut verified = Vec::with_capacity(self.delegations.len());
        for (at, (bytes, proof)) in entries {
            let unverified = |source| e!(BundleError::Unverified { at, source });
            let (header, auth) = Header::decode_with_auth(bytes)
                .map_err(|source| unverified(VerifyError::from(source)))?;
            let item = match auth {
                Auth::Inline(_) => {
                    let key = public(at, header.issuer())?;
                    BundleItem::Inline(Delegation::decode(bytes, &key).map_err(unverified)?)
                }
                Auth::Detached => self
                    .cover(header, proof.as_ref())
                    .ok_or_else(|| e!(BundleError::Uncovered { at }))?,
            };
            verified.push(item);
        }
        Ok(verified)
    }

    /// Refuses lists longer than their bound, or a proof count other than the delegation count.
    fn check_sizes(&self) -> Result<(), BundleError> {
        let lists = [
            (self.delegations.len(), MAX_BUNDLE_DELEGATIONS),
            (self.heads.len(), MAX_BUNDLE_HEADS),
            (self.keys.len(), MAX_BUNDLE_KEYS),
        ];
        if let Some((len, max)) = lists.into_iter().find(|(len, max)| len > max) {
            return Err(e!(BundleError::TooMany { len, max }));
        }
        if self.proofs.len() != self.delegations.len() {
            return Err(e!(BundleError::ProofCount {
                delegations: self.delegations.len(),
                proofs: self.proofs.len(),
            }));
        }
        Ok(())
    }

    /// Returns the header as covered if `proof` shows it under a verified head by its issuer.
    fn cover(&self, header: Header, proof: Option<&Proof>) -> Option<BundleItem> {
        let proof = proof?;
        let head = self.heads.get(usize::try_from(proof.head).ok()?)?;
        let id = DelegationId::from(&header);
        let is_covered =
            head.signer() == header.issuer() && head.covers(proof.seq, &id, &proof.mmr);
        is_covered.then(|| {
            BundleItem::Covered(CoveredHeader {
                header,
                head: proof.head,
                seq: proof.seq,
            })
        })
    }
}

/// Errors produced when a [`Bundle`] does not verify.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum BundleError {
    /// A list of the bundle is longer than its bound.
    #[error("a list of {len} items, more than {max}")]
    TooMany {
        /// The length of the list.
        len: usize,
        /// The bound of the list.
        max: usize,
    },
    /// The bundle does not have a proof entry per delegation.
    #[error("the bundle has {proofs} proof entries for {delegations} delegations")]
    ProofCount {
        /// The number of delegations.
        delegations: usize,
        /// The number of proof entries.
        proofs: usize,
    },
    /// No public key in the bundle stands for a key id.
    #[error("no public key for a key of item {at}")]
    UnknownKey {
        /// The index of the head or delegation in its list.
        at: usize,
    },
    /// A head is signed for another scope than the one verified.
    #[error("head {at} is of another scope")]
    ForeignScope {
        /// The index of the head.
        at: usize,
    },
    /// Two heads of a single signer have one count and two roots.
    #[error("heads {first} and {second} sign two roots at one count")]
    Equivocation {
        /// The index of the first head.
        first: usize,
        /// The index of the second head.
        second: usize,
    },
    /// A head or a delegation does not decode or verify.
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

/// Returns the bytes of a head before its signature.
fn encode_body(signer: &Key, scope: &[u8; SCOPE_LEN], count: u64, root: &Hash) -> Vec<u8> {
    let mut body = Vec::with_capacity(BODY_LEN + signer.suite().signature_len());
    body.extend_from_slice(&signer.encode());
    body.extend_from_slice(scope);
    body.extend_from_slice(&count.to_le_bytes());
    body.extend_from_slice(root);
    body
}

/// Takes the first `N` bytes of a head from the front of `buf`.
fn take<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    let (head, rest) = buf
        .split_first_chunk::<N>()
        .ok_or_else(|| DecodeError::malformed("signer head is truncated"))?;
    *buf = rest;
    Ok(*head)
}

#[cfg(test)]
mod tests;
