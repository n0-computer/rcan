//! Chains, lattices, revocations and policies on top of rcan delegations.

#![deny(missing_docs)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(
    clippy::must_use_candidate,
    reason = "constructors and getters would all carry it, which hides the few that matter"
)]

mod bounded;
mod cache;
mod chain;
mod chains;
mod commitment;
#[cfg(feature = "heads")]
mod heads;
mod id;
mod lattice;
#[cfg(feature = "heads")]
pub mod mmr;
mod policy;
mod revocation;
mod tag;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

#[cfg(feature = "heads")]
pub use self::heads::{
    Bundle, BundleError, BundleItem, Cover, Proof, SignerHead, SignerLog, MAX_BUNDLE_DELEGATIONS,
    MAX_BUNDLE_HEADS, MAX_BUNDLE_KEYS,
};
pub use self::{
    cache::verify_once,
    chain::{Chain, ChainError, MAX_DEPTH},
    chains::{Chains, SessionChain},
    commitment::{Commitment, CommitmentError, DIGEST_LEN},
    id::{DelegationId, ID_LEN},
    lattice::Lattice,
    policy::{AuthorizeError, Policy},
    revocation::{Revocation, RevocationError},
    tag::{Tag, TaggedCapability},
};
