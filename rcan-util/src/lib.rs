//! Chains, lattices, revocations and policies on top of rcan delegations.

#![deny(missing_docs)]
#![deny(clippy::all)]
#![warn(clippy::pedantic)]
#![allow(
    clippy::must_use_candidate,
    reason = "constructors and getters would all carry it, which hides the few that matter"
)]

mod id;

pub use self::id::{DelegationId, ID_LEN};
