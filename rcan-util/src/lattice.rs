//! Capabilities with a meet and a join.

use std::fmt;

/// A capability with a meet and a join.
///
/// `a.permits(b)` holds exactly when `a.meet(b) == b`. With feature `testing`,
/// `testing::check_lattice_laws` checks this and the lattice laws.
pub trait Lattice: rcan::Capability + Clone + Eq + fmt::Debug {
    /// Returns the capability that grants nothing.
    fn empty() -> Self;

    /// Returns what both this and `other` grant.
    #[must_use]
    fn meet(&self, other: &Self) -> Self;

    /// Returns what either this or `other` grants.
    #[must_use]
    fn join(&self, other: &Self) -> Self;
}
