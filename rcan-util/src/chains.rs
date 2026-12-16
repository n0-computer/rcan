//! A bounded set of chains, each cited by a handle.

use std::{collections::VecDeque, num::NonZeroUsize};

use serde::{Deserialize, Serialize};

use crate::{Chain, Lattice};

/// A handle for a single entry of [`Chains`].
// Not ordered: the counter behind it wraps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct SessionChain(u64);

/// A bounded table of what a single peer has presented, oldest first.
///
/// Presenting a chain again, or a chain that [renews](Chain::renews) a held
/// one, keeps the handle it already had. Presenting one past the capacity
/// drops the oldest, and its handle stops resolving.
#[derive(Debug, Clone)]
pub struct Chains<C> {
    held: VecDeque<(Chain<C>, SessionChain)>,
    issued: u64,
    capacity: NonZeroUsize,
}

impl<C: Lattice> Chains<C> {
    /// Returns a set holding at most `capacity` chains.
    pub fn new(capacity: NonZeroUsize) -> Self {
        Self {
            held: VecDeque::with_capacity(capacity.get()),
            issued: 0,
            capacity,
        }
    }

    /// Records `chain` and returns the handle to cite it by.
    ///
    /// A renewal replaces the held chain only if it expires no sooner, so an
    /// older copy cannot move the expiry earlier.
    pub fn insert(&mut self, chain: Chain<C>) -> SessionChain {
        if let Some((_, handle)) = self.held.iter().find(|(held, _)| *held == chain) {
            return *handle;
        }
        if let Some((held, handle)) = self.held.iter_mut().find(|(held, _)| chain.renews(held)) {
            if chain.expires() >= held.expires() {
                *held = chain;
            }
            return *handle;
        }
        // A counter, so an evicted handle never names a later chain. Only the
        // last `capacity` handles are held, so wrapping cannot collide.
        let handle = SessionChain(self.issued);
        self.issued = self.issued.wrapping_add(1);
        if self.held.len() == self.capacity.get() {
            self.held.pop_front();
        }
        self.held.push_back((chain, handle));
        handle
    }

    /// Returns the chain `handle` names, if it is still held.
    pub fn get(&self, handle: SessionChain) -> Option<&Chain<C>> {
        let held = self.held.iter().find(|(_, held)| *held == handle);
        held.map(|(chain, _)| chain)
    }

    /// Returns how many chains are held.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Returns `true` if no chain is held.
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use rcan::Expires;

    use super::*;
    use crate::{testing::key, tests::Bits};

    const CAPACITY: NonZeroUsize = NonZeroUsize::new(2).unwrap();

    fn setup_chain(audience: u8, capability: u8, expires: Expires) -> Chain<Bits> {
        Chain::issue(
            &key(0),
            key(audience).verifying_key(),
            &Bits(capability),
            expires,
        )
        .unwrap()
    }

    #[test]
    fn the_same_chain_keeps_its_handle() {
        let mut chains = Chains::new(CAPACITY);
        let handle = chains.insert(setup_chain(1, 1, Expires::Never));
        assert_eq!(chains.insert(setup_chain(1, 1, Expires::Never)), handle);
        assert_eq!(chains.len(), 1);
    }

    #[test]
    fn a_renewal_keeps_the_handle_and_the_later_expiry() {
        let mut chains = Chains::new(CAPACITY);
        let handle = chains.insert(setup_chain(1, 1, Expires::At(5)));
        assert_eq!(chains.insert(setup_chain(1, 1, Expires::At(9))), handle);
        assert_eq!(chains.insert(setup_chain(1, 1, Expires::At(7))), handle);
        assert_eq!(chains.get(handle).unwrap().expires(), Expires::At(9));
    }

    #[test]
    fn the_oldest_chain_goes_past_the_capacity() {
        let mut chains = Chains::new(CAPACITY);
        let first = chains.insert(setup_chain(1, 1, Expires::Never));
        let second = chains.insert(setup_chain(2, 1, Expires::Never));
        let third = chains.insert(setup_chain(3, 1, Expires::Never));
        assert!(chains.get(first).is_none());
        assert!(chains.get(second).is_some());
        assert_ne!(third, first);
        assert_eq!(chains.len(), CAPACITY.get());
    }
}
