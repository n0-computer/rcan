//! A bounded chain of delegations, root to leaf.

use std::{fmt, marker::PhantomData};

use ed25519_dalek::{SigningKey, VerifyingKey};
use n0_error::{e, stack_error};
use rcan::{Delegation, Expires};
use serde::{
    de::{Error as _, SeqAccess, Visitor},
    Deserialize, Deserializer, Serialize,
};

use crate::Lattice;

/// The most delegations a single chain may carry, root to leaf.
pub const MAX_DEPTH: usize = 8;

/// A bounded sequence of delegations, ordered root to leaf.
///
/// Its depth is bounded, each link is issued to the issuer of the next, every
/// link but an auto delegation is owned by the root, and the capability of
/// every link and the meet of them all decode. The chain checks no signature:
/// a [`Delegation`] carries a verified one, unless
/// [`assume_verified`](rcan::UnverifiedDelegation::assume_verified) built it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent, bound = "")]
pub struct Chain<C> {
    links: Vec<Delegation<C>>,
    // The meet of the links' capabilities, kept by `delegate` and `from_links`.
    #[serde(skip)]
    grant: Option<C>,
}

impl<C> Chain<C> {
    /// Returns a chain without links, which grants nothing.
    pub fn empty() -> Self {
        Self {
            links: Vec::new(),
            grant: None,
        }
    }

    /// Returns the links, root to leaf.
    pub fn links(&self) -> &[Delegation<C>] {
        &self.links
    }

    /// Returns the links, root to leaf, without the chain's guarantees.
    pub fn into_links(self) -> Vec<Delegation<C>> {
        self.links
    }

    /// Returns the key the chain starts at.
    pub fn root(&self) -> Option<&VerifyingKey> {
        self.links.first().map(Delegation::issuer)
    }

    /// Returns the key the chain ends at.
    pub fn leaf_audience(&self) -> Option<&VerifyingKey> {
        self.links.last().map(Delegation::audience)
    }

    /// Returns the soonest expiry of the links, or [`Expires::Never`] for an empty chain.
    pub fn expires(&self) -> Expires {
        let soonest = self.links.iter().map(|link| *link.expires()).min();
        soonest.unwrap_or(Expires::Never)
    }

    /// Returns the meet of every link's capability, or `None` for an empty chain.
    pub fn grant(&self) -> Option<&C> {
        self.grant.as_ref()
    }

    /// Returns `true` if `revoker` may revoke link `at`: it issued that link or a link above it.
    ///
    /// The root issued the first link, so it may revoke every link.
    pub fn may_revoke(&self, at: usize, revoker: &VerifyingKey) -> bool {
        let mut above = self.links.iter().take(at.saturating_add(1));
        above.any(|link| link.issuer() == revoker)
    }

    /// Returns `true` if a key `revokers` returns for a link may revoke that link.
    ///
    /// `revokers` returns every revoker of a link, so a revocation by an
    /// unentitled key cannot hide a revocation by an entitled key.
    pub fn is_revoked<I>(&self, mut revokers: impl FnMut(&Delegation<C>) -> I) -> bool
    where
        I: IntoIterator<Item = VerifyingKey>,
    {
        let mut links = self.links.iter().enumerate();
        links.any(|(at, link)| {
            revokers(link)
                .into_iter()
                .any(|by| self.may_revoke(at, &by))
        })
    }
}

impl<C: Lattice> Chain<C> {
    /// Returns a chain of a single link, issued by `root` to `audience`.
    ///
    /// # Errors
    ///
    /// If `capability` does not decode once encoded.
    pub fn issue(
        root: &SigningKey,
        audience: VerifyingKey,
        capability: &C,
        expires: Expires,
    ) -> Result<Self, ChainError> {
        let mut chain = Self::empty();
        chain.delegate(root, audience, capability, expires)?;
        Ok(chain)
    }

    /// Returns a chain of a single auto delegation, from `issuer` to `audience`.
    ///
    /// The link carries whatever `issuer` is granted, from any root, so
    /// [`append`](Self::append) it to a chain ending at `issuer`.
    ///
    /// # Errors
    ///
    /// If `capability` does not decode once encoded.
    pub fn auto_delegate(
        issuer: &SigningKey,
        audience: VerifyingKey,
        capability: &C,
        expires: Expires,
    ) -> Result<Self, ChainError> {
        let link = Delegation::auto_delegate(issuer, audience, capability, expires);
        Self::from_links(vec![link])
    }

    /// Returns a chain from `links`, root to leaf, after checking its guarantees.
    ///
    /// An empty chain passes, since a ticket may carry no grant.
    ///
    /// # Errors
    ///
    /// If a guarantee of [`Chain`] does not hold.
    pub fn from_links(links: Vec<Delegation<C>>) -> Result<Self, ChainError> {
        if links.len() > MAX_DEPTH {
            return Err(e!(ChainError::TooDeep { depth: links.len() }));
        }
        let Some(root) = links.first().map(|link| *link.issuer()) else {
            return Ok(Self::empty());
        };
        let mut expected = root;
        let mut granted = None;
        for (at, link) in links.iter().enumerate() {
            if *link.issuer() != expected {
                return Err(e!(ChainError::Broken { at }));
            }
            if link.capability_owner().is_some_and(|owner| *owner != root) {
                return Err(e!(ChainError::Regrafted { at }));
            }
            let Ok(capability) = C::decode(link.capability_bytes()) else {
                return Err(e!(ChainError::UndecodableCapability { at }));
            };
            granted = Some(narrow(granted, capability));
            expected = *link.audience();
        }
        if granted
            .as_ref()
            .is_some_and(|granted| !is_decodable(granted))
        {
            return Err(e!(ChainError::UndecodableGrant));
        }
        Ok(Self {
            links,
            grant: granted,
        })
    }

    /// Extends the chain from its leaf to `audience`.
    ///
    /// `holder` must be the leaf's audience. On an empty chain it becomes the
    /// root. A refused link leaves the chain as it was.
    ///
    /// # Errors
    ///
    /// If the chain is full, `holder` is not the leaf's audience, or
    /// `capability` or the new meet does not decode once encoded.
    pub fn delegate(
        &mut self,
        holder: &SigningKey,
        audience: VerifyingKey,
        capability: &C,
        expires: Expires,
    ) -> Result<(), ChainError> {
        let at = self.links.len();
        if at == MAX_DEPTH {
            return Err(e!(ChainError::TooDeep { depth: at + 1 }));
        }
        let link = match (self.root(), self.leaf_audience()) {
            (None, _) => Delegation::issue(holder, audience, capability, expires),
            (Some(owner), Some(leaf)) if holder.verifying_key() == *leaf => {
                Delegation::delegate(holder, audience, *owner, capability, expires)
            }
            _ => return Err(e!(ChainError::Broken { at })),
        };
        let Ok(capability) = C::decode(link.capability_bytes()) else {
            return Err(e!(ChainError::UndecodableCapability { at }));
        };
        let granted = narrow(self.grant.clone(), capability);
        if !is_decodable(&granted) {
            return Err(e!(ChainError::UndecodableGrant));
        }
        self.links.push(link);
        self.grant = Some(granted);
        Ok(())
    }

    /// Returns the chain extended to `audience` with everything it grants and no later expiry.
    ///
    /// # Errors
    ///
    /// If the chain grants nothing, or [`delegate`](Self::delegate) refuses.
    pub fn delegate_all(
        &self,
        holder: &SigningKey,
        audience: VerifyingKey,
    ) -> Result<Self, ChainError> {
        let Some(capability) = self.grant.clone() else {
            return Err(e!(ChainError::GrantsNothing));
        };
        let mut chain = self.clone();
        chain.delegate(holder, audience, &capability, self.expires())?;
        Ok(chain)
    }

    /// Appends `tail` at the leaf, and leaves the chain as it was on an error.
    ///
    /// # Errors
    ///
    /// If the result would not pass [`from_links`](Self::from_links).
    pub fn append(&mut self, tail: Self) -> Result<(), ChainError> {
        let mut links = self.links.clone();
        links.extend(tail.links);
        *self = Self::from_links(links)?;
        Ok(())
    }

    /// Returns `true` if this chain grants the same as `other`: the same root, leaf and meet.
    ///
    /// The expiry is not compared, so a renewal by another route renews too.
    pub fn renews(&self, other: &Self) -> bool {
        self.root() == other.root()
            && self.leaf_audience() == other.leaf_audience()
            && self.grant == other.grant
    }
}

/// Errors produced when a chain is built or checked.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum ChainError {
    /// The chain is longer than [`MAX_DEPTH`].
    #[error("a chain of {depth} delegations is deeper than the {MAX_DEPTH} allowed")]
    TooDeep {
        /// The depth of the refused chain.
        depth: usize,
    },
    /// The chain grants nothing, so there is nothing to delegate.
    #[error("the chain grants nothing to delegate")]
    GrantsNothing,
    /// A link is issued by a key the previous link was not delegated to.
    #[error("link {at} is issued by a key the previous link did not delegate to")]
    Broken {
        /// The index of the link.
        at: usize,
    },
    /// A link carries a capability owned by a key other than the root.
    #[error("link {at} carries a capability owned by a different principal")]
    Regrafted {
        /// The index of the link.
        at: usize,
    },
    /// A link carries a capability that does not decode.
    #[error("link {at} carries a capability that does not decode")]
    UndecodableCapability {
        /// The index of the link.
        at: usize,
    },
    /// The meet of the links' capabilities does not decode.
    #[error("the chain grants a capability that does not decode")]
    UndecodableGrant,
}

/// Returns the meet of `granted` and `capability`, or `capability` alone.
fn narrow<C: Lattice>(granted: Option<C>, capability: C) -> C {
    match granted {
        Some(granted) => granted.meet(&capability),
        None => capability,
    }
}

/// Returns `true` if `capability` decodes once encoded.
// A meet can exceed a capability's wire bounds even when every link decodes.
fn is_decodable<C: Lattice>(capability: &C) -> bool {
    let mut encoded = Vec::new();
    capability.encode_into(&mut encoded);
    C::decode(&encoded).is_ok()
}

impl<C> Default for Chain<C> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<C: Lattice> TryFrom<Vec<Delegation<C>>> for Chain<C> {
    type Error = ChainError;

    fn try_from(links: Vec<Delegation<C>>) -> Result<Self, Self::Error> {
        Self::from_links(links)
    }
}

impl<'de, C: Lattice> Deserialize<'de> for Chain<C> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(LinksVisitor(PhantomData))
    }
}

/// Counts links as they arrive, so a peer cannot make a decoder hold a chain it refuses.
struct LinksVisitor<C>(PhantomData<C>);

impl<'de, C: Lattice> Visitor<'de> for LinksVisitor<C> {
    type Value = Chain<C>;

    fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "at most {MAX_DEPTH} delegations")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut links = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_DEPTH));
        while let Some(link) = seq.next_element()? {
            if links.len() == MAX_DEPTH {
                return Err(A::Error::custom("delegation chain is too deep"));
            }
            links.push(link);
        }
        Chain::from_links(links).map_err(A::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;

    use super::*;
    use crate::{testing::key, tests::Bits};

    fn chain_of(depth: u8) -> Chain<Bits> {
        let mut chain = Chain::empty();
        for hop in 0..depth {
            chain
                .delegate(
                    &key(hop),
                    key(hop + 1).verifying_key(),
                    &Bits::ALL,
                    Expires::Never,
                )
                .unwrap();
        }
        chain
    }

    #[test]
    fn a_built_chain_joins_up() {
        let chain = chain_of(3);
        assert_eq!(chain.links().len(), 3);
        assert_eq!(chain.root(), Some(&key(0).verifying_key()));
        assert_eq!(chain.leaf_audience(), Some(&key(3).verifying_key()));
        assert_eq!(
            Chain::from_links(chain.clone().into_links()).unwrap(),
            chain
        );
    }

    #[test]
    fn delegate_refuses_a_holder_that_is_not_the_leaf() {
        let mut chain = chain_of(2);
        let err = chain
            .delegate(&key(7), key(8).verifying_key(), &Bits::ALL, Expires::Never)
            .unwrap_err();
        assert_matches!(err, ChainError::Broken { at: 2, .. });
        assert_eq!(chain.links().len(), 2);
    }

    #[test]
    fn delegate_stops_at_max_depth() {
        let mut chain = chain_of(8);
        let err = chain
            .delegate(&key(8), key(9).verifying_key(), &Bits::ALL, Expires::Never)
            .unwrap_err();
        assert_matches!(err, ChainError::TooDeep { depth: 9, .. });
    }

    #[test]
    fn decoding_refuses_a_ninth_link_before_holding_it() {
        let mut links = chain_of(8).into_links();
        links.push(Delegation::issue(
            &key(8),
            key(9).verifying_key(),
            &Bits::ALL,
            Expires::Never,
        ));
        let encoded = postcard::to_stdvec(&links).unwrap();
        assert!(postcard::from_bytes::<Chain<Bits>>(&encoded).is_err());
        let eight = postcard::to_stdvec(&chain_of(8)).unwrap();
        assert_eq!(
            postcard::from_bytes::<Chain<Bits>>(&eight).unwrap(),
            chain_of(8)
        );
    }

    #[test]
    fn checked_refuses_a_link_owned_by_another_root() {
        let mut links = chain_of(1).into_links();
        links.push(Delegation::delegate(
            &key(1),
            key(2).verifying_key(),
            key(9).verifying_key(),
            &Bits::ALL,
            Expires::Never,
        ));
        assert_matches!(
            Chain::from_links(links).unwrap_err(),
            ChainError::Regrafted { at: 1, .. }
        );
    }

    #[test]
    fn the_grant_is_the_meet_of_the_links() {
        let mut chain = Chain::issue(
            &key(0),
            key(1).verifying_key(),
            &Bits(0b0111),
            Expires::Never,
        )
        .unwrap();
        chain
            .delegate(
                &key(1),
                key(2).verifying_key(),
                &Bits(0b1110),
                Expires::Never,
            )
            .unwrap();
        assert_eq!(chain.grant(), Some(&Bits(0b0110)));
    }

    #[test]
    fn the_chain_expires_with_its_soonest_link() {
        let mut chain =
            Chain::issue(&key(0), key(1).verifying_key(), &Bits::ALL, Expires::Never).unwrap();
        assert_eq!(chain.expires(), Expires::Never);
        chain
            .delegate(&key(1), key(2).verifying_key(), &Bits::ALL, Expires::At(5))
            .unwrap();
        let all = chain.delegate_all(&key(2), key(3).verifying_key()).unwrap();
        assert_eq!(all.expires(), Expires::At(5));
        assert_eq!(all.links()[2].expires(), &Expires::At(5));
    }

    #[test]
    fn append_refuses_a_tail_that_does_not_carry_on() {
        let mut chain = chain_of(2);
        let tail =
            Chain::issue(&key(7), key(8).verifying_key(), &Bits::ALL, Expires::Never).unwrap();
        assert_matches!(
            chain.append(tail).unwrap_err(),
            ChainError::Broken { at: 2, .. }
        );
        assert_eq!(chain, chain_of(2));
    }

    #[test]
    fn an_auto_delegation_appends_under_any_root() {
        let mut chain = chain_of(2);
        let auto = Chain::auto_delegate(&key(2), key(3).verifying_key(), &Bits(1), Expires::Never)
            .unwrap();
        chain.append(auto).unwrap();
        assert_eq!(chain.grant(), Some(&Bits(1)));
    }

    #[test]
    fn a_revocation_counts_only_from_above_its_link() {
        let chain = chain_of(3);
        let by = |seed: u8, link: usize| {
            move |delegation: &Delegation<Bits>| {
                let is_link = *delegation == chain_of(3).links()[link];
                is_link.then(|| key(seed).verifying_key())
            }
        };
        assert!(chain.is_revoked(by(0, 2)));
        assert!(chain.is_revoked(by(2, 2)));
        assert!(!chain.is_revoked(by(3, 2)));
        assert!(!chain.is_revoked(by(2, 1)));
    }

    #[test]
    fn a_renewal_with_another_expiry_renews() {
        let first =
            Chain::issue(&key(0), key(1).verifying_key(), &Bits(3), Expires::At(5)).unwrap();
        let second =
            Chain::issue(&key(0), key(1).verifying_key(), &Bits(3), Expires::At(9)).unwrap();
        let other =
            Chain::issue(&key(0), key(1).verifying_key(), &Bits(1), Expires::At(9)).unwrap();
        assert!(second.renews(&first));
        assert!(!other.renews(&first));
    }
}
