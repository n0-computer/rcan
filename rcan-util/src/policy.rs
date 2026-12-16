//! The rules a verifier sets for the chains it accepts.

use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use n0_error::{e, stack_error};
use n0_future::time::SystemTime;
use rcan::{CapabilityOrigin, Expires};

use crate::{Chain, Lattice};

/// The rules of a verifier for the chains it accepts.
///
/// A chain must start at the policy's root and end at the invoker, and must
/// not have expired. A maximum lifetime also refuses links that never expire.
///
/// # Examples
///
/// ```
/// use std::time::{Duration, SystemTime};
///
/// use ed25519_dalek::SigningKey;
/// use rcan::{Capability, Expires};
/// use rcan_util::{Chain, Lattice, Policy};
/// use serde::{Deserialize, Serialize};
///
/// #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// struct Rights(u8);
///
/// impl Capability for Rights {
///     fn permits(&self, other: &Self) -> bool {
///         self.0 & other.0 == other.0
///     }
/// }
///
/// impl Lattice for Rights {
///     fn empty() -> Self {
///         Rights(0)
///     }
///     fn meet(&self, other: &Self) -> Self {
///         Rights(self.0 & other.0)
///     }
///     fn join(&self, other: &Self) -> Self {
///         Rights(self.0 | other.0)
///     }
/// }
///
/// let (service, alice, bob) = (
///     SigningKey::from_bytes(&[0u8; 32]),
///     SigningKey::from_bytes(&[1u8; 32]),
///     SigningKey::from_bytes(&[2u8; 32]),
/// );
/// let now = SystemTime::now();
/// let until = Expires::until(now + Duration::from_secs(60)).unwrap();
/// let mut chain = Chain::issue(&service, alice.verifying_key(), &Rights(0b11), until).unwrap();
/// chain
///     .delegate(&alice, bob.verifying_key(), &Rights(0b01), until)
///     .unwrap();
///
/// let policy = Policy::new(service.verifying_key()).with_max_lifetime(Duration::from_secs(300));
/// let granted = policy.authorize(&chain, &bob.verifying_key(), now).unwrap();
/// assert!(granted.permits(&Rights(0b01)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    root: VerifyingKey,
    max_lifetime: Option<Duration>,
    is_auto_refused: bool,
}

impl Policy {
    /// Returns a policy for chains rooted at `root`, without further rules.
    pub fn new(root: VerifyingKey) -> Self {
        Self {
            root,
            max_lifetime: None,
            is_auto_refused: false,
        }
    }

    /// Returns the policy, refusing chains with a link lasting longer than `max_lifetime`.
    #[must_use]
    pub fn with_max_lifetime(self, max_lifetime: Duration) -> Self {
        Self {
            max_lifetime: Some(max_lifetime),
            ..self
        }
    }

    /// Returns the policy, refusing chains with an auto delegation.
    #[must_use]
    pub fn refusing_auto(self) -> Self {
        Self {
            is_auto_refused: true,
            ..self
        }
    }

    /// Returns the key every accepted chain starts at.
    pub fn root(&self) -> &VerifyingKey {
        &self.root
    }

    /// Returns what `chain` grants `invoker` at `at`: the meet of every link's capability.
    ///
    /// The caller checks that the result permits what is invoked.
    ///
    /// # Errors
    ///
    /// If a rule of the policy refuses the chain.
    pub fn authorize<C: Lattice>(
        &self,
        chain: &Chain<C>,
        invoker: &VerifyingKey,
        at: SystemTime,
    ) -> Result<C, AuthorizeError> {
        let (Some(granted), Some(root)) = (chain.grant(), chain.root()) else {
            return Err(e!(AuthorizeError::ForeignRoot));
        };
        if *root != self.root {
            return Err(e!(AuthorizeError::ForeignRoot));
        }
        if chain.leaf_audience() != Some(invoker) {
            return Err(e!(AuthorizeError::WrongAudience));
        }
        let is_auto = |origin: &CapabilityOrigin| matches!(origin, CapabilityOrigin::Auto);
        if self.is_auto_refused
            && chain
                .links()
                .iter()
                .any(|link| is_auto(link.capability_origin()))
        {
            return Err(e!(AuthorizeError::AutoDelegation));
        }
        if !chain.expires().is_valid_at(at) {
            return Err(e!(AuthorizeError::Expired));
        }
        if let Some(max_lifetime) = self.max_lifetime {
            let now = at
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default();
            for link in chain.links() {
                let Expires::At(until) = *link.expires() else {
                    return Err(e!(AuthorizeError::EndlessLink));
                };
                let remaining = Duration::from_secs(until).saturating_sub(now);
                if remaining > max_lifetime {
                    return Err(e!(AuthorizeError::Overlong {
                        remaining,
                        max_lifetime
                    }));
                }
            }
        }
        Ok(granted.clone())
    }
}

/// Errors produced when a [`Policy`] refuses a chain.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum AuthorizeError {
    /// The chain is empty or starts at a key other than the root.
    #[error("the chain is not rooted at the policy's root")]
    ForeignRoot,
    /// The chain ends at a key other than the invoker's.
    #[error("the chain ends at a key other than the invoker's")]
    WrongAudience,
    /// The chain holds an auto delegation, and the policy refuses them.
    #[error("the chain holds an auto delegation")]
    AutoDelegation,
    /// A link never expires, and the policy has a maximum lifetime.
    #[error("a link of the chain never expires")]
    EndlessLink,
    /// A link has expired, or the time is before the epoch.
    #[error("a link of the chain has expired")]
    Expired,
    /// A link lasts longer than the policy's maximum lifetime.
    #[error("a link lasts {remaining:?}, longer than the {max_lifetime:?} accepted")]
    Overlong {
        /// How long the link still lasts.
        remaining: Duration,
        /// The longest the policy accepts.
        max_lifetime: Duration,
    },
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;

    use super::*;
    use crate::{testing::key, tests::Bits};

    const NOW: u64 = 2_000_000_000;
    const LIFETIME: Duration = Duration::from_secs(60);

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn setup_chain(expires: Expires) -> Chain<Bits> {
        let mut chain =
            Chain::issue(&key(0), key(1).verifying_key(), &Bits(0b11), expires).unwrap();
        chain
            .delegate(&key(1), key(2).verifying_key(), &Bits(0b10), expires)
            .unwrap();
        chain
    }

    #[test]
    fn a_chain_from_the_root_grants_its_meet() {
        let policy = Policy::new(key(0).verifying_key());
        let granted = policy.authorize(
            &setup_chain(Expires::Never),
            &key(2).verifying_key(),
            at(NOW),
        );
        assert_eq!(granted.unwrap(), Bits(0b10));
    }

    #[test]
    fn a_foreign_root_or_another_invoker_is_refused() {
        let chain = setup_chain(Expires::Never);
        let foreign = Policy::new(key(9).verifying_key());
        let err = foreign
            .authorize(&chain, &key(2).verifying_key(), at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::ForeignRoot { .. });
        let policy = Policy::new(key(0).verifying_key());
        let err = policy
            .authorize(&chain, &key(1).verifying_key(), at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::WrongAudience { .. });
        let err = policy
            .authorize(&Chain::<Bits>::empty(), &key(1).verifying_key(), at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::ForeignRoot { .. });
    }

    #[test]
    fn expiry_follows_the_time_given() {
        let policy = Policy::new(key(0).verifying_key());
        let chain = setup_chain(Expires::At(NOW));
        assert!(policy
            .authorize(&chain, &key(2).verifying_key(), at(NOW))
            .is_ok());
        let err = policy
            .authorize(&chain, &key(2).verifying_key(), at(NOW + 1))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::Expired { .. });
    }

    #[test]
    fn a_maximum_lifetime_refuses_endless_and_overlong_chains() {
        let policy = Policy::new(key(0).verifying_key()).with_max_lifetime(LIFETIME);
        let invoker = key(2).verifying_key();
        let err = policy
            .authorize(&setup_chain(Expires::Never), &invoker, at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::EndlessLink { .. });
        let long = setup_chain(Expires::At(NOW + LIFETIME.as_secs() + 1));
        let err = policy.authorize(&long, &invoker, at(NOW)).unwrap_err();
        assert_matches!(err, AuthorizeError::Overlong { .. });
        let short = setup_chain(Expires::At(NOW + LIFETIME.as_secs()));
        assert!(policy.authorize(&short, &invoker, at(NOW)).is_ok());
    }

    #[test]
    fn a_maximum_lifetime_checks_every_link() {
        let policy = Policy::new(key(0).verifying_key()).with_max_lifetime(LIFETIME);
        let invoker = key(2).verifying_key();
        let short = Expires::At(NOW + LIFETIME.as_secs());
        let setup_mixed = |root_expires| {
            let mut chain =
                Chain::issue(&key(0), key(1).verifying_key(), &Bits(0b11), root_expires).unwrap();
            chain
                .delegate(&key(1), invoker, &Bits(0b10), short)
                .unwrap();
            chain
        };
        let err = policy
            .authorize(&setup_mixed(Expires::Never), &invoker, at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::EndlessLink { .. });
        let long = Expires::At(NOW + LIFETIME.as_secs() + 1);
        let err = policy
            .authorize(&setup_mixed(long), &invoker, at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::Overlong { .. });
        assert!(policy
            .authorize(&setup_mixed(short), &invoker, at(NOW))
            .is_ok());
    }

    #[test]
    fn an_auto_delegation_is_refused_when_the_policy_says_so() {
        let mut chain = setup_chain(Expires::Never);
        let auto =
            Chain::auto_delegate(&key(2), key(3).verifying_key(), &Bits(0b10), Expires::Never);
        chain.append(auto.unwrap()).unwrap();
        let policy = Policy::new(key(0).verifying_key());
        assert!(policy
            .authorize(&chain, &key(3).verifying_key(), at(NOW))
            .is_ok());
        let err = policy
            .refusing_auto()
            .authorize(&chain, &key(3).verifying_key(), at(NOW))
            .unwrap_err();
        assert_matches!(err, AuthorizeError::AutoDelegation { .. });
    }
}
