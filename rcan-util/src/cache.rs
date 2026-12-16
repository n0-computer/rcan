//! A process-wide memo of verified delegation signatures.

use std::{
    collections::HashSet,
    sync::{LazyLock, Mutex, MutexGuard, PoisonError},
};

use rcan::{DecodeError, Delegation, UnverifiedDelegation};

/// The most signatures remembered: two generations of half as many each, about 6 MiB.
const MAX_VERIFIED: usize = 1 << 17;

/// The number of locks the memo is split over, by the first byte of a memo key.
const SHARDS: usize = 64;

/// The BLAKE3 key derivation context of a memo key.
const MEMO_CONTEXT: &str = "rcan-util verified signature v1";

/// A hash of every input of a signature check.
type MemoKey = [u8; blake3::OUT_LEN];

/// The memo keys of verified signatures, by shard.
static VERIFIED: LazyLock<[Mutex<Generations>; SHARDS]> =
    LazyLock::new(|| std::array::from_fn(|_| Mutex::default()));

/// Two sets of memo keys: the older goes whole when the newer is full.
#[derive(Default)]
struct Generations {
    current: HashSet<MemoKey>,
    previous: HashSet<MemoKey>,
}

impl Generations {
    fn contains(&self, key: &MemoKey) -> bool {
        self.current.contains(key) || self.previous.contains(key)
    }

    fn insert(&mut self, key: MemoKey) {
        if self.current.len() >= MAX_VERIFIED / SHARDS / 2 {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key);
    }
}

/// Verifies the signature of `delegation`, once per process for the same bytes.
///
/// A signature that verified before in this process is not verified again,
/// so checking a chain or a set of delegations a second time costs a hash
/// per delegation. A failed signature is not remembered.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidSignature`] if the signature is invalid.
pub fn verify_once<C>(delegation: UnverifiedDelegation<C>) -> Result<Delegation<C>, DecodeError> {
    let key = memo_key(&delegation);
    let shard = shard(&key);
    if lock(shard).contains(&key) {
        return Ok(delegation.assume_verified());
    }
    // The check runs outside the lock, so bad signatures in one shard delay no other check.
    let delegation = delegation.verify()?;
    lock(shard).insert(key);
    Ok(delegation)
}

/// Returns the hash of every input of a signature check.
fn memo_key<C>(delegation: &UnverifiedDelegation<C>) -> MemoKey {
    let mut hasher = blake3::Hasher::new_derive_key(MEMO_CONTEXT);
    hasher.update(delegation.issuer().as_bytes());
    hasher.update(&delegation.signature().to_bytes());
    hasher.update(&delegation.signed_message());
    *hasher.finalize().as_bytes()
}

/// Returns the shard of `key`.
fn shard(key: &MemoKey) -> &'static Mutex<Generations> {
    let [first, ..] = key;
    &VERIFIED[usize::from(*first) % SHARDS]
}

/// Locks a shard.
// A panic while holding the lock leaves a set of hashes of verified
// signatures, which is still correct, so a poisoned lock is used as it is.
fn lock(shard: &Mutex<Generations>) -> MutexGuard<'_, Generations> {
    shard.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rcan::Expires;

    use super::*;
    use crate::testing::key;

    fn is_known<C>(delegation: &UnverifiedDelegation<C>) -> bool {
        let key = memo_key(delegation);
        lock(shard(&key)).contains(&key)
    }

    #[test]
    fn a_verified_signature_is_remembered() {
        let delegation = Delegation::issue(&key(0), key(1).verifying_key(), &11u32, Expires::Never);
        let unverified = Delegation::<u32>::decode_unverified(&delegation.encode()).unwrap();
        assert!(!is_known(&unverified));
        assert_eq!(verify_once(unverified.clone()).unwrap(), delegation);
        assert!(is_known(&unverified));
        assert_eq!(verify_once(unverified).unwrap(), delegation);
    }

    #[test]
    fn a_bad_signature_is_not_remembered() {
        let mut encoded =
            Delegation::issue(&key(0), key(1).verifying_key(), &12u32, Expires::Never).encode();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let unverified = Delegation::<u32>::decode_unverified(&encoded).unwrap();
        let err = verify_once(unverified.clone()).unwrap_err();
        assert_matches!(err, DecodeError::InvalidSignature { .. });
        assert!(!is_known(&unverified));
    }

    #[test]
    fn the_older_generation_goes_when_the_newer_is_full() {
        let mut generations = Generations::default();
        let per_generation = MAX_VERIFIED / SHARDS / 2;
        let key = |i: usize| blake3::hash(&i.to_le_bytes()).into();
        for i in 0..=2 * per_generation {
            generations.insert(key(i));
        }
        assert!(!generations.contains(&key(0)));
        assert!(generations.contains(&key(per_generation)));
        assert!(generations.contains(&key(2 * per_generation)));
    }
}
