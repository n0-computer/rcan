//! Helpers for tests of applications on rcan.

use ed25519_dalek::SigningKey;

use crate::Lattice;

/// Returns the signing key whose secret is 32 bytes of `seed`.
pub fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

/// Asserts the lattice laws and the agreement of `permits` with `meet` on three capabilities.
///
/// Drive it with a property test over arbitrary capabilities.
///
/// # Panics
///
/// If a law does not hold.
pub fn check_lattice_laws<C: Lattice>(a: &C, b: &C, c: &C) {
    assert_eq!(a.meet(b), b.meet(a), "meet commutes");
    assert_eq!(a.join(b), b.join(a), "join commutes");
    assert_eq!(a.meet(&b.meet(c)), a.meet(b).meet(c), "meet associates");
    assert_eq!(a.join(&b.join(c)), a.join(b).join(c), "join associates");
    assert_eq!(a.meet(a), *a, "meet is idempotent");
    assert_eq!(a.join(a), *a, "join is idempotent");
    assert_eq!(a.meet(&a.join(b)), *a, "meet absorbs join");
    assert_eq!(a.join(&a.meet(b)), *a, "join absorbs meet");
    assert_eq!(a.permits(b), a.meet(b) == *b, "permits is the meet order");
    assert!(
        a.permits(&C::empty()),
        "everything permits the empty capability"
    );
}
