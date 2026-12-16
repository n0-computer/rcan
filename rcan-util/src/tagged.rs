//! Capabilities whose bytes start with an application's tag.

use rcan::{Capability, CapabilityEncoding, DecodeError};
use serde::{de::DeserializeOwned, Serialize};

use crate::Lattice;

/// A byte string that separates the capabilities of one application from all others.
///
/// Two applications that share keys and an owner could otherwise read each
/// other's capability bytes, and an auto delegation forwards grants under
/// every owner whose capability type decodes them.
pub trait Tag {
    /// Returns the tag, for example `b"myapp cap v1"`.
    const TAG: &'static [u8];
}

/// A capability encoded as its type's [`Tag`] and then its postcard bytes.
///
/// Decoding refuses bytes with another tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tagged<C>(pub C);

impl<C: Tag + Serialize + DeserializeOwned> CapabilityEncoding for Tagged<C> {
    fn encode_into(&self, out: &mut impl Extend<u8>) {
        out.extend(C::TAG.iter().copied());
        self.0.encode_into(out);
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let Some(rest) = bytes.strip_prefix(C::TAG) else {
            return Err(n0_error::e!(DecodeError::WrongCapability));
        };
        C::decode(rest).map(Self)
    }
}

impl<C: Tag + Capability + Serialize + DeserializeOwned> Capability for Tagged<C> {
    fn permits(&self, other: &Self) -> bool {
        self.0.permits(&other.0)
    }
}

impl<C: Tag + Lattice + Serialize + DeserializeOwned> Lattice for Tagged<C> {
    fn empty() -> Self {
        Self(C::empty())
    }

    fn meet(&self, other: &Self) -> Self {
        Self(self.0.meet(&other.0))
    }

    fn join(&self, other: &Self) -> Self {
        Self(self.0.join(&other.0))
    }
}

#[cfg(test)]
mod tests {
    use rcan::{Delegation, Expires};

    use super::*;
    use crate::{testing::key, tests::Bits};

    impl Tag for Bits {
        const TAG: &'static [u8] = b"bits v1";
    }

    #[test]
    fn the_tag_leads_the_capability_bytes() {
        let delegation = Delegation::issue(
            &key(0),
            key(1).verifying_key(),
            &Tagged(Bits(5)),
            Expires::Never,
        );
        assert_eq!(delegation.capability_bytes(), b"bits v1\x05");
        assert_eq!(delegation.capability(), Tagged(Bits(5)));
    }

    #[test]
    fn another_tag_does_not_decode() {
        let untagged = Delegation::issue(&key(0), key(1).verifying_key(), &Bits(5), Expires::Never);
        let opaque = untagged.into_opaque();
        assert!(opaque.try_with_capability_type::<Tagged<Bits>>().is_err());
    }
}
