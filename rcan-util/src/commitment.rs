//! Capabilities that commit to a body sent after the delegation.

use std::marker::PhantomData;

use n0_error::{e, stack_error};
use rcan::{Capability, CapabilityEncoding, DecodeError, Delegation, UnverifiedDelegation};

use crate::Tag;

/// The length of a body's digest.
pub const DIGEST_LEN: usize = 32;

/// The BLAKE3 key derivation context of a body's digest.
const BODY_CONTEXT: &str = "rcan-util committed body v1";

/// A capability holding the tag of `T` and the digest of a body of any size.
///
/// The body travels after the delegation, so the issuer's signed message stays
/// short and fixed, as a hardware token that signs a single APDU needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Commitment<T> {
    digest: [u8; DIGEST_LEN],
    tag: PhantomData<T>,
}

impl<T: Tag> Commitment<T> {
    /// Returns the capability committing to `body`.
    pub fn of(body: &[u8]) -> Self {
        Self {
            digest: blake3::derive_key(BODY_CONTEXT, body),
            tag: PhantomData,
        }
    }

    /// Returns the digest of the body.
    pub fn digest(&self) -> &[u8; DIGEST_LEN] {
        &self.digest
    }

    /// Returns the bytes of a delegation of this capability, followed by `body`.
    pub fn encode_with_body(delegation: &Delegation<Self>, body: &[u8]) -> Vec<u8> {
        let mut encoded = delegation.encode();
        encoded.extend_from_slice(body);
        encoded
    }

    /// Decodes a delegation from the front of `bytes`, and returns it with the body after it.
    ///
    /// # Errors
    ///
    /// If the delegation does not decode, or the body does not match the digest.
    pub fn decode_with_body(
        bytes: &[u8],
    ) -> Result<(UnverifiedDelegation<Self>, &[u8]), CommitmentError> {
        let (delegation, body) = Delegation::<Self>::decode_prefix(bytes)?;
        if delegation.capability().digest != Self::of(body).digest {
            return Err(e!(CommitmentError::BodyMismatch));
        }
        Ok((delegation, body))
    }
}

/// Errors produced when a delegation with a committed body is decoded.
#[stack_error(derive, add_meta, from_sources)]
#[non_exhaustive]
pub enum CommitmentError {
    /// The delegation does not decode.
    #[error(transparent)]
    Decode {
        /// The decode error.
        source: DecodeError,
    },
    /// The body after the delegation does not match its digest.
    #[error("the body does not match the committed digest")]
    BodyMismatch,
}

impl<T: Tag> CapabilityEncoding for Commitment<T> {
    fn encode_into(&self, out: &mut impl Extend<u8>) {
        out.extend(T::prefix());
        out.extend(self.digest.iter().copied());
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let digest = bytes
            .strip_prefix(T::prefix().as_slice())
            .and_then(|rest| rest.try_into().ok());
        let Some(digest) = digest else {
            return Err(e!(DecodeError::WrongCapability));
        };
        Ok(Self {
            digest,
            tag: PhantomData,
        })
    }
}

impl<T: Tag> Capability for Commitment<T> {
    fn permits(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rcan::Expires;

    use super::*;
    use crate::testing::key;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct Statement;

    impl Tag for Statement {
        const TAG: &'static [u8] = b"statement v1";
    }

    fn setup_bytes(body: &[u8]) -> Vec<u8> {
        let capability = Commitment::<Statement>::of(body);
        let delegation =
            Delegation::issue(&key(0), key(1).verifying_key(), &capability, Expires::Never);
        Commitment::encode_with_body(&delegation, body)
    }

    #[test]
    fn the_body_follows_the_delegation() {
        let body = [7u8; 1000];
        let encoded = setup_bytes(&body);
        let (delegation, rest) = Commitment::<Statement>::decode_with_body(&encoded).unwrap();
        assert_eq!(rest, body);
        assert_eq!(
            delegation.signed_message().len(),
            17 + 32 + 32 + 1 + 1 + 1 + 1 + 12 + DIGEST_LEN
        );
        delegation.verify().unwrap();
    }

    #[test]
    fn a_changed_body_is_refused() {
        let mut encoded = setup_bytes(b"body");
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let err = Commitment::<Statement>::decode_with_body(&encoded).unwrap_err();
        assert_matches!(err, CommitmentError::BodyMismatch { .. });
    }
}
