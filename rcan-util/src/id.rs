//! Ids of delegations that do not depend on their signatures.

use rcan::{Delegation, UnsignedDelegation, UnverifiedDelegation};
use serde::{Deserialize, Serialize};

/// The BLAKE3 key derivation context of a delegation id.
const ID_CONTEXT: &str = "rcan delegation id v1";

/// The length of a delegation id in bytes.
pub const ID_LEN: usize = 32;

/// A hash of the message a delegation's issuer signs, without the signature.
///
/// Signing a delegation again keeps its id. The signed message starts with
/// the version's domain separation tag, so ids of two versions differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DelegationId([u8; ID_LEN]);

impl DelegationId {
    /// Returns the id of a delegation whose issuer signs `signed_message`.
    pub fn from_signed_message(signed_message: &[u8]) -> Self {
        Self(blake3::derive_key(ID_CONTEXT, signed_message))
    }

    /// Returns the id from its bytes.
    pub const fn from_bytes(bytes: [u8; ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes of the id.
    pub const fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }
}

impl<C> From<&Delegation<C>> for DelegationId {
    fn from(delegation: &Delegation<C>) -> Self {
        Self::from_signed_message(&delegation.signed_message())
    }
}

impl<C> From<&UnverifiedDelegation<C>> for DelegationId {
    fn from(delegation: &UnverifiedDelegation<C>) -> Self {
        Self::from_signed_message(&delegation.signed_message())
    }
}

impl<C> From<&UnsignedDelegation<C>> for DelegationId {
    fn from(delegation: &UnsignedDelegation<C>) -> Self {
        Self::from_signed_message(&delegation.signed_message())
    }
}

#[cfg(feature = "heads")]
impl<C> From<&rcan::v3::Header<C>> for DelegationId {
    fn from(header: &rcan::v3::Header<C>) -> Self {
        Self::from_signed_message(&header.signed_message())
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use rcan::{CapabilityOrigin, Expires};

    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn two_signatures_of_one_delegation_share_its_id() {
        let unsigned = UnsignedDelegation::new(
            key(0).verifying_key(),
            key(1).verifying_key(),
            CapabilityOrigin::Issuer,
            &7u32,
            Expires::Never,
        )
        .unwrap();
        let signed = unsigned
            .clone()
            .with_signature(key(0).sign(&unsigned.signed_message()));
        let encoded = signed.unwrap().encode();
        let mut other_signature = encoded.clone();
        let tail = other_signature.len() - 1;
        other_signature[tail] ^= 1;
        let first = Delegation::<u32>::decode_unverified(&encoded).unwrap();
        let second = Delegation::<u32>::decode_unverified(&other_signature).unwrap();
        assert_ne!(first.signature(), second.signature());
        assert_eq!(DelegationId::from(&first), DelegationId::from(&second));
        assert_eq!(DelegationId::from(&first), DelegationId::from(&unsigned));
    }

    #[test]
    fn the_id_covers_every_field() {
        let issue = |audience: u8, capability: u32| {
            Delegation::issue(
                &key(0),
                key(audience).verifying_key(),
                &capability,
                Expires::Never,
            )
        };
        let id = DelegationId::from(&issue(1, 7));
        assert_ne!(id, DelegationId::from(&issue(2, 7)));
        assert_ne!(id, DelegationId::from(&issue(1, 8)));
    }

    #[test]
    fn the_ids_equal_the_v2_vectors() {
        let mut checked = 0;
        let mut bytes = Vec::new();
        for line in include_str!("../../src/vectors/v2.txt").lines() {
            if let Some(hex) = line.strip_prefix("delegation = ") {
                bytes = hex::decode(hex).unwrap();
            }
            let Some(id) = line.strip_prefix("id = ") else {
                continue;
            };
            let Ok(delegation) = Delegation::<rcan::OpaqueCapability>::decode_unverified(&bytes)
            else {
                continue;
            };
            assert_eq!(hex::encode(DelegationId::from(&delegation).as_bytes()), id);
            checked += 1;
        }
        assert_eq!(checked, 10);
    }

    #[cfg(feature = "heads")]
    #[test]
    fn the_ids_equal_the_v3_vectors() {
        let mut checked = 0;
        let mut bytes = Vec::new();
        for line in include_str!("../../src/vectors/v3.txt").lines() {
            if let Some(hex) = line.strip_prefix("delegation = ") {
                bytes = hex::decode(hex).unwrap();
            }
            let Some(id) = line.strip_prefix("id = ").filter(|id| !id.is_empty()) else {
                continue;
            };
            let delegation =
                rcan::v3::Delegation::<rcan::OpaqueCapability>::decode_unverified(&bytes);
            let id_of_header = DelegationId::from(delegation.unwrap().header());
            assert_eq!(hex::encode(id_of_header.as_bytes()), id);
            checked += 1;
        }
        assert_eq!(checked, 11);
    }
}
