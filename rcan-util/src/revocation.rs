//! Signed revocations of single delegations.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use n0_error::{e, stack_error};
use rcan::{CapabilityEncoding, Delegation};
use serde::{Deserialize, Serialize};

use crate::{Chain, DelegationId};

/// The domain separation tag of a revocation's signed message.
const DST: &[u8] = b"rcan-2-revocation";

/// A signed statement that permanently revokes a single delegation.
///
/// The signed message is `"rcan-2-revocation" || revoker || delegation`, the
/// layout of valisk's and portal's revocations, so their signatures verify
/// here. Whether the revoker may revoke the delegation is
/// [`Revocation::check`]'s question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(serialize = "", deserialize = "C: CapabilityEncoding"))]
pub struct Revocation<C> {
    revoker: VerifyingKey,
    delegation: Delegation<C>,
    signature: Signature,
}

impl<C> Revocation<C> {
    /// Returns the revocation of `delegation`, signed by `revoker`.
    pub fn new(revoker: &SigningKey, delegation: Delegation<C>) -> Self {
        let signature = revoker.sign(&signed_message(&revoker.verifying_key(), &delegation));
        Self {
            revoker: revoker.verifying_key(),
            delegation,
            signature,
        }
    }

    /// Returns the revocation of link `at` of `chain`, signed by `revoker`.
    ///
    /// # Errors
    ///
    /// If `chain` has no link `at`, or `revoker` may not revoke it.
    pub fn of_link(
        chain: &Chain<C>,
        at: usize,
        revoker: &SigningKey,
    ) -> Result<Self, RevocationError>
    where
        C: Clone,
    {
        let Some(link) = chain.links().get(at) else {
            return Err(e!(RevocationError::UnlinkedDelegation));
        };
        if !chain.may_revoke(at, &revoker.verifying_key()) {
            return Err(e!(RevocationError::UnentitledRevoker));
        }
        Ok(Self::new(revoker, link.clone()))
    }

    /// Verifies the signature, which says who wrote the revocation but not whether they may.
    ///
    /// # Errors
    ///
    /// Returns [`RevocationError::BadSignature`] if the signature does not verify.
    pub fn verify(&self) -> Result<(), RevocationError> {
        let message = signed_message(&self.revoker, &self.delegation);
        self.revoker
            .verify_strict(&message, &self.signature)
            .map_err(|_| e!(RevocationError::BadSignature))
    }

    /// Returns the position of the revoked link in `chain` if the revoker may revoke it there.
    ///
    /// A link matches by its [`DelegationId`], so a copy signed again matches too.
    ///
    /// # Errors
    ///
    /// If the signature does not verify, the delegation is not a link of
    /// `chain`, or the revoker may not revoke it.
    pub fn check(&self, chain: &Chain<C>) -> Result<usize, RevocationError> {
        self.verify()?;
        let target = self.target();
        // A chain can return to an earlier key and hold the same link twice,
        // with more issuers above the later copy.
        let mut positions = chain.links().iter().enumerate();
        let mut is_linked = false;
        let entitled = positions.find(|(at, link)| {
            let is_target = DelegationId::from(*link) == target;
            is_linked |= is_target;
            is_target && chain.may_revoke(*at, &self.revoker)
        });
        match entitled {
            Some((at, _)) => Ok(at),
            None if is_linked => Err(e!(RevocationError::UnentitledRevoker)),
            None => Err(e!(RevocationError::UnlinkedDelegation)),
        }
    }

    /// Returns the key that signed the revocation.
    pub fn revoker(&self) -> &VerifyingKey {
        &self.revoker
    }

    /// Returns the revoked delegation.
    pub fn delegation(&self) -> &Delegation<C> {
        &self.delegation
    }

    /// Returns the revoker's signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Returns the id of the revoked delegation, to key stored revocations by.
    pub fn target(&self) -> DelegationId {
        DelegationId::from(&self.delegation)
    }
}

/// Errors produced when a revocation is signed or checked.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum RevocationError {
    /// The signature does not verify under the revoker's key.
    #[error("the revocation's signature does not verify")]
    BadSignature,
    /// The revoked delegation is not a link of the chain.
    #[error("the revoked delegation is not a link of the chain")]
    UnlinkedDelegation,
    /// The revoker issued neither the revoked link nor a link above it.
    #[error("the revoker issued neither the link nor a link above it")]
    UnentitledRevoker,
}

/// Returns the message a revoker signs.
fn signed_message<C>(revoker: &VerifyingKey, delegation: &Delegation<C>) -> Vec<u8> {
    let mut message = DST.to_vec();
    message.extend_from_slice(revoker.as_bytes());
    delegation.encode_into(&mut message);
    message
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use rcan::{Expires, OpaqueCapability};

    use super::*;
    use crate::{testing::key, tests::Bits};

    /// The signature valisk-cap's `the_signed_bytes_are_upstreams` pins.
    const VALISK_SIGNATURE: &str =
        "dd937e796e7d67225a23197f0d7aae5c62319ed7c3e77de712d364fe8ea4c016\
         261bc4adaa8c0eea435e6dfb9486ff9403a40ea29a2c6c7d907a92fd82a82e0b";

    /// The bytes of valisk's `Cap::all()`: version 1, the replicate verb, no ranges.
    const VALISK_CAP_ALL: [u8; 4] = [0x01, 0x80, 0x04, 0x00];

    fn setup_chain() -> Chain<Bits> {
        let mut chain =
            Chain::issue(&key(1), key(2).verifying_key(), &Bits::ALL, Expires::Never).unwrap();
        chain
            .delegate(&key(2), key(3).verifying_key(), &Bits(1), Expires::Never)
            .unwrap();
        chain
    }

    #[test]
    fn the_signature_equals_valisks() {
        let capability = OpaqueCapability::decode(&VALISK_CAP_ALL).unwrap();
        let delegation =
            Delegation::issue(&key(1), key(2).verifying_key(), &capability, Expires::Never);
        let revocation = Revocation::new(&key(1), delegation);
        assert_eq!(
            hex::encode(revocation.signature().to_bytes()),
            VALISK_SIGNATURE
        );
        revocation.verify().unwrap();
    }

    #[test]
    fn a_swapped_revoker_is_refused() {
        let mut revocation = Revocation::new(&key(1), setup_chain().into_links().remove(0));
        revocation.revoker = key(5).verifying_key();
        assert_matches!(
            revocation.verify().unwrap_err(),
            RevocationError::BadSignature { .. }
        );
    }

    #[test]
    fn it_survives_a_round_trip() {
        let revocation = Revocation::new(&key(1), setup_chain().into_links().remove(0));
        let encoded = postcard::to_stdvec(&revocation).unwrap();
        let decoded: Revocation<Bits> = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, revocation);
        decoded.verify().unwrap();
    }

    #[test]
    fn a_link_is_revoked_only_from_above_it() {
        let chain = setup_chain();
        assert_eq!(
            Revocation::of_link(&chain, 1, &key(1))
                .unwrap()
                .check(&chain)
                .unwrap(),
            1
        );
        assert_eq!(
            Revocation::of_link(&chain, 1, &key(2))
                .unwrap()
                .check(&chain)
                .unwrap(),
            1
        );
        assert_matches!(
            Revocation::of_link(&chain, 0, &key(2)).unwrap_err(),
            RevocationError::UnentitledRevoker { .. }
        );
        let by_leaf = Revocation::new(&key(3), chain.links()[1].clone());
        assert_matches!(
            by_leaf.check(&chain).unwrap_err(),
            RevocationError::UnentitledRevoker { .. }
        );
    }

    #[test]
    fn a_revocation_of_another_delegation_is_unlinked() {
        let other = Delegation::issue(&key(1), key(4).verifying_key(), &Bits(1), Expires::Never);
        let revocation = Revocation::new(&key(1), other);
        assert_matches!(
            revocation.check(&setup_chain()).unwrap_err(),
            RevocationError::UnlinkedDelegation { .. }
        );
    }

    #[test]
    fn the_target_is_the_delegation_id() {
        let chain = setup_chain();
        let revocation = Revocation::of_link(&chain, 1, &key(1)).unwrap();
        assert_eq!(revocation.target(), DelegationId::from(&chain.links()[1]));
    }

    #[test]
    fn a_revocation_of_a_copy_signed_again_matches_the_link() {
        let chain = setup_chain();
        let mut encoded = chain.links()[0].encode();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let copy = Delegation::<Bits>::decode_unverified(&encoded)
            .unwrap()
            .assume_verified();
        assert_ne!(&copy, &chain.links()[0]);
        let revocation = Revocation::new(&key(1), copy);
        assert_eq!(revocation.check(&chain).unwrap(), 0);
    }
}
