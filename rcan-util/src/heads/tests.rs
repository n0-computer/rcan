use assert_matches::assert_matches;
use ed25519_dalek::SigningKey;
use rcan::{
    v3::{Origin, UnsignedDelegation},
    CapabilityEncoding, Expires, OpaqueCapability,
};

use super::*;

const SCOPE: [u8; SCOPE_LEN] = [7; SCOPE_LEN];

fn ed25519(seed: u8) -> SecretKey {
    SecretKey::Ed25519(SigningKey::from_bytes(&[seed; 32]))
}

fn setup_unsigned(issuer: &SecretKey, audience: u8) -> UnsignedDelegation {
    let capability = OpaqueCapability::decode(&[audience]).unwrap();
    UnsignedDelegation::new(
        issuer.public().key(),
        ed25519(audience).public().key(),
        Origin::Issuer,
        &capability,
        Expires::Never,
        None,
    )
    .unwrap()
}

fn setup_detached(issuer: &SecretKey, audience: u8) -> Vec<u8> {
    setup_unsigned(issuer, audience)
        .header()
        .encode_with_auth(&Auth::Detached)
}

fn setup_log(issuer: &SecretKey, count: u8) -> (SignerLog, Vec<Vec<u8>>) {
    let mut log = SignerLog::default();
    let mut delegations = Vec::new();
    for audience in 1..=count {
        log.push(DelegationId::from(
            setup_unsigned(issuer, audience).header(),
        ));
        delegations.push(setup_detached(issuer, audience));
    }
    (log, delegations)
}

fn setup_bundle(issuer: &SecretKey, count: u8) -> Bundle {
    let (log, delegations) = setup_log(issuer, count);
    let proofs = (1..=u64::from(count)).map(|seq| {
        Some(Proof {
            head: 0,
            seq,
            mmr: log.prove(seq).unwrap(),
        })
    });
    Bundle {
        delegations,
        heads: vec![SignerHead::sign(issuer, SCOPE, &log).unwrap()],
        keys: Vec::new(),
        proofs: proofs.collect(),
    }
}

#[test]
fn detached_delegations_under_a_head_verify_with_their_cover() {
    let bundle = setup_bundle(&ed25519(0), 5);
    let verified = bundle.verify(&SCOPE).unwrap();
    assert_eq!(verified.len(), 5);
    for (seq, item) in (1..).zip(&verified) {
        let BundleItem::Covered(covered) = item else {
            panic!("an inline item");
        };
        assert_eq!((covered.head(), covered.seq()), (0, seq));
        assert_eq!(
            &covered.header().encode_with_auth(&Auth::Detached),
            &bundle.delegations[usize::try_from(seq).unwrap() - 1]
        );
    }
}

#[test]
fn a_head_of_another_scope_is_refused() {
    let bundle = setup_bundle(&ed25519(0), 2);
    let err = bundle.verify(&[8; SCOPE_LEN]).unwrap_err();
    assert_matches!(err, BundleError::ForeignScope { at: 0, .. });
}

#[test]
fn two_roots_at_one_count_are_an_equivocation() {
    let issuer = ed25519(0);
    let mut bundle = setup_bundle(&issuer, 2);
    let mut forked = SignerLog::default();
    forked.push(DelegationId::from_bytes([1; 32]));
    forked.push(DelegationId::from_bytes([2; 32]));
    bundle
        .heads
        .push(SignerHead::sign(&issuer, SCOPE, &forked).unwrap());
    bundle.delegations.push(bundle.delegations[0].clone());
    bundle.proofs.push(Some(Proof {
        head: 1,
        ..bundle.proofs[0].clone().unwrap()
    }));
    let err = bundle.verify(&SCOPE).unwrap_err();
    assert_matches!(
        err,
        BundleError::Equivocation {
            first: 0,
            second: 1,
            ..
        }
    );
}

#[test]
fn an_unreferenced_head_is_not_checked() {
    let mut bundle = setup_bundle(&ed25519(0), 2);
    let mut other = setup_bundle(&ed25519(5), 1).heads.remove(0);
    other.scope = [9; SCOPE_LEN];
    bundle.heads.push(other);
    assert_eq!(bundle.verify(&SCOPE).unwrap().len(), 2);
}

#[test]
fn a_detached_delegation_without_a_proof_is_uncovered() {
    let mut bundle = setup_bundle(&ed25519(0), 3);
    bundle.proofs[1] = None;
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::Uncovered { at: 1, .. }
    );
}

#[test]
fn a_proof_out_of_range_is_uncovered() {
    let bundle = setup_bundle(&ed25519(0), 3);
    let with_proof = |change: &dyn Fn(&mut Proof)| {
        let mut bundle = bundle.clone();
        change(bundle.proofs[1].as_mut().unwrap());
        bundle.verify(&SCOPE).unwrap_err()
    };
    assert_matches!(
        with_proof(&|proof| proof.head = 1),
        BundleError::Uncovered { at: 1, .. }
    );
    assert_matches!(
        with_proof(&|proof| proof.head = u32::MAX),
        BundleError::Uncovered { at: 1, .. }
    );
    assert_matches!(
        with_proof(&|proof| proof.seq = 0),
        BundleError::Uncovered { at: 1, .. }
    );
    assert_matches!(
        with_proof(&|proof| proof.seq = 4),
        BundleError::Uncovered { at: 1, .. }
    );
}

#[test]
fn an_older_head_covers_only_its_prefix() {
    let issuer = ed25519(0);
    let (log, delegations) = setup_log(&issuer, 4);
    let mut older = SignerLog::default();
    for audience in 1..=3 {
        older.push(DelegationId::from(
            setup_unsigned(&issuer, audience).header(),
        ));
    }
    let bundle = Bundle {
        delegations: vec![delegations[1].clone(), delegations[3].clone()],
        heads: vec![SignerHead::sign(&issuer, SCOPE, &older).unwrap()],
        keys: Vec::new(),
        proofs: vec![
            Some(Proof {
                head: 0,
                seq: 2,
                mmr: older.prove(2).unwrap(),
            }),
            Some(Proof {
                head: 0,
                seq: 4,
                mmr: log.prove(4).unwrap(),
            }),
        ],
    };
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::Uncovered { at: 1, .. }
    );
}

#[test]
fn a_delegation_outside_the_log_is_uncovered() {
    let mut bundle = setup_bundle(&ed25519(0), 3);
    bundle.delegations[2] = setup_detached(&ed25519(0), 9);
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::Uncovered { at: 2, .. }
    );
}

#[test]
fn a_head_by_another_signer_covers_nothing() {
    let mut bundle = setup_bundle(&ed25519(0), 2);
    bundle.heads = setup_bundle(&ed25519(5), 2).heads;
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::Uncovered { at: 0, .. }
    );
}

#[test]
fn a_head_with_a_bad_signature_is_refused() {
    let mut bundle = setup_bundle(&ed25519(0), 2);
    let mut encoded = bundle.heads[0].encode();
    let last = encoded.len() - 1;
    encoded[last] ^= 1;
    bundle.heads[0] = SignerHead::decode(&encoded).unwrap();
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::Unverified { at: 0, .. }
    );
}

#[test]
fn a_proof_count_other_than_the_delegations_is_refused() {
    let mut bundle = setup_bundle(&ed25519(0), 2);
    bundle.proofs.pop();
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::ProofCount {
            delegations: 2,
            proofs: 1,
            ..
        }
    );
}

#[test]
fn a_list_past_its_bound_is_refused() {
    let mut bundle = setup_bundle(&ed25519(0), 1);
    bundle.heads = vec![bundle.heads[0].clone(); MAX_BUNDLE_HEADS + 1];
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::TooMany { .. }
    );
    let encoded = postcard::to_stdvec(&bundle).unwrap();
    assert!(postcard::from_bytes::<Bundle>(&encoded).is_err());
    bundle.heads.truncate(MAX_BUNDLE_HEADS);
    let encoded = postcard::to_stdvec(&bundle).unwrap();
    assert_eq!(postcard::from_bytes::<Bundle>(&encoded).unwrap(), bundle);
}

#[test]
fn an_inline_delegation_needs_no_proof() {
    let issuer = ed25519(0);
    let inline = setup_unsigned(&issuer, 1).sign(&issuer).unwrap();
    let bundle = Bundle {
        delegations: vec![inline.encode()],
        proofs: vec![None],
        ..Bundle::default()
    };
    let verified = bundle.verify(&SCOPE).unwrap();
    assert_eq!(verified, vec![BundleItem::Inline(inline)]);
}

#[test]
fn a_head_round_trips_and_is_pinned() {
    let mut log = SignerLog::default();
    for seed in 0..3u8 {
        log.push(DelegationId::from_bytes([seed; 32]));
    }
    let head = SignerHead::sign(&ed25519(0), SCOPE, &log).unwrap();
    let encoded = head.encode();
    assert_eq!(SignerHead::decode(&encoded).unwrap(), head);
    assert_eq!(encoded.len(), BODY_LEN + 64);
    assert_eq!(
        blake3::hash(&encoded).to_hex().as_str(),
        "e938844fb92f5eb26b84fb456a3720ff2d3d27e4b1b61424bd8fab73bce2b58c"
    );
    assert!(SignerHead::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(SignerHead::decode(&[&encoded[..], &[0]].concat()).is_err());
    let unknown_suite = [&[0x09][..], &encoded[1..]].concat();
    assert!(SignerHead::decode(&unknown_suite).is_err());
}

#[cfg(feature = "pq")]
#[test]
fn composite_heads_verify_with_their_keys() {
    let composite =
        |seed| SecretKey::MlDsa65P384(Box::new(rcan::v3::pq::SigningKey::from_seed(&[seed; 32])));
    let issuer = composite(1);
    let mut bundle = setup_bundle(&issuer, 4);
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::UnknownKey { at: 0, .. }
    );
    bundle.keys.push(composite(2).public());
    assert_matches!(
        bundle.verify(&SCOPE).unwrap_err(),
        BundleError::UnknownKey { at: 0, .. }
    );
    bundle.keys.push(issuer.public());
    assert_eq!(bundle.verify(&SCOPE).unwrap().len(), 4);
}
