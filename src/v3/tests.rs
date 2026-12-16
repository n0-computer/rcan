use assert_matches::assert_matches;
use ed25519_dalek::SigningKey;

use super::*;
use crate::OpaqueCapability;

fn ed25519(seed: u8) -> SecretKey {
    SecretKey::Ed25519(SigningKey::from_bytes(&[seed; 32]))
}

fn opaque(bytes: &[u8]) -> OpaqueCapability {
    OpaqueCapability::decode(bytes).unwrap()
}

fn setup_unsigned(issuer: &SecretKey, audience: Key, origin: Origin) -> UnsignedDelegation {
    UnsignedDelegation::new(
        issuer.public().key(),
        audience,
        origin,
        &opaque(&[1; 16]),
        Expires::Never,
        None,
    )
}

fn verify(delegation: UnverifiedDelegation) -> Result<Delegation, VerifyError> {
    let issuer = delegation.header().issuer().public_key().unwrap();
    delegation.verify(&issuer)
}

#[test]
fn an_ed25519_delegation_round_trips() {
    let issuer = ed25519(0);
    let delegation = setup_unsigned(&issuer, ed25519(1).public().key(), Origin::Issuer)
        .sign(&issuer)
        .unwrap();
    let decoded = Delegation::<OpaqueCapability>::decode_unverified(&delegation.encode()).unwrap();
    assert_eq!(verify(decoded).unwrap(), delegation);
}

#[test]
fn a_detached_delegation_has_no_signature() {
    let issuer = ed25519(0);
    let detached = setup_unsigned(&issuer, ed25519(1).public().key(), Origin::Issuer).detach();
    let encoded = detached.clone().assume_verified().encode();
    let decoded = Delegation::<OpaqueCapability>::decode_unverified(&encoded).unwrap();
    assert_eq!(decoded, detached);
    assert_matches!(verify(decoded).unwrap_err(), VerifyError::Detached { .. });
}

#[test]
fn verify_refuses_a_key_that_is_not_the_issuers() {
    let issuer = ed25519(0);
    let delegation = setup_unsigned(&issuer, ed25519(1).public().key(), Origin::Issuer)
        .sign(&issuer)
        .unwrap();
    let decoded = Delegation::<OpaqueCapability>::decode_unverified(&delegation.encode()).unwrap();
    let err = decoded.verify(&ed25519(1).public()).unwrap_err();
    assert_matches!(err, VerifyError::WrongKey { .. });
    let err = setup_unsigned(&issuer, ed25519(1).public().key(), Origin::Issuer)
        .sign(&ed25519(2))
        .unwrap_err();
    assert_matches!(err, VerifyError::WrongKey { .. });
}

#[test]
fn any_delegation_dispatches_on_the_version() {
    let v2 = crate::Delegation::issue(
        &SigningKey::from_bytes(&[0; 32]),
        SigningKey::from_bytes(&[1; 32]).verifying_key(),
        &opaque(&[1]),
        Expires::Never,
    );
    let decoded = AnyDelegation::<OpaqueCapability>::decode_unverified(&v2.encode()).unwrap();
    assert_matches!(decoded, AnyDelegation::V2(_));
    let issuer = ed25519(0);
    let v3 = setup_unsigned(&issuer, ed25519(1).public().key(), Origin::Issuer)
        .sign(&issuer)
        .unwrap();
    let decoded = AnyDelegation::<OpaqueCapability>::decode_unverified(&v3.encode()).unwrap();
    assert_matches!(decoded, AnyDelegation::V3(_));
}

#[test]
fn a_public_key_round_trips() {
    let key = ed25519(3).public();
    assert_eq!(PublicKey::decode(&key.encode()).unwrap(), key);
    let composite = PublicKey::MlDsa65P384(Box::new([7; MLDSA65_P384_PUBLIC_KEY_LEN]));
    assert_eq!(PublicKey::decode(&composite.encode()).unwrap(), composite);
    assert!(PublicKey::decode(&[&key.encode()[..], &[0]].concat()).is_err());
}

#[test]
fn a_key_id_hashes_its_suite() {
    let composite = PublicKey::MlDsa65P384(Box::new([7; MLDSA65_P384_PUBLIC_KEY_LEN]));
    let mut input = vec![Suite::MlDsa65P384 as u8];
    input.extend_from_slice(&[7; MLDSA65_P384_PUBLIC_KEY_LEN]);
    let expected = blake3::derive_key(KEY_ID_CONTEXT, &input);
    assert_eq!(composite.key().as_bytes(), &expected);
    assert_ne!(
        composite.key().as_bytes(),
        &blake3::derive_key(KEY_ID_CONTEXT, &input[1..])
    );
}

#[test]
fn the_sizes_of_v3_delegations() {
    let issuer = ed25519(0);
    let audience = ed25519(1).public().key();
    let owner = Origin::Owner(ed25519(2).public().key());
    let size = |origin: Origin| {
        setup_unsigned(&issuer, audience, origin)
            .header()
            .signed_message()
            .len()
    };
    assert_eq!(size(Origin::Issuer) - DST.len(), 87);
    let inline = |origin| {
        setup_unsigned(&issuer, audience, origin)
            .sign(&issuer)
            .unwrap()
            .encode()
            .len()
    };
    assert_eq!(inline(Origin::Issuer), 152);
    assert_eq!(inline(owner.clone()), 185);
    let setup_detached_len = |origin| {
        let delegation = setup_unsigned(&issuer, audience, origin)
            .detach()
            .assume_verified();
        delegation.encode().len()
    };
    assert_eq!(setup_detached_len(Origin::Issuer), 88);
    assert_eq!(setup_detached_len(owner), 121);
    assert_eq!(
        Suite::MlDsa65P384.signature_len() + 1 + 87,
        3493,
        "a composite inline delegation"
    );
}

#[cfg(feature = "pq")]
mod vectors {
    use std::fmt::Write as _;

    use p384::elliptic_curve::ops::Neg as _;

    use super::*;

    const V3_VECTORS: &str = include_str!("../vectors/v3.txt");

    const UPDATE: &str = "RCAN_UPDATE_VECTORS";

    fn composite(seed: u8) -> SecretKey {
        SecretKey::MlDsa65P384(Box::new(pq::SigningKey::from_seed(&[seed; 32])))
    }

    fn keys() -> Vec<PublicKey> {
        (0..4)
            .flat_map(|seed| [ed25519(seed).public(), composite(seed).public()])
            .collect()
    }

    fn verdict(bytes: &[u8]) -> &'static str {
        let delegation = match Delegation::<OpaqueCapability>::decode_unverified(bytes) {
            Ok(delegation) => delegation,
            Err(DecodeError::WeakKey { .. }) => return "refused: weak key",
            Err(_) => return "refused: malformed",
        };
        if delegation.auth() == &Auth::Detached {
            return "ok: detached";
        }
        let issuer = *delegation.header().issuer();
        let Some(key) = keys().into_iter().find(|key| key.key() == issuer) else {
            return "refused: unknown key";
        };
        match delegation.verify(&key) {
            Ok(_) => "ok",
            Err(_) => "refused: signature",
        }
    }

    fn setup_signed(
        issuer: &SecretKey,
        audience: Key,
        origin: Origin,
        issued: Option<u64>,
    ) -> Vec<u8> {
        let unsigned = UnsignedDelegation::new(
            issuer.public().key(),
            audience,
            origin,
            &opaque(b"capability bytes"),
            Expires::At(4_102_444_800),
            issued,
        );
        unsigned.sign(issuer).unwrap().encode()
    }

    fn setup_detached(issuer: &SecretKey, audience: Key, origin: Origin) -> Vec<u8> {
        let unsigned = UnsignedDelegation::new(
            issuer.public().key(),
            audience,
            origin,
            &opaque(&[]),
            Expires::Never,
            None,
        );
        unsigned.detach().assume_verified().encode()
    }

    fn flip_bit(mut bytes: Vec<u8>, from_end: usize) -> Vec<u8> {
        let at = bytes.len() - from_end;
        bytes[at] ^= 1;
        bytes
    }

    fn swap_to_high_s(mut bytes: Vec<u8>) -> Vec<u8> {
        let at = bytes.len() - P384_SIGNATURE_LEN;
        let low = p384::ecdsa::Signature::from_slice(&bytes[at..]).unwrap();
        let (r, s) = low.split_scalars();
        let high = p384::ecdsa::Signature::from_scalars(r, s.neg()).unwrap();
        bytes[at..].copy_from_slice(&high.to_bytes());
        bytes
    }

    fn cases() -> Vec<(&'static str, Vec<u8>)> {
        let (e0, e1, e2) = (ed25519(0), ed25519(1), ed25519(2));
        let (c1, c2) = (composite(1), composite(2));
        let ed_inline = setup_signed(&e0, e1.public().key(), Origin::Issuer, None);
        let pq_inline = setup_signed(&c1, e2.public().key(), Origin::Issuer, None);
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let header_end = ed_inline.len() - 1 - ED25519_SIGNATURE_LEN;
        vec![
            ("ed25519, issued by the issuer", ed_inline.clone()),
            (
                "ed25519 with an owner and an issue time",
                setup_signed(
                    &e1,
                    e2.public().key(),
                    Origin::Owner(e0.public().key()),
                    Some(4_102_000_000),
                ),
            ),
            (
                "ed25519 auto delegation with a scope",
                setup_signed(
                    &e0,
                    e1.public().key(),
                    Origin::Auto {
                        scope: [9; SCOPE_LEN],
                    },
                    None,
                ),
            ),
            (
                "ed25519 detached",
                setup_detached(&e0, e1.public().key(), Origin::Issuer),
            ),
            ("composite issuer, ed25519 audience", pq_inline.clone()),
            (
                "composite detached with a composite owner",
                setup_detached(&c1, c2.public().key(), Origin::Owner(c2.public().key())),
            ),
            (
                "ed25519 issuer, composite audience",
                setup_signed(&e0, c1.public().key(), Origin::Issuer, None),
            ),
            (
                "unknown suite",
                [&[VERSION, 0x03][..], &ed_inline[2..]].concat(),
            ),
            ("version 0x02", [&[0x02][..], &ed_inline[1..]].concat()),
            (
                "audience of small order",
                [&ed_inline[..34], &[0x01][..], &identity, &ed_inline[67..]].concat(),
            ),
            (
                "ed25519 signature with a bit flipped",
                flip_bit(ed_inline.clone(), 1),
            ),
            (
                "composite ml-dsa half with a bit flipped",
                flip_bit(pq_inline.clone(), 200),
            ),
            (
                "composite ecdsa half with a bit flipped",
                flip_bit(pq_inline.clone(), 1),
            ),
            (
                "composite ecdsa half with a high s",
                swap_to_high_s(pq_inline),
            ),
            (
                "auth tag 2",
                [
                    &ed_inline[..header_end],
                    &[2][..],
                    &ed_inline[header_end + 1..],
                ]
                .concat(),
            ),
            (
                "a byte after the signature",
                [&ed_inline[..], &[0][..]].concat(),
            ),
            ("truncated", ed_inline[..ed_inline.len() - 1].to_vec()),
        ]
    }

    fn vectors() -> String {
        let mut out = String::from(
            "# rcan v3 vectors: delegation bytes and their verdict.\n\
             # Append-only. Regenerate: RCAN_UPDATE_VECTORS=1 cargo test --features pq v3_vectors\n\
             # keys: ed25519 seed n is 32 bytes n, composite seed n is pq::SigningKey::from_seed([n; 32])\n\
             # signed = BLAKE3 of the signed message, when the structure decodes\n",
        );
        for (name, bytes) in cases() {
            let signed = Delegation::<OpaqueCapability>::decode_unverified(&bytes).map(|d| {
                blake3::hash(&d.header().signed_message())
                    .to_hex()
                    .to_string()
            });
            writeln!(out, "\n# {name}").unwrap();
            writeln!(out, "delegation = {}", hex::encode(&bytes)).unwrap();
            writeln!(out, "signed = {}", signed.unwrap_or_default()).unwrap();
            writeln!(out, "verdict = {}", verdict(&bytes)).unwrap();
        }
        for seed in 0..2 {
            let key = composite(seed).public();
            let PublicKey::MlDsa65P384(bytes) = &key else {
                unreachable!("a composite key");
            };
            writeln!(
                out,
                "\n# composite key of seed {seed}: BLAKE3 of its bytes, and its key id"
            )
            .unwrap();
            writeln!(out, "key = {}", blake3::hash(bytes.as_slice()).to_hex()).unwrap();
            writeln!(out, "key id = {}", hex::encode(key.key().as_bytes())).unwrap();
        }
        out
    }

    #[test]
    fn v3_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vectors/v3.txt");
        if std::env::var_os(UPDATE).is_some() {
            std::fs::write(path, vectors()).unwrap();
            return;
        }
        assert_eq!(
            vectors(),
            V3_VECTORS,
            "the v3 bytes changed: v3.txt is append-only"
        );
    }

    #[test]
    fn the_composite_layout_equals_holms() {
        let seed = [1u8; 32];
        let mldsa_seed = blake3::derive_key("holm pq draft ml-dsa-65 seed v0", &seed);
        let mut stream = blake3::Hasher::new_derive_key("holm pq draft ecdsa p-384 seed v0");
        stream.update(&seed);
        let mut ecdsa_secret = [0u8; pq::ECDSA_SECRET_LEN];
        stream.finalize_xof().fill(&mut ecdsa_secret);
        let key = pq::SigningKey::from_parts(&mldsa_seed, &ecdsa_secret).unwrap();
        assert_eq!(
            blake3::hash(key.public_key()).to_hex().as_str(),
            "bbe835e6f5584a4345555f27607ade9f6b9c1a11eb259eadf44402614ed090de"
        );
    }

    #[test]
    fn a_composite_signature_verifies_only_its_message() {
        let key = pq::SigningKey::from_seed(&[5; 32]);
        let signature = key.sign(b"m").unwrap();
        assert!(pq::verify(key.public_key(), b"m", &signature));
        assert!(!pq::verify(key.public_key(), b"n", &signature));
        let other = pq::SigningKey::from_seed(&[6; 32]);
        assert!(!pq::verify(other.public_key(), b"m", &signature));
    }
}
