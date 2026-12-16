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
    .unwrap()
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
    let encoded = detached.encode();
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
    assert_matches!(err, SignError::WrongKey { .. });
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
        setup_unsigned(&issuer, audience, origin)
            .detach()
            .encode()
            .len()
    };
    assert_eq!(setup_detached_len(Origin::Issuer), 88);
    assert_eq!(setup_detached_len(owner), 121);
    assert_eq!(
        Suite::MlDsa65P384.signature_len() + 1 + 87,
        3493,
        "a composite inline delegation"
    );
}

#[test]
fn an_unsigned_delegation_refuses_what_a_decoder_refuses() {
    let issuer = ed25519(0);
    let audience = ed25519(1).public().key();
    let mut identity = [0u8; KEY_LEN];
    identity[0] = 1;
    let weak = Key {
        suite: Suite::Ed25519,
        bytes: identity,
    };
    let new = |audience, origin, expires, issued_at| {
        UnsignedDelegation::new(
            issuer.public().key(),
            audience,
            origin,
            &opaque(&[]),
            expires,
            issued_at,
        )
    };
    let err = new(weak, Origin::Issuer, Expires::Never, None).unwrap_err();
    assert_matches!(err, DecodeError::WeakKey { .. });
    let err = new(audience, Origin::Owner(weak), Expires::Never, None).unwrap_err();
    assert_matches!(err, DecodeError::WeakKey { .. });
    let owner_is_issuer = Origin::Owner(issuer.public().key());
    let err = new(audience, owner_is_issuer, Expires::Never, None).unwrap_err();
    assert_matches!(err, DecodeError::Malformed { .. });
    let err = new(audience, Origin::Issuer, Expires::At(10), Some(11)).unwrap_err();
    assert_matches!(err, DecodeError::Malformed { .. });
    assert!(new(audience, Origin::Issuer, Expires::At(10), Some(10)).is_ok());
}

#[test]
fn a_detached_delegation_encodes_without_assuming_it_verified() {
    let detached = setup_unsigned(&ed25519(0), ed25519(1).public().key(), Origin::Issuer).detach();
    let decoded = Delegation::<OpaqueCapability>::decode_unverified(&detached.encode()).unwrap();
    assert_eq!(decoded, detached);
}

#[test]
fn a_public_key_and_a_delegation_survive_serde() {
    let key = ed25519(3).public();
    let encoded = postcard::to_stdvec(&key).unwrap();
    assert_eq!(postcard::from_bytes::<PublicKey>(&encoded).unwrap(), key);
    let detached = setup_unsigned(&ed25519(0), key.key(), Origin::Issuer).detach();
    let encoded = postcard::to_stdvec(&detached).unwrap();
    let decoded: UnverifiedDelegation = postcard::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, detached);
}

#[test]
fn any_delegation_refuses_empty_input() {
    assert!(AnyDelegation::<OpaqueCapability>::decode_unverified(&[]).is_err());
}

proptest::proptest! {
    #[test]
    fn every_cut_of_a_delegation_is_refused(
        seed in 0u8..4,
        capability in proptest::collection::vec(proptest::num::u8::ANY, 0..40),
        expires in proptest::option::of(proptest::num::u64::ANY),
        issued_at in proptest::option::of(proptest::num::u64::ANY),
        is_detached in proptest::bool::ANY,
    ) {
        let issuer = ed25519(seed);
        let expires = expires.map_or(Expires::Never, Expires::At);
        let issued_at = issued_at.filter(|at| Expires::At(*at) <= expires);
        let unsigned = UnsignedDelegation::new(
            issuer.public().key(),
            ed25519(seed + 1).public().key(),
            Origin::Issuer,
            &opaque(&capability),
            expires,
            issued_at,
        )
        .unwrap();
        let encoded = if is_detached {
            unsigned.detach().encode()
        } else {
            unsigned.sign(&issuer).unwrap().encode()
        };
        let decoded = Delegation::<OpaqueCapability>::decode_unverified(&encoded).unwrap();
        proptest::prop_assert_eq!(decoded.encode(), encoded.clone());
        for cut in 0..encoded.len() {
            let cut = encoded.get(..cut).unwrap();
            proptest::prop_assert!(Delegation::<OpaqueCapability>::decode_unverified(cut).is_err());
        }
    }
}

#[cfg(feature = "pq")]
mod vectors {
    use std::fmt::Write as _;

    use p384::elliptic_curve::ops::Neg as _;

    use super::*;

    const V3_VECTORS: &str = include_str!("../vectors/v3.txt");

    const UPDATE: &str = "RCAN_UPDATE_VECTORS";

    /// The context of rcan-util's `DelegationId`, which checks the ids against this file.
    const DELEGATION_ID_CONTEXT: &str = "rcan delegation id v1";

    const RFC_10073_VECTOR: &str = include_str!("../vectors/rfc10073.txt");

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
        )
        .unwrap();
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
        )
        .unwrap();
        unsigned.detach().encode()
    }

    fn setup_raw_owner(issuer: &SecretKey, audience: Key) -> Vec<u8> {
        let owner = Origin::Owner(audience);
        let mut header = setup_unsigned(issuer, audience, owner).0;
        header.origin = Origin::Owner(issuer.public().key());
        let message = header.signed_message();
        Delegation {
            auth: Auth::Inline(issuer.sign(&message).unwrap()),
            header,
        }
        .encode()
    }

    fn setup_issued_late(issuer: &SecretKey, audience: Key) -> Vec<u8> {
        let mut header = setup_unsigned(issuer, audience, Origin::Issuer).0;
        header.expires = Expires::At(10);
        header.issued_at = Some(11);
        let message = header.signed_message();
        Delegation {
            auth: Auth::Inline(issuer.sign(&message).unwrap()),
            header,
        }
        .encode()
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
            (
                "an owner that is the issuer",
                setup_raw_owner(&e0, e1.public().key()),
            ),
            (
                "issued after the expiry",
                setup_issued_late(&e0, e1.public().key()),
            ),
        ]
    }

    fn vectors() -> String {
        let mut out = String::from(
            "# rcan v3 vectors: delegation bytes and their verdict.\n\
             # The test writes this file anew and compares it whole: a changed line means v3 bytes or checks changed.\n\
             # Regenerate: RCAN_UPDATE_VECTORS=1 cargo test --features pq v3_vectors\n\
             # keys: ed25519 seed n is 32 bytes n, composite seed n is pq::SigningKey::from_seed([n; 32])\n\
             # id = derive_key(\"rcan delegation id v1\", signed message), rcan-util's DelegationId, when the structure decodes\n",
        );
        for (name, bytes) in cases() {
            let id = Delegation::<OpaqueCapability>::decode_unverified(&bytes).map(|d| {
                hex::encode(blake3::derive_key(
                    DELEGATION_ID_CONTEXT,
                    &d.header().signed_message(),
                ))
            });
            writeln!(out, "\n# {name}").unwrap();
            writeln!(out, "delegation = {}", hex::encode(&bytes)).unwrap();
            writeln!(out, "id = {}", id.unwrap_or_default()).unwrap();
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
        assert_eq!(vectors(), V3_VECTORS, "the v3 bytes or checks changed");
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

    fn field(name: &str) -> Vec<u8> {
        let prefix = format!("{name} = ");
        let line = RFC_10073_VECTOR
            .lines()
            .find_map(|line| line.strip_prefix(prefix.as_str()))
            .unwrap();
        hex::decode(line).unwrap()
    }

    fn take_der_integer(der: &mut &[u8]) -> [u8; pq::ECDSA_SECRET_LEN] {
        let [0x02, len, rest @ ..] = der else {
            panic!("not a DER integer");
        };
        let (integer, rest) = rest.split_at(usize::from(*len));
        *der = rest;
        let integer = integer.strip_prefix(&[0]).unwrap_or(integer);
        let mut padded = [0u8; pq::ECDSA_SECRET_LEN];
        padded[pq::ECDSA_SECRET_LEN - integer.len()..].copy_from_slice(integer);
        padded
    }

    fn fixed_low_s(der: &[u8]) -> [u8; P384_SIGNATURE_LEN] {
        let [0x30, len, rest @ ..] = der else {
            panic!("not a DER sequence");
        };
        assert_eq!(usize::from(*len), rest.len());
        let mut rest = rest;
        let r = take_der_integer(&mut rest);
        let s = take_der_integer(&mut rest);
        let signature = p384::ecdsa::Signature::from_scalars(r, s).unwrap();
        let signature = signature.normalize_s();
        signature.to_bytes().into()
    }

    #[test]
    fn the_rfc_10073_vector_verifies_after_a_fixed_low_s_conversion() {
        let mldsa_seed = field("mldsa_seed").try_into().unwrap();
        let ecdsa_secret = field("ecdsa_secret").try_into().unwrap();
        let key = pq::SigningKey::from_parts(&mldsa_seed, &ecdsa_secret).unwrap();
        assert_eq!(key.public_key().as_slice(), field("public_key"));
        let signature = field("signature");
        let (mldsa, der) = signature.split_at(MLDSA65_SIGNATURE_LEN);
        let fixed: Box<[u8; MLDSA65_P384_SIGNATURE_LEN]> =
            [mldsa, &fixed_low_s(der)].concat().try_into().unwrap();
        let message = field("m");
        assert!(pq::verify(key.public_key(), &message, &fixed));
        assert!(!pq::verify(key.public_key(), b"another message", &fixed));
    }
}
