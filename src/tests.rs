use assert_matches::assert_matches;
use ed25519_dalek::{Signer, SigningKey, SIGNATURE_LENGTH};
use n0_future::time::{Duration, SystemTime};
use serde::{Deserialize, Serialize};

use crate::{
    take_varint, write_varint, Authorizer, Capability, CapabilityEncoding, CapabilityOrigin,
    DecodeError, Delegation, Expires, InvocationError, OpaqueCapability, UnsignedDelegation,
    BASE32_LOWER_NOPAD, DST,
};

/// An example capability type for testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Rpc {
    Read,
    ReadWrite,
    All,
}

/// A simple capability model for testing: All > ReadWrite > Read.
impl Capability for Rpc {
    fn permits(&self, other: &Self) -> bool {
        match (self, other) {
            (Rpc::All, _) => true,
            (Rpc::ReadWrite, Rpc::Read | Rpc::ReadWrite) => true,
            (Rpc::ReadWrite, _) => false,
            (Rpc::Read, Rpc::Read) => true,
            (Rpc::Read, _) => false,
        }
    }
}

/// Returns a signing key derived from the given seed byte.
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn delegation() -> Delegation<Rpc> {
    Delegation::issue(
        &key(0),
        key(1).verifying_key(),
        &Rpc::ReadWrite,
        Expires::At(4_102_444_800),
    )
}

fn hexdump(s: &str) -> Vec<u8> {
    let hex: String = s
        .lines()
        .map(|line| line.split("//").next().unwrap())
        .flat_map(|hex| hex.chars())
        .filter(|c| !c.is_whitespace())
        .collect();
    hex::decode(hex).unwrap()
}

const V2_POSTCARD: &str = "
    02                                                               // version: v2
    3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29 // issuer: key(0)
    8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c // audience: key(1)
    00                                                               // capability origin: issuer
    01 80ae99a40f                                                    // valid until: at 4102444800
    01 01                                                            // capability: 1 byte, Rpc::ReadWrite
    83461886f14cdfa8b2d60eaab3ce00098761aa2bbf8dd028820fd54211bf2cca // signature
    ccfc635242760b1c1d0d1d1c98943556f725c1e2c7edcd94365660e5af929f06
";

const V2_NEVER: &str = "
    02                                                               // version: v2
    3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29 // issuer: key(0)
    8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c // audience: key(1)
    00                                                               // capability origin: issuer
    00                                                               // valid until: never
    01 02                                                            // capability: 1 byte, Rpc::All
    272b3ed3ea9b4d0837c3a3fb4e7a1e234411f5febdaa32b35c499f168bc4199a // signature (v2 DST)
    7e2d4944846a0689ad5c6f89f9cff7283836f78633dd95e896aaa73fd28a490e
";

const V2_AUTO: &str = "
    02                                                               // version: v2
    3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29 // issuer: key(0)
    8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c // audience: key(1)
    02                                                               // capability origin: auto
    00                                                               // valid until: never
    01 00                                                            // capability: 1 byte, Rpc::Read
    f7b43fb45dd122f8649db99ecd3ad0fefeb28dddb5ce1d98ae1ddc7f3312fee8 // signature
    ab0053a4743e76e5150d76672f6c69746a82444ff799983f6419c66e7144ca0b
";

const V2_STRING: &str = "ai5wuj54z23killcuounaktpbvzwkmqvo4o6eq5ghlaerimllhnctcui4poxicprsx6vfwznhs5f24wkm4e36hmucin7g5eiag2a6324aaaybluzuqhqcamdiymin4km36ulfvqovkz44aajq5q2uk57rxicraqp2vbbdpzmzlgpyy2sij3awha5buorzgeugvlpojob4ld63tmugzlgbznpskpqm";

#[test]
fn wire_snapshots() {
    let v2 = delegation();
    let bytes = v2.encode();
    assert_eq!(bytes[0], 2);
    assert_eq!(hex::encode(&bytes), hex::encode(hexdump(V2_POSTCARD)));
    assert_eq!(
        Delegation::<Rpc>::decode(&hexdump(V2_POSTCARD)).unwrap(),
        v2
    );

    assert_eq!(v2.issuer(), &key(0).verifying_key());
    assert_eq!(v2.audience(), &key(1).verifying_key());
    assert_eq!(v2.expires(), &Expires::At(4_102_444_800));
    assert_eq!(v2.capability_owner(), Some(&key(0).verifying_key()));
    assert_eq!(v2.capability(), Rpc::ReadWrite);

    let never = Delegation::issue(&key(0), key(1).verifying_key(), &Rpc::All, Expires::Never);
    assert_eq!(hex::encode(never.encode()), hex::encode(hexdump(V2_NEVER)));
    assert_eq!(
        Delegation::<Rpc>::decode(&hexdump(V2_NEVER)).unwrap(),
        never
    );

    let auto =
        Delegation::auto_delegate(&key(0), key(1).verifying_key(), &Rpc::Read, Expires::Never);
    assert_eq!(hex::encode(auto.encode()), hex::encode(hexdump(V2_AUTO)));
    assert_eq!(Delegation::<Rpc>::decode(&hexdump(V2_AUTO)).unwrap(), auto);
    assert_eq!(auto.capability_owner(), None);

    let opaque = Delegation::decode(&bytes).unwrap();
    assert_eq!(opaque, v2.into_opaque());
}

#[test]
fn string_snapshots() {
    let v2 = delegation();
    assert_eq!(v2.encode_string(), V2_STRING);
    assert_eq!(Delegation::<Rpc>::decode_string(V2_STRING).unwrap(), v2);

    let opaque = Delegation::decode_string(V2_STRING).unwrap();
    assert_eq!(opaque, v2.into_opaque());

    let mut bytes = BASE32_LOWER_NOPAD.decode(V2_STRING.as_bytes()).unwrap();
    let n = bytes.len();
    bytes[n - 1] ^= 1;
    let tampered = BASE32_LOWER_NOPAD.encode(&bytes);
    let err = Delegation::<Rpc>::decode_string(&tampered).unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });
}

#[test]
fn serde_delegates_to_encode() {
    let v2 = delegation();
    let encoded = hexdump(V2_POSTCARD);

    let wire = postcard::to_stdvec(&v2).unwrap();
    let postcard_expected = [vec![0x8a, 0x01], encoded.clone()].concat();
    assert_eq!(wire, postcard_expected);
    assert_eq!(postcard::from_bytes::<Delegation<Rpc>>(&wire).unwrap(), v2);
    // The opaque form round-trips through the same wire encoding.
    let opaque: Delegation = v2.clone().into_opaque();
    assert_eq!(opaque.encode(), v2.encode());
    assert_eq!(Delegation::decode(&v2.encode()).unwrap(), opaque);

    let quoted = serde_json::to_string(&v2.encode_string()).unwrap();
    assert_eq!(serde_json::to_string(&v2).unwrap(), quoted);
    assert_eq!(
        serde_json::from_str::<Delegation<Rpc>>(&quoted).unwrap(),
        v2
    );
    assert_eq!(ron::to_string(&v2).unwrap(), quoted);
    assert_eq!(ron::from_str::<Delegation<Rpc>>(&quoted).unwrap(), v2);
}

#[test]
fn minicbor_serde_roundtrip() {
    let delegation = delegation();
    let encoded = minicbor_serde::to_vec(&delegation).unwrap();
    let decoded = minicbor_serde::from_slice::<Delegation<Rpc>>(&encoded).unwrap();
    assert_eq!(decoded, delegation);
}

#[test]
fn v2_decode_rejects_tampering() {
    let good =
        Delegation::issue(&key(0), key(1).verifying_key(), &Rpc::Read, Expires::Never).encode();

    let mut forged = good.clone();
    let n = forged.len();
    forged[n - SIGNATURE_LENGTH..].fill(0);
    let err = Delegation::<Rpc>::decode(&forged).unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });

    let mut widened = good.clone();
    let capability_offset = 1 + 32 + 32 + 1 + 1 + 1;
    assert_eq!(widened[capability_offset - 1], 1);
    assert_eq!(widened[capability_offset], 0);
    widened[capability_offset] = 2;
    let err = Delegation::<Rpc>::decode(&widened).unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });

    // Rewriting the origin to auto would extend the grant to every owner.
    let mut unbound = good.clone();
    let origin_offset = 1 + 32 + 32;
    assert_eq!(unbound[origin_offset], 0);
    unbound[origin_offset] = 2;
    let err = Delegation::<Rpc>::decode(&unbound).unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });

    let mut padded = good.clone();
    let signature_start = padded.len() - SIGNATURE_LENGTH;
    padded.insert(signature_start, 0);
    let err = Delegation::<Rpc>::decode(&padded).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("canonical"));

    let mut versioned = good.clone();
    versioned[0] = 3;
    let err = Delegation::<Rpc>::decode(&versioned).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("version"));

    let err = Delegation::<Rpc>::decode(&[]).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("empty"));
}

#[test]
fn decode_unverified_then_verify() {
    let good = delegation();
    let bytes = good.encode();

    let unverified = Delegation::<Rpc>::decode_unverified(&bytes).unwrap();
    assert_eq!(unverified.signature(), good.signature());
    assert_eq!(unverified.issuer(), good.issuer());
    assert_eq!(unverified.audience(), good.audience());
    assert_eq!(unverified.capability_origin(), good.capability_origin());
    assert_eq!(unverified.capability_owner(), good.capability_owner());
    assert_eq!(unverified.expires(), good.expires());
    assert_eq!(unverified.capability_bytes(), good.capability_bytes());
    assert_eq!(unverified.capability(), good.capability());
    assert_eq!(unverified.verify().unwrap(), good);

    // A bad signature passes the decode, and fails the explicit check.
    let mut forged = bytes.clone();
    let n = forged.len();
    forged[n - SIGNATURE_LENGTH..].fill(0);
    let unverified = Delegation::<Rpc>::decode_unverified(&forged).unwrap();
    assert_eq!(unverified.issuer(), good.issuer());
    let err = unverified.verify().unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });

    // So does a changed payload: the signature covers every payload byte.
    let mut widened = bytes.clone();
    let capability_offset = 1 + 32 + 32 + 1 + 6 + 1;
    assert_eq!(widened[capability_offset], 1);
    widened[capability_offset] = 2;
    let unverified = Delegation::<Rpc>::decode_unverified(&widened).unwrap();
    assert_eq!(unverified.capability(), Rpc::All);
    let err = unverified.verify().unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });
}

#[test]
fn signed_message_is_dst_and_payload() {
    for wire in [V2_POSTCARD, V2_NEVER, V2_AUTO] {
        let bytes = hexdump(wire);
        let payload = &bytes[1..bytes.len() - SIGNATURE_LENGTH];
        let expected = [DST, payload].concat();
        let unverified = Delegation::<Rpc>::decode_unverified(&bytes).unwrap();
        assert_eq!(unverified.signed_message(), expected);
        let delegation = unverified.verify().unwrap();
        assert_eq!(delegation.signed_message(), expected);
        // The issuer's signature is over exactly this message.
        delegation
            .issuer()
            .verify_strict(&expected, delegation.signature())
            .unwrap();
    }
}

#[test]
fn decode_unverified_checks_structure() {
    let good = delegation().encode();

    let mut padded = good.clone();
    let signature_start = padded.len() - SIGNATURE_LENGTH;
    padded.insert(signature_start, 0);
    let err = Delegation::<Rpc>::decode_unverified(&padded).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("canonical"));

    let mut overlong = good.clone();
    let origin_offset = 1 + 32 + 32;
    overlong[origin_offset] = 0x80;
    overlong.insert(origin_offset + 1, 0x00);
    let err = Delegation::<Rpc>::decode_unverified(&overlong).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("non-canonical"));

    let mut versioned = good.clone();
    versioned[0] = 3;
    let err = Delegation::<Rpc>::decode_unverified(&versioned).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("version"));

    let err = Delegation::<Rpc>::decode_unverified(&[0x01; 8]).unwrap_err();
    assert_matches!(err, DecodeError::UnsupportedV1 { .. });

    #[derive(Debug, Serialize, Deserialize)]
    struct OtherCapability {
        topic: String,
    }
    let err = Delegation::<OtherCapability>::decode_unverified(&good).unwrap_err();
    assert_matches!(err, DecodeError::WrongCapability { .. });
}

#[test]
fn rejects_non_canonical_varint() {
    // The capability-origin field is at hex offset 130; replace its single-byte
    // `00` (origin: issuer) with an overlong `80 00` (zero, continued). This is
    // a valid postcard u64 but not canonical, so decode must reject it.
    let good = delegation().encode();
    let mut overlong = good.clone();
    let origin_offset = 1 + 32 + 32;
    overlong[origin_offset] = 0x80;
    overlong.insert(origin_offset + 1, 0x00);
    let err = Delegation::<Rpc>::decode(&overlong).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("non-canonical"));
}

// The delegation wire format encodes numeric fields as canonical postcard
// varints. Structural truncation or padding is rejected as
// `DecodeError::Malformed`, covered by `v2_decode_rejects_tampering`.

#[test]
fn rejects_v1() {
    for lead in [0x01u8, 0x20u8] {
        let bytes = [lead; 8];
        let err = Delegation::<Rpc>::decode(&bytes).unwrap_err();
        assert_matches!(err, DecodeError::UnsupportedV1 { .. });
        let err = Delegation::<OpaqueCapability>::decode(&bytes).unwrap_err();
        assert_matches!(err, DecodeError::UnsupportedV1 { .. });
    }
}

#[test]
fn opaque_roundtrip() {
    let typed = delegation();
    assert_eq!(typed.capability(), Rpc::ReadWrite);

    let untyped: Delegation = typed.clone().into_opaque();
    let again = untyped.clone().try_with_capability_type::<Rpc>().unwrap();
    assert_eq!(again, typed);

    let decoded: Delegation = Delegation::decode(&typed.encode()).unwrap();
    let again = decoded.try_with_capability_type::<Rpc>().unwrap();
    assert_eq!(again, typed);
}

#[test]
fn rejects_wrong_capability_type() {
    #[derive(Debug, Serialize, Deserialize)]
    struct OtherCapability {
        topic: String,
        write: bool,
    }

    let typed = delegation();
    let untyped: Delegation = typed.clone().into_opaque();
    let err = typed
        .clone()
        .try_with_capability_type::<OtherCapability>()
        .unwrap_err();
    assert_matches!(err, DecodeError::WrongCapability { .. });
    let err = untyped
        .try_with_capability_type::<OtherCapability>()
        .unwrap_err();
    assert_matches!(err, DecodeError::WrongCapability { .. });
    let err = Delegation::<OtherCapability>::decode(&typed.encode()).unwrap_err();
    assert_matches!(err, DecodeError::WrongCapability { .. });

    let wire = postcard::to_stdvec(&typed).unwrap();
    assert!(postcard::from_bytes::<Delegation<OtherCapability>>(&wire).is_err());
}

#[test]
fn hashmap_capability_roundtrips() {
    let issuer = key(0);
    let audience = key(1).verifying_key();
    let capability: std::collections::HashMap<u64, u64> =
        (0..64).map(|value| (value, value * 2)).collect();

    let delegation = Delegation::issue(&issuer, audience, &capability, Expires::Never);
    let encoded = delegation.encode();
    let decoded = Delegation::<std::collections::HashMap<u64, u64>>::decode(&encoded).unwrap();

    assert_eq!(decoded.capability(), capability);
}

#[test]
fn two_link_chain_invocation() {
    let service = key(0);
    let alice = key(1);
    let bob = key(2);

    let root = Delegation::issue(
        &service,
        alice.verifying_key(),
        &Rpc::All,
        Expires::At(4_102_444_800),
    );

    let link = Delegation::delegate(
        &alice,
        bob.verifying_key(),
        service.verifying_key(),
        &Rpc::Read,
        Expires::Never,
    );

    let authorizer = Authorizer::new(service.verifying_key());
    let chain = [&root, &link];
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    authorizer
        .check_invocation_from_at(now, bob.verifying_key(), Rpc::Read, &chain)
        .unwrap();
    let err = authorizer
        .check_invocation_from_at(now, bob.verifying_key(), Rpc::ReadWrite, &chain)
        .unwrap_err();
    assert_matches!(err, InvocationError::NotPermitted { .. });
    let err = authorizer
        .check_invocation_from_at(now, key(3).verifying_key(), Rpc::Read, &chain)
        .unwrap_err();
    assert_matches!(&err, InvocationError::InvokerMismatch { invoker, chain_end, .. }
        if invoker == &key(3).verifying_key() && chain_end == &bob.verifying_key());
    let late = SystemTime::UNIX_EPOCH + Duration::from_secs(4_102_444_801);
    let err = authorizer
        .check_invocation_from_at(late, bob.verifying_key(), Rpc::Read, &chain)
        .unwrap_err();
    assert_matches!(
        err,
        InvocationError::Expired {
            expiry: Expires::At(4_102_444_800),
            ..
        }
    );

    let opaque_root = root.into_opaque();
    let opaque_link = link.into_opaque();
    // Opaque delegations are checked by parsing them into typed delegations first.
    let parsed_chain = [
        opaque_root.try_with_capability_type::<Rpc>().unwrap(),
        opaque_link.try_with_capability_type::<Rpc>().unwrap(),
    ];
    let refs = [&parsed_chain[0], &parsed_chain[1]];
    authorizer
        .check_invocation_from_at(now, bob.verifying_key(), Rpc::Read, &refs)
        .unwrap();
    let err = authorizer
        .check_invocation_from_at(now, bob.verifying_key(), Rpc::ReadWrite, &refs)
        .unwrap_err();
    assert_matches!(err, InvocationError::NotPermitted { .. });
}

#[test]
fn chain_must_start_at_the_authorizer() {
    let service = key(0);
    let alice = key(1);
    let bob = key(2);

    let alice_grant = Delegation::issue(&alice, bob.verifying_key(), &Rpc::All, Expires::Never);
    let authorizer = Authorizer::new(service.verifying_key());
    let err = authorizer
        .check_invocation_from(bob.verifying_key(), Rpc::Read, &[&alice_grant])
        .unwrap_err();
    assert_matches!(&err, InvocationError::ChainBroken { expected, found, .. }
        if expected == &service.verifying_key() && found == &alice.verifying_key());
}

#[test]
fn subject_must_be_the_authorizer() {
    let service = key(0);
    let other = key(1);
    let alice = key(2);

    let foreign_grant = Delegation::delegate(
        &service,
        alice.verifying_key(),
        other.verifying_key(),
        &Rpc::All,
        Expires::Never,
    );
    let authorizer = Authorizer::new(service.verifying_key());
    let err = authorizer
        .check_invocation_from(alice.verifying_key(), Rpc::Read, &[&foreign_grant])
        .unwrap_err();
    assert_matches!(&err, InvocationError::CapabilityOwnerMismatch { authorizer, .. }
        if authorizer == &service.verifying_key());
}

#[test]
fn owner_needs_no_chain() {
    let service = key(0);
    let authorizer = Authorizer::new(service.verifying_key());
    authorizer
        .check_invocation_from::<Rpc>(service.verifying_key(), Rpc::All, &[])
        .unwrap();
    let err = authorizer
        .check_invocation_from::<Rpc>(key(1).verifying_key(), Rpc::Read, &[])
        .unwrap_err();
    assert_matches!(&err, InvocationError::InvokerMismatch { invoker, chain_end, .. }
        if invoker == &key(1).verifying_key() && chain_end == &service.verifying_key());
}

#[test]
fn auto_delegation_applies_to_any_owner() {
    let service = key(0);
    let alice = key(1);
    let bob = key(2);
    let other_service = key(3);

    // One auto-delegation passes on Alice's grants from every owner.
    let auto = Delegation::auto_delegate(&alice, bob.verifying_key(), &Rpc::Read, Expires::Never);
    for owner in [&service, &other_service] {
        let grant = Delegation::issue(owner, alice.verifying_key(), &Rpc::All, Expires::Never);
        let authorizer = Authorizer::new(owner.verifying_key());
        authorizer
            .check_invocation_from(bob.verifying_key(), Rpc::Read, &[&grant, &auto])
            .unwrap();
        // Only the owner constraint is dropped; the capability still attenuates.
        let err = authorizer
            .check_invocation_from(bob.verifying_key(), Rpc::ReadWrite, &[&grant, &auto])
            .unwrap_err();
        assert_matches!(err, InvocationError::NotPermitted { .. });
    }

    // The other links in the chain are still checked for their owner.
    let foreign = Delegation::delegate(
        &service,
        alice.verifying_key(),
        other_service.verifying_key(),
        &Rpc::All,
        Expires::Never,
    );
    let err = Authorizer::new(service.verifying_key())
        .check_invocation_from(bob.verifying_key(), Rpc::Read, &[&foreign, &auto])
        .unwrap_err();
    assert_matches!(&err, InvocationError::CapabilityOwnerMismatch { authorizer, .. }
        if authorizer == &service.verifying_key());
}

#[test]
fn auto_delegation_at_chain_start() {
    let service = key(0);
    let alice = key(1);
    let bob = key(2);
    let authorizer = Authorizer::new(service.verifying_key());

    // The chain starts at the principal, which makes it the owner.
    let root =
        Delegation::auto_delegate(&service, alice.verifying_key(), &Rpc::All, Expires::Never);
    authorizer
        .check_invocation_from(alice.verifying_key(), Rpc::Read, &[&root])
        .unwrap();

    // Setting no owner does not let anyone else start a chain.
    let alice_root =
        Delegation::auto_delegate(&alice, bob.verifying_key(), &Rpc::All, Expires::Never);
    let err = authorizer
        .check_invocation_from(bob.verifying_key(), Rpc::Read, &[&alice_root])
        .unwrap_err();
    assert_matches!(&err, InvocationError::ChainBroken { expected, found, .. }
        if expected == &service.verifying_key() && found == &alice.verifying_key());
}

#[test]
fn decode_prefix_returns_the_bytes_after_the_delegation() {
    let good = delegation();
    for tail in [&b""[..], b"\x00", b"a body of some length"] {
        let bytes = [good.encode().as_slice(), tail].concat();
        let (unverified, rest) = Delegation::<Rpc>::decode_prefix(&bytes).unwrap();
        assert_eq!(rest, tail);
        assert_eq!(unverified.verify().unwrap(), good);
    }
    let bytes = good.encode();
    let err = Delegation::<Rpc>::decode_prefix(&bytes[..bytes.len() - 1]).unwrap_err();
    assert_matches!(&err, DecodeError::Malformed { reason, .. } if reason.contains("truncated"));
}

#[test]
fn an_unsigned_delegation_signed_outside_equals_the_issued_one() {
    let good = delegation();
    let unsigned = UnsignedDelegation::new(
        key(0).verifying_key(),
        key(1).verifying_key(),
        CapabilityOrigin::Issuer,
        &Rpc::ReadWrite,
        Expires::At(4_102_444_800),
    )
    .unwrap();
    assert_eq!(unsigned.signed_message(), good.signed_message());
    let signature = key(0).sign(&unsigned.signed_message());
    assert_eq!(unsigned.with_signature(signature).unwrap(), good);
}

#[test]
fn with_signature_refuses_a_wrong_signature() {
    let unsigned = UnsignedDelegation::new(
        key(0).verifying_key(),
        key(1).verifying_key(),
        CapabilityOrigin::Issuer,
        &Rpc::Read,
        Expires::Never,
    )
    .unwrap();
    let by_audience = key(1).sign(&unsigned.signed_message());
    let err = unsigned.clone().with_signature(by_audience).unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });
    let of_other_message = key(0).sign(b"something else");
    let err = unsigned.with_signature(of_other_message).unwrap_err();
    assert_matches!(err, DecodeError::InvalidSignature { .. });
}

#[test]
fn an_unsigned_delegation_refuses_a_weak_audience() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let weak = ed25519_dalek::VerifyingKey::from_bytes(&identity).unwrap();
    let err = UnsignedDelegation::new(
        key(0).verifying_key(),
        weak,
        CapabilityOrigin::Issuer,
        &Rpc::Read,
        Expires::Never,
    )
    .unwrap_err();
    assert_matches!(err, DecodeError::WeakKey { .. });
}

#[test]
fn valid_for_saturates_past_the_clock() {
    assert_eq!(Expires::valid_for(Duration::MAX), Expires::Never);
}

#[test]
fn varints_round_trip_at_every_width() {
    for value in [0, 0x7f, 0x80, 0x3fff, 0x4000, u64::from(u32::MAX), u64::MAX] {
        let mut encoded = Vec::new();
        write_varint(value, &mut encoded);
        assert_eq!(encoded, postcard::to_allocvec(&value).unwrap());
        let mut buf = encoded.as_slice();
        assert_eq!(take_varint(&mut buf).unwrap(), value);
        assert!(buf.is_empty());
    }
    let mut padded: &[u8] = &[0x80, 0x00];
    assert!(take_varint(&mut padded).is_err());
    assert_eq!(padded, &[0x80, 0x00]);
}

const V2_VECTORS: &str = include_str!("vectors/v2.txt");

struct Vector {
    name: &'static str,
    bytes: Vec<u8>,
    id: &'static str,
    verdict: &'static str,
}

fn v2_vectors() -> Vec<Vector> {
    let mut vectors = Vec::new();
    let mut name = "";
    let mut lines = V2_VECTORS.lines();
    while let Some(line) = lines.next() {
        if let Some(comment) = line.strip_prefix("# ") {
            name = comment;
            continue;
        }
        let Some(bytes) = line.strip_prefix("delegation = ") else {
            continue;
        };
        let id = lines.next().unwrap().strip_prefix("id = ").unwrap();
        let verdict = lines.next().unwrap().strip_prefix("verdict = ").unwrap();
        vectors.push(Vector {
            name,
            bytes: hex::decode(bytes).unwrap(),
            id,
            verdict,
        });
    }
    vectors
}

fn verdict(bytes: &[u8]) -> &'static str {
    match Delegation::<OpaqueCapability>::decode(bytes) {
        Ok(_) => "ok",
        Err(DecodeError::Malformed { .. }) => "refused: malformed",
        Err(DecodeError::UnsupportedV1 { .. }) => "refused: v1",
        Err(DecodeError::WeakKey { .. }) => "refused: weak key",
        Err(DecodeError::InvalidSignature { .. }) => "refused: signature",
        Err(err) => panic!("not a decode verdict: {err}"),
    }
}

#[test]
fn v2_vectors_decode_to_their_verdicts() {
    let vectors = v2_vectors();
    assert_eq!(vectors.len(), 23);
    for vector in vectors {
        assert_eq!(verdict(&vector.bytes), vector.verdict, "{}", vector.name);
        let Ok(delegation) = Delegation::<OpaqueCapability>::decode(&vector.bytes) else {
            continue;
        };
        assert_eq!(delegation.encode(), vector.bytes, "{}", vector.name);
        let id = blake3::hash(&delegation.signed_message());
        assert_eq!(id.to_hex().as_str(), vector.id, "{}", vector.name);
    }
}

#[test]
fn v2_encoding_writes_the_vectors() {
    let opaque = |bytes: &[u8]| OpaqueCapability::decode(bytes).unwrap();
    let written = [
        Delegation::issue(
            &key(0),
            key(1).verifying_key(),
            &opaque(&[1]),
            Expires::At(4_102_444_800),
        ),
        Delegation::issue(
            &key(0),
            key(1).verifying_key(),
            &opaque(&[2]),
            Expires::Never,
        ),
        Delegation::auto_delegate(
            &key(0),
            key(1).verifying_key(),
            &opaque(&[0]),
            Expires::Never,
        ),
        Delegation::delegate(
            &key(3),
            key(4).verifying_key(),
            key(2).verifying_key(),
            &opaque(b"portal/ws/w/"),
            Expires::At(1_900_000_000),
        ),
        Delegation::issue(
            &key(5),
            key(5).verifying_key(),
            &opaque(&[]),
            Expires::Never,
        ),
        Delegation::issue(
            &key(0),
            key(1).verifying_key(),
            &opaque(&[7; 200]),
            Expires::Never,
        ),
    ];
    let vectors = v2_vectors();
    for (delegation, vector) in written.iter().zip(&vectors) {
        assert_eq!(delegation.encode(), vector.bytes, "{}", vector.name);
    }
}

#[test]
fn never_sorts_after_every_moment() {
    assert!(Expires::At(0) < Expires::At(1));
    assert!(Expires::At(u64::MAX) < Expires::Never);
    let soonest = [Expires::Never, Expires::At(7), Expires::At(3)]
        .into_iter()
        .min();
    assert_eq!(soonest, Some(Expires::At(3)));
}

#[test]
fn until_rounds_down_and_refuses_before_the_epoch() {
    let time = SystemTime::UNIX_EPOCH + Duration::from_millis(1_999);
    assert_eq!(Expires::until(time), Some(Expires::At(1)));
    let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(Expires::until(before), None);
}

#[test]
fn nothing_is_valid_before_the_epoch() {
    let before = SystemTime::UNIX_EPOCH - Duration::from_secs(1);
    assert!(!Expires::Never.is_valid_at(before));
    assert!(!Expires::At(u64::MAX).is_valid_at(before));
    assert!(Expires::At(1).is_valid_at(SystemTime::UNIX_EPOCH + Duration::from_secs(1)));
    assert!(!Expires::At(1).is_valid_at(SystemTime::UNIX_EPOCH + Duration::from_secs(2)));
}

#[test]
fn assume_verified_returns_the_decoded_delegation() {
    let good = delegation();
    let unverified = Delegation::<Rpc>::decode_unverified(&good.encode()).unwrap();
    assert_eq!(unverified.assume_verified(), good);
}
