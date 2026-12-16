//! The ECDSA P-384 half of a composite check: aws-lc-rs natively, `p384` on wasm32.
//!
//! Both check `r || s` over SHA-384 of the message and agree on every
//! signature (`both_crates_agree`). Signing stays on `p384`, whose nonces
//! are deterministic. Only the low-s form verifies (`s <= n / 2`), because
//! both crates also take the twin `(r, n - s)`.

#[cfg(any(test, target_arch = "wasm32"))]
use p384::ecdsa::signature::Verifier as _;
use p384::{
    ecdsa::{signature::Signer as _, Signature},
    elliptic_curve::scalar::IsHigh as _,
};

use crate::v3::{P384_POINT_LEN, P384_SIGNATURE_LEN};

/// The tag of an uncompressed SEC1 point, the only form a key takes.
const UNCOMPRESSED: u8 = 0x04;

/// Returns `true` if `sec1` has the form of an uncompressed point, as aws-lc-rs also takes hybrid tags.
fn is_uncompressed(sec1: &[u8]) -> bool {
    sec1.len() == P384_POINT_LEN && sec1.first() == Some(&UNCOMPRESSED)
}

/// A decoded P-384 verifying key.
#[cfg(not(target_arch = "wasm32"))]
pub(super) struct Key(aws_lc_rs::signature::ParsedPublicKey);
/// A decoded P-384 verifying key.
#[cfg(target_arch = "wasm32")]
pub(super) struct Key(p384::ecdsa::VerifyingKey);

impl Key {
    /// Decodes an uncompressed SEC1 point.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn decode(sec1: &[u8]) -> Option<Self> {
        use aws_lc_rs::signature::{ParsedPublicKey, ECDSA_P384_SHA384_FIXED};
        if !is_uncompressed(sec1) {
            return None;
        }
        ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, sec1)
            .ok()
            .map(Key)
    }

    /// Decodes an uncompressed SEC1 point.
    #[cfg(target_arch = "wasm32")]
    pub(super) fn decode(sec1: &[u8]) -> Option<Self> {
        rust_decode(sec1).map(Key)
    }

    /// Returns `true` if `sig`, `r || s` with a low `s`, verifies for `msg`.
    pub(super) fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        is_low_s(sig) && self.verify_any_s(msg, sig)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn verify_any_s(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.0.verify_sig(msg, sig).is_ok()
    }

    #[cfg(target_arch = "wasm32")]
    fn verify_any_s(&self, msg: &[u8], sig: &[u8]) -> bool {
        rust_verify(&self.0, msg, sig)
    }
}

/// Signs `msg` with a deterministic nonce, and returns `r || s` with a low `s`.
pub(super) fn sign(key: &p384::ecdsa::SigningKey, msg: &[u8]) -> [u8; P384_SIGNATURE_LEN] {
    let sig: Signature = key.sign(msg);
    sig.normalize_s().to_bytes().into()
}

/// Returns `true` if `sig` is `r || s` with both in range and `s <= n / 2`.
fn is_low_s(sig: &[u8]) -> bool {
    Signature::from_slice(sig).is_ok_and(|sig| !bool::from(sig.s().is_high()))
}

/// Decodes a SEC1 point with `p384`.
#[cfg(any(test, target_arch = "wasm32"))]
fn rust_decode(sec1: &[u8]) -> Option<p384::ecdsa::VerifyingKey> {
    if !is_uncompressed(sec1) {
        return None;
    }
    p384::ecdsa::VerifyingKey::from_sec1_bytes(sec1).ok()
}

/// Returns `true` if `sig` verifies for `msg` under `key` with `p384`.
#[cfg(any(test, target_arch = "wasm32"))]
fn rust_verify(key: &p384::ecdsa::VerifyingKey, msg: &[u8], sig: &[u8]) -> bool {
    Signature::from_slice(sig).is_ok_and(|sig| key.verify(msg, &sig).is_ok())
}

#[cfg(test)]
mod tests {
    use p384::ecdsa::SigningKey;

    use super::*;

    /// A key, a message, a signature and whether it verifies, if the test knows.
    type Case = (Vec<u8>, Vec<u8>, Vec<u8>, Option<bool>);

    /// Returns what each crate says of `key` and `sig` under the low-s rule: decoded, and verified.
    fn both(key: &[u8], msg: &[u8], sig: &[u8]) -> [(bool, bool); 2] {
        let ours = Key::decode(key);
        let rust = rust_decode(key);
        [
            (ours.is_some(), ours.is_some_and(|k| k.verify(msg, sig))),
            (
                rust.is_some(),
                rust.is_some_and(|k| is_low_s(sig) && rust_verify(&k, msg, sig)),
            ),
        ]
    }

    #[test]
    fn every_signature_is_low_s() {
        let mut high = 0;
        for i in 0..64u8 {
            let composite = super::super::SigningKey::from_seed(&[i; 32]);
            let signature = composite.sign(&[i]).unwrap();
            assert!(
                is_low_s(&signature[crate::v3::MLDSA65_SIGNATURE_LEN..]),
                "{i}"
            );
            let key = SigningKey::from_slice(&[i + 1; 48]).unwrap();
            let raw: Signature = key.sign(&[i]);
            assert!(is_low_s(&sign(&key, &[i])));
            high += usize::from(!is_low_s(&raw.to_bytes()));
        }
        assert!(high > 0);
    }

    #[test]
    fn both_crates_agree() {
        let mut cases: Vec<Case> = Vec::new();
        for i in 0..16u8 {
            let key = SigningKey::from_slice(&[i + 1; 48]).unwrap();
            let other = SigningKey::from_slice(&[i + 100; 48]).unwrap();
            let point = key.verifying_key().to_sec1_point(false).as_bytes().to_vec();
            let msg = vec![i; usize::from(i) * 7];
            let good = sign(&key, &msg).to_vec();
            cases.push((point.clone(), msg.clone(), good.clone(), Some(true)));
            let (r, s) = Signature::from_slice(&good).unwrap().split_scalars();
            let high = Signature::from_scalars(r, -s).unwrap().to_bytes().to_vec();
            let decoded = rust_decode(&point).unwrap();
            assert!(rust_verify(&decoded, &msg, &high));
            assert!(Key::decode(&point).unwrap().verify_any_s(&msg, &high));
            cases.push((point.clone(), msg.clone(), high, Some(false)));
            let wrong: Signature = other.sign(&msg);
            cases.push((
                point.clone(),
                msg.clone(),
                wrong.to_bytes().to_vec(),
                Some(false),
            ));
            cases.push((
                point.clone(),
                [msg.as_slice(), b"x"].concat(),
                good.clone(),
                Some(false),
            ));
            for at in [0, 47, 48, 95] {
                let mut bad = good.clone();
                bad[at] ^= 1;
                cases.push((point.clone(), msg.clone(), bad, Some(false)));
            }
            for bad in [
                vec![0; 96],
                vec![0xff; 96],
                good[..95].to_vec(),
                [&good[..], &[0]].concat(),
            ] {
                cases.push((point.clone(), msg.clone(), bad, Some(false)));
            }
            for tag in [0x00, 0x02, 0x03, 0x05, 0x06, 0x07] {
                let mut bad = point.clone();
                bad[0] = tag;
                cases.push((bad, msg.clone(), good.clone(), Some(false)));
            }
            let mut off_curve = point.clone();
            off_curve[96] ^= 1;
            cases.push((off_curve, msg.clone(), good.clone(), Some(false)));
            let compressed = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
            cases.push((compressed, msg.clone(), good.clone(), Some(false)));
        }
        for (key, msg, sig, verifies) in cases {
            let [ours, rust] = both(&key, &msg, &sig);
            assert_eq!(ours, rust, "key {:02x?} sig {:02x?}", &key[..4], &sig[..4]);
            if is_uncompressed(&key) && verifies.is_some() {
                assert_eq!(Some(ours.1), verifies);
            }
        }
    }
}
