//! The composite ML-DSA-65 and ECDSA P-384 suite of RFC 10073, `id-MLDSA65-ECDSA-P384-SHA512`.
//!
//! Both halves sign `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`
//! with an empty `ctx`, ML-DSA with `Label` as its context.
//!
//! The ECDSA half deviates from RFC 10073: it is a fixed `r || s` and only a
//! low `s` verifies, so every signature has a single encoding. An RFC
//! signature verifies here after its DER half is converted and its `s`
//! normalized, as the test of the RFC's vector does.

use ml_dsa::{ExpandedSigningKey, MlDsa65};
use sha2::{Digest, Sha512};

use super::{
    MLDSA65_P384_PUBLIC_KEY_LEN, MLDSA65_P384_SIGNATURE_LEN, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};

mod ecdsa;

/// The prefix of RFC 10073's message representative.
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";

/// The label of `id-MLDSA65-ECDSA-P384-SHA512`.
const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";

/// The length byte of the empty application context.
const EMPTY_CONTEXT: u8 = 0;

/// The length of an ML-DSA seed.
pub const MLDSA_SEED_LEN: usize = 32;

/// The length of the seed of [`SigningKey::from_seed`].
pub const SEED_LEN: usize = 32;

/// The length of a P-384 secret scalar.
pub const ECDSA_SECRET_LEN: usize = 48;

/// The BLAKE3 key derivation context of the ML-DSA seed of [`SigningKey::from_seed`].
const MLDSA_SEED_CONTEXT: &str = "rcan-3 mldsa65-p384 ml-dsa seed";

/// The BLAKE3 key derivation context of the ECDSA scalar of [`SigningKey::from_seed`].
const ECDSA_SEED_CONTEXT: &str = "rcan-3 mldsa65-p384 ecdsa seed";

/// A composite secret key: an ML-DSA-65 key and an ECDSA P-384 key.
pub struct SigningKey {
    mldsa: ExpandedSigningKey<MlDsa65>,
    ecdsa: p384::ecdsa::SigningKey,
    public: Box<[u8; MLDSA65_P384_PUBLIC_KEY_LEN]>,
}

impl SigningKey {
    /// Returns the key of an ML-DSA seed and a P-384 secret scalar.
    ///
    /// Returns `None` if `ecdsa_secret` is not a scalar in range.
    pub fn from_parts(
        mldsa_seed: &[u8; MLDSA_SEED_LEN],
        ecdsa_secret: &[u8; ECDSA_SECRET_LEN],
    ) -> Option<Self> {
        let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&(*mldsa_seed).into());
        let ecdsa = p384::ecdsa::SigningKey::from_slice(ecdsa_secret).ok()?;
        let mut public = Box::new([0u8; MLDSA65_P384_PUBLIC_KEY_LEN]);
        let (mldsa_key, ecdsa_key) = public.split_at_mut(MLDSA65_PUBLIC_KEY_LEN);
        mldsa_key.copy_from_slice(&mldsa.verifying_key().encode());
        ecdsa_key.copy_from_slice(ecdsa.verifying_key().to_sec1_point(false).as_bytes());
        Some(Self {
            mldsa,
            ecdsa,
            public,
        })
    }

    /// Returns the key derived from a uniformly random `seed`.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mldsa_seed = blake3::derive_key(MLDSA_SEED_CONTEXT, seed);
        let mut stream = blake3::Hasher::new_derive_key(ECDSA_SEED_CONTEXT);
        stream.update(seed);
        let mut stream = stream.finalize_xof();
        // A block that is not a scalar in range, about 2^-190 likely, moves on
        // to the next block of the stream.
        loop {
            let mut ecdsa_secret = [0u8; ECDSA_SECRET_LEN];
            stream.fill(&mut ecdsa_secret);
            if let Some(key) = Self::from_parts(&mldsa_seed, &ecdsa_secret) {
                return key;
            }
        }
    }

    /// Returns the composite public key: ML-DSA-65, then the uncompressed P-384 point.
    pub fn public_key(&self) -> &[u8; MLDSA65_P384_PUBLIC_KEY_LEN] {
        &self.public
    }

    /// Signs `message`, deterministically in both halves.
    ///
    /// Returns `None` if ML-DSA refuses to sign, which it does only for a
    /// context longer than this suite's label.
    pub fn sign(&self, message: &[u8]) -> Option<Box<[u8; MLDSA65_P384_SIGNATURE_LEN]>> {
        let represented = represent(message);
        let mldsa = self.mldsa.sign_deterministic(&represented, LABEL).ok()?;
        let ecdsa = ecdsa::sign(&self.ecdsa, &represented);
        let mut signature = Box::new([0u8; MLDSA65_P384_SIGNATURE_LEN]);
        let (mldsa_half, ecdsa_half) = signature.split_at_mut(MLDSA65_SIGNATURE_LEN);
        mldsa_half.copy_from_slice(&mldsa.encode());
        ecdsa_half.copy_from_slice(&ecdsa);
        Some(signature)
    }
}

/// Returns `true` if `signature` of `message` verifies under the composite `key`.
pub fn verify(
    key: &[u8; MLDSA65_P384_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; MLDSA65_P384_SIGNATURE_LEN],
) -> bool {
    let (mldsa_key, ecdsa_key) = key.split_at(MLDSA65_PUBLIC_KEY_LEN);
    let (mldsa_signature, ecdsa_signature) = signature.split_at(MLDSA65_SIGNATURE_LEN);
    let (Ok(mldsa_key), Ok(mldsa_signature)) = (mldsa_key.try_into(), mldsa_signature.try_into())
    else {
        return false;
    };
    let Some(mldsa_signature) = ml_dsa::Signature::<MlDsa65>::decode(&mldsa_signature) else {
        return false;
    };
    let Some(ecdsa_key) = ecdsa::Key::decode(ecdsa_key) else {
        return false;
    };
    let mldsa_key = ml_dsa::VerifyingKey::<MlDsa65>::decode(&mldsa_key);
    let represented = represent(message);
    mldsa_key.verify_with_context(&represented, LABEL, &mldsa_signature)
        && ecdsa_key.verify(&represented, ecdsa_signature)
}

/// Returns RFC 10073's message representative `M'` of `message` with an empty context.
fn represent(message: &[u8]) -> Vec<u8> {
    let digest = Sha512::digest(message);
    [PREFIX, LABEL, &[EMPTY_CONTEXT], digest.as_slice()].concat()
}
