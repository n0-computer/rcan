//! Version 3 delegations: suite-tagged keys, and inline or detached signatures.
//!
//! ```text
//! delegation = header || auth
//! header     = 0x03 || key(issuer) || key(audience) || origin || validity || lp(capability)
//! key        = u8(suite) || 32 bytes      Ed25519: the key itself, other suites: the key id
//! origin     = 0x00 | 0x01 || key(owner) | 0x02 || scope(32)
//! validity   = expiry || option(uv(issued))
//! expiry     = 0x00 | 0x01 || uv(unix seconds)
//! auth       = 0x00 || signature by the issuer's suite | 0x01 (detached)
//! key id     = BLAKE3-derive("rcan-3 key id", u8(suite) || public key)
//! signed     = "rcan-3-delegation" || header
//! ```
//!
//! `uv` is postcard's varint in its shortest form, `lp(x)` is `uv(len(x)) || x`
//! and `option(x)` is `0x00 | 0x01 || x`. A detached delegation is covered by a
//! signature over many delegations, such as a signer head of `rcan-util`.

use std::marker::PhantomData;

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use n0_error::{e, stack_error};
use smallvec::SmallVec;

use crate::{
    check_key, take_bytes, take_chunk, take_varint, write_varint, CapabilityEncoding, DecodeError,
    Expires, OpaqueCapability,
};

#[cfg(feature = "pq")]
pub mod pq;
mod ser;
#[cfg(test)]
mod tests;

/// The version byte of a v3 delegation.
pub const VERSION: u8 = 0x03;

/// The domain separation tag in front of a v3 delegation's signed message.
pub const DST: &[u8] = b"rcan-3-delegation";

/// The length of a key as a delegation names it, without its suite byte.
pub const KEY_LEN: usize = 32;

/// The length of a key with its suite byte.
pub const ENCODED_KEY_LEN: usize = size_of::<Suite>() + KEY_LEN;

/// The length of an auto delegation's scope.
pub const SCOPE_LEN: usize = 32;

/// The length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = ed25519_dalek::PUBLIC_KEY_LENGTH;

/// The length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = ed25519_dalek::SIGNATURE_LENGTH;

/// The length of an ML-DSA-65 public key.
const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;

/// The length of an uncompressed SEC1 P-384 point.
const P384_POINT_LEN: usize = 97;

/// The length of an ML-DSA-65 signature.
const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// The length of a P-384 ECDSA signature as a fixed `r || s`.
const P384_SIGNATURE_LEN: usize = 96;

/// The length of a composite ML-DSA-65 and ECDSA P-384 public key.
pub const MLDSA65_P384_PUBLIC_KEY_LEN: usize = MLDSA65_PUBLIC_KEY_LEN + P384_POINT_LEN;

/// The length of a composite ML-DSA-65 and ECDSA P-384 signature.
pub const MLDSA65_P384_SIGNATURE_LEN: usize = MLDSA65_SIGNATURE_LEN + P384_SIGNATURE_LEN;

/// The BLAKE3 key derivation context of a key id.
const KEY_ID_CONTEXT: &str = "rcan-3 key id";

const SUITE_ED25519: u8 = 0x01;
const SUITE_MLDSA65_P384: u8 = 0x02;
const ORIGIN_ISSUER: u8 = 0;
const ORIGIN_OWNER: u8 = 1;
const ORIGIN_AUTO: u8 = 2;
const EXPIRES_NEVER: u8 = 0;
const EXPIRES_AT: u8 = 1;
const ABSENT: u8 = 0;
const PRESENT: u8 = 1;
const AUTH_INLINE: u8 = 0;
const AUTH_DETACHED: u8 = 1;

/// A signature scheme a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Suite {
    /// Ed25519, checked with `verify_strict`.
    Ed25519 = SUITE_ED25519,
    /// The composite of ML-DSA-65 and ECDSA P-384 over SHA-512 of RFC 10073.
    MlDsa65P384 = SUITE_MLDSA65_P384,
}

impl Suite {
    /// Returns the length of a public key of this suite.
    pub const fn public_key_len(self) -> usize {
        match self {
            Suite::Ed25519 => ED25519_PUBLIC_KEY_LEN,
            Suite::MlDsa65P384 => MLDSA65_P384_PUBLIC_KEY_LEN,
        }
    }

    /// Returns the length of a signature of this suite.
    pub const fn signature_len(self) -> usize {
        match self {
            Suite::Ed25519 => ED25519_SIGNATURE_LEN,
            Suite::MlDsa65P384 => MLDSA65_P384_SIGNATURE_LEN,
        }
    }

    fn take(buf: &mut &[u8]) -> Result<Self, DecodeError> {
        match take_chunk::<1>(buf)? {
            [SUITE_ED25519] => Ok(Suite::Ed25519),
            [SUITE_MLDSA65_P384] => Ok(Suite::MlDsa65P384),
            [suite] => Err(DecodeError::malformed(format!("unknown suite {suite:#x}"))),
        }
    }
}

/// A suite and 32 bytes: an Ed25519 public key, or the key id of a larger key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    suite: Suite,
    bytes: [u8; KEY_LEN],
}

impl Key {
    /// Returns the key of an Ed25519 public key.
    pub fn ed25519(key: &VerifyingKey) -> Self {
        Self {
            suite: Suite::Ed25519,
            bytes: key.to_bytes(),
        }
    }

    /// Returns the suite of the key.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Returns the Ed25519 public key or the key id.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.bytes
    }

    /// Returns the public key a delegation can be verified with, if the key holds it inline.
    pub fn public_key(&self) -> Option<PublicKey> {
        match self.suite {
            Suite::Ed25519 => VerifyingKey::from_bytes(&self.bytes)
                .ok()
                .map(PublicKey::Ed25519),
            Suite::MlDsa65P384 => None,
        }
    }

    /// Returns the suite byte and the 32 bytes of the key, as a delegation writes them.
    pub fn encode(&self) -> [u8; ENCODED_KEY_LEN] {
        let mut out = [0u8; ENCODED_KEY_LEN];
        let bytes = std::iter::once(self.suite as u8).chain(self.bytes);
        for (slot, byte) in out.iter_mut().zip(bytes) {
            *slot = byte;
        }
        out
    }

    /// Decodes a key from its suite byte and 32 bytes.
    ///
    /// # Errors
    ///
    /// If the suite is unknown, or an Ed25519 key is not canonical or of small order.
    pub fn decode(bytes: &[u8; ENCODED_KEY_LEN]) -> Result<Self, DecodeError> {
        Self::take(&mut bytes.as_slice())
    }

    fn encode_into(&self, out: &mut impl Extend<u8>) {
        out.extend(self.encode());
    }

    /// Takes a key, refusing a non-canonical or small-order Ed25519 key.
    fn take(buf: &mut &[u8]) -> Result<Self, DecodeError> {
        let suite = Suite::take(buf)?;
        let key = Self {
            suite,
            bytes: *take_chunk::<KEY_LEN>(buf)?,
        };
        key.check()?;
        Ok(key)
    }

    /// Refuses an Ed25519 key that is not canonical or of small order.
    fn check(&self) -> Result<(), DecodeError> {
        if self.suite == Suite::Ed25519 {
            let key = VerifyingKey::from_bytes(&self.bytes)
                .map_err(|_| DecodeError::malformed("invalid key"))?;
            check_key(&key)?;
        }
        Ok(())
    }
}

/// A public key in full, as a verifier needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// An Ed25519 public key.
    Ed25519(VerifyingKey),
    /// A composite ML-DSA-65 and ECDSA P-384 public key.
    MlDsa65P384(Box<[u8; MLDSA65_P384_PUBLIC_KEY_LEN]>),
}

impl PublicKey {
    /// Returns the suite of the key.
    pub fn suite(&self) -> Suite {
        match self {
            PublicKey::Ed25519(_) => Suite::Ed25519,
            PublicKey::MlDsa65P384(_) => Suite::MlDsa65P384,
        }
    }

    /// Returns the key a delegation names it by: the key itself, or its key id.
    pub fn key(&self) -> Key {
        match self {
            PublicKey::Ed25519(key) => Key::ed25519(key),
            PublicKey::MlDsa65P384(bytes) => {
                let mut hasher = blake3::Hasher::new_derive_key(KEY_ID_CONTEXT);
                hasher.update(&[Suite::MlDsa65P384 as u8]);
                hasher.update(bytes.as_slice());
                Key {
                    suite: Suite::MlDsa65P384,
                    bytes: *hasher.finalize().as_bytes(),
                }
            }
        }
    }

    /// Returns the bytes of the key: its suite byte, then the key.
    pub fn encode(&self) -> Vec<u8> {
        let key: &[u8] = match self {
            PublicKey::Ed25519(key) => key.as_bytes(),
            PublicKey::MlDsa65P384(bytes) => bytes.as_slice(),
        };
        [&[self.suite() as u8][..], key].concat()
    }

    /// Decodes a key from its suite byte and the key.
    ///
    /// A composite key is decoded in full only when it verifies a signature.
    ///
    /// # Errors
    ///
    /// If the suite is unknown, the length does not match it, or an Ed25519
    /// key is not canonical or of small order.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut buf = bytes;
        let suite = Suite::take(&mut buf)?;
        let key = match suite {
            Suite::Ed25519 => {
                let key = VerifyingKey::from_bytes(take_chunk(&mut buf)?)
                    .map_err(|_| DecodeError::malformed("invalid key"))?;
                check_key(&key)?;
                PublicKey::Ed25519(key)
            }
            Suite::MlDsa65P384 => PublicKey::MlDsa65P384(Box::new(*take_chunk(&mut buf)?)),
        };
        if !buf.is_empty() {
            return Err(DecodeError::malformed("trailing bytes after the key"));
        }
        Ok(key)
    }

    /// Verifies `signature` of `message` by this key.
    ///
    /// # Errors
    ///
    /// If the signature does not verify, or its suite is not the key's.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), VerifyError> {
        match (self, signature) {
            (PublicKey::Ed25519(key), Signature::Ed25519(signature)) => key
                .verify_strict(message, signature)
                .map_err(|_| e!(VerifyError::InvalidSignature)),
            #[cfg(feature = "pq")]
            (PublicKey::MlDsa65P384(key), Signature::MlDsa65P384(signature)) => {
                match pq::verify(key, message, signature) {
                    true => Ok(()),
                    false => Err(e!(VerifyError::InvalidSignature)),
                }
            }
            #[cfg(not(feature = "pq"))]
            (PublicKey::MlDsa65P384(_), Signature::MlDsa65P384(_)) => {
                Err(e!(VerifyError::SuiteNotBuilt))
            }
            _ => Err(e!(VerifyError::InvalidSignature)),
        }
    }
}

/// A signature of a suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// An Ed25519 signature.
    Ed25519(ed25519_dalek::Signature),
    /// A composite signature: ML-DSA-65, then ECDSA P-384 as a fixed `r || s` with a low `s`.
    MlDsa65P384(Box<[u8; MLDSA65_P384_SIGNATURE_LEN]>),
}

impl Signature {
    /// Returns the suite of the signature.
    pub fn suite(&self) -> Suite {
        match self {
            Signature::Ed25519(_) => Suite::Ed25519,
            Signature::MlDsa65P384(_) => Suite::MlDsa65P384,
        }
    }

    /// Appends the bytes of the signature, without a suite byte, to `out`.
    pub fn encode_into(&self, out: &mut impl Extend<u8>) {
        match self {
            Signature::Ed25519(signature) => out.extend(signature.to_bytes()),
            Signature::MlDsa65P384(signature) => out.extend(signature.iter().copied()),
        }
    }

    /// Takes a signature of `suite` from the front of `buf`.
    ///
    /// # Errors
    ///
    /// If `buf` is shorter than a signature of `suite`.
    pub fn take(buf: &mut &[u8], suite: Suite) -> Result<Self, DecodeError> {
        let signature = match suite {
            Suite::Ed25519 => {
                Signature::Ed25519(ed25519_dalek::Signature::from_bytes(take_chunk(buf)?))
            }
            Suite::MlDsa65P384 => Signature::MlDsa65P384(Box::new(*take_chunk(buf)?)),
        };
        Ok(signature)
    }
}

/// A secret key of a suite.
#[allow(clippy::large_enum_variant, reason = "a process holds few secret keys")]
pub enum SecretKey {
    /// An Ed25519 secret key.
    Ed25519(SigningKey),
    /// A composite ML-DSA-65 and ECDSA P-384 secret key.
    #[cfg(feature = "pq")]
    MlDsa65P384(Box<pq::SigningKey>),
}

impl SecretKey {
    /// Returns the public key.
    pub fn public(&self) -> PublicKey {
        match self {
            SecretKey::Ed25519(key) => PublicKey::Ed25519(key.verifying_key()),
            #[cfg(feature = "pq")]
            SecretKey::MlDsa65P384(key) => PublicKey::MlDsa65P384(Box::new(*key.public_key())),
        }
    }

    /// Signs `message`.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::SignerFailure`] if the signer fails.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, SignError> {
        match self {
            SecretKey::Ed25519(key) => Ok(Signature::Ed25519(key.sign(message))),
            #[cfg(feature = "pq")]
            SecretKey::MlDsa65P384(key) => key
                .sign(message)
                .map(Signature::MlDsa65P384)
                .ok_or_else(|| e!(SignError::SignerFailure)),
        }
    }
}

/// Where a delegated capability comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The capability originates with the issuer.
    Issuer,
    /// The capability was granted before by this owner.
    Owner(Key),
    /// The issuer forwards what it is granted by any owner whose capabilities name `scope`.
    Auto {
        /// The scope an application gives meaning to.
        scope: [u8; SCOPE_LEN],
    },
}

/// How a delegation is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// The issuer's signature follows the header.
    Inline(Signature),
    /// A signature over many delegations, kept elsewhere, covers the header.
    Detached,
}

/// The signed part of a v3 delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header<C = OpaqueCapability> {
    issuer: Key,
    audience: Key,
    origin: Origin,
    expires: Expires,
    issued_at: Option<u64>,
    capability_bytes: SmallVec<[u8; 32]>,
    capability_type: PhantomData<C>,
}

impl<C> Header<C> {
    /// Returns the issuer.
    pub fn issuer(&self) -> &Key {
        &self.issuer
    }

    /// Returns the key the capability is delegated to.
    pub fn audience(&self) -> &Key {
        &self.audience
    }

    /// Returns the origin of the capability.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Returns the owner of the capability, or `None` for an auto delegation.
    pub fn owner(&self) -> Option<&Key> {
        match &self.origin {
            Origin::Issuer => Some(&self.issuer),
            Origin::Owner(owner) => Some(owner),
            Origin::Auto { .. } => None,
        }
    }

    /// Returns when the delegation expires.
    pub fn expires(&self) -> Expires {
        self.expires
    }

    /// Returns when the delegation was issued, in Unix seconds, if it says.
    pub fn issued_at(&self) -> Option<u64> {
        self.issued_at
    }

    /// Returns the bytes of the capability.
    pub fn capability_bytes(&self) -> &[u8] {
        &self.capability_bytes
    }

    /// Returns the message an inline signature or a signer head covers.
    pub fn signed_message(&self) -> Vec<u8> {
        let mut message = DST.to_vec();
        self.encode_into(&mut message);
        message
    }

    /// Appends the bytes of the header, version byte included, to `out`.
    pub fn encode_into(&self, out: &mut impl Extend<u8>) {
        out.extend(std::iter::once(VERSION));
        self.issuer.encode_into(out);
        self.audience.encode_into(out);
        match &self.origin {
            Origin::Issuer => out.extend(std::iter::once(ORIGIN_ISSUER)),
            Origin::Owner(owner) => {
                out.extend(std::iter::once(ORIGIN_OWNER));
                owner.encode_into(out);
            }
            Origin::Auto { scope } => {
                out.extend(std::iter::once(ORIGIN_AUTO));
                out.extend(*scope);
            }
        }
        match self.expires {
            Expires::Never => out.extend(std::iter::once(EXPIRES_NEVER)),
            Expires::At(time) => {
                out.extend(std::iter::once(EXPIRES_AT));
                write_varint(time, out);
            }
        }
        match self.issued_at {
            None => out.extend(std::iter::once(ABSENT)),
            Some(time) => {
                out.extend(std::iter::once(PRESENT));
                write_varint(time, out);
            }
        }
        write_varint(self.capability_bytes.len() as u64, out);
        out.extend(self.capability_bytes.iter().copied());
    }

    fn with_capability_type<D>(self) -> Header<D> {
        Header {
            issuer: self.issuer,
            audience: self.audience,
            origin: self.origin,
            expires: self.expires,
            issued_at: self.issued_at,
            capability_bytes: self.capability_bytes,
            capability_type: PhantomData,
        }
    }
}

impl<C: CapabilityEncoding> Header<C> {
    /// Decodes and returns the capability.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::WrongCapability`] if the bytes are not a `C`.
    pub fn capability(&self) -> Result<C, DecodeError> {
        C::decode(&self.capability_bytes)
    }

    /// Takes a header, its version byte included, from the front of `buf`.
    fn take(buf: &mut &[u8]) -> Result<Self, DecodeError> {
        if take_chunk::<1>(buf)? != &[VERSION] {
            return Err(DecodeError::malformed("not a v3 delegation"));
        }
        let issuer = Key::take(buf)?;
        let audience = Key::take(buf)?;
        let origin = match take_chunk::<1>(buf)? {
            [ORIGIN_ISSUER] => Origin::Issuer,
            [ORIGIN_OWNER] => Origin::Owner(Key::take(buf)?),
            [ORIGIN_AUTO] => Origin::Auto {
                scope: *take_chunk(buf)?,
            },
            [tag] => {
                return Err(DecodeError::malformed(format!(
                    "unknown capability origin tag {tag}"
                )))
            }
        };
        let expires = match take_chunk::<1>(buf)? {
            [EXPIRES_NEVER] => Expires::Never,
            [EXPIRES_AT] => Expires::At(take_varint(buf)?),
            [tag] => return Err(DecodeError::malformed(format!("unknown expires tag {tag}"))),
        };
        let issued_at = match take_chunk::<1>(buf)? {
            [ABSENT] => None,
            [PRESENT] => Some(take_varint(buf)?),
            [tag] => return Err(DecodeError::malformed(format!("unknown issued tag {tag}"))),
        };
        let len = usize::try_from(take_varint(buf)?)
            .map_err(|_| DecodeError::malformed("capability length overflow"))?;
        let capability_bytes = take_bytes(buf, len)?;
        C::decode(capability_bytes)?;
        let header = Self {
            issuer,
            audience,
            origin,
            expires,
            issued_at,
            capability_bytes: SmallVec::from_slice(capability_bytes),
            capability_type: PhantomData,
        };
        header.check()?;
        Ok(header)
    }
}

impl<C> Header<C> {
    /// Refuses a weak Ed25519 key, an issue time after the expiry, and an owner that is the issuer.
    ///
    /// An owner equal to the issuer would be a second encoding of [`Origin::Issuer`].
    fn check(&self) -> Result<(), DecodeError> {
        let owner = match &self.origin {
            Origin::Owner(owner) if *owner == self.issuer => {
                return Err(DecodeError::malformed("the owner is the issuer"));
            }
            Origin::Owner(owner) => Some(owner),
            Origin::Issuer | Origin::Auto { .. } => None,
        };
        for key in [&self.issuer, &self.audience].into_iter().chain(owner) {
            key.check()?;
        }
        if let (Some(issued_at), Expires::At(expires)) = (self.issued_at, self.expires) {
            if issued_at > expires {
                return Err(DecodeError::malformed("issued after the expiry"));
            }
        }
        Ok(())
    }
}

/// A v3 delegation whose authentication was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation<C = OpaqueCapability> {
    header: Header<C>,
    auth: Auth,
}

impl<C> Delegation<C> {
    /// Returns the signed part.
    pub fn header(&self) -> &Header<C> {
        &self.header
    }

    /// Returns how the delegation is authenticated.
    pub fn auth(&self) -> &Auth {
        &self.auth
    }

    /// Returns the bytes of the delegation.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// Appends the bytes of the delegation to `out`.
    pub fn encode_into(&self, out: &mut impl Extend<u8>) {
        self.header.encode_into(out);
        match &self.auth {
            Auth::Inline(signature) => {
                out.extend(std::iter::once(AUTH_INLINE));
                signature.encode_into(out);
            }
            Auth::Detached => out.extend(std::iter::once(AUTH_DETACHED)),
        }
    }

    /// Returns the delegation with an opaque capability.
    pub fn into_opaque(self) -> Delegation {
        Delegation {
            header: self.header.with_capability_type(),
            auth: self.auth,
        }
    }
}

impl<C: CapabilityEncoding> Delegation<C> {
    /// Decodes a delegation without checking its authentication.
    ///
    /// # Errors
    ///
    /// If the bytes are not a v3 delegation whose capability is a `C`, or bytes follow it.
    pub fn decode_unverified(bytes: &[u8]) -> Result<UnverifiedDelegation<C>, DecodeError> {
        let (delegation, rest) = Self::decode_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(DecodeError::malformed(
                "trailing bytes after the delegation",
            ));
        }
        Ok(delegation)
    }

    /// Decodes a delegation from the front of `bytes`, and returns it with the bytes after it.
    ///
    /// # Errors
    ///
    /// If the bytes do not start with a v3 delegation whose capability is a `C`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(UnverifiedDelegation<C>, &[u8]), DecodeError> {
        let mut buf = bytes;
        let header = Header::take(&mut buf)?;
        let auth = match take_chunk::<1>(&mut buf)? {
            [AUTH_INLINE] => Auth::Inline(Signature::take(&mut buf, header.issuer.suite)?),
            [AUTH_DETACHED] => Auth::Detached,
            [tag] => return Err(DecodeError::malformed(format!("unknown auth tag {tag}"))),
        };
        Ok((UnverifiedDelegation(Delegation { header, auth }), buf))
    }
}

/// A decoded v3 delegation whose authentication is not checked yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedDelegation<C = OpaqueCapability>(Delegation<C>);

impl<C> UnverifiedDelegation<C> {
    /// Returns the signed part, not authenticated.
    pub fn header(&self) -> &Header<C> {
        &self.0.header
    }

    /// Returns how the delegation claims to be authenticated.
    pub fn auth(&self) -> &Auth {
        &self.0.auth
    }

    /// Returns the bytes of the delegation.
    pub fn encode(&self) -> Vec<u8> {
        self.0.encode()
    }

    /// Verifies the inline signature with `issuer`, the issuer's public key.
    ///
    /// For an Ed25519 issuer, [`Key::public_key`] returns that key.
    ///
    /// # Errors
    ///
    /// If `issuer` is not the issuer's key, the delegation is detached, or the
    /// signature does not verify.
    pub fn verify(self, issuer: &PublicKey) -> Result<Delegation<C>, VerifyError> {
        if issuer.key() != self.0.header.issuer {
            return Err(e!(VerifyError::WrongKey));
        }
        let Auth::Inline(signature) = &self.0.auth else {
            return Err(e!(VerifyError::Detached));
        };
        issuer.verify(&self.0.header.signed_message(), signature)?;
        Ok(self.0)
    }

    /// Returns the delegation without checking its authentication.
    ///
    /// Use it only for a delegation authenticated before, or covered by a
    /// signature over many delegations that was checked.
    pub fn assume_verified(self) -> Delegation<C> {
        self.0
    }
}

/// A v3 delegation before its authentication, for a signer anywhere.
///
/// # Examples
///
/// ```
/// use ed25519_dalek::SigningKey;
/// use rcan::{
///     v3::{Delegation, Origin, SecretKey, UnsignedDelegation},
///     Expires,
/// };
///
/// let issuer = SecretKey::Ed25519(SigningKey::from_bytes(&[0u8; 32]));
/// let audience = SecretKey::Ed25519(SigningKey::from_bytes(&[1u8; 32]));
/// let unsigned = UnsignedDelegation::new(
///     issuer.public().key(),
///     audience.public().key(),
///     Origin::Issuer,
///     &7u32,
///     Expires::Never,
///     None,
/// )
/// .unwrap();
/// let bytes = unsigned.sign(&issuer).unwrap().encode();
///
/// let unverified = Delegation::<u32>::decode_unverified(&bytes).unwrap();
/// let delegation = unverified.verify(&issuer.public()).unwrap();
/// assert_eq!(delegation.header().capability().unwrap(), 7);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedDelegation<C = OpaqueCapability>(Header<C>);

impl<C: CapabilityEncoding> UnsignedDelegation<C> {
    /// Returns the delegation of `capability` from `issuer` to `audience`, not signed yet.
    ///
    /// # Errors
    ///
    /// If a decoder would refuse the delegation: for a weak Ed25519 key, an
    /// owner that is the issuer, or an issue time after the expiry.
    pub fn new(
        issuer: Key,
        audience: Key,
        origin: Origin,
        capability: &C,
        expires: Expires,
        issued_at: Option<u64>,
    ) -> Result<Self, DecodeError> {
        let mut capability_bytes = SmallVec::new();
        capability.encode_into(&mut capability_bytes);
        let header = Header {
            issuer,
            audience,
            origin,
            expires,
            issued_at,
            capability_bytes,
            capability_type: PhantomData,
        };
        header.check()?;
        Ok(Self(header))
    }
}

impl<C> UnsignedDelegation<C> {
    /// Returns the signed part.
    pub fn header(&self) -> &Header<C> {
        &self.0
    }

    /// Returns the message the issuer signs.
    pub fn signed_message(&self) -> Vec<u8> {
        self.0.signed_message()
    }

    /// Signs the delegation inline with `key`, the issuer's secret key.
    ///
    /// # Errors
    ///
    /// If `key` is not the issuer's, or the signer fails.
    pub fn sign(self, key: &SecretKey) -> Result<Delegation<C>, SignError> {
        if key.public().key() != self.0.issuer {
            return Err(e!(SignError::WrongKey));
        }
        let signature = key.sign(&self.signed_message())?;
        Ok(Delegation {
            header: self.0,
            auth: Auth::Inline(signature),
        })
    }

    /// Verifies `signature` by `issuer`, and returns the signed delegation.
    ///
    /// # Errors
    ///
    /// If `issuer` is not the issuer's key, or the signature does not verify.
    pub fn with_signature(
        self,
        signature: Signature,
        issuer: &PublicKey,
    ) -> Result<Delegation<C>, VerifyError> {
        UnverifiedDelegation(Delegation {
            header: self.0,
            auth: Auth::Inline(signature),
        })
        .verify(issuer)
    }

    /// Returns the delegation without a signature, for a signature over many delegations.
    pub fn detach(self) -> UnverifiedDelegation<C> {
        UnverifiedDelegation(Delegation {
            header: self.0,
            auth: Auth::Detached,
        })
    }
}

/// A delegation of either version, as decoded from bytes of either.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "a decoded delegation is matched at once"
)]
pub enum AnyDelegation<C = OpaqueCapability> {
    /// A v2 delegation.
    V2(crate::UnverifiedDelegation<C>),
    /// A v3 delegation.
    V3(UnverifiedDelegation<C>),
}

impl<C: CapabilityEncoding> AnyDelegation<C> {
    /// Decodes a delegation of either version, by its first byte.
    ///
    /// # Errors
    ///
    /// The errors of the version's decoder.
    pub fn decode_unverified(bytes: &[u8]) -> Result<Self, DecodeError> {
        match bytes.first() {
            Some(&VERSION) => Delegation::decode_unverified(bytes).map(Self::V3),
            _ => crate::Delegation::decode_unverified(bytes).map(Self::V2),
        }
    }
}

/// Errors produced when a v3 delegation is verified.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum VerifyError {
    /// The key given is not the issuer's.
    #[error("the key is not the issuer's")]
    WrongKey,
    /// The delegation has no inline signature.
    #[error("the delegation is detached")]
    Detached,
    /// The signature does not verify.
    #[error("signature verification failed")]
    InvalidSignature,
    /// This build does not check signatures of the key's suite.
    #[error("the suite is not built, enable feature pq")]
    SuiteNotBuilt,
}

/// Errors produced when a v3 delegation or a message is signed.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum SignError {
    /// The key given is not the issuer's.
    #[error("the key is not the issuer's")]
    WrongKey,
    /// The signer failed.
    #[error("the signer failed")]
    SignerFailure,
}
