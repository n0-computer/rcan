//! Capability-based authorization through signed delegations.
//!
//! An issuer grants a [`Capability`] to an audience by signing a
//! [`Delegation`]. Delegations can be chained, so a grant can be re-delegated
//! along a path. An [`Authorizer`] verifies that an invocation of a capability
//! is backed by a valid, unexpired chain of delegations.
//!
//! Take a look at [`Delegation`] and [`Authorizer::check_invocation_from`] to
//! get started.

use ed25519_dalek::{
    ed25519::signature::Signer, Signature, SigningKey, VerifyingKey, SIGNATURE_LENGTH,
};
use n0_error::{e, stack_error};
use n0_future::time::{Duration, SystemTime};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use smallvec::SmallVec;

#[cfg(test)]
mod tests;
#[cfg(feature = "v3")]
pub mod v3;

/// A grantable capability.
///
/// Implement this for your own capability type, typically an enum of the
/// operations or resources you want to authorize. [`permits`] defines how
/// broader capabilities imply narrower ones.
///
/// [`permits`]: Capability::permits
pub trait Capability: CapabilityEncoding {
    /// Returns `true` if `self` grants the permissions described by `other`.
    fn permits(&self, other: &Self) -> bool;
}

/// A signed delegation granting a capability.
///
/// A `Delegation<C>` is a signed capability grant: it records who issued it,
/// who it was granted to (`audience`), what capability it carries, and when it
/// expires. Delegations can be chained (see [`CapabilityOrigin`]) so a receiver
/// can re-delegate an attenuated capability it was given.
///
/// Bare `Delegation` (the default `C = OpaqueCapability`) holds the capability
/// as raw bytes; turn it into a typed `Delegation<C>` with
/// [`try_with_capability_type`](Delegation::try_with_capability_type).
///
/// Its signature is verified, unless
/// [`UnverifiedDelegation::assume_verified`] built it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation<C = OpaqueCapability> {
    issuer: VerifyingKey,
    audience: VerifyingKey,
    capability_origin: CapabilityOrigin,
    valid_until: Expires,
    /// The exact capability representation used by the signed payload.
    capability_bytes: SmallVec<[u8; 32]>,
    signature: Signature,
    capability_type: std::marker::PhantomData<C>,
}

impl<C> Delegation<C> {
    fn new(
        issuer: VerifyingKey,
        audience: VerifyingKey,
        capability_origin: CapabilityOrigin,
        valid_until: Expires,
        capability_bytes: SmallVec<[u8; 32]>,
        signature: Signature,
    ) -> Self {
        Self {
            issuer,
            audience,
            capability_origin,
            valid_until,
            capability_bytes,
            signature,
            capability_type: std::marker::PhantomData,
        }
    }

    /// Returns the delegation's signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Returns the public key of the issuing principal.
    pub fn issuer(&self) -> &VerifyingKey {
        &self.issuer
    }

    /// Returns the public key of the principal this delegation was granted to.
    pub fn audience(&self) -> &VerifyingKey {
        &self.audience
    }

    /// Returns the origin of the delegated capability.
    pub fn capability_origin(&self) -> &CapabilityOrigin {
        &self.capability_origin
    }

    /// Returns the public key of the principal that owns the capability, or
    /// `None` for an auto-delegation, which has no owner.
    pub fn capability_owner(&self) -> Option<&VerifyingKey> {
        match &self.capability_origin {
            CapabilityOrigin::Issuer => Some(&self.issuer),
            CapabilityOrigin::Delegation(root) => Some(root),
            CapabilityOrigin::Auto => None,
        }
    }

    /// Returns when this delegation expires.
    pub fn expires(&self) -> &Expires {
        &self.valid_until
    }

    /// Returns the encoded capability bytes from the signed payload.
    pub fn capability_bytes(&self) -> &[u8] {
        &self.capability_bytes
    }

    fn with_capability_type<D>(self) -> Delegation<D> {
        Delegation::new(
            self.issuer,
            self.audience,
            self.capability_origin,
            self.valid_until,
            self.capability_bytes,
            self.signature,
        )
    }

    /// Consumes this delegation and returns it with the capability interpreted
    /// as `D`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::WrongCapability`] if the bytes are not a valid
    /// encoding of `D` (unless `D` is [`OpaqueCapability`], which accepts any
    /// bytes).
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use rcan::{Delegation, Expires};
    /// use serde::{Deserialize, Serialize};
    ///
    /// #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    /// enum Cap {
    ///     Read,
    /// }
    ///
    /// let key = SigningKey::from_bytes(&[0u8; 32]);
    /// let typed = Delegation::issue(&key, key.verifying_key(), &Cap::Read, Expires::Never);
    /// let opaque = typed.into_opaque();
    /// let back: Delegation<Cap> = opaque.try_with_capability_type().unwrap();
    /// ```
    pub fn try_with_capability_type<D: CapabilityEncoding>(
        self,
    ) -> Result<Delegation<D>, DecodeError> {
        D::decode(&self.capability_bytes)?;
        Ok(self.with_capability_type())
    }
}

impl<C> Delegation<C> {
    /// Turns this delegation into a `Delegation` with an opaque capability,
    /// preserving the capability bytes from the signed payload.
    pub fn into_opaque(self) -> Delegation {
        self.with_capability_type()
    }

    /// Returns the delegation's byte encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = SmallVec::<[u8; 192]>::new();
        self.encode_into(&mut bytes);
        bytes.into_vec()
    }

    /// Appends the delegation's byte encoding to `out`.
    ///
    /// This is identical to [`encode`](Delegation::encode) but avoids an
    /// allocation when the caller can provide a buffer.
    pub fn encode_into(&self, out: &mut impl Extend<u8>) {
        out.extend(std::iter::once(VERSION_2));
        encode_body(self, out);
        out.extend(self.signature.to_bytes());
    }

    /// Returns a lowercase base32 string of the delegation's byte encoding,
    /// useful for compact, printable representations.
    pub fn encode_string(&self) -> String {
        let mut bytes = SmallVec::<[u8; 192]>::new();
        self.encode_into(&mut bytes);
        BASE32_LOWER_NOPAD.encode(&bytes)
    }

    /// Returns the message that the issuer signs.
    ///
    /// The message is [`DST`] followed by the payload. The payload is the byte
    /// encoding without the leading version byte and the trailing signature.
    /// Use it to verify the signature with other code, or to derive an id of
    /// the signed content that does not change when the issuer signs again.
    pub fn signed_message(&self) -> Vec<u8> {
        self.message().into_vec()
    }

    fn message(&self) -> SmallVec<[u8; 192]> {
        let mut message = SmallVec::from_slice(DST);
        encode_body(self, &mut message);
        message
    }
}

impl<C: CapabilityEncoding> Delegation<C> {
    /// Issues `capability` to `audience`, with `issuer` as its origin.
    ///
    /// A peer refuses the delegation if `audience` is of small order or not
    /// canonical. [`UnsignedDelegation::new`] checks this before signing.
    pub fn issue(
        issuer: &SigningKey,
        audience: VerifyingKey,
        capability: &C,
        valid_until: Expires,
    ) -> Self {
        Self::sign(
            issuer,
            audience,
            CapabilityOrigin::Issuer,
            capability,
            valid_until,
        )
    }

    /// Delegates `capability` to `audience`, preserving its original `owner`.
    pub fn delegate(
        issuer: &SigningKey,
        audience: VerifyingKey,
        owner: VerifyingKey,
        capability: &C,
        valid_until: Expires,
    ) -> Self {
        Self::sign(
            issuer,
            audience,
            CapabilityOrigin::Delegation(owner),
            capability,
            valid_until,
        )
    }

    /// Forwards any capabilities matching `capability` that `issuer` is granted to `audience`.
    ///
    /// The critical difference to normal delegations is that this delegates without
    /// referring to a specific root owner of the capability.
    /// This allows pre-issuing an auto-delegation to another principal ahead of
    /// actually receiving or knowing the delegations that the issuer attains in
    /// the future.
    ///
    /// Use this to implement cold keys or identity abstractions over devices.
    ///
    /// Each authorizer decodes `capability` with its own capability type,
    /// so it can only be used this with owners that agree on `C`'s encoding.
    pub fn auto_delegate(
        issuer: &SigningKey,
        audience: VerifyingKey,
        capability: &C,
        valid_until: Expires,
    ) -> Self {
        Self::sign(
            issuer,
            audience,
            CapabilityOrigin::Auto,
            capability,
            valid_until,
        )
    }

    fn draft(
        issuer: VerifyingKey,
        audience: VerifyingKey,
        capability_origin: CapabilityOrigin,
        capability: &C,
        valid_until: Expires,
    ) -> Self {
        let mut capability_bytes = SmallVec::<[u8; 32]>::new();
        capability.encode_into(&mut capability_bytes);
        Delegation::new(
            issuer,
            audience,
            capability_origin,
            valid_until,
            capability_bytes,
            Signature::from_bytes(&[0u8; SIGNATURE_LENGTH]),
        )
    }

    fn sign(
        issuer: &SigningKey,
        audience: VerifyingKey,
        capability_origin: CapabilityOrigin,
        capability: &C,
        valid_until: Expires,
    ) -> Self {
        let delegation = Delegation::draft(
            issuer.verifying_key(),
            audience,
            capability_origin,
            capability,
            valid_until,
        );
        let signature = issuer.sign(&delegation.message());
        Delegation {
            signature,
            ..delegation
        }
    }

    /// Decodes and returns the capability from the signed payload.
    pub fn capability(&self) -> C {
        C::decode(&self.capability_bytes)
            .expect("capability was validated when the delegation was constructed")
    }

    /// Decodes a delegation from its byte encoding, verifying the signature and
    /// decoding the capability as `C`.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::UnsupportedV1`] for legacy format tokens,
    /// [`DecodeError::WrongCapability`] if the capability is not a valid `C`,
    /// and other [`DecodeError`]s if the token is malformed or its signature is
    /// invalid.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::decode_unverified(bytes)?.verify()
    }

    /// Decodes a delegation without verifying its signature.
    ///
    /// This runs every check of [`decode`] except the signature check, and
    /// decodes the capability as `C`. Call [`verify`] to check the signature.
    /// Your own checks on the issuer or the capability can run first, so a
    /// delegation that they refuse costs no signature check. For bytes that
    /// you verified before, for example delegations in your own store, the
    /// getters of [`UnverifiedDelegation`] give the fields without any check.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`decode`], except
    /// [`DecodeError::InvalidSignature`].
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use rcan::{Delegation, Expires};
    ///
    /// let key = SigningKey::from_bytes(&[0u8; 32]);
    /// let bytes = Delegation::issue(&key, key.verifying_key(), &7u32, Expires::Never).encode();
    ///
    /// let unverified = Delegation::<u32>::decode_unverified(&bytes).unwrap();
    /// assert_eq!(unverified.issuer(), &key.verifying_key());
    /// let delegation = unverified.verify().unwrap();
    /// assert_eq!(delegation.capability(), 7);
    /// ```
    ///
    /// [`decode`]: Delegation::decode
    /// [`verify`]: UnverifiedDelegation::verify
    pub fn decode_unverified(bytes: &[u8]) -> Result<UnverifiedDelegation<C>, DecodeError> {
        let (delegation, rest) = Self::decode_prefix(bytes)?;
        if !rest.is_empty() {
            return Err(DecodeError::malformed("non canonical encoding of payload"));
        }
        Ok(delegation)
    }

    /// Decodes a delegation from the front of `bytes`, and returns it with the bytes after it.
    ///
    /// A delegation has no outer length, so this is how to read one that more
    /// bytes follow. It runs the checks of [`decode_unverified`].
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use rcan::{Delegation, Expires};
    ///
    /// let key = SigningKey::from_bytes(&[0u8; 32]);
    /// let mut bytes = Delegation::issue(&key, key.verifying_key(), &7u32, Expires::Never).encode();
    /// bytes.extend_from_slice(b"body");
    ///
    /// let (unverified, rest) = Delegation::<u32>::decode_prefix(&bytes).unwrap();
    /// assert_eq!(rest, b"body");
    /// assert_eq!(unverified.verify().unwrap().capability(), 7);
    /// ```
    ///
    /// [`decode_unverified`]: Delegation::decode_unverified
    pub fn decode_prefix(bytes: &[u8]) -> Result<(UnverifiedDelegation<C>, &[u8]), DecodeError> {
        match bytes.split_first() {
            None => Err(DecodeError::malformed("token is empty")),
            Some((0x01, _)) | Some((0x20, _)) => Err(e!(DecodeError::UnsupportedV1)),
            Some((&VERSION_2, mut rest)) => {
                let delegation = decode_v2(&mut rest)?;
                Ok((delegation, rest))
            }
            Some((v, _)) => Err(DecodeError::malformed(format!(
                "unknown version byte {:#x}",
                v
            ))),
        }
    }

    /// Decodes a delegation from a base32 string, verifying the signature and
    /// decoding the capability as `C`. See [`decode`](Delegation::decode).
    pub fn decode_string(s: &str) -> Result<Self, DecodeError> {
        let len = BASE32_LOWER_NOPAD
            .decode_len(s.len())
            .map_err(DecodeError::malformed)?;
        let mut bytes = SmallVec::<[u8; 192]>::new();
        bytes.resize(len, 0);
        let len = BASE32_LOWER_NOPAD
            .decode_mut(s.as_bytes(), &mut bytes)
            .map_err(|error| DecodeError::malformed(error.error))?;
        bytes.truncate(len);
        Self::decode(&bytes)
    }
}

/// Serializes the delegation as its byte encoding, or as a base32 string when
/// the format is human-readable. See [`Delegation::encode_into`].
impl<C> Serialize for Delegation<C> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.encode_string())
        } else {
            let mut bytes = SmallVec::<[u8; 192]>::new();
            self.encode_into(&mut bytes);
            serde_bytes::Bytes::new(&bytes).serialize(serializer)
        }
    }
}

/// See [`Delegation::decode`], which this forwards to.
impl<'de, C: CapabilityEncoding> Deserialize<'de> for Delegation<C> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let delegation = if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::decode_string(&s)
        } else {
            let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
            Self::decode(&bytes)
        };
        delegation.map_err(D::Error::custom)
    }
}

/// A decoded delegation whose signature is not verified yet.
///
/// [`Delegation::decode_unverified`] returns it. Its getters return values
/// that are not authenticated. [`verify`] turns it into a [`Delegation`], and
/// so does [`assume_verified`] for a signature checked before.
///
/// [`verify`]: UnverifiedDelegation::verify
/// [`assume_verified`]: UnverifiedDelegation::assume_verified
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnverifiedDelegation<C = OpaqueCapability>(Delegation<C>);

impl<C> UnverifiedDelegation<C> {
    /// Returns the signature, not verified.
    pub fn signature(&self) -> &Signature {
        self.0.signature()
    }

    /// Returns the public key of the issuer, not authenticated.
    pub fn issuer(&self) -> &VerifyingKey {
        self.0.issuer()
    }

    /// Returns the public key of the audience, not authenticated.
    pub fn audience(&self) -> &VerifyingKey {
        self.0.audience()
    }

    /// Returns the origin of the capability, not authenticated.
    pub fn capability_origin(&self) -> &CapabilityOrigin {
        self.0.capability_origin()
    }

    /// Returns the owner of the capability, not authenticated.
    ///
    /// Returns `None` for an auto-delegation, as
    /// [`Delegation::capability_owner`] does.
    pub fn capability_owner(&self) -> Option<&VerifyingKey> {
        self.0.capability_owner()
    }

    /// Returns when the delegation expires, not authenticated.
    pub fn expires(&self) -> &Expires {
        self.0.expires()
    }

    /// Returns the encoded capability bytes, not authenticated.
    pub fn capability_bytes(&self) -> &[u8] {
        self.0.capability_bytes()
    }

    /// Returns the message that the issuer signs.
    ///
    /// See [`Delegation::signed_message`].
    pub fn signed_message(&self) -> Vec<u8> {
        self.0.signed_message()
    }

    /// Verifies the signature and returns the delegation.
    ///
    /// The check is `verify_strict` of `ed25519-dalek`, as in
    /// [`Delegation::decode`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::InvalidSignature`] if the signature is invalid.
    pub fn verify(self) -> Result<Delegation<C>, DecodeError> {
        self.0
            .issuer
            .verify_strict(&self.0.message(), &self.0.signature)
            .map_err(|_| e!(DecodeError::InvalidSignature))?;
        Ok(self.0)
    }

    /// Returns the delegation without verifying its signature.
    ///
    /// Use it only for a delegation whose signature was verified before, for
    /// example one read back from a store that keeps only verified delegations,
    /// or one a cache of verified signatures knows.
    pub fn assume_verified(self) -> Delegation<C> {
        self.0
    }
}

impl<C: CapabilityEncoding> UnverifiedDelegation<C> {
    /// Decodes and returns the capability, not authenticated.
    pub fn capability(&self) -> C {
        self.0.capability()
    }
}

/// A delegation without its signature, for a signer outside this process.
///
/// A hardware token, an ssh-agent or an asynchronous prompt signs
/// [`signed_message`], and [`with_signature`] turns the result into a
/// [`Delegation`].
///
/// # Examples
///
/// ```
/// use ed25519_dalek::{Signer, SigningKey};
/// use rcan::{CapabilityOrigin, Expires, UnsignedDelegation};
///
/// let key = SigningKey::from_bytes(&[0u8; 32]);
/// let unsigned = UnsignedDelegation::new(
///     key.verifying_key(),
///     key.verifying_key(),
///     CapabilityOrigin::Issuer,
///     &7u32,
///     Expires::Never,
/// )
/// .unwrap();
/// let signature = key.sign(&unsigned.signed_message());
/// let delegation = unsigned.with_signature(signature).unwrap();
/// assert_eq!(delegation.capability(), 7);
/// ```
///
/// [`signed_message`]: UnsignedDelegation::signed_message
/// [`with_signature`]: UnsignedDelegation::with_signature
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedDelegation<C = OpaqueCapability>(Delegation<C>);

impl<C: CapabilityEncoding> UnsignedDelegation<C> {
    /// Returns the delegation of `capability` from `issuer` to `audience`, not signed yet.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::WeakKey`] for a key that [`Delegation::decode`] would refuse.
    pub fn new(
        issuer: VerifyingKey,
        audience: VerifyingKey,
        capability_origin: CapabilityOrigin,
        capability: &C,
        valid_until: Expires,
    ) -> Result<Self, DecodeError> {
        let delegation =
            Delegation::draft(issuer, audience, capability_origin, capability, valid_until);
        let owner = delegation.capability_owner().into_iter();
        for key in [&delegation.issuer, &delegation.audience]
            .into_iter()
            .chain(owner)
        {
            check_key(key)?;
        }
        Ok(Self(delegation))
    }
}

impl<C> UnsignedDelegation<C> {
    /// Returns the message the issuer signs.
    ///
    /// See [`Delegation::signed_message`].
    pub fn signed_message(&self) -> Vec<u8> {
        self.0.signed_message()
    }

    /// Verifies `signature` by the issuer and returns the signed delegation.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::InvalidSignature`] if the signature is invalid.
    pub fn with_signature(self, signature: Signature) -> Result<Delegation<C>, DecodeError> {
        UnverifiedDelegation(Delegation {
            signature,
            ..self.0
        })
        .verify()
    }
}

/// A capability as raw, uninterpreted bytes.
///
/// This is the default capability type of a [`Delegation`]: a delegation whose
/// capability is not (yet) known. Any byte string is a valid `OpaqueCapability`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpaqueCapability(SmallVec<[u8; 32]>);

impl OpaqueCapability {
    /// Returns the underlying capability bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl CapabilityEncoding for OpaqueCapability {
    fn encode_into(&self, out: &mut impl Extend<u8>) {
        out.extend(self.0.iter().copied());
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        Ok(Self(SmallVec::from_slice(bytes)))
    }
}

impl Capability for OpaqueCapability {
    fn permits(&self, other: &Self) -> bool {
        self == other
    }
}

/// Where a delegated capability comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CapabilityOrigin {
    /// The capability originates with the delegating principal itself.
    Issuer,
    /// The capability was previously granted by this root principal.
    Delegation(VerifyingKey),
    /// The capability may originate with any principal. See
    /// [`Delegation::auto_delegate`].
    Auto,
}

/// When a delegation expires.
///
/// Expiries are ordered, with [`Expires::Never`] after every moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, derive_more::Display)]
pub enum Expires {
    /// The delegation is valid until the given Unix timestamp (in seconds).
    #[display("{_0}")]
    At(u64),
    /// The delegation never expires.
    #[display("never")]
    Never,
}

impl Expires {
    /// Returns an expiry `duration` from now, or [`Expires::Never`] past the clock's range.
    pub fn valid_for(duration: Duration) -> Self {
        match SystemTime::now().checked_add(duration) {
            Some(time) => Self::until(time).unwrap_or(Self::At(0)),
            None => Self::Never,
        }
    }

    /// Returns an expiry at `time`, rounded down to a second, or `None` before the epoch.
    ///
    /// Rounding down keeps a delegation from outlasting the time it was asked for.
    pub fn until(time: SystemTime) -> Option<Self> {
        let since_epoch = time.duration_since(SystemTime::UNIX_EPOCH).ok()?;
        Some(Self::At(since_epoch.as_secs()))
    }

    /// Returns `true` if the delegation is still valid at `time`.
    ///
    /// Nothing is valid at a time before the epoch.
    pub fn is_valid_at(&self, time: SystemTime) -> bool {
        let Ok(since_epoch) = time.duration_since(SystemTime::UNIX_EPOCH) else {
            return false;
        };
        match self {
            Expires::Never => true,
            Expires::At(expiry) => *expiry >= since_epoch.as_secs(),
        }
    }
}

/// The authority that verifies an invocation.
///
/// An [`Authorizer`] holds the public key of the principal that first issued a
/// capability. `check_invocation_from` verifies that an invocation is backed by
/// an unexpired, unbroken chain of delegations originating from that principal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Authorizer {
    principal: VerifyingKey,
}

#[allow(clippy::result_large_err)]
impl Authorizer {
    /// Returns an authorizer for the given principal.
    pub fn new(principal: VerifyingKey) -> Self {
        Self { principal }
    }

    /// Verifies an invocation of `capability` by `invoker`, backed by
    /// `proof_chain`.
    ///
    /// The chain must start with the delegation issued by this authorizer's
    /// principal and end at `invoker`. Make sure the invoker signed and
    /// authenticated the message carrying `capability`; this method only
    /// checks the capability chain itself.
    ///
    /// # Examples
    ///
    /// ```
    /// use ed25519_dalek::SigningKey;
    /// use rcan::{Authorizer, Capability, Delegation, Expires};
    /// use serde::{Deserialize, Serialize};
    ///
    /// #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    /// enum Cap {
    ///     Read,
    ///     All,
    /// }
    ///
    /// impl Capability for Cap {
    ///     fn permits(&self, other: &Self) -> bool {
    ///         *self == Cap::All || self == other
    ///     }
    /// }
    ///
    /// let service = SigningKey::from_bytes(&[0u8; 32]);
    /// let alice = SigningKey::from_bytes(&[1u8; 32]);
    /// let grant = Delegation::issue(&service, alice.verifying_key(), &Cap::All, Expires::Never);
    ///
    /// Authorizer::new(service.verifying_key())
    ///     .check_invocation_from(alice.verifying_key(), Cap::Read, &[&grant])
    ///     .unwrap();
    /// ```
    pub fn check_invocation_from<C: Capability>(
        &self,
        invoker: VerifyingKey,
        capability: C,
        proof_chain: &[&Delegation<C>],
    ) -> Result<(), InvocationError> {
        self.check_invocation_from_at(SystemTime::now(), invoker, capability, proof_chain)
    }

    /// Like [`check_invocation_from`](Self::check_invocation_from), but evaluates
    /// expiry against an explicit time instead of "now".
    ///
    /// Opaque delegations are not checked directly; parse them into a typed
    /// delegation with
    /// [`try_with_capability_type`](Delegation::try_with_capability_type) first,
    /// then check them here.
    pub fn check_invocation_from_at<C: Capability>(
        &self,
        now: SystemTime,
        invoker: VerifyingKey,
        capability: C,
        proof_chain: &[&Delegation<C>],
    ) -> Result<(), InvocationError> {
        // The chain is checked back-to-front: it starts at the owner of the
        // capability and each delegation names the next issuer.
        let mut current_issuer = &self.principal;
        for proof in proof_chain {
            if proof.issuer() != current_issuer {
                return Err(e!(InvocationError::ChainBroken {
                    expected: *current_issuer,
                    found: *proof.issuer(),
                }));
            }
            if !proof.expires().is_valid_at(now) {
                return Err(e!(InvocationError::Expired {
                    expiry: *proof.expires(),
                }));
            }
            // Auto-delegations have no owner. The chain still has to start at the principal,
            // which makes it the owner.
            if proof
                .capability_owner()
                .is_some_and(|owner| owner != &self.principal)
            {
                return Err(e!(InvocationError::CapabilityOwnerMismatch {
                    authorizer: self.principal,
                }));
            }
            if !proof.capability().permits(&capability) {
                return Err(e!(InvocationError::NotPermitted));
            }
            current_issuer = proof.audience();
        }
        if &invoker != current_issuer {
            return Err(e!(InvocationError::InvokerMismatch {
                invoker,
                chain_end: *current_issuer,
            }));
        }
        Ok(())
    }
}

/// A capability that can be converted to and from its byte representation.
///
/// The bytes are what a [`Delegation`] stores and signs. You usually won't
/// implement this yourself: any [`Serialize`] + [`Deserialize`] type is
/// supported automatically.
pub trait CapabilityEncoding {
    /// Appends the bytes representing this capability inside a delegation to
    /// `out`.
    fn encode_into(&self, out: &mut impl Extend<u8>);

    /// Decodes a capability from its bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::WrongCapability`] if `bytes` is not a valid
    /// encoding of this capability.
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError>
    where
        Self: Sized;
}

struct ExtendRef<'a, T>(&'a mut T);

impl<T: Extend<u8>> Extend<u8> for ExtendRef<'_, T> {
    fn extend<I: IntoIterator<Item = u8>>(&mut self, iter: I) {
        self.0.extend(iter);
    }
}

impl<T: Serialize + DeserializeOwned> CapabilityEncoding for T {
    fn encode_into(&self, out: &mut impl Extend<u8>) {
        postcard::to_extend(self, ExtendRef(out)).expect("capability serializes");
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        match postcard::take_from_bytes::<Self>(bytes) {
            Ok((value, [])) => Ok(value),
            _ => Err(e!(DecodeError::WrongCapability)),
        }
    }
}

/// Errors produced when decoding a delegation.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum DecodeError {
    /// The input is malformed, with a reason.
    #[error("malformed token: {reason}")]
    Malformed { reason: String },
    /// The input is a legacy version-1 token, which this crate does not read.
    /// Re-encode it with an older rcan client first.
    #[error("rcan delegation version 1 not supported")]
    UnsupportedV1,
    /// The token's signature is invalid.
    #[error("signature verification failed")]
    InvalidSignature,
    /// A key of the token is of small order, so it would sign any message.
    #[error("key of small order")]
    WeakKey,
    /// The token's capability is not a valid encoding of the expected type.
    #[error("capability does not parse as the expected capability type")]
    WrongCapability,
}

impl DecodeError {
    /// Returns a [`DecodeError::Malformed`] with `reason`, for decoders of formats built on rcan.
    pub fn malformed(reason: impl std::fmt::Display) -> Self {
        e!(DecodeError::Malformed {
            reason: reason.to_string()
        })
    }
}

/// Errors produced while verifying an invocation.
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub enum InvocationError {
    /// The proof chain is broken: a delegation was issued by a different
    /// principal than the previous delegation was granted to.
    #[error(
        "expected proof to be issued by {}, but was issued by {}",
        data_encoding::HEXLOWER.encode(expected.as_bytes()),
        data_encoding::HEXLOWER.encode(found.as_bytes())
    )]
    ChainBroken {
        expected: VerifyingKey,
        found: VerifyingKey,
    },
    /// A delegation in the chain has expired.
    #[error("proof expired at {expiry}")]
    Expired { expiry: Expires },
    #[error(
        "proof is missing delegation for capability of {}",
        data_encoding::HEXLOWER.encode(authorizer.as_bytes())
    )]
    /// A delegation in the chain delegates a capability from a different owner.
    CapabilityOwnerMismatch { authorizer: VerifyingKey },
    /// No delegation in the chain permits the requested capability.
    #[error("capability not permitted")]
    NotPermitted,
    #[error(
        "expected delegation chain to end in the connection's owner {}, but the connection is authenticated by {} instead",
        data_encoding::HEXLOWER.encode(invoker.as_bytes()),
        data_encoding::HEXLOWER.encode(chain_end.as_bytes())
    )]
    /// The final audience in the chain does not match the invoker.
    InvokerMismatch {
        invoker: VerifyingKey,
        chain_end: VerifyingKey,
    },
}

/// The domain-separation tag distinguishing rcan delegations from other
/// ed25519-signed data. Exposed for applications that re-verify signatures.
pub const DST: &[u8] = b"rcan-2-delegation";

/// The version byte of a v2 delegation.
const VERSION_2: u8 = 0x02;

/// The longest varint encoding of a `u64`.
const MAX_VARINT_LEN: usize = 10;

/// The bits of a varint byte holding the value.
const VARINT_PAYLOAD: u8 = 0x7f;

/// The number of value bits in a varint byte.
const VARINT_PAYLOAD_BITS: u32 = 7;

/// The bit of a varint byte set when more bytes follow.
const VARINT_CONTINUES: u8 = 0x80;

pub(crate) const BASE32_LOWER_NOPAD: data_encoding::Encoding = data_encoding_macro::new_encoding!(
    symbols: "abcdefghijklmnopqrstuvwxyz234567",
);

fn encode_body<C>(delegation: &Delegation<C>, out: &mut impl Extend<u8>) {
    out.extend(delegation.issuer.as_bytes().iter().copied());
    out.extend(delegation.audience.as_bytes().iter().copied());
    match &delegation.capability_origin {
        CapabilityOrigin::Issuer => write_varint(0, out),
        CapabilityOrigin::Delegation(root) => {
            write_varint(1, out);
            out.extend(root.as_bytes().iter().copied());
        }
        CapabilityOrigin::Auto => write_varint(2, out),
    }
    match &delegation.valid_until {
        Expires::Never => write_varint(0, out),
        Expires::At(t) => {
            write_varint(1, out);
            write_varint(*t, out);
        }
    }
    write_varint(delegation.capability_bytes.len() as u64, out);
    out.extend(delegation.capability_bytes.iter().copied());
}

fn decode_v2<C: CapabilityEncoding>(
    buf: &mut &[u8],
) -> Result<UnverifiedDelegation<C>, DecodeError> {
    let delegation = decode_body::<C>(buf)?;
    let signature = Signature::from_bytes(take_chunk::<SIGNATURE_LENGTH>(buf)?);
    Ok(UnverifiedDelegation(Delegation {
        signature,
        ..delegation
    }))
}

fn decode_body<C: CapabilityEncoding>(buf: &mut &[u8]) -> Result<Delegation<C>, DecodeError> {
    let issuer = take_key(buf)?;
    let audience = take_key(buf)?;
    let capability_origin = match take_varint(buf)? {
        0 => CapabilityOrigin::Issuer,
        1 => CapabilityOrigin::Delegation(take_key(buf)?),
        2 => CapabilityOrigin::Auto,
        tag => {
            return Err(DecodeError::malformed(format!(
                "unknown capability origin tag {tag}"
            )));
        }
    };
    let valid_until = match take_varint(buf)? {
        0 => Expires::Never,
        1 => Expires::At(take_varint(buf)?),
        tag => return Err(DecodeError::malformed(format!("unknown expires tag {tag}"))),
    };
    let cap_len = usize::try_from(take_varint(buf)?)
        .map_err(|_| DecodeError::malformed("capability length overflow"))?;
    let cap_bytes = take_bytes(buf, cap_len)?;
    C::decode(cap_bytes)?;
    let capability_bytes = SmallVec::from_slice(cap_bytes);

    Ok(Delegation::new(
        issuer,
        audience,
        capability_origin,
        valid_until,
        capability_bytes,
        Signature::from_bytes(&[0u8; SIGNATURE_LENGTH]),
    ))
}

fn take_bytes<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], DecodeError> {
    let (head, rest) = buf
        .split_at_checked(n)
        .ok_or_else(|| DecodeError::malformed("payload is truncated"))?;
    *buf = rest;
    Ok(head)
}

fn take_chunk<'a, const N: usize>(buf: &mut &'a [u8]) -> Result<&'a [u8; N], DecodeError> {
    let Some((head, rest)) = buf.split_first_chunk() else {
        return Err(DecodeError::malformed("payload is truncated"));
    };
    *buf = rest;
    Ok(head)
}

fn take_key(buf: &mut &[u8]) -> Result<VerifyingKey, DecodeError> {
    let bytes = take_chunk::<32>(buf)?;
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| DecodeError::malformed("invalid key"))?;
    check_key(&key)?;
    Ok(key)
}

/// Refuses a key that is not the canonical encoding of its point, or of small order.
fn check_key(key: &VerifyingKey) -> Result<(), DecodeError> {
    if key.to_edwards().compress().as_bytes() != key.as_bytes() {
        return Err(DecodeError::malformed("non-canonical key"));
    }
    if key.is_weak() {
        return Err(e!(DecodeError::WeakKey));
    }
    Ok(())
}

/// Appends postcard's canonical varint encoding of `value` to `out`.
fn write_varint(mut value: u64, out: &mut impl Extend<u8>) {
    loop {
        let byte = (value & u64::from(VARINT_PAYLOAD)) as u8;
        value >>= VARINT_PAYLOAD_BITS;
        if value == 0 {
            out.extend([byte]);
            return;
        }
        out.extend([byte | VARINT_CONTINUES]);
    }
}

/// Takes one canonically postcard-encoded `u64` from the front of `buf`.
///
/// The input slice is advanced only on success. This rejects truncated,
/// overflowing, and non-minimal encodings without heap allocation.
fn take_varint(buf: &mut &[u8]) -> Result<u64, DecodeError> {
    let (value, _) = postcard::take_from_bytes::<u64>(buf)
        .map_err(|error| DecodeError::malformed(format!("invalid varint: {error}")))?;
    let mut canonical = SmallVec::<[u8; MAX_VARINT_LEN]>::new();
    write_varint(value, &mut canonical);
    let rest = buf
        .strip_prefix(canonical.as_slice())
        .ok_or_else(|| DecodeError::malformed("non-canonical varint"))?;
    *buf = rest;
    Ok(value)
}
