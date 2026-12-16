//! Serde for v3 public keys, as their bytes.

use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};

use super::PublicKey;

/// Serializes the key as [`PublicKey::encode`] writes it.
impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.encode()).serialize(serializer)
    }
}

/// Deserializes the key with [`PublicKey::decode`].
impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
        Self::decode(&bytes).map_err(D::Error::custom)
    }
}
