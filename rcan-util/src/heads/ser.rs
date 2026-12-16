//! Serde for signer heads, as their bytes.

use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};

use super::SignerHead;

/// Serializes the head as [`SignerHead::encode`] writes it.
impl Serialize for SignerHead {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_bytes::Bytes::new(&self.encode()).serialize(serializer)
    }
}

/// Deserializes the head with [`SignerHead::decode`].
impl<'de> Deserialize<'de> for SignerHead {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(deserializer)?;
        Self::decode(&bytes).map_err(D::Error::custom)
    }
}
