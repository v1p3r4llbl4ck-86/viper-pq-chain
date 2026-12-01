// SPDX-License-Identifier: Apache-2.0
//! Byte fields as CBOR byte strings.
//!
//! serde's derive writes a `Vec<u8>` as a sequence of integers. In CBOR
//! that is an array with one item per byte, and every byte above 23 takes
//! two: a 3 309-byte ML-DSA-65 signature becomes about 6 300 bytes on the
//! wire and on disk. A field marked `#[serde(with = "pqc_types::cbor_bytes")]`
//! is written as one CBOR byte string instead (major type 2): the bytes,
//! plus a length prefix of at most nine.
//!
//! Decoding is strict: a byte string, nothing else. The integer-array form
//! is refused, so a record has one encoding and a peer cannot re-encode a
//! valid frame into a second one with a different message id.
//!
//! * `cbor_bytes` — `Vec<u8>`
//! * `cbor_bytes::list` — `Vec<Vec<u8>>`
//! * `cbor_bytes::option` — `Option<Vec<u8>>`

use core::fmt;

use serde::de::{Deserializer, Error, Visitor};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    deserializer.deserialize_byte_buf(ByteStringVisitor)
}

struct ByteStringVisitor;

impl Visitor<'_> for ByteStringVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a CBOR byte string")
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
        Ok(v.to_vec())
    }

    fn visit_byte_buf<E: Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(v)
    }
}

/// One byte string, borrowed, for writing.
struct Borrowed<'a>(&'a [u8]);

impl Serialize for Borrowed<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(self.0)
    }
}

/// One byte string, owned, for reading.
struct Owned(Vec<u8>);

impl<'de> Deserialize<'de> for Owned {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize(deserializer).map(Owned)
    }
}

/// `Vec<Vec<u8>>` as an array of byte strings.
pub mod list {
    use super::{Borrowed, Owned};
    use serde::de::Deserializer;
    use serde::ser::Serializer;
    use serde::Deserialize;

    pub fn serialize<S: Serializer>(items: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(items.iter().map(|item| Borrowed(item)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let items = Vec::<Owned>::deserialize(deserializer)?;
        Ok(items.into_iter().map(|item| item.0).collect())
    }
}

/// `Option<Vec<u8>>` as a byte string or null.
pub mod option {
    use super::{Borrowed, Owned};
    use serde::de::Deserializer;
    use serde::ser::Serializer;
    use serde::{Deserialize, Serialize};

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_deref().map(Borrowed).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Ok(Option::<Owned>::deserialize(deserializer)?.map(|item| item.0))
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Compact {
        #[serde(with = "super")]
        one: Vec<u8>,
        #[serde(with = "super::list")]
        many: Vec<Vec<u8>>,
        #[serde(with = "super::option")]
        maybe: Option<Vec<u8>>,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Plain {
        one: Vec<u8>,
        many: Vec<Vec<u8>>,
        maybe: Option<Vec<u8>>,
    }

    fn encode<T: Serialize>(value: &T) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::into_writer(value, &mut out).expect("encode");
        out
    }

    #[test]
    fn a_byte_field_costs_its_length_plus_a_prefix() {
        // 0xFF everywhere: the worst case of the integer-array form.
        let signature = vec![0xFF; 3309];
        let compact = encode(&Compact {
            one: signature.clone(),
            many: vec![],
            maybe: None,
        });
        let plain = encode(&Plain {
            one: signature,
            many: vec![],
            maybe: None,
        });
        assert!(
            compact.len() < 3309 + 32,
            "byte string: {} bytes",
            compact.len()
        );
        assert!(
            plain.len() > 2 * 3309,
            "integer array: {} bytes",
            plain.len()
        );
    }

    #[test]
    fn every_shape_round_trips() {
        for maybe in [None, Some(vec![]), Some(vec![7u8; 40])] {
            let value = Compact {
                one: (0..=255).collect(),
                many: vec![vec![], vec![1, 2, 3], vec![0x18; 300]],
                maybe,
            };
            let back: Compact = ciborium::from_reader(encode(&value).as_slice()).expect("decode");
            assert_eq!(back, value);
        }
    }

    #[test]
    fn the_integer_array_form_is_refused() {
        let legacy = encode(&Plain {
            one: vec![1, 2, 3],
            many: vec![],
            maybe: None,
        });
        assert!(ciborium::from_reader::<Compact, _>(legacy.as_slice()).is_err());
        let legacy_list = encode(&Plain {
            one: vec![],
            many: vec![vec![1, 2, 3]],
            maybe: None,
        });
        // `one` empty encodes as an empty array, not an empty byte string.
        assert!(ciborium::from_reader::<Compact, _>(legacy_list.as_slice()).is_err());
    }
}
