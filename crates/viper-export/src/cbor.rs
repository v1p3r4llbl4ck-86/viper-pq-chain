// SPDX-License-Identifier: Apache-2.0
//! CBOR (RFC 8949) as COSE needs it: values written and read in the
//! deterministic encoding of section 4.2.1 — integers and lengths on the
//! fewest bytes, definite lengths, map keys in the bytewise order of their
//! encoding, no key twice.

use ciborium::value::Value;

/// The encoding of a value. Maps are written in the order they hold:
/// [`map`] puts them in the deterministic one.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    // Writing to a `Vec` cannot fail, and every value built here is
    // serializable; an empty output would fail every later check.
    if ciborium::ser::into_writer(value, &mut out).is_err() {
        out.clear();
    }
    out
}

/// A map with its entries in deterministic order.
pub fn map(mut entries: Vec<(Value, Value)>) -> Value {
    entries.sort_by_cached_key(|(key, _)| encode(key));
    Value::Map(entries)
}

pub fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

pub fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

pub fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// Read one value that is in deterministic encoding and is all of `data`.
pub fn decode(data: &[u8], what: &str) -> Result<Value, String> {
    let value: Value =
        ciborium::de::from_reader(data).map_err(|e| format!("{what}: not CBOR ({e})"))?;
    check_maps(&value, what)?;
    if encode(&value) != data {
        return Err(format!(
            "{what}: not in deterministic encoding (RFC 8949 section 4.2.1), or followed by \
             other bytes"
        ));
    }
    Ok(value)
}

fn check_maps(value: &Value, what: &str) -> Result<(), String> {
    match value {
        Value::Map(entries) => {
            let keys: Vec<Vec<u8>> = entries.iter().map(|(key, _)| encode(key)).collect();
            if keys.windows(2).any(|pair| pair.first() >= pair.get(1)) {
                return Err(format!(
                    "{what}: a map whose keys are not in deterministic order, or has one twice"
                ));
            }
            entries.iter().try_for_each(|(key, item)| {
                check_maps(key, what)?;
                check_maps(item, what)
            })
        }
        Value::Array(items) => items.iter().try_for_each(|item| check_maps(item, what)),
        Value::Tag(_, inner) => check_maps(inner, what),
        _ => Ok(()),
    }
}

/// The entry of a map under an integer key.
pub fn get(entries: &[(Value, Value)], key: i64) -> Option<&Value> {
    entries
        .iter()
        .find(|(k, _)| {
            k.as_integer()
                .is_some_and(|i| i128::from(i) == i128::from(key))
        })
        .map(|(_, value)| value)
}

/// The entry of a map under a text key.
pub fn get_text<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, value)| value)
}

/// A value as an `i64`.
pub fn as_i64(value: &Value) -> Option<i64> {
    value
        .as_integer()
        .and_then(|i| i64::try_from(i128::from(i)).ok())
}
