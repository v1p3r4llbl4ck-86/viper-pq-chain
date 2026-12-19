// SPDX-License-Identifier: Apache-2.0
//! Release declarations of validators — ADR-098.
//!
//! A release of the node software is an object attestation of its folder
//! by a release publisher (ADR-097). From rules version 10 a validator
//! declares on the chain which release it runs with
//! `ValidatorDeclareRelease` (`MsgType` `0x0407`): the attestation of the
//! release folder and the tree steps that lead from that folder to the
//! `pqcd` binary. The chain checks both and keeps, per validator, the
//! attestation, the imprint of the binary and the height of the
//! declaration ([`ReleaseDeclaration`]).

use ciborium::value::Value;

use crate::{
    attestation::AttestationId,
    imprint::{Imprint, ObjectKind, ProofStep, MAX_PROOF_STEPS, MAX_STEP_SIBLINGS},
};

/// Blocks a declaration stays valid after its attestation was revoked or
/// expired (ADR-098 §3): the time to install and declare the next release.
pub const RELEASE_GRACE_BLOCKS: u64 = 1_440;

/// The name the last step of a declaration must reach: the node binary.
pub const RELEASE_BINARY_NAME: &str = "pqcd";

/// A validator's declaration of the release it runs, as kept in state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseDeclaration {
    /// Operator address of the validator.
    pub validator: [u8; 32],
    /// The attestation of the release folder.
    pub attestation_id: AttestationId,
    /// Imprint of the `pqcd` binary inside that folder.
    pub binary_imprint: Imprint,
    /// Height of the block that recorded the declaration.
    pub declared_at_height: u64,
}

/// Payload of `ValidatorDeclareRelease`. CBOR map, integer keys in
/// ascending order, both required, no others:
/// - 1: `attestation_id` (bstr, 32 bytes)
/// - 2: `steps` (array of 1 to [`MAX_PROOF_STEPS`] tree steps, from the
///   release folder down to the binary)
///
/// A tree step is the array `[count, index, name, kind, imprint, siblings]`:
/// `count` and `index` uint, `name` tstr, `kind` uint (1 blob, 2 tree, as
/// in an entry leaf), `imprint` bstr of 48 bytes, `siblings` an array of at
/// most [`MAX_STEP_SIBLINGS`] bstr of 48 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclareReleasePayload {
    pub attestation_id: AttestationId,
    /// Tree steps only ([`ProofStep::Tree`]); a chunk step does not encode.
    pub steps: Vec<ProofStep>,
}

fn kind_from_u8(raw: u8) -> Option<ObjectKind> {
    [ObjectKind::Blob, ObjectKind::Tree]
        .into_iter()
        .find(|kind| kind.as_u8() == raw)
}

fn step_value(step: &ProofStep) -> Option<Value> {
    let ProofStep::Tree {
        count,
        index,
        name,
        kind,
        imprint,
        siblings,
    } = step
    else {
        return None;
    };
    Some(Value::Array(vec![
        Value::Integer((*count).into()),
        Value::Integer((*index).into()),
        Value::Text(name.clone()),
        Value::Integer(kind.as_u8().into()),
        Value::Bytes(imprint.to_vec()),
        Value::Array(
            siblings
                .iter()
                .map(|sibling| Value::Bytes(sibling.to_vec()))
                .collect(),
        ),
    ]))
}

fn imprint_of(value: &Value, what: &str) -> Result<Imprint, String> {
    match value {
        Value::Bytes(bytes) => {
            Imprint::try_from(bytes.as_slice()).map_err(|_| format!("{what} must be 48 bytes"))
        }
        _ => Err(format!("{what} must be a byte string")),
    }
}

fn u64_of(value: &Value, what: &str) -> Result<u64, String> {
    match value {
        Value::Integer(i) => {
            u64::try_from(i128::from(*i)).map_err(|_| format!("{what} must fit in 64 bits"))
        }
        _ => Err(format!("{what} must be an integer")),
    }
}

fn step_of(value: &Value) -> Result<ProofStep, String> {
    let Value::Array(fields) = value else {
        return Err("a step must be an array".into());
    };
    let [count, index, name, kind, imprint, siblings] = fields.as_slice() else {
        return Err("a step has exactly six fields".into());
    };
    let Value::Text(name) = name else {
        return Err("a step name must be a text string".into());
    };
    let kind = u8::try_from(u64_of(kind, "a step kind")?)
        .ok()
        .and_then(kind_from_u8)
        .ok_or_else(|| "a step kind must be 1 (blob) or 2 (tree)".to_string())?;
    let Value::Array(siblings) = siblings else {
        return Err("step siblings must be an array".into());
    };
    if siblings.len() > MAX_STEP_SIBLINGS {
        return Err(format!(
            "a step has at most {MAX_STEP_SIBLINGS} siblings, got {}",
            siblings.len()
        ));
    }
    Ok(ProofStep::Tree {
        count: u64_of(count, "a step count")?,
        index: u64_of(index, "a step index")?,
        name: name.clone(),
        kind,
        imprint: imprint_of(imprint, "a step imprint")?,
        siblings: siblings
            .iter()
            .map(|sibling| imprint_of(sibling, "a sibling"))
            .collect::<Result<_, _>>()?,
    })
}

impl DeclareReleasePayload {
    /// Deterministic CBOR encoding. `None` when a step is not a tree step
    /// or the bounds are exceeded: such a payload has no encoding.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.steps.is_empty() || self.steps.len() > MAX_PROOF_STEPS {
            return None;
        }
        let steps = self
            .steps
            .iter()
            .map(|step| match step {
                ProofStep::Tree { siblings, .. } if siblings.len() <= MAX_STEP_SIBLINGS => {
                    step_value(step)
                }
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        let map = Value::Map(vec![
            (
                Value::Integer(1i64.into()),
                Value::Bytes(self.attestation_id.0.to_vec()),
            ),
            (Value::Integer(2i64.into()), Value::Array(steps)),
        ]);
        let mut out = Vec::new();
        // Writing to a `Vec` cannot fail.
        let _ = ciborium::ser::into_writer(&map, &mut out);
        Some(out)
    }

    /// Strict decoding: the two fields, each once, in ascending order,
    /// nothing else, within the bounds, and no bytes after the map.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let value: Value =
            ciborium::de::from_reader(payload).map_err(|e| format!("CBOR parse error: {e}"))?;
        let Value::Map(entries) = value else {
            return Err("payload must be a CBOR map".into());
        };
        let [(k1, v1), (k2, v2)] = entries.as_slice() else {
            return Err("payload must have exactly the fields 1, 2".into());
        };
        let key_is = |k: &Value, n: i64| matches!(k, Value::Integer(i) if *i == n.into());
        if !(key_is(k1, 1) && key_is(k2, 2)) {
            return Err("payload fields must be 1, 2 in this order".into());
        }
        let attestation_id = match v1 {
            Value::Bytes(bytes) => <[u8; 32]>::try_from(bytes.as_slice())
                .map(AttestationId)
                .map_err(|_| "attestation_id must be 32 bytes".to_string())?,
            _ => return Err("attestation_id must be a byte string".into()),
        };
        let Value::Array(steps) = v2 else {
            return Err("steps must be an array".into());
        };
        if steps.is_empty() || steps.len() > MAX_PROOF_STEPS {
            return Err(format!(
                "steps must be 1 to {MAX_PROOF_STEPS}, got {}",
                steps.len()
            ));
        }
        let decoded = Self {
            attestation_id,
            steps: steps.iter().map(step_of).collect::<Result<_, _>>()?,
        };
        // One encoding per payload: what was sent is what this encoder writes.
        if decoded.encode().as_deref() != Some(payload) {
            return Err("payload is not in the canonical encoding".into());
        }
        Ok(decoded)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::imprint::{Blob, Entry, Tree};

    fn payload() -> DeclareReleasePayload {
        let binary = Blob::of(b"a node binary");
        let tree = Tree::new(vec![
            Entry {
                name: "pqcd".into(),
                kind: ObjectKind::Blob,
                imprint: binary.imprint(),
            },
            Entry {
                name: "SHA256SUMS".into(),
                kind: ObjectKind::Blob,
                imprint: Blob::of(b"sums").imprint(),
            },
        ])
        .unwrap();
        DeclareReleasePayload {
            attestation_id: AttestationId([7; 32]),
            steps: vec![tree.entry_step("pqcd").unwrap()],
        }
    }

    #[test]
    fn the_payload_round_trips() {
        let p = payload();
        assert_eq!(
            DeclareReleasePayload::decode(&p.encode().unwrap()).unwrap(),
            p
        );
    }

    #[test]
    fn a_chunk_step_or_no_step_has_no_encoding() {
        let mut p = payload();
        p.steps.push(ProofStep::Chunk {
            size: 1,
            index: 0,
            siblings: vec![],
        });
        assert!(p.encode().is_none());
        p.steps.clear();
        assert!(p.encode().is_none());
    }

    #[test]
    fn anything_but_the_canonical_payload_is_refused() {
        let good = payload().encode().unwrap();
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(DeclareReleasePayload::decode(&trailing).is_err());
        assert!(DeclareReleasePayload::decode(&good[..good.len() - 1]).is_err());
        assert!(DeclareReleasePayload::decode(&[]).is_err());
        let encode = |entries: Vec<(i64, Value)>| {
            let map = Value::Map(
                entries
                    .into_iter()
                    .map(|(k, v)| (Value::Integer(k.into()), v))
                    .collect(),
            );
            let mut out = Vec::new();
            ciborium::ser::into_writer(&map, &mut out).unwrap();
            out
        };
        let id = || Value::Bytes(vec![7; 32]);
        let step = || step_value(&payload().steps[0]).unwrap();
        // Field missing, out of order, an extra one, a short id.
        assert!(DeclareReleasePayload::decode(&encode(vec![(1, id())])).is_err());
        assert!(DeclareReleasePayload::decode(&encode(vec![
            (2, Value::Array(vec![step()])),
            (1, id())
        ]))
        .is_err());
        assert!(DeclareReleasePayload::decode(&encode(vec![
            (1, id()),
            (2, Value::Array(vec![step()])),
            (3, id())
        ]))
        .is_err());
        assert!(DeclareReleasePayload::decode(&encode(vec![
            (1, Value::Bytes(vec![7; 31])),
            (2, Value::Array(vec![step()]))
        ]))
        .is_err());
        // Too many steps, too many siblings, an unknown kind.
        assert!(DeclareReleasePayload::decode(&encode(vec![
            (1, id()),
            (2, Value::Array(vec![step(); MAX_PROOF_STEPS + 1]))
        ]))
        .is_err());
        let mut wide = payload();
        if let ProofStep::Tree { siblings, .. } = &mut wide.steps[0] {
            *siblings = vec![[0; 48]; MAX_STEP_SIBLINGS + 1];
        }
        assert!(wide.encode().is_none());
        let Value::Array(mut fields) = step() else {
            unreachable!()
        };
        fields[3] = Value::Integer(3.into());
        assert!(DeclareReleasePayload::decode(&encode(vec![
            (1, id()),
            (2, Value::Array(vec![Value::Array(fields)]))
        ]))
        .is_err());
    }
}
