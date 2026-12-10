// SPDX-License-Identifier: Apache-2.0
//! Classical keys of validators — ADR-088, SPEC-VAL-001 §4.7.
//!
//! From rules version 6 a validator signs consensus messages with a
//! composite signature: its ML-DSA-65 consensus key and an ECDSA P-384 key
//! (`pqc_crypto::composite`). The P-384 public key is registered on chain
//! with `ValidatorRegisterClassicalKey` (`MsgType` `0x0406`, valid from
//! rules version 5) and kept next to the validator record, one per
//! operator.
//!
//! The registration carries a proof: a composite signature, made with the
//! validator's current ML-DSA consensus key **and** the P-384 key being
//! registered, over [`classical_key_registration_preimage`]. One signature
//! says two things: who holds the consensus key wants this classical key
//! (so the holder of the operator account alone cannot swap it), and who
//! registers the classical key holds its secret (so nobody registers
//! somebody else's key).

use ciborium::value::Value;
use pqc_crypto::AlgId;

use crate::{account::Address, ForkDigest};

/// Domain tag of the registration proof.
pub const CLASSICAL_KEY_REGISTRATION_DOMAIN: &[u8] = b"VIPER-VALIDATOR-CLASSICAL-KEY-V1";

/// The classical key of a validator, as kept in state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorClassicalKey {
    /// Operator address of the validator.
    pub operator: [u8; 32],
    /// The composite algorithm this key is the classical half of.
    pub composite_alg_id: AlgId,
    /// ECDSA P-384 public key: 97 bytes, uncompressed (`0x04 || x || y`).
    pub classical_pk: Vec<u8>,
    /// Height of the block that registered it.
    pub registered_at_height: u64,
    /// Keys this one replaced, oldest first, each with the height of the
    /// block that replaced it. Kept for as long as a vote signed with them
    /// can still be shown in equivocation evidence, so that replacing the
    /// key does not put a double vote out of reach.
    pub retired: Vec<(Vec<u8>, u64)>,
}

/// How many replaced keys a validator may have on record at once. A
/// replacement beyond it is refused until the oldest has aged out.
pub const MAX_RETIRED_CLASSICAL_KEYS: usize = 4;

/// Payload of `ValidatorRegisterClassicalKey`. CBOR map, integer keys in
/// ascending order, all required, no others:
/// - 1: `composite_alg_id` (uint / u16): `0x0030`
/// - 2: `classical_pk` (bstr, 97 bytes)
/// - 3: `proof` (bstr, 3 405 bytes): composite signature over
///   [`classical_key_registration_preimage`]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterClassicalKeyPayload {
    pub composite_alg_id: u16,
    pub classical_pk: Vec<u8>,
    pub proof: Vec<u8>,
}

impl RegisterClassicalKeyPayload {
    /// Deterministic CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        let map = Value::Map(vec![
            (
                Value::Integer(1i64.into()),
                Value::Integer(u64::from(self.composite_alg_id).into()),
            ),
            (
                Value::Integer(2i64.into()),
                Value::Bytes(self.classical_pk.clone()),
            ),
            (
                Value::Integer(3i64.into()),
                Value::Bytes(self.proof.clone()),
            ),
        ]);
        let mut out = Vec::new();
        // Writing to a `Vec` cannot fail.
        let _ = ciborium::ser::into_writer(&map, &mut out);
        out
    }

    /// Strict decoding: the three fields, each once, in ascending order,
    /// nothing else, and no bytes after the map.
    pub fn decode(payload: &[u8]) -> Result<Self, String> {
        let value: Value =
            ciborium::de::from_reader(payload).map_err(|e| format!("CBOR parse error: {e}"))?;
        let Value::Map(entries) = value else {
            return Err("payload must be a CBOR map".into());
        };
        let [(k1, v1), (k2, v2), (k3, v3)] = entries.as_slice() else {
            return Err("payload must have exactly the fields 1, 2, 3".into());
        };
        let key_is = |k: &Value, n: i64| matches!(k, Value::Integer(i) if *i == n.into());
        if !(key_is(k1, 1) && key_is(k2, 2) && key_is(k3, 3)) {
            return Err("payload fields must be 1, 2, 3 in this order".into());
        }
        let composite_alg_id = match v1 {
            Value::Integer(i) => u16::try_from(i128::from(*i))
                .map_err(|_| "composite_alg_id must fit in 16 bits".to_string())?,
            _ => return Err("composite_alg_id must be an integer".into()),
        };
        let (Value::Bytes(classical_pk), Value::Bytes(proof)) = (v2, v3) else {
            return Err("classical_pk and proof must be byte strings".into());
        };
        let decoded = Self {
            composite_alg_id,
            classical_pk: classical_pk.clone(),
            proof: proof.clone(),
        };
        // One encoding per payload: what was sent is what this encoder writes.
        if decoded.encode() != payload {
            return Err("payload is not in the canonical encoding".into());
        }
        Ok(decoded)
    }
}

/// What the registration proof signs: a 32-byte digest binding the network
/// (`fork_digest`), the validator (`operator`), its current ML-DSA
/// consensus key and the classical key being registered. A proof made for
/// one validator, one consensus key or one network is not a proof for
/// another.
pub fn classical_key_registration_preimage(
    fork_digest: &ForkDigest,
    operator: &Address,
    composite_alg_id: u16,
    consensus_pk: &[u8],
    classical_pk: &[u8],
) -> Vec<u8> {
    let mut hasher = pqc_crypto::TaggedHasher::new(CLASSICAL_KEY_REGISTRATION_DOMAIN);
    hasher.push_chunk(fork_digest.as_bytes());
    hasher.push_chunk(&operator.0);
    hasher.push_chunk(&composite_alg_id.to_be_bytes());
    hasher.push_u64(consensus_pk.len() as u64);
    hasher.push_chunk(consensus_pk);
    hasher.push_u64(classical_pk.len() as u64);
    hasher.push_chunk(classical_pk);
    hasher.finish().to_vec()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn payload() -> RegisterClassicalKeyPayload {
        RegisterClassicalKeyPayload {
            composite_alg_id: 0x0030,
            classical_pk: vec![0x04; 97],
            proof: vec![0xAB; 3_405],
        }
    }

    #[test]
    fn the_payload_round_trips() {
        let p = payload();
        assert_eq!(RegisterClassicalKeyPayload::decode(&p.encode()).unwrap(), p);
    }

    #[test]
    fn anything_but_the_canonical_three_fields_is_refused() {
        let good = payload().encode();
        // Trailing bytes.
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(RegisterClassicalKeyPayload::decode(&trailing).is_err());
        // Truncated.
        assert!(RegisterClassicalKeyPayload::decode(&good[..good.len() - 1]).is_err());
        // Not a map.
        assert!(RegisterClassicalKeyPayload::decode(&[0x01]).is_err());
        assert!(RegisterClassicalKeyPayload::decode(&[]).is_err());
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
        let alg = || Value::Integer(0x0030.into());
        let pk = || Value::Bytes(vec![0x04; 97]);
        let proof = || Value::Bytes(vec![0xAB; 3_405]);
        // A field missing, one too many, out of order, of the wrong type.
        assert!(RegisterClassicalKeyPayload::decode(&encode(vec![(1, alg()), (2, pk())])).is_err());
        assert!(RegisterClassicalKeyPayload::decode(&encode(vec![
            (1, alg()),
            (2, pk()),
            (3, proof()),
            (4, pk())
        ]))
        .is_err());
        assert!(RegisterClassicalKeyPayload::decode(&encode(vec![
            (2, pk()),
            (1, alg()),
            (3, proof())
        ]))
        .is_err());
        assert!(RegisterClassicalKeyPayload::decode(&encode(vec![
            (1, pk()),
            (2, pk()),
            (3, proof())
        ]))
        .is_err());
        assert!(RegisterClassicalKeyPayload::decode(&encode(vec![
            (1, Value::Integer(0x1_0000.into())),
            (2, pk()),
            (3, proof())
        ]))
        .is_err());
        assert!(RegisterClassicalKeyPayload::decode(&encode(vec![
            (1, alg()),
            (2, Value::Text("pk".into())),
            (3, proof())
        ]))
        .is_err());
    }

    #[test]
    fn the_proof_preimage_binds_network_validator_and_both_keys() {
        let digest = ForkDigest([1, 2, 3, 4]);
        let operator = Address([7; 32]);
        let base =
            classical_key_registration_preimage(&digest, &operator, 0x0030, &[1; 1_952], &[4; 97]);
        assert_eq!(base.len(), 32);
        let others = [
            classical_key_registration_preimage(
                &ForkDigest([1, 2, 3, 5]),
                &operator,
                0x0030,
                &[1; 1_952],
                &[4; 97],
            ),
            classical_key_registration_preimage(
                &digest,
                &Address([8; 32]),
                0x0030,
                &[1; 1_952],
                &[4; 97],
            ),
            classical_key_registration_preimage(&digest, &operator, 0x0031, &[1; 1_952], &[4; 97]),
            classical_key_registration_preimage(&digest, &operator, 0x0030, &[2; 1_952], &[4; 97]),
            classical_key_registration_preimage(&digest, &operator, 0x0030, &[1; 1_952], &[5; 97]),
            // The boundary between the two keys is part of what is signed.
            classical_key_registration_preimage(&digest, &operator, 0x0030, &[1; 1_951], &{
                let mut pk = vec![1u8];
                pk.extend_from_slice(&[4; 97]);
                pk
            }),
        ];
        for other in others {
            assert_ne!(other, base);
        }
    }
}
