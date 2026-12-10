// SPDX-License-Identifier: Apache-2.0
//! `attestation_create_lt` payload — the long-lived attestation profile
//! (ADR-074, SPEC-OPS-001 §6.4).
//!
//! A long-lived attestation is an attestation with two differences: its
//! fingerprint is at least 384 bits and names its algorithm, and it is signed
//! twice — the envelope signature (ML-DSA, Category 3 or higher) and a
//! co-signature carried in this payload (SLH-DSA), both by keys of the sender
//! account. It is valid only if both verify.
//!
//! The codec lives here, not next to the state transition, because two crates
//! need it: `pqc-tx` verifies the co-signature while validating the envelope,
//! `pqc-state` writes the record.

use ciborium::value::Value;
use pqc_crypto::AlgId;

use crate::{account::Address, attestation::FingerprintAlg, fork::ForkDigest};

/// Domain separator of the co-signature preimage.
pub const COSIG_DOMAIN: &[u8] = b"VIPER-ATTEST-LT-COSIG-V1";

/// Decoded `attestation_create_lt` payload.
///
/// | key | field | type |
/// |---|---|---|
/// | 1 | `subject` | bstr(32) |
/// | 2 | `attestation_type` | uint (u16) |
/// | 3 | `fingerprint_alg` | uint (u8), see [`FingerprintAlg`] |
/// | 4 | `fingerprint` | bstr(48 or 64), the length `fingerprint_alg` produces |
/// | 5 | `schema_id` | bstr(32) |
/// | 6 | `metadata_hash` | bstr(32), optional |
/// | 7 | `expires_at_height` | uint (u64), optional |
/// | 8 | `cosig_alg_id` | uint (u16) |
/// | 9 | `cosig_key_version` | uint (u32) |
/// | 10 | `cosignature` | bstr |
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationCreateLtPayload {
    pub subject: [u8; 32],
    pub attestation_type: u16,
    pub fingerprint_alg: FingerprintAlg,
    pub fingerprint: Vec<u8>,
    pub schema_id: [u8; 32],
    pub metadata_hash: Option<[u8; 32]>,
    pub expires_at_height: Option<u64>,
    pub cosig_alg_id: AlgId,
    pub cosig_key_version: u32,
    pub cosignature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LtPayloadError {
    #[error("payload is not a CBOR map with integer keys")]
    NotAMap,
    #[error("field {0} is missing")]
    Missing(u8),
    #[error("field {0} has the wrong type or range")]
    BadField(u8),
    #[error("unknown payload key {0}")]
    UnknownKey(i128),
    #[error("payload key {0} appears twice")]
    DuplicateKey(u8),
    #[error("fingerprint_alg {0} is not a long-lived fingerprint algorithm")]
    UnknownFingerprintAlg(u64),
    #[error("fingerprint is {got} bytes, {alg:?} produces {expected}")]
    FingerprintLength {
        alg: FingerprintAlg,
        expected: usize,
        got: usize,
    },
    #[error("cosig_alg_id 0x{0:04x} is not a known algorithm")]
    UnknownCosigAlg(u16),
    #[error("cosignature is empty")]
    EmptyCosignature,
}

/// Signature algorithms a co-signature may use: the hash-based set ADR-045
/// already admits for archival evidence.
pub fn is_cosig_alg(alg: AlgId) -> bool {
    alg.allowed_for_archival()
}

/// Signature algorithms the envelope of a long-lived attestation may use:
/// ML-DSA at NIST Category 3 or higher.
pub fn is_lt_envelope_alg(alg: AlgId) -> bool {
    matches!(alg, AlgId::MlDsa65 | AlgId::MlDsa87)
}

impl AttestationCreateLtPayload {
    pub fn decode(payload: &[u8]) -> Result<Self, LtPayloadError> {
        let value: Value = ciborium::from_reader(payload).map_err(|_| LtPayloadError::NotAMap)?;
        let Value::Map(map) = value else {
            return Err(LtPayloadError::NotAMap);
        };

        let mut slots: [Option<Value>; 11] = Default::default();
        for (key, value) in map {
            let Value::Integer(key) = key else {
                return Err(LtPayloadError::NotAMap);
            };
            let key = i128::from(key);
            let idx = match u8::try_from(key) {
                Ok(k @ 1..=10) => k,
                _ => return Err(LtPayloadError::UnknownKey(key)),
            };
            let slot = slots
                .get_mut(usize::from(idx))
                .ok_or(LtPayloadError::UnknownKey(key))?;
            if slot.is_some() {
                return Err(LtPayloadError::DuplicateKey(idx));
            }
            *slot = Some(value);
        }
        let mut take = |idx: u8| slots.get_mut(usize::from(idx)).and_then(Option::take);

        let subject = hash32(take(1), 1)?.ok_or(LtPayloadError::Missing(1))?;
        let attestation_type = uint(take(2), 2)?
            .ok_or(LtPayloadError::Missing(2))
            .and_then(|v| u16::try_from(v).map_err(|_| LtPayloadError::BadField(2)))?;
        let alg_raw = uint(take(3), 3)?.ok_or(LtPayloadError::Missing(3))?;
        let fingerprint_alg = u8::try_from(alg_raw)
            .ok()
            .and_then(FingerprintAlg::from_u8)
            .ok_or(LtPayloadError::UnknownFingerprintAlg(alg_raw))?;
        let fingerprint = bytes(take(4), 4)?.ok_or(LtPayloadError::Missing(4))?;
        if fingerprint.len() != fingerprint_alg.digest_len() {
            return Err(LtPayloadError::FingerprintLength {
                alg: fingerprint_alg,
                expected: fingerprint_alg.digest_len(),
                got: fingerprint.len(),
            });
        }
        let schema_id = hash32(take(5), 5)?.ok_or(LtPayloadError::Missing(5))?;
        let metadata_hash = hash32(take(6), 6)?;
        let expires_at_height = uint(take(7), 7)?;
        let cosig_raw = uint(take(8), 8)?
            .ok_or(LtPayloadError::Missing(8))
            .and_then(|v| u16::try_from(v).map_err(|_| LtPayloadError::BadField(8)))?;
        let cosig_alg_id =
            AlgId::from_u16(cosig_raw).ok_or(LtPayloadError::UnknownCosigAlg(cosig_raw))?;
        let cosig_key_version = uint(take(9), 9)?
            .ok_or(LtPayloadError::Missing(9))
            .and_then(|v| u32::try_from(v).map_err(|_| LtPayloadError::BadField(9)))?;
        let cosignature = bytes(take(10), 10)?.ok_or(LtPayloadError::Missing(10))?;
        if cosignature.is_empty() {
            return Err(LtPayloadError::EmptyCosignature);
        }

        Ok(Self {
            subject,
            attestation_type,
            fingerprint_alg,
            fingerprint,
            schema_id,
            metadata_hash,
            expires_at_height,
            cosig_alg_id,
            cosig_key_version,
            cosignature,
        })
    }

    /// Deterministic CBOR encoding (integer keys in ascending order, optional
    /// fields omitted when absent).
    pub fn encode(&self) -> Vec<u8> {
        let k = |n: u64| Value::Integer(n.into());
        let mut map = vec![
            (k(1), Value::Bytes(self.subject.to_vec())),
            (
                k(2),
                Value::Integer(u64::from(self.attestation_type).into()),
            ),
            (
                k(3),
                Value::Integer(u64::from(self.fingerprint_alg.as_u8()).into()),
            ),
            (k(4), Value::Bytes(self.fingerprint.clone())),
            (k(5), Value::Bytes(self.schema_id.to_vec())),
        ];
        if let Some(h) = self.metadata_hash {
            map.push((k(6), Value::Bytes(h.to_vec())));
        }
        if let Some(h) = self.expires_at_height {
            map.push((k(7), Value::Integer(h.into())));
        }
        map.push((
            k(8),
            Value::Integer(u64::from(self.cosig_alg_id.as_u16()).into()),
        ));
        map.push((
            k(9),
            Value::Integer(u64::from(self.cosig_key_version).into()),
        ));
        map.push((k(10), Value::Bytes(self.cosignature.clone())));

        let mut out = Vec::new();
        // Writing a `Value` into a `Vec` cannot fail: no I/O, no unsupported type.
        let _ = ciborium::into_writer(&Value::Map(map), &mut out);
        out
    }

    /// What the co-signature signs: every field of the attestation except the
    /// co-signature itself, bound to the fork, the sender and the nonce so it
    /// cannot be lifted onto another network, account or transaction.
    ///
    /// Fixed layout, no CBOR, so the bytes do not depend on an encoder:
    ///
    /// ```text
    /// COSIG_DOMAIN || fork_digest(4) || sender(32) || nonce(8, BE)
    ///   || subject(32) || attestation_type(2, BE)
    ///   || fingerprint_alg(1) || fingerprint_len(1) || fingerprint
    ///   || schema_id(32)
    ///   || 0x00 | 0x01 metadata_hash(32)
    ///   || 0x00 | 0x01 expires_at_height(8, BE)
    ///   || cosig_alg_id(2, BE) || cosig_key_version(4, BE)
    /// ```
    pub fn cosig_preimage(
        &self,
        fork_digest: &ForkDigest,
        sender: &Address,
        nonce: u64,
    ) -> Vec<u8> {
        let mut p = Vec::with_capacity(COSIG_DOMAIN.len() + 200);
        p.extend_from_slice(COSIG_DOMAIN);
        p.extend_from_slice(&fork_digest.0);
        p.extend_from_slice(&sender.0);
        p.extend_from_slice(&nonce.to_be_bytes());
        p.extend_from_slice(&self.subject);
        p.extend_from_slice(&self.attestation_type.to_be_bytes());
        p.push(self.fingerprint_alg.as_u8());
        // 48 or 64 by construction (`decode` and the builders enforce it).
        p.push(u8::try_from(self.fingerprint.len()).unwrap_or(u8::MAX));
        p.extend_from_slice(&self.fingerprint);
        p.extend_from_slice(&self.schema_id);
        match self.metadata_hash {
            Some(h) => {
                p.push(1);
                p.extend_from_slice(&h);
            }
            None => p.push(0),
        }
        match self.expires_at_height {
            Some(h) => {
                p.push(1);
                p.extend_from_slice(&h.to_be_bytes());
            }
            None => p.push(0),
        }
        p.extend_from_slice(&self.cosig_alg_id.as_u16().to_be_bytes());
        p.extend_from_slice(&self.cosig_key_version.to_be_bytes());
        p
    }
}

fn uint(value: Option<Value>, key: u8) -> Result<Option<u64>, LtPayloadError> {
    match value {
        None => Ok(None),
        Some(Value::Integer(i)) => u64::try_from(i128::from(i))
            .map(Some)
            .map_err(|_| LtPayloadError::BadField(key)),
        Some(_) => Err(LtPayloadError::BadField(key)),
    }
}

fn bytes(value: Option<Value>, key: u8) -> Result<Option<Vec<u8>>, LtPayloadError> {
    match value {
        None => Ok(None),
        Some(Value::Bytes(b)) => Ok(Some(b)),
        Some(_) => Err(LtPayloadError::BadField(key)),
    }
}

fn hash32(value: Option<Value>, key: u8) -> Result<Option<[u8; 32]>, LtPayloadError> {
    match bytes(value, key)? {
        None => Ok(None),
        Some(b) => <[u8; 32]>::try_from(b.as_slice())
            .map(Some)
            .map_err(|_| LtPayloadError::BadField(key)),
    }
}

/// Payload of the short attestation, `attestation_create` (`0x0100`): a
/// 32-byte content hash and no co-signature. Deterministic CBOR, integer
/// keys in ascending order, optional fields omitted when absent.
///
/// | key | field | type |
/// |---|---|---|
/// | 1 | `subject` | bstr(32) |
/// | 2 | `attestation_type` | uint (u16) |
/// | 3 | `content_hash` | bstr(32) |
/// | 4 | `schema_id` | bstr(32) |
/// | 5 | `metadata_hash` | bstr(32), optional |
/// | 6 | `expires_at_height` | uint (u64), optional |
///
/// This is **not** the long-lived profile: a 256-bit hash, one signature.
/// The wallet and the SDKs write [`AttestationCreateLtPayload`] unless the
/// caller asks for this one by name (`KNOWN-ISSUES.md` R-20).
pub fn encode_short_attestation_payload(
    subject: &[u8; 32],
    attestation_type: u16,
    content_hash: &[u8; 32],
    schema_id: &[u8; 32],
    metadata_hash: Option<&[u8; 32]>,
    expires_at_height: Option<u64>,
) -> Vec<u8> {
    let k = |n: u64| Value::Integer(n.into());
    let mut map = vec![
        (k(1), Value::Bytes(subject.to_vec())),
        (k(2), Value::Integer(u64::from(attestation_type).into())),
        (k(3), Value::Bytes(content_hash.to_vec())),
        (k(4), Value::Bytes(schema_id.to_vec())),
    ];
    if let Some(h) = metadata_hash {
        map.push((k(5), Value::Bytes(h.to_vec())));
    }
    if let Some(h) = expires_at_height {
        map.push((k(6), Value::Integer(h.into())));
    }
    let mut out = Vec::new();
    // Writing a `Value` into a `Vec` cannot fail: no I/O, no unsupported type.
    let _ = ciborium::into_writer(&Value::Map(map), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vectors the SDK tests assert (`sdk/python/tests/test_attest.py`,
    /// `sdk/typescript/src/__tests__/attest.test.ts`): if an encoder changes
    /// here, the SDKs must change with it.
    #[test]
    #[allow(clippy::unwrap_used)]
    fn sdk_vectors_match_the_rust_encoder() {
        use sha2::Digest as _;
        const ABC_SHA3_384: &str =
            "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
                                    98d88cea927ac7f539f1edf228376d25";
        const ABC_SHA_512: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                                   2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
        let fork = ForkDigest([1, 2, 3, 4]);
        let sender = Address([0x33; 32]);
        let eleven = "11".repeat(32);
        let twenty_two = "22".repeat(32);

        let first = AttestationCreateLtPayload {
            subject: [0x11; 32],
            attestation_type: 1,
            fingerprint_alg: FingerprintAlg::Sha3_384,
            fingerprint: hex::decode(ABC_SHA3_384).unwrap(),
            schema_id: [0x22; 32],
            metadata_hash: None,
            expires_at_height: Some(1_000_000),
            cosig_alg_id: AlgId::SlhDsaShake192s,
            cosig_key_version: 2,
            cosignature: vec![0xab; 5],
        };
        assert_eq!(
            hex::encode(first.encode()),
            format!(
                "a9015820{eleven}02010301045830{ABC_SHA3_384}055820{twenty_two}\
                 071a000f424008182109020a45ababababab"
            )
        );
        assert_eq!(
            hex::encode(first.cosig_preimage(&fork, &sender, 7)),
            format!(
                "56495045522d4154544553542d4c542d434f5349472d563101020304{}0000000000000007\
                 {eleven}00010130{ABC_SHA3_384}{twenty_two}000100000000000f4240002100000002",
                "33".repeat(32)
            )
        );

        let second = AttestationCreateLtPayload {
            fingerprint_alg: FingerprintAlg::Sha512,
            fingerprint: hex::decode(ABC_SHA_512).unwrap(),
            metadata_hash: Some([0x55; 32]),
            expires_at_height: None,
            cosignature: vec![0xab; 300],
            ..first
        };
        let payload = second.encode();
        assert_eq!(payload.len(), 486);
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&payload)),
            "c1b3dd19ce264cf5c191619d3ec59ebe36fc9f1e82bd46228bc2a0bdba964726"
        );
        assert_eq!(
            hex::encode(sha2::Sha256::digest(
                second.cosig_preimage(&fork, &sender, 7)
            )),
            "f88a92126ac56660f177f3a4aa89f5d1ba94398a4bfdd6e8484db5b214824ed7"
        );

        let short =
            encode_short_attestation_payload(&[0x11; 32], 1, &[0x44; 32], &[0x22; 32], None, None);
        assert_eq!(
            hex::encode(&short),
            format!(
                "a4015820{eleven}0201035820{}045820{twenty_two}",
                "44".repeat(32)
            )
        );
        let with_options = encode_short_attestation_payload(
            &[0x11; 32],
            1,
            &[0x44; 32],
            &[0x22; 32],
            Some(&[0x55; 32]),
            Some(9),
        );
        assert_eq!(
            hex::encode(&with_options),
            format!(
                "a6015820{eleven}0201035820{}045820{twenty_two}055820{}0609",
                "44".repeat(32),
                "55".repeat(32)
            )
        );
    }

    fn sample() -> AttestationCreateLtPayload {
        AttestationCreateLtPayload {
            subject: [1; 32],
            attestation_type: 0x0002,
            fingerprint_alg: FingerprintAlg::Sha3_384,
            fingerprint: vec![2; 48],
            schema_id: [3; 32],
            metadata_hash: Some([4; 32]),
            expires_at_height: Some(1_000),
            cosig_alg_id: AlgId::SlhDsaShake192s,
            cosig_key_version: 1,
            cosignature: vec![5; 64],
        }
    }

    #[test]
    fn encode_decode_round_trip_with_and_without_optionals() {
        let full = sample();
        assert_eq!(AttestationCreateLtPayload::decode(&full.encode()), Ok(full));

        let bare = AttestationCreateLtPayload {
            metadata_hash: None,
            expires_at_height: None,
            fingerprint_alg: FingerprintAlg::Sha512,
            fingerprint: vec![9; 64],
            ..sample()
        };
        assert_eq!(AttestationCreateLtPayload::decode(&bare.encode()), Ok(bare));
    }

    #[test]
    fn a_256_bit_fingerprint_is_refused() {
        let short = AttestationCreateLtPayload {
            fingerprint: vec![2; 32],
            ..sample()
        };
        assert_eq!(
            AttestationCreateLtPayload::decode(&short.encode()),
            Err(LtPayloadError::FingerprintLength {
                alg: FingerprintAlg::Sha3_384,
                expected: 48,
                got: 32
            })
        );
    }

    #[test]
    fn unknown_fingerprint_alg_and_missing_cosignature_are_refused() {
        let k = |n: u64| Value::Integer(n.into());
        let encode = |map: Vec<(Value, Value)>| {
            let mut out = Vec::new();
            let _ = ciborium::into_writer(&Value::Map(map), &mut out);
            out
        };
        let base = |alg: u64| {
            vec![
                (k(1), Value::Bytes(vec![1; 32])),
                (k(2), k(2)),
                (k(3), k(alg)),
                (k(4), Value::Bytes(vec![2; 48])),
                (k(5), Value::Bytes(vec![3; 32])),
                (k(8), k(0x0021)),
                (k(9), k(1)),
            ]
        };
        assert_eq!(
            AttestationCreateLtPayload::decode(&encode(base(0))),
            Err(LtPayloadError::UnknownFingerprintAlg(0))
        );
        assert_eq!(
            AttestationCreateLtPayload::decode(&encode(base(1))),
            Err(LtPayloadError::Missing(10))
        );
        let mut extra = base(1);
        extra.push((k(10), Value::Bytes(vec![5; 8])));
        extra.push((k(11), k(0)));
        assert_eq!(
            AttestationCreateLtPayload::decode(&encode(extra)),
            Err(LtPayloadError::UnknownKey(11))
        );
    }

    #[test]
    fn cosig_preimage_excludes_the_cosignature_and_binds_everything_else() {
        let fork = ForkDigest([0xAA; 4]);
        let sender = Address([7; 32]);
        let base = sample();
        let p = base.cosig_preimage(&fork, &sender, 5);
        assert!(p.starts_with(COSIG_DOMAIN));

        let other_sig = AttestationCreateLtPayload {
            cosignature: vec![6; 64],
            ..sample()
        };
        assert_eq!(p, other_sig.cosig_preimage(&fork, &sender, 5));

        let variants = [
            base.cosig_preimage(&ForkDigest([0xAB; 4]), &sender, 5),
            base.cosig_preimage(&fork, &Address([8; 32]), 5),
            base.cosig_preimage(&fork, &sender, 6),
            AttestationCreateLtPayload {
                fingerprint: vec![0; 48],
                ..sample()
            }
            .cosig_preimage(&fork, &sender, 5),
            AttestationCreateLtPayload {
                fingerprint_alg: FingerprintAlg::Sha384,
                ..sample()
            }
            .cosig_preimage(&fork, &sender, 5),
            AttestationCreateLtPayload {
                metadata_hash: None,
                ..sample()
            }
            .cosig_preimage(&fork, &sender, 5),
            AttestationCreateLtPayload {
                expires_at_height: None,
                ..sample()
            }
            .cosig_preimage(&fork, &sender, 5),
            AttestationCreateLtPayload {
                cosig_key_version: 2,
                ..sample()
            }
            .cosig_preimage(&fork, &sender, 5),
            AttestationCreateLtPayload {
                cosig_alg_id: AlgId::SlhDsaShake256s,
                ..sample()
            }
            .cosig_preimage(&fork, &sender, 5),
        ];
        for v in &variants {
            assert_ne!(&p, v);
        }
    }

    #[test]
    fn only_hash_based_archival_algorithms_may_cosign() {
        assert!(is_cosig_alg(AlgId::SlhDsaShake192s));
        assert!(is_cosig_alg(AlgId::SlhDsaShake256s));
        assert!(!is_cosig_alg(AlgId::SlhDsaSha2128s));
        assert!(!is_cosig_alg(AlgId::MlDsa65));
        assert!(is_lt_envelope_alg(AlgId::MlDsa65));
        assert!(is_lt_envelope_alg(AlgId::MlDsa87));
        assert!(!is_lt_envelope_alg(AlgId::MlDsa44));
        assert!(!is_lt_envelope_alg(AlgId::SlhDsaShake192s));
    }
}
