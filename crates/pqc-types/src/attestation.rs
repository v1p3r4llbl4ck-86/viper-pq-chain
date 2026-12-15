// SPDX-License-Identifier: Apache-2.0
//! Attestation state types — SPEC-OPS-001 §6.

use crate::account::Address;

/// 32-byte attestation identifier. Equal to the tx_hash of `attestation_create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttestationId(pub [u8; 32]);

impl AttestationId {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationStatus {
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationRevocation {
    pub revoked_at_height: u64,
    pub revoker: Address,
    pub revocation_reason_hash: Option<[u8; 32]>,
}

/// Digest algorithm of a long-lived fingerprint (ADR-074). The chain never
/// sees the attested content: it records which algorithm the attester
/// declares and checks the length that algorithm produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FingerprintAlg {
    Sha3_384 = 1,
    Sha384 = 2,
    Sha3_512 = 3,
    Sha512 = 4,
}

impl FingerprintAlg {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sha3_384),
            2 => Some(Self::Sha384),
            3 => Some(Self::Sha3_512),
            4 => Some(Self::Sha512),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Digest length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha3_384 | Self::Sha384 => 48,
            Self::Sha3_512 | Self::Sha512 => 64,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha3_384 => "sha3-384",
            Self::Sha384 => "sha-384",
            Self::Sha3_512 => "sha3-512",
            Self::Sha512 => "sha-512",
        }
    }
}

/// What a long-lived attestation (`attestation_create_lt`, ADR-074) records on
/// top of an ordinary one: the long fingerprint and which two keys of the
/// attester signed. The signatures themselves stay in the transaction, which
/// the attestation id (the transaction hash) commits to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LongTermEvidence {
    pub fingerprint_alg: FingerprintAlg,
    pub fingerprint: Vec<u8>,
    /// Envelope signature: ML-DSA, Category 3 or higher.
    pub sig_alg_id: pqc_crypto::AlgId,
    pub sig_key_version: u32,
    /// Co-signature: SLH-DSA.
    pub cosig_alg_id: pqc_crypto::AlgId,
    pub cosig_key_version: u32,
}

/// Domain separator of [`long_term_content_hash`].
pub const LT_CONTENT_HASH_DOMAIN: &[u8] = b"VIPER-ATTEST-LT-FP-V1";

/// The 32-byte `content_hash` of a long-lived attestation: a SHAKE-256 digest
/// of the long fingerprint and its algorithm. It keeps every index and API
/// that addresses attestations by `content_hash` working; the evidence is the
/// long fingerprint in [`LongTermEvidence`], not this value.
pub fn long_term_content_hash(alg: FingerprintAlg, fingerprint: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(LT_CONTENT_HASH_DOMAIN.len() + 1 + fingerprint.len());
    data.extend_from_slice(LT_CONTENT_HASH_DOMAIN);
    data.push(alg.as_u8());
    data.extend_from_slice(fingerprint);
    pqc_crypto::hash::shake256_32(&data)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub attestation_id: AttestationId,
    pub attester: Address,
    pub subject: [u8; 32],
    pub attestation_type: u16,
    pub content_hash: [u8; 32],
    pub schema_id: [u8; 32],
    pub metadata_hash: Option<[u8; 32]>,
    pub anchor_height: u64,
    pub expires_at_height: Option<u64>,
    pub status: AttestationStatus,
    pub revocation: Option<AttestationRevocation>,
    /// `Some` for a long-lived attestation (ADR-074), `None` otherwise.
    pub long_term: Option<LongTermEvidence>,
    /// Versions and links of the object (rules version 9, ADR-096 part 2).
    /// Empty for every attestation that names none.
    pub relations: Relations,
}

/// Where an attestation stands among the versions of its object, and what it
/// points at (`specs/imprint.md`, part 2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Relations {
    /// `Some` for a version after the first.
    pub version: Option<VersionOf>,
    /// The next version, once there is one.
    pub successor: Option<AttestationId>,
    /// `(relation, target)`, strictly ascending.
    pub links: Vec<(u16, AttestationId)>,
}

impl Relations {
    pub fn is_empty(&self) -> bool {
        self.version.is_none() && self.successor.is_none() && self.links.is_empty()
    }
}

/// A version after the first: the object it belongs to and its place in line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionOf {
    /// The id of the first version: it names the object.
    pub origin: AttestationId,
    /// 2 for the second version, and so on.
    pub version: u64,
    /// The version before this one.
    pub previous: AttestationId,
}

impl Attestation {
    /// The id that names the object this attestation is a version of.
    pub fn origin(&self) -> &AttestationId {
        self.relations
            .version
            .as_ref()
            .map_or(&self.attestation_id, |v| &v.origin)
    }

    /// 1 for a first version.
    pub fn version_number(&self) -> u64 {
        self.relations.version.as_ref().map_or(1, |v| v.version)
    }
}

pub fn is_supported_attestation_type(attestation_type: u16) -> bool {
    matches!(attestation_type, 0x0001..=0x0006)
}

pub fn attestation_type_name(attestation_type: u16) -> Option<&'static str> {
    match attestation_type {
        0x0001 => Some("identity_claim"),
        0x0002 => Some("document_notarization"),
        0x0003 => Some("ownership_assertion"),
        0x0004 => Some("custody_proof"),
        0x0005 => Some("metadata_anchor"),
        0x0006 => Some("compliance_record"),
        _ => None,
    }
}
