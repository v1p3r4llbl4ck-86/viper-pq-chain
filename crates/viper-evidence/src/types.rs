// SPDX-License-Identifier: Apache-2.0
//! The `viper-evidence-v1` file.
//!
//! Conventions: byte strings are lowercase hex ([`HexBytes`]), `u128` amounts
//! are decimal strings, algorithm identifiers are their `u16` registry
//! numbers, enumerations are lowercase names. Optional fields are omitted
//! when absent.
//!
//! Every type here is plain data. Nothing is trusted because it parses: the
//! checks are in [`crate::verify`].

use serde::{Deserialize, Serialize};

use crate::hex::{u128_string, HexBytes};

/// Value of the `format` field.
pub const EVIDENCE_FORMAT: &str = "viper-evidence-v1";
/// The format of an evidence file whose attestation record carries versions
/// or links (rules version 9, `specs/imprint.md` part 2): the same file with
/// `attestation.relations`. A record without them is still written as
/// [`EVIDENCE_FORMAT`], so a verifier that only reads that one refuses the
/// new file by its name instead of failing on a leaf it cannot recompute.
pub const EVIDENCE_FORMAT_V2: &str = "viper-evidence-v2";

/// Value of the `format` field of an embedded batch proof.
pub const BATCH_PROOF_FORMAT: &str = "viper-batch-proof-v1";

/// Value of the `format` field of an embedded object proof.
pub const OBJECT_PROOF_FORMAT: &str = "viper-object-proof-v1";

/// Tree hash named by a batch proof.
pub const BATCH_TREE_HASH: &str = "sha3-384";

/// A self-contained proof that an attestation is on the chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// Always [`EVIDENCE_FORMAT`].
    pub format: String,
    /// The attestation this file is about (32 bytes). Equal to the hash of
    /// the transaction that created it.
    pub attestation_id: HexBytes,
    /// The trust anchor: what defines the network at genesis.
    pub network: NetworkAnchor,
    /// Every change of the validator set up to the state block, oldest first.
    pub handoffs: Vec<Handoff>,
    /// The block that contains the transaction.
    pub inclusion: Inclusion,
    /// The state at a later block (the tip when the file was made).
    pub state: StateAtTip,
    /// Proof that a document is part of the batch this attestation anchors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_proof: Option<BatchProofFile>,
    /// Proof that something is a part of the object this attestation anchors
    /// (`specs/imprint.md`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_proof: Option<ObjectProofFile>,
    /// What ties the block of the transaction to something outside the
    /// chain: a Bitcoin block (OpenTimestamps) and time-stamping
    /// authorities (RFC 3161). Absent when the window of that block has not
    /// been anchored (yet) by the node that made the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchors: Option<ExternalAnchors>,
}

/// External anchors of the window of blocks that holds the block of the
/// transaction (`specs/evidence.md`, "External anchors").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAnchors {
    /// First and last block height of the anchored window, both included.
    pub first_height: u64,
    pub last_height: u64,
    /// Sibling hashes from the leaf of the block of the transaction up to
    /// the root of the window, lowest first (32 bytes each).
    pub path: Vec<HexBytes>,
    /// OpenTimestamps proofs of the window digest, one per calendar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ots: Vec<OtsAnchor>,
    /// RFC 3161 time-stamps of the window digest, one per authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tsa: Vec<TsaAnchor>,
}

/// One OpenTimestamps proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtsAnchor {
    /// Where the node sent the digest. Not authenticated: a label.
    pub calendar: String,
    /// A detached OpenTimestamps proof file (what `ots verify` reads) whose
    /// digest is the window digest.
    pub proof: HexBytes,
}

/// One RFC 3161 time-stamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsaAnchor {
    /// Where the node asked. Not authenticated: a label.
    pub url: String,
    /// The `TimeStampResp` as the authority sent it (DER), or the
    /// `TimeStampToken` inside it.
    pub token: HexBytes,
}

/// What defines the network. The verifier derives the fork digest from it and
/// trusts nothing else.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkAnchor {
    pub chain_id: String,
    pub fork_version: u32,
    /// The entries of `genesis_validators` in the network's `genesis.json`.
    pub genesis_validators: Vec<GenesisValidator>,
    /// Rules upgrades of the network, oldest first. Empty when the network
    /// still runs the rules it started with.
    #[serde(default)]
    pub rules_schedule: Vec<RulesUpgrade>,
}

/// One entry of `genesis_validators`, as in `genesis.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenesisValidator {
    pub address: HexBytes,
    pub consensus_alg_id: u16,
    pub consensus_pk: HexBytes,
    /// Informative: not part of the fork digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    /// Informative: not part of the fork digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<serde_json::Value>,
}

/// "From `activation_height` on, blocks follow `rules_version`."
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesUpgrade {
    pub rules_version: u16,
    pub activation_height: u64,
}

/// A block: header, transaction hashes and the signatures that finalized it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBlock {
    pub header: EvidenceHeader,
    pub tx_hashes: Vec<HexBytes>,
    pub commit_signatures: Vec<EvidenceCommitSig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceHeader {
    pub header_version: u16,
    pub height: u64,
    pub prev_hash: HexBytes,
    pub state_root: HexBytes,
    pub tx_root: HexBytes,
    /// Unix nanoseconds from rules version 2, Unix seconds before.
    pub timestamp: u64,
    pub proposer: HexBytes,
    pub extension_root: HexBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceCommitSig {
    pub validator_address: HexBytes,
    pub sig_alg_id: u16,
    pub round: u32,
    pub signature: HexBytes,
}

/// A contiguous run of leaves of the state tree with the sibling hashes that
/// fold it up to a block's `state_root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateWitness {
    /// Number of leaves in the whole tree.
    pub leaf_count: u64,
    /// Index of the first revealed leaf.
    pub first_index: u64,
    pub leaves: Vec<WitnessLeaf>,
    /// Sibling hashes on the left edge, bottom layer first.
    pub left: Vec<HexBytes>,
    /// Sibling hashes on the right edge, bottom layer first.
    pub right: Vec<HexBytes>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessLeaf {
    pub category: u8,
    pub sort_key: HexBytes,
    pub leaf_hash: HexBytes,
}

impl StateWitness {
    /// Build from the parts a node's witness generator returns.
    pub fn from_parts(
        leaf_count: u64,
        first_index: u64,
        leaves: impl IntoIterator<Item = (u8, Vec<u8>, Vec<u8>)>,
        left: &[[u8; 32]],
        right: &[[u8; 32]],
    ) -> Self {
        Self {
            leaf_count,
            first_index,
            leaves: leaves
                .into_iter()
                .map(|(category, sort_key, leaf_hash)| WitnessLeaf {
                    category,
                    sort_key: sort_key.into(),
                    leaf_hash: leaf_hash.into(),
                })
                .collect(),
            left: left.iter().map(HexBytes::from).collect(),
            right: right.iter().map(HexBytes::from).collect(),
        }
    }
}

/// Every validator record of a state, with the witness that the list is
/// complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSetProof {
    /// All validator records (every status), ascending by operator address.
    pub records: Vec<ValidatorEntry>,
    /// Range witness over the validator category (`0x07`) with one neighbour
    /// leaf on each side.
    pub witness: StateWitness,
    /// The classical keys of the validators, when the state has any: from
    /// rules version 6 a commit signature is a composite and its second
    /// half is verified with these. Absent for a state without classical
    /// keys (every state before rules version 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_keys: Option<ClassicalKeysProof>,
}

/// Every classical key record of a state, with the witness that the list
/// is complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicalKeysProof {
    /// All classical key records, ascending by operator address.
    pub records: Vec<ClassicalKeyEntry>,
    /// Range witness over the classical-key category (`0x12`) with one
    /// neighbour leaf on each side.
    pub witness: StateWitness,
}

/// The classical (ECDSA P-384) key a validator registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassicalKeyEntry {
    pub operator: HexBytes,
    pub composite_alg_id: u16,
    /// 97 bytes: the uncompressed point.
    pub classical_pk: HexBytes,
    pub registered_at_height: u64,
    /// Keys this one replaced, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<RetiredClassicalKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredClassicalKey {
    pub classical_pk: HexBytes,
    pub retired_at_height: u64,
}

impl From<&pqc_types::ValidatorClassicalKey> for ClassicalKeyEntry {
    fn from(key: &pqc_types::ValidatorClassicalKey) -> Self {
        Self {
            operator: key.operator.as_slice().into(),
            composite_alg_id: key.composite_alg_id.as_u16(),
            classical_pk: key.classical_pk.as_slice().into(),
            registered_at_height: key.registered_at_height,
            retired: key
                .retired
                .iter()
                .map(|(pk, at)| RetiredClassicalKey {
                    classical_pk: pk.as_slice().into(),
                    retired_at_height: *at,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValidatorStatusName {
    Candidate,
    Active,
    Jailed,
    Unbonding,
    Exited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorEntry {
    pub operator: HexBytes,
    pub node_id: String,
    pub consensus_alg_id: u16,
    pub consensus_pk: HexBytes,
    #[serde(with = "u128_string")]
    pub self_bond: u128,
    pub status: ValidatorStatusName,
    /// Present exactly when `status` is `unbonding`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unbonding_start_height: Option<u64>,
    pub registered_height: u64,
    pub tombstoned: bool,
}

/// A block after which the active validator set is different.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handoff {
    pub block: EvidenceBlock,
    /// The validator records of the state after this block.
    pub validators: ValidatorSetProof,
}

/// Where the transaction is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inclusion {
    pub block: EvidenceBlock,
    /// Position of the transaction in `block.tx_hashes`.
    pub tx_index: u64,
    /// The transaction in its canonical encoding.
    pub tx_bytes: HexBytes,
}

/// The state after a block at or after the inclusion block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateAtTip {
    pub block: EvidenceBlock,
    pub account: AccountProof,
    pub attestation: AttestationProof,
    pub validators: ValidatorSetProof,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProof {
    pub record: AccountEntry,
    /// Witness of the single account leaf (category `0x01`).
    pub witness: StateWitness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationProof {
    pub record: AttestationEntry,
    /// Witness of the single attestation leaf (category `0x02`).
    pub witness: StateWitness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub address: HexBytes,
    #[serde(with = "u128_string")]
    pub balance: u128,
    pub nonce: u64,
    pub keys: Vec<AccountKeyEntry>,
    pub policy_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_hash: Option<HexBytes>,
    pub verifier_template_id: u16,
    pub auth_data: HexBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyStatusName {
    Pending,
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountKeyEntry {
    pub alg_id: u16,
    pub key_version: u32,
    pub valid_from_height: u64,
    pub status: KeyStatusName,
    pub allowed_tx_types: u32,
    pub public_key: HexBytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttestationStatusName {
    Active,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationEntry {
    pub attestation_id: HexBytes,
    pub attester: HexBytes,
    pub subject: HexBytes,
    pub attestation_type: u16,
    pub content_hash: HexBytes,
    pub schema_id: HexBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_hash: Option<HexBytes>,
    pub anchor_height: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_height: Option<u64>,
    pub status: AttestationStatusName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<RevocationEntry>,
    /// Present for an attestation made with `attestation_create_lt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub long_term: Option<LongTermEntry>,
    /// Versions and links (rules version 9). Present only when the record
    /// has any, and then the file is a [`EVIDENCE_FORMAT_V2`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relations: Option<RelationsEntry>,
}

/// Where the attestation stands among the versions of its object and what
/// it points at, as the state holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationsEntry {
    /// A version after the first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<VersionEntry>,
    /// The next version, when there is one at the state block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor: Option<HexBytes>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionEntry {
    /// The id of the first version: it names the object.
    pub origin: HexBytes,
    pub version: u64,
    pub previous: HexBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkEntry {
    pub relation: u16,
    pub target: HexBytes,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    pub revoked_at_height: u64,
    pub revoker: HexBytes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason_hash: Option<HexBytes>,
}

/// Hash function of a document fingerprint, by its usual name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FingerprintAlgName {
    #[serde(rename = "sha3-384")]
    Sha3_384,
    #[serde(rename = "sha-384")]
    Sha384,
    #[serde(rename = "sha3-512")]
    Sha3_512,
    #[serde(rename = "sha-512")]
    Sha512,
}

impl FingerprintAlgName {
    /// The one-byte identifier used on chain.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Sha3_384 => 1,
            Self::Sha384 => 2,
            Self::Sha3_512 => 3,
            Self::Sha512 => 4,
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

    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha3_384 | Self::Sha384 => 48,
            Self::Sha3_512 | Self::Sha512 => 64,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Sha3_384, Self::Sha384, Self::Sha3_512, Self::Sha512]
            .into_iter()
            .find(|alg| alg.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LongTermEntry {
    pub fingerprint_alg: FingerprintAlgName,
    pub fingerprint: HexBytes,
    pub sig_alg_id: u16,
    pub sig_key_version: u32,
    pub cosig_alg_id: u16,
    pub cosig_key_version: u32,
}

/// A `viper-batch-proof-v1` file (specs/document-batch.md), embedded as is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchProofFile {
    pub format: String,
    pub tree_hash: String,
    pub root: String,
    pub schema_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<BatchAnchor>,
    /// Number of documents in the batch. Informative.
    pub count: usize,
    pub document: BatchDocument,
    pub path: Vec<BatchPathStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchAnchor {
    pub chain_id: String,
    pub attestation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchDocument {
    pub index: usize,
    pub name: String,
    pub fingerprint_alg: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPathStep {
    /// Side the sibling sits on: `left` or `right`.
    pub side: String,
    pub hash: String,
}

/// A `viper-object-proof-v1` file (specs/imprint.md), embedded as is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectProofFile {
    pub format: String,
    pub root: ObjectRoot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<BatchAnchor>,
    /// From the root down to the part.
    pub steps: Vec<ObjectProofStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRoot {
    /// `blob` or `tree`.
    pub kind: String,
    pub imprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObjectProofStep {
    /// The tree reached so far has this entry.
    Tree {
        count: u64,
        index: u64,
        name: String,
        kind: String,
        imprint: String,
        siblings: Vec<String>,
    },
    /// The blob reached so far has the chunk the verifier is given.
    Chunk {
        size: u64,
        index: u64,
        siblings: Vec<String>,
    },
}

// ── Conversions from the node's types ───────────────────────────────────────
//
// For the node, which builds evidence from what it stores. The verifier does
// not use them: it hashes the evidence types directly.

impl From<&pqc_types::block::Block> for EvidenceBlock {
    fn from(block: &pqc_types::block::Block) -> Self {
        Self {
            header: EvidenceHeader {
                header_version: block.header.header_version,
                height: block.header.height,
                prev_hash: block.header.prev_hash.0.into(),
                state_root: block.header.state_root.0.into(),
                tx_root: block.header.tx_root.0.into(),
                timestamp: block.header.timestamp,
                proposer: block.header.proposer.clone().into(),
                extension_root: block.header.extension_root.into(),
            },
            tx_hashes: block.tx_hashes.iter().map(|h| h.0.into()).collect(),
            commit_signatures: block
                .commit_signatures
                .iter()
                .map(|commit| EvidenceCommitSig {
                    validator_address: commit.validator_address.clone().into(),
                    sig_alg_id: commit.sig_alg_id.as_u16(),
                    round: commit.round,
                    signature: commit.signature.clone().into(),
                })
                .collect(),
        }
    }
}

impl From<&pqc_types::validator::ValidatorRecord> for ValidatorEntry {
    fn from(record: &pqc_types::validator::ValidatorRecord) -> Self {
        use pqc_types::validator::ValidatorStatus;
        let (status, unbonding_start_height) = match &record.status {
            ValidatorStatus::Candidate => (ValidatorStatusName::Candidate, None),
            ValidatorStatus::Active => (ValidatorStatusName::Active, None),
            ValidatorStatus::Jailed => (ValidatorStatusName::Jailed, None),
            ValidatorStatus::Unbonding { start_height } => {
                (ValidatorStatusName::Unbonding, Some(*start_height))
            }
            ValidatorStatus::Exited => (ValidatorStatusName::Exited, None),
        };
        Self {
            operator: record.operator.0.into(),
            node_id: record.node_id.clone(),
            consensus_alg_id: record.consensus_alg_id.as_u16(),
            consensus_pk: record.consensus_pk.clone().into(),
            self_bond: record.self_bond,
            status,
            unbonding_start_height,
            registered_height: record.registered_height,
            tombstoned: record.tombstoned,
        }
    }
}

impl From<&pqc_types::account::Account> for AccountEntry {
    fn from(account: &pqc_types::account::Account) -> Self {
        use pqc_types::keyset::KeyStatus;
        Self {
            address: account.address.0.into(),
            balance: account.balance,
            nonce: account.nonce,
            keys: account
                .keys
                .0
                .iter()
                .map(|key| AccountKeyEntry {
                    alg_id: key.alg_id.as_u16(),
                    key_version: key.key_version,
                    valid_from_height: key.valid_from_height,
                    status: match key.status {
                        KeyStatus::Pending => KeyStatusName::Pending,
                        KeyStatus::Active => KeyStatusName::Active,
                        KeyStatus::Revoked => KeyStatusName::Revoked,
                    },
                    allowed_tx_types: key.allowed_tx_types,
                    public_key: key.pk_bytes.to_vec().into(),
                })
                .collect(),
            policy_version: account.policy_version,
            policy_hash: account.policy_hash.map(HexBytes::from),
            verifier_template_id: account.verifier_template_id,
            auth_data: account.auth_data.clone().into(),
        }
    }
}

impl From<pqc_types::attestation::FingerprintAlg> for FingerprintAlgName {
    fn from(alg: pqc_types::attestation::FingerprintAlg) -> Self {
        use pqc_types::attestation::FingerprintAlg;
        match alg {
            FingerprintAlg::Sha3_384 => Self::Sha3_384,
            FingerprintAlg::Sha384 => Self::Sha384,
            FingerprintAlg::Sha3_512 => Self::Sha3_512,
            FingerprintAlg::Sha512 => Self::Sha512,
        }
    }
}

impl From<FingerprintAlgName> for pqc_types::attestation::FingerprintAlg {
    fn from(alg: FingerprintAlgName) -> Self {
        match alg {
            FingerprintAlgName::Sha3_384 => Self::Sha3_384,
            FingerprintAlgName::Sha384 => Self::Sha384,
            FingerprintAlgName::Sha3_512 => Self::Sha3_512,
            FingerprintAlgName::Sha512 => Self::Sha512,
        }
    }
}

impl From<&pqc_types::attestation::Attestation> for AttestationEntry {
    fn from(attestation: &pqc_types::attestation::Attestation) -> Self {
        use pqc_types::attestation::AttestationStatus;
        Self {
            attestation_id: attestation.attestation_id.0.into(),
            attester: attestation.attester.0.into(),
            subject: attestation.subject.into(),
            attestation_type: attestation.attestation_type,
            content_hash: attestation.content_hash.into(),
            schema_id: attestation.schema_id.into(),
            metadata_hash: attestation.metadata_hash.map(HexBytes::from),
            anchor_height: attestation.anchor_height,
            expires_at_height: attestation.expires_at_height,
            status: match attestation.status {
                AttestationStatus::Active => AttestationStatusName::Active,
                AttestationStatus::Revoked => AttestationStatusName::Revoked,
            },
            revocation: attestation
                .revocation
                .as_ref()
                .map(|revocation| RevocationEntry {
                    revoked_at_height: revocation.revoked_at_height,
                    revoker: revocation.revoker.0.into(),
                    revocation_reason_hash: revocation.revocation_reason_hash.map(HexBytes::from),
                }),
            long_term: attestation.long_term.as_ref().map(|lt| LongTermEntry {
                fingerprint_alg: lt.fingerprint_alg.into(),
                fingerprint: lt.fingerprint.clone().into(),
                sig_alg_id: lt.sig_alg_id.as_u16(),
                sig_key_version: lt.sig_key_version,
                cosig_alg_id: lt.cosig_alg_id.as_u16(),
                cosig_key_version: lt.cosig_key_version,
            }),
            relations: (!attestation.relations.is_empty()).then(|| RelationsEntry {
                version: attestation
                    .relations
                    .version
                    .as_ref()
                    .map(|v| VersionEntry {
                        origin: v.origin.0.into(),
                        version: v.version,
                        previous: v.previous.0.into(),
                    }),
                successor: attestation.relations.successor.map(|id| id.0.into()),
                links: attestation
                    .relations
                    .links
                    .iter()
                    .map(|(relation, target)| LinkEntry {
                        relation: *relation,
                        target: target.0.into(),
                    })
                    .collect(),
            }),
        }
    }
}

impl GenesisValidator {
    /// An entry with only the fields the fork digest commits to.
    pub fn new(address: &[u8; 32], consensus_alg_id: u16, consensus_pk: &[u8]) -> Self {
        Self {
            address: address.into(),
            consensus_alg_id,
            consensus_pk: consensus_pk.into(),
            node_id: None,
            bond: None,
        }
    }
}

/// Format name of a [`SnapshotProof`].
pub const SNAPSHOT_PROOF_FORMAT: &str = "viper-snapshot-proof-v1";

/// What ties a state snapshot to the genesis (G-09): the block the snapshot
/// was taken at, with its commit signatures, and every validator-set change
/// before it. The node that serves a snapshot sends it beside the snapshot;
/// the node that takes it checks it with [`crate::verify_finalized_block`]
/// against its own genesis, then requires the snapshot's state root and tip
/// hash to be the block's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotProof {
    pub format: String,
    pub handoffs: Vec<Handoff>,
    pub block: EvidenceBlock,
}
