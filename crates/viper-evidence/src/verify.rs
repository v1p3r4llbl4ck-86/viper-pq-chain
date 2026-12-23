// SPDX-License-Identifier: Apache-2.0
//! The verification algorithm.
//!
//! Input: an [`Evidence`] file and nothing else. No network, no node, no
//! database. Trust starts at the genesis validator set in the file's
//! `network` section, which the caller ties to the real network either by
//! its name (compiled-in table) or by a genesis file they obtained themselves.
//!
//! From there every step is a signature or a hash:
//!
//! 1. the genesis validators give the fork digest that scopes all signatures;
//! 2. each validator-set change is a block finalized by the set before it,
//!    whose state root commits to the complete new set;
//! 3. the block of the transaction is finalized by the set in force then;
//! 4. a later block is finalized by the set in force then, and its state
//!    root commits to the attester's account (with its public keys) and to
//!    the attestation record (with its status);
//! 5. the attester's signatures on the transaction verify under those keys.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

use pqc_crypto::{AlgId, MlDsaVerifier, PqVerifier, PublicKey, Signature, SignatureVerifier};
use pqc_types::attestation_lt::{is_cosig_alg, is_lt_envelope_alg, AttestationCreateLtPayload};
use pqc_types::transaction::{MsgType, Transaction};
use pqc_types::ForkDigest;

use crate::hashing;
use crate::networks::known_network;
use crate::report::{
    long_range_limit, AttestationReport, BatchReport, BlockReport, Check, CheckOutcome,
    CheckStatus, KeyReport, LinkReport, NetworkReport, ObjectReport, RelationsReport, Report,
    RevocationReport, SignerReport, VerifyError, TRUST_LIMITS,
};
use crate::types::{
    AccountEntry, AccountKeyEntry, AttestationEntry, AttestationStatusName, BatchProofFile,
    Evidence, EvidenceBlock, FingerprintAlgName, GenesisValidator, KeyStatusName, NetworkAnchor,
    RulesUpgrade, StateWitness, ValidatorSetProof, ValidatorStatusName, BATCH_PROOF_FORMAT,
    BATCH_TREE_HASH, EVIDENCE_FORMAT, EVIDENCE_FORMAT_V2,
};
use crate::witness::{verify_category_witness, verify_witness};

/// The first rules version under which commit signatures are always
/// precommits (the vote preimage with a round). Below it a network may have
/// used either preimage, depending on node configuration that is not on
/// chain, so the verifier accepts a signature valid under either.
pub const PRECOMMIT_RULES_VERSION: u16 = 3;

/// The first rules version whose header timestamps are Unix nanoseconds.
pub const NANOSECOND_RULES_VERSION: u16 = 2;

/// A `genesis.json` to compare the evidence's anchor with.
#[derive(Debug, Clone, PartialEq)]
pub struct GenesisFile {
    /// SHA-256 of the file's bytes, for the report.
    pub sha256: [u8; 32],
    pub chain_id: String,
    pub fork_version: u32,
    pub genesis_validators: Vec<GenesisValidator>,
}

impl GenesisFile {
    /// Parse the bytes of a `genesis.json`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        use sha2::Digest;
        #[derive(serde::Deserialize)]
        struct Raw {
            chain_id: String,
            fork_version: u32,
            genesis_validators: Vec<GenesisValidator>,
        }
        let raw: Raw =
            serde_json::from_slice(bytes).map_err(|err| format!("not a genesis file: {err}"))?;
        Ok(Self {
            sha256: sha2::Sha256::digest(bytes).into(),
            chain_id: raw.chain_id,
            fork_version: raw.fork_version,
            genesis_validators: raw.genesis_validators,
        })
    }

    /// Read and parse a `genesis.json`.
    pub fn from_path(path: &std::path::Path) -> Result<Self, String> {
        let bytes = std::fs::read(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        Self::from_bytes(&bytes)
    }
}

/// A document to compare with what was attested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocumentCheck {
    /// The document's fingerprint, already computed.
    Fingerprint(Vec<u8>),
    /// A file to fingerprint with the algorithm the attestation (or the
    /// batch proof) names.
    File(PathBuf),
    /// The document's fingerprint under each of the four hash functions,
    /// computed before the evidence was read: for a caller that has the
    /// bytes and no file system ([`DocumentHasher`]).
    Hashed(DocumentFingerprints),
}

/// The fingerprints of one document under the four document hash functions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentFingerprints {
    pub sha3_384: Vec<u8>,
    pub sha384: Vec<u8>,
    pub sha3_512: Vec<u8>,
    pub sha512: Vec<u8>,
    /// The imprint of the document read as a blob (`specs/imprint.md`).
    pub blob: [u8; 48],
    /// The document itself when it is no longer than a chunk: what a proof
    /// that ends at a chunk is compared with.
    pub small: Option<Vec<u8>>,
}

impl DocumentFingerprints {
    /// The fingerprint under `alg`.
    pub fn of(&self, alg: FingerprintAlgName) -> &[u8] {
        match alg {
            FingerprintAlgName::Sha3_384 => &self.sha3_384,
            FingerprintAlgName::Sha384 => &self.sha384,
            FingerprintAlgName::Sha3_512 => &self.sha3_512,
            FingerprintAlgName::Sha512 => &self.sha512,
        }
    }
}

/// Fingerprints a document fed in pieces, under the four hash functions at
/// once: the caller does not yet know which one the evidence names.
#[derive(Clone, Default)]
pub struct DocumentHasher {
    sha3_384: sha3::Sha3_384,
    sha384: sha2::Sha384,
    sha3_512: sha3::Sha3_512,
    sha512: sha2::Sha512,
    blob: pqc_types::imprint::BlobHasher,
    small: Vec<u8>,
    total: u64,
}

impl DocumentHasher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, chunk: &[u8]) {
        use sha2::Digest;
        self.sha3_384.update(chunk);
        self.sha384.update(chunk);
        self.sha3_512.update(chunk);
        self.sha512.update(chunk);
        self.blob.update(chunk);
        self.total += chunk.len() as u64;
        if self.total <= pqc_types::imprint::CHUNK_SIZE as u64 {
            self.small.extend_from_slice(chunk);
        } else {
            self.small = Vec::new();
        }
    }

    pub fn finish(self) -> DocumentFingerprints {
        use sha2::Digest;
        DocumentFingerprints {
            sha3_384: self.sha3_384.finalize().to_vec(),
            sha384: self.sha384.finalize().to_vec(),
            sha3_512: self.sha3_512.finalize().to_vec(),
            sha512: self.sha512.finalize().to_vec(),
            blob: self.blob.finish().imprint(),
            small: (self.total <= pqc_types::imprint::CHUNK_SIZE as u64).then_some(self.small),
        }
    }
}

/// What to check beyond the evidence file itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VerifyOptions {
    /// Compare the anchor with this genesis file.
    pub genesis: Option<GenesisFile>,
    /// Compare this document with the attested fingerprint (or with the
    /// document of the batch proof).
    pub document: Option<DocumentCheck>,
    /// Bitcoin block headers to check the OpenTimestamps proofs against.
    /// Each must be the block one of the proofs ends in.
    pub bitcoin_headers: Vec<crate::ots::BitcoinHeader>,
    /// Certificates (DER) the reader trusts for time-stamps: the signer
    /// certificate of an authority, or a certification authority above it.
    /// With any, at least one time-stamp of the file must lead to one.
    pub tsa_trusted_certs: Vec<Vec<u8>>,
}

/// Parse a `viper-evidence-v1` file.
pub fn parse_evidence(json: &[u8]) -> Result<Evidence, VerifyError> {
    serde_json::from_slice(json)
        .map_err(|err| VerifyError::new(Check::Format, format!("not an evidence file: {err}")))
}

/// Fingerprint a stream with one of the four document hash functions.
pub fn fingerprint_reader(
    alg: FingerprintAlgName,
    mut reader: impl std::io::Read,
) -> std::io::Result<Vec<u8>> {
    use sha2::Digest;
    enum Hasher {
        Sha3_384(sha3::Sha3_384),
        Sha384(sha2::Sha384),
        Sha3_512(sha3::Sha3_512),
        Sha512(sha2::Sha512),
    }
    let mut hasher = match alg {
        FingerprintAlgName::Sha3_384 => Hasher::Sha3_384(sha3::Sha3_384::new()),
        FingerprintAlgName::Sha384 => Hasher::Sha384(sha2::Sha384::new()),
        FingerprintAlgName::Sha3_512 => Hasher::Sha3_512(sha3::Sha3_512::new()),
        FingerprintAlgName::Sha512 => Hasher::Sha512(sha2::Sha512::new()),
    };
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        match &mut hasher {
            Hasher::Sha3_384(h) => h.update(chunk),
            Hasher::Sha384(h) => h.update(chunk),
            Hasher::Sha3_512(h) => h.update(chunk),
            Hasher::Sha512(h) => h.update(chunk),
        }
    }
    Ok(match hasher {
        Hasher::Sha3_384(h) => h.finalize().to_vec(),
        Hasher::Sha384(h) => h.finalize().to_vec(),
        Hasher::Sha3_512(h) => h.finalize().to_vec(),
        Hasher::Sha512(h) => h.finalize().to_vec(),
    })
}

/// Name of a signature algorithm by its registry number.
pub fn alg_name(alg_id: u16) -> String {
    match AlgId::from_u16(alg_id) {
        Some(AlgId::MlDsa44) => "ML-DSA-44".into(),
        Some(AlgId::MlDsa65) => "ML-DSA-65".into(),
        Some(AlgId::MlDsa87) => "ML-DSA-87".into(),
        Some(AlgId::FnDsaPadded512) => "FN-DSA-512".into(),
        Some(AlgId::SlhDsaSha2128s) => "SLH-DSA-SHA2-128s".into(),
        Some(AlgId::SlhDsaShake128s) => "SLH-DSA-SHAKE-128s".into(),
        Some(AlgId::SlhDsaShake192s) => "SLH-DSA-SHAKE-192s".into(),
        Some(AlgId::SlhDsaShake256s) => "SLH-DSA-SHAKE-256s".into(),
        Some(AlgId::MlDsa65EcdsaP384) => "ML-DSA-65 + ECDSA P-384".into(),
        Some(AlgId::MlKem768) => "ML-KEM-768".into(),
        None => format!("algorithm {alg_id:#06x}"),
    }
}

/// Number of signatures that finalize a block under a set of `n` validators.
pub fn quorum_size(n: usize) -> usize {
    pqc_types::quorum::bft_quorum(n)
}

/// The rules version in force at `height` under `schedule`.
pub fn rules_version_at(schedule: &[RulesUpgrade], height: u64) -> u16 {
    schedule
        .iter()
        .rev()
        .find(|u| u.activation_height <= height)
        .map_or(1, |u| u.rules_version)
}

/// Active validators: operator address to (signature algorithm, public key).
/// Active validators by address: consensus algorithm, consensus public key
/// and, once registered, the classical key of the composite signature.
type ValidatorSet = BTreeMap<Vec<u8>, (u16, Vec<u8>, Option<Vec<u8>>)>;

/// Rules version from which commit signatures are composite, ML-DSA-65
/// and ECDSA P-384 (ADR-088).
pub const HYBRID_RULES_VERSION: u16 = 6;

fn fail<T>(check: Check, detail: impl Into<String>) -> Result<T, VerifyError> {
    Err(VerifyError::new(check, detail))
}

fn ensure(
    condition: bool,
    check: Check,
    detail: impl FnOnce() -> String,
) -> Result<(), VerifyError> {
    if condition {
        Ok(())
    } else {
        Err(VerifyError::new(check, detail()))
    }
}

fn arr32(bytes: &[u8], check: Check, what: &str) -> Result<[u8; 32], VerifyError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| {
        VerifyError::new(
            check,
            format!("{what} must be 32 bytes, got {}", bytes.len()),
        )
    })
}

#[derive(Default)]
pub(crate) struct CheckLog {
    outcomes: Vec<CheckOutcome>,
}

impl CheckLog {
    fn record(&mut self, check: Check, status: CheckStatus, note: Option<String>) {
        // Checks that run once per handoff are listed once.
        if let Some(existing) = self.outcomes.iter_mut().find(|o| o.check == check.name()) {
            if note.is_some() {
                existing.note = note;
            }
            return;
        }
        self.outcomes.push(CheckOutcome {
            check: check.name(),
            status,
            note,
        });
    }

    pub(crate) fn passed(&mut self, check: Check) {
        self.record(check, CheckStatus::Passed, None);
    }

    pub(crate) fn passed_with(&mut self, check: Check, note: impl Into<String>) {
        self.record(check, CheckStatus::Passed, Some(note.into()));
    }

    pub(crate) fn skipped(&mut self, check: Check, why: impl Into<String>) {
        self.record(check, CheckStatus::Skipped, Some(why.into()));
    }
}

fn check_anchor(anchor: &NetworkAnchor) -> Result<ValidatorSet, VerifyError> {
    let check = Check::NetworkAnchor;
    ensure(!anchor.chain_id.is_empty(), check, || {
        "chain_id is empty".into()
    })?;
    ensure(!anchor.genesis_validators.is_empty(), check, || {
        "no genesis validators".into()
    })?;
    let mut set = ValidatorSet::new();
    for validator in &anchor.genesis_validators {
        arr32(
            validator.address.as_slice(),
            check,
            "genesis validator address",
        )?;
        ensure(!validator.consensus_pk.0.is_empty(), check, || {
            format!(
                "genesis validator {} has no public key",
                validator.address.to_hex()
            )
        })?;
        let previous = set.insert(
            validator.address.0.clone(),
            (
                validator.consensus_alg_id,
                validator.consensus_pk.0.clone(),
                None,
            ),
        );
        ensure(previous.is_none(), check, || {
            format!(
                "genesis validator {} is listed twice",
                validator.address.to_hex()
            )
        })?;
    }
    Ok(set)
}

fn check_schedule(schedule: &[RulesUpgrade]) -> Result<(), VerifyError> {
    let check = Check::NetworkRulesSchedule;
    let mut previous_version = 1u16;
    let mut previous_height = 0u64;
    for upgrade in schedule {
        ensure(
            previous_version.checked_add(1) == Some(upgrade.rules_version),
            check,
            || {
                format!(
                    "rules version {} follows {previous_version}; versions go up by one",
                    upgrade.rules_version
                )
            },
        )?;
        ensure(upgrade.activation_height > previous_height, check, || {
            format!(
                "rules version {} activates at block {}, not after the previous upgrade",
                upgrade.rules_version, upgrade.activation_height
            )
        })?;
        previous_version = upgrade.rules_version;
        previous_height = upgrade.activation_height;
    }
    Ok(())
}

fn same_validators(a: &[GenesisValidator], b: &[GenesisValidator]) -> bool {
    let key = |v: &GenesisValidator| {
        (
            v.address.0.clone(),
            v.consensus_alg_id,
            v.consensus_pk.0.clone(),
        )
    };
    let mut left: Vec<_> = a.iter().map(key).collect();
    let mut right: Vec<_> = b.iter().map(key).collect();
    left.sort();
    right.sort();
    left == right
}

/// A block whose header was checked: its hash and its place in the chain.
struct CheckedBlock {
    height: u64,
    hash: [u8; 32],
    state_root: [u8; 32],
    rules_version: u16,
}

/// Header consistency: field sizes, `tx_root` recomputed from the listed
/// transaction hashes, `header_version` equal to the rules version in force
/// at that height. Returns the block hash.
fn check_header(
    block: &EvidenceBlock,
    schedule: &[RulesUpgrade],
    check: Check,
) -> Result<CheckedBlock, VerifyError> {
    let header = &block.header;
    ensure(header.height >= 1, check, || {
        "height 0 is the genesis block: it has no commit signatures".into()
    })?;
    arr32(header.prev_hash.as_slice(), check, "prev_hash")?;
    let state_root = arr32(header.state_root.as_slice(), check, "state_root")?;
    let tx_root = arr32(header.tx_root.as_slice(), check, "tx_root")?;
    arr32(header.extension_root.as_slice(), check, "extension_root")?;
    for tx_hash in &block.tx_hashes {
        arr32(tx_hash.as_slice(), check, "transaction hash")?;
    }
    let computed = hashing::tx_root(
        &block
            .tx_hashes
            .iter()
            .map(|h| h.as_slice())
            .collect::<Vec<_>>(),
    );
    ensure(computed == tx_root, check, || {
        format!(
            "block {}: tx_root is {}, the listed transactions give {}",
            header.height,
            hex::encode(tx_root),
            hex::encode(computed)
        )
    })?;
    let rules_version = rules_version_at(schedule, header.height);
    ensure(header.header_version == rules_version, check, || {
        format!(
            "block {} states rules version {}, but version {rules_version} is in force at that \
             height",
            header.height, header.header_version
        )
    })?;
    Ok(CheckedBlock {
        height: header.height,
        hash: hashing::block_hash(block),
        state_root,
        rules_version,
    })
}

/// Commit quorum of a block under `set`, mirroring the node's rule: every
/// commit signature must come from a distinct validator of the set and must
/// verify (ML-DSA); at least `floor(2n/3) + 1` of them.
///
/// Preimage: the precommit digest (with the signature's own round) from
/// rules version 3; below it, the precommit digest or the legacy commit
/// digest. Returns the signers.
fn check_quorum(
    block: &EvidenceBlock,
    checked: &CheckedBlock,
    set: &ValidatorSet,
    fork_digest: &[u8; 4],
    check: Check,
) -> Result<Vec<Vec<u8>>, VerifyError> {
    let height = checked.height;
    ensure(!set.is_empty(), check, || {
        format!("block {height}: the validator set in force is empty")
    })?;
    ensure(!block.commit_signatures.is_empty(), check, || {
        format!("block {height} carries no commit signatures")
    })?;
    let legacy = (block.header.header_version < PRECOMMIT_RULES_VERSION)
        .then(|| hashing::legacy_commit_digest(fork_digest, height, &checked.hash));
    let mut signers: Vec<Vec<u8>> = Vec::new();
    let mut seen: HashSet<&[u8]> = HashSet::new();
    for commit in &block.commit_signatures {
        let address = commit.validator_address.as_slice();
        let address_hex = commit.validator_address.to_hex();
        ensure(seen.insert(address), check, || {
            format!("block {height}: validator {address_hex} signed twice")
        })?;
        let Some((alg_id, public_key, classical_key)) = set.get(address) else {
            return fail(
                check,
                format!(
                    "block {height}: signer {address_hex} is not in the validator set in force"
                ),
            );
        };
        let (Some(key_alg), Some(sig_alg)) =
            (AlgId::from_u16(*alg_id), AlgId::from_u16(commit.sig_alg_id))
        else {
            return fail(
                check,
                format!("block {height}: unknown signature algorithm for {address_hex}"),
            );
        };
        // From rules version 6 the key is the composite of the ML-DSA-65
        // key and the registered classical key, and nothing else: an
        // ML-DSA signature alone does not finalize a block.
        let public_key = if block.header.header_version >= HYBRID_RULES_VERSION {
            let joined = match (key_alg, classical_key) {
                (AlgId::MlDsa65, Some(classical)) => {
                    pqc_crypto::composite::composite_public_key_join(public_key, classical).ok()
                }
                _ => None,
            };
            let Some(bytes) = joined else {
                return fail(
                    check,
                    format!(
                        "block {height}: signer {address_hex} has no classical key in the \
                         validator set in force, and from rules version \
                         {HYBRID_RULES_VERSION} a commit signature is a composite"
                    ),
                );
            };
            PublicKey {
                alg_id: AlgId::MlDsa65EcdsaP384,
                bytes,
            }
        } else {
            PublicKey {
                alg_id: key_alg,
                bytes: public_key.clone(),
            }
        };
        let signature = Signature {
            alg_id: sig_alg,
            bytes: commit.signature.0.clone(),
        };
        let precommit = hashing::precommit_digest(fork_digest, height, commit.round, &checked.hash);
        let valid = MlDsaVerifier
            .verify(&public_key, &precommit, &signature)
            .is_ok()
            || legacy.is_some_and(|digest| {
                MlDsaVerifier
                    .verify(&public_key, &digest, &signature)
                    .is_ok()
            });
        ensure(valid, check, || {
            format!("block {height}: the commit signature of {address_hex} does not verify")
        })?;
        signers.push(address.to_vec());
    }
    let required = quorum_size(set.len());
    ensure(signers.len() >= required, check, || {
        format!(
            "block {height}: {} of {} validators signed, {required} are needed",
            signers.len(),
            set.len()
        )
    })?;
    Ok(signers)
}

/// A complete validator list against a state root. Returns the active set.
fn check_validator_set_proof(
    proof: &ValidatorSetProof,
    state_root: &[u8; 32],
    height: u64,
    witness_check: Check,
    records_check: Check,
) -> Result<ValidatorSet, VerifyError> {
    verify_category_witness(&proof.witness, hashing::CATEGORY_VALIDATOR, state_root).map_err(
        |err| {
            VerifyError::new(
                witness_check,
                format!("validators at block {height}: {err}"),
            )
        },
    )?;
    let leaves: Vec<_> = proof
        .witness
        .leaves
        .iter()
        .filter(|l| l.category == hashing::CATEGORY_VALIDATOR)
        .collect();
    ensure(leaves.len() == proof.records.len(), records_check, || {
        format!(
            "validators at block {height}: {} records for {} state leaves",
            proof.records.len(),
            leaves.len()
        )
    })?;
    let classical = check_classical_keys_proof(proof, state_root, height, records_check)?;
    let mut active = ValidatorSet::new();
    for (record, leaf) in proof.records.iter().zip(leaves) {
        let operator = record.operator.to_hex();
        arr32(
            record.operator.as_slice(),
            records_check,
            "validator operator",
        )?;
        ensure(record.operator == leaf.sort_key, records_check, || {
            format!(
                "validators at block {height}: record {operator} sits where the state has {}",
                leaf.sort_key.to_hex()
            )
        })?;
        let Some(leaf_hash) = hashing::validator_leaf_hash(record) else {
            return fail(
                records_check,
                format!(
                    "validators at block {height}: record {operator} has an unbonding start \
                     height that does not fit its status"
                ),
            );
        };
        ensure(
            leaf_hash.as_slice() == leaf.leaf_hash.as_slice(),
            records_check,
            || {
                format!(
                "validators at block {height}: record {operator} does not hash to its state leaf"
            )
            },
        )?;
        if record.status == ValidatorStatusName::Active {
            active.insert(
                record.operator.0.clone(),
                (
                    record.consensus_alg_id,
                    record.consensus_pk.0.clone(),
                    classical.get(&record.operator.0).cloned(),
                ),
            );
        }
    }
    Ok(active)
}

/// The classical keys of a validator list against the same state root:
/// complete, each record hashing to its leaf. Empty when the file carries
/// none, which is right for a state that has none; for a state that has
/// some, the blocks they sign do not verify.
fn check_classical_keys_proof(
    proof: &ValidatorSetProof,
    state_root: &[u8; 32],
    height: u64,
    check: Check,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, VerifyError> {
    let mut keys = BTreeMap::new();
    let Some(classical) = &proof.classical_keys else {
        return Ok(keys);
    };
    verify_category_witness(
        &classical.witness,
        hashing::CATEGORY_CLASSICAL_KEY,
        state_root,
    )
    .map_err(|err| VerifyError::new(check, format!("classical keys at block {height}: {err}")))?;
    let leaves: Vec<_> = classical
        .witness
        .leaves
        .iter()
        .filter(|l| l.category == hashing::CATEGORY_CLASSICAL_KEY)
        .collect();
    ensure(leaves.len() == classical.records.len(), check, || {
        format!(
            "classical keys at block {height}: {} records for {} state leaves",
            classical.records.len(),
            leaves.len()
        )
    })?;
    for (record, leaf) in classical.records.iter().zip(leaves) {
        let operator = record.operator.to_hex();
        ensure(
            record.operator == leaf.sort_key
                && hashing::classical_key_leaf_hash(record).as_slice() == leaf.leaf_hash.as_slice(),
            check,
            || {
                format!(
                    "classical keys at block {height}: record {operator} does not hash to \
                     its state leaf"
                )
            },
        )?;
        keys.insert(record.operator.0.clone(), record.classical_pk.0.clone());
    }
    Ok(keys)
}

/// A single leaf against a state root: exactly one leaf, of the expected
/// category and key. Returns the category leaf hash it carries.
fn check_leaf_witness(
    witness: &StateWitness,
    state_root: &[u8; 32],
    category: u8,
    sort_key: &[u8],
    check: Check,
) -> Result<Vec<u8>, VerifyError> {
    verify_witness(witness, state_root).map_err(|err| VerifyError::new(check, err.to_string()))?;
    let mut leaves = witness.leaves.iter();
    let (Some(leaf), None) = (leaves.next(), leaves.next()) else {
        return fail(check, "the witness must reveal exactly one leaf");
    };
    ensure(
        leaf.category == category && leaf.sort_key.as_slice() == sort_key,
        check,
        || {
            format!(
                "the witness is for leaf {:#04x}/{}, not {category:#04x}/{}",
                leaf.category,
                leaf.sort_key.to_hex(),
                hex::encode(sort_key)
            )
        },
    )?;
    Ok(leaf.leaf_hash.0.clone())
}

/// The payload of `attestation_create`: a CBOR map with integer keys
/// 1 subject, 2 attestation_type, 3 content_hash, 4 schema_id,
/// 5 metadata_hash (optional), 6 expires_at_height (optional).
struct PlainPayload {
    subject: [u8; 32],
    attestation_type: u16,
    content_hash: [u8; 32],
    schema_id: [u8; 32],
    metadata_hash: Option<[u8; 32]>,
    expires_at_height: Option<u64>,
}

fn decode_plain_payload(payload: &[u8]) -> Result<PlainPayload, String> {
    use ciborium::value::Value;
    let value: Value = ciborium::from_reader(payload).map_err(|err| err.to_string())?;
    let Value::Map(map) = value else {
        return Err("payload must be a CBOR map".into());
    };
    let hash32 = |value: Value| -> Result<[u8; 32], String> {
        match value {
            Value::Bytes(bytes) => <[u8; 32]>::try_from(bytes.as_slice())
                .map_err(|_| "expected a 32-byte string".to_string()),
            _ => Err("expected a byte string".into()),
        }
    };
    let integer = |value: Value| -> Result<i128, String> {
        match value {
            Value::Integer(integer) => Ok(i128::from(integer)),
            _ => Err("expected an integer".into()),
        }
    };
    let mut subject = None;
    let mut attestation_type = None;
    let mut content_hash = None;
    let mut schema_id = None;
    let mut metadata_hash = None;
    let mut expires_at_height = None;
    for (key, value) in map {
        match integer(key)? {
            1 => subject = Some(hash32(value)?),
            2 => {
                attestation_type = Some(
                    u16::try_from(integer(value)?)
                        .map_err(|_| "attestation_type out of range".to_string())?,
                );
            }
            3 => content_hash = Some(hash32(value)?),
            4 => schema_id = Some(hash32(value)?),
            5 => metadata_hash = Some(hash32(value)?),
            6 => {
                expires_at_height = Some(
                    u64::try_from(integer(value)?)
                        .map_err(|_| "expires_at_height out of range".to_string())?,
                );
            }
            other => return Err(format!("unknown payload key {other}")),
        }
    }
    Ok(PlainPayload {
        subject: subject.ok_or("missing subject")?,
        attestation_type: attestation_type.ok_or("missing attestation_type")?,
        content_hash: content_hash.ok_or("missing content_hash")?,
        schema_id: schema_id.ok_or("missing schema_id")?,
        metadata_hash,
        expires_at_height,
    })
}

/// What the transaction says the attestation is.
enum Payload {
    Plain(PlainPayload),
    LongTerm(AttestationCreateLtPayload),
}

/// The key the account holds under `key_version`, as the node's key lookup
/// selects it, with the conditions that can still be checked later:
///
/// * exactly one key has that version and its algorithm is the one named;
/// * `valid_from_height` is at or before the block of the transaction;
/// * the key may sign attestations;
/// * the key is not still `pending` at the state block.
///
/// A key that is `revoked` at the state block is accepted: the block of the
/// transaction was finalized, so the key was active then, and it was revoked
/// afterwards. The report says so.
fn lookup_key(
    account: &AccountEntry,
    key_version: u32,
    alg_id: u16,
    inclusion_height: u64,
    check: Check,
) -> Result<&AccountKeyEntry, VerifyError> {
    let mut matching = account.keys.iter().filter(|k| k.key_version == key_version);
    let (Some(key), None) = (matching.next(), matching.next()) else {
        return fail(
            check,
            format!("the account does not hold exactly one key with version {key_version}"),
        );
    };
    ensure(key.alg_id == alg_id, check, || {
        format!(
            "key version {key_version} is a {} key, the signature names {}",
            alg_name(key.alg_id),
            alg_name(alg_id)
        )
    })?;
    ensure(key.valid_from_height <= inclusion_height, check, || {
        format!(
            "key version {key_version} is valid from block {}, after the transaction's block \
             {inclusion_height}",
            key.valid_from_height
        )
    })?;
    ensure(
        key.allowed_tx_types & pqc_types::keyset::allowed_tx::ATTESTATION != 0,
        check,
        || format!("key version {key_version} may not sign attestations"),
    )?;
    ensure(key.status != KeyStatusName::Pending, check, || {
        format!("key version {key_version} is still pending at the state block")
    })?;
    Ok(key)
}

fn key_report(role: &'static str, key: &AccountKeyEntry) -> KeyReport {
    KeyReport {
        role,
        algorithm: alg_name(key.alg_id),
        alg_id: key.alg_id,
        key_version: key.key_version,
        valid_from_height: key.valid_from_height,
        status_at_state_block: match key.status {
            KeyStatusName::Revoked => "revoked",
            KeyStatusName::Active | KeyStatusName::Pending => "active",
        },
    }
}

fn verify_signature(
    key: &AccountKeyEntry,
    message: &[u8],
    sig_alg: AlgId,
    signature: &[u8],
) -> Result<(), String> {
    let key_alg = AlgId::from_u16(key.alg_id)
        .ok_or_else(|| format!("unknown key algorithm {:#06x}", key.alg_id))?;
    PqVerifier
        .verify(
            &PublicKey {
                alg_id: key_alg,
                bytes: key.public_key.0.clone(),
            },
            message,
            &Signature {
                alg_id: sig_alg,
                bytes: signature.to_vec(),
            },
        )
        .map_err(|err| err.to_string())
}

fn block_report(
    block: &EvidenceBlock,
    checked: &CheckedBlock,
    signers: &[Vec<u8>],
    set: &ValidatorSet,
    node_ids: &BTreeMap<Vec<u8>, String>,
) -> BlockReport {
    let nanoseconds = checked.rules_version >= NANOSECOND_RULES_VERSION;
    BlockReport {
        height: checked.height,
        block_hash: hex::encode(checked.hash),
        timestamp: block.header.timestamp,
        timestamp_unit: if nanoseconds { "ns" } else { "s" },
        timestamp_unix_seconds: if nanoseconds {
            block.header.timestamp / 1_000_000_000
        } else {
            block.header.timestamp
        },
        rules_version: checked.rules_version,
        signed_by: signers
            .iter()
            .map(|address| SignerReport {
                address: hex::encode(address),
                node_id: node_ids.get(address).cloned(),
            })
            .collect(),
        validator_set_size: set.len(),
        quorum: quorum_size(set.len()),
    }
}

/// The batch proof folds to its root. Returns the root and the fingerprint
/// used for the document leaf.
fn check_batch_proof(
    proof: &BatchProofFile,
    evidence: &Evidence,
    document_fingerprint: Option<&[u8]>,
) -> Result<([u8; 48], BatchReport), VerifyError> {
    use pqc_types::batch::{
        batch_leaf, batch_root_from_proof, batch_schema_id, BatchProofStep, SiblingSide,
    };
    let check = Check::BatchProof;
    ensure(
        proof.format == BATCH_PROOF_FORMAT && proof.tree_hash == BATCH_TREE_HASH,
        check,
        || {
            format!(
                "the proof is a {:?} / {:?} file, this version reads {BATCH_PROOF_FORMAT} / \
                 {BATCH_TREE_HASH}",
                proof.format, proof.tree_hash
            )
        },
    )?;
    ensure(
        proof
            .schema_id
            .eq_ignore_ascii_case(&hex::encode(batch_schema_id())),
        check,
        || "the proof names an unknown schema_id".into(),
    )?;
    if let Some(anchor) = &proof.anchor {
        ensure(
            anchor.chain_id == evidence.network.chain_id
                && anchor
                    .attestation_id
                    .eq_ignore_ascii_case(&evidence.attestation_id.to_hex()),
            check,
            || {
                format!(
                    "the proof says it is anchored by attestation {} on {}, not by this one",
                    anchor.attestation_id, anchor.chain_id
                )
            },
        )?;
    }
    let node = |text: &str, what: &str| -> Result<[u8; 48], VerifyError> {
        hex::decode(text)
            .ok()
            .and_then(|bytes| <[u8; 48]>::try_from(bytes.as_slice()).ok())
            .ok_or_else(|| VerifyError::new(check, format!("{what} must be 48 bytes of hex")))
    };
    let root = node(&proof.root, "the batch root")?;
    let steps = proof
        .path
        .iter()
        .map(|step| {
            Ok(BatchProofStep {
                side: SiblingSide::from_name(&step.side).ok_or_else(|| {
                    VerifyError::new(
                        check,
                        format!("path side {:?} is not left/right", step.side),
                    )
                })?,
                sibling: node(&step.hash, "a path hash")?,
            })
        })
        .collect::<Result<Vec<_>, VerifyError>>()?;
    let alg = FingerprintAlgName::from_name(&proof.document.fingerprint_alg).ok_or_else(|| {
        VerifyError::new(
            check,
            format!(
                "unknown document fingerprint algorithm {:?}",
                proof.document.fingerprint_alg
            ),
        )
    })?;
    let fingerprint = match document_fingerprint {
        Some(fingerprint) => fingerprint.to_vec(),
        None => hex::decode(&proof.document.fingerprint).map_err(|_| {
            VerifyError::new(check, "the document fingerprint in the proof is not hex")
        })?,
    };
    let leaf = batch_leaf(alg.into(), &fingerprint)
        .map_err(|err| VerifyError::new(check, err.to_string()))?;
    let computed = batch_root_from_proof(leaf, &steps)
        .map_err(|err| VerifyError::new(check, err.to_string()))?;
    ensure(computed == root, check, || {
        "the document does not lead to the root the proof names".into()
    })?;
    Ok((
        root,
        BatchReport {
            root: hex::encode(root),
            document_index: proof.document.index,
            document_name: proof.document.name.clone(),
            document_fingerprint_alg: alg.name().to_string(),
            document_fingerprint: hex::encode(&fingerprint),
            count: proof.count,
        },
    ))
}

/// Fingerprint of the document the caller supplied, if any.
fn supplied_fingerprint(
    document: Option<&DocumentCheck>,
    alg: Option<FingerprintAlgName>,
) -> Result<Option<Vec<u8>>, VerifyError> {
    let check = Check::DocumentFingerprint;
    match document {
        None => Ok(None),
        Some(DocumentCheck::Fingerprint(fingerprint)) => Ok(Some(fingerprint.clone())),
        Some(DocumentCheck::File(path)) => {
            let Some(alg) = alg else {
                return fail(
                    check,
                    "this attestation carries a 32-byte content hash without naming a hash \
                     function: give the fingerprint instead of the file",
                );
            };
            let file = std::fs::File::open(path).map_err(|err| {
                VerifyError::new(check, format!("failed to open {}: {err}", path.display()))
            })?;
            fingerprint_reader(alg, file).map(Some).map_err(|err| {
                VerifyError::new(check, format!("failed to read {}: {err}", path.display()))
            })
        }
        Some(DocumentCheck::Hashed(fingerprints)) => {
            let Some(alg) = alg else {
                return fail(
                    check,
                    "this attestation carries a 32-byte content hash without naming a hash \
                     function: give the fingerprint instead of the document",
                );
            };
            Ok(Some(fingerprints.of(alg).to_vec()))
        }
    }
}

/// Kind (when known) and imprint of what the caller gave, read as an object.
fn supplied_object(
    document: &DocumentCheck,
) -> Result<(Option<pqc_types::imprint::ObjectKind>, [u8; 48]), VerifyError> {
    use pqc_types::imprint::ObjectKind;
    let check = Check::DocumentFingerprint;
    match document {
        DocumentCheck::Fingerprint(fingerprint) => <[u8; 48]>::try_from(fingerprint.as_slice())
            .map(|imprint| (None, imprint))
            .map_err(|_| {
                VerifyError::new(
                    check,
                    format!("an imprint is 48 bytes, got {}", fingerprint.len()),
                )
            }),
        DocumentCheck::File(path) => crate::object::imprint_of_path(path)
            .map(|(kind, imprint)| (Some(kind), imprint))
            .map_err(|err| VerifyError::new(check, err)),
        DocumentCheck::Hashed(fingerprints) => Ok((Some(ObjectKind::Blob), fingerprints.blob)),
    }
}

/// The bytes the caller gave, for a proof that ends at a chunk.
fn supplied_chunk(document: Option<&DocumentCheck>) -> Result<Vec<u8>, VerifyError> {
    let check = Check::ObjectProof;
    let too_long = || {
        VerifyError::new(
            check,
            "the proof ends at a chunk: what is given must be that chunk, at most 1 048 576 bytes",
        )
    };
    match document {
        None | Some(DocumentCheck::Fingerprint(_)) => fail(
            check,
            "the proof ends at a chunk: give the bytes of that chunk",
        ),
        Some(DocumentCheck::File(path)) => {
            let meta = std::fs::metadata(path).map_err(|err| {
                VerifyError::new(check, format!("failed to read {}: {err}", path.display()))
            })?;
            if !meta.is_file() || meta.len() > pqc_types::imprint::CHUNK_SIZE as u64 {
                return Err(too_long());
            }
            std::fs::read(path).map_err(|err| {
                VerifyError::new(check, format!("failed to read {}: {err}", path.display()))
            })
        }
        Some(DocumentCheck::Hashed(fingerprints)) => {
            fingerprints.small.clone().ok_or_else(too_long)
        }
    }
}

/// Checks 44, 45 and 38 for an attestation that anchors an imprint: the object
/// proof, when the file has one, and what the caller gave. Returns the
/// report and whether something given was compared and matched.
fn check_object(
    evidence: &Evidence,
    declared: Option<pqc_types::imprint::ObjectKind>,
    anchored: Option<[u8; 48]>,
    document: Option<&DocumentCheck>,
    log: &mut CheckLog,
) -> Result<(ObjectReport, bool), VerifyError> {
    use pqc_types::imprint::{follow_proof, ProofStep, Proved};
    let same_object = |kind: Option<pqc_types::imprint::ObjectKind>,
                       imprint: [u8; 48],
                       wanted_kind: pqc_types::imprint::ObjectKind,
                       wanted: [u8; 48],
                       what: &str|
     -> Result<(), VerifyError> {
        ensure(
            imprint == wanted && kind.is_none_or(|kind| kind == wanted_kind),
            Check::DocumentFingerprint,
            || {
                format!(
                    "what was given is a {} with imprint {}, {what} is a {} with imprint {}",
                    kind.map_or("object", pqc_types::imprint::ObjectKind::name),
                    hex::encode(imprint),
                    wanted_kind.name(),
                    hex::encode(wanted)
                )
            },
        )
    };
    let Some(file) = &evidence.object_proof else {
        log.skipped(Check::ObjectProof, "no object proof in the file");
        log.skipped(Check::ObjectAnchored, "no object proof in the file");
        let (Some(kind), Some(imprint)) = (declared, anchored) else {
            return fail(
                Check::ObjectAnchored,
                "the attestation does not anchor an imprint",
            );
        };
        let mut matched = false;
        if let Some(document) = document {
            let (given_kind, given) = supplied_object(document)?;
            same_object(given_kind, given, kind, imprint, "the object attested")?;
            matched = true;
        }
        return Ok((
            ObjectReport {
                kind: kind.name().to_string(),
                imprint: hex::encode(imprint),
                part: None,
                part_kind: None,
                part_imprint: None,
                chunk: None,
            },
            matched,
        ));
    };

    let check = Check::ObjectProof;
    let proof =
        crate::object::parse_object_proof(file).map_err(|err| VerifyError::new(check, err))?;
    if let Some(anchor) = &file.anchor {
        ensure(
            anchor.chain_id == evidence.network.chain_id
                && anchor
                    .attestation_id
                    .eq_ignore_ascii_case(&evidence.attestation_id.to_hex()),
            check,
            || {
                format!(
                    "the proof says it is anchored by attestation {} on {}, not by this one",
                    anchor.attestation_id, anchor.chain_id
                )
            },
        )?;
    }
    let chunk = if proof.ends_at_chunk() {
        Some(supplied_chunk(document)?)
    } else {
        None
    };
    let proved = follow_proof(proof.root_kind, &proof.root, &proof.steps, chunk.as_deref())
        .map_err(|err| VerifyError::new(check, err.to_string()))?;
    log.passed(check);

    ensure(anchored == Some(proof.root), Check::ObjectAnchored, || {
        "the attestation does not anchor the imprint the proof starts from".into()
    })?;
    ensure(
        declared == Some(proof.root_kind),
        Check::ObjectAnchored,
        || {
            format!(
                "the attestation does not declare the {} schema: its fingerprint is not the                  imprint of a {}",
                proof.root_kind.name(),
                proof.root_kind.name()
            )
        },
    )?;
    log.passed(Check::ObjectAnchored);

    // Kind and imprint of the part: the entry of the last tree step, or the
    // root when the proof has none.
    let (part_kind, part_imprint) = proof
        .steps
        .iter()
        .rev()
        .find_map(|step| match step {
            ProofStep::Tree { kind, imprint, .. } => Some((*kind, *imprint)),
            ProofStep::Chunk { .. } => None,
        })
        .unwrap_or((proof.root_kind, proof.root));
    let mut matched = false;
    let chunk_index = match proved {
        Proved::Chunk { index } => {
            matched = true;
            Some(index)
        }
        Proved::Object { kind, imprint } => {
            if let Some(document) = document {
                let (given_kind, given) = supplied_object(document)?;
                same_object(
                    given_kind,
                    given,
                    kind,
                    imprint,
                    "the part the proof is about",
                )?;
                matched = true;
            }
            None
        }
    };
    Ok((
        ObjectReport {
            kind: proof.root_kind.name().to_string(),
            imprint: hex::encode(proof.root),
            part: Some(proof.part()),
            part_kind: Some(part_kind.name().to_string()),
            part_imprint: Some(hex::encode(part_imprint)),
            chunk: chunk_index,
        },
        matched,
    ))
}

/// Verify an evidence file.
///
/// Returns the report of what was established, or the first check that
/// failed. Never touches the network.
pub fn verify(evidence: &Evidence, options: &VerifyOptions) -> Result<Report, VerifyError> {
    let mut log = CheckLog::default();
    let mut warnings: Vec<String> = Vec::new();

    // ── 1. Format and trust anchor ──────────────────────────────────────────
    // A record with versions or links is a `viper-evidence-v2`, a record
    // without is a `viper-evidence-v1`: one name for one shape.
    let expected_format = if evidence.state.attestation.record.relations.is_some() {
        EVIDENCE_FORMAT_V2
    } else {
        EVIDENCE_FORMAT
    };
    let format: &'static str = expected_format;
    ensure(evidence.format == expected_format, Check::Format, || {
        if evidence.format == EVIDENCE_FORMAT || evidence.format == EVIDENCE_FORMAT_V2 {
            format!(
                "format is {:?}, an attestation record {} versions or links is a \
                 {expected_format}",
                evidence.format,
                if evidence.state.attestation.record.relations.is_some() {
                    "with"
                } else {
                    "without"
                }
            )
        } else {
            format!(
                "format is {:?}, this version reads {EVIDENCE_FORMAT} and {EVIDENCE_FORMAT_V2}",
                evidence.format
            )
        }
    })?;
    let attestation_id = arr32(
        evidence.attestation_id.as_slice(),
        Check::Format,
        "attestation_id",
    )?;
    log.passed(Check::Format);

    let anchor = &evidence.network;
    let genesis_set = check_anchor(anchor)?;
    log.passed(Check::NetworkAnchor);
    let schedule = anchor.rules_schedule.as_slice();
    check_schedule(schedule)?;
    log.passed(Check::NetworkRulesSchedule);

    let genesis_root = hashing::genesis_validators_root(&anchor.genesis_validators);
    let fork_digest = hashing::fork_digest(anchor.fork_version, &genesis_root);

    let known = known_network(&anchor.chain_id);
    let mut effective_schedule: Vec<RulesUpgrade> = schedule.to_vec();
    match known {
        Some(network) => {
            ensure(
                network.fork_digest == fork_digest,
                Check::NetworkKnown,
                || {
                    format!(
                        "the genesis validators give fork digest {}, {} has {}",
                        hex::encode(fork_digest),
                        network.chain_id,
                        hex::encode(network.fork_digest)
                    )
                },
            )?;
            let compiled: Vec<RulesUpgrade> = network
                .rules_schedule
                .iter()
                .map(|&(rules_version, activation_height)| RulesUpgrade {
                    rules_version,
                    activation_height,
                })
                .collect();
            // The file and this build must agree on every upgrade both know.
            // A file written before the latest upgrade was scheduled lists
            // fewer of them and is still a proof: the upgrades it lacks are
            // taken from this build, so a block at or above one of them is
            // checked under the rules the network had there.
            let common = schedule.len().min(compiled.len());
            ensure(
                schedule.get(..common) == compiled.get(..common),
                Check::NetworkKnown,
                || {
                    format!(
                        "the rules upgrades in the file differ from those of {}",
                        network.chain_id
                    )
                },
            )?;
            if schedule.len() > compiled.len() {
                warnings.push(format!(
                    "the file lists rules upgrades this build does not know for {}; it may be \
                     older than the network",
                    network.chain_id
                ));
            }
            if compiled.len() > schedule.len() {
                effective_schedule = compiled;
            }
            log.passed(Check::NetworkKnown);
        }
        None => log.skipped(
            Check::NetworkKnown,
            format!("{:?} is not a network this build knows", anchor.chain_id),
        ),
    }
    let schedule = effective_schedule.as_slice();
    let genesis_file_sha256 = match &options.genesis {
        Some(genesis) => {
            let check = Check::NetworkGenesisFile;
            ensure(genesis.chain_id == anchor.chain_id, check, || {
                format!(
                    "the genesis file is for {:?}, the evidence for {:?}",
                    genesis.chain_id, anchor.chain_id
                )
            })?;
            ensure(genesis.fork_version == anchor.fork_version, check, || {
                "the fork version differs from the genesis file".into()
            })?;
            ensure(
                same_validators(&genesis.genesis_validators, &anchor.genesis_validators),
                check,
                || "the genesis validators differ from the genesis file".into(),
            )?;
            log.passed(check);
            Some(hex::encode(genesis.sha256))
        }
        None => {
            log.skipped(Check::NetworkGenesisFile, "no genesis file given");
            None
        }
    };
    if known.is_none() && options.genesis.is_none() {
        warnings.push(format!(
            "the genesis of {:?} was not compared with anything: the file proves itself only \
             against the validator set it carries. Give the network's genesis file.",
            anchor.chain_id
        ));
    }

    let mut node_ids: BTreeMap<Vec<u8>, String> = anchor
        .genesis_validators
        .iter()
        .filter_map(|v| Some((v.address.0.clone(), v.node_id.clone()?)))
        .collect();

    // ── 2. Validator-set changes ────────────────────────────────────────────
    let state_height = evidence.state.block.header.height;
    let inclusion_height = evidence.inclusion.block.header.height;
    // (height after which the set applies, set): genesis first.
    let mut history: Vec<(u64, ValidatorSet)> = vec![(0, genesis_set)];
    let mut block_hashes: BTreeMap<u64, [u8; 32]> = BTreeMap::new();
    for handoff in &evidence.handoffs {
        let height = handoff.block.header.height;
        let (previous_height, set) = history
            .last()
            .ok_or_else(|| VerifyError::new(Check::HandoffsOrder, "empty history"))?;
        ensure(height > *previous_height, Check::HandoffsOrder, || {
            format!("the change at block {height} is listed after block {previous_height}")
        })?;
        ensure(height <= state_height, Check::HandoffsOrder, || {
            format!("the change at block {height} is after the state block {state_height}")
        })?;
        let checked = check_header(&handoff.block, schedule, Check::HandoffsHeader)?;
        check_quorum(
            &handoff.block,
            &checked,
            set,
            &fork_digest,
            Check::HandoffsQuorum,
        )?;
        let new_set = check_validator_set_proof(
            &handoff.validators,
            &checked.state_root,
            height,
            Check::HandoffsWitness,
            Check::HandoffsRecords,
        )?;
        ensure(&new_set != set, Check::HandoffsChange, || {
            format!("the active validator set after block {height} is the same as before it")
        })?;
        for record in &handoff.validators.records {
            node_ids.insert(record.operator.0.clone(), record.node_id.clone());
        }
        block_hashes.insert(height, checked.hash);
        history.push((height, new_set));
    }
    let handoff_note = match evidence.handoffs.len() {
        0 => "no validator-set change in the file".to_string(),
        n => format!("{n} validator-set changes"),
    };
    for check in [
        Check::HandoffsOrder,
        Check::HandoffsHeader,
        Check::HandoffsQuorum,
        Check::HandoffsWitness,
        Check::HandoffsRecords,
        Check::HandoffsChange,
    ] {
        log.passed_with(check, handoff_note.clone());
    }
    // The set that signs block `height`: the one after the last change
    // strictly before it (a block is signed by the set of its parent state).
    let empty_set = ValidatorSet::new();
    let set_in_force = |height: u64| -> &ValidatorSet {
        history
            .iter()
            .rev()
            .find(|(changed_at, _)| *changed_at < height)
            .map_or(&empty_set, |(_, set)| set)
    };

    // ── 3. The block of the transaction ─────────────────────────────────────
    let inclusion = &evidence.inclusion;
    let included = check_header(&inclusion.block, schedule, Check::InclusionHeader)?;
    log.passed(Check::InclusionHeader);
    let inclusion_set = set_in_force(inclusion_height);
    let inclusion_signers = check_quorum(
        &inclusion.block,
        &included,
        inclusion_set,
        &fork_digest,
        Check::InclusionQuorum,
    )?;
    log.passed(Check::InclusionQuorum);
    let listed = usize::try_from(inclusion.tx_index)
        .ok()
        .and_then(|index| inclusion.block.tx_hashes.get(index));
    ensure(
        listed.is_some_and(|hash| hash.as_slice() == attestation_id.as_slice()),
        Check::InclusionTxIndex,
        || {
            format!(
                "block {inclusion_height} does not list transaction {} at position {}",
                hex::encode(attestation_id),
                inclusion.tx_index
            )
        },
    )?;
    log.passed(Check::InclusionTxIndex);
    let computed_tx_hash = hashing::tx_hash(inclusion.tx_bytes.as_slice());
    ensure(
        computed_tx_hash == attestation_id,
        Check::InclusionTxHash,
        || {
            format!(
                "the transaction bytes hash to {}, not to the attestation id",
                hex::encode(computed_tx_hash)
            )
        },
    )?;
    log.passed(Check::InclusionTxHash);

    // ── 4. The transaction ──────────────────────────────────────────────────
    let tx: Transaction = pqc_tx::codec::decode_tx(inclusion.tx_bytes.as_slice())
        .map_err(|err| VerifyError::new(Check::TxDecode, err.to_string()))?;
    let reencoded = pqc_tx::codec::encode_tx(&tx)
        .map_err(|err| VerifyError::new(Check::TxDecode, err.to_string()))?;
    ensure(reencoded == inclusion.tx_bytes.0, Check::TxDecode, || {
        "the transaction bytes are not in canonical encoding".into()
    })?;
    log.passed(Check::TxDecode);
    ensure(
        tx.chain_id == anchor.chain_id.as_bytes(),
        Check::TxChainId,
        || {
            format!(
                "the transaction is for chain {:?}, the evidence for {:?}",
                String::from_utf8_lossy(&tx.chain_id),
                anchor.chain_id
            )
        },
    )?;
    log.passed(Check::TxChainId);
    let payload = match tx.msg_type {
        MsgType::AttestationCreate => Payload::Plain(
            decode_plain_payload(&tx.payload)
                .map_err(|err| VerifyError::new(Check::TxMsgType, err))?,
        ),
        MsgType::AttestationCreateLt => Payload::LongTerm(
            AttestationCreateLtPayload::decode(&tx.payload)
                .map_err(|err| VerifyError::new(Check::TxMsgType, err.to_string()))?,
        ),
        other => {
            return fail(
                Check::TxMsgType,
                format!(
                    "the transaction is of type {:#06x}, not an attestation",
                    other as u16
                ),
            )
        }
    };
    log.passed(Check::TxMsgType);

    // ── 5. The state at a later block ───────────────────────────────────────
    let state = &evidence.state;
    ensure(state_height >= inclusion_height, Check::StateHeight, || {
        format!(
            "the state block {state_height} is before the transaction's block \
                 {inclusion_height}"
        )
    })?;
    log.passed(Check::StateHeight);
    let tip = check_header(&state.block, schedule, Check::StateHeader)?;
    log.passed(Check::StateHeader);
    let state_set = set_in_force(state_height);
    let state_signers = check_quorum(
        &state.block,
        &tip,
        state_set,
        &fork_digest,
        Check::StateQuorum,
    )?;
    log.passed(Check::StateQuorum);

    for (height, hash) in [(included.height, included.hash), (tip.height, tip.hash)] {
        let known_hash = *block_hashes.entry(height).or_insert(hash);
        ensure(known_hash == hash, Check::BlocksConsistent, || {
            format!("the file holds two different blocks at height {height}")
        })?;
    }
    log.passed(Check::BlocksConsistent);

    let set_at_tip = check_validator_set_proof(
        &state.validators,
        &tip.state_root,
        state_height,
        Check::StateValidatorsWitness,
        Check::StateValidatorsRecords,
    )?;
    log.passed(Check::StateValidatorsWitness);
    log.passed(Check::StateValidatorsRecords);
    let final_set = history.last().map_or(&empty_set, |(_, set)| set);
    ensure(&set_at_tip == final_set, Check::StateValidatorSet, || {
        format!(
            "the active validator set at block {state_height} is not the one the listed \
             changes lead to: a change is missing from the file"
        )
    })?;
    log.passed(Check::StateValidatorSet);
    for record in &state.validators.records {
        node_ids.insert(record.operator.0.clone(), record.node_id.clone());
    }

    let account = &state.account.record;
    let account_leaf = check_leaf_witness(
        &state.account.witness,
        &tip.state_root,
        hashing::CATEGORY_ACCOUNT,
        account.address.as_slice(),
        Check::StateAccountWitness,
    )?;
    log.passed(Check::StateAccountWitness);
    ensure(
        hashing::account_leaf_hash(account).as_slice() == account_leaf.as_slice(),
        Check::StateAccountLeaf,
        || "the account record does not hash to its state leaf".into(),
    )?;
    log.passed(Check::StateAccountLeaf);
    ensure(
        account.address.as_slice() == tx.sender.0.as_slice(),
        Check::StateAccountSender,
        || {
            format!(
                "the account is {}, the transaction was sent by {}",
                account.address.to_hex(),
                tx.sender.to_hex()
            )
        },
    )?;
    log.passed(Check::StateAccountSender);

    let attestation = &state.attestation.record;
    let attestation_leaf = check_leaf_witness(
        &state.attestation.witness,
        &tip.state_root,
        hashing::CATEGORY_ATTESTATION,
        attestation.attestation_id.as_slice(),
        Check::StateAttestationWitness,
    )?;
    log.passed(Check::StateAttestationWitness);
    ensure(
        hashing::attestation_leaf_hash(attestation).as_slice() == attestation_leaf.as_slice(),
        Check::StateAttestationLeaf,
        || "the attestation record does not hash to its state leaf".into(),
    )?;
    log.passed(Check::StateAttestationLeaf);
    check_attestation_matches_tx(
        attestation,
        &attestation_id,
        &tx,
        &payload,
        inclusion_height,
    )?;
    log.passed(Check::StateAttestationMatchesTx);

    // ── 6. The attester's signatures ────────────────────────────────────────
    let tx_fork_digest = ForkDigest(fork_digest);
    let mut keys = Vec::new();
    let envelope_key = lookup_key(
        account,
        tx.sig_key_version,
        tx.sig_alg_id.as_u16(),
        inclusion_height,
        Check::SignatureKey,
    )?;
    log.passed(Check::SignatureKey);
    let preimage = pqc_tx::preimage::build_preimage(&tx_fork_digest, &tx)
        .map_err(|err| VerifyError::new(Check::SignatureEnvelope, err.to_string()))?;
    verify_signature(envelope_key, &preimage, tx.sig_alg_id, &tx.signature).map_err(|err| {
        VerifyError::new(
            Check::SignatureEnvelope,
            format!("the signature on the transaction does not verify: {err}"),
        )
    })?;
    log.passed(Check::SignatureEnvelope);
    keys.push(key_report("envelope", envelope_key));

    match &payload {
        Payload::LongTerm(lt) => {
            ensure(
                is_lt_envelope_alg(tx.sig_alg_id) && is_cosig_alg(lt.cosig_alg_id),
                Check::CosignatureKey,
                || {
                    format!(
                        "{} with {} is not a long-term signature pair",
                        alg_name(tx.sig_alg_id.as_u16()),
                        alg_name(lt.cosig_alg_id.as_u16())
                    )
                },
            )?;
            let cosig_key = lookup_key(
                account,
                lt.cosig_key_version,
                lt.cosig_alg_id.as_u16(),
                inclusion_height,
                Check::CosignatureKey,
            )?;
            log.passed(Check::CosignatureKey);
            let cosig_preimage = lt.cosig_preimage(&tx_fork_digest, &tx.sender, tx.nonce);
            verify_signature(cosig_key, &cosig_preimage, lt.cosig_alg_id, &lt.cosignature)
                .map_err(|err| {
                    VerifyError::new(
                        Check::CosignatureSignature,
                        format!("the co-signature does not verify: {err}"),
                    )
                })?;
            log.passed(Check::CosignatureSignature);
            keys.push(key_report("cosignature", cosig_key));
        }
        Payload::Plain(_) => {
            let why = "an attestation_create carries one signature";
            log.skipped(Check::CosignatureKey, why);
            log.skipped(Check::CosignatureSignature, why);
        }
    }
    for key in &keys {
        if key.status_at_state_block == "revoked" {
            warnings.push(format!(
                "the {} key (version {}) was revoked after the attestation was made; it was \
                 valid at block {inclusion_height}",
                key.role, key.key_version
            ));
        }
    }

    // ── 7. Batch proof and local document ───────────────────────────────────
    let long_term = attestation.long_term.as_ref();
    let batch_document_alg = evidence
        .batch_proof
        .as_ref()
        .and_then(|proof| FingerprintAlgName::from_name(&proof.document.fingerprint_alg));
    let document_alg = match &evidence.batch_proof {
        Some(_) => batch_document_alg,
        None => long_term.map(|lt| lt.fingerprint_alg),
    };
    // An attestation that anchors an imprint (`specs/imprint.md`): what is
    // given is compared as an object, a file or a folder, not as one digest.
    let anchored_imprint = long_term
        .filter(|lt| lt.fingerprint_alg == FingerprintAlgName::Sha3_384)
        .and_then(|lt| <[u8; 48]>::try_from(lt.fingerprint.as_slice()).ok());
    let object_declared = anchored_imprint.and_then(|_| {
        <[u8; 32]>::try_from(attestation.schema_id.as_slice())
            .ok()
            .and_then(|schema_id| pqc_types::imprint::ObjectKind::from_schema_id(&schema_id))
    });
    let is_object = evidence.object_proof.is_some() || object_declared.is_some();
    ensure(
        evidence.object_proof.is_none() || evidence.batch_proof.is_none(),
        Check::ObjectProof,
        || {
            "the file carries a batch proof and an object proof: one attestation anchors one root"
                .into()
        },
    )?;
    let supplied = if is_object {
        None
    } else {
        supplied_fingerprint(options.document.as_ref(), document_alg)?
    };
    let mut document_matched = false;
    let batch = match &evidence.batch_proof {
        Some(proof) => {
            if let Some(supplied) = &supplied {
                ensure(
                    hex::decode(&proof.document.fingerprint).ok().as_ref() == Some(supplied),
                    Check::DocumentFingerprint,
                    || {
                        format!(
                            "the document given has fingerprint {}, the proof is for {}",
                            hex::encode(supplied),
                            proof.document.fingerprint
                        )
                    },
                )?;
            }
            let (root, report) = check_batch_proof(proof, evidence, supplied.as_deref())?;
            log.passed(Check::BatchProof);
            let anchored = long_term.is_some_and(|lt| {
                lt.fingerprint_alg == FingerprintAlgName::Sha3_384
                    && lt.fingerprint.as_slice() == root.as_slice()
            });
            ensure(anchored, Check::BatchAnchored, || {
                "the attestation does not anchor the root of the batch proof".into()
            })?;
            ensure(
                attestation.schema_id.as_slice() == pqc_types::batch::batch_schema_id().as_slice(),
                Check::BatchAnchored,
                || {
                    "the attestation does not declare the batch schema: its fingerprint is not \
                     a batch root"
                        .into()
                },
            )?;
            log.passed(Check::BatchAnchored);
            Some(report)
        }
        None => {
            log.skipped(Check::BatchProof, "no batch proof in the file");
            log.skipped(Check::BatchAnchored, "no batch proof in the file");
            if let Some(supplied) = &supplied {
                let attested = match long_term {
                    Some(lt) => lt.fingerprint.as_slice(),
                    None => attestation.content_hash.as_slice(),
                };
                ensure(
                    supplied.as_slice() == attested,
                    Check::DocumentFingerprint,
                    || {
                        format!(
                            "the document given has fingerprint {}, the attestation is for {}",
                            hex::encode(supplied),
                            hex::encode(attested)
                        )
                    },
                )?;
            }
            None
        }
    };
    let object = if is_object {
        let (report, matched) = check_object(
            evidence,
            object_declared,
            anchored_imprint,
            options.document.as_ref(),
            &mut log,
        )?;
        document_matched = matched;
        Some(report)
    } else {
        log.skipped(
            Check::ObjectProof,
            "the attestation does not anchor an imprint",
        );
        log.skipped(
            Check::ObjectAnchored,
            "the attestation does not anchor an imprint",
        );
        None
    };
    match &supplied {
        _ if document_matched => log.passed(Check::DocumentFingerprint),
        Some(_) => {
            document_matched = true;
            log.passed(Check::DocumentFingerprint);
        }
        None => {
            log.skipped(
                Check::DocumentFingerprint,
                "no document or fingerprint given",
            );
            if batch.is_some() {
                warnings.push(
                    "no document was given: the fingerprint in the batch proof was used as \
                     written, not recomputed from a file"
                        .to_string(),
                );
            }
        }
    }

    // ── External anchors of the block of the transaction ────────────────────
    let anchors = crate::verify_anchors::check_anchors(
        evidence.anchors.as_ref(),
        &fork_digest,
        included.height,
        &included.hash,
        options,
        &mut log,
        &mut warnings,
    )?;
    let block = block_report(
        &inclusion.block,
        &included,
        &inclusion_signers,
        inclusion_set,
        &node_ids,
    );
    if let Some(anchors) = &anchors {
        match anchors.existed_before_unix {
            Some(unix) if unix < block.timestamp_unix_seconds => warnings.push(format!(
                "the earliest anchor ({}) is BEFORE the time the block states ({}): the clock \
                 of the proposer was ahead, or the time in the header is not to be relied on",
                crate::report::unix_seconds_utc(unix),
                crate::report::unix_seconds_utc(block.timestamp_unix_seconds)
            )),
            Some(_) => {}
            None => warnings.push(
                "the external anchors of this file give no time yet: see the external anchors \
                 section"
                    .to_string(),
            ),
        }
    }
    let mut trust_limits: Vec<String> = TRUST_LIMITS.iter().map(|s| (*s).to_string()).collect();
    if let Some(limit) = trust_limits.get_mut(1) {
        *limit = long_range_limit(anchors.as_ref());
    }

    // ── Report ──────────────────────────────────────────────────────────────
    let attestation_report = AttestationReport {
        attestation_id: hex::encode(attestation_id),
        kind: match payload {
            Payload::Plain(_) => "attestation_create",
            Payload::LongTerm(_) => "attestation_create_lt",
        },
        attester: account.address.to_hex(),
        subject: attestation.subject.to_hex(),
        attestation_type: attestation.attestation_type,
        attestation_type_name: pqc_types::attestation::attestation_type_name(
            attestation.attestation_type,
        ),
        schema_id: attestation.schema_id.to_hex(),
        content_hash: attestation.content_hash.to_hex(),
        fingerprint_alg: long_term.map(|lt| lt.fingerprint_alg.name()),
        fingerprint: long_term.map(|lt| lt.fingerprint.to_hex()),
        metadata_hash: attestation.metadata_hash.as_ref().map(|m| m.to_hex()),
        expires_at_height: attestation.expires_at_height,
        status: match attestation.status {
            AttestationStatusName::Active => "active",
            AttestationStatusName::Revoked => "revoked",
        },
        revocation: attestation.revocation.as_ref().map(|r| RevocationReport {
            revoked_at_height: r.revoked_at_height,
            revoker: r.revoker.to_hex(),
            revocation_reason_hash: r.revocation_reason_hash.as_ref().map(|h| h.to_hex()),
        }),
        expired_at_state_block: attestation
            .expires_at_height
            .is_some_and(|expires| state_height >= expires),
        relations: attestation.relations.as_ref().map(|r| RelationsReport {
            origin: r
                .version
                .as_ref()
                .map_or_else(|| hex::encode(attestation_id), |v| v.origin.to_hex()),
            version: r.version.as_ref().map_or(1, |v| v.version),
            previous: r.version.as_ref().map(|v| v.previous.to_hex()),
            successor: r.successor.as_ref().map(|s| s.to_hex()),
            links: r
                .links
                .iter()
                .map(|link| LinkReport {
                    relation: link.relation,
                    relation_name: pqc_types::attestation_lt::relation_name(link.relation),
                    target: link.target.to_hex(),
                })
                .collect(),
        }),
    };
    if attestation.status == AttestationStatusName::Revoked {
        warnings.push(format!(
            "the attestation is REVOKED as of block {state_height}"
        ));
    }

    if let Some(successor) = attestation
        .relations
        .as_ref()
        .and_then(|r| r.successor.as_ref())
    {
        warnings.push(format!(
            "this is not the last version of the object: as of block {state_height} it is \
             followed by attestation {}",
            successor.to_hex()
        ));
    }

    Ok(Report {
        format,
        // Checked against something outside the file: a network this build
        // knows, or the genesis file the caller gave. Without either, every
        // signature was checked against validators the file itself names.
        verified: known.is_some() || genesis_file_sha256.is_some(),
        network: NetworkReport {
            chain_id: anchor.chain_id.clone(),
            fork_version: anchor.fork_version,
            fork_digest: hex::encode(fork_digest),
            genesis_validators_root: hex::encode(genesis_root),
            genesis_validators: anchor.genesis_validators.len(),
            known_network: known.is_some(),
            genesis_file_sha256,
        },
        attestation: attestation_report,
        block,
        state_block: block_report(&state.block, &tip, &state_signers, state_set, &node_ids),
        validator_set_changes: evidence
            .handoffs
            .iter()
            .map(|h| h.block.header.height)
            .collect(),
        keys,
        batch,
        object,
        document_matched,
        anchors,
        checks: log.outcomes,
        warnings,
        trust_limits,
    })
}

/// The attestation record in the state is the one the transaction created:
/// same id, attester, subject, type, schema, metadata, expiry; anchored at
/// the transaction's block; for a long-term attestation the fingerprint and
/// both signature profiles, and a content hash derived from the fingerprint.
/// Status and revocation are not compared: they change after creation.
fn check_attestation_matches_tx(
    attestation: &AttestationEntry,
    attestation_id: &[u8; 32],
    tx: &Transaction,
    payload: &Payload,
    inclusion_height: u64,
) -> Result<(), VerifyError> {
    let check = Check::StateAttestationMatchesTx;
    let differs =
        |what: &str| VerifyError::new(check, format!("{what} differs from the transaction"));
    let same = |condition: bool, what: &str| {
        if condition {
            Ok(())
        } else {
            Err(differs(what))
        }
    };
    let optional_hash = |record: &Option<crate::hex::HexBytes>, payload: &Option<[u8; 32]>| {
        record.as_ref().map(|h| h.as_slice()) == payload.as_ref().map(|h| h.as_slice())
    };
    same(
        attestation.attestation_id.as_slice() == attestation_id.as_slice(),
        "the attestation id",
    )?;
    same(
        attestation.attester.as_slice() == tx.sender.0.as_slice(),
        "the attester",
    )?;
    ensure(attestation.anchor_height == inclusion_height, check, || {
        format!(
            "the attestation is anchored at block {}, the transaction is in block \
             {inclusion_height}",
            attestation.anchor_height
        )
    })?;
    match payload {
        Payload::Plain(p) => {
            same(
                attestation.subject.as_slice() == p.subject.as_slice(),
                "the subject",
            )?;
            same(
                attestation.attestation_type == p.attestation_type,
                "the attestation type",
            )?;
            same(
                attestation.content_hash.as_slice() == p.content_hash.as_slice(),
                "the content hash",
            )?;
            same(
                attestation.schema_id.as_slice() == p.schema_id.as_slice(),
                "the schema id",
            )?;
            same(
                optional_hash(&attestation.metadata_hash, &p.metadata_hash),
                "the metadata hash",
            )?;
            same(
                attestation.expires_at_height == p.expires_at_height,
                "the expiry",
            )?;
            same(attestation.long_term.is_none(), "the long-term record")?;
            same(attestation.relations.is_none(), "the relations")?;
        }
        Payload::LongTerm(p) => {
            same(
                attestation.subject.as_slice() == p.subject.as_slice(),
                "the subject",
            )?;
            same(
                attestation.attestation_type == p.attestation_type,
                "the attestation type",
            )?;
            same(
                attestation.schema_id.as_slice() == p.schema_id.as_slice(),
                "the schema id",
            )?;
            same(
                optional_hash(&attestation.metadata_hash, &p.metadata_hash),
                "the metadata hash",
            )?;
            same(
                attestation.expires_at_height == p.expires_at_height,
                "the expiry",
            )?;
            let Some(lt) = &attestation.long_term else {
                return Err(differs("the long-term record"));
            };
            same(
                lt.fingerprint_alg.as_u8() == p.fingerprint_alg.as_u8(),
                "the fingerprint algorithm",
            )?;
            same(
                lt.fingerprint.as_slice() == p.fingerprint.as_slice(),
                "the fingerprint",
            )?;
            same(
                lt.sig_alg_id == tx.sig_alg_id.as_u16() && lt.sig_key_version == tx.sig_key_version,
                "the signature profile",
            )?;
            same(
                lt.cosig_alg_id == p.cosig_alg_id.as_u16()
                    && lt.cosig_key_version == p.cosig_key_version,
                "the co-signature profile",
            )?;
            same(
                attestation.content_hash.as_slice()
                    == hashing::long_term_content_hash(
                        lt.fingerprint_alg.as_u8(),
                        lt.fingerprint.as_slice(),
                    )
                    .as_slice(),
                "the content hash",
            )?;
            // Versions and links: what the transaction asked for is what the
            // record holds. `origin`, `version` and `successor` are the
            // chain's own, proved by the state witness.
            let relations = attestation.relations.as_ref();
            let version = relations.and_then(|r| r.version.as_ref());
            same(
                match (&p.previous, version) {
                    (None, None) => true,
                    (Some(previous), Some(v)) => {
                        v.previous.as_slice() == previous.as_slice()
                            && v.version >= 2
                            && v.origin.as_slice().len() == 32
                    }
                    _ => false,
                },
                "the previous version",
            )?;
            let recorded: Vec<(u16, &[u8])> = relations
                .map(|r| {
                    r.links
                        .iter()
                        .map(|link| (link.relation, link.target.as_slice()))
                        .collect()
                })
                .unwrap_or_default();
            same(
                recorded.len() == p.links.len()
                    && recorded
                        .iter()
                        .zip(&p.links)
                        .all(|(a, b)| a.0 == b.0 && a.1 == b.1.as_slice()),
                "the links",
            )?;
            same(
                relations.is_none_or(|r| {
                    r.version.is_some() || r.successor.is_some() || !r.links.is_empty()
                }),
                "the relations (an empty group)",
            )?;
            same(
                relations.is_none_or(|r| {
                    r.successor
                        .as_ref()
                        .is_none_or(|s| s.as_slice().len() == 32)
                }),
                "the successor",
            )?;
        }
    }
    Ok(())
}
/// A block proven final: what [`verify_finalized_block`] and the light-client
/// steps ([`verify_block_by`], [`verify_handoff_by`]) give back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedBlock {
    pub height: u64,
    pub hash: [u8; 32],
    pub state_root: [u8; 32],
    /// The rules version the block states (and that is in force at its
    /// height under the schedule it was checked with).
    pub rules_version: u16,
    /// How many commit signatures of the set verified.
    pub signed_by: usize,
    /// The validator set that finalized the block: the one in force at its
    /// height, before the block's own changes.
    pub signers: SignerSet,
}

/// An active validator set as commit signatures are checked against it. A
/// node seeding its evidence index from a snapshot proof (G-09) compares two
/// of them; a light client keeps one between runs ([`SignerSet::members`],
/// [`SignerSet::from_members`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSet(ValidatorSet);

/// One member of a [`SignerSet`], in the form a light client saves.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignerEntry {
    /// Operator address (32 bytes).
    pub address: crate::HexBytes,
    /// Algorithm of the consensus key (2 = ML-DSA-65).
    pub consensus_alg_id: u16,
    pub consensus_pk: crate::HexBytes,
    /// The registered classical key (ECDSA P-384, 97 bytes): the second
    /// half of the composite commit signature from rules version 6.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classical_pk: Option<crate::HexBytes>,
}

impl SignerSet {
    /// Number of active validators.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of commit signatures that finalize a block under this set.
    pub fn quorum(&self) -> usize {
        quorum_size(self.0.len())
    }

    /// The members, ascending by address.
    pub fn members(&self) -> Vec<SignerEntry> {
        self.0
            .iter()
            .map(|(address, (alg, pk, classical))| SignerEntry {
                address: address.as_slice().into(),
                consensus_alg_id: *alg,
                consensus_pk: pk.as_slice().into(),
                classical_pk: classical.as_deref().map(Into::into),
            })
            .collect()
    }

    /// A set from saved members. Only for members the caller already
    /// trusts (its own saved state): nothing here is proven.
    pub fn from_members(members: &[SignerEntry]) -> Result<Self, String> {
        let mut set = ValidatorSet::new();
        for member in members {
            if member.address.0.len() != 32 {
                return Err(format!(
                    "validator address {} is not 32 bytes",
                    member.address.to_hex()
                ));
            }
            if member.consensus_pk.0.is_empty() {
                return Err(format!(
                    "validator {} has no consensus key",
                    member.address.to_hex()
                ));
            }
            let previous = set.insert(
                member.address.0.clone(),
                (
                    member.consensus_alg_id,
                    member.consensus_pk.0.clone(),
                    member.classical_pk.as_ref().map(|k| k.0.clone()),
                ),
            );
            if previous.is_some() {
                return Err(format!(
                    "validator {} is listed twice",
                    member.address.to_hex()
                ));
            }
        }
        if set.is_empty() {
            return Err("the validator set is empty".into());
        }
        Ok(Self(set))
    }
}

/// The active set the validator records of `proof` give, checked against
/// `state_root` (the state of block `height`).
pub fn validator_set_of(
    proof: &ValidatorSetProof,
    state_root: &[u8; 32],
    height: u64,
) -> Result<SignerSet, VerifyError> {
    check_validator_set_proof(
        proof,
        state_root,
        height,
        Check::HandoffsWitness,
        Check::HandoffsRecords,
    )
    .map(SignerSet)
}

/// What a light client needs to know of a network besides a validator set:
/// the fork digest that scopes every signature and the rules schedule that
/// says which signatures a block must carry. Derived from a
/// [`NetworkAnchor`] by [`light_network`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LightNetwork {
    pub chain_id: String,
    pub fork_digest: [u8; 4],
    /// Rules upgrades, oldest first: the anchor's, or the ones this build
    /// knows for the network when it knows more.
    pub schedule: Vec<RulesUpgrade>,
}

/// The network of `anchor` and its genesis validator set, as
/// [`verify_finalized_block`] starts from them: the anchor checked, its
/// rules schedule checked, the fork digest derived from the genesis
/// validators and, for a network this build knows, compared with the
/// compiled one; the compiled schedule taken when it lists more upgrades.
/// Whether the two schedules agree where both list an upgrade is for the
/// caller to require (`verify` does for evidence files).
pub fn light_network(anchor: &NetworkAnchor) -> Result<(LightNetwork, SignerSet), VerifyError> {
    let genesis_set = check_anchor(anchor)?;
    check_schedule(&anchor.rules_schedule)?;
    let genesis_root = hashing::genesis_validators_root(&anchor.genesis_validators);
    let fork_digest = hashing::fork_digest(anchor.fork_version, &genesis_root);
    let mut schedule: Vec<RulesUpgrade> = anchor.rules_schedule.clone();
    if let Some(network) = known_network(&anchor.chain_id) {
        ensure(
            network.fork_digest == fork_digest,
            Check::NetworkKnown,
            || {
                format!(
                    "the genesis validators give fork digest {}, {} has {}",
                    hex::encode(fork_digest),
                    network.chain_id,
                    hex::encode(network.fork_digest)
                )
            },
        )?;
        let compiled: Vec<RulesUpgrade> = network
            .rules_schedule
            .iter()
            .map(|&(rules_version, activation_height)| RulesUpgrade {
                rules_version,
                activation_height,
            })
            .collect();
        if compiled.len() > schedule.len() {
            schedule = compiled;
        }
    }
    Ok((
        LightNetwork {
            chain_id: anchor.chain_id.clone(),
            fork_digest,
            schedule,
        },
        SignerSet(genesis_set),
    ))
}

/// Is `block` finalized by `set`? Header consistency (sizes, `tx_root`,
/// `header_version` equal to the rules version in force at its height) and
/// the commit quorum of the node: more than two thirds of `set`, each
/// signer distinct and in the set, each signature valid under the rules of
/// the block's version (composite from version 6, precommit preimage from
/// version 3). Nothing about the block's own state: see
/// [`verify_handoff_by`] for the set it leads to.
pub fn verify_block_by(
    network: &LightNetwork,
    set: &SignerSet,
    block: &EvidenceBlock,
) -> Result<FinalizedBlock, VerifyError> {
    finalized_by(network, set, block, Check::StateHeader, Check::StateQuorum)
}

fn finalized_by(
    network: &LightNetwork,
    set: &SignerSet,
    block: &EvidenceBlock,
    header_check: Check,
    quorum_check: Check,
) -> Result<FinalizedBlock, VerifyError> {
    let checked = check_header(block, &network.schedule, header_check)?;
    let signers = check_quorum(block, &checked, &set.0, &network.fork_digest, quorum_check)?;
    Ok(FinalizedBlock {
        height: checked.height,
        hash: checked.hash,
        state_root: checked.state_root,
        rules_version: checked.rules_version,
        signed_by: signers.len(),
        signers: set.clone(),
    })
}

/// One validator-set change: `handoff.block` finalized by `set` (as in
/// [`verify_block_by`]), and its state root committing to a complete list of
/// validator records whose active set (keys included) is not `set`. Returns
/// the block and the new set, the one in force from the next block on.
pub fn verify_handoff_by(
    network: &LightNetwork,
    set: &SignerSet,
    handoff: &crate::types::Handoff,
) -> Result<(FinalizedBlock, SignerSet), VerifyError> {
    let finalized = finalized_by(
        network,
        set,
        &handoff.block,
        Check::HandoffsHeader,
        Check::HandoffsQuorum,
    )?;
    let new_set = check_validator_set_proof(
        &handoff.validators,
        &finalized.state_root,
        finalized.height,
        Check::HandoffsWitness,
        Check::HandoffsRecords,
    )?;
    // As in `verify`: an entry that changes nothing is not a handoff, and an
    // evidence file built from it would not verify.
    ensure(new_set != set.0, Check::HandoffsChange, || {
        format!(
            "the change at block {} leaves the validator set as it was",
            finalized.height
        )
    })?;
    Ok((finalized, SignerSet(new_set)))
}

/// Is `block` final on the network of `anchor`? The same chain of trust as
/// [`verify`], without an attestation at the end: the genesis validators of
/// the anchor, every validator-set change in `handoffs` finalized by the set
/// before it, and `block` finalized by the set in force at its height.
///
/// The caller supplies the anchor from what it already trusts (a node's own
/// genesis configuration); the handoffs and the block may come from anyone.
/// A node that starts empty checks a snapshot with this before taking it
/// (G-09): the snapshot's state root and tip hash must be those of the
/// returned block.
pub fn verify_finalized_block(
    anchor: &NetworkAnchor,
    handoffs: &[crate::types::Handoff],
    block: &EvidenceBlock,
) -> Result<FinalizedBlock, VerifyError> {
    let (network, mut set) = light_network(anchor)?;
    let target = block.header.height;
    let mut previous_height = 0u64;
    for handoff in handoffs {
        let height = handoff.block.header.height;
        ensure(height > previous_height, Check::HandoffsOrder, || {
            format!("the change at block {height} is listed after block {previous_height}")
        })?;
        ensure(height < target, Check::HandoffsOrder, || {
            format!("the change at block {height} is not before block {target}")
        })?;
        let (_, new_set) = verify_handoff_by(&network, &set, handoff)?;
        set = new_set;
        previous_height = height;
    }
    verify_block_by(&network, &set, block)
}
