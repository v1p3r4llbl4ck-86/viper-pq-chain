// SPDX-License-Identifier: Apache-2.0
//! End-to-end tests on synthetic evidence with real signatures.
//!
//! The chain is made up, the cryptography is not: validators sign blocks with
//! ML-DSA-65, the attester signs with ML-DSA-65 and co-signs with
//! SLH-DSA-SHAKE-192s, the state tree is folded the way a node folds it.
//!
//! Story: the network starts with one validator. After block 3 four are
//! active. The attestation is in block 5. The state is read at block 8.
//! Rules version 2 starts at block 2 and version 3 at block 4, so block 3 is
//! signed with the legacy commit preimage and blocks 5 and 8 with precommits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use pqc_crypto::{sign, AlgId};
use pqc_types::account::Address;
use pqc_types::attestation::FingerprintAlg;
use pqc_types::attestation_lt::AttestationCreateLtPayload;
use pqc_types::batch::{batch_leaf, batch_schema_id, BatchTree};
use pqc_types::transaction::{MsgType, Transaction};
use pqc_types::ForkDigest;

use crate::hashing;
use crate::report::{Check, CheckStatus};
use crate::types::*;
use crate::verify::{rules_version_at, verify, DocumentCheck, GenesisFile, VerifyOptions};
use crate::witness::{verify_category_witness, verify_witness, witness_root, WitnessError};
use crate::HexBytes;

mod anchors;

const HANDOFF_HEIGHT: u64 = 3;
const INCLUSION_HEIGHT: u64 = 5;
const STATE_HEIGHT: u64 = 8;
const SCHEDULE: &[RulesUpgrade] = &[
    RulesUpgrade {
        rules_version: 2,
        activation_height: 2,
    },
    RulesUpgrade {
        rules_version: 3,
        activation_height: 4,
    },
];
const ATTESTER: [u8; 32] = [0x51; 32];
const ATTESTER_ML_SEED: [u8; 32] = [0x61; 32];
const ATTESTER_SLH_SEED: [u8; 32] = [0x62; 32];

// ── A state tree the way a node builds it ───────────────────────────────────

/// Leaves `(category, sort_key, payload)`, sorted.
struct MiniState {
    leaves: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

impl MiniState {
    fn new(mut leaves: Vec<(u8, Vec<u8>, Vec<u8>)>) -> Self {
        leaves.sort();
        Self { leaves }
    }

    fn nodes(&self) -> Vec<[u8; 32]> {
        self.leaves
            .iter()
            .map(|(c, k, p)| hashing::state_leaf(*c, k, p))
            .collect()
    }

    /// Root by plain folding, written independently of the witness code.
    fn root(&self) -> [u8; 32] {
        let mut layer = self.nodes();
        while layer.len() > 1 {
            layer = layer
                .chunks(2)
                .map(|pair| hashing::state_branch(&pair[0], pair.get(1).unwrap_or(&pair[0])))
                .collect();
        }
        layer[0]
    }

    fn witness(&self, first: usize, last: usize) -> StateWitness {
        let mut layer = self.nodes();
        let (mut lo, mut hi) = (first, last);
        let (mut left, mut right) = (Vec::new(), Vec::new());
        while layer.len() > 1 {
            if lo % 2 == 1 {
                left.push(layer[lo - 1]);
            }
            if hi % 2 == 0 && hi + 1 < layer.len() {
                right.push(layer[hi + 1]);
            }
            layer = layer
                .chunks(2)
                .map(|pair| hashing::state_branch(&pair[0], pair.get(1).unwrap_or(&pair[0])))
                .collect();
            lo /= 2;
            hi /= 2;
        }
        StateWitness::from_parts(
            self.leaves.len() as u64,
            first as u64,
            self.leaves[first..=last].iter().cloned(),
            &left,
            &right,
        )
    }

    fn leaf_witness(&self, category: u8, sort_key: &[u8]) -> StateWitness {
        let index = self
            .leaves
            .iter()
            .position(|(c, k, _)| *c == category && k == sort_key)
            .expect("leaf exists");
        self.witness(index, index)
    }

    fn category_witness(&self, category: u8) -> StateWitness {
        let start = self.leaves.partition_point(|(c, _, _)| *c < category);
        let end = self.leaves.partition_point(|(c, _, _)| *c <= category);
        self.witness(start.saturating_sub(1), end.min(self.leaves.len() - 1))
    }
}

// ── Actors ──────────────────────────────────────────────────────────────────

fn validator_seed(index: usize) -> [u8; 32] {
    [0x10 + index as u8; 32]
}

fn validator_address(index: usize) -> [u8; 32] {
    [0xA0 + index as u8; 32]
}

fn validator_pk(index: usize) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<HashMap<usize, Vec<u8>>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
    cache
        .entry(index)
        .or_insert_with(|| {
            sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &validator_seed(index)).unwrap()
        })
        .clone()
}

fn validator_record(index: usize, status: ValidatorStatusName) -> ValidatorEntry {
    ValidatorEntry {
        operator: validator_address(index).into(),
        node_id: format!("validator-{}", index + 1),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: validator_pk(index).into(),
        self_bond: 1_000_000_000_000 + index as u128,
        status,
        unbonding_start_height: (status == ValidatorStatusName::Unbonding).then_some(2),
        registered_height: index as u64,
        tombstoned: false,
    }
}

/// Records of validators 0..4 (active or candidate) plus one that is
/// unbonding, which never signs.
fn validator_records(active: &[usize]) -> Vec<ValidatorEntry> {
    let mut records: Vec<ValidatorEntry> = (0..4)
        .map(|i| {
            validator_record(
                i,
                if active.contains(&i) {
                    ValidatorStatusName::Active
                } else {
                    ValidatorStatusName::Candidate
                },
            )
        })
        .collect();
    records.push(validator_record(9, ValidatorStatusName::Unbonding));
    records
}

fn attester_keys() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    static KEYS: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let ml_pk = sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &ATTESTER_ML_SEED).unwrap();
        let (slh_pk, slh_sk) =
            sign::slh_dsa_shake_192s_keypair_from_seed(&ATTESTER_SLH_SEED).unwrap();
        (ml_pk, slh_pk, slh_sk)
    })
    .clone()
}

// ── Scenario ────────────────────────────────────────────────────────────────

#[derive(Clone, PartialEq, Eq, Hash)]
struct TxSpec {
    chain_id: String,
    msg_type: u16,
    with_batch: bool,
}

#[derive(Clone)]
struct Scenario {
    tx: TxSpec,
    include_handoff: bool,
    /// Validators active after the handoff block.
    handoff_active: Vec<usize>,
    /// Sign the handoff block (rules version 2) with precommits.
    handoff_precommit: bool,
    signers_h: Vec<usize>,
    /// Sign the inclusion block (rules version 3) with the legacy preimage.
    legacy_h: bool,
    signers_t: Vec<usize>,
    /// Validators active in the state block.
    tip_active: Vec<usize>,
    envelope_key_valid_from: u64,
    cosig_key_valid_from: u64,
    envelope_key_status: KeyStatusName,
    attestation_revoked: bool,
    anchor_height: u64,
    /// Present the account of someone else at the state block.
    other_account: bool,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            tx: TxSpec {
                chain_id: "viper-evidence-test".into(),
                msg_type: MsgType::AttestationCreateLt as u16,
                with_batch: true,
            },
            include_handoff: true,
            handoff_active: vec![0, 1, 2, 3],
            handoff_precommit: false,
            signers_h: vec![0, 1, 3],
            legacy_h: false,
            signers_t: vec![1, 2, 3],
            tip_active: vec![0, 1, 2, 3],
            envelope_key_valid_from: 0,
            cosig_key_valid_from: 1,
            envelope_key_status: KeyStatusName::Active,
            attestation_revoked: false,
            anchor_height: INCLUSION_HEIGHT,
            other_account: false,
        }
    }
}

fn genesis_validators() -> Vec<GenesisValidator> {
    vec![GenesisValidator {
        address: validator_address(0).into(),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: validator_pk(0).into(),
        node_id: Some("validator-1".into()),
        bond: Some(serde_json::json!(1_000_000_000u64)),
    }]
}

fn test_fork_digest() -> [u8; 4] {
    hashing::fork_digest(1, &hashing::genesis_validators_root(&genesis_validators()))
}

fn document_fingerprints() -> Vec<Vec<u8>> {
    [b"a", b"b", b"c"]
        .iter()
        .map(|doc| pqc_crypto::hash::sha3_384(&[doc.as_slice()]).to_vec())
        .collect()
}

fn batch_tree() -> BatchTree {
    BatchTree::build(
        document_fingerprints()
            .iter()
            .map(|fp| batch_leaf(FingerprintAlg::Sha3_384, fp).unwrap())
            .collect(),
    )
    .unwrap()
}

/// The attester's fingerprint: the batch root, or a lone document.
fn attested_fingerprint(with_batch: bool) -> Vec<u8> {
    if with_batch {
        batch_tree().root().to_vec()
    } else {
        document_fingerprints()[0].clone()
    }
}

fn schema_id(with_batch: bool) -> [u8; 32] {
    if with_batch {
        batch_schema_id()
    } else {
        [0x03; 32]
    }
}

/// The signed transaction, canonical bytes. Cached: SLH-DSA signing is slow.
fn tx_bytes(spec: &TxSpec) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<HashMap<TxSpec, Vec<u8>>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
    cache
        .entry(spec.clone())
        .or_insert_with(|| {
            // Signatures are scoped to the test network whatever chain id the
            // transaction names.
            let fork = ForkDigest(test_fork_digest());
            let sender = Address(ATTESTER);
            let nonce = 7;
            let msg_type = MsgType::from_u16(spec.msg_type).unwrap();
            let payload = if msg_type == MsgType::AttestationCreateLt {
                let (_, _, slh_sk) = attester_keys();
                let mut payload = AttestationCreateLtPayload {
                    subject: [0x01; 32],
                    attestation_type: 0x0002,
                    fingerprint_alg: FingerprintAlg::Sha3_384,
                    fingerprint: attested_fingerprint(spec.with_batch),
                    schema_id: schema_id(spec.with_batch),
                    metadata_hash: Some([0x04; 32]),
                    expires_at_height: Some(1_000),
                    cosig_alg_id: AlgId::SlhDsaShake192s,
                    cosig_key_version: 2,
                    cosignature: vec![0],
                };
                payload.cosignature = sign::slh_dsa_shake_192s_sign(
                    &slh_sk,
                    &payload.cosig_preimage(&fork, &sender, nonce),
                )
                .unwrap();
                payload.encode()
            } else {
                use ciborium::value::Value;
                let k = |n: u64| Value::Integer(n.into());
                let map = Value::Map(vec![
                    (k(1), Value::Bytes(vec![0x01; 32])),
                    (k(2), Value::Integer(2u64.into())),
                    (k(3), Value::Bytes(vec![0x0C; 32])),
                    (k(4), Value::Bytes(schema_id(false).to_vec())),
                ]);
                let mut out = Vec::new();
                ciborium::into_writer(&map, &mut out).unwrap();
                out
            };
            let mut tx = Transaction {
                tx_version: 1,
                chain_id: spec.chain_id.as_bytes().to_vec(),
                msg_type,
                sender,
                nonce,
                fee: 10,
                fee_tip: 0,
                gas_limit: 1_000,
                payload,
                sig_alg_id: AlgId::MlDsa65,
                sig_key_version: 1,
                signature: Vec::new(),
            };
            let preimage = pqc_tx::preimage::build_preimage(&fork, &tx).unwrap();
            tx.signature =
                sign::ml_dsa_sign_with_seed(AlgId::MlDsa65, &ATTESTER_ML_SEED, &preimage).unwrap();
            pqc_tx::codec::encode_tx(&tx).unwrap()
        })
        .clone()
}

fn account_record(scenario: &Scenario) -> AccountEntry {
    let (ml_pk, slh_pk, _) = attester_keys();
    AccountEntry {
        address: if scenario.other_account {
            [0x52; 32].into()
        } else {
            ATTESTER.into()
        },
        balance: 123_456_789_000_000_000_000_000_000u128,
        nonce: 8,
        keys: vec![
            AccountKeyEntry {
                alg_id: AlgId::MlDsa65.as_u16(),
                key_version: 1,
                valid_from_height: scenario.envelope_key_valid_from,
                status: scenario.envelope_key_status,
                allowed_tx_types: pqc_types::keyset::allowed_tx::ALL,
                public_key: ml_pk.into(),
            },
            AccountKeyEntry {
                alg_id: AlgId::SlhDsaShake192s.as_u16(),
                key_version: 2,
                valid_from_height: scenario.cosig_key_valid_from,
                status: KeyStatusName::Active,
                allowed_tx_types: pqc_types::keyset::allowed_tx::ATTESTATION,
                public_key: slh_pk.into(),
            },
        ],
        policy_version: 0,
        policy_hash: None,
        verifier_template_id: 1,
        auth_data: HexBytes::default(),
    }
}

fn attestation_record(scenario: &Scenario, attestation_id: [u8; 32]) -> AttestationEntry {
    let long_term = scenario.tx.msg_type == MsgType::AttestationCreateLt as u16;
    let fingerprint = attested_fingerprint(scenario.tx.with_batch);
    AttestationEntry {
        attestation_id: attestation_id.into(),
        attester: ATTESTER.into(),
        subject: [0x01; 32].into(),
        attestation_type: 0x0002,
        content_hash: if long_term {
            hashing::long_term_content_hash(1, &fingerprint).into()
        } else {
            [0x0C; 32].into()
        },
        schema_id: schema_id(long_term && scenario.tx.with_batch).into(),
        metadata_hash: long_term.then(|| [0x04; 32].into()),
        anchor_height: scenario.anchor_height,
        expires_at_height: long_term.then_some(1_000),
        status: if scenario.attestation_revoked {
            AttestationStatusName::Revoked
        } else {
            AttestationStatusName::Active
        },
        revocation: scenario.attestation_revoked.then(|| RevocationEntry {
            revoked_at_height: 7,
            revoker: ATTESTER.into(),
            revocation_reason_hash: Some([0x99; 32].into()),
        }),
        long_term: long_term.then(|| LongTermEntry {
            fingerprint_alg: FingerprintAlgName::Sha3_384,
            fingerprint: fingerprint.into(),
            sig_alg_id: AlgId::MlDsa65.as_u16(),
            sig_key_version: 1,
            cosig_alg_id: AlgId::SlhDsaShake192s.as_u16(),
            cosig_key_version: 2,
        }),
    }
}

fn mini_state(
    height: u64,
    validators: &[ValidatorEntry],
    account: Option<&AccountEntry>,
    attestation: Option<&AttestationEntry>,
) -> MiniState {
    let mut leaves = vec![
        (0x00, Vec::new(), height.to_be_bytes().to_vec()),
        (0x01, vec![0x01; 32], vec![0xEE; 32]),
        (0x01, vec![0xFE; 32], vec![0xEF; 32]),
        (0x02, vec![0x00; 32], vec![0xED; 32]),
        (0x05, vec![0x00, 0x02], vec![0xEC; 32]),
        (0x05, vec![0x00, 0x21], vec![0xEB; 32]),
        (0x0A, Vec::new(), vec![0xEA; 32]),
        (0x0C, Vec::new(), vec![0xE9; 32]),
    ];
    for record in validators {
        leaves.push((
            hashing::CATEGORY_VALIDATOR,
            record.operator.0.clone(),
            hashing::validator_leaf_hash(record).unwrap().to_vec(),
        ));
    }
    if let Some(account) = account {
        leaves.push((
            hashing::CATEGORY_ACCOUNT,
            account.address.0.clone(),
            hashing::account_leaf_hash(account).to_vec(),
        ));
    }
    if let Some(attestation) = attestation {
        leaves.push((
            hashing::CATEGORY_ATTESTATION,
            attestation.attestation_id.0.clone(),
            hashing::attestation_leaf_hash(attestation).to_vec(),
        ));
    }
    MiniState::new(leaves)
}

#[derive(Clone, Copy)]
enum Preimage {
    Legacy,
    Precommit,
}

fn sign_block(block: &mut EvidenceBlock, signers: &[usize], preimage: Preimage) {
    let fork = test_fork_digest();
    let hash = hashing::block_hash(block);
    let height = block.header.height;
    block.commit_signatures = signers
        .iter()
        .enumerate()
        .map(|(position, &index)| {
            let round = position as u32 % 2;
            let digest = match preimage {
                Preimage::Legacy => hashing::legacy_commit_digest(&fork, height, &hash),
                Preimage::Precommit => hashing::precommit_digest(&fork, height, round, &hash),
            };
            EvidenceCommitSig {
                validator_address: validator_address(index).into(),
                sig_alg_id: AlgId::MlDsa65.as_u16(),
                round,
                signature: sign::ml_dsa_sign_with_seed(
                    AlgId::MlDsa65,
                    &validator_seed(index),
                    &digest,
                )
                .unwrap()
                .into(),
            }
        })
        .collect();
}

fn block(
    height: u64,
    state_root: [u8; 32],
    tx_hashes: Vec<[u8; 32]>,
    signers: &[usize],
    preimage: Preimage,
) -> EvidenceBlock {
    let mut block = EvidenceBlock {
        header: EvidenceHeader {
            header_version: rules_version_at(SCHEDULE, height),
            height,
            prev_hash: [height as u8; 32].into(),
            state_root: state_root.into(),
            tx_root: hashing::tx_root(&tx_hashes).into(),
            timestamp: 1_796_688_000_000_000_000 + height * 6_000_000_000,
            proposer: validator_address(0).into(),
            extension_root: [0x77; 32].into(),
        },
        tx_hashes: tx_hashes.into_iter().map(HexBytes::from).collect(),
        commit_signatures: Vec::new(),
    };
    sign_block(&mut block, signers, preimage);
    block
}

fn batch_proof(attestation_id: [u8; 32], chain_id: &str) -> BatchProofFile {
    let tree = batch_tree();
    let index = 1;
    BatchProofFile {
        format: BATCH_PROOF_FORMAT.into(),
        tree_hash: BATCH_TREE_HASH.into(),
        root: hex::encode(tree.root()),
        schema_id: hex::encode(batch_schema_id()),
        anchor: Some(BatchAnchor {
            chain_id: chain_id.into(),
            attestation_id: hex::encode(attestation_id),
        }),
        count: 3,
        document: BatchDocument {
            index,
            name: "b.pdf".into(),
            fingerprint_alg: "sha3-384".into(),
            fingerprint: hex::encode(&document_fingerprints()[index]),
        },
        path: tree
            .proof(index)
            .unwrap()
            .iter()
            .map(|step| BatchPathStep {
                side: step.side.name().into(),
                hash: hex::encode(step.sibling),
            })
            .collect(),
    }
}

fn build(scenario: &Scenario) -> Evidence {
    let tx_bytes = tx_bytes(&scenario.tx);
    let attestation_id = hashing::tx_hash(&tx_bytes);
    let account = account_record(scenario);
    let attestation = attestation_record(scenario, attestation_id);

    // Block 3: the validator set changes.
    let handoff_records = validator_records(&scenario.handoff_active);
    let handoff_state = mini_state(HANDOFF_HEIGHT, &handoff_records, None, None);
    let handoff = Handoff {
        block: block(
            HANDOFF_HEIGHT,
            handoff_state.root(),
            vec![[0x31; 32]],
            &[0],
            if scenario.handoff_precommit {
                Preimage::Precommit
            } else {
                Preimage::Legacy
            },
        ),
        validators: ValidatorSetProof {
            records: handoff_records,
            witness: handoff_state.category_witness(hashing::CATEGORY_VALIDATOR),
        },
    };

    // Block 5: the transaction.
    let inclusion = Inclusion {
        block: block(
            INCLUSION_HEIGHT,
            [0x55; 32],
            vec![[0x41; 32], attestation_id, [0x42; 32]],
            &scenario.signers_h,
            if scenario.legacy_h {
                Preimage::Legacy
            } else {
                Preimage::Precommit
            },
        ),
        tx_index: 1,
        tx_bytes: tx_bytes.into(),
    };

    // Block 8: the state.
    let tip_records = validator_records(&scenario.tip_active);
    let tip_state = mini_state(
        STATE_HEIGHT,
        &tip_records,
        Some(&account),
        Some(&attestation),
    );
    let state = StateAtTip {
        block: block(
            STATE_HEIGHT,
            tip_state.root(),
            Vec::new(),
            &scenario.signers_t,
            Preimage::Precommit,
        ),
        account: AccountProof {
            witness: tip_state.leaf_witness(hashing::CATEGORY_ACCOUNT, account.address.as_slice()),
            record: account,
        },
        attestation: AttestationProof {
            witness: tip_state.leaf_witness(hashing::CATEGORY_ATTESTATION, &attestation_id),
            record: attestation,
        },
        validators: ValidatorSetProof {
            records: tip_records,
            witness: tip_state.category_witness(hashing::CATEGORY_VALIDATOR),
        },
    };

    Evidence {
        format: EVIDENCE_FORMAT.into(),
        attestation_id: attestation_id.into(),
        network: NetworkAnchor {
            chain_id: "viper-evidence-test".into(),
            fork_version: 1,
            genesis_validators: genesis_validators(),
            rules_schedule: SCHEDULE.to_vec(),
        },
        handoffs: if scenario.include_handoff {
            vec![handoff]
        } else {
            Vec::new()
        },
        inclusion,
        state,
        batch_proof: (scenario.tx.with_batch
            && scenario.tx.msg_type == MsgType::AttestationCreateLt as u16)
            .then(|| batch_proof(attestation_id, "viper-evidence-test")),
        anchors: None,
    }
}

/// The default evidence, built once.
fn good() -> Evidence {
    static GOOD: OnceLock<Evidence> = OnceLock::new();
    GOOD.get_or_init(|| build(&Scenario::default())).clone()
}

fn options() -> VerifyOptions {
    VerifyOptions::default()
}

fn failing_check(evidence: &Evidence) -> Check {
    verify(evidence, &options())
        .expect_err("verification must fail")
        .check
}

fn flip(bytes: &mut HexBytes) {
    let last = bytes.0.len() - 1;
    bytes.0[last] ^= 0x01;
}

fn flip_hex(text: &mut String) {
    let last = text.pop().unwrap();
    text.push(if last == '0' { '1' } else { '0' });
}

// ── The file verifies ───────────────────────────────────────────────────────

#[test]
fn long_term_attestation_with_batch_proof_verifies() {
    let evidence = good();
    let report = verify(&evidence, &options()).expect("verifies");

    assert!(report.verified);
    assert_eq!(report.network.chain_id, "viper-evidence-test");
    assert_eq!(report.network.fork_digest, hex::encode(test_fork_digest()));
    assert!(!report.network.known_network);
    assert_eq!(report.attestation.kind, "attestation_create_lt");
    assert_eq!(report.attestation.attester, hex::encode(ATTESTER));
    assert_eq!(report.attestation.status, "active");
    assert_eq!(report.attestation.fingerprint_alg, Some("sha3-384"));
    assert_eq!(
        report.attestation.fingerprint.as_deref(),
        Some(hex::encode(batch_tree().root()).as_str())
    );
    assert_eq!(
        report.attestation.attestation_type_name,
        Some("document_notarization")
    );
    assert!(!report.attestation.expired_at_state_block);

    assert_eq!(report.block.height, INCLUSION_HEIGHT);
    assert_eq!(report.block.rules_version, 3);
    assert_eq!(report.block.timestamp_unit, "ns");
    assert_eq!(
        report.block.timestamp_unix_seconds,
        1_796_688_000 + INCLUSION_HEIGHT * 6
    );
    assert_eq!(report.block.validator_set_size, 4);
    assert_eq!(report.block.quorum, 3);
    let signers: Vec<&str> = report
        .block
        .signed_by
        .iter()
        .map(|s| s.node_id.as_deref().unwrap())
        .collect();
    assert_eq!(signers, ["validator-1", "validator-2", "validator-4"]);
    assert_eq!(report.state_block.height, STATE_HEIGHT);
    assert_eq!(report.validator_set_changes, [HANDOFF_HEIGHT]);

    assert_eq!(report.keys.len(), 2);
    assert_eq!(report.keys[0].role, "envelope");
    assert_eq!(report.keys[0].algorithm, "ML-DSA-65");
    assert_eq!(report.keys[1].role, "cosignature");
    assert_eq!(report.keys[1].algorithm, "SLH-DSA-SHAKE-192s");
    assert!(report
        .keys
        .iter()
        .all(|k| k.status_at_state_block == "active"));

    let batch = report.batch.as_ref().expect("batch report");
    assert_eq!(batch.document_name, "b.pdf");
    assert_eq!(batch.document_index, 1);
    assert!(!report.document_matched);

    // Every check is listed once; the ones that need an option are skipped.
    let listed: Vec<&str> = report.checks.iter().map(|c| c.check).collect();
    let all: Vec<&str> = Check::ALL.iter().map(|c| c.name()).collect();
    assert_eq!(listed.len(), all.len());
    for name in &all {
        assert!(listed.contains(name), "{name} missing from the report");
    }
    let skipped: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Skipped)
        .map(|c| c.check)
        .collect();
    assert_eq!(
        skipped,
        [
            "network.known",
            "network.genesis_file",
            "document.fingerprint",
            "anchors.window",
            "anchors.ots",
            "anchors.bitcoin_header",
            "anchors.tsa",
            "anchors.tsa_trust"
        ]
    );
    // An unknown network without a genesis file is called out.
    assert!(report.warnings.iter().any(|w| w.contains("not compared")));

    let text = report.render_text();
    assert!(text.contains("VERIFIED"));
    assert!(text.contains("2026-12-08T00:00:30Z"));
    assert!(text.contains("NOT compared with anything"));
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["verified"], true);
    assert_eq!(json["attestation"]["status"], "active");
    assert_eq!(json["block"]["height"], INCLUSION_HEIGHT);
}

#[test]
fn evidence_survives_a_json_round_trip() {
    let evidence = good();
    let json = serde_json::to_vec_pretty(&evidence).unwrap();
    let parsed = crate::parse_evidence(&json).expect("parses");
    assert_eq!(parsed, evidence);
    verify(&parsed, &options()).expect("verifies after the round trip");

    let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(value["format"], "viper-evidence-v1");
    // Amounts are decimal strings, bytes are hex strings.
    assert_eq!(
        value["state"]["account"]["record"]["balance"],
        "123456789000000000000000000"
    );
    assert_eq!(
        value["state"]["account"]["record"]["address"],
        hex::encode(ATTESTER)
    );
    assert_eq!(
        value["handoffs"][0]["validators"]["records"][4]["status"],
        "unbonding"
    );
    assert_eq!(
        value["handoffs"][0]["validators"]["records"][4]["unbonding_start_height"],
        2
    );
    assert_eq!(
        value["state"]["attestation"]["record"]["long_term"]["fingerprint_alg"],
        "sha3-384"
    );

    let error = crate::parse_evidence(b"{\"format\": 1}").expect_err("not evidence");
    assert_eq!(error.check, Check::Format);
}

#[test]
fn plain_attestation_verifies() {
    let scenario = Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreate as u16,
            with_batch: false,
        },
        ..Scenario::default()
    };
    let evidence = build(&scenario);
    assert!(evidence.batch_proof.is_none());
    let report = verify(&evidence, &options()).expect("verifies");
    assert_eq!(report.attestation.kind, "attestation_create");
    assert_eq!(report.attestation.fingerprint, None);
    assert_eq!(report.keys.len(), 1);
    let skipped: Vec<&str> = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Skipped)
        .map(|c| c.check)
        .collect();
    assert!(skipped.contains(&"cosignature.key"));
    assert!(skipped.contains(&"cosignature.signature"));
    assert!(skipped.contains(&"batch.proof"));

    // The content hash can be compared; a file cannot, no hash function is named.
    let with_hash = VerifyOptions {
        document: Some(DocumentCheck::Fingerprint(vec![0x0C; 32])),
        ..options()
    };
    assert!(verify(&evidence, &with_hash).unwrap().document_matched);
    let with_file = VerifyOptions {
        document: Some(DocumentCheck::File("/nonexistent".into())),
        ..options()
    };
    assert_eq!(
        verify(&evidence, &with_file).unwrap_err().check,
        Check::DocumentFingerprint
    );
}

#[test]
fn long_term_attestation_without_batch_matches_a_document() {
    let scenario = Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
        },
        ..Scenario::default()
    };
    let evidence = build(&scenario);
    let path = std::env::temp_dir().join(format!("viper-evidence-doc-{}", std::process::id()));
    std::fs::write(&path, b"a").unwrap();
    let with_file = VerifyOptions {
        document: Some(DocumentCheck::File(path.clone())),
        ..options()
    };
    let report = verify(&evidence, &with_file).expect("the document is the one attested");
    assert!(report.document_matched);
    assert!(report.render_text().contains("local document: matches"));

    std::fs::write(&path, b"another document").unwrap();
    assert_eq!(
        verify(&evidence, &with_file).unwrap_err().check,
        Check::DocumentFingerprint
    );
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn document_of_a_batch_is_checked_against_the_proof() {
    let evidence = good();
    let fingerprints = document_fingerprints();
    let matching = VerifyOptions {
        document: Some(DocumentCheck::Fingerprint(fingerprints[1].clone())),
        ..options()
    };
    let report = verify(&evidence, &matching).expect("document b is the proof's document");
    assert!(report.document_matched);
    assert!(!report.warnings.iter().any(|w| w.contains("not recomputed")));

    // Document a is in the batch too, but this proof is for b.
    let other = VerifyOptions {
        document: Some(DocumentCheck::Fingerprint(fingerprints[0].clone())),
        ..options()
    };
    assert_eq!(
        verify(&evidence, &other).unwrap_err().check,
        Check::DocumentFingerprint
    );
}

// ── Genesis and known networks ──────────────────────────────────────────────

#[test]
fn genesis_file_is_compared_with_the_anchor() {
    let evidence = good();
    let genesis_json = serde_json::json!({
        "chain_id": "viper-evidence-test",
        "fork_version": 1,
        "block_time_ms": 6000,
        "genesis_validators": [{
            "address": hex::encode(validator_address(0)),
            "bond": 1_000_000_000u64,
            "consensus_alg_id": 2,
            "consensus_pk": hex::encode(validator_pk(0)),
            "node_id": "validator-1",
        }],
    });
    let bytes = serde_json::to_vec(&genesis_json).unwrap();
    let genesis = GenesisFile::from_bytes(&bytes).expect("genesis parses");
    let with_genesis = VerifyOptions {
        genesis: Some(genesis.clone()),
        ..options()
    };
    let report = verify(&evidence, &with_genesis).expect("verifies");
    assert_eq!(
        report.network.genesis_file_sha256,
        Some(hex::encode(genesis.sha256))
    );
    assert!(!report.warnings.iter().any(|w| w.contains("not compared")));
    assert!(report
        .render_text()
        .contains("matches the genesis file given"));

    for mutate in [
        (|g: &mut GenesisFile| g.chain_id = "another".into()) as fn(&mut GenesisFile),
        |g| g.fork_version = 2,
        |g| flip(&mut g.genesis_validators[0].consensus_pk),
        |g| {
            g.genesis_validators
                .push(GenesisValidator::new(&[9; 32], 2, &[1, 2, 3]))
        },
    ] {
        let mut other = genesis.clone();
        mutate(&mut other);
        let with_other = VerifyOptions {
            genesis: Some(other),
            ..options()
        };
        assert_eq!(
            verify(&evidence, &with_other).unwrap_err().check,
            Check::NetworkGenesisFile
        );
    }
}

#[test]
fn a_file_cannot_borrow_the_name_of_a_known_network() {
    let mut evidence = good();
    evidence.network.chain_id = "viper-testnet-7".into();
    assert_eq!(failing_check(&evidence), Check::NetworkKnown);
}

fn testnet_7_genesis() -> GenesisFile {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../genesis/viper-testnet-7/genesis.json"
    );
    GenesisFile::from_path(std::path::Path::new(path)).expect("genesis of viper-testnet-7")
}

#[test]
fn viper_testnet_7_fork_digest_matches_its_genesis_file() {
    let genesis = testnet_7_genesis();
    assert_eq!(genesis.chain_id, "viper-testnet-7");
    let root = hashing::genesis_validators_root(&genesis.genesis_validators);
    let digest = hashing::fork_digest(genesis.fork_version, &root);
    assert_eq!(hex::encode(digest), "49a43db8");
    let known = crate::known_network("viper-testnet-7").expect("compiled in");
    assert_eq!(known.fork_digest, digest);

    // The root the ceremony wrote into the file.
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../genesis/viper-testnet-7/genesis.json"
    ))
    .unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["genesis_validators_root"], hex::encode(root));
}

#[test]
fn genesis_root_and_fork_digest_match_the_protocol_crate() {
    let genesis = testnet_7_genesis();
    let mut validators = genesis.genesis_validators.clone();
    validators.extend(genesis_validators());
    validators.push(GenesisValidator::new(&[0x01; 32], 0x0021, &[7u8; 48]));
    let tuples: Vec<(Address, AlgId, Vec<u8>)> = validators
        .iter()
        .map(|v| {
            (
                Address(v.address.to_array().unwrap()),
                AlgId::from_u16(v.consensus_alg_id).unwrap(),
                v.consensus_pk.0.clone(),
            )
        })
        .collect();
    let root = hashing::genesis_validators_root(&validators);
    assert_eq!(
        root,
        pqc_types::fork::compute_genesis_validators_root(&tuples)
    );
    for fork_version in [1, 2, 0xFFFF_FFFF] {
        assert_eq!(
            hashing::fork_digest(fork_version, &root),
            ForkDigest::compute(fork_version, &root).0
        );
    }
}

#[test]
fn known_networks_match_the_compiled_upgrade_schedules() {
    for (chain_id, upgrades) in pqc_types::upgrade::BUILTIN_SCHEDULES {
        let known = crate::known_network(chain_id)
            .unwrap_or_else(|| panic!("{chain_id} has a built-in schedule but is not known"));
        assert_eq!(known.rules_schedule, *upgrades, "{chain_id}");
    }
    assert_eq!(
        crate::verify::PRECOMMIT_RULES_VERSION,
        pqc_types::upgrade::RULES_VERSION_V3
    );
    assert_eq!(
        crate::verify::NANOSECOND_RULES_VERSION,
        pqc_types::upgrade::RULES_VERSION_V2
    );
}

#[test]
fn hashes_of_the_protocol_crates_are_reproduced() {
    let bytes = tx_bytes(&Scenario::default().tx);
    assert_eq!(hashing::tx_hash(&bytes), pqc_tx::compute_tx_hash(&bytes));
    for alg in [
        FingerprintAlg::Sha3_384,
        FingerprintAlg::Sha384,
        FingerprintAlg::Sha3_512,
        FingerprintAlg::Sha512,
    ] {
        let fingerprint = vec![0x5A; alg.digest_len()];
        assert_eq!(
            hashing::long_term_content_hash(alg.as_u8(), &fingerprint),
            pqc_types::attestation::long_term_content_hash(alg, &fingerprint)
        );
        let name = FingerprintAlgName::from(alg);
        assert_eq!(name.as_u8(), alg.as_u8());
        assert_eq!(name.name(), alg.name());
        assert_eq!(name.digest_len(), alg.digest_len());
        assert_eq!(FingerprintAlgName::from_name(alg.name()), Some(name));
    }
    assert_eq!(hashing::VOTE_STEP_PRECOMMIT, 2);
}

#[test]
fn document_fingerprints_follow_the_standard_vectors() {
    let fp = |alg| hex::encode(crate::fingerprint_reader(alg, &b"abc"[..]).unwrap());
    assert_eq!(
        fp(FingerprintAlgName::Sha384),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
         8086072ba1e7cc2358baeca134c825a7"
    );
    assert_eq!(
        fp(FingerprintAlgName::Sha512),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        fp(FingerprintAlgName::Sha3_384),
        hex::encode(pqc_crypto::hash::sha3_384(&[b"abc"]))
    );
    assert_eq!(
        fp(FingerprintAlgName::Sha3_512),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
         10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    );
}

// ── Tampering: one byte in each section ─────────────────────────────────────

#[test]
fn a_flipped_byte_fails_at_the_check_that_guards_it() {
    type Tamper = fn(&mut Evidence);
    let cases: Vec<(&str, Tamper, Check)> = vec![
        ("format", |e| e.format.push('x'), Check::Format),
        (
            "attestation id",
            |e| flip(&mut e.attestation_id),
            Check::InclusionTxIndex,
        ),
        (
            "attestation id length",
            |e| e.attestation_id.0.truncate(31),
            Check::Format,
        ),
        // The anchor: any change moves the fork digest, so the first
        // signature checked no longer verifies.
        (
            "genesis validator key",
            |e| flip(&mut e.network.genesis_validators[0].consensus_pk),
            Check::HandoffsQuorum,
        ),
        (
            "genesis validator address",
            |e| flip(&mut e.network.genesis_validators[0].address),
            Check::HandoffsQuorum,
        ),
        (
            "fork version",
            |e| e.network.fork_version = 2,
            Check::HandoffsQuorum,
        ),
        (
            "no genesis validators",
            |e| e.network.genesis_validators.clear(),
            Check::NetworkAnchor,
        ),
        (
            "genesis validator twice",
            |e| {
                let v = e.network.genesis_validators[0].clone();
                e.network.genesis_validators.push(v);
            },
            Check::NetworkAnchor,
        ),
        (
            "schedule out of order",
            |e| e.network.rules_schedule[1].activation_height = 2,
            Check::NetworkRulesSchedule,
        ),
        (
            "schedule version gap",
            |e| e.network.rules_schedule[1].rules_version = 4,
            Check::NetworkRulesSchedule,
        ),
        (
            "schedule moved",
            |e| e.network.rules_schedule[1].activation_height = 6,
            Check::InclusionHeader,
        ),
        // Handoff.
        (
            "handoff state root",
            |e| flip(&mut e.handoffs[0].block.header.state_root),
            Check::HandoffsQuorum,
        ),
        (
            "handoff timestamp",
            |e| e.handoffs[0].block.header.timestamp += 1,
            Check::HandoffsQuorum,
        ),
        (
            "handoff tx hash",
            |e| flip(&mut e.handoffs[0].block.tx_hashes[0]),
            Check::HandoffsHeader,
        ),
        (
            "handoff header version",
            |e| e.handoffs[0].block.header.header_version = 3,
            Check::HandoffsHeader,
        ),
        (
            "handoff commit signature",
            |e| flip(&mut e.handoffs[0].block.commit_signatures[0].signature),
            Check::HandoffsQuorum,
        ),
        (
            "handoff witness sibling",
            |e| {
                let w = &mut e.handoffs[0].validators.witness;
                flip(w.left.first_mut().or(w.right.first_mut()).unwrap());
            },
            Check::HandoffsWitness,
        ),
        (
            "handoff witness leaf",
            |e| flip(&mut e.handoffs[0].validators.witness.leaves[1].leaf_hash),
            Check::HandoffsWitness,
        ),
        (
            "handoff witness leaf count",
            |e| e.handoffs[0].validators.witness.leaf_count -= 1,
            Check::HandoffsWitness,
        ),
        (
            "handoff validator key",
            |e| flip(&mut e.handoffs[0].validators.records[1].consensus_pk),
            Check::HandoffsRecords,
        ),
        (
            "handoff validator status",
            |e| e.handoffs[0].validators.records[1].status = ValidatorStatusName::Jailed,
            Check::HandoffsRecords,
        ),
        (
            "handoff validator bond",
            |e| e.handoffs[0].validators.records[2].self_bond += 1,
            Check::HandoffsRecords,
        ),
        (
            "handoff validator tombstone",
            |e| e.handoffs[0].validators.records[4].tombstoned = true,
            Check::HandoffsRecords,
        ),
        (
            "handoff validator unbonding height",
            |e| e.handoffs[0].validators.records[4].unbonding_start_height = Some(3),
            Check::HandoffsRecords,
        ),
        (
            "handoff validator dropped",
            |e| {
                e.handoffs[0].validators.records.remove(3);
            },
            Check::HandoffsRecords,
        ),
        // Inclusion.
        (
            "inclusion prev hash",
            |e| flip(&mut e.inclusion.block.header.prev_hash),
            Check::InclusionQuorum,
        ),
        (
            "inclusion height",
            |e| e.inclusion.block.header.height = 6,
            Check::InclusionQuorum,
        ),
        (
            "inclusion tx root",
            |e| flip(&mut e.inclusion.block.header.tx_root),
            Check::InclusionHeader,
        ),
        (
            "inclusion other tx hash",
            |e| flip(&mut e.inclusion.block.tx_hashes[2]),
            Check::InclusionHeader,
        ),
        (
            "inclusion commit round",
            |e| e.inclusion.block.commit_signatures[0].round += 1,
            Check::InclusionQuorum,
        ),
        (
            "inclusion commit signer",
            |e| flip(&mut e.inclusion.block.commit_signatures[1].validator_address),
            Check::InclusionQuorum,
        ),
        (
            "inclusion tx index",
            |e| e.inclusion.tx_index = 0,
            Check::InclusionTxIndex,
        ),
        (
            "inclusion tx index out of range",
            |e| e.inclusion.tx_index = 3,
            Check::InclusionTxIndex,
        ),
        (
            "transaction bytes",
            |e| flip(&mut e.inclusion.tx_bytes),
            Check::InclusionTxHash,
        ),
        // State.
        (
            "state block state root",
            |e| flip(&mut e.state.block.header.state_root),
            Check::StateQuorum,
        ),
        (
            "state block commit signature",
            |e| flip(&mut e.state.block.commit_signatures[2].signature),
            Check::StateQuorum,
        ),
        (
            "state block before the transaction",
            |e| e.state.block = e.handoffs[0].block.clone(),
            Check::StateHeight,
        ),
        (
            "state validators witness",
            |e| {
                let w = &mut e.state.validators.witness;
                flip(w.left.first_mut().or(w.right.first_mut()).unwrap());
            },
            Check::StateValidatorsWitness,
        ),
        (
            "state validator record",
            |e| e.state.validators.records[0].registered_height += 1,
            Check::StateValidatorsRecords,
        ),
        (
            "account witness",
            |e| {
                let w = &mut e.state.account.witness;
                flip(w.left.first_mut().or(w.right.first_mut()).unwrap());
            },
            Check::StateAccountWitness,
        ),
        (
            "account witness index",
            |e| e.state.account.witness.first_index += 1,
            Check::StateAccountWitness,
        ),
        (
            "account balance",
            |e| e.state.account.record.balance += 1,
            Check::StateAccountLeaf,
        ),
        (
            "account public key",
            |e| flip(&mut e.state.account.record.keys[0].public_key),
            Check::StateAccountLeaf,
        ),
        (
            "account key status",
            |e| e.state.account.record.keys[1].status = KeyStatusName::Revoked,
            Check::StateAccountLeaf,
        ),
        (
            "account address",
            |e| flip(&mut e.state.account.record.address),
            Check::StateAccountWitness,
        ),
        (
            "attestation witness",
            |e| {
                let w = &mut e.state.attestation.witness;
                flip(w.left.first_mut().or(w.right.first_mut()).unwrap());
            },
            Check::StateAttestationWitness,
        ),
        (
            "attestation status",
            |e| e.state.attestation.record.status = AttestationStatusName::Revoked,
            Check::StateAttestationLeaf,
        ),
        (
            "attestation fingerprint",
            |e| {
                flip(
                    &mut e
                        .state
                        .attestation
                        .record
                        .long_term
                        .as_mut()
                        .unwrap()
                        .fingerprint,
                );
            },
            Check::StateAttestationLeaf,
        ),
        (
            "attestation long-term record dropped",
            |e| e.state.attestation.record.long_term = None,
            Check::StateAttestationLeaf,
        ),
        (
            "attestation is another leaf",
            |e| {
                // The account witness is a valid witness, for the wrong leaf.
                e.state.attestation.witness = e.state.account.witness.clone();
            },
            Check::StateAttestationWitness,
        ),
        // Batch proof.
        (
            "batch path",
            |e| flip_hex(&mut e.batch_proof.as_mut().unwrap().path[0].hash),
            Check::BatchProof,
        ),
        (
            "batch root",
            |e| flip_hex(&mut e.batch_proof.as_mut().unwrap().root),
            Check::BatchProof,
        ),
        (
            "batch document fingerprint",
            |e| flip_hex(&mut e.batch_proof.as_mut().unwrap().document.fingerprint),
            Check::BatchProof,
        ),
        (
            "batch format",
            |e| e.batch_proof.as_mut().unwrap().format.push('x'),
            Check::BatchProof,
        ),
        (
            "batch schema",
            |e| flip_hex(&mut e.batch_proof.as_mut().unwrap().schema_id),
            Check::BatchProof,
        ),
        (
            "batch anchored elsewhere",
            |e| {
                e.batch_proof
                    .as_mut()
                    .unwrap()
                    .anchor
                    .as_mut()
                    .unwrap()
                    .chain_id = "another".into();
            },
            Check::BatchProof,
        ),
    ];
    let good = good();
    verify(&good, &options()).expect("the untouched file verifies");
    for (name, tamper, expected) in cases {
        let mut evidence = good.clone();
        tamper(&mut evidence);
        assert_ne!(evidence, good, "{name}: the tamper changed nothing");
        let error = verify(&evidence, &options())
            .err()
            .unwrap_or_else(|| panic!("{name}: verification must fail"));
        assert_eq!(error.check, expected, "{name}: {error}");
        assert!(error.to_string().contains(expected.name()), "{name}");
    }
}

#[test]
fn a_batch_proof_of_another_batch_is_not_anchored() {
    // A proof that is valid by itself, for a batch this attestation does not
    // anchor.
    let mut evidence = good();
    let other_fp = pqc_crypto::hash::sha3_384(&[b"z"]).to_vec();
    let tree = BatchTree::build(vec![
        batch_leaf(FingerprintAlg::Sha3_384, &other_fp).unwrap()
    ])
    .unwrap();
    let proof = evidence.batch_proof.as_mut().unwrap();
    proof.root = hex::encode(tree.root());
    proof.document.fingerprint = hex::encode(&other_fp);
    proof.path.clear();
    assert_eq!(failing_check(&evidence), Check::BatchAnchored);

    // A batch proof attached to an attestation that is not a batch.
    let scenario = Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
        },
        ..Scenario::default()
    };
    let mut evidence = build(&scenario);
    let mut proof = batch_proof(
        evidence.attestation_id.to_array().unwrap(),
        "viper-evidence-test",
    );
    // Make the proof fold to the attested fingerprint: a batch of one.
    proof.root =
        hex::encode(batch_leaf(FingerprintAlg::Sha3_384, &document_fingerprints()[0]).unwrap());
    proof.document.fingerprint = hex::encode(&document_fingerprints()[0]);
    proof.path.clear();
    evidence.batch_proof = Some(proof);
    assert_eq!(failing_check(&evidence), Check::BatchAnchored);
}

// ── Commit preimages and quorum ─────────────────────────────────────────────

#[test]
fn below_rules_version_3_either_commit_preimage_is_accepted() {
    // Block 3 runs rules version 2: legacy (the default scenario) or precommit.
    let precommit = Scenario {
        handoff_precommit: true,
        ..Scenario::default()
    };
    verify(&build(&precommit), &options()).expect("precommits on a version 2 block verify");
}

#[test]
fn from_rules_version_3_only_precommits_are_accepted() {
    let legacy = Scenario {
        legacy_h: true,
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&legacy)), Check::InclusionQuorum);
}

#[test]
fn a_precommit_is_bound_to_its_round_height_and_network() {
    let fork = test_fork_digest();
    let hash = [0x33; 32];
    let base = hashing::precommit_digest(&fork, 5, 0, &hash);
    assert_ne!(base, hashing::precommit_digest(&fork, 5, 1, &hash));
    assert_ne!(base, hashing::precommit_digest(&fork, 6, 0, &hash));
    assert_ne!(base, hashing::precommit_digest(&[0; 4], 5, 0, &hash));
    assert_ne!(base, hashing::legacy_commit_digest(&fork, 5, &hash));
}

#[test]
fn quorum_failures() {
    // Two of four: one short of floor(2*4/3)+1 = 3.
    let short = Scenario {
        signers_h: vec![0, 1],
        ..Scenario::default()
    };
    let error = verify(&build(&short), &options()).unwrap_err();
    assert_eq!(error.check, Check::InclusionQuorum);
    assert!(error.detail.contains("2 of 4"), "{error}");

    // The same validator twice does not make a third vote.
    let mut duplicate = build(&short);
    let again = duplicate.inclusion.block.commit_signatures[0].clone();
    duplicate.inclusion.block.commit_signatures.push(again);
    let error = verify(&duplicate, &options()).unwrap_err();
    assert_eq!(error.check, Check::InclusionQuorum);
    assert!(error.detail.contains("signed twice"), "{error}");

    // A validator outside the set, with a valid signature of its own.
    let outsider = Scenario {
        signers_h: vec![0, 1, 4],
        ..Scenario::default()
    };
    let error = verify(&build(&outsider), &options()).unwrap_err();
    assert_eq!(error.check, Check::InclusionQuorum);
    assert!(error.detail.contains("not in the validator set"), "{error}");

    // No signatures at all.
    let mut unsigned = good();
    unsigned.state.block.commit_signatures.clear();
    assert_eq!(failing_check(&unsigned), Check::StateQuorum);

    // All four is fine.
    let all = Scenario {
        signers_h: vec![0, 1, 2, 3],
        ..Scenario::default()
    };
    let report = verify(&build(&all), &options()).expect("four of four");
    assert_eq!(report.block.signed_by.len(), 4);

    // A signature by a validator that is in the records but not active.
    let candidate = Scenario {
        handoff_active: vec![0, 1, 2],
        tip_active: vec![0, 1, 2],
        signers_h: vec![0, 1, 3],
        signers_t: vec![0, 1, 2],
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&candidate)), Check::InclusionQuorum);
}

#[test]
fn quorum_sizes() {
    use crate::verify::quorum_size;
    let expected = [
        (1, 1),
        (2, 2),
        (3, 3),
        (4, 3),
        (5, 4),
        (6, 5),
        (7, 5),
        (24, 17),
    ];
    for (n, quorum) in expected {
        assert_eq!(quorum_size(n), quorum, "n={n}");
    }
}

// ── Validator-set changes ───────────────────────────────────────────────────

#[test]
fn an_omitted_handoff_is_detected() {
    // Without the change at block 3 the set in force is still the genesis
    // one, and block 5 was signed by validators it does not contain.
    let mut evidence = good();
    evidence.handoffs.clear();
    assert_eq!(failing_check(&evidence), Check::InclusionQuorum);

    // Even if every block were signed by the genesis validator alone, the
    // state block commits to a different active set.
    let genesis_only = Scenario {
        include_handoff: false,
        signers_h: vec![0],
        signers_t: vec![0],
        ..Scenario::default()
    };
    let error = verify(&build(&genesis_only), &options()).unwrap_err();
    assert_eq!(error.check, Check::StateValidatorSet);
    assert!(error.detail.contains("a change is missing"), "{error}");
}

#[test]
fn a_duplicated_or_misordered_handoff_is_rejected() {
    let mut evidence = good();
    let again = evidence.handoffs[0].clone();
    evidence.handoffs.push(again);
    assert_eq!(failing_check(&evidence), Check::HandoffsOrder);

    // A change after the state block has no place in the file.
    let mut evidence = good();
    evidence.handoffs[0].block.header.height = STATE_HEIGHT + 1;
    assert_eq!(failing_check(&evidence), Check::HandoffsOrder);
}

#[test]
fn a_handoff_that_changes_nothing_is_rejected() {
    let unchanged = Scenario {
        handoff_active: vec![0],
        tip_active: vec![0],
        signers_h: vec![0],
        signers_t: vec![0],
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&unchanged)), Check::HandoffsChange);
}

#[test]
fn the_set_at_the_state_block_must_be_the_one_the_handoffs_lead_to() {
    // The state block says validator 4 is no longer active, but no handoff
    // tells when that happened.
    let wrong = Scenario {
        tip_active: vec![0, 1, 2],
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&wrong)), Check::StateValidatorSet);
}

#[test]
fn a_handoff_must_show_the_whole_validator_set() {
    // Present a witness that stops before the last validator and its
    // neighbour: it folds, but it does not prove completeness.
    let scenario = Scenario::default();
    let records = validator_records(&scenario.handoff_active);
    let state = mini_state(HANDOFF_HEIGHT, &records, None, None);
    let full = state.category_witness(hashing::CATEGORY_VALIDATOR);
    let first = full.first_index as usize;
    let last = first + full.leaves.len() - 1;
    let mut evidence = good();
    evidence.handoffs[0].validators.witness = state.witness(first, last - 2);
    evidence.handoffs[0].validators.records.pop();
    assert_eq!(failing_check(&evidence), Check::HandoffsWitness);

    // The same without the left neighbour.
    let mut evidence = good();
    evidence.handoffs[0].validators.witness = state.witness(first + 1, last);
    assert_eq!(failing_check(&evidence), Check::HandoffsWitness);
}

// ── Keys, attestation record, transaction ───────────────────────────────────

#[test]
fn a_key_valid_only_after_the_block_cannot_have_signed() {
    let envelope = Scenario {
        envelope_key_valid_from: INCLUSION_HEIGHT + 1,
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&envelope)), Check::SignatureKey);
    let cosignature = Scenario {
        cosig_key_valid_from: INCLUSION_HEIGHT + 1,
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&cosignature)), Check::CosignatureKey);
    // Valid from the very block of the transaction is fine.
    let same_block = Scenario {
        envelope_key_valid_from: INCLUSION_HEIGHT,
        cosig_key_valid_from: INCLUSION_HEIGHT,
        ..Scenario::default()
    };
    verify(&build(&same_block), &options()).expect("valid from the transaction's block");
}

#[test]
fn a_key_revoked_later_is_reported_not_fatal() {
    let revoked = Scenario {
        envelope_key_status: KeyStatusName::Revoked,
        ..Scenario::default()
    };
    let report = verify(&build(&revoked), &options()).expect("still verifies");
    assert_eq!(report.keys[0].status_at_state_block, "revoked");
    assert!(report.warnings.iter().any(|w| w.contains("revoked after")));

    let pending = Scenario {
        envelope_key_status: KeyStatusName::Pending,
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&pending)), Check::SignatureKey);
}

#[test]
fn key_lookup_follows_version_algorithm_and_permission() {
    type Tamper = fn(&mut AccountEntry);
    let cases: Vec<(Tamper, Check)> = vec![
        (|a| a.keys[0].key_version = 3, Check::SignatureKey),
        (
            |a| a.keys[0].alg_id = AlgId::MlDsa87.as_u16(),
            Check::SignatureKey,
        ),
        (|a| a.keys[0].allowed_tx_types = 1, Check::SignatureKey),
        (
            |a| {
                let again = a.keys[0].clone();
                a.keys.push(again);
            },
            Check::SignatureKey,
        ),
        (|a| a.keys[1].key_version = 5, Check::CosignatureKey),
        (|a| a.keys[1].allowed_tx_types = 4, Check::CosignatureKey),
        // The right version and algorithm, another key.
        (
            |a| a.keys[0].public_key = validator_pk(1).into(),
            Check::SignatureEnvelope,
        ),
        (
            |a| {
                a.keys[1].public_key = sign::slh_dsa_shake_192s_keypair_from_seed(&[0x63; 32])
                    .unwrap()
                    .0
                    .into();
            },
            Check::CosignatureSignature,
        ),
    ];
    let good = good();
    for (index, (tamper, expected)) in cases.into_iter().enumerate() {
        // Re-seal the account into the state so only the key rule can fail.
        let mut evidence = good.clone();
        tamper(&mut evidence.state.account.record);
        reseal_state(&mut evidence);
        assert_eq!(failing_check(&evidence), expected, "case {index}");
    }
}

/// Rebuild the state tree of the state block around the (edited) records and
/// re-sign the block, so the edit is consistent all the way up.
fn reseal_state(evidence: &mut Evidence) {
    let state = &mut evidence.state;
    let tree = mini_state(
        STATE_HEIGHT,
        &state.validators.records,
        Some(&state.account.record),
        Some(&state.attestation.record),
    );
    state.block.header.state_root = tree.root().into();
    state.account.witness = tree.leaf_witness(
        hashing::CATEGORY_ACCOUNT,
        state.account.record.address.as_slice(),
    );
    state.attestation.witness = tree.leaf_witness(
        hashing::CATEGORY_ATTESTATION,
        state.attestation.record.attestation_id.as_slice(),
    );
    state.validators.witness = tree.category_witness(hashing::CATEGORY_VALIDATOR);
    sign_block(&mut state.block, &[1, 2, 3], Preimage::Precommit);
}

#[test]
fn a_revoked_attestation_verifies_and_says_so() {
    let revoked = Scenario {
        attestation_revoked: true,
        ..Scenario::default()
    };
    let report = verify(&build(&revoked), &options()).expect("revocation is a status");
    assert_eq!(report.attestation.status, "revoked");
    let revocation = report
        .attestation
        .revocation
        .as_ref()
        .expect("revocation data");
    assert_eq!(revocation.revoked_at_height, 7);
    assert!(report.warnings.iter().any(|w| w.contains("REVOKED")));
    assert!(report.render_text().contains("revoked as of block 8"));
}

#[test]
fn the_attestation_record_must_be_the_one_the_transaction_made() {
    let elsewhere = Scenario {
        anchor_height: INCLUSION_HEIGHT - 1,
        ..Scenario::default()
    };
    assert_eq!(
        failing_check(&build(&elsewhere)),
        Check::StateAttestationMatchesTx
    );

    type Tamper = fn(&mut AttestationEntry);
    let cases: Vec<Tamper> = vec![
        |a| flip(&mut a.subject),
        |a| a.attestation_type = 0x0003,
        |a| flip(&mut a.schema_id),
        |a| a.metadata_hash = None,
        |a| a.expires_at_height = Some(2_000),
        |a| flip(&mut a.content_hash),
        |a| flip(&mut a.attester),
        |a| a.long_term.as_mut().unwrap().cosig_key_version = 3,
        |a| a.long_term.as_mut().unwrap().sig_alg_id = AlgId::MlDsa87.as_u16(),
        |a| a.long_term.as_mut().unwrap().fingerprint_alg = FingerprintAlgName::Sha384,
        |a| a.long_term = None,
    ];
    let good = good();
    for (index, tamper) in cases.into_iter().enumerate() {
        let mut evidence = good.clone();
        tamper(&mut evidence.state.attestation.record);
        reseal_state(&mut evidence);
        assert_eq!(
            failing_check(&evidence),
            Check::StateAttestationMatchesTx,
            "case {index}"
        );
    }
}

#[test]
fn the_account_must_be_the_sender() {
    let other = Scenario {
        other_account: true,
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&other)), Check::StateAccountSender);
}

#[test]
fn the_transaction_must_be_an_attestation_for_this_network() {
    let other_chain = Scenario {
        tx: TxSpec {
            chain_id: "another-network".into(),
            msg_type: MsgType::AttestationCreate as u16,
            with_batch: false,
        },
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&other_chain)), Check::TxChainId);

    let not_an_attestation = Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationRevoke as u16,
            with_batch: false,
        },
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&not_an_attestation)), Check::TxMsgType);
}

#[test]
fn two_blocks_at_one_height_are_rejected() {
    // State block at the height of the inclusion block, but another block.
    let mut evidence = good();
    evidence.state.block.header.height = INCLUSION_HEIGHT;
    sign_block(&mut evidence.state.block, &[1, 2, 3], Preimage::Precommit);
    assert_eq!(failing_check(&evidence), Check::BlocksConsistent);
}

// ── Witnesses ───────────────────────────────────────────────────────────────

fn synthetic(n: usize) -> MiniState {
    MiniState::new(
        (0..n)
            .map(|i| {
                let category = match i * 3 / n.max(1) {
                    0 => 0x01,
                    1 => 0x07,
                    _ => 0x0A,
                };
                (category, vec![i as u8; 4], vec![0xA0 ^ i as u8; 32])
            })
            .collect(),
    )
}

#[test]
fn every_range_of_every_small_tree_folds_to_the_root() {
    for n in 1..=9usize {
        let state = synthetic(n);
        let root = state.root();
        for first in 0..n {
            for last in first..n {
                let w = state.witness(first, last);
                assert_eq!(witness_root(&w), Ok(root), "n={n} {first}..={last}");
            }
        }
    }
}

#[test]
fn a_tampered_witness_does_not_fold_to_the_root() {
    for n in 2..=9usize {
        let state = synthetic(n);
        let root = state.root();
        for index in 0..n {
            let good = state.witness(index, index);
            let mut w = good.clone();
            flip(&mut w.leaves[0].leaf_hash);
            assert!(matches!(
                verify_witness(&w, &root),
                Err(WitnessError::RootMismatch { .. })
            ));
            let mut w = good.clone();
            w.leaves[0].category ^= 1;
            assert!(verify_witness(&w, &root).is_err());
            let mut w = good.clone();
            flip(w.left.first_mut().or(w.right.first_mut()).unwrap());
            assert!(verify_witness(&w, &root).is_err());
            for other in (0..n).filter(|o| *o != index) {
                let mut w = good.clone();
                w.first_index = other as u64;
                assert!(verify_witness(&w, &root).is_err(), "n={n} {index}->{other}");
            }
            let mut w = good.clone();
            w.left.push([0u8; 32].into());
            assert!(verify_witness(&w, &root).is_err());
            let mut w = good.clone();
            w.right.push([0u8; 32].into());
            assert!(verify_witness(&w, &root).is_err());
        }
    }
    let state = synthetic(4);
    let root = state.root();
    for malform in [
        (|w: &mut StateWitness| w.leaf_count = 0) as fn(&mut StateWitness),
        |w| w.leaves.clear(),
        |w| w.first_index = 3,
        |w| w.first_index = u64::MAX,
        |w| w.left.clear(),
        |w| w.left[0].0.truncate(31),
    ] {
        let mut w = state.witness(1, 2);
        malform(&mut w);
        assert!(matches!(
            verify_witness(&w, &root),
            Err(WitnessError::Malformed(_))
        ));
    }
}

#[test]
fn category_witnesses_are_complete_or_rejected() {
    for n in 1..=9usize {
        let state = synthetic(n);
        let root = state.root();
        for category in [0x00u8, 0x01, 0x05, 0x07, 0x09, 0x0A, 0x11] {
            let w = state.category_witness(category);
            assert_eq!(
                verify_category_witness(&w, category, &root),
                Ok(()),
                "n={n} category {category:#x}"
            );
            let revealed = w.leaves.iter().filter(|l| l.category == category).count();
            let actual = state.leaves.iter().filter(|l| l.0 == category).count();
            assert_eq!(revealed, actual);
        }
    }
    for n in 4..=9usize {
        let state = synthetic(n);
        let root = state.root();
        let full = state.category_witness(0x07);
        let first = full.first_index as usize;
        let last = first + full.leaves.len() - 1;
        for (f, l) in [(first + 1, last), (first, last - 1)] {
            let w = state.witness(f, l);
            assert_eq!(verify_witness(&w, &root), Ok(()));
            assert!(matches!(
                verify_category_witness(&w, 0x07, &root),
                Err(WitnessError::Incomplete(_))
            ));
        }
    }
}

#[test]
fn the_duplicated_tail_of_an_odd_tree_cannot_be_presented_as_leaves() {
    // Three leaves: root = H(H(a,b), H(c,c)). Claim four leaves a, b, c, c.
    let state = synthetic(3);
    let root = state.root();
    let mut forged = state.witness(0, 2);
    forged.leaf_count = 4;
    let copy = forged.leaves[2].clone();
    forged.leaves.push(copy);
    assert_eq!(
        verify_witness(&forged, &root),
        Ok(()),
        "the fold alone passes"
    );
    assert_eq!(
        verify_category_witness(&forged, 0x0A, &root),
        Err(WitnessError::NotStrictlyIncreasing)
    );

    // Six leaves: leaves 4 and 5 are copied at virtual indices 6 and 7.
    let state = synthetic(6);
    let root = state.root();
    let nodes = state.nodes();
    let leaf = |i: usize| WitnessLeaf {
        category: state.leaves[i].0,
        sort_key: state.leaves[i].1.clone().into(),
        leaf_hash: state.leaves[i].2.clone().into(),
    };
    let forged = StateWitness {
        leaf_count: 8,
        first_index: 5,
        leaves: vec![leaf(5), leaf(4)],
        left: vec![
            nodes[4].into(),
            hashing::state_branch(
                &hashing::state_branch(&nodes[0], &nodes[1]),
                &hashing::state_branch(&nodes[2], &nodes[3]),
            )
            .into(),
        ],
        right: vec![nodes[5].into()],
    };
    assert_eq!(
        verify_witness(&forged, &root),
        Ok(()),
        "the fold alone passes"
    );
    assert_eq!(
        verify_category_witness(&forged, 0x0A, &root),
        Err(WitnessError::NotStrictlyIncreasing)
    );

    // An understated leaf_count cannot hide the tail.
    for n in 2..=9usize {
        let state = synthetic(n);
        let root = state.root();
        for claimed in 1..n {
            let shorter = MiniState::new(state.leaves[..claimed].to_vec());
            let mut w = state.witness(0, claimed - 1);
            w.leaf_count = claimed as u64;
            w.right
                .truncate(shorter.witness(0, claimed - 1).right.len());
            assert!(
                verify_witness(&w, &root).is_err(),
                "n={n} claimed {claimed}"
            );
        }
    }
}
