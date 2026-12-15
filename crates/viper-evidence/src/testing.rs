// SPDX-License-Identifier: Apache-2.0
//! Synthetic evidence with real signatures, for the tests of this crate and,
//! behind the `testing` feature, of the crates that consume evidence files.
//! **Never for production**: every key comes from a seed in this file.
//!
//! The chain is made up, the cryptography is not: validators sign blocks with
//! ML-DSA-65, the attester signs with ML-DSA-65 and co-signs with
//! SLH-DSA-SHAKE-192s, the state tree is folded the way a node folds it.
//!
//! Story: the network starts with one validator. After block 3 four are
//! active. The attestation is in block 5. The state is read at block 8.
//! Rules version 2 starts at block 2 and version 3 at block 4, so block 3 is
//! signed with the legacy commit preimage and blocks 5 and 8 with precommits.
//! [`good`] is the default file: a long-lived attestation of a batch of three
//! documents (the ASCII bytes `a`, `b`, `c`), with the batch proof of `b`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    missing_docs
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
use crate::report::Check;
use crate::types::*;
use crate::verify::{rules_version_at, verify, VerifyOptions};
use crate::HexBytes;

pub const HANDOFF_HEIGHT: u64 = 3;
pub const INCLUSION_HEIGHT: u64 = 5;
pub const STATE_HEIGHT: u64 = 8;
pub const SCHEDULE: &[RulesUpgrade] = &[
    RulesUpgrade {
        rules_version: 2,
        activation_height: 2,
    },
    RulesUpgrade {
        rules_version: 3,
        activation_height: 4,
    },
];
pub const ATTESTER: [u8; 32] = [0x51; 32];
pub const ATTESTER_ML_SEED: [u8; 32] = [0x61; 32];
pub const ATTESTER_SLH_SEED: [u8; 32] = [0x62; 32];

// ── A state tree the way a node builds it ───────────────────────────────────

/// Leaves `(category, sort_key, payload)`, sorted.
pub struct MiniState {
    pub leaves: Vec<(u8, Vec<u8>, Vec<u8>)>,
}

impl MiniState {
    pub fn new(mut leaves: Vec<(u8, Vec<u8>, Vec<u8>)>) -> Self {
        leaves.sort();
        Self { leaves }
    }

    pub fn nodes(&self) -> Vec<[u8; 32]> {
        self.leaves
            .iter()
            .map(|(c, k, p)| hashing::state_leaf(*c, k, p))
            .collect()
    }

    /// Root by plain folding, written independently of the witness code.
    pub fn root(&self) -> [u8; 32] {
        let mut layer = self.nodes();
        while layer.len() > 1 {
            layer = layer
                .chunks(2)
                .map(|pair| hashing::state_branch(&pair[0], pair.get(1).unwrap_or(&pair[0])))
                .collect();
        }
        layer[0]
    }

    pub fn witness(&self, first: usize, last: usize) -> StateWitness {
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

    pub fn leaf_witness(&self, category: u8, sort_key: &[u8]) -> StateWitness {
        let index = self
            .leaves
            .iter()
            .position(|(c, k, _)| *c == category && k == sort_key)
            .expect("leaf exists");
        self.witness(index, index)
    }

    pub fn category_witness(&self, category: u8) -> StateWitness {
        let start = self.leaves.partition_point(|(c, _, _)| *c < category);
        let end = self.leaves.partition_point(|(c, _, _)| *c <= category);
        self.witness(start.saturating_sub(1), end.min(self.leaves.len() - 1))
    }
}

// ── Actors ──────────────────────────────────────────────────────────────────

pub fn validator_seed(index: usize) -> [u8; 32] {
    [0x10 + index as u8; 32]
}

pub fn validator_address(index: usize) -> [u8; 32] {
    [0xA0 + index as u8; 32]
}

pub fn validator_pk(index: usize) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<HashMap<usize, Vec<u8>>>> = OnceLock::new();
    let mut cache = CACHE.get_or_init(Default::default).lock().unwrap();
    cache
        .entry(index)
        .or_insert_with(|| {
            sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &validator_seed(index)).unwrap()
        })
        .clone()
}

pub fn validator_record(index: usize, status: ValidatorStatusName) -> ValidatorEntry {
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
pub fn validator_records(active: &[usize]) -> Vec<ValidatorEntry> {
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

pub fn attester_keys() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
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
pub struct TxSpec {
    pub chain_id: String,
    pub msg_type: u16,
    pub with_batch: bool,
    /// Without a batch: `fingerprint` is the imprint of an object of this
    /// kind, and the transaction declares the schema of that kind.
    pub object: Option<pqc_types::imprint::ObjectKind>,
    /// A long-lived attestation that is the third version of an object, has
    /// been succeeded and links to another attestation (rules version 9).
    pub relations: bool,
    /// Without a batch: the fingerprint of the one document, when it is not
    /// the document `a` of [`document_fingerprints`]. For the tests that
    /// need the evidence of a file of their own.
    pub fingerprint: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct Scenario {
    pub tx: TxSpec,
    pub include_handoff: bool,
    /// Validators active after the handoff block.
    pub handoff_active: Vec<usize>,
    /// Sign the handoff block (rules version 2) with precommits.
    pub handoff_precommit: bool,
    pub signers_h: Vec<usize>,
    /// Sign the inclusion block (rules version 3) with the legacy preimage.
    pub legacy_h: bool,
    pub signers_t: Vec<usize>,
    /// Validators active in the state block.
    pub tip_active: Vec<usize>,
    pub envelope_key_valid_from: u64,
    pub cosig_key_valid_from: u64,
    pub envelope_key_status: KeyStatusName,
    pub attestation_revoked: bool,
    pub anchor_height: u64,
    /// Present the account of someone else at the state block.
    pub other_account: bool,
}

impl Default for Scenario {
    fn default() -> Self {
        Self {
            tx: TxSpec {
                chain_id: "viper-evidence-test".into(),
                msg_type: MsgType::AttestationCreateLt as u16,
                with_batch: true,
                object: None,
                relations: false,
                fingerprint: None,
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

pub fn genesis_validators() -> Vec<GenesisValidator> {
    vec![GenesisValidator {
        address: validator_address(0).into(),
        consensus_alg_id: AlgId::MlDsa65.as_u16(),
        consensus_pk: validator_pk(0).into(),
        node_id: Some("validator-1".into()),
        bond: Some(serde_json::json!(1_000_000_000u64)),
    }]
}

pub fn test_fork_digest() -> [u8; 4] {
    hashing::fork_digest(1, &hashing::genesis_validators_root(&genesis_validators()))
}

pub fn document_fingerprints() -> Vec<Vec<u8>> {
    [b"a", b"b", b"c"]
        .iter()
        .map(|doc| pqc_crypto::hash::sha3_384(&[doc.as_slice()]).to_vec())
        .collect()
}

pub fn batch_tree() -> BatchTree {
    BatchTree::build(
        document_fingerprints()
            .iter()
            .map(|fp| batch_leaf(FingerprintAlg::Sha3_384, fp).unwrap())
            .collect(),
    )
    .unwrap()
}

/// The attester's fingerprint: the batch root, or a lone document.
pub fn attested_fingerprint(with_batch: bool) -> Vec<u8> {
    if with_batch {
        batch_tree().root().to_vec()
    } else {
        document_fingerprints()[0].clone()
    }
}

/// The fingerprint the transaction of `spec` attests.
pub fn fingerprint_of(spec: &TxSpec) -> Vec<u8> {
    match (&spec.fingerprint, spec.with_batch) {
        (Some(fingerprint), false) => fingerprint.clone(),
        _ => attested_fingerprint(spec.with_batch),
    }
}

/// The `schema_id` the long-lived transaction of `spec` declares.
pub fn schema_id_of(spec: &TxSpec) -> [u8; 32] {
    match spec.object {
        Some(kind) if !spec.with_batch => kind.schema_id(),
        _ => schema_id(spec.with_batch),
    }
}

pub fn schema_id(with_batch: bool) -> [u8; 32] {
    if with_batch {
        batch_schema_id()
    } else {
        [0x03; 32]
    }
}

/// The signed transaction, canonical bytes. Cached: SLH-DSA signing is slow.
pub fn tx_bytes(spec: &TxSpec) -> Vec<u8> {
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
                    fingerprint: fingerprint_of(spec),
                    schema_id: schema_id_of(spec),
                    metadata_hash: Some([0x04; 32]),
                    expires_at_height: Some(1_000),
                    cosig_alg_id: AlgId::SlhDsaShake192s,
                    cosig_key_version: 2,
                    cosignature: vec![0],
                    previous: spec.relations.then_some(RELATION_PREVIOUS),
                    links: if spec.relations {
                        vec![(3, RELATION_TARGET)]
                    } else {
                        Vec::new()
                    },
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

pub fn account_record(scenario: &Scenario) -> AccountEntry {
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

/// The ids the scenario with `relations` names.
pub const RELATION_ORIGIN: [u8; 32] = [0x6F; 32];
pub const RELATION_PREVIOUS: [u8; 32] = [0x70; 32];
pub const RELATION_TARGET: [u8; 32] = [0x71; 32];
pub const RELATION_SUCCESSOR: [u8; 32] = [0x72; 32];

pub fn attestation_record(scenario: &Scenario, attestation_id: [u8; 32]) -> AttestationEntry {
    let long_term = scenario.tx.msg_type == MsgType::AttestationCreateLt as u16;
    let fingerprint = fingerprint_of(&scenario.tx);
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
        schema_id: if long_term {
            schema_id_of(&scenario.tx)
        } else {
            schema_id(false)
        }
        .into(),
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
        relations: scenario.tx.relations.then(|| crate::types::RelationsEntry {
            version: Some(crate::types::VersionEntry {
                origin: RELATION_ORIGIN.into(),
                version: 3,
                previous: RELATION_PREVIOUS.into(),
            }),
            successor: Some(RELATION_SUCCESSOR.into()),
            links: vec![crate::types::LinkEntry {
                relation: 3,
                target: RELATION_TARGET.into(),
            }],
        }),
    }
}

pub fn mini_state(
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
pub enum Preimage {
    Legacy,
    Precommit,
}

pub fn sign_block(block: &mut EvidenceBlock, signers: &[usize], preimage: Preimage) {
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

pub fn block(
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

pub fn batch_proof(attestation_id: [u8; 32], chain_id: &str) -> BatchProofFile {
    batch_proof_of(attestation_id, chain_id, 1)
}

/// The proof of document `index` (0, 1 or 2: `a.pdf`, `b.pdf`, `c.pdf`).
pub fn batch_proof_of(attestation_id: [u8; 32], chain_id: &str, index: usize) -> BatchProofFile {
    let tree = batch_tree();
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
            name: ["a.pdf", "b.pdf", "c.pdf"][index].into(),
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

pub fn build(scenario: &Scenario) -> Evidence {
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
            classical_keys: None,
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
            classical_keys: None,
        },
    };

    Evidence {
        format: if scenario.tx.relations {
            crate::types::EVIDENCE_FORMAT_V2
        } else {
            EVIDENCE_FORMAT
        }
        .into(),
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
        object_proof: None,
        batch_proof: (scenario.tx.with_batch
            && scenario.tx.msg_type == MsgType::AttestationCreateLt as u16)
            .then(|| batch_proof(attestation_id, "viper-evidence-test")),
        anchors: None,
    }
}

/// The default evidence, built once.
pub fn good() -> Evidence {
    static GOOD: OnceLock<Evidence> = OnceLock::new();
    GOOD.get_or_init(|| build(&Scenario::default())).clone()
}

pub fn options() -> VerifyOptions {
    VerifyOptions::default()
}

pub fn failing_check(evidence: &Evidence) -> Check {
    verify(evidence, &options())
        .expect_err("verification must fail")
        .check
}

pub fn flip(bytes: &mut HexBytes) {
    let last = bytes.0.len() - 1;
    bytes.0[last] ^= 0x01;
}

pub fn flip_hex(text: &mut String) {
    let last = text.pop().unwrap();
    text.push(if last == '0' { '1' } else { '0' });
}
