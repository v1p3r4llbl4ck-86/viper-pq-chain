// SPDX-License-Identifier: BUSL-1.1
//! The offline verifier (`viper-evidence`) against this crate.
//!
//! The verifier does not depend on `pqc-state`: it re-implements the leaf
//! hashes of accounts, attestations and validators and the check of a state
//! witness. These tests take records and witnesses from a real `StateStore`
//! and require the verifier to compute the same bytes and to accept the same
//! witnesses. A change of the state format on either side fails here.

use pqc_crypto::AlgId;
use pqc_state::{StateCategory, StateRangeWitness, StateStore};
use pqc_types::account::{Account, Address};
use pqc_types::attestation::{
    Attestation, AttestationId, AttestationRevocation, AttestationStatus, FingerprintAlg,
    LongTermEvidence,
};
use pqc_types::keyset::{allowed_tx, KeyEntry, KeySet, KeyStatus};
use pqc_types::validator::{ValidatorRecord, ValidatorStatus};
use viper_evidence::hashing;
use viper_evidence::witness::{verify_category_witness, verify_witness};
use viper_evidence::{
    AccountEntry, AttestationEntry, StateWitness, ValidatorEntry, ValidatorStatusName,
};

fn key(alg_id: AlgId, version: u32, status: KeyStatus, allowed: u32, pk_len: usize) -> KeyEntry {
    KeyEntry {
        alg_id,
        pk_bytes: vec![version as u8 ^ 0x5A; pk_len].into(),
        key_version: version,
        valid_from_height: u64::from(version) * 3,
        status,
        allowed_tx_types: allowed,
    }
}

fn accounts() -> Vec<Account> {
    vec![
        Account {
            address: Address([0x11; 32]),
            balance: 0,
            nonce: 0,
            keys: KeySet(vec![key(
                AlgId::MlDsa65,
                1,
                KeyStatus::Active,
                allowed_tx::ALL,
                1952,
            )]),
            policy_version: 0,
            policy_hash: None,
            verifier_template_id: pqc_types::account::VERIFIER_TEMPLATE_ID_EOA,
            auth_data: Vec::new(),
        },
        // Keys stored out of version order, every status, a policy hash, a
        // non-EOA template with auth data, a balance above 64 bits.
        Account {
            address: Address([0x22; 32]),
            balance: u128::MAX - 7,
            nonce: u64::MAX,
            keys: KeySet(vec![
                key(
                    AlgId::SlhDsaShake192s,
                    30,
                    KeyStatus::Pending,
                    allowed_tx::ATTESTATION,
                    48,
                ),
                key(AlgId::MlDsa87, 1, KeyStatus::Revoked, allowed_tx::ALL, 2592),
                key(
                    AlgId::MlDsa65,
                    2,
                    KeyStatus::Active,
                    allowed_tx::KEY_MGMT,
                    1952,
                ),
            ]),
            policy_version: 9,
            policy_hash: Some([0xAB; 32]),
            verifier_template_id: pqc_types::account::VERIFIER_TEMPLATE_GOV_MIN,
            auth_data: vec![1, 2, 3, 4, 5],
        },
    ]
}

fn attestation(seed: u8) -> Attestation {
    Attestation {
        attestation_id: AttestationId([seed; 32]),
        attester: Address([0x11; 32]),
        subject: [seed ^ 0x55; 32],
        attestation_type: 0x0002,
        content_hash: [seed ^ 0x0F; 32],
        schema_id: [seed ^ 0xF0; 32],
        metadata_hash: None,
        anchor_height: 7,
        expires_at_height: None,
        status: AttestationStatus::Active,
        revocation: None,
        long_term: None,
        relations: Default::default(),
    }
}

fn long_term(alg: FingerprintAlg) -> LongTermEvidence {
    LongTermEvidence {
        fingerprint_alg: alg,
        fingerprint: vec![alg.as_u8() ^ 0x33; alg.digest_len()],
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        cosig_alg_id: AlgId::SlhDsaShake192s,
        cosig_key_version: 2,
    }
}

fn attestations() -> Vec<Attestation> {
    let revoked = |reason: Option<[u8; 32]>| AttestationRevocation {
        revoked_at_height: 9,
        revoker: Address([0x11; 32]),
        revocation_reason_hash: reason,
    };
    vec![
        attestation(0x40),
        Attestation {
            metadata_hash: Some([0x77; 32]),
            expires_at_height: Some(u64::MAX),
            ..attestation(0x41)
        },
        Attestation {
            status: AttestationStatus::Revoked,
            revocation: Some(revoked(None)),
            ..attestation(0x42)
        },
        Attestation {
            status: AttestationStatus::Revoked,
            revocation: Some(revoked(Some([0x99; 32]))),
            long_term: Some(long_term(FingerprintAlg::Sha3_384)),
            ..attestation(0x43)
        },
        Attestation {
            long_term: Some(long_term(FingerprintAlg::Sha384)),
            ..attestation(0x44)
        },
        Attestation {
            long_term: Some(long_term(FingerprintAlg::Sha3_512)),
            metadata_hash: Some([0x78; 32]),
            ..attestation(0x45)
        },
        Attestation {
            long_term: Some(LongTermEvidence {
                sig_alg_id: AlgId::MlDsa87,
                sig_key_version: 4,
                cosig_alg_id: AlgId::SlhDsaShake256s,
                cosig_key_version: 5,
                ..long_term(FingerprintAlg::Sha512)
            }),
            expires_at_height: Some(1_000),
            ..attestation(0x46)
        },
    ]
}

fn validators() -> Vec<ValidatorRecord> {
    let record = |seed: u8, status: ValidatorStatus, tombstoned: bool| ValidatorRecord {
        operator: Address([seed; 32]),
        node_id: format!("node-{seed}"),
        consensus_alg_id: if seed.is_multiple_of(2) {
            AlgId::MlDsa65
        } else {
            AlgId::MlDsa87
        },
        consensus_pk: vec![seed; 1952 + seed as usize],
        self_bond: u128::from(seed) << 70,
        status,
        registered_height: u64::from(seed) * 11,
        tombstoned,
    };
    vec![
        record(0x51, ValidatorStatus::Active, false),
        record(0x52, ValidatorStatus::Candidate, false),
        record(0x53, ValidatorStatus::Jailed, false),
        record(0x54, ValidatorStatus::Jailed, true),
        record(0x55, ValidatorStatus::Unbonding { start_height: 12 }, false),
        record(
            0x56,
            ValidatorStatus::Unbonding {
                start_height: u64::MAX,
            },
            true,
        ),
        record(0x57, ValidatorStatus::Exited, false),
        record(0x58, ValidatorStatus::Active, true),
    ]
}

fn populated_store() -> StateStore {
    let mut store = StateStore::new();
    for account in accounts() {
        store.insert_account(account);
    }
    for attestation in attestations() {
        store.insert_attestation(attestation);
    }
    for validator in validators() {
        store.insert_validator(validator);
    }
    for _ in 0..42 {
        store.advance_height();
    }
    store
}

fn to_evidence(witness: &StateRangeWitness) -> StateWitness {
    StateWitness::from_parts(
        witness.leaf_count,
        witness.first_index,
        witness
            .leaves
            .iter()
            .map(|l| (l.category, l.sort_key.clone(), l.leaf_hash.clone())),
        &witness.left,
        &witness.right,
    )
}

#[test]
fn account_leaf_hash_and_witness_agree() {
    let store = populated_store();
    let root = store.state_root();
    let stored = store.accounts_in_order();
    assert_eq!(stored.len(), accounts().len());
    // The store activates a pending key once its height is reached, so the
    // records are read back from it; one key is still pending at height 42.
    assert!(stored
        .iter()
        .flat_map(|a| a.keys.0.iter())
        .any(|k| k.status == KeyStatus::Pending));
    for account in stored {
        let witness = store
            .state_leaf_witness(StateCategory::Account, account.address.as_bytes())
            .expect("account leaf");
        let entry = AccountEntry::from(account);
        assert_eq!(
            hashing::account_leaf_hash(&entry).as_slice(),
            witness.leaves[0].leaf_hash.as_slice(),
            "account {}",
            account.address
        );
        assert_eq!(witness.leaves[0].category, hashing::CATEGORY_ACCOUNT);
        let witness = to_evidence(&witness);
        assert_eq!(verify_witness(&witness, &root), Ok(()));
        // Through JSON and back, as an evidence file carries it.
        let json = serde_json::to_string(&(&entry, &witness)).expect("encode");
        let (entry_back, witness_back): (AccountEntry, StateWitness) =
            serde_json::from_str(&json).expect("decode");
        assert_eq!(entry_back, entry);
        assert_eq!(verify_witness(&witness_back, &root), Ok(()));
    }
}

#[test]
fn attestation_leaf_hash_and_witness_agree() {
    let store = populated_store();
    let root = store.state_root();
    for attestation in attestations() {
        let witness = store
            .state_leaf_witness(StateCategory::Attestation, &attestation.attestation_id.0)
            .expect("attestation leaf");
        let entry = AttestationEntry::from(&attestation);
        assert_eq!(
            hashing::attestation_leaf_hash(&entry).as_slice(),
            witness.leaves[0].leaf_hash.as_slice(),
            "attestation {}",
            attestation.attestation_id.to_hex()
        );
        assert_eq!(witness.leaves[0].category, hashing::CATEGORY_ATTESTATION);
        assert_eq!(verify_witness(&to_evidence(&witness), &root), Ok(()));
        let json = serde_json::to_string(&entry).expect("encode");
        let back: AttestationEntry = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, entry);
    }
}

#[test]
fn validator_leaf_hashes_and_category_witness_agree() {
    let store = populated_store();
    let root = store.state_root();
    let witness = store.state_category_witness(StateCategory::Validator);
    let evidence_witness = to_evidence(&witness);
    assert_eq!(
        verify_category_witness(&evidence_witness, hashing::CATEGORY_VALIDATOR, &root),
        Ok(())
    );
    assert_eq!(StateCategory::Validator as u8, hashing::CATEGORY_VALIDATOR);

    let leaves: Vec<_> = witness
        .leaves
        .iter()
        .filter(|l| l.category == hashing::CATEGORY_VALIDATOR)
        .collect();
    let records = store.validators_in_order();
    assert_eq!(leaves.len(), records.len());
    assert_eq!(records.len(), validators().len());
    let mut active = Vec::new();
    for (record, leaf) in records.iter().zip(&leaves) {
        let entry = ValidatorEntry::from(*record);
        assert_eq!(leaf.sort_key.as_slice(), record.operator.as_bytes());
        assert_eq!(
            hashing::validator_leaf_hash(&entry)
                .expect("well formed")
                .as_slice(),
            leaf.leaf_hash.as_slice(),
            "validator {}",
            record.operator
        );
        let json = serde_json::to_string(&entry).expect("encode");
        let back: ValidatorEntry = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, entry);
        if entry.status == ValidatorStatusName::Active {
            active.push(entry.operator.0.clone());
        }
    }
    // The verifier's notion of the active set is the node's.
    let node_active: Vec<Vec<u8>> = store
        .active_validators()
        .iter()
        .map(|v| v.operator.0.to_vec())
        .collect();
    assert_eq!(active, node_active);
    assert_eq!(
        active.len(),
        2,
        "a tombstoned active validator still counts"
    );

    // Without a neighbour the verifier refuses the witness as incomplete,
    // exactly like this crate's own check.
    let mut shorter = evidence_witness.clone();
    shorter.leaves.pop();
    assert!(
        verify_category_witness(&shorter, hashing::CATEGORY_VALIDATOR, &root).is_err(),
        "a witness without its right neighbour must not verify"
    );
}

/// The populated state under rules version 6 (ADR-088): the composite
/// algorithm in the registry, the active validators with a classical key
/// (one of them replaced once), the first hybrid height recorded.
fn hybrid_store() -> StateStore {
    let mut store = populated_store();
    store.set_rules_version(pqc_types::RULES_VERSION_V5);
    for (n, validator) in validators().iter().enumerate() {
        let mut pk = vec![0x30 + n as u8; 97];
        pk[0] = 0x04;
        store.insert_classical_key(pqc_types::ValidatorClassicalKey {
            operator: validator.operator.0,
            composite_alg_id: AlgId::MlDsa65EcdsaP384,
            classical_pk: pk,
            registered_at_height: 40 + n as u64,
            retired: if n == 0 {
                vec![(vec![0x04; 97], 41), (vec![0x05; 97], 42)]
            } else {
                Vec::new()
            },
        });
    }
    store.set_rules_version(pqc_types::RULES_VERSION_V6);
    store
}

#[test]
fn classical_key_leaf_hashes_and_category_witness_agree() {
    let store = hybrid_store();
    let root = store.state_root();
    assert_ne!(root, populated_store().state_root());
    assert_eq!(
        StateCategory::ClassicalKey as u8,
        hashing::CATEGORY_CLASSICAL_KEY
    );
    let witness = store.state_category_witness(StateCategory::ClassicalKey);
    let evidence_witness = to_evidence(&witness);
    assert_eq!(
        verify_category_witness(&evidence_witness, hashing::CATEGORY_CLASSICAL_KEY, &root),
        Ok(())
    );
    let leaves: Vec<_> = witness
        .leaves
        .iter()
        .filter(|l| l.category == hashing::CATEGORY_CLASSICAL_KEY)
        .collect();
    let keys = store.classical_keys_in_order();
    assert_eq!(leaves.len(), keys.len());
    assert_eq!(keys.len(), validators().len());
    for (key, leaf) in keys.iter().zip(&leaves) {
        let entry = viper_evidence::ClassicalKeyEntry::from(*key);
        assert_eq!(leaf.sort_key.as_slice(), key.operator.as_slice());
        assert_eq!(
            hashing::classical_key_leaf_hash(&entry).as_slice(),
            leaf.leaf_hash.as_slice(),
            "classical key of {:02x?}",
            key.operator
        );
        let json = serde_json::to_string(&entry).expect("encode");
        let back: viper_evidence::ClassicalKeyEntry = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, entry);
        // Any change to the record is a change of the leaf.
        let mut other = entry.clone();
        other.classical_pk.0[96] ^= 1;
        assert_ne!(
            hashing::classical_key_leaf_hash(&other),
            hashing::classical_key_leaf_hash(&entry)
        );
        let mut other = entry.clone();
        other.retired.push(viper_evidence::RetiredClassicalKey {
            classical_pk: vec![0x04; 97].into(),
            retired_at_height: 1,
        });
        assert_ne!(
            hashing::classical_key_leaf_hash(&other),
            hashing::classical_key_leaf_hash(&entry)
        );
    }
    // A state without classical keys has an empty category, and the
    // witness of that verifies too: "none" is a provable answer.
    let none = populated_store();
    let empty = none.state_category_witness(StateCategory::ClassicalKey);
    assert!(empty
        .leaves
        .iter()
        .all(|l| l.category != hashing::CATEGORY_CLASSICAL_KEY));
    assert_eq!(
        verify_category_witness(
            &to_evidence(&empty),
            hashing::CATEGORY_CLASSICAL_KEY,
            &none.state_root()
        ),
        Ok(())
    );
}

#[test]
fn every_leaf_and_every_category_verifies_in_both_implementations() {
    for store in [StateStore::new(), populated_store(), hybrid_store()] {
        let root = store.state_root();
        for category in [
            StateCategory::BlockHeight,
            StateCategory::Account,
            StateCategory::Attestation,
            StateCategory::ProofAnchor,
            StateCategory::AlgRegistry,
            StateCategory::Validator,
            StateCategory::FeeMarket,
            StateCategory::HashRegistry,
            StateCategory::ArchivalKey,
            StateCategory::ClassicalKey,
            StateCategory::HybridConsensus,
        ] {
            let witness = store.state_category_witness(category);
            assert_eq!(
                pqc_state::verify_state_category_witness(&witness, category as u8, &root),
                Ok(())
            );
            assert_eq!(
                verify_category_witness(&to_evidence(&witness), category as u8, &root),
                Ok(()),
                "category {category:?}"
            );
            // Each revealed leaf has its own single-leaf witness.
            for leaf in &witness.leaves {
                let single = store
                    .state_leaf_witness(category_of(leaf.category), &leaf.sort_key)
                    .expect("leaf exists");
                assert_eq!(
                    pqc_state::verify_state_range_witness(&single, &root),
                    Ok(())
                );
                assert_eq!(verify_witness(&to_evidence(&single), &root), Ok(()));
            }
        }
    }
}

fn category_of(id: u8) -> StateCategory {
    [
        StateCategory::BlockHeight,
        StateCategory::Account,
        StateCategory::Attestation,
        StateCategory::ProofAnchor,
        StateCategory::ConsensusRotation,
        StateCategory::AlgRegistry,
        StateCategory::Receipt,
        StateCategory::Validator,
        StateCategory::Proposal,
        StateCategory::Upgrade,
        StateCategory::FeeMarket,
        StateCategory::StorageFund,
        StateCategory::RecentSlashes,
        StateCategory::PeerIdBinding,
        StateCategory::SlashingRegistry,
        StateCategory::HashRegistry,
        StateCategory::ArchivalRecord,
        StateCategory::ArchivalKey,
        StateCategory::ClassicalKey,
        StateCategory::HybridConsensus,
        StateCategory::ConsensusKeyHistory,
        StateCategory::TombstonedKey,
    ]
    .into_iter()
    .find(|c| *c as u8 == id)
    .expect("known category")
}

#[test]
fn a_witness_is_bound_to_its_state() {
    let store = populated_store();
    let witness = to_evidence(
        &store
            .state_leaf_witness(StateCategory::Account, &[0x11; 32])
            .expect("account leaf"),
    );
    let mut later = store.clone();
    later.advance_height();
    assert!(verify_witness(&witness, &later.state_root()).is_err());

    // The record the verifier is shown must be the one in the tree.
    let mut account = accounts().remove(0);
    account.nonce += 1;
    assert_ne!(
        hashing::account_leaf_hash(&AccountEntry::from(&account)).as_slice(),
        witness.leaves[0].leaf_hash.as_slice()
    );
}
