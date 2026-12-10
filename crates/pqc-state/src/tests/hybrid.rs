// SPDX-License-Identifier: BUSL-1.1
//! Classical keys of validators and the two rules versions of ADR-088.

use super::*;
use crate::apply::classical_key::apply_validator_register_classical_key;
use crate::error::ApplyError;
use crate::store::ConsensusKeyError;
use pqc_types::{
    RegisterClassicalKeyPayload, RULES_VERSION_V4, RULES_VERSION_V5, RULES_VERSION_V6,
};

const COMPOSITE: u16 = 0x0030;

fn classical_pk(byte: u8) -> Vec<u8> {
    let mut pk = vec![byte; 97];
    pk[0] = 0x04;
    pk
}

fn validator(store: &mut StateStore, operator: &Address, status: ValidatorStatus, key: u8) {
    store.insert_validator(ValidatorRecord {
        operator: operator.clone(),
        node_id: format!("node-{key}"),
        consensus_alg_id: AlgId::MlDsa65,
        consensus_pk: vec![key; 1_952],
        self_bond: 1_000,
        status,
        registered_height: u64::from(key),
        tombstoned: false,
    });
}

fn register_tx(operator: &Address, payload: Vec<u8>) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: CHAIN_ID.to_vec(),
        msg_type: MsgType::ValidatorRegisterClassicalKey,
        sender: operator.clone(),
        nonce: 0,
        fee: 0,
        fee_tip: 0,
        gas_limit: 1_000,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: Vec::new(),
    }
}

fn payload(pk: Vec<u8>) -> Vec<u8> {
    RegisterClassicalKeyPayload {
        composite_alg_id: COMPOSITE,
        classical_pk: pk,
        proof: vec![0u8; 3_405],
    }
    .encode()
}

/// Up to rules version 4 the state is what it was before ADR-088: no
/// composite algorithm, no new leaf, and the registration is refused.
#[test]
fn up_to_rules_version_4_nothing_changes() {
    let fresh = StateStore::new();
    let root = fresh.state_root();
    for version in 1..=RULES_VERSION_V4 {
        let mut store = StateStore::new();
        store.set_rules_version(version);
        assert_eq!(store.state_root(), root, "rules version {version}");
        assert!(store.alg_entry(AlgId::MlDsa65EcdsaP384).is_none());
        assert_eq!(store.hybrid_consensus_since(), None);

        let operator = Address([0x51; 32]);
        validator(&mut store, &operator, ValidatorStatus::Active, 1);
        let before = store.state_root();
        assert_eq!(
            apply_validator_register_classical_key(
                &mut store,
                &register_tx(&operator, payload(classical_pk(7))),
                &StubVerifier,
            ),
            Err(ApplyError::ClassicalKeyRulesNotActive)
        );
        assert_eq!(store.state_root(), before);
        // The hybrid rule is off: the key of a consensus message is the
        // ML-DSA key, and asking for the hybrid one says why there is none.
        let key = store.consensus_verification_key(&operator, false).unwrap();
        assert_eq!(key.alg_id, AlgId::MlDsa65);
        assert_eq!(
            store.consensus_verification_key(&operator, true),
            Err(ConsensusKeyError::ClassicalKeyMissing)
        );
    }
}

/// The first block of rules version 5 puts the composite algorithm in the
/// registry, once; the first block of version 6 records its height, once.
#[test]
fn the_two_versions_change_the_state_at_their_first_block_only() {
    let mut store = StateStore::new();
    for _ in 0..9 {
        store.advance_height();
    }
    store.set_rules_version(RULES_VERSION_V4);
    let v4_root = store.state_root();

    // Block 10 is the first of version 5.
    store.set_rules_version(RULES_VERSION_V5);
    let v5_root = store.state_root();
    assert_ne!(v5_root, v4_root);
    let entry = store
        .alg_entry(AlgId::MlDsa65EcdsaP384)
        .expect("composite entry")
        .clone();
    assert_eq!((entry.pk_size, entry.sig_size), (2_049, 3_405));
    assert_eq!(entry.sig_class, Some(pqc_crypto::SigClass::Premium));
    assert!(entry.lifecycle.admits_transactions());
    assert_eq!(store.hybrid_consensus_since(), None);
    // Later blocks of version 5 change nothing by themselves.
    store.set_rules_version(RULES_VERSION_V5);
    assert_eq!(store.state_root(), v5_root);

    // Blocks 10 and 11 are executed; block 12 is the first of version 6.
    store.advance_height();
    store.advance_height();
    let before_v6 = store.state_root();
    store.set_rules_version(RULES_VERSION_V6);
    assert_eq!(store.hybrid_consensus_since(), Some(12));
    assert_ne!(store.state_root(), before_v6);
    assert!(!store.hybrid_consensus_at(11));
    assert!(store.hybrid_consensus_at(12));
    assert!(store.hybrid_consensus_at(1_000));
    let v6_root = store.state_root();
    store.set_rules_version(RULES_VERSION_V6);
    assert_eq!(store.hybrid_consensus_since(), Some(12));
    assert_eq!(store.state_root(), v6_root);

    // A network born under version 6 (a test network): both at block 1.
    let mut born = StateStore::new();
    born.set_rules_version(RULES_VERSION_V6);
    assert!(born.alg_entry(AlgId::MlDsa65EcdsaP384).is_some());
    assert_eq!(born.hybrid_consensus_since(), Some(1));
}

#[test]
fn a_validator_registers_and_replaces_its_classical_key() {
    let operator = Address([0x52; 32]);
    let mut store = StateStore::new();
    store.set_rules_version(RULES_VERSION_V5);
    validator(&mut store, &operator, ValidatorStatus::Active, 1);
    let before = store.state_root();

    apply_validator_register_classical_key(
        &mut store,
        &register_tx(&operator, payload(classical_pk(7))),
        &StubVerifier,
    )
    .expect("registration");
    let key = store.get_classical_key(&operator).expect("key").clone();
    assert_eq!(key.classical_pk, classical_pk(7));
    assert_eq!(key.composite_alg_id, AlgId::MlDsa65EcdsaP384);
    let with_key = store.state_root();
    assert_ne!(with_key, before, "the key is in the state root");

    // The composite key is the ML-DSA key followed by the classical one.
    let composite = store.consensus_verification_key(&operator, true).unwrap();
    assert_eq!(composite.alg_id, AlgId::MlDsa65EcdsaP384);
    assert_eq!(composite.bytes.len(), 2_049);
    assert_eq!(&composite.bytes[..1_952], &[1u8; 1_952][..]);
    assert_eq!(&composite.bytes[1_952..], classical_pk(7).as_slice());
    assert!(store.validator_ready_for_hybrid(&operator));

    // Registering again replaces it.
    apply_validator_register_classical_key(
        &mut store,
        &register_tx(&operator, payload(classical_pk(8))),
        &StubVerifier,
    )
    .expect("replacement");
    assert_eq!(
        store.get_classical_key(&operator).unwrap().classical_pk,
        classical_pk(8)
    );
    assert_ne!(store.state_root(), with_key);
    assert_eq!(store.classical_keys_in_order().len(), 1);
    // The replaced key stays on record for equivocation evidence.
    let key = store.get_classical_key(&operator).unwrap().clone();
    assert_eq!(key.retired, vec![(classical_pk(7), 0)]);
    let evidence_keys = store.hybrid_evidence_keys(&operator);
    assert_eq!(evidence_keys.len(), 2);
    assert_eq!(&evidence_keys[0].bytes[1_952..], classical_pk(8).as_slice());
    assert_eq!(&evidence_keys[1].bytes[1_952..], classical_pk(7).as_slice());

    // The same key again changes nothing.
    let root = store.state_root();
    apply_validator_register_classical_key(
        &mut store,
        &register_tx(&operator, payload(classical_pk(8))),
        &StubVerifier,
    )
    .expect("same key");
    assert_eq!(store.state_root(), root);

    // Four replaced keys on record at most; they age out with the
    // evidence window.
    for key in 9..=11u8 {
        apply_validator_register_classical_key(
            &mut store,
            &register_tx(&operator, payload(classical_pk(key))),
            &StubVerifier,
        )
        .expect("replacement");
    }
    assert_eq!(store.get_classical_key(&operator).unwrap().retired.len(), 4);
    assert_eq!(
        apply_validator_register_classical_key(
            &mut store,
            &register_tx(&operator, payload(classical_pk(12))),
            &StubVerifier,
        ),
        Err(ApplyError::ClassicalKeyReplacementLimit)
    );
    let mut aged = store.get_classical_key(&operator).unwrap().clone();
    let window = crate::apply::slashing::EVIDENCE_VALIDITY_WINDOW_BLOCKS;
    aged.retired = vec![(classical_pk(7), 0)];
    let mut later = store.clone();
    later.insert_classical_key(aged);
    later.set_block_height_for_test(window + 1);
    apply_validator_register_classical_key(
        &mut later,
        &register_tx(&operator, payload(classical_pk(12))),
        &StubVerifier,
    )
    .expect("the old one has aged out");
    assert_eq!(
        later.get_classical_key(&operator).unwrap().retired,
        vec![(classical_pk(11), window + 1)]
    );
}

#[test]
fn a_registration_that_is_not_in_order_is_refused() {
    let operator = Address([0x53; 32]);
    let other = Address([0x54; 32]);
    let mut store = StateStore::new();
    store.set_rules_version(RULES_VERSION_V5);
    validator(&mut store, &operator, ValidatorStatus::Active, 1);
    validator(&mut store, &other, ValidatorStatus::Candidate, 2);
    let apply = |store: &mut StateStore, operator: &Address, payload: Vec<u8>| {
        apply_validator_register_classical_key(
            store,
            &register_tx(operator, payload),
            &StubVerifier,
        )
    };

    // Not a payload.
    assert!(matches!(
        apply(&mut store, &operator, vec![0xFF]),
        Err(ApplyError::PayloadDecode(_))
    ));
    // Another algorithm.
    let wrong_alg = RegisterClassicalKeyPayload {
        composite_alg_id: 0x0002,
        classical_pk: classical_pk(7),
        proof: vec![0; 3_405],
    };
    assert_eq!(
        apply(&mut store, &operator, wrong_alg.encode()),
        Err(ApplyError::ClassicalKeyAlgorithmNotAllowed)
    );
    // A compressed point, a short key, a short proof.
    let mut compressed = classical_pk(7);
    compressed[0] = 0x02;
    for (pk, proof_len) in [
        (compressed, 3_405),
        (vec![0x04; 49], 3_405),
        (classical_pk(7), 3_309),
    ] {
        let malformed = RegisterClassicalKeyPayload {
            composite_alg_id: COMPOSITE,
            classical_pk: pk,
            proof: vec![0; proof_len],
        };
        assert_eq!(
            apply(&mut store, &operator, malformed.encode()),
            Err(ApplyError::ClassicalKeyMalformed)
        );
    }
    // Not a validator; exited; tombstoned; a consensus key of another kind.
    let stranger = Address([0x55; 32]);
    assert_eq!(
        apply(&mut store, &stranger, payload(classical_pk(7))),
        Err(ApplyError::ClassicalKeyValidatorNotEligible)
    );
    for (status, tombstoned) in [
        (ValidatorStatus::Exited, false),
        (ValidatorStatus::Unbonding { start_height: 1 }, false),
        (ValidatorStatus::Jailed, true),
    ] {
        let mut s = store.clone();
        let record = s.get_validator_mut(&operator).unwrap();
        record.status = status;
        record.tombstoned = tombstoned;
        s.commit_validator_mutation(&operator);
        assert_eq!(
            apply(&mut s, &operator, payload(classical_pk(7))),
            Err(ApplyError::ClassicalKeyValidatorNotEligible)
        );
    }
    {
        let mut s = store.clone();
        let record = s.get_validator_mut(&operator).unwrap();
        record.consensus_alg_id = AlgId::MlDsa87;
        record.consensus_pk = vec![1; 2_592];
        s.commit_validator_mutation(&operator);
        assert_eq!(
            apply(&mut s, &operator, payload(classical_pk(7))),
            Err(ApplyError::ClassicalKeyAlgorithmNotAllowed)
        );
    }
    // A jailed validator that is not tombstoned may prepare its return.
    {
        let mut s = store.clone();
        s.get_validator_mut(&operator).unwrap().status = ValidatorStatus::Jailed;
        s.commit_validator_mutation(&operator);
        apply(&mut s, &operator, payload(classical_pk(7))).expect("jailed may register");
    }

    // The key of another validator.
    apply(&mut store, &other, payload(classical_pk(9))).expect("candidate registers");
    assert_eq!(
        apply(&mut store, &operator, payload(classical_pk(9))),
        Err(ApplyError::ClassicalKeyConflict)
    );
    // Its own key again is not a conflict.
    apply(&mut store, &other, payload(classical_pk(9))).expect("same key again");
    assert!(store.get_classical_key(&operator).is_none());
}

/// Through `apply_tx`, as a block does it: gas, fee, and a failed
/// registration that leaves the state alone.
#[test]
fn the_registration_goes_through_apply_tx() {
    let operator = Address([0x56; 32]);
    let mut store = store_with_operator(operator.clone(), 1_000_000);
    store.set_chain_id(CHAIN_ID.to_vec());
    validator(&mut store, &operator, ValidatorStatus::Active, 1);
    let tx = register_tx(&operator, payload(classical_pk(7)));
    assert_eq!(
        crate::gas_schedule::scheduled_gas_for_tx(&tx),
        Ok(crate::gas_schedule::GAS_VALIDATOR_REGISTER_CLASSICAL_KEY)
    );

    store.set_rules_version(RULES_VERSION_V4);
    let before = store.state_root();
    assert_eq!(
        apply_tx(&mut store, &tx, exec_ctx(&tx)).map(|r| r.status),
        Err(ApplyError::ClassicalKeyRulesNotActive)
    );
    assert_eq!(store.state_root(), before);

    store.set_rules_version(RULES_VERSION_V5);
    // With the real verifier a made-up proof is refused; the build without
    // it accepts any signature, like every other signature in this crate's
    // unit tests.
    let outcome = apply_tx(&mut store, &tx, exec_ctx(&tx)).map(|r| r.status);
    if crate::PQ_VERIFIER_ENABLED {
        assert_eq!(outcome, Err(ApplyError::ClassicalKeyProofInvalid));
        assert!(store.get_classical_key(&operator).is_none());
    } else {
        assert_eq!(outcome, Ok(ExecutionStatus::Applied));
        assert_eq!(store.get_account(&operator).unwrap().nonce, 1);
        assert!(store.get_classical_key(&operator).is_some());
    }
}

/// Rules version 6: only who can sign a composite message enters the
/// active set, and a consensus key must be ML-DSA-65.
#[test]
fn from_rules_version_6_the_active_set_takes_only_validators_that_can_sign() {
    use pqc_types::VALIDATOR_ACTIVATION_PERIOD_BLOCKS as PERIOD;
    let ready = Address([0x61; 32]);
    let unready = Address([0x62; 32]);
    let late = Address([0x63; 32]);
    let mut store = StateStore::new();
    store.set_rules_version(RULES_VERSION_V5);
    // In registration order: the unready one is first in line.
    validator(&mut store, &unready, ValidatorStatus::Candidate, 1);
    validator(&mut store, &ready, ValidatorStatus::Candidate, 2);
    validator(&mut store, &late, ValidatorStatus::Candidate, 3);
    for (operator, key) in [(&ready, 7u8), (&late, 8u8)] {
        apply_validator_register_classical_key(
            &mut store,
            &register_tx(operator, payload(classical_pk(key))),
            &StubVerifier,
        )
        .expect("registration");
    }

    // Under version 5 the order of registration decides, key or no key.
    let mut v5 = store.clone();
    v5.activate_candidates_if_due(PERIOD);
    assert_eq!(v5.active_validators()[0].operator, unready);

    // Under version 6 the candidate without a key is passed over, not
    // waited for.
    store.set_rules_version(RULES_VERSION_V6);
    store.activate_candidates_if_due(PERIOD);
    assert_eq!(store.active_validators().len(), 1);
    assert_eq!(store.active_validators()[0].operator, ready);
    store.activate_candidates_if_due(PERIOD);
    assert_eq!(store.active_validators().len(), 2);
    store.activate_candidates_if_due(PERIOD);
    assert_eq!(
        store.active_validators().len(),
        2,
        "still no key, still out"
    );
    assert_eq!(
        store.get_validator(&unready).unwrap().status,
        ValidatorStatus::Candidate
    );
    // It registers and comes in at the next activation height.
    apply_validator_register_classical_key(
        &mut store,
        &register_tx(&unready, payload(classical_pk(9))),
        &StubVerifier,
    )
    .expect("registration under version 6");
    store.activate_candidates_if_due(PERIOD);
    assert_eq!(store.active_validators().len(), 3);

    // Unjail: the same rule.
    let jailed = Address([0x64; 32]);
    validator(&mut store, &jailed, ValidatorStatus::Jailed, 4);
    let unjail = Transaction {
        msg_type: MsgType::ValidatorUnjail,
        payload: encode_empty_validator_payload(),
        ..register_tx(&jailed, Vec::new())
    };
    assert_eq!(
        apply_validator_unjail(&mut store, &unjail),
        Err(ApplyError::ValidatorClassicalKeyRequired)
    );
    apply_validator_register_classical_key(
        &mut store,
        &register_tx(&jailed, payload(classical_pk(10))),
        &StubVerifier,
    )
    .expect("a jailed validator registers");
    apply_validator_unjail(&mut store, &unjail).expect("unjail with a key");
    // Under version 5 the unjail did not ask.
    let mut v5 = StateStore::new();
    v5.set_rules_version(RULES_VERSION_V5);
    validator(&mut v5, &jailed, ValidatorStatus::Jailed, 4);
    apply_validator_unjail(&mut v5, &unjail).expect("version 5 unjail");

    // A new validator with an ML-DSA-87 consensus key: fine under version
    // 5, refused under version 6 (the composite is defined for ML-DSA-65).
    let newcomer = Address([0x65; 32]);
    let ml_dsa_87 = ValidatorRegisterPayload {
        node_id: "n87".into(),
        consensus_alg_id: AlgId::MlDsa87.as_u16(),
        consensus_pk: vec![0x87; 2_592],
        self_bond: pqc_types::VALIDATOR_MIN_SELF_BOND,
        peer_id: vec![],
    };
    let register = Transaction {
        msg_type: MsgType::ValidatorRegister,
        payload: encode_register_payload(&ml_dsa_87),
        ..register_tx(&newcomer, Vec::new())
    };
    let funded = store_with_operator(newcomer.clone(), pqc_types::VALIDATOR_MIN_SELF_BOND * 2);
    let account = funded.get_account(&newcomer).unwrap().clone();
    store.insert_account(account.clone());
    assert_eq!(
        apply_validator_register(&mut store, &register),
        Err(ApplyError::AlgorithmNotAllowedForConsensusKey)
    );
    v5.insert_account(account);
    apply_validator_register(&mut v5, &register).expect("version 5 takes ML-DSA-87");
    assert_eq!(
        v5.consensus_verification_key(&newcomer, true),
        Err(ConsensusKeyError::NoCompositeForAlgorithm(AlgId::MlDsa87))
    );

    // A rotation of the consensus key to ML-DSA-87: the same.
    let rotate = Transaction {
        msg_type: MsgType::ConsensusKeyRotate,
        payload: consensus_key_rotate_payload(AlgId::MlDsa87, vec![0x88; 2_592], 1_000_000),
        ..register_tx(&ready, Vec::new())
    };
    assert_eq!(
        crate::apply::consensus_rotate::apply_consensus_key_rotate(&mut store, &rotate),
        Err(ApplyError::AlgorithmNotAllowedForConsensus)
    );
    let mut v5 = store.clone();
    v5.set_rules_version(RULES_VERSION_V5);
    crate::apply::consensus_rotate::apply_consensus_key_rotate(&mut v5, &rotate)
        .expect("version 5 rotation to ML-DSA-87");
}

/// The proof of a registration, with the real verifier: a composite
/// signature by the validator's consensus key and by the key registered.
#[cfg(feature = "pq-verifier")]
mod real_proof {
    use super::*;
    use pqc_crypto::{
        composite_sign_hedged_with_seeds, ecdsa_p384_public_key_from_seed,
        ml_dsa_public_key_from_seed, PqVerifier,
    };
    use pqc_types::classical_key_registration_preimage;

    const CONSENSUS_SEED: [u8; 32] = [0x71; 32];
    const CLASSICAL_SEED: [u8; 32] = [0x72; 32];

    fn store_with_validator(operator: &Address) -> StateStore {
        let mut store = StateStore::new();
        store.set_rules_version(RULES_VERSION_V5);
        store.insert_validator(ValidatorRecord {
            operator: operator.clone(),
            node_id: "real".into(),
            consensus_alg_id: AlgId::MlDsa65,
            consensus_pk: ml_dsa_public_key_from_seed(AlgId::MlDsa65, &CONSENSUS_SEED).unwrap(),
            self_bond: 1,
            status: ValidatorStatus::Active,
            registered_height: 0,
            tombstoned: false,
        });
        store
    }

    /// A registration of the key of `classical_seed`, with a proof made
    /// by `signing_seeds` for `proof_operator`.
    fn registration(
        store: &StateStore,
        proof_operator: &Address,
        classical_seed: &[u8; 32],
        signing_seeds: (&[u8; 32], &[u8; 32]),
    ) -> Vec<u8> {
        let classical_pk = ecdsa_p384_public_key_from_seed(classical_seed).unwrap();
        let consensus_pk = ml_dsa_public_key_from_seed(AlgId::MlDsa65, &CONSENSUS_SEED).unwrap();
        let preimage = classical_key_registration_preimage(
            &store.fork_digest(),
            proof_operator,
            COMPOSITE,
            &consensus_pk,
            &classical_pk,
        );
        RegisterClassicalKeyPayload {
            composite_alg_id: COMPOSITE,
            classical_pk,
            proof: composite_sign_hedged_with_seeds(signing_seeds.0, signing_seeds.1, &preimage)
                .unwrap(),
        }
        .encode()
    }

    #[test]
    fn a_proof_by_both_keys_registers_the_key() {
        let operator = Address([0x57; 32]);
        let mut store = store_with_validator(&operator);
        let payload = registration(
            &store,
            &operator,
            &CLASSICAL_SEED,
            (&CONSENSUS_SEED, &CLASSICAL_SEED),
        );
        apply_validator_register_classical_key(
            &mut store,
            &register_tx(&operator, payload),
            &PqVerifier,
        )
        .expect("a valid proof");
        assert_eq!(
            store.get_classical_key(&operator).unwrap().classical_pk,
            ecdsa_p384_public_key_from_seed(&CLASSICAL_SEED).unwrap()
        );
    }

    #[test]
    fn a_proof_missing_either_key_or_made_for_another_validator_is_refused() {
        let operator = Address([0x57; 32]);
        let store = store_with_validator(&operator);
        let stranger_seed = [0x73; 32];
        let cases = [
            // Who holds the operator account but not the consensus key.
            (
                "another ML-DSA key",
                registration(
                    &store,
                    &operator,
                    &CLASSICAL_SEED,
                    (&stranger_seed, &CLASSICAL_SEED),
                ),
            ),
            // Who registers a classical key it does not hold.
            (
                "another P-384 key",
                registration(
                    &store,
                    &operator,
                    &CLASSICAL_SEED,
                    (&CONSENSUS_SEED, &stranger_seed),
                ),
            ),
            // A proof made for another validator, replayed.
            (
                "another operator",
                registration(
                    &store,
                    &Address([0x58; 32]),
                    &CLASSICAL_SEED,
                    (&CONSENSUS_SEED, &CLASSICAL_SEED),
                ),
            ),
        ];
        for (what, payload) in cases {
            let mut s = store.clone();
            assert_eq!(
                apply_validator_register_classical_key(
                    &mut s,
                    &register_tx(&operator, payload),
                    &PqVerifier,
                ),
                Err(ApplyError::ClassicalKeyProofInvalid),
                "{what}"
            );
            assert!(s.get_classical_key(&operator).is_none());
        }
        // A proof made on another network.
        let mut elsewhere = store.clone();
        elsewhere.set_fork_digest(pqc_types::ForkDigest([9, 9, 9, 9]));
        let payload = registration(
            &store,
            &operator,
            &CLASSICAL_SEED,
            (&CONSENSUS_SEED, &CLASSICAL_SEED),
        );
        assert_eq!(
            apply_validator_register_classical_key(
                &mut elsewhere,
                &register_tx(&operator, payload),
                &PqVerifier,
            ),
            Err(ApplyError::ClassicalKeyProofInvalid)
        );
    }
}
