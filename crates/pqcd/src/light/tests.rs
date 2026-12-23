// SPDX-License-Identifier: BUSL-1.1
//! The light client on a synthetic chain: four genesis validators, a join,
//! an exit, a consensus-key rotation, classical keys registered under rules
//! version 5 and composite commit signatures from version 6.

use super::*;

use pqc_crypto::{composite, sign, AlgId};
use viper_evidence::hashing::{self, CATEGORY_CLASSICAL_KEY, CATEGORY_VALIDATOR};
use viper_evidence::testing::MiniState;
use viper_evidence::testing::{validator_address, validator_pk, validator_record, validator_seed};
use viper_evidence::{
    Check, ClassicalKeyEntry, ClassicalKeysProof, EvidenceCommitSig, EvidenceHeader,
    GenesisValidator, ValidatorEntry, ValidatorStatusName,
};

const CHAIN_ID: &str = "viper-light-test";
const VALIDATORS: usize = 6;
/// Rules version 6 (composite commit signatures) from block 20.
const HYBRID_FROM: u64 = 20;

fn schedule() -> Vec<RulesUpgrade> {
    [(2, 2), (3, 3), (4, 4), (5, 5), (6, HYBRID_FROM)]
        .iter()
        .map(|&(rules_version, activation_height)| RulesUpgrade {
            rules_version,
            activation_height,
        })
        .collect()
}

fn genesis_validators() -> Vec<GenesisValidator> {
    (0..4)
        .map(|i| {
            GenesisValidator::new(
                &validator_address(i),
                AlgId::MlDsa65.as_u16(),
                &validator_pk(i),
            )
        })
        .collect()
}

fn anchor() -> NetworkAnchor {
    NetworkAnchor {
        chain_id: CHAIN_ID.into(),
        fork_version: 1,
        genesis_validators: genesis_validators(),
        rules_schedule: schedule(),
    }
}

fn fork_digest() -> [u8; 4] {
    hashing::fork_digest(1, &hashing::genesis_validators_root(&genesis_validators()))
}

/// The seed of validator `i`'s consensus key; `rotated` after its rotation.
fn seed(i: usize, rotated: bool) -> [u8; 32] {
    if rotated {
        [0x90 + i as u8; 32]
    } else {
        validator_seed(i)
    }
}

/// How the validators stand in one state.
#[derive(Clone)]
struct Standing {
    active: Vec<usize>,
    rotated: Vec<usize>,
    classical: Vec<usize>,
}

impl Standing {
    fn new(active: &[usize]) -> Self {
        Self {
            active: active.to_vec(),
            rotated: Vec::new(),
            classical: Vec::new(),
        }
    }

    fn records(&self) -> Vec<ValidatorEntry> {
        (0..VALIDATORS)
            .map(|i| {
                let status = if self.active.contains(&i) {
                    ValidatorStatusName::Active
                } else {
                    ValidatorStatusName::Candidate
                };
                let mut record = validator_record(i, status);
                if self.rotated.contains(&i) {
                    record.consensus_pk =
                        sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed(i, true))
                            .unwrap()
                            .into();
                }
                record
            })
            .collect()
    }

    fn classical_records(&self) -> Vec<ClassicalKeyEntry> {
        let mut keys: Vec<ClassicalKeyEntry> = self
            .classical
            .iter()
            .map(|&i| ClassicalKeyEntry {
                operator: validator_address(i).into(),
                composite_alg_id: AlgId::MlDsa65EcdsaP384.as_u16(),
                classical_pk: composite::ecdsa_p384_public_key_from_seed(&validator_seed(i))
                    .unwrap()
                    .into(),
                registered_at_height: 6,
                retired: Vec::new(),
            })
            .collect();
        keys.sort_by(|a, b| a.operator.0.cmp(&b.operator.0));
        keys
    }

    /// The state of a block at `height`: its root and the validator list.
    fn state(&self, height: u64) -> ([u8; 32], ValidatorSetProof) {
        let records = self.records();
        let classical = self.classical_records();
        let mut leaves = vec![
            (0x00, Vec::new(), height.to_be_bytes().to_vec()),
            (0x01, vec![0x01; 32], vec![0xEE; 32]),
            (0x0A, Vec::new(), vec![0xEA; 32]),
            (0x13, Vec::new(), vec![0xE8; 32]),
        ];
        for record in &records {
            leaves.push((
                CATEGORY_VALIDATOR,
                record.operator.0.clone(),
                hashing::validator_leaf_hash(record).unwrap().to_vec(),
            ));
        }
        for key in &classical {
            leaves.push((
                CATEGORY_CLASSICAL_KEY,
                key.operator.0.clone(),
                hashing::classical_key_leaf_hash(key).to_vec(),
            ));
        }
        let state = MiniState::new(leaves);
        let proof = ValidatorSetProof {
            records,
            witness: state.category_witness(CATEGORY_VALIDATOR),
            classical_keys: (!classical.is_empty()).then(|| ClassicalKeysProof {
                records: classical,
                witness: state.category_witness(CATEGORY_CLASSICAL_KEY),
            }),
        };
        (state.root(), proof)
    }
}

/// A block at `height` over `state_root`, signed by `signers` under the
/// rules of its height (composite from rules version 6); `rotated` sign
/// with their new consensus key.
fn block(height: u64, state_root: [u8; 32], signers: &[usize], rotated: &[usize]) -> EvidenceBlock {
    let rules_version = rules_version_at(&schedule(), height);
    block_as(
        height,
        state_root,
        signers,
        rotated,
        rules_version,
        rules_version >= 6,
    )
}

fn block_as(
    height: u64,
    state_root: [u8; 32],
    signers: &[usize],
    rotated: &[usize],
    header_version: u16,
    composite_sigs: bool,
) -> EvidenceBlock {
    let mut block = EvidenceBlock {
        header: EvidenceHeader {
            header_version,
            height,
            prev_hash: [height as u8; 32].into(),
            state_root: state_root.into(),
            tx_root: hashing::tx_root(&[[0x31u8; 32]]).into(),
            timestamp: 1_796_688_000_000_000_000 + height * 6_000_000_000,
            proposer: validator_address(1).into(),
            extension_root: [0x77; 32].into(),
        },
        tx_hashes: vec![[0x31u8; 32].into()],
        commit_signatures: Vec::new(),
    };
    let hash = hashing::block_hash(&block);
    block.commit_signatures = signers
        .iter()
        .map(|&i| {
            let digest = hashing::precommit_digest(&fork_digest(), height, 0, &hash);
            let key = seed(i, rotated.contains(&i));
            let (alg, signature) = if composite_sigs {
                (
                    AlgId::MlDsa65EcdsaP384,
                    composite::composite_sign_hedged_with_seeds(&key, &validator_seed(i), &digest)
                        .unwrap(),
                )
            } else {
                (
                    AlgId::MlDsa65,
                    sign::ml_dsa_sign_with_seed(AlgId::MlDsa65, &key, &digest).unwrap(),
                )
            };
            EvidenceCommitSig {
                validator_address: validator_address(i).into(),
                sig_alg_id: alg.as_u16(),
                round: 0,
                signature: signature.into(),
            }
        })
        .collect();
    block
}

fn handoff(height: u64, standing: &Standing, signers: &[usize], rotated: &[usize]) -> Handoff {
    let (root, validators) = standing.state(height);
    Handoff {
        block: block(height, root, signers, rotated),
        validators,
    }
}

fn genesis_state() -> TrustedState {
    let genesis = GenesisFile {
        sha256: [0x42; 32],
        chain_id: CHAIN_ID.into(),
        fork_version: 1,
        genesis_validators: genesis_validators(),
    };
    TrustedState::from_genesis(&genesis, Some(&anchor())).unwrap()
}

/// The chain of the tests: who is active after each change.
struct Chain {
    /// Block 10: validator 4 joins (four of genesis sign).
    join: Handoff,
    /// Block 12: validator 0 leaves (signed by 1, 2, 3, 4).
    exit: Handoff,
    /// Block 14: validator 1 rotates its consensus key (signed with the old
    /// key, by 1, 2, 3).
    rotation: Handoff,
    /// Block 16, rules version 5: the four register classical keys.
    classical: Handoff,
    /// After the classical keys.
    last: Standing,
}

fn chain() -> Chain {
    let joined = Standing::new(&[0, 1, 2, 3, 4]);
    let exited = Standing::new(&[1, 2, 3, 4]);
    let rotated = Standing {
        rotated: vec![1],
        ..exited.clone()
    };
    let classical = Standing {
        classical: vec![1, 2, 3, 4],
        ..rotated.clone()
    };
    Chain {
        join: handoff(10, &joined, &[0, 1, 2], &[]),
        exit: handoff(12, &exited, &[1, 2, 3, 4], &[]),
        rotation: handoff(14, &rotated, &[1, 2, 3], &[]),
        classical: handoff(16, &classical, &[1, 2, 4], &[1]),
        last: classical,
    }
}

fn hex_of(i: usize) -> HexBytes {
    validator_address(i).as_slice().into()
}

fn changed(step: HandoffStep) -> ChangeReport {
    match step {
        HandoffStep::Changed(report) => report,
        HandoffStep::AlreadyKnown => panic!("expected a change"),
    }
}

fn check_of(err: LightError) -> Check {
    match err {
        LightError::Verify(e) => e.check,
        other => panic!("expected a verification error, got {other}"),
    }
}

#[test]
fn a_chain_of_set_changes_is_followed_to_a_hybrid_head() {
    let chain = chain();
    let mut state = genesis_state();
    assert_eq!(state.current_set().unwrap().len(), 4);

    let join = changed(state.apply_handoff(&chain.join).unwrap());
    assert_eq!(join.joined, vec![hex_of(4)]);
    assert_eq!(
        (join.size_before, join.size_after, join.signed_by),
        (4, 5, 3)
    );

    let exit = changed(state.apply_handoff(&chain.exit).unwrap());
    assert_eq!(exit.left, vec![hex_of(0)]);

    let rotation = changed(state.apply_handoff(&chain.rotation).unwrap());
    assert_eq!(rotation.rotated, vec![hex_of(1)]);
    assert!(rotation.joined.is_empty() && rotation.left.is_empty());

    let classical = changed(state.apply_handoff(&chain.classical).unwrap());
    assert_eq!(classical.classical.len(), 4);
    assert_eq!(classical.rules_version, 5);

    // The head under rules version 6: composite signatures, the classical
    // keys from the state of block 16, validator 1 with its new key.
    let (root, validators) = chain.last.state(25);
    let head = block(25, root, &[1, 2, 3], &[1]);
    match state.verify_and_update(&head, &validators).unwrap() {
        HeadStep::Advanced {
            height,
            signed_by,
            change,
        } => {
            assert_eq!((height, signed_by), (25, 3));
            assert!(change.is_none());
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(state.height, 25);
    assert_eq!(state.rules_version, 6);
    assert_eq!(state.history.len(), 5);
    // The same head again changes nothing.
    assert_eq!(
        state.verify_and_update(&head, &validators).unwrap(),
        HeadStep::Unchanged
    );
    // A page that overlaps is skipped.
    assert_eq!(
        state.apply_handoff(&chain.exit).unwrap(),
        HandoffStep::AlreadyKnown
    );
}

#[test]
fn a_header_signed_by_a_set_no_longer_in_force_is_refused() {
    let chain = chain();
    let mut state = genesis_state();
    state.apply_handoff(&chain.join).unwrap();
    state.apply_handoff(&chain.exit).unwrap();
    let before = state.clone();

    // Validator 0 left at block 12: a block it signs is not of this set.
    let (root, validators) = Standing::new(&[1, 2, 3, 4]).state(13);
    let err = state
        .verify_and_update(&block(13, root, &[0, 1, 2], &[]), &validators)
        .unwrap_err();
    assert_eq!(check_of(err), Check::StateQuorum);

    // Three of the genesis set were a quorum of four, not of the five after
    // the join.
    let mut joined_only = genesis_state();
    joined_only.apply_handoff(&chain.join).unwrap();
    let (root, validators) = Standing::new(&[0, 1, 2, 3, 4]).state(11);
    let err = joined_only
        .verify_and_update(&block(11, root, &[1, 2, 3], &[]), &validators)
        .unwrap_err();
    assert_eq!(check_of(err), Check::StateQuorum);

    // After the rotation, the old key of validator 1 no longer counts.
    state.apply_handoff(&chain.rotation).unwrap();
    let (root, validators) = chain.last.state(15);
    let err = state
        .verify_and_update(&block(15, root, &[1, 2, 3], &[]), &validators)
        .unwrap_err();
    assert_eq!(check_of(err), Check::StateQuorum);
    assert_eq!(state.height, 14, "a refused step moves nothing");
    assert_ne!(state, before);
}

#[test]
fn insufficient_signatures_are_refused_and_move_nothing() {
    let mut state = genesis_state();
    let weak = handoff(10, &Standing::new(&[0, 1, 2, 3, 4]), &[0, 1], &[]);
    assert_eq!(
        check_of(state.apply_handoff(&weak).unwrap_err()),
        Check::HandoffsQuorum
    );
    // A signer listed twice counts once: refused outright.
    let mut doubled = handoff(10, &Standing::new(&[0, 1, 2, 3, 4]), &[0, 1], &[]);
    let again = doubled.block.commit_signatures[1].clone();
    doubled.block.commit_signatures.push(again);
    assert_eq!(
        check_of(state.apply_handoff(&doubled).unwrap_err()),
        Check::HandoffsQuorum
    );
    assert_eq!(state, genesis_state());
}

#[test]
fn a_forged_next_set_is_refused() {
    let chain = chain();
    let mut state = genesis_state();

    // A record that is not the one in the state.
    let mut forged = chain.join.clone();
    forged.validators.records[5].status = ValidatorStatusName::Active;
    assert_eq!(
        check_of(state.apply_handoff(&forged).unwrap_err()),
        Check::HandoffsRecords
    );

    // A record left out: the list is no longer complete.
    let mut short = chain.join.clone();
    short.validators.records.remove(4);
    let err = state.apply_handoff(&short).unwrap_err();
    assert!(matches!(
        check_of(err),
        Check::HandoffsRecords | Check::HandoffsWitness
    ));

    // The validator list of another state.
    let mut foreign = chain.join.clone();
    foreign.validators = Standing::new(&[0, 1, 2, 5]).state(10).1;
    assert_eq!(
        check_of(state.apply_handoff(&foreign).unwrap_err()),
        Check::HandoffsWitness
    );

    // A forged list at the head.
    let (root, _) = Standing::new(&[0, 1, 2, 3]).state(5);
    let (_, other) = Standing::new(&[0, 1, 2, 3, 5]).state(5);
    let err = state
        .verify_and_update(&block(5, root, &[0, 1, 2], &[]), &other)
        .unwrap_err();
    assert_eq!(check_of(err), Check::HandoffsWitness);

    // A block whose list changes nothing is not a handoff.
    let same = handoff(10, &Standing::new(&[0, 1, 2, 3]), &[0, 1, 2], &[]);
    assert_eq!(
        check_of(state.apply_handoff(&same).unwrap_err()),
        Check::HandoffsChange
    );
    assert_eq!(state, genesis_state());
}

#[test]
fn rules_versions_are_enforced_across_transitions() {
    let chain = chain();
    let mut state = genesis_state();
    for h in [&chain.join, &chain.exit, &chain.rotation, &chain.classical] {
        state.apply_handoff(h).unwrap();
    }
    let (root, validators) = chain.last.state(21);

    // From rules version 6 an ML-DSA signature alone finalizes nothing.
    let ml_only = block_as(21, root, &[1, 2, 3], &[1], 6, false);
    assert_eq!(
        check_of(state.verify_and_update(&ml_only, &validators).unwrap_err()),
        Check::StateQuorum
    );
    // A block stating version 5 where version 6 is in force.
    let stale = block_as(21, root, &[1, 2, 3], &[1], 5, false);
    assert_eq!(
        check_of(state.verify_and_update(&stale, &validators).unwrap_err()),
        Check::StateHeader
    );
    // Under version 6 a signer with no classical key in the set cannot
    // sign: before block 16 the set had none.
    let mut early = genesis_state();
    early.rules_schedule = vec![RulesUpgrade {
        rules_version: 6,
        activation_height: 1,
    }];
    let genesis_block = block_as(
        1,
        Standing::new(&[0, 1, 2, 3]).state(1).0,
        &[0, 1, 2],
        &[],
        6,
        true,
    );
    assert_eq!(
        check_of(early.verify_block(&genesis_block).unwrap_err()),
        Check::StateQuorum
    );
    // The good head.
    let head = block(21, root, &[1, 2, 3], &[1]);
    state.verify_and_update(&head, &validators).unwrap();
}

#[test]
fn a_node_cannot_rewrite_the_rules_schedule() {
    let chain = chain();
    let mut state = genesis_state();
    for h in [&chain.join, &chain.exit, &chain.rotation, &chain.classical] {
        state.apply_handoff(h).unwrap();
    }
    let (root, validators) = chain.last.state(25);
    state
        .verify_and_update(&block(25, root, &[1, 2, 3], &[1]), &validators)
        .unwrap();

    let mut rewritten = anchor();
    rewritten.rules_schedule[1].activation_height = 4;
    rewritten.rules_schedule[2].activation_height = 5;
    rewritten.rules_schedule[3].activation_height = 6;
    assert!(matches!(
        state.adopt_anchor(&rewritten).unwrap_err(),
        LightError::Schedule(_)
    ));

    let mut past = anchor();
    past.rules_schedule.push(RulesUpgrade {
        rules_version: 7,
        activation_height: 22,
    });
    assert!(matches!(
        state.adopt_anchor(&past).unwrap_err(),
        LightError::Schedule(_)
    ));

    let mut future = anchor();
    future.rules_schedule.push(RulesUpgrade {
        rules_version: 7,
        activation_height: 100,
    });
    state.adopt_anchor(&future).unwrap();
    assert_eq!(state.rules_schedule.len(), 6);

    let mut other = anchor();
    other.chain_id = "another-chain".into();
    assert!(matches!(
        state.adopt_anchor(&other).unwrap_err(),
        LightError::WrongNetwork(_)
    ));
    let mut other_validators = anchor();
    other_validators.genesis_validators.pop();
    assert!(matches!(
        state.adopt_anchor(&other_validators).unwrap_err(),
        LightError::WrongNetwork(_)
    ));
}

#[test]
fn a_checkpoint_at_a_change_is_a_trust_point() {
    let chain = chain();
    let hash = hashing::block_hash(&chain.exit.block);
    let mut state = TrustedState::from_checkpoint(&anchor(), &chain.exit, &hash).unwrap();
    assert_eq!(state.height, 12);
    assert_eq!(state.current_set().unwrap().len(), 4);
    state.apply_handoff(&chain.rotation).unwrap();
    state.apply_handoff(&chain.classical).unwrap();
    // Below the trust point the light state knows no set.
    assert!(matches!(
        state.set_in_force_at(12).unwrap_err(),
        LightError::Unknown(_)
    ));
    assert!(state.set_in_force_at(13).is_ok());

    let wrong = [0x01; 32];
    assert!(matches!(
        TrustedState::from_checkpoint(&anchor(), &chain.exit, &wrong).unwrap_err(),
        LightError::Conflict { .. }
    ));
    let mut forged = chain.exit.clone();
    forged.validators = Standing::new(&[5]).state(12).1;
    assert!(matches!(
        TrustedState::from_checkpoint(&anchor(), &forged, &hash).unwrap_err(),
        LightError::Verify(_)
    ));
}

#[test]
fn another_block_at_a_trusted_height_is_a_conflict() {
    let chain = chain();
    let mut state = genesis_state();
    state.apply_handoff(&chain.join).unwrap();
    // Another block at height 10, signed by the genesis set too.
    let mut other = handoff(10, &Standing::new(&[0, 1, 2, 3, 5]), &[0, 1, 2], &[]);
    assert!(matches!(
        state.apply_handoff(&other).unwrap_err(),
        LightError::Conflict { height: 10, .. }
    ));
    let validators = other.validators.clone();
    other.block.header.timestamp += 1;
    assert!(matches!(
        state
            .verify_and_update(&other.block, &validators)
            .unwrap_err(),
        LightError::Conflict { height: 10, .. }
    ));
    let (root, validators) = Standing::new(&[0, 1, 2, 3]).state(7);
    assert!(matches!(
        state
            .verify_and_update(&block(7, root, &[0, 1, 2], &[]), &validators)
            .unwrap_err(),
        LightError::NotAhead {
            height: 7,
            trusted: 10
        }
    ));
}

#[test]
fn a_head_that_changes_the_set_is_taken_as_a_handoff() {
    let chain = chain();
    let mut state = genesis_state();
    let (block, validators) = (chain.join.block.clone(), chain.join.validators.clone());
    match state.verify_and_update(&block, &validators).unwrap() {
        HeadStep::Advanced {
            change: Some(report),
            ..
        } => assert_eq!(report.joined, vec![hex_of(4)]),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(state.current_set().unwrap().len(), 5);
    // The node then lists the same change: already known.
    assert_eq!(
        state.apply_handoff(&chain.join).unwrap(),
        HandoffStep::AlreadyKnown
    );
}

#[test]
fn old_blocks_are_checked_against_the_set_of_their_height() {
    let chain = chain();
    let mut state = genesis_state();
    state.apply_handoff(&chain.join).unwrap();
    state.apply_handoff(&chain.exit).unwrap();
    // Block 8 was signed by the genesis set, validator 0 included.
    let old = block(8, [0x08; 32], &[0, 1, 2], &[]);
    assert_eq!(state.verify_block(&old).unwrap().signed_by, 3);
    // Block 13 by the set after the exit.
    let next = block(13, [0x13; 32], &[1, 2, 3], &[]);
    assert_eq!(state.verify_block(&next).unwrap().signers.len(), 4);
    // Further up the state cannot tell.
    let far = block(30, [0x30; 32], &[1, 2, 3], &[]);
    assert!(matches!(
        state.verify_block(&far).unwrap_err(),
        LightError::Unknown(_)
    ));
}

#[test]
fn the_state_survives_a_save_and_a_load() {
    let chain = chain();
    let mut state = genesis_state();
    state.apply_handoff(&chain.join).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "pqcd-light-state-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("light-state.json");
    state.save(&path).unwrap();
    let loaded = TrustedState::load(&path).unwrap();
    assert_eq!(loaded, state);

    let mut broken = state.clone();
    broken.history.swap(0, 1);
    broken.save(&path).unwrap();
    assert!(TrustedState::load(&path).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
