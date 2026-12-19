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

use pqc_crypto::{sign, AlgId};
use pqc_types::account::Address;
use pqc_types::attestation::FingerprintAlg;
use pqc_types::batch::{batch_leaf, BatchTree};
use pqc_types::transaction::MsgType;
use pqc_types::ForkDigest;

use crate::hashing;
use crate::report::{Check, CheckStatus};
use crate::types::*;
use crate::verify::{verify, DocumentCheck, GenesisFile, VerifyOptions};
use crate::witness::{verify_category_witness, verify_witness, witness_root, WitnessError};
use crate::HexBytes;

mod anchors;

pub(crate) use crate::testing::*;

// ── The file verifies ───────────────────────────────────────────────────────

#[test]
fn long_term_attestation_with_batch_proof_verifies() {
    let evidence = good();
    let report = verify(&evidence, &options()).expect("verifies");

    assert!(!report.verified, "unknown network and no genesis file");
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
            "object.proof",
            "object.anchored",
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
    assert!(text.starts_with("NOT VERIFIED: signatures consistent, network not recognised"));
    assert!(text.contains("2026-12-08T00:00:30Z"));
    assert!(text.contains("NOT compared with anything"));
    let json: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(json["verified"], false);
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
            object: None,
            relations: false,
            fingerprint: None,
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
    let hashed = VerifyOptions {
        document: Some(DocumentCheck::Hashed(crate::DocumentHasher::new().finish())),
        ..options()
    };
    assert_eq!(
        verify(&evidence, &hashed).unwrap_err().check,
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
            object: None,
            relations: false,
            fingerprint: None,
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

    // The same document given as bytes fed in pieces, without a file system
    // (the WebAssembly verifier), and another document.
    let hashed = |pieces: &[&[u8]]| {
        let mut hasher = crate::DocumentHasher::new();
        for piece in pieces {
            hasher.update(piece);
        }
        VerifyOptions {
            document: Some(DocumentCheck::Hashed(hasher.finish())),
            ..options()
        }
    };
    assert!(
        verify(&evidence, &hashed(&[b"", b"a"]))
            .unwrap()
            .document_matched
    );
    assert_eq!(
        verify(&evidence, &hashed(&[b"b"])).unwrap_err().check,
        Check::DocumentFingerprint
    );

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
            object: None,
            relations: false,
            fingerprint: None,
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
fn a_finalized_block_behind_a_handoff_that_changes_nothing_is_refused() {
    let unchanged = build(&Scenario {
        handoff_active: vec![0],
        tip_active: vec![0],
        signers_h: vec![0],
        signers_t: vec![0],
        ..Scenario::default()
    });
    let err = crate::verify_finalized_block(
        &unchanged.network,
        &unchanged.handoffs,
        &unchanged.state.block,
    )
    .expect_err("a handoff that changes nothing");
    assert_eq!(err.check, Check::HandoffsChange);
    // The same file with a real change gives the set that signed the block.
    let good = build(&Scenario::default());
    let finalized = crate::verify_finalized_block(&good.network, &good.handoffs, &good.state.block)
        .expect("final");
    let after_handoff = crate::validator_set_of(
        &good.handoffs[0].validators,
        &good.handoffs[0]
            .block
            .header
            .state_root
            .0
            .clone()
            .try_into()
            .expect("32 bytes"),
        good.handoffs[0].block.header.height,
    )
    .expect("set");
    assert_eq!(finalized.signers, after_handoff);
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
            object: None,
            relations: false,
            fingerprint: None,
        },
        ..Scenario::default()
    };
    assert_eq!(failing_check(&build(&other_chain)), Check::TxChainId);

    let not_an_attestation = Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationRevoke as u16,
            with_batch: false,
            object: None,
            relations: false,
            fingerprint: None,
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

// ── Objects (specs/imprint.md) ──────────────────────────────────────────────

fn object_folder(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "viper-evidence-object-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("model")).unwrap();
    std::fs::write(dir.join("card.md"), b"a model").unwrap();
    let weights: Vec<u8> = (0..(pqc_types::imprint::CHUNK_SIZE + 17))
        .map(|i| (i % 241) as u8)
        .collect();
    std::fs::write(dir.join("model/weights.bin"), weights).unwrap();
    dir
}

fn object_scenario(kind: pqc_types::imprint::ObjectKind, imprint: [u8; 48]) -> Scenario {
    Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
            object: Some(kind),
            relations: false,
            fingerprint: Some(imprint.to_vec()),
        },
        ..Scenario::default()
    }
}

fn with_document(path: &std::path::Path) -> VerifyOptions {
    VerifyOptions {
        document: Some(DocumentCheck::File(path.to_path_buf())),
        ..options()
    }
}

#[test]
fn a_folder_is_attested_whole_and_compared_as_a_folder() {
    let dir = object_folder("whole");
    let (kind, imprint) = crate::object::imprint_of_path(&dir).unwrap();
    let evidence = build(&object_scenario(kind, imprint));

    let report = verify(&evidence, &options()).expect("verifies without the folder");
    assert!(!report.document_matched);
    let object = report.object.expect("an object");
    assert_eq!(object.kind, "tree");
    assert_eq!(object.imprint, hex::encode(imprint));
    assert_eq!(object.part, None);

    let report = verify(&evidence, &with_document(&dir)).expect("the folder is the one attested");
    assert!(report.document_matched);
    assert!(report.render_text().contains("object:         tree "));

    // The imprint given as such; a file where a folder was attested.
    let by_imprint = VerifyOptions {
        document: Some(DocumentCheck::Fingerprint(imprint.to_vec())),
        ..options()
    };
    assert!(verify(&evidence, &by_imprint).unwrap().document_matched);
    assert_eq!(
        verify(&evidence, &with_document(&dir.join("card.md")))
            .unwrap_err()
            .check,
        Check::DocumentFingerprint
    );

    // One byte of one file changes: no longer the folder attested.
    std::fs::write(dir.join("card.md"), b"A model").unwrap();
    assert_eq!(
        verify(&evidence, &with_document(&dir)).unwrap_err().check,
        Check::DocumentFingerprint
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn one_file_and_one_chunk_of_an_attested_folder_are_proved() {
    let dir = object_folder("part");
    let (kind, imprint) = crate::object::imprint_of_path(&dir).unwrap();
    let whole = build(&object_scenario(kind, imprint));
    let weights = dir.join("model/weights.bin");

    // One file: the verifier is given that file alone.
    let mut evidence = whole.clone();
    evidence.object_proof = Some(crate::object::with_anchor(
        crate::object::prove_part(&dir, "model/weights.bin", None).unwrap(),
        &evidence.network.chain_id,
        &evidence.attestation_id.to_hex(),
    ));
    let report = verify(&evidence, &with_document(&weights)).expect("the file is in the folder");
    assert!(report.document_matched);
    let object = report.object.expect("an object");
    assert_eq!(object.part.as_deref(), Some("model/weights.bin"));
    assert_eq!(object.part_kind.as_deref(), Some("blob"));
    assert_eq!(object.chunk, None);
    assert!(!verify(&evidence, &options()).unwrap().document_matched);
    assert_eq!(
        verify(&evidence, &with_document(&dir.join("card.md")))
            .unwrap_err()
            .check,
        Check::DocumentFingerprint
    );
    // The same file fed in pieces, without a file system.
    let mut hasher = crate::DocumentHasher::new();
    for piece in std::fs::read(&weights).unwrap().chunks(100_000) {
        hasher.update(piece);
    }
    let hashed = VerifyOptions {
        document: Some(DocumentCheck::Hashed(hasher.finish())),
        ..options()
    };
    assert!(verify(&evidence, &hashed).unwrap().document_matched);

    // One chunk: the verifier is given 17 bytes of a file of over a megabyte.
    let mut evidence = whole.clone();
    evidence.object_proof =
        Some(crate::object::prove_part(&dir, "model/weights.bin", Some(1)).unwrap());
    let chunk_path = dir.join("chunk-1");
    let chunk = crate::object::read_chunk(&weights, 1).unwrap();
    assert_eq!(chunk.len(), 17);
    std::fs::write(&chunk_path, &chunk).unwrap();
    let report = verify(&evidence, &with_document(&chunk_path)).expect("the chunk is in the file");
    assert!(report.document_matched);
    assert_eq!(report.object.expect("an object").chunk, Some(1));
    let mut hasher = crate::DocumentHasher::new();
    hasher.update(&chunk);
    let hashed = VerifyOptions {
        document: Some(DocumentCheck::Hashed(hasher.finish())),
        ..options()
    };
    assert!(verify(&evidence, &hashed).unwrap().document_matched);
    // Without the chunk, with another chunk, with the whole file.
    assert_eq!(
        verify(&evidence, &options()).unwrap_err().check,
        Check::ObjectProof
    );
    std::fs::write(&chunk_path, &chunk[1..]).unwrap();
    assert_eq!(
        verify(&evidence, &with_document(&chunk_path))
            .unwrap_err()
            .check,
        Check::ObjectProof
    );
    assert_eq!(
        verify(&evidence, &with_document(&weights))
            .unwrap_err()
            .check,
        Check::ObjectProof
    );

    // A proof anchored by another attestation, and a proof of another folder.
    let mut evidence = whole.clone();
    evidence.object_proof = Some(crate::object::with_anchor(
        crate::object::prove_part(&dir, "card.md", None).unwrap(),
        "viper-evidence-test",
        &"00".repeat(32),
    ));
    assert_eq!(
        verify(&evidence, &options()).unwrap_err().check,
        Check::ObjectProof
    );
    let mut evidence = whole.clone();
    evidence.object_proof =
        Some(crate::object::prove_part(&dir.join("model"), "weights.bin", None).unwrap());
    assert_eq!(
        verify(&evidence, &options()).unwrap_err().check,
        Check::ObjectAnchored
    );
    // A batch proof and an object proof together.
    let mut evidence = build(&Scenario::default());
    evidence.object_proof = Some(crate::object::prove_part(&dir, "card.md", None).unwrap());
    assert_eq!(
        verify(&evidence, &options()).unwrap_err().check,
        Check::ObjectProof
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_file_attested_as_a_blob_is_not_its_plain_digest() {
    let dir = object_folder("blob");
    let card = dir.join("card.md");
    let (kind, imprint) = crate::object::imprint_of_path(&card).unwrap();
    let evidence = build(&object_scenario(kind, imprint));
    assert!(
        verify(&evidence, &with_document(&card))
            .unwrap()
            .document_matched
    );
    // The SHA3-384 of the file is not what was attested.
    let plain = VerifyOptions {
        document: Some(DocumentCheck::Fingerprint(
            pqc_crypto::hash::sha3_384(&[b"a model".as_slice()]).to_vec(),
        )),
        ..options()
    };
    assert_eq!(
        verify(&evidence, &plain).unwrap_err().check,
        Check::DocumentFingerprint
    );
    // An ordinary attestation is untouched by all this: both object checks are skipped.
    let ordinary = verify(&build(&Scenario::default()), &options()).unwrap();
    assert!(ordinary.object.is_none());
    let skipped: Vec<&str> = ordinary
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Skipped)
        .map(|c| c.check)
        .collect();
    assert!(skipped.contains(&"object.proof") && skipped.contains(&"object.anchored"));
    std::fs::remove_dir_all(&dir).unwrap();
}

fn with_relations() -> Evidence {
    build(&Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
            object: None,
            relations: true,
            fingerprint: None,
        },
        ..Scenario::default()
    })
}

#[test]
fn a_version_with_links_verifies_as_evidence_v2() {
    let evidence = with_relations();
    assert_eq!(evidence.format, crate::types::EVIDENCE_FORMAT_V2);
    let report = verify(&evidence, &options()).expect("verifies");
    assert_eq!(report.format, "viper-evidence-v2");
    let relations = report.attestation.relations.clone().expect("relations");
    assert_eq!(relations.origin, hex::encode(RELATION_ORIGIN));
    assert_eq!(relations.version, 3);
    assert_eq!(relations.previous, Some(hex::encode(RELATION_PREVIOUS)));
    assert_eq!(relations.successor, Some(hex::encode(RELATION_SUCCESSOR)));
    assert_eq!(relations.links.len(), 1);
    assert_eq!(relations.links[0].relation_name, Some("trained_on"));
    assert_eq!(relations.links[0].target, hex::encode(RELATION_TARGET));
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("not the last version")));
    assert!(report.render_text().contains("next version:"));

    // The file round-trips through JSON as it is written.
    let json = serde_json::to_string(&evidence).unwrap();
    let again = crate::parse_evidence(json.as_bytes()).expect("parses");
    verify(&again, &options()).expect("verifies after a round trip");
}

#[test]
fn relations_under_the_wrong_format_name_fail_on_the_format() {
    let mut evidence = with_relations();
    evidence.format = EVIDENCE_FORMAT.into();
    assert_eq!(
        verify(&evidence, &options()).unwrap_err().check,
        Check::Format
    );

    let mut plain = good();
    plain.format = crate::types::EVIDENCE_FORMAT_V2.into();
    assert_eq!(verify(&plain, &options()).unwrap_err().check, Check::Format);
}

#[test]
fn relations_the_state_does_not_hold_fail() {
    // Another successor: the leaf no longer hashes to the witnessed one.
    let mut evidence = with_relations();
    let relations = evidence
        .state
        .attestation
        .record
        .relations
        .as_mut()
        .unwrap();
    relations.successor = Some([0x73; 32].into());
    assert!(verify(&evidence, &options()).is_err());

    // Relations dropped from the record: the format no longer fits, and
    // under the other name the leaf does not.
    let mut evidence = with_relations();
    evidence.state.attestation.record.relations = None;
    assert_eq!(
        verify(&evidence, &options()).unwrap_err().check,
        Check::Format
    );
    evidence.format = EVIDENCE_FORMAT.into();
    assert!(verify(&evidence, &options()).is_err());
}
