// SPDX-License-Identifier: BUSL-1.1
//! Two different votes signed by one validator for the same height, round
//! and step: the evidence, where a node keeps it, and the transaction that
//! puts it on the chain (SPEC-SLASH-001, `SubmitEquivocationEvidence`).
//!
//! A node that sees the two votes writes the evidence to its data
//! directory and says so in its log. A validator node then submits it by
//! itself with its operator account (ADR-100 §1, `devnet::evidence_submit`);
//! anybody with an account can do the same with `pqcd wallet
//! submit-evidence`. The state transition checks both signatures again, so
//! the file needs no trust.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use pqc_crypto::{ml_dsa_sign_with_seed_hedged, AlgId};
use pqc_tx::codec::encode_tx;
use pqc_types::{
    account::Address,
    slashing::{encode_equivocation_evidence, EquivocationEvidence, EquivocationVote},
    transaction::{MsgType, Transaction},
    SignedVote, MSG_TYPE_PRECOMMIT, MSG_TYPE_PREVOTE,
};

/// Directory, inside a node's data directory, of the evidence it has seen.
pub const EVIDENCE_DIR: &str = "equivocation-evidence";

/// Gas limit of the evidence transaction: the apply path's base gas
/// (`GAS_SUBMIT_EQUIVOCATION_EVIDENCE`) with room to spare.
pub const EVIDENCE_GAS_LIMIT: u64 = 200;

/// Fee of the evidence transaction (venom): the same a transfer pays.
const EVIDENCE_FEE: u64 = 30_000;

/// The step of the slashing rule (1 prevote, 2 precommit) for a vote's
/// message type on the wire.
fn step_of(msg_type: u8) -> Option<u8> {
    match msg_type {
        MSG_TYPE_PREVOTE => Some(0x01),
        MSG_TYPE_PRECOMMIT => Some(0x02),
        _ => None,
    }
}

/// The evidence two votes make, when they are two votes of one validator
/// for the same height, round and step and for different blocks. The
/// signatures are not checked here: whoever calls this has verified them,
/// and the chain verifies them again.
pub fn evidence_from_votes(a: &SignedVote, b: &SignedVote) -> Result<EquivocationEvidence> {
    if a.validator_address != b.validator_address {
        bail!("the two votes are not of the same validator");
    }
    if a.height != b.height || a.round != b.round || a.msg_type != b.msg_type {
        bail!("the two votes are not for the same height, round and step");
    }
    if a.block_hash == b.block_hash {
        bail!("the two votes are for the same block: saying a vote twice is not signing twice");
    }
    let step = step_of(a.msg_type)
        .ok_or_else(|| anyhow!("message type {:#04x} is not a vote", a.msg_type))?;
    let vote = |v: &SignedVote| EquivocationVote {
        height: v.height,
        round: v.round,
        block_hash: v.block_hash,
        step,
        signature: v.signature.clone(),
    };
    Ok(EquivocationEvidence {
        validator_address: a.validator_address,
        height: a.height,
        vote_a: vote(a),
        vote_b: vote(b),
    })
}

/// `<height>-<round>-<prevote|precommit>-<validator>.cbor`
pub fn evidence_file_name(evidence: &EquivocationEvidence) -> String {
    let step = if evidence.vote_a.step == 0x01 {
        "prevote"
    } else {
        "precommit"
    };
    format!(
        "{}-{}-{step}-{}.cbor",
        evidence.height,
        evidence.vote_a.round,
        hex::encode(evidence.validator_address)
    )
}

/// Write the evidence under `data_dir`, unless a file for the same
/// validator, height, round and step is there already (one is enough: the
/// validator is slashed once). Returns the path and whether it is new.
pub fn save_evidence(data_dir: &Path, evidence: &EquivocationEvidence) -> Result<(PathBuf, bool)> {
    let dir = data_dir.join(EVIDENCE_DIR);
    std::fs::create_dir_all(&dir).with_context(|| format!("create {}", dir.display()))?;
    let path = dir.join(evidence_file_name(evidence));
    if path.exists() {
        return Ok((path, false));
    }
    let tmp = path.with_extension("cbor.tmp");
    std::fs::write(&tmp, encode_equivocation_evidence(evidence))
        .with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("rename to {}", path.display()))?;
    Ok((path, true))
}

/// The evidence files under `data_dir`, decoded; files that do not
/// decode are skipped (and named in the log).
pub fn evidence_files(data_dir: &Path) -> Vec<(PathBuf, EquivocationEvidence)> {
    let Ok(entries) = std::fs::read_dir(data_dir.join(EVIDENCE_DIR)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("cbor") {
            continue;
        }
        match std::fs::read(&path)
            .map_err(anyhow::Error::from)
            .and_then(|b| {
                pqc_types::slashing::decode_equivocation_evidence(&b).map_err(|e| anyhow!("{e:?}"))
            }) {
            Ok(evidence) => out.push((path, evidence)),
            Err(e) => {
                tracing::warn!(file = %path.display(), error = %e, "unreadable equivocation evidence")
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// The first evidence file under `data_dir` that accuses `validator`, if
/// any: the name says whom it accuses ([`evidence_file_name`]).
pub fn evidence_against(data_dir: &Path, validator: &[u8; 32]) -> Option<PathBuf> {
    let suffix = format!("-{}.cbor", hex::encode(validator));
    let entries = std::fs::read_dir(data_dir.join(EVIDENCE_DIR)).ok()?;
    entries.flatten().map(|e| e.path()).find(|p| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(&suffix))
    })
}

/// A signed `SubmitEquivocationEvidence` transaction carrying `payload`
/// (the bytes of an evidence file).
pub fn build_signed_evidence_tx(
    chain_id: &[u8],
    fork_digest: &pqc_types::ForkDigest,
    sender: Address,
    alg_id: AlgId,
    seed: &[u8; 32],
    payload: Vec<u8>,
    nonce: u64,
) -> Result<Vec<u8>> {
    let unsigned = Transaction {
        tx_version: 1,
        chain_id: chain_id.to_vec(),
        msg_type: MsgType::SubmitEquivocationEvidence,
        sender,
        nonce,
        fee: EVIDENCE_FEE,
        fee_tip: 0,
        gas_limit: EVIDENCE_GAS_LIMIT,
        payload,
        sig_alg_id: alg_id,
        sig_key_version: 1,
        signature: Vec::new(),
    };
    let preimage = pqc_tx::preimage::build_preimage(fork_digest, &unsigned)
        .map_err(|e| anyhow!("build SubmitEquivocationEvidence preimage: {e}"))?;
    let signature = ml_dsa_sign_with_seed_hedged(alg_id, seed, &preimage)
        .map_err(|e| anyhow!("sign SubmitEquivocationEvidence: {e}"))?;
    let mut signed = unsigned;
    signed.signature = signature;
    encode_tx(&signed).map_err(|e| anyhow!("encode SubmitEquivocationEvidence: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqc_consensus::VoteStep;
    use pqc_types::slashing::decode_equivocation_evidence;

    fn vote(msg_type: u8, height: u64, round: u32, block: u8, validator: u8) -> SignedVote {
        SignedVote {
            msg_type,
            height,
            round,
            block_hash: [block; 32],
            validator_address: [validator; 32],
            signature: vec![block; 8],
        }
    }

    #[test]
    fn two_votes_for_different_blocks_are_evidence_and_nothing_else_is() {
        let a = vote(MSG_TYPE_PREVOTE, 7, 2, 1, 9);
        let e = evidence_from_votes(&a, &vote(MSG_TYPE_PREVOTE, 7, 2, 0, 9)).expect("evidence");
        assert_eq!((e.height, e.vote_a.round, e.vote_a.step), (7, 2, 0x01));
        assert_eq!(
            e.vote_b.block_hash, [0u8; 32],
            "a block and nil are two votes"
        );
        assert_eq!(
            evidence_file_name(&e),
            format!("7-2-prevote-{}.cbor", "09".repeat(32))
        );
        let p = evidence_from_votes(
            &vote(MSG_TYPE_PRECOMMIT, 7, 2, 1, 9),
            &vote(MSG_TYPE_PRECOMMIT, 7, 2, 3, 9),
        )
        .expect("evidence");
        assert_eq!(p.vote_a.step, 0x02);
        assert!(evidence_file_name(&p).contains("-precommit-"));

        assert!(evidence_from_votes(&a, &a).is_err(), "the same vote twice");
        assert!(evidence_from_votes(&a, &vote(MSG_TYPE_PREVOTE, 7, 2, 2, 8)).is_err());
        assert!(evidence_from_votes(&a, &vote(MSG_TYPE_PREVOTE, 8, 2, 2, 9)).is_err());
        assert!(evidence_from_votes(&a, &vote(MSG_TYPE_PREVOTE, 7, 3, 2, 9)).is_err());
        assert!(evidence_from_votes(&a, &vote(MSG_TYPE_PRECOMMIT, 7, 2, 2, 9)).is_err());
        assert!(evidence_from_votes(&vote(0x06, 7, 2, 1, 9), &vote(0x06, 7, 2, 2, 9)).is_err());
    }

    #[test]
    fn evidence_is_written_once_and_reads_back() {
        let dir = std::env::temp_dir().join(format!(
            "pqcd-evidence-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let e = evidence_from_votes(
            &vote(MSG_TYPE_PRECOMMIT, 11, 0, 1, 4),
            &vote(MSG_TYPE_PRECOMMIT, 11, 0, 2, 4),
        )
        .expect("evidence");
        let (path, new) = save_evidence(&dir, &e).expect("save");
        assert!(new);
        assert_eq!(
            decode_equivocation_evidence(&std::fs::read(&path).expect("read")).expect("decode"),
            e
        );
        let (again, new) = save_evidence(&dir, &e).expect("save again");
        assert_eq!(again, path);
        assert!(!new);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two votes signed as a validator signs them make evidence the state
    /// transition accepts with the real verifier: the validator is jailed
    /// for good. This is the check that the vote on the wire and the vote
    /// of the slashing rule are the same bytes.
    #[test]
    fn evidence_from_signed_votes_slashes_the_validator() {
        use pqc_types::validator::{ValidatorRecord, ValidatorStatus};
        let seed = [0x5Au8; 32];
        let validator = [0xB7u8; 32];
        let fork_digest = pqc_types::ForkDigest::compute(1, &[0x33u8; 32]);
        let signed = |block: u8| {
            crate::p2p::build_signed_vote(
                &fork_digest,
                AlgId::MlDsa65,
                &seed,
                validator,
                40,
                1,
                VoteStep::Prevote,
                [block; 32],
            )
            .expect("sign")
        };
        let evidence = evidence_from_votes(&signed(1), &signed(2)).expect("evidence");

        let mut store = pqc_state::store::StateStore::new();
        store.set_fork_digest(fork_digest);
        store.insert_validator(ValidatorRecord {
            operator: Address(validator),
            node_id: "v".into(),
            consensus_alg_id: AlgId::MlDsa65,
            consensus_pk: pqc_crypto::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed)
                .expect("pk"),
            self_bond: 1_000_000,
            status: ValidatorStatus::Active,
            registered_height: 0,
            tombstoned: false,
        });
        pqc_state::apply::slashing::apply_submit_equivocation_evidence(
            &mut store,
            &Address([1u8; 32]),
            &encode_equivocation_evidence(&evidence),
            41,
            &pqc_crypto::PqVerifier,
        )
        .expect("the chain accepts the evidence");
        let record = store.get_validator(&Address(validator)).expect("record");
        assert!(record.tombstoned);
        assert_eq!(record.status, ValidatorStatus::Jailed);
        assert_eq!(record.self_bond, 950_000);
    }
}
