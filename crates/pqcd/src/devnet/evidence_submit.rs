// SPDX-License-Identifier: BUSL-1.1
//! A validator node puts the evidence it sees on the chain by itself
//! (ADR-100 §1).
//!
//! The node writes the proof that a validator signed twice to its data
//! directory (`equivocation-evidence/`, see `dispatch.rs`). Every
//! [`SCAN_EVERY`] this task goes through that directory and, for each proof
//! whose validator is not tombstoned yet and that is still inside the
//! validity window, admits a `SubmitEquivocationEvidence` signed with the
//! operator account of the validator this node signs for into its own
//! mempool, which gossips it. The same proof is sent again at most every
//! [`RESEND_AFTER`], until the validator is tombstoned or the proof is too
//! old. A node whose keystore holds no validator key keeps the files and
//! sends nothing, as before.
//!
//! Every honest validator does the same: the first transaction in a block
//! slashes, the others fail as `ALREADY_TOMBSTONED` and cost their sender
//! a fee. Nothing waits for this task; it only logs.

use super::*;
use crate::equivocation::{evidence_files, EVIDENCE_GAS_LIMIT};
use pqc_types::slashing::{encode_equivocation_evidence, EquivocationEvidence};

/// How often the evidence directory is read.
const SCAN_EVERY: Duration = Duration::from_secs(30);

/// How long before the same proof is sent again.
const RESEND_AFTER: Duration = Duration::from_secs(600);

/// Keep the evidence this node sees going onto the chain.
pub(super) async fn auto_submit_evidence(
    state: SharedLiveNodeState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (data_dir, manual) = {
        let guard = state.lock().await;
        (
            guard.config.data_dir.clone(),
            // `ManualEvidence`: tests that submit the evidence themselves.
            // Any other attack mode is a misbehaving node of a test, not
            // an honest reporter: colluders that turned each other in
            // would change the validator set under the scenario.
            guard.config.devnet.attack_mode.is_some(),
        )
    };
    if manual {
        return Ok(());
    }
    // Proof file -> when it was last sent.
    let mut sent: HashMap<PathBuf, tokio::time::Instant> = HashMap::new();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(SCAN_EVERY) => {}
            _ = shutdown_rx.changed() => return Ok(()),
        }
        let files = evidence_files(&data_dir);
        sent.retain(|path, _| files.iter().any(|(p, _)| p == path));
        // One proof per accused validator per pass: one is enough to
        // tombstone it, and the operator account signs one transaction per
        // nonce (several in one pass would replace each other in the pool).
        let mut tried: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        for (path, evidence) in files {
            if sent
                .get(&path)
                .is_some_and(|at| at.elapsed() < RESEND_AFTER)
            {
                continue;
            }
            if !tried.insert(evidence.validator_address) {
                continue;
            }
            match submit_once(&state, &evidence).await {
                Ok(Outcome::Sent(tx_hash)) => {
                    tracing::warn!(
                        target: "pqcd::equivocation",
                        validator = %hex::encode(evidence.validator_address),
                        height = evidence.height,
                        tx_hash = %hex::encode(tx_hash),
                        "EVIDENCE_SUBMITTED: this validator put the proof of a double signature on the chain"
                    );
                    sent.insert(path, tokio::time::Instant::now());
                }
                Ok(Outcome::Settled(why)) => {
                    // Nothing left to do with this proof; once is enough to say so.
                    if sent
                        .insert(path.clone(), tokio::time::Instant::now())
                        .is_none()
                    {
                        tracing::info!(
                            target: "pqcd::equivocation",
                            validator = %hex::encode(evidence.validator_address),
                            height = evidence.height,
                            file = %path.display(),
                            "equivocation evidence not sent: {why}"
                        );
                    }
                }
                Ok(Outcome::Waiting) => {
                    // Another transaction of the operator account is in the
                    // pool: try again at the next pass, not in 10 minutes.
                    tried.remove(&evidence.validator_address);
                    break;
                }
                Ok(Outcome::NotAValidatorNode) => return Ok(()),
                Err(e) => {
                    tracing::warn!(
                        target: "pqcd::equivocation",
                        validator = %hex::encode(evidence.validator_address),
                        height = evidence.height,
                        error = %format!("{e:#}"),
                        "equivocation evidence not sent; retrying in 10 minutes"
                    );
                    sent.insert(path, tokio::time::Instant::now());
                }
            }
        }
    }
}

enum Outcome {
    Sent([u8; 32]),
    /// The validator is tombstoned already, or the proof is too old.
    Settled(&'static str),
    /// A transaction of the operator account waits in the pool under the
    /// current nonce (TASK-257): signing another now would replace it.
    Waiting,
    /// The keystore holds no validator key: this node only keeps the files.
    NotAValidatorNode,
}

async fn submit_once(
    state: &SharedLiveNodeState,
    evidence: &EquivocationEvidence,
) -> Result<Outcome> {
    let guard = state.lock().await;
    let next = guard.state.block_height().saturating_add(1);
    let accused = pqc_types::Address(evidence.validator_address);
    if guard
        .state
        .get_validator(&accused)
        .is_some_and(|r| r.tombstoned)
    {
        return Ok(Outcome::Settled("the validator is tombstoned already"));
    }
    let accountability = pqc_types::bonded_accountability(guard.state.rules_version());
    if next.saturating_sub(evidence.height) > pqc_state::evidence_validity_window(accountability) {
        return Ok(Outcome::Settled(
            "the proof is older than the validity window",
        ));
    }
    let Some(operator) = own_validator(&guard) else {
        return Ok(Outcome::NotAValidatorNode);
    };
    let signer = super::release_declare::signer_for(&guard, &operator)?;
    if guard
        .mempool
        .pending_for_slot(&signer.operator.0, signer.nonce)
        .is_some()
    {
        return Ok(Outcome::Waiting);
    }
    let mut tx = pqc_types::transaction::Transaction {
        tx_version: 1,
        chain_id: guard.state.chain_id().to_vec(),
        msg_type: pqc_types::transaction::MsgType::SubmitEquivocationEvidence,
        sender: signer.operator.clone(),
        nonce: signer.nonce,
        fee: 0,
        fee_tip: 0,
        gas_limit: EVIDENCE_GAS_LIMIT,
        payload: encode_equivocation_evidence(evidence),
        sig_alg_id: signer.alg_id,
        sig_key_version: signer.key_version,
        signature: Vec::new(),
    };
    let unsigned_len = pqc_tx::codec::encode_tx(&tx)
        .map_err(|e| anyhow!("encode SubmitEquivocationEvidence: {e}"))?
        .len();
    // ML-DSA-65 3 309 bytes, ML-DSA-44 2 420.
    let signature_len = if signer.alg_id == pqc_crypto::AlgId::MlDsa44 {
        2_420
    } else {
        3_309
    };
    // The base fee of now, as the block builder prices it.
    let mut fee_params = guard.fee_params.clone();
    fee_params.base_fee_dynamic = guard.state.base_fee_dynamic();
    let required =
        pqc_tx::validate::required_fee_breakdown(&tx, unsigned_len + signature_len, &fee_params, 0)
            .total();
    tx.fee = required.saturating_add(required / 4);
    let raw =
        crate::release_identity::sign_declare_tx(tx, &guard.state.fork_digest(), &signer.seed)?;
    let tx_hash = pqc_crypto::shake256_32(&raw);
    drop(guard);
    super::release_declare::admit_and_gossip(state, raw).await?;
    Ok(Outcome::Sent(tx_hash))
}

/// The validator whose consensus key this node's keystore holds, whatever
/// its status: its operator account pays for the evidence.
fn own_validator(guard: &LiveNodeState) -> Option<pqc_types::Address> {
    let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
    let found = keystore.iter_entries().find_map(|(address, entry)| {
        let operator = pqc_types::Address(address);
        guard
            .state
            .get_validator(&operator)
            .filter(|r| r.consensus_pk == entry.public_key)
            .map(|_| operator)
    });
    found
}
