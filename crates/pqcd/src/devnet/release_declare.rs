// SPDX-License-Identifier: BUSL-1.1
//! A validator node declares its release by itself (ADR-098 §6).
//!
//! From rules version 10, when the validator this node signs for has no
//! valid declaration of the running binary, the node downloads the proof of
//! its own version, checks that the proof is about this binary, and admits
//! a `ValidatorDeclareRelease` signed with the key of its keystore into its
//! own mempool, which gossips it like any transaction. It does not go
//! through the HTTP API: a validator's API usually refuses transactions
//! (`api.public_tx_submission = false` in `configs/roles/validator.json`).
//!
//! Beside the node and only logging: nothing waits for it, each attempt is
//! bounded to three minutes and repeated every ten minutes for as long as the
//! node runs, so a failed attempt (proof not published yet, network down)
//! and a declaration that stops counting (revoked or expired attestation)
//! are retried without a restart. It is skipped in debug builds and with
//! `VIPER_RELEASE_CHECK=off`, like the release check of ADR-097.
//! `pqcd release declare` is the same step by hand.

use super::*;
use crate::release_identity::{
    declaration_from_proof, declare_tx, download_proof, local_binary_imprint_async, proof_url,
    sign_declare_tx, DECLARE_GAS_LIMIT,
};
use pqc_types::validator::ValidatorStatus;

/// Wait for rules version 10, then keep this validator declared.
pub(super) async fn auto_declare_release(
    state: SharedLiveNodeState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    if cfg!(debug_assertions)
        || std::env::var("VIPER_RELEASE_CHECK").is_ok_and(|v| v == "off" || v == "0")
    {
        return Ok(());
    }
    // A starting node is often behind: let it catch up before it reads its
    // own declaration and nonce in the state. Then look for version 10, and
    // from there check the declaration on every round.
    let mut wait = Duration::from_secs(60);
    // What the last round logged: a round that ends the same way as the one
    // before stays silent, so a node logs a change and not a heartbeat.
    let mut last: Option<Round> = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = shutdown_rx.changed() => return Ok(()),
        }
        wait = RETRY_EVERY;
        let in_force = {
            let guard = state.lock().await;
            let next = guard.disk.height().saturating_add(1);
            guard
                .config
                .upgrade_schedule()
                .is_ok_and(|s| pqc_types::release_declarations(s.rules_version_at(next)))
        };
        if !in_force {
            continue;
        }
        let attempt = tokio::time::timeout(Duration::from_secs(180), declare_once(&state));
        let outcome = tokio::select! {
            outcome = attempt => outcome,
            _ = shutdown_rx.changed() => return Ok(()),
        };
        let round = Round::of(&outcome);
        if last.as_ref() != Some(&round) {
            log_outcome(&outcome);
        }
        last = Some(round);
    }
}

/// How often a running validator checks its declaration once rules
/// version 10 is in force.
const RETRY_EVERY: Duration = Duration::from_secs(600);

/// The kind of ending of one round, to log only changes.
#[derive(PartialEq, Eq)]
enum Round {
    Already([u8; 32]),
    Sent,
    Failed(String),
    TimedOut,
}

impl Round {
    fn of(outcome: &std::result::Result<Result<Declared>, tokio::time::error::Elapsed>) -> Self {
        match outcome {
            Ok(Ok(Declared::Already(id))) => Round::Already(id.0),
            Ok(Ok(Declared::Sent(_))) => Round::Sent,
            Ok(Err(e)) => Round::Failed(format!("{e:#}")),
            Err(_) => Round::TimedOut,
        }
    }
}

fn log_outcome(outcome: &std::result::Result<Result<Declared>, tokio::time::error::Elapsed>) {
    match outcome {
        Ok(Ok(Declared::Already(attestation_id))) => tracing::info!(
            target: "pqcd::release",
            attestation = %attestation_id.to_hex(),
            "release declaration: this validator has declared this binary"
        ),
        Ok(Ok(Declared::Sent(tx_hash))) => tracing::info!(
            target: "pqcd::release",
            tx_hash = %hex::encode(tx_hash),
            "release declaration: DECLARE_OK, this validator declared this binary"
        ),
        Ok(Err(e)) => tracing::warn!(
            target: "pqcd::release",
            reason = %format!("{e:#}"),
            "release declaration: not declared, retrying every 10 minutes; from rules version \
             11 this validator does not sign until it is (or run pqcd release declare <node.json>)"
        ),
        Err(_) => tracing::warn!(
            target: "pqcd::release",
            "release declaration: not done within 180 s, retrying every 10 minutes \
             (or run `pqcd release declare <node.json>`)"
        ),
    }
}

enum Declared {
    Already(pqc_types::attestation::AttestationId),
    Sent([u8; 32]),
}

/// What the node needs from its state to sign a transaction of its
/// operator account (a declaration, or equivocation evidence).
pub(super) struct Signer {
    pub(super) operator: pqc_types::Address,
    pub(super) alg_id: pqc_crypto::AlgId,
    pub(super) key_version: u32,
    pub(super) seed: [u8; 32],
    pub(super) nonce: u64,
}

async fn declare_once(state: &SharedLiveNodeState) -> Result<Declared> {
    let local = local_binary_imprint_async()
        .await
        .context("the imprint of this binary is not known")?;

    // The validator this node signs for, and whether it declared already.
    let operator = {
        let guard = state.lock().await;
        let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
        let next = guard.state.block_height().saturating_add(1);
        let mut found = None;
        for (address, entry) in keystore.iter_entries() {
            let operator = pqc_types::Address(address);
            let Some(record) = guard.state.get_validator(&operator) else {
                continue;
            };
            let can_declare = !record.tombstoned
                && matches!(
                    record.status,
                    ValidatorStatus::Candidate | ValidatorStatus::Active | ValidatorStatus::Jailed
                )
                && record.consensus_pk == entry.public_key;
            if can_declare {
                found = Some(operator);
                break;
            }
        }
        let operator = found.context("this node's keystore holds no key of a validator")?;
        if let Some(declaration) = guard.state.get_release_declaration(&operator) {
            if declaration.binary_imprint == local
                && pqc_state::declaration_valid_at(&guard.state, &operator, next)
            {
                return Ok(Declared::Already(declaration.attestation_id));
            }
        }
        operator
    };

    let tag = viper_evidence::release::release_tag(env!("CARGO_PKG_VERSION"));
    let proof = download_proof(&proof_url(&tag, pqc_types::RELEASE_BINARY_NAME)).await?;
    let declaration = declaration_from_proof(&proof)?;
    if declaration.binary_imprint != local {
        bail!(
            "the published proof of {tag} is about the binary {}, this one is {}: not a release \
             build of {tag}",
            hex::encode(declaration.binary_imprint),
            hex::encode(local)
        );
    }

    let (raw, tx_hash) = {
        let guard = state.lock().await;
        if guard.state.chain_id() != declaration.chain_id.as_bytes() {
            bail!(
                "the proof is of the network {}, this node is on {}",
                declaration.chain_id,
                String::from_utf8_lossy(guard.state.chain_id())
            );
        }
        let signer = signer_for(&guard, &operator)?;
        let mut tx = declare_tx(
            guard.state.chain_id(),
            signer.operator.clone(),
            signer.alg_id,
            signer.key_version,
            &declaration.payload(),
            signer.nonce,
            0,
            DECLARE_GAS_LIMIT,
        )?;
        let unsigned_len = pqc_tx::codec::encode_tx(&tx)
            .map_err(|e| anyhow!("encode ValidatorDeclareRelease: {e}"))?
            .len();
        // ML-DSA-65 3 309 bytes, ML-DSA-44 2 420.
        let signature_len = if signer.alg_id == pqc_crypto::AlgId::MlDsa44 {
            2_420
        } else {
            3_309
        };
        let signed_len = unsigned_len + signature_len;
        // The base fee of now, as the block builder prices it.
        let mut fee_params = guard.fee_params.clone();
        fee_params.base_fee_dynamic = guard.state.base_fee_dynamic();
        let required =
            pqc_tx::validate::required_fee_breakdown(&tx, signed_len, &fee_params, 0).total();
        // A margin over the price of now, as the wallet adds one.
        tx.fee = required.saturating_add(required / 4);
        let raw = sign_declare_tx(tx, &guard.state.fork_digest(), &signer.seed)?;
        let tx_hash = pqc_crypto::shake256_32(&raw);
        (raw, tx_hash)
    };
    admit_and_gossip(state, raw).await?;

    // Wait for the block that holds it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        {
            let guard = state.lock().await;
            if guard
                .state
                .get_release_declaration(&operator)
                .is_some_and(|d| d.binary_imprint == local)
            {
                return Ok(Declared::Sent(tx_hash));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "DECLARE_OK {} but not in a block after 120 s",
                hex::encode(tx_hash)
            );
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The operator account's key that the node keystore holds (the consensus
/// key is the operator's account key, `docs/validator-onboarding.md` §4).
pub(super) fn signer_for(guard: &LiveNodeState, operator: &pqc_types::Address) -> Result<Signer> {
    let account = guard
        .state
        .get_account(operator)
        .context("the operator account does not exist")?;
    let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
    let next = guard.state.block_height().saturating_add(1);
    account
        .keys
        .0
        .iter()
        .filter(|k| {
            k.status != pqc_types::KeyStatus::Revoked
                && k.valid_from_height <= next
                && matches!(
                    k.alg_id,
                    pqc_crypto::AlgId::MlDsa65 | pqc_crypto::AlgId::MlDsa44
                )
        })
        .find_map(|k| {
            let entry = keystore.get_for_pk(&operator.0, &k.pk_bytes[..])?;
            Some(Signer {
                operator: operator.clone(),
                alg_id: k.alg_id,
                key_version: k.key_version,
                seed: entry.commit_seed,
                nonce: account.nonce,
            })
        })
        .context(
            "the operator account holds no key of this node's keystore: declare with \
             `pqcd release declare` from where the operator's key is",
        )
}

/// Admit `raw` into this node's mempool and gossip it, as `POST /v1/txs`
/// does without the per-IP and per-sender limits.
pub(super) async fn admit_and_gossip(state: &SharedLiveNodeState, raw: Vec<u8>) -> Result<()> {
    let for_gossip = raw.clone();
    let (result, emit) = {
        let mut guard = state.lock().await;
        let verifier = guard.verifier.clone();
        let result = {
            let LiveNodeState {
                state,
                mempool,
                fee_params,
                ..
            } = &mut *guard;
            try_admit(mempool, raw, state, verifier.as_ref(), fee_params)
        };
        let emit = result.as_ref().ok().map(|_| {
            guard.txs_admitted += 1;
            (guard.p2p_handle.clone(), guard.config.chain_id_hex.clone())
        });
        (result, emit)
    };
    if let Some((handle, chain_id)) = emit {
        let envelope = crate::p2p::tx_envelope(&chain_id, for_gossip);
        crate::p2p::publish_if_enabled(handle.as_ref(), envelope).await;
    }
    result
        .map(|_| ())
        .map_err(|e| anyhow!("the node's mempool refused the transaction: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_like_the_one_before_is_not_logged_again() {
        let failed =
            |m: &str| -> std::result::Result<Result<Declared>, tokio::time::error::Elapsed> {
                Ok(Err(anyhow::anyhow!(m.to_string())))
            };
        let already = Ok(Ok(Declared::Already(
            pqc_types::attestation::AttestationId([7; 32]),
        )));
        assert!(Round::of(&failed("no proof")) == Round::of(&failed("no proof")));
        assert!(Round::of(&failed("no proof")) != Round::of(&failed("network down")));
        assert!(Round::of(&failed("no proof")) != Round::of(&already));
        assert!(Round::of(&already) == Round::of(&already));
        assert!(Round::of(&Ok(Ok(Declared::Sent([1; 32])))) == Round::Sent);
    }
}
