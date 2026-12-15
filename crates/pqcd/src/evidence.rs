// SPDX-License-Identifier: BUSL-1.1
//! Offline evidence (`viper-evidence-v1`), node side.
//!
//! - [`index`] — the persisted validator-set history index;
//! - [`sync_index_at_startup`] — brings the index level with the chain store
//!   when a node starts, or records that it cannot;
//! - [`reindex_from_config_path`] — `pqcd evidence reindex`: rebuilds the
//!   index by replaying the stored blocks from genesis, node stopped;
//! - [`build_evidence`] — assembles the evidence file of one attestation
//!   from the state, the chain store and the index.
//!
//! The file format and its verification live in the `viper-evidence` crate,
//! which knows nothing of the node; whatever this module builds must pass
//! `viper_evidence::verify`.

pub mod index;
#[cfg(test)]
mod tests;

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use pqc_consensus::{
    recovery::replay_blocks_from_state, storage::CheckpointRecoveryResult, RocksDbChainStore,
    StoredBlock,
};
use pqc_state::{verify_state_range_witness, StateCategory, StateStore};
use pqc_tx::{codec::encode_tx, compute_tx_hash, validate::FeeParams};
use pqc_types::{account::Address, attestation::AttestationId, block::BlockHash};
use viper_evidence::{
    AccountEntry, AccountProof, AttestationEntry, AttestationProof, Evidence, EvidenceBlock,
    GenesisValidator, Handoff, Inclusion, NetworkAnchor, RulesUpgrade, StateAtTip, EVIDENCE_FORMAT,
    EVIDENCE_FORMAT_V2,
};

use crate::node::{
    build_genesis_state, decode_hex_array, decode_hex_bytes, load_node_config,
    open_disk_store_from_config, NodeConfig,
};
use index::{validator_set_proof, witness_to_evidence, Recorded, ValidatorSetIndex};

/// In a bulk replay the coverage metadata is written every this many blocks.
const BULK_PERSIST_INTERVAL: u64 = 1_000;

/// What a replay of stored blocks needs besides the blocks: the same values
/// the node recovers its state with at start-up.
pub struct ReplayParams<'a> {
    pub genesis_state: &'a StateStore,
    pub anchor_prev_hash: &'a BlockHash,
    pub fee_params: &'a FeeParams,
    pub validator_pool: &'a [Address],
}

/// The static validator pool the node passes to block replay (used only
/// while the state holds no validator).
pub fn validator_pool_from_config(config: &NodeConfig) -> Vec<Address> {
    config
        .devnet
        .validators
        .iter()
        .filter_map(|v| {
            decode_hex_array::<32>(&v.address_hex, "devnet.validators[].address_hex")
                .ok()
                .map(Address)
        })
        .collect()
}

/// Replay the stored blocks after `state` up to `tip`, one at a time, and
/// index every block above the index's last height. Each block's replayed
/// `state_root` is checked against its header by the replay itself.
///
/// `state` must be the state right after the block whose hash is
/// `prev_hash`, at a height not above the index's last height.
fn replay_into_index(
    index: &mut ValidatorSetIndex,
    disk: &RocksDbChainStore,
    mut state: StateStore,
    mut prev_hash: BlockHash,
    tip: u64,
    params: &ReplayParams<'_>,
    mut progress: impl FnMut(u64),
) -> Result<()> {
    let base = state.block_height();
    if base > index.last_height() {
        bail!(
            "blocks {}..={base} cannot be replayed: the earliest state at hand is at height {base}",
            index.last_height().saturating_add(1)
        );
    }
    if base == index.last_height() {
        index.prime(&state);
    }
    for height in base.saturating_add(1)..=tip {
        let stored: StoredBlock = disk
            .read_stored_block_at_height(height)
            .with_context(|| format!("reading block {height}"))?
            .ok_or_else(|| {
                anyhow!("block {height} is not in the chain store (pruned, or never downloaded)")
            })?;
        let replay = replay_blocks_from_state(
            &state,
            &prev_hash,
            std::slice::from_ref(&stored),
            params.fee_params.clone(),
            Default::default(),
            params.validator_pool.to_vec(),
        )
        .with_context(|| format!("replaying block {height}"))?;
        state = replay.state;
        prev_hash = stored.metadata.block_hash.clone();
        if height == index.last_height() {
            index.prime(&state);
        } else if height > index.last_height() {
            let outcome = index.record_block(
                height,
                &stored.metadata.block_hash.0,
                &stored.block.header.state_root.0,
                &state,
            );
            if outcome == Recorded::Incomplete {
                bail!(
                    "block {height} could not be indexed: {}",
                    index
                        .coverage()
                        .gap_reason
                        .unwrap_or_else(|| "no reason recorded".to_string())
                );
            }
            if height.is_multiple_of(BULK_PERSIST_INTERVAL) {
                index.persist_meta(true)?;
                progress(height);
            }
        }
    }
    index.persist_meta(true)
}

/// Bring the index level with the chain store of a starting node.
///
/// - Index at the tip: nothing to replay.
/// - Index behind the tip (crash between a block and its index entry, blocks
///   committed by a binary without the index, a brand-new index): the blocks
///   in between are replayed from the latest checkpoint at or below the
///   index's height (from genesis without a checkpoint) and indexed.
/// - No such base (existing chain data and no index, node bootstrapped from
///   a snapshot): the index is marked incomplete, with a warning. The node
///   runs; it serves no evidence until `pqcd evidence reindex`.
/// - Index ahead of the chain store (the store lost its last blocks in a
///   power loss): stepped back to the store's tip when the index remembers
///   that block, see [`ValidatorSetIndex::rewind_to`].
/// - Index that does not belong to this chain store (the hash at its last
///   height differs): started over, then as above.
///
/// Never fails the start-up: every problem ends in an incomplete index.
pub fn sync_index_at_startup(
    index: &mut ValidatorSetIndex,
    disk: &RocksDbChainStore,
    recovery: &CheckpointRecoveryResult,
    params: &ReplayParams<'_>,
) {
    let tip = disk.height();
    let recovered = &recovery.replay.state;

    let last = index.last_height();
    let tip_hash = disk.tip_hash().map_or([0u8; 32], |h| h.0);
    let start_over = if last > tip {
        // The chain store is behind the index: it lost its last blocks in a
        // power loss, or it is another store.
        match index.rewind_to(tip, &tip_hash) {
            Ok(true) => {
                tracing::warn!(
                    index_height = last,
                    chain_height = tip,
                    "evidence index: the chain store is behind the index, stepped back to it"
                );
                false
            }
            Ok(false) => true,
            Err(e) => {
                index.mark_incomplete(format!("the index could not be stepped back: {e:#}"));
                return;
            }
        }
    } else {
        last > 0
            && disk
                .read_stored_block_at_height(last)
                .ok()
                .flatten()
                .is_none_or(|b| hex::encode(b.metadata.block_hash.0) != index.last_block_hash())
    };
    if start_over {
        tracing::warn!(
            index_height = last,
            chain_height = tip,
            "evidence index: it does not belong to this chain store, starting it over"
        );
        if let Err(e) = index.reset() {
            index.mark_incomplete(format!("the index could not be started over: {e:#}"));
            return;
        }
    }

    if recovered.block_height() != tip {
        index.mark_incomplete(format!(
            "the recovered state is at height {}, the chain store at {tip}",
            recovered.block_height()
        ));
        return;
    }
    if index.last_height() == tip {
        index.prime(recovered);
        report_startup_coverage(index, tip);
        return;
    }
    if !index.is_contiguous() {
        report_startup_coverage(index, tip);
        return;
    }

    let behind = index.last_height();
    let base = match disk.latest_checkpoint_state(params.genesis_state) {
        Ok(Some((meta, state))) => (state, meta.tip_hash),
        Ok(None) => (
            params.genesis_state.clone(),
            params.anchor_prev_hash.clone(),
        ),
        Err(e) => {
            index.mark_incomplete(format!("the latest checkpoint could not be read: {e}"));
            return;
        }
    };
    let base_height = base.0.block_height();
    if base_height > behind {
        index.mark_incomplete(format!(
            "the chain store is at height {tip} and the index at height {behind}: this node's \
             chain data predates the index (or came from a snapshot), and the earliest state \
             at hand is the checkpoint at height {base_height}"
        ));
        return;
    }
    tracing::info!(
        from = behind.saturating_add(1),
        to = tip,
        base_height,
        "evidence index: catching up with the chain store"
    );
    if let Err(e) = replay_into_index(index, disk, base.0, base.1, tip, params, |_| {}) {
        index.mark_incomplete(format!("catching up to height {tip} failed: {e:#}"));
        return;
    }
    report_startup_coverage(index, tip);
}

fn report_startup_coverage(index: &ValidatorSetIndex, tip: u64) {
    match index.covers(tip) {
        Ok(()) => tracing::info!(
            height = tip,
            validator_set_changes = index.handoff_heights().len(),
            "evidence index: complete from genesis"
        ),
        Err(reason) => tracing::warn!(
            height = tip,
            reason = %reason,
            "evidence index: INCOMPLETE — GET /v1/evidence answers 503 on this node"
        ),
    }
}

/// Outcome of `pqcd evidence reindex`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReindexReport {
    /// Height the index now covers, from genesis.
    pub height: u64,
    /// Heights of the validator-set changes found.
    pub validator_set_changes: Vec<u64>,
}

/// Rebuild the validator-set history index of a stopped node by replaying
/// every stored block from genesis. Each replayed block must reach the
/// `state_root` of its stored header, or the rebuild stops there.
///
/// Fails when the chain store does not hold the blocks from height 1 (a node
/// bootstrapped from a snapshot, or pruned with `pqcd snapshot-prune`): such
/// a node gets a complete index only by syncing again from genesis. Fails
/// too while the node runs (the chain store is locked by it).
pub fn reindex_from_config_path(
    config_path: &Path,
    progress: impl FnMut(u64),
) -> Result<ReindexReport> {
    let config = load_node_config(config_path)?;
    let genesis_state = build_genesis_state(&config)?;
    let anchor_prev_hash = BlockHash(decode_hex_array::<32>(
        &config.anchor_prev_hash_hex,
        "anchor_prev_hash_hex",
    )?);
    let disk = open_disk_store_from_config(&config, anchor_prev_hash.clone())
        .context("opening the chain store (is the node still running?)")?;
    let tip = disk.height();
    if tip > 0
        && disk
            .read_stored_block_at_height(1)
            .context("reading block 1")?
            .is_none()
    {
        bail!(
            "the chain store at {} does not hold the blocks from height 1 (the node was \
             bootstrapped from a snapshot, or pruned): the index cannot be rebuilt from it. \
             Sync this node again from genesis, with an empty data directory and no snapshot \
             source, to get an index that reaches back to genesis.",
            config.data_dir.display()
        );
    }
    let validator_pool = validator_pool_from_config(&config);
    let params = ReplayParams {
        genesis_state: &genesis_state,
        anchor_prev_hash: &anchor_prev_hash,
        fee_params: &config.fee_params,
        validator_pool: &validator_pool,
    };
    let mut index = ValidatorSetIndex::open(&config.data_dir)?;
    index.reset()?;
    if let Err(e) = replay_into_index(
        &mut index,
        &disk,
        genesis_state.clone(),
        anchor_prev_hash.clone(),
        tip,
        &params,
        progress,
    ) {
        index.mark_incomplete(format!("reindex failed: {e:#}"));
        return Err(e.context("reindex failed; the index is left marked incomplete"));
    }
    index
        .covers(tip)
        .map_err(|reason| anyhow!("reindex ended with an incomplete index: {reason}"))?;
    Ok(ReindexReport {
        height: tip,
        validator_set_changes: index.handoff_heights(),
    })
}

/// Why no evidence file was built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    /// The state holds no attestation with that id (HTTP 404).
    NotFound,
    /// This node cannot build evidence now; the text says why and what to
    /// do (HTTP 503).
    Unavailable(String),
    /// State, chain store and index disagree: a bug or damaged data
    /// (HTTP 500). Nothing is returned rather than something wrong.
    Inconsistent(String),
}

impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "no such attestation"),
            Self::Unavailable(reason) => write!(f, "evidence unavailable: {reason}"),
            Self::Inconsistent(reason) => write!(f, "evidence could not be built: {reason}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

fn stored_block(
    disk: &RocksDbChainStore,
    height: u64,
    what: &str,
) -> std::result::Result<StoredBlock, EvidenceError> {
    match disk.read_stored_block_at_height(height) {
        Ok(Some(block)) => Ok(block),
        Ok(None) => Err(EvidenceError::Unavailable(format!(
            "block {height} ({what}) is not in this node's chain store (pruned)"
        ))),
        Err(e) => Err(EvidenceError::Inconsistent(format!(
            "block {height} ({what}) could not be read: {e}"
        ))),
    }
}

/// The network anchor of an evidence file: what the genesis file says.
fn network_anchor(
    config: &NodeConfig,
    state: &StateStore,
) -> std::result::Result<NetworkAnchor, EvidenceError> {
    if config.devnet.validators.is_empty() {
        return Err(EvidenceError::Unavailable(
            "this network has no genesis validator set to anchor evidence to".to_string(),
        ));
    }
    let chain_id = String::from_utf8(state.chain_id().to_vec()).map_err(|_| {
        EvidenceError::Unavailable("the chain id of this network is not text".to_string())
    })?;
    if chain_id.is_empty() {
        return Err(EvidenceError::Unavailable(
            "this network has an empty chain id; evidence names its network".to_string(),
        ));
    }
    let genesis_validators = config
        .devnet
        .validators
        .iter()
        .map(|v| {
            let address =
                decode_hex_array::<32>(&v.address_hex, "devnet.validators[].address_hex")?;
            let pk = decode_hex_bytes(&v.public_key_hex, "devnet.validators[].public_key_hex")?;
            let mut entry = GenesisValidator::new(&address, v.sig_alg_id, &pk);
            entry.node_id = Some(v.node_id.clone());
            Ok(entry)
        })
        .collect::<Result<Vec<_>>>()
        .map_err(|e| EvidenceError::Inconsistent(format!("genesis validators: {e:#}")))?;
    let rules_schedule = config
        .upgrade_schedule()
        .map_err(|e| EvidenceError::Inconsistent(format!("upgrade schedule: {e:#}")))?
        .upgrades()
        .iter()
        .map(|u| RulesUpgrade {
            rules_version: u.rules_version,
            activation_height: u.activation_height,
        })
        .collect();
    Ok(NetworkAnchor {
        chain_id,
        fork_version: pqc_types::VIPER_FORK_VERSION_V1,
        genesis_validators,
        rules_schedule,
    })
}

/// Build the evidence file of `attestation_id` as of the current tip.
///
/// The caller holds the node's state lock for the whole call, so `state`,
/// `disk` and `index` are one consistent view: every witness is taken from
/// the same state and checked here against the `state_root` of the tip
/// block before anything is returned.
pub fn build_evidence(
    config: &NodeConfig,
    state: &StateStore,
    disk: &RocksDbChainStore,
    index: &ValidatorSetIndex,
    attestation_id: &[u8; 32],
) -> std::result::Result<Evidence, EvidenceError> {
    let id = AttestationId(*attestation_id);
    let attestation = state.get_attestation(&id).ok_or(EvidenceError::NotFound)?;
    let network = network_anchor(config, state)?;

    let tip = state.block_height();
    if disk.height() != tip {
        return Err(EvidenceError::Inconsistent(format!(
            "the state is at height {tip}, the chain store at {}",
            disk.height()
        )));
    }
    index.covers(tip).map_err(EvidenceError::Unavailable)?;

    // Block T, the tip, and the three witnesses against its state root.
    let tip_block = stored_block(disk, tip, "the tip")?;
    let tip_root = tip_block.block.header.state_root.0;
    let mismatch = |what: &str, e: &dyn std::fmt::Display| {
        EvidenceError::Inconsistent(format!(
            "the {what} witness does not match the state root of block {tip}: {e}"
        ))
    };
    let validators = validator_set_proof(state, &tip_root)
        .map_err(|e| mismatch("validator", &format!("{e:#}")))?;

    let account = state.get_account(&attestation.attester).ok_or_else(|| {
        EvidenceError::Inconsistent("the attester has no account in the state".to_string())
    })?;
    let account_witness = state
        .state_leaf_witness(StateCategory::Account, &attestation.attester.0)
        .ok_or_else(|| {
            EvidenceError::Inconsistent("the attester account has no state leaf".to_string())
        })?;
    verify_state_range_witness(&account_witness, &tip_root).map_err(|e| mismatch("account", &e))?;
    let attestation_witness = state
        .state_leaf_witness(StateCategory::Attestation, attestation_id)
        .ok_or_else(|| {
            EvidenceError::Inconsistent("the attestation has no state leaf".to_string())
        })?;
    verify_state_range_witness(&attestation_witness, &tip_root)
        .map_err(|e| mismatch("attestation", &e))?;

    // Block H, where the attestation was created, and its transaction.
    let inclusion_height = attestation.anchor_height;
    let inclusion_block =
        stored_block(disk, inclusion_height, "where the attestation was created")?;
    let tx_index = inclusion_block
        .block
        .tx_hashes
        .iter()
        .position(|hash| &hash.0 == attestation_id)
        .ok_or_else(|| {
            EvidenceError::Inconsistent(format!(
                "block {inclusion_height} does not list the transaction of the attestation"
            ))
        })?;
    let tx = inclusion_block
        .included_transactions
        .get(tx_index)
        .ok_or_else(|| {
            EvidenceError::Inconsistent(format!(
                "block {inclusion_height} is stored without transaction {tx_index}"
            ))
        })?;
    let tx_bytes = encode_tx(tx)
        .map_err(|e| EvidenceError::Inconsistent(format!("encoding the transaction: {e}")))?;
    if &compute_tx_hash(&tx_bytes) != attestation_id {
        return Err(EvidenceError::Inconsistent(
            "the stored transaction does not hash to the attestation id".to_string(),
        ));
    }

    // Every validator-set change up to the tip, with its block.
    let stored_handoffs = index
        .handoffs()
        .map_err(|e| EvidenceError::Inconsistent(format!("reading the index: {e:#}")))?;
    let mut handoffs = Vec::with_capacity(stored_handoffs.len());
    for stored in stored_handoffs {
        let block = stored_block(disk, stored.height, "a validator-set change")?;
        if hex::encode(block.block.header.state_root.0) != stored.state_root {
            return Err(EvidenceError::Inconsistent(format!(
                "the index entry of block {} was taken from another state root",
                stored.height
            )));
        }
        handoffs.push(Handoff {
            block: EvidenceBlock::from(&block.block),
            validators: stored.validators,
        });
    }

    Ok(Evidence {
        // A record with versions or links is a `viper-evidence-v2`.
        format: if attestation.relations.is_empty() {
            EVIDENCE_FORMAT
        } else {
            EVIDENCE_FORMAT_V2
        }
        .to_string(),
        attestation_id: attestation_id.into(),
        network,
        handoffs,
        inclusion: Inclusion {
            block: EvidenceBlock::from(&inclusion_block.block),
            tx_index: tx_index as u64,
            tx_bytes: tx_bytes.into(),
        },
        state: StateAtTip {
            block: EvidenceBlock::from(&tip_block.block),
            account: AccountProof {
                record: AccountEntry::from(account),
                witness: witness_to_evidence(&account_witness),
            },
            attestation: AttestationProof {
                record: AttestationEntry::from(attestation),
                witness: witness_to_evidence(&attestation_witness),
            },
            validators,
        },
        batch_proof: None,
        object_proof: None,
        anchors: None,
    })
}
