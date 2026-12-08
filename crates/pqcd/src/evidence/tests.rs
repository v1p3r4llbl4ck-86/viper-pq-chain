// SPDX-License-Identifier: BUSL-1.1
//! Start-up levelling of the validator-set history index against a chain
//! store: which histories it can catch up on, and which leave a gap.

use std::{
    fs,
    path::{Path, PathBuf},
};

use pqc_consensus::{AssemblyConfig, LocalProposer, LocalProposerConfig, RocksDbChainStore};
use pqc_crypto::AlgId;
use pqc_mempool::Mempool;
use pqc_state::StateStore;
use pqc_tx::validate::FeeParams;
use pqc_types::{
    account::Address,
    block::BlockHash,
    validator::{ValidatorRecord, ValidatorStatus},
};

use super::{index::ValidatorSetIndex, sync_index_at_startup, ReplayParams};

const ANCHOR: [u8; 32] = [0x11; 32];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-evidence-sync-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(path.join("rocksdb")).expect("temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A chain of empty blocks on a genesis with three validators.
struct Chain {
    genesis: StateStore,
    live: StateStore,
    pool: Mempool,
    proposer: LocalProposer,
    disk: RocksDbChainStore,
}

impl Chain {
    fn new(dir: &TempDir) -> Self {
        let mut genesis = StateStore::new();
        for tag in [0xA1u8, 0xA2, 0xA3] {
            genesis.insert_validator(ValidatorRecord {
                operator: Address([tag; 32]),
                node_id: format!("validator-{tag}"),
                consensus_alg_id: AlgId::MlDsa65,
                consensus_pk: vec![tag; 48],
                self_bond: 0,
                status: ValidatorStatus::Active,
                registered_height: 0,
                tombstoned: false,
            });
        }
        Self {
            live: genesis.clone(),
            genesis,
            pool: Mempool::new(),
            proposer: LocalProposer::new(
                [0xA1; 32],
                LocalProposerConfig {
                    assembly: AssemblyConfig::default(),
                    initial_prev_hash: BlockHash(ANCHOR),
                },
            ),
            disk: RocksDbChainStore::open(dir.path().join("rocksdb"), BlockHash(ANCHOR))
                .expect("chain store"),
        }
    }

    fn append_blocks(&mut self, count: u64) {
        for _ in 0..count {
            let timestamp = 1_710_000_000 + self.live.block_height();
            let result = self
                .proposer
                .run_once(&mut self.live, &mut self.pool, timestamp)
                .expect("block");
            self.disk.append_block(&result, None).expect("append");
        }
    }

    fn checkpoint(&mut self) {
        self.disk
            .write_trusted_checkpoint(&self.live)
            .expect("checkpoint");
    }

    /// What a node does with its index when it starts on this chain store.
    fn start(&self, dir: &TempDir) -> ValidatorSetIndex {
        let anchor = BlockHash(ANCHOR);
        let fee_params = FeeParams::default();
        let recovery = self
            .disk
            .recover_tip_with_checkpoint(
                &self.genesis,
                fee_params.clone(),
                Default::default(),
                Vec::new(),
            )
            .expect("recovery");
        let mut index = ValidatorSetIndex::open(dir.path()).expect("index");
        sync_index_at_startup(
            &mut index,
            &self.disk,
            &recovery,
            &ReplayParams {
                genesis_state: &self.genesis,
                anchor_prev_hash: &anchor,
                fee_params: &fee_params,
                validator_pool: &[],
            },
        );
        index
    }
}

#[test]
fn a_new_node_starts_with_a_complete_empty_index() {
    let dir = TempDir::new("fresh");
    let chain = Chain::new(&dir);
    let index = chain.start(&dir);
    assert_eq!(index.covers(0), Ok(()));
    assert!(index.is_primed());
}

#[test]
fn chain_data_without_a_checkpoint_is_indexed_from_genesis_at_start() {
    let dir = TempDir::new("no-checkpoint");
    let mut chain = Chain::new(&dir);
    chain.append_blocks(4);
    let index = chain.start(&dir);
    assert_eq!(index.covers(4), Ok(()));
    assert_eq!(index.last_height(), 4);
    assert!(index.handoff_heights().is_empty());
}

#[test]
fn chain_data_behind_a_checkpoint_and_no_index_is_a_gap() {
    let dir = TempDir::new("checkpoint-no-index");
    let mut chain = Chain::new(&dir);
    chain.append_blocks(2);
    chain.checkpoint();
    chain.append_blocks(2);
    let index = chain.start(&dir);
    assert!(!index.is_contiguous());
    let reason = index.covers(4).expect_err("gap");
    assert!(reason.contains("predates the index"), "{reason}");
    assert!(reason.contains("pqcd evidence reindex"), "{reason}");

    // The gap is on disk: the next start does not forget it.
    drop(index);
    let again = chain.start(&dir);
    assert!(!again.is_contiguous());
}

#[test]
fn blocks_committed_behind_the_index_are_caught_up_from_the_checkpoint() {
    let dir = TempDir::new("catch-up");
    let mut chain = Chain::new(&dir);
    chain.append_blocks(3);
    let index = chain.start(&dir);
    assert_eq!(index.covers(3), Ok(()));
    drop(index);

    // A checkpoint at the index's height, then blocks the index never saw
    // (a crash before the index write, or a binary without the index).
    chain.checkpoint();
    chain.append_blocks(2);
    let index = chain.start(&dir);
    assert_eq!(index.covers(5), Ok(()));
    assert_eq!(index.last_height(), 5);
}

#[test]
fn a_checkpoint_above_the_index_is_a_gap() {
    let dir = TempDir::new("checkpoint-above");
    let mut chain = Chain::new(&dir);
    chain.append_blocks(2);
    let index = chain.start(&dir);
    assert_eq!(index.covers(2), Ok(()));
    drop(index);

    chain.append_blocks(1);
    chain.checkpoint();
    chain.append_blocks(1);
    let index = chain.start(&dir);
    assert!(!index.is_contiguous());
    assert!(index.covers(4).is_err());
}

#[test]
fn an_index_of_another_chain_is_started_over() {
    let dir = TempDir::new("other-chain");
    let mut chain = Chain::new(&dir);
    chain.append_blocks(3);
    let index = chain.start(&dir);
    assert_eq!(index.covers(3), Ok(()));
    drop(index);

    // The index says its last block had another hash.
    let meta_path = dir.path().join(super::index::INDEX_DIR).join("meta.json");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&fs::read(&meta_path).expect("meta")).expect("json");
    meta["last_block_hash"] = serde_json::json!(hex::encode([0xEE; 32]));
    fs::write(&meta_path, serde_json::to_vec(&meta).expect("json")).expect("write");

    // No checkpoint: started over and filled again from genesis.
    let index = chain.start(&dir);
    assert_eq!(index.covers(3), Ok(()));

    // An index ahead of the chain store is not this chain's either.
    drop(index);
    meta["last_height"] = serde_json::json!(9);
    fs::write(&meta_path, serde_json::to_vec(&meta).expect("json")).expect("write");
    let index = chain.start(&dir);
    assert_eq!(index.covers(3), Ok(()));
    assert_eq!(index.last_height(), 3);
}

#[test]
fn a_chain_store_that_lost_its_last_blocks_takes_the_index_back_with_it() {
    // The same chain twice: five blocks with their index, and a store that
    // only kept the first three (block production here is deterministic).
    let full_dir = TempDir::new("lost-blocks-full");
    let mut full = Chain::new(&full_dir);
    full.append_blocks(5);
    let index = full.start(&full_dir);
    assert_eq!(index.covers(5), Ok(()));
    drop(index);

    let short_dir = TempDir::new("lost-blocks-short");
    let mut short = Chain::new(&short_dir);
    short.append_blocks(3);
    assert_eq!(
        short.disk.tip_hash(),
        full.disk
            .read_stored_block_at_height(3)
            .expect("read")
            .map(|b| b.metadata.block_hash)
            .as_ref(),
        "both chains must be the same up to block 3"
    );
    let from = full_dir.path().join(super::index::INDEX_DIR);
    let to = short_dir.path().join(super::index::INDEX_DIR);
    fs::create_dir_all(&to).expect("index dir");
    for entry in fs::read_dir(&from).expect("list") {
        let entry = entry.expect("entry");
        fs::copy(entry.path(), to.join(entry.file_name())).expect("copy");
    }

    let index = short.start(&short_dir);
    assert_eq!(index.covers(3), Ok(()));
    assert_eq!(index.last_height(), 3);
    // And it goes on.
    drop(index);
    short.append_blocks(1);
    let index = short.start(&short_dir);
    assert_eq!(index.covers(4), Ok(()));
}
