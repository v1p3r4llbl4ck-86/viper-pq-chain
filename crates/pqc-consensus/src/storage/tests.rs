// SPDX-License-Identifier: BUSL-1.1
//! Unit tests for `DiskChainStore`.
//!
//! Extracted from `storage.rs` 2026-05-10. `use super::*;` brings
//! every private item from storage.rs into scope.

use std::{
    env, fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use ciborium::value::Value;
use pqc_crypto::{sign::StubVerifier, AlgId};
use pqc_mempool::{admission::try_admit, Mempool};
use pqc_state::StateStore;
use pqc_tx::{
    codec::{decode_tx, encode_tx},
    validate::FeeParams,
};
use pqc_types::{
    account::{Account, Address},
    block::BlockHash,
    keyset::{allowed_tx, KeyEntry, KeySet, KeyStatus},
    transaction::{MsgType, Transaction},
};

use crate::{
    engine::compute_block_hash, AssemblyConfig, ChainError, ChainStore, LocalProposer,
    LocalProposerConfig,
};

use super::{
    block_file_name, hash_index_file_name, read_cbor, record_into_stored_block,
    stored_block_into_record, write_cbor, DiskChainStore, HashIndexRecord, RecoverySource,
    StorageError, StoredBlockRecord, TipRecord, TrustedCheckpointMetadata,
    TrustedCheckpointMetadataRecord, TrustedCheckpointRecord, BLOCKS_DIR, CHECKPOINTS_DIR,
    CHECKPOINT_FILE, HASHES_DIR, STAGING_DIR, TIP_FILE,
};

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "pqc-disk-store-{label}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cbor_map(pairs: Vec<(u64, CborVal)>) -> Vec<u8> {
    let entries: Vec<(Value, Value)> = pairs
        .into_iter()
        .map(|(key, value)| {
            let key = Value::Integer(key.into());
            let value = match value {
                CborVal::Int(int) => Value::Integer(int.into()),
                CborVal::Bytes(bytes) => Value::Bytes(bytes),
            };
            (key, value)
        })
        .collect();

    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(entries), &mut out).unwrap();
    out
}

enum CborVal {
    Int(u64),
    Bytes(Vec<u8>),
}

fn signer_account(address: Address, balance: u128, nonce: u64, alg_id: AlgId) -> Account {
    Account {
        address,
        balance,
        nonce,
        keys: KeySet(vec![KeyEntry {
            alg_id,
            pk_bytes: vec![0u8; 32].into(),
            key_version: 1,
            valid_from_height: 0,
            status: KeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }]),
        policy_version: 0,
        policy_hash: None,
        verifier_template_id: pqc_types::account::VERIFIER_TEMPLATE_ID_EOA,
        auth_data: Vec::new(),
    }
}

fn transfer_payload(recipient: &Address, amount: u64) -> Vec<u8> {
    cbor_map(vec![
        (1, CborVal::Bytes(recipient.0.to_vec())),
        (2, CborVal::Int(amount)),
    ])
}

fn transfer_tx(
    sender: Address,
    recipient: Address,
    nonce: u64,
    fee: u64,
    fee_tip: u64,
    signature_fill: u8,
) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: Vec::new(),
        msg_type: MsgType::TokenTransfer,
        sender,
        nonce,
        fee,
        fee_tip,
        gas_limit: 100_000,
        payload: transfer_payload(&recipient, 100),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![signature_fill; 3_309],
    }
}

fn admit(pool: &mut Mempool, store: &StateStore, tx: &Transaction) {
    let raw = encode_tx(tx).expect("encode must succeed");
    let verifier = StubVerifier;
    try_admit(pool, raw, store, &verifier, &FeeParams::default()).expect("admission must succeed");
}

fn proposer() -> LocalProposer {
    LocalProposer::new(
        [0x99; 32],
        LocalProposerConfig {
            assembly: AssemblyConfig::default(),
            initial_prev_hash: BlockHash([0x11; 32]),
        },
    )
}

fn checkpoint_path(root: &Path) -> PathBuf {
    root.join(CHECKPOINTS_DIR).join(CHECKPOINT_FILE)
}

fn build_persisted_chain(root: &Path) -> (StateStore, StateStore, ChainStore, DiskChainStore) {
    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);

    let mut genesis_state = StateStore::new();
    genesis_state.insert_account(signer_account(sender.clone(), 10_000, 0, AlgId::MlDsa65));

    let mut live_state = genesis_state.clone();
    let mut pool = Mempool::new();
    let mut proposer = proposer();
    let mut memory_chain = ChainStore::new(BlockHash([0x11; 32]));
    let mut disk =
        DiskChainStore::open(root, BlockHash([0x11; 32])).expect("disk store open must succeed");

    let first = transfer_tx(sender.clone(), recipient.clone(), 0, 100, 0, 0x01);
    admit(&mut pool, &live_state, &first);
    let result_1 = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_000)
        .expect("first run_once must succeed");
    memory_chain
        .append_block(&result_1)
        .expect("memory append must succeed");
    disk.append_block(&result_1)
        .expect("disk append must succeed");

    let second = transfer_tx(sender, recipient, 1, 100, 0, 0x02);
    admit(&mut pool, &live_state, &second);
    let result_2 = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_001)
        .expect("second run_once must succeed");
    memory_chain
        .append_block(&result_2)
        .expect("memory append must succeed");
    disk.append_block(&result_2)
        .expect("disk append must succeed");

    (genesis_state, live_state, memory_chain, disk)
}

fn build_persisted_chain_with_checkpoint(
    root: &Path,
) -> (
    StateStore,
    StateStore,
    ChainStore,
    DiskChainStore,
    TrustedCheckpointMetadata,
) {
    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);

    let mut genesis_state = StateStore::new();
    genesis_state.insert_account(signer_account(sender.clone(), 10_000, 0, AlgId::MlDsa65));

    let mut live_state = genesis_state.clone();
    let mut pool = Mempool::new();
    let mut proposer = proposer();
    let mut memory_chain = ChainStore::new(BlockHash([0x11; 32]));
    let mut disk =
        DiskChainStore::open(root, BlockHash([0x11; 32])).expect("disk store open must succeed");

    let first = transfer_tx(sender.clone(), recipient.clone(), 0, 100, 0, 0x01);
    admit(&mut pool, &live_state, &first);
    let result_1 = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_000)
        .expect("first run_once must succeed");
    memory_chain
        .append_block(&result_1)
        .expect("memory append must succeed");
    disk.append_block(&result_1)
        .expect("disk append must succeed");
    let checkpoint = disk
        .write_trusted_checkpoint(&live_state)
        .expect("checkpoint write must succeed");

    let second = transfer_tx(sender, recipient, 1, 100, 0, 0x02);
    admit(&mut pool, &live_state, &second);
    let result_2 = proposer
        .run_once(&mut live_state, &mut pool, 1_710_000_001)
        .expect("second run_once must succeed");
    memory_chain
        .append_block(&result_2)
        .expect("memory append must succeed");
    disk.append_block(&result_2)
        .expect("disk append must succeed");

    (genesis_state, live_state, memory_chain, disk, checkpoint)
}

#[test]
fn restart_rebuilds_chain_and_recovery_matches_in_memory() {
    let dir = TestDir::new("restart");
    let (genesis_state, live_state, memory_chain, disk) = build_persisted_chain(dir.path());
    drop(disk);

    let reopened =
        DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).expect("reopen must succeed");

    assert_eq!(
        reopened.chain().metadata_in_order(),
        memory_chain.metadata_in_order()
    );
    assert_eq!(reopened.tip_hash(), memory_chain.tip_hash());

    let recovered = reopened
        .recover_tip(
            &genesis_state,
            FeeParams::default(),
            Default::default(),
            vec![],
        )
        .expect("recovery must succeed");
    assert_eq!(recovered.height, live_state.block_height());
    assert_eq!(recovered.tip_hash, reopened.tip_hash().unwrap().clone());

    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);
    assert_eq!(
        recovered.state.get_account(&sender).unwrap().balance,
        live_state.get_account(&sender).unwrap().balance
    );
    assert_eq!(
        recovered.state.get_account(&recipient).unwrap().balance,
        live_state.get_account(&recipient).unwrap().balance
    );
}

#[test]
fn recover_tip_with_valid_checkpoint_replays_tail_and_matches_full_replay() {
    let dir = TestDir::new("checkpoint-valid");
    let (genesis_state, live_state, memory_chain, disk, checkpoint) =
        build_persisted_chain_with_checkpoint(dir.path());
    drop(disk);

    let reopened =
        DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).expect("reopen must succeed");
    let full = reopened
        .recover_tip(
            &genesis_state,
            FeeParams::default(),
            Default::default(),
            vec![],
        )
        .expect("full replay must succeed");
    let checkpointed = reopened
        .recover_tip_with_checkpoint(
            &genesis_state,
            FeeParams::default(),
            Default::default(),
            vec![],
        )
        .expect("checkpoint recovery must succeed");

    assert_eq!(checkpointed.source, RecoverySource::TrustedCheckpoint);
    assert_eq!(checkpointed.checkpoint, Some(checkpoint.clone()));
    assert_eq!(checkpointed.replay.height, full.height);
    assert_eq!(checkpointed.replay.tip_hash, full.tip_hash);
    assert_eq!(checkpointed.replay.state_root, full.state_root);
    // A valid checkpoint at height 1 causes DiskChainStore::open to load only
    // the tail (blocks > checkpoint_height) into memory. The in-memory chain
    // therefore holds only block 2 (the post-checkpoint tail).
    let tail_metadata: Vec<_> = memory_chain
        .metadata_in_order()
        .into_iter()
        .filter(|m| m.height > checkpoint.height)
        .collect();
    assert_eq!(reopened.chain().metadata_in_order(), tail_metadata);

    let sender = Address([0xA1; 32]);
    let recipient = Address([0x11; 32]);
    assert_eq!(
        checkpointed
            .replay
            .state
            .get_account(&sender)
            .unwrap()
            .balance,
        live_state.get_account(&sender).unwrap().balance
    );
    assert_eq!(
        checkpointed
            .replay
            .state
            .get_account(&recipient)
            .unwrap()
            .balance,
        live_state.get_account(&recipient).unwrap().balance
    );
}

#[test]
fn recover_tip_with_checkpoint_falls_back_on_metadata_mismatch() {
    let dir = TestDir::new("checkpoint-meta");
    let (genesis_state, live_state, _, disk, _) = build_persisted_chain_with_checkpoint(dir.path());
    drop(disk);

    let checkpoint_file = checkpoint_path(dir.path());
    let mut record: TrustedCheckpointRecord = read_cbor(&checkpoint_file).unwrap();
    record.metadata.tip_hash = [0xAA; 32];
    write_cbor(&checkpoint_file, &record).unwrap();

    let reopened =
        DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).expect("reopen must succeed");
    let checkpointed = reopened
        .recover_tip_with_checkpoint(
            &genesis_state,
            FeeParams::default(),
            Default::default(),
            vec![],
        )
        .expect("recovery must succeed");

    assert_eq!(checkpointed.source, RecoverySource::FullReplay);
    assert!(checkpointed.checkpoint.is_none());
    assert_eq!(checkpointed.replay.height, live_state.block_height());
    assert_eq!(
        checkpointed.replay.tip_hash,
        reopened.tip_hash().unwrap().clone()
    );
}

#[test]
fn recover_tip_with_checkpoint_falls_back_on_state_root_mismatch() {
    let dir = TestDir::new("checkpoint-state-root");
    let (genesis_state, live_state, _, disk, _) = build_persisted_chain_with_checkpoint(dir.path());
    drop(disk);

    let checkpoint_file = checkpoint_path(dir.path());
    let mut record: TrustedCheckpointRecord = read_cbor(&checkpoint_file).unwrap();
    record.state.accounts[0].balance += 1;
    write_cbor(&checkpoint_file, &record).unwrap();

    let reopened =
        DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).expect("reopen must succeed");
    let checkpointed = reopened
        .recover_tip_with_checkpoint(
            &genesis_state,
            FeeParams::default(),
            Default::default(),
            vec![],
        )
        .expect("recovery must succeed");

    assert_eq!(checkpointed.source, RecoverySource::FullReplay);
    assert!(checkpointed.checkpoint.is_none());
    assert_eq!(checkpointed.replay.height, live_state.block_height());
    assert_eq!(
        checkpointed.replay.tip_hash,
        reopened.tip_hash().unwrap().clone()
    );
}

#[test]
fn recover_tip_with_checkpoint_falls_back_on_non_canonical_height() {
    let dir = TestDir::new("checkpoint-height");
    let (genesis_state, live_state, _, disk, _) = build_persisted_chain_with_checkpoint(dir.path());
    drop(disk);

    let checkpoint_file = checkpoint_path(dir.path());
    let mut record: TrustedCheckpointRecord = read_cbor(&checkpoint_file).unwrap();
    record.metadata = TrustedCheckpointMetadataRecord {
        height: 99,
        tip_hash: record.metadata.tip_hash,
        state_root: record.metadata.state_root,
    };
    record.state.block_height = 99;
    write_cbor(&checkpoint_file, &record).unwrap();

    let reopened =
        DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).expect("reopen must succeed");
    let checkpointed = reopened
        .recover_tip_with_checkpoint(
            &genesis_state,
            FeeParams::default(),
            Default::default(),
            vec![],
        )
        .expect("recovery must succeed");

    assert_eq!(checkpointed.source, RecoverySource::FullReplay);
    assert!(checkpointed.checkpoint.is_none());
    assert_eq!(checkpointed.replay.height, live_state.block_height());
    assert_eq!(
        checkpointed.replay.tip_hash,
        reopened.tip_hash().unwrap().clone()
    );
}

#[test]
fn open_rejects_staging_residue() {
    let dir = TestDir::new("staging");
    fs::create_dir_all(dir.path().join(STAGING_DIR)).unwrap();
    fs::write(dir.path().join(STAGING_DIR).join("partial.tmp"), b"partial").unwrap();

    let err = DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).unwrap_err();
    assert!(matches!(err, StorageError::IncompleteWriteDetected));
}

#[test]
fn open_rejects_wrong_parent_persisted() {
    let dir = TestDir::new("wrong-parent");
    let (_, _, _, disk) = build_persisted_chain(dir.path());
    drop(disk);

    let block_path = dir.path().join(BLOCKS_DIR).join(block_file_name(2));
    let record: StoredBlockRecord = read_cbor(&block_path).unwrap();
    let mut stored = record_into_stored_block(record, 2).unwrap();
    let old_hash = stored.metadata.block_hash.clone();

    stored.block.header.prev_hash = BlockHash([0xFF; 32]);
    stored.metadata.prev_hash = BlockHash([0xFF; 32]);
    stored.metadata.block_hash = compute_block_hash(&stored.block);
    let new_hash = stored.metadata.block_hash.clone();

    write_cbor(&block_path, &stored_block_into_record(&stored).unwrap()).unwrap();
    fs::remove_file(
        dir.path()
            .join(HASHES_DIR)
            .join(hash_index_file_name(&old_hash)),
    )
    .unwrap();
    write_cbor(
        &dir.path()
            .join(HASHES_DIR)
            .join(hash_index_file_name(&new_hash)),
        &HashIndexRecord { height: 2 },
    )
    .unwrap();
    write_cbor(
        &dir.path().join(TIP_FILE),
        &TipRecord {
            height: 2,
            block_hash: new_hash.0,
        },
    )
    .unwrap();

    let err = DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).unwrap_err();
    assert!(matches!(
        err,
        StorageError::Chain(ChainError::ParentHashMismatch { .. })
    ));
}

#[test]
fn open_rejects_persisted_body_hash_mismatch() {
    let dir = TestDir::new("body-hash");
    let (_, _, _, disk) = build_persisted_chain(dir.path());
    drop(disk);

    let block_path = dir.path().join(BLOCKS_DIR).join(block_file_name(1));
    let mut record: StoredBlockRecord = read_cbor(&block_path).unwrap();
    let mut tx = decode_tx(&record.tx_bodies[0]).unwrap();
    tx.nonce = 99;
    record.tx_bodies[0] = encode_tx(&tx).unwrap();
    write_cbor(&block_path, &record).unwrap();

    let err = DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).unwrap_err();
    assert!(matches!(
        err,
        StorageError::TxBodyHashMismatch {
            height: 1,
            tx_index: 0,
            ..
        }
    ));
}

#[test]
fn open_rejects_hash_index_mismatch() {
    let dir = TestDir::new("hash-index");
    let (_, _, chain, disk) = build_persisted_chain(dir.path());
    let tip_hash = chain.get_metadata_by_height(1).unwrap().block_hash.clone();
    drop(disk);

    let hash_path = dir
        .path()
        .join(HASHES_DIR)
        .join(hash_index_file_name(&tip_hash));
    write_cbor(&hash_path, &HashIndexRecord { height: 99 }).unwrap();

    let err = DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).unwrap_err();
    assert!(matches!(
        err,
        StorageError::HashIndexMismatch {
            expected_height: 1,
            got_height: 99,
            ..
        }
    ));
}

#[test]
fn open_rejects_extra_block_file_beyond_tip() {
    let dir = TestDir::new("extra-block");
    let (_, _, _, disk) = build_persisted_chain(dir.path());
    drop(disk);

    let source = dir.path().join(BLOCKS_DIR).join(block_file_name(1));
    let extra = dir.path().join(BLOCKS_DIR).join(block_file_name(3));
    fs::copy(source, extra).unwrap();

    let err = DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).unwrap_err();
    assert!(matches!(err, StorageError::UnexpectedBlockFile { .. }));
}

#[test]
fn checkpoint_does_not_mask_corrupted_tail_blocks() {
    let dir = TestDir::new("checkpoint-tail");
    let (_, _, _, disk, _) = build_persisted_chain_with_checkpoint(dir.path());
    drop(disk);

    let block_path = dir.path().join(BLOCKS_DIR).join(block_file_name(2));
    let mut record: StoredBlockRecord = read_cbor(&block_path).unwrap();
    let mut tx = decode_tx(&record.tx_bodies[0]).unwrap();
    tx.nonce = 99;
    record.tx_bodies[0] = encode_tx(&tx).unwrap();
    write_cbor(&block_path, &record).unwrap();

    let err = DiskChainStore::open(dir.path(), BlockHash([0x11; 32])).unwrap_err();
    assert!(matches!(
        err,
        StorageError::TxBodyHashMismatch {
            height: 2,
            tx_index: 0,
            ..
        }
    ));
}

// ── ADR-030 / TASK-101: STATE_FORMAT_VERSION fail-fast boot check ─────────

use super::{check_state_format_version, StateSnapshotRecord, STATE_FORMAT_VERSION};

/// Helper: write a minimal `TrustedCheckpointRecord` with the given `version`
/// to `<dir>/checkpoints/trusted-checkpoint.cbor`.
fn write_versioned_checkpoint(dir: &Path, version: u16) {
    let checkpoints_dir = dir.join(CHECKPOINTS_DIR);
    fs::create_dir_all(&checkpoints_dir).unwrap();

    let record = TrustedCheckpointRecord {
        version,
        metadata: TrustedCheckpointMetadataRecord {
            height: 0,
            tip_hash: [0u8; 32],
            state_root: [0u8; 32],
        },
        state: StateSnapshotRecord {
            block_height: 0,
            accounts: vec![],
            attestations: vec![],
            governance_receipts: vec![],
            alg_registry: vec![],
            validators: vec![],
            fee_market_base_fee: 0,
            fee_market_block_gas_limit: 0,
            fee_market_burn_rate_bps: 0,
            pending_proposals: vec![],
            pending_upgrades: vec![],
            classical_keys: Vec::new(),
            hybrid_consensus_since: None,
            consensus_key_histories: Vec::new(),
            tombstoned_keys: Vec::new(),
            release_publishers: None,
            release_declarations: Vec::new(),
            protected_mode: None,
            staking: Vec::new(),
        },
    };
    write_cbor(&checkpoints_dir.join(CHECKPOINT_FILE), &record).unwrap();
}

#[test]
fn state_format_version_current_is_ok() {
    assert!(
        check_state_format_version(STATE_FORMAT_VERSION).is_ok(),
        "current STATE_FORMAT_VERSION must pass the check"
    );
}

#[test]
fn state_format_version_upgrade_required_on_older_disk() {
    // Simulate a disk checkpoint written by an older binary (version 0).
    let err = check_state_format_version(0).unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::StateFormatUpgradeRequired {
                disk_version: 0,
                binary_version: v
            } if v == STATE_FORMAT_VERSION
        ),
        "expected StateFormatUpgradeRequired, got: {err}"
    );
}

#[test]
fn state_format_version_binary_too_old_on_newer_disk() {
    // Simulate a disk checkpoint written by a newer binary (version = current + 1).
    let newer = STATE_FORMAT_VERSION + 1;
    let err = check_state_format_version(newer).unwrap_err();
    assert!(
        matches!(
            err,
            StorageError::BinaryTooOld {
                disk_version: v,
                binary_version: bv
            } if v == newer && bv == STATE_FORMAT_VERSION
        ),
        "expected BinaryTooOld, got: {err}"
    );
}

#[test]
fn disk_store_open_rejects_old_checkpoint_version() {
    // Build a minimal store directory, write a checkpoint with version = 0.
    let dir = TestDir::new("sfv-old");
    let anchor = BlockHash([0xAAu8; 32]);

    // Write the minimal directory structure so DiskChainStore::open can proceed
    // far enough to read the checkpoint.  We only need the required directories.
    for sub in &[BLOCKS_DIR, HASHES_DIR, STAGING_DIR, CHECKPOINTS_DIR] {
        fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    // Write the tip file (empty chain) and the old-version checkpoint.
    write_cbor(
        &dir.path().join(TIP_FILE),
        &TipRecord {
            height: 0,
            block_hash: [0u8; 32],
        },
    )
    .unwrap();
    write_versioned_checkpoint(dir.path(), 0);

    let err = DiskChainStore::open(dir.path(), anchor).unwrap_err();
    assert!(
        matches!(err, StorageError::StateFormatUpgradeRequired { .. }),
        "open must fail with StateFormatUpgradeRequired for an old checkpoint; got: {err}"
    );
}

#[test]
fn disk_store_open_rejects_newer_checkpoint_version() {
    let dir = TestDir::new("sfv-new");
    let anchor = BlockHash([0xBBu8; 32]);

    for sub in &[BLOCKS_DIR, HASHES_DIR, STAGING_DIR, CHECKPOINTS_DIR] {
        fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    write_cbor(
        &dir.path().join(TIP_FILE),
        &TipRecord {
            height: 0,
            block_hash: [0u8; 32],
        },
    )
    .unwrap();
    write_versioned_checkpoint(dir.path(), STATE_FORMAT_VERSION + 1);

    let err = DiskChainStore::open(dir.path(), anchor).unwrap_err();
    assert!(
        matches!(err, StorageError::BinaryTooOld { .. }),
        "open must fail with BinaryTooOld for a newer checkpoint; got: {err}"
    );
}

/// A checkpoint carries what rules version 7 adds to the state (ADR-090):
/// consensus key histories and tombstoned keys. Below version 7 both are
/// empty and the checkpoint bytes do not name them, as 0.16 wrote them.
#[test]
fn a_checkpoint_carries_key_histories_and_tombstoned_keys() {
    use crate::storage::{record_into_state, state_into_record};
    use pqc_types::validator::{ValidatorRecord, ValidatorStatus};
    let fork_digest = pqc_types::ForkDigest([7, 7, 7, 7]);
    let mut state = StateStore::new();
    state.set_fork_digest(fork_digest);

    let before = state_into_record(&state);
    let mut bytes = Vec::new();
    ciborium::into_writer(&before, &mut bytes).unwrap();
    let named = |field: &str| bytes.windows(field.len()).any(|w| w == field.as_bytes());
    assert!(!named("consensus_key_histories") && !named("tombstoned_keys"));
    assert!(
        named("hybrid_consensus_since"),
        "the probe finds a field it should"
    );

    let operator = pqc_types::Address([3; 32]);
    state.insert_validator(ValidatorRecord {
        operator: operator.clone(),
        node_id: "v3".into(),
        consensus_alg_id: AlgId::MlDsa65,
        consensus_pk: vec![3; 1_952],
        self_bond: 1,
        status: ValidatorStatus::Active,
        registered_height: 0,
        tombstoned: false,
    });
    let history = pqc_types::ConsensusKeyHistory {
        operator: operator.0,
        current_since: 501,
        retired: vec![pqc_types::RetiredConsensusKey {
            alg_id: AlgId::MlDsa65,
            pk: vec![9; 1_952],
            valid_from: 10,
            valid_until: 500,
        }],
    };
    state.insert_consensus_key_history(history.clone());
    state.insert_tombstoned_key_digest(pqc_state::store::tombstoned_key_digest(&[8; 1_952]));
    let root = state.state_root();

    let record = state_into_record(&state);
    assert_eq!(record.consensus_key_histories.len(), 1);
    assert_eq!(record.tombstoned_keys.len(), 1);
    let restored = record_into_state(record, &[], fork_digest).expect("checkpoint");
    assert_eq!(restored.state_root(), root);
    assert_eq!(restored.consensus_key_history(&operator), Some(&history));
    assert!(restored.key_tombstoned(&[8; 1_952]));
}

/// A checkpoint carries what rules version 10 adds to the state (ADR-098):
/// the release publishers, even when there are none, the release
/// declarations, and a pending `ReleasePublisherUpdate`. Below version 10
/// the checkpoint bytes do not name them.
#[test]
fn a_checkpoint_carries_release_publishers_and_declarations() {
    use crate::storage::{record_into_state, state_into_record};
    use pqc_types::governance::{PendingProposal, ProposalEffect, ProposalStatus};
    let fork_digest = pqc_types::ForkDigest([7, 7, 7, 7]);
    let mut state = StateStore::new();
    state.set_fork_digest(fork_digest);
    state.set_rules_version(pqc_types::RULES_VERSION_V9);

    let before = state_into_record(&state);
    let mut bytes = Vec::new();
    ciborium::into_writer(&before, &mut bytes).unwrap();
    let named = |field: &str| bytes.windows(field.len()).any(|w| w == field.as_bytes());
    assert!(!named("release_publishers") && !named("release_declarations"));
    assert!(!named("effect_release_publisher"));

    // The first block of version 10 on a network without publishers: an
    // empty list, which is state and survives a checkpoint as such.
    state.set_rules_version(pqc_types::RULES_VERSION_V10);
    let empty = record_into_state(state_into_record(&state), &[], fork_digest).unwrap();
    assert_eq!(empty.release_publishers(), Some(&Default::default()));
    assert_eq!(empty.state_root(), state.state_root());

    state.restore_release_publishers(Some([[0x9B; 32]].into_iter().collect()));
    let declaration = pqc_types::ReleaseDeclaration {
        validator: [3; 32],
        attestation_id: pqc_types::AttestationId([4; 32]),
        binary_imprint: [5; 48],
        declared_at_height: 77,
    };
    state.insert_release_declaration(declaration.clone());
    state.insert_pending_proposal(PendingProposal {
        proposal_id: pqc_types::transaction::TxHash([6; 32]),
        proposal_type: pqc_types::GovernanceProposalType::ReleasePublisherUpdate,
        proposer: pqc_types::Address([3; 32]),
        voting_deadline: 100,
        execute_after: 200,
        effect: ProposalEffect::ReleasePublisherUpdate {
            add: false,
            address: pqc_types::Address([0x9B; 32]),
        },
        votes: std::collections::HashMap::new(),
        status: ProposalStatus::Voting,
        rationale_hash: [1; 32],
    });
    let root = state.state_root();

    let restored = record_into_state(state_into_record(&state), &[], fork_digest).unwrap();
    assert_eq!(restored.state_root(), root);
    assert!(restored.is_release_publisher(&[0x9B; 32]));
    assert_eq!(
        restored.get_release_declaration(&pqc_types::Address([3; 32])),
        Some(&declaration)
    );
    assert!(matches!(
        restored.pending_proposals_in_order()[0].effect,
        ProposalEffect::ReleasePublisherUpdate { add: false, .. }
    ));
}

/// A checkpoint carries what ADR-088 added to the state: the composite
/// algorithm in the registry, the classical keys with the ones they
/// replaced, the first height of hybrid consensus. The state it restores
/// has the same root. A checkpoint from before has none of it and still
/// restores.
#[test]
fn a_checkpoint_carries_classical_keys_and_the_first_hybrid_height() {
    use crate::storage::{record_into_state, state_into_record};
    use pqc_crypto::registry::phase1_registry;
    use pqc_types::validator::{ValidatorRecord, ValidatorStatus};
    let fork_digest = pqc_types::ForkDigest([7, 7, 7, 7]);
    let mut state = StateStore::new();
    state.set_fork_digest(fork_digest);

    // Before rules version 5: the record has neither, and restores.
    let before = state_into_record(&state);
    assert!(before.classical_keys.is_empty());
    assert_eq!(before.hybrid_consensus_since, None);
    assert_eq!(before.alg_registry.len(), phase1_registry().len());
    let restored = record_into_state(before, &[], fork_digest).expect("old checkpoint");
    assert_eq!(restored.state_root(), state.state_root());

    // Rules version 5, two validators, one of which replaced its key;
    // then version 6.
    state.set_rules_version(pqc_types::RULES_VERSION_V5);
    for tag in [1u8, 2] {
        let operator = pqc_types::Address([tag; 32]);
        state.insert_validator(ValidatorRecord {
            operator: operator.clone(),
            node_id: format!("v{tag}"),
            consensus_alg_id: AlgId::MlDsa65,
            consensus_pk: vec![tag; 1_952],
            self_bond: 1,
            status: ValidatorStatus::Active,
            registered_height: 0,
            tombstoned: false,
        });
        let mut pk = vec![tag; 97];
        pk[0] = 0x04;
        state.insert_classical_key(pqc_types::ValidatorClassicalKey {
            operator: operator.0,
            composite_alg_id: AlgId::MlDsa65EcdsaP384,
            classical_pk: pk.clone(),
            registered_at_height: u64::from(tag),
            retired: if tag == 2 {
                vec![(vec![0x04; 97], 1)]
            } else {
                Vec::new()
            },
        });
    }
    state.set_rules_version(pqc_types::RULES_VERSION_V6);
    let root = state.state_root();

    let record = state_into_record(&state);
    assert_eq!(record.alg_registry.len(), phase1_registry().len() + 1);
    assert_eq!(record.classical_keys.len(), 2);
    assert_eq!(record.hybrid_consensus_since, Some(1));
    let restored = record_into_state(record, &[], fork_digest).expect("checkpoint with keys");
    assert_eq!(restored.state_root(), root);
    assert_eq!(restored.hybrid_consensus_since(), Some(1));
    assert!(restored.alg_entry(AlgId::MlDsa65EcdsaP384).is_some());
    let key = restored
        .get_classical_key(&pqc_types::Address([2; 32]))
        .expect("classical key");
    assert_eq!(key.retired, vec![(vec![0x04; 97], 1)]);
    assert!(restored.validator_ready_for_hybrid(&pqc_types::Address([1; 32])));

    // A registry with an entry that is neither of the baseline nor the
    // composite is still refused.
    let mut unknown = state_into_record(&state);
    unknown.alg_registry[0].alg_id = 0x7777;
    assert!(matches!(
        record_into_state(unknown, &[], fork_digest),
        Err(StorageError::CheckpointRegistryMismatch(_))
    ));
}

/// A checkpoint carries protected mode (ADR-100) once a slash under rules
/// version 12 set it, and does not name it before.
#[test]
fn a_checkpoint_carries_protected_mode() {
    use crate::storage::{record_into_state, state_into_record};
    let fork_digest = pqc_types::ForkDigest([7, 7, 7, 7]);
    let mut state = StateStore::new();
    state.set_fork_digest(fork_digest);
    let named = |state: &StateStore| {
        let mut bytes = Vec::new();
        ciborium::into_writer(&state_into_record(state), &mut bytes).unwrap();
        bytes.windows(14).any(|w| w == b"protected_mode")
    };
    assert!(!named(&state));

    state.enter_protected_mode(500, [9; 32]);
    let root = state.state_root();
    assert!(named(&state));
    let restored =
        record_into_state(state_into_record(&state), &[], fork_digest).expect("checkpoint");
    assert_eq!(restored.state_root(), root);
    assert_eq!(restored.protected_mode(), state.protected_mode());
    assert!(restored.protected_at(500 + pqc_types::PROTECTED_MODE_BLOCKS));
}

/// A checkpoint carries the staking records (ADR-109), and does not name
/// them while there are none.
#[test]
fn a_checkpoint_carries_staking_records() {
    use crate::storage::{record_into_state, state_into_record};
    use pqc_types::staking::{PendingUndelegation, ValidatorStaking};
    let fork_digest = pqc_types::ForkDigest([7, 7, 7, 7]);
    let mut state = StateStore::new();
    state.set_fork_digest(fork_digest);
    let named = |state: &StateStore| {
        let mut bytes = Vec::new();
        ciborium::into_writer(&state_into_record(state), &mut bytes).unwrap();
        bytes.windows(7).any(|w| w == b"staking")
    };
    assert!(!named(&state));

    let mut st = ValidatorStaking {
        commission_bps: Some(1_200),
        commission_changed_at: Some(40),
        entered_on_stake: true,
        last_proposed_height: Some(77),
        ..Default::default()
    };
    st.delegations.insert([3; 32], 5_000_000_000);
    st.push_unbonding(PendingUndelegation {
        delegator: [4; 32],
        amount: u128::MAX / 3,
        start_height: 50,
        release_height: 201_652,
    });
    state.set_validator_staking(&pqc_types::account::Address([2; 32]), st.clone());
    let root = state.state_root();
    assert!(named(&state));
    let restored =
        record_into_state(state_into_record(&state), &[], fork_digest).expect("checkpoint");
    assert_eq!(restored.state_root(), root);
    assert_eq!(
        restored.validator_staking(&pqc_types::account::Address([2; 32])),
        Some(&st)
    );
}
