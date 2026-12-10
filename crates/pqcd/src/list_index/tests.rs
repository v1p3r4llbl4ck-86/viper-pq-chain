// SPDX-License-Identifier: BUSL-1.1
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use pqc_consensus::{BlockMetadata, StoredBlock};
use pqc_crypto::AlgId;
use pqc_types::{
    account::Address,
    block::{Block, BlockHash, BlockHeader},
    transaction::{MsgType, Transaction},
};

use super::*;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "pqcd-list-index-{tag}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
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

fn tx(sender: u8, nonce: u64, msg_type: MsgType) -> Transaction {
    Transaction {
        tx_version: 1,
        chain_id: b"list-index-test".to_vec(),
        msg_type,
        sender: Address([sender; 32]),
        nonce,
        fee: 1,
        fee_tip: 0,
        gas_limit: 1,
        payload: vec![],
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    }
}

fn block(height: u64, txs: Vec<Transaction>) -> StoredBlock {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&height.to_be_bytes());
    StoredBlock {
        block: Block {
            header: BlockHeader {
                height,
                ..Default::default()
            },
            tx_hashes: vec![],
            commit_signatures: vec![],
        },
        metadata: BlockMetadata {
            block_hash: BlockHash(hash),
            height,
            prev_hash: BlockHash([0; 32]),
            state_root: BlockHash([0; 32]),
            tx_root: BlockHash([0; 32]),
            timestamp: 0,
            bytes_used: 0,
            included_count: txs.len(),
            deferred_count: 0,
            skipped_count: 0,
            vc_budget_consumed: 0,
        },
        included_transactions: txs,
    }
}

/// Blocks 1..=30: block `h` holds `h % 3` transfers of sender `h % 2`, and
/// every fifth block one attestation of sender 7.
fn chain(index: &mut ListIndex, through: u64) {
    let mut nonce = 0;
    for height in index.last_height() + 1..=through {
        let mut txs = Vec::new();
        for _ in 0..height % 3 {
            nonce += 1;
            txs.push(tx(
                (height % 2) as u8,
                nonce + height * 1000,
                MsgType::TokenTransfer,
            ));
        }
        if height % 5 == 0 {
            txs.push(tx(7, height, MsgType::AttestationCreateLt));
        }
        assert!(index.record_block(&block(height, txs)));
        index.persist(false).unwrap();
    }
}

fn all(index: &ListIndex, kind: ListKind, limit: usize) -> Vec<ListRecord> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = index
            .page(kind, cursor, None, limit, 1_000, |_| true)
            .unwrap();
        assert!(page.records.len() <= limit);
        out.extend(page.records);
        match page.next {
            Some(next) => cursor = Some(next),
            None => return out,
        }
    }
}

#[test]
fn a_record_survives_its_encoding() {
    let record = ListRecord {
        height: 0x0102_0304_0506_0708,
        tx_index: 0x0A0B_0C0D,
        msg_type: 0x0103,
        tx_hash: [0xAB; 32],
        sender: [0xCD; 32],
    };
    assert_eq!(ListRecord::decode(&record.encode()), record);
}

#[test]
fn pages_walk_the_whole_list_latest_first_without_repeating() {
    let dir = TempDir::new("pages");
    let mut index = ListIndex::open(dir.path()).unwrap();
    chain(&mut index, 30);
    let coverage = index.coverage();
    assert_eq!((coverage.first_height, coverage.last_height), (1, 30));
    assert_eq!(coverage.attestations, 6);

    for limit in [1, 7, 100] {
        let records = all(&index, ListKind::Transactions, limit);
        assert_eq!(records.len() as u64, coverage.transactions);
        assert!(records
            .windows(2)
            .all(|w| (w[0].height, w[0].tx_index) > (w[1].height, w[1].tx_index)));
    }
    let attestations = all(&index, ListKind::Attestations, 4);
    assert_eq!(
        attestations.iter().map(|r| r.height).collect::<Vec<_>>(),
        vec![30, 25, 20, 15, 10, 5]
    );
    assert!(attestations.iter().all(|r| r.sender == [7; 32]));
}

#[test]
fn a_height_filter_returns_that_block_only() {
    let dir = TempDir::new("height");
    let mut index = ListIndex::open(dir.path()).unwrap();
    chain(&mut index, 30);
    // Block 20: two transfers and one attestation.
    let page = index
        .page(ListKind::Transactions, None, Some(20), 50, 1_000, |_| true)
        .unwrap();
    assert_eq!(page.next, None);
    assert_eq!(
        page.records.iter().map(|r| r.tx_index).collect::<Vec<_>>(),
        vec![2, 1, 0]
    );
    assert!(page.records.iter().all(|r| r.height == 20));
    // Block 3 is empty, block 99 does not exist.
    for height in [0, 3, 99] {
        let page = index
            .page(
                ListKind::Transactions,
                None,
                Some(height),
                50,
                1_000,
                |_| true,
            )
            .unwrap();
        assert!(page.records.is_empty() && page.next.is_none(), "{height}");
    }
}

#[test]
fn a_scan_stops_at_its_budget_and_says_where_to_go_on() {
    let dir = TempDir::new("budget");
    let mut index = ListIndex::open(dir.path()).unwrap();
    chain(&mut index, 30);
    let total = index.coverage().transactions;
    // Nothing matches: every page is empty, and the list still ends.
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let page = index
            .page(ListKind::Transactions, cursor, None, 10, 4, |_| false)
            .unwrap();
        assert!(page.records.is_empty());
        pages += 1;
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(pages, total.div_ceil(4));
    // A filter is applied before the limit.
    let of_sender_one = all(&index, ListKind::Transactions, 3)
        .into_iter()
        .filter(|r| r.sender == [1; 32])
        .count();
    let mut found = 0;
    let mut cursor = None;
    loop {
        let page = index
            .page(ListKind::Transactions, cursor, None, 3, 5, |r| {
                r.sender == [1; 32]
            })
            .unwrap();
        found += page.records.len();
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(found, of_sender_one);
    // A cursor beyond the end is the end.
    let page = index
        .page(ListKind::Transactions, Some(u64::MAX), None, 2, 100, |_| {
            true
        })
        .unwrap();
    assert_eq!(page.records[0].height, 30);
}

#[test]
fn the_index_survives_a_reopen_and_goes_on() {
    let dir = TempDir::new("reopen");
    let before = {
        let mut index = ListIndex::open(dir.path()).unwrap();
        chain(&mut index, 12);
        all(&index, ListKind::Transactions, 50)
    };
    let mut index = ListIndex::open(dir.path()).unwrap();
    assert_eq!(index.last_height(), 12);
    assert_eq!(all(&index, ListKind::Transactions, 50), before);
    assert!(index.record_block(&block(13, vec![tx(9, 1, MsgType::TokenTransfer)])));
    assert_eq!(all(&index, ListKind::Transactions, 50)[0].height, 13);
}

#[test]
fn a_skipped_block_makes_the_index_incomplete_until_a_reset() {
    let dir = TempDir::new("gap");
    let mut index = ListIndex::open(dir.path()).unwrap();
    chain(&mut index, 4);
    assert!(!index.record_block(&block(6, vec![])));
    assert!(!index.is_complete());
    let reason = index.covers(6).unwrap_err();
    assert!(reason.contains("pqcd lists reindex"), "{reason}");
    // Nothing more is recorded, also after a reopen.
    assert!(!index.record_block(&block(5, vec![])));
    drop(index);
    let mut index = ListIndex::open(dir.path()).unwrap();
    assert!(!index.is_complete());
    index.reset().unwrap();
    assert!(index.is_complete());
    assert_eq!(index.coverage().transactions, 0);
}

#[test]
fn an_empty_index_may_start_above_height_one() {
    let dir = TempDir::new("snapshot");
    let mut index = ListIndex::open(dir.path()).unwrap();
    assert!(index.record_block(&block(500, vec![tx(1, 1, MsgType::TokenTransfer)])));
    assert!(index.record_block(&block(501, vec![])));
    let coverage = index.coverage();
    assert_eq!((coverage.first_height, coverage.last_height), (500, 501));
    assert!(index.covers(501).is_ok());
    assert!(index.covers(502).unwrap_err().contains("ask again"));
}

#[test]
fn records_beyond_the_metadata_are_dropped_at_open() {
    let dir = TempDir::new("torn");
    {
        let mut index = ListIndex::open(dir.path()).unwrap();
        chain(&mut index, 10);
        // A block whose records were written and whose metadata was not.
        assert!(index.record_block(&block(11, vec![tx(3, 1, MsgType::AttestationCreate)])));
    }
    let index = ListIndex::open(dir.path()).unwrap();
    assert_eq!(index.last_height(), 10);
    assert_eq!(all(&index, ListKind::Transactions, 50)[0].height, 10);
    assert_eq!(all(&index, ListKind::Attestations, 50).len(), 2);
}

#[test]
fn a_log_that_lost_its_tail_steps_the_index_back() {
    let dir = TempDir::new("short");
    let whole = {
        let mut index = ListIndex::open(dir.path()).unwrap();
        chain(&mut index, 20);
        index.coverage().transactions
    };
    // The last three records never reached the disk.
    let log = dir.path().join(INDEX_DIR).join(TXS_FILE);
    let file = OpenOptions::new().write(true).open(&log).unwrap();
    file.set_len((whole - 3) * RECORD_LEN as u64).unwrap();
    drop(file);

    let mut index = ListIndex::open(dir.path()).unwrap();
    assert!(index.is_complete());
    let last = index.last_height();
    assert!(last < 20, "{last}");
    let records = all(&index, ListKind::Transactions, 50);
    assert!(records.iter().all(|r| r.height <= last));
    assert!(all(&index, ListKind::Attestations, 50)
        .iter()
        .all(|r| r.height <= last));
    // The blocks above are recorded again, as the start-up does.
    chain(&mut index, 20);
    assert_eq!(index.coverage().transactions, whole);
}

#[test]
fn unreadable_metadata_starts_the_index_over() {
    let dir = TempDir::new("meta");
    {
        let mut index = ListIndex::open(dir.path()).unwrap();
        chain(&mut index, 6);
    }
    fs::write(dir.path().join(INDEX_DIR).join(META_FILE), b"{ not json").unwrap();
    let index = ListIndex::open(dir.path()).unwrap();
    assert_eq!(index.last_height(), 0);
    assert!(all(&index, ListKind::Transactions, 50).is_empty());
}
