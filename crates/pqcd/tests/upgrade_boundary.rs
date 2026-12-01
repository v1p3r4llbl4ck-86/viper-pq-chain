// SPDX-License-Identifier: BUSL-1.1
//! A change of rules at a block height, end to end.
//!
//! One producer runs a network whose schedule activates rules version 2 at
//! block 6 (`devnet.upgrades`). Version 2 is a real change of rules: the
//! block timestamp becomes Unix nanoseconds, strictly greater than the
//! parent's; version 1 nodes wrote Unix seconds and checked nothing. The
//! test shows the things a network that is never reset has to get right:
//!
//! 1. the producer switches at the scheduled block, not before, not after;
//! 2. a node that joins later replays the chain from block 1 and crosses the
//!    boundary exactly as the network did;
//! 3. a node that did not get the schedule stops at the boundary and says
//!    why — it does not follow, and it does not fork off quietly;
//! 4. the rule itself holds on both sides: seconds before the boundary,
//!    nanoseconds after it, never going back.

use std::{
    env, fs, net::TcpListener as StdTcpListener, path::Path, time::SystemTime, time::UNIX_EPOCH,
};

use pqc_crypto::{ml_dsa_public_key_from_seed, AlgId};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    node::{DevnetConfig, NodeConfig, NodeRole, PeerConfig, ScheduledUpgrade, ValidatorConfig},
};
use tokio::time::{self, Duration, Instant};

const ACTIVATION_HEIGHT: u64 = 6;

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "pqcd-upgrade-{label}-{}-{unique}",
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

fn reserve_local_addr() -> String {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    format!("127.0.0.1:{}", addr.port())
}

fn validators(include_seed: bool) -> Vec<ValidatorConfig> {
    [
        ([0x01u8; 32], [0x11u8; 32]),
        ([0x02u8; 32], [0x22u8; 32]),
        ([0x03u8; 32], [0x33u8; 32]),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (address, seed))| ValidatorConfig {
        node_id: format!("upgrade-validator-{}", i + 1),
        address_hex: hex::encode(address),
        sig_alg_id: AlgId::MlDsa65.as_u16(),
        public_key_hex: hex::encode(
            ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).expect("public key"),
        ),
        commit_seed_hex: include_seed.then(|| hex::encode(seed)),
        archival_sk_hex: None,
    })
    .collect()
}

fn node_config(
    node_id: &str,
    data_dir: &Path,
    role: NodeRole,
    producer_addr: Option<&str>,
    upgrades: Vec<ScheduledUpgrade>,
) -> (NodeConfig, String) {
    let p2p_addr = reserve_local_addr();
    let is_producer = producer_addr.is_none();
    let config = NodeConfig {
        node_id: node_id.to_owned(),
        data_dir: data_dir.to_path_buf(),
        chain_id_hex: String::new(),
        anchor_prev_hash_hex: hex::encode([0x11u8; 32]),
        fee_params: Default::default(),
        p2p_listen_addr: Some(p2p_addr.clone()),
        api_listen_addr: None,
        peers: producer_addr
            .map(|addr| {
                vec![PeerConfig {
                    node_id: "producer".to_owned(),
                    p2p_addr: addr.to_owned(),
                }]
            })
            .unwrap_or_default(),
        devnet: DevnetConfig {
            role,
            sync_interval_ms: 50,
            block_time_ms: 300,
            proposer_address_hex: is_producer.then(|| hex::encode([0x01u8; 32])),
            validators: validators(is_producer),
            upgrades,
            ..Default::default()
        },
        genesis_accounts: Vec::new(),
        rate_limit: Default::default(),
        libp2p: None,
        sender_budget: Default::default(),
        api: Default::default(),
    };
    (config, p2p_addr)
}

async fn start(dir: &TempDir, config: &NodeConfig) -> DevnetNodeHandle {
    let path = dir.path().join("config.json");
    fs::write(&path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
    start_from_config_path(&path)
        .await
        .expect("node startup must succeed")
}

fn scaled(d: Duration) -> Duration {
    let factor = env::var("PQCD_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| *f > 0.0)
        .unwrap_or(1.0);
    d.mul_f64(factor)
}

async fn wait_for_height(handle: &DevnetNodeHandle, target: u64, timeout: Duration) {
    let timeout = scaled(timeout);
    let deadline = Instant::now() + timeout;
    loop {
        let snap = handle.snapshot().await;
        if snap.height >= target {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{} did not reach height {target} within {timeout:?} (height {}, last sync error {:?})",
            snap.node_id,
            snap.height,
            snap.last_sync_error
        );
        time::sleep(Duration::from_millis(100)).await;
    }
}

fn scheduled() -> Vec<ScheduledUpgrade> {
    vec![ScheduledUpgrade {
        rules_version: 2,
        activation_height: ACTIVATION_HEIGHT,
    }]
}

#[tokio::test]
async fn rules_change_at_the_scheduled_block_and_replay_crosses_it() {
    let producer_dir = TempDir::new("producer");
    let (producer_cfg, producer_addr) = node_config(
        "producer",
        producer_dir.path(),
        NodeRole::Validator,
        None,
        scheduled(),
    );
    let producer = start(&producer_dir, &producer_cfg).await;

    // A node that was never told about the upgrade follows from the start.
    let stale_dir = TempDir::new("stale");
    let (stale_cfg, _) = node_config(
        "stale-follower",
        stale_dir.path(),
        NodeRole::Full,
        Some(&producer_addr),
        Vec::new(),
    );
    let stale = start(&stale_dir, &stale_cfg).await;

    wait_for_height(&producer, ACTIVATION_HEIGHT + 4, Duration::from_secs(30)).await;

    // 1. The producer switched at the scheduled block.
    for height in 1..ACTIVATION_HEIGHT {
        assert_eq!(
            producer.block_header_version_at(height).await,
            Some(1),
            "block {height} is before the upgrade"
        );
    }
    for height in ACTIVATION_HEIGHT..=ACTIVATION_HEIGHT + 4 {
        assert_eq!(
            producer.block_header_version_at(height).await,
            Some(2),
            "block {height} is from the upgrade on"
        );
    }

    // 4. The rule that changed. Before the boundary: Unix seconds (the
    //    block time here is 200 ms, so consecutive blocks share a second —
    //    nothing checked that). From the boundary: Unix nanoseconds, each
    //    strictly after its parent, the first one after a parent in seconds.
    let mut previous = 0u64;
    for height in 1..=ACTIVATION_HEIGHT + 4 {
        let timestamp = producer
            .block_timestamp_at(height)
            .await
            .expect("block timestamp");
        if height < ACTIVATION_HEIGHT {
            assert!(
                timestamp < 100_000_000_000,
                "block {height} is under version 1: seconds, got {timestamp}"
            );
        } else {
            assert!(
                timestamp >= pqc_types::upgrade::MIN_TIMESTAMP_NS_V2,
                "block {height} is under version 2: nanoseconds, got {timestamp}"
            );
            assert!(
                timestamp > previous,
                "block {height}: timestamp {timestamp} is not after its parent's {previous}"
            );
        }
        previous = timestamp;
    }

    // 2. A node that joins now, with the schedule, replays from block 1 and
    //    crosses the boundary: same chain, same tip.
    let late_dir = TempDir::new("late");
    let (late_cfg, _) = node_config(
        "late-joiner",
        late_dir.path(),
        NodeRole::Full,
        Some(&producer_addr),
        scheduled(),
    );
    let late = start(&late_dir, &late_cfg).await;
    wait_for_height(&late, ACTIVATION_HEIGHT + 4, Duration::from_secs(30)).await;
    assert_eq!(
        late.block_header_version_at(ACTIVATION_HEIGHT - 1).await,
        Some(1)
    );
    assert_eq!(
        late.block_header_version_at(ACTIVATION_HEIGHT).await,
        Some(2)
    );

    // 3. The node without the schedule stopped at the last block of the old
    //    rules and reports the reason. It holds no block of the new rules.
    wait_for_height(&stale, ACTIVATION_HEIGHT - 1, Duration::from_secs(30)).await;
    time::sleep(scaled(Duration::from_secs(2))).await;
    let snap = stale.snapshot().await;
    assert_eq!(
        snap.height,
        ACTIVATION_HEIGHT - 1,
        "a node without the upgrade must stop at the boundary"
    );
    assert_eq!(stale.block_header_version_at(ACTIVATION_HEIGHT).await, None);
    let reason = snap
        .last_sync_error
        .expect("the stopped node must say why it stopped");
    assert!(
        reason.contains("rules version"),
        "the reason must name the rules version, got: {reason}"
    );

    let _ = producer.shutdown().await;
    let _ = late.shutdown().await;
    let _ = stale.shutdown().await;
}

#[tokio::test]
async fn a_node_refuses_to_start_on_a_list_that_is_not_a_schedule() {
    let dir = TempDir::new("bad-schedule");
    let (config, _) = node_config(
        "bad-schedule",
        dir.path(),
        NodeRole::Validator,
        None,
        vec![ScheduledUpgrade {
            rules_version: 3,
            activation_height: 10,
        }],
    );
    let path = dir.path().join("config.json");
    fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let error = match start_from_config_path(&path).await {
        Ok(_) => panic!("a schedule that skips version 2 must stop the node"),
        Err(e) => format!("{e:#}"),
    };
    assert!(error.contains("upgrade schedule"), "got: {error}");
}
