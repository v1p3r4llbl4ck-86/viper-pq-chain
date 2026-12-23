// SPDX-License-Identifier: BUSL-1.1
//! Validators that break the rules together, under the two-phase agreement
//! (rules versions 3 and 4), and under composite consensus signatures
//! (rules versions 5 and 6, ADR-088).
//!
//! `malicious_node.rs` has one validator misbehaving alone. Here several
//! do it at the same heights, which is what the bound of the agreement is
//! about: with `n = 3f + 1` validators, `f` of them may do anything and the
//! others still agree on one chain and go on.
//!
//! What the colluders do is compiled only with the feature `attack-modes`
//! (`devnet.attack_mode`, read by `devnet/bft_driver.rs`):
//!
//! - `Equivocate`: as proposer, two different blocks for the same round;
//!   as voter, a prevote and a precommit for every block proposed, at once
//!   and whatever it signed before, and with each vote for a block a vote
//!   of the same round and step for nothing. Which of the two goes out
//!   first alternates, so the others do not all count the same one.
//! - `Abstain`: it proposes and never votes.
//! - `SilentProposer`: it votes and never proposes.
//! - `ReplayProposer`: when its turn comes it proposes the block of the
//!   height before, again.
//!
//! The limit of these tests is the network: the colluders speak through
//! the node's own gossip, which carries the same messages to every peer.
//! A validator that shows one block to half of the network and another to
//! the other half needs a network stack of its own. With `f` colluders
//! that changes nothing (two quorums share an honest validator, and an
//! honest validator votes once); with more than `f` the agreement makes no
//! promise, and what is left is the proof of who signed twice.

#![cfg(feature = "attack-modes")]
#![allow(clippy::needless_range_loop)]

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use pqc_crypto::{derive_address, ml_dsa_public_key_from_seed, AlgId};
use pqc_tx::validate::FeeParams;
use pqc_types::{account::Address, keyset::allowed_tx};
use pqcd::{
    devnet::{start_from_config_path, DevnetNodeHandle},
    node::{
        DevnetConfig, GenesisAccountConfig, GenesisKeyConfig, GenesisKeyStatus, Libp2pConfig,
        NodeConfig, NodeRole, ScheduledUpgrade, ValidatorConfig,
    },
};
use tokio::time::{self, Duration, Instant};

#[path = "common/ports.rs"]
mod ports;
use ports::reserve_local_addr;

/// Waits for progress are multiplied by `PQCD_TEST_TIME_SCALE` (default
/// 1.0), as in `product_workflows.rs`. Windows in which nothing must happen
/// are not.
fn scaled(d: Duration) -> Duration {
    let factor = std::env::var("PQCD_TEST_TIME_SCALE")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|f| *f > 0.0)
        .unwrap_or(1.0);
    d.mul_f64(factor)
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut p = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        p.push(format!("{prefix}-{nanos}"));
        std::fs::create_dir_all(&p).expect("tempdir mkdir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const ANCHOR_PREV_HASH: [u8; 32] = [0x11; 32];

/// First block of the two-phase agreement (rules version 3).
const TWO_PHASE_FROM: u64 = 3;
/// First block of rules version 4: every scenario runs across it.
const ADMISSION_FROM: u64 = 7;

fn upgrades() -> Vec<ScheduledUpgrade> {
    vec![
        ScheduledUpgrade {
            rules_version: 2,
            activation_height: TWO_PHASE_FROM - 1,
        },
        ScheduledUpgrade {
            rules_version: 3,
            activation_height: TWO_PHASE_FROM,
        },
        ScheduledUpgrade {
            rules_version: 4,
            activation_height: ADMISSION_FROM,
        },
    ]
}

/// First block of rules version 5 in the scenario that goes on to
/// composite signatures: classical keys can be registered.
const CLASSICAL_KEYS_FROM: u64 = 9;
/// First block of rules version 6 in that scenario: every proposal and
/// vote is a composite signature.
const HYBRID_FROM: u64 = 24;

fn hybrid_upgrades() -> Vec<ScheduledUpgrade> {
    let mut all = upgrades();
    all.push(ScheduledUpgrade {
        rules_version: 5,
        activation_height: CLASSICAL_KEYS_FROM,
    });
    all.push(ScheduledUpgrade {
        rules_version: 6,
        activation_height: HYBRID_FROM,
    });
    all
}

fn validator_seed(i: usize) -> [u8; 32] {
    [0x21 + 0x11 * i as u8; 32]
}

/// The operator account of validator `i`, which signs with its consensus
/// key: the sender of its classical-key registration.
fn operator_genesis(i: usize) -> GenesisAccountConfig {
    GenesisAccountConfig {
        address_hex: hex::encode(validator_address(i)),
        balance: 10_000_000,
        nonce: 0,
        keys: vec![GenesisKeyConfig {
            alg_id: AlgId::MlDsa65.as_u16(),
            pk_hex: hex::encode(
                ml_dsa_public_key_from_seed(AlgId::MlDsa65, &validator_seed(i)).expect("pk"),
            ),
            key_version: 1,
            valid_from_height: 0,
            status: GenesisKeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }],
    }
}

/// The account that pays for the evidence transactions.
const PAYER_SEED: [u8; 32] = [0x5A; 32];

fn payer_pk() -> Vec<u8> {
    ml_dsa_public_key_from_seed(AlgId::MlDsa65, &PAYER_SEED).expect("payer key")
}

fn payer_address() -> Address {
    Address(derive_address(&[], AlgId::MlDsa65, &payer_pk()))
}

fn payer_genesis() -> GenesisAccountConfig {
    GenesisAccountConfig {
        address_hex: hex::encode(payer_address().0),
        balance: 10_000_000,
        nonce: 0,
        keys: vec![GenesisKeyConfig {
            alg_id: AlgId::MlDsa65.as_u16(),
            pk_hex: hex::encode(payer_pk()),
            key_version: 1,
            valid_from_height: 0,
            status: GenesisKeyStatus::Active,
            allowed_tx_types: allowed_tx::ALL,
        }],
    }
}

/// Address of validator `i`. They sort in the order of `i`, so the
/// proposer of height `h`, round `r` is validator `(h + r) mod n`.
fn validator_address(i: usize) -> [u8; 32] {
    [0xA1 + i as u8; 32]
}

struct Network {
    nodes: Vec<DevnetNodeHandle>,
    fork_digest: pqc_types::ForkDigest,
    /// Indexes of the validators that follow the rules.
    honest: Vec<usize>,
}

impl Network {
    fn honest(&self) -> Vec<&DevnetNodeHandle> {
        self.honest.iter().map(|&i| &self.nodes[i]).collect()
    }

    fn data_dir(dir: &TempDir, i: usize) -> PathBuf {
        dir.path().join(format!("validator-{}", i + 1))
    }

    async fn shutdown(self) -> Result<()> {
        for node in self.nodes {
            node.shutdown().await?;
        }
        Ok(())
    }
}

/// `n` validators on loopback, each with its own key only, the ones named
/// in `colluders` run with that test condition.
async fn start(dir: &TempDir, n: usize, colluders: &[(usize, &str)]) -> Result<Network> {
    start_with(dir, n, colluders, upgrades(), true).await
}

/// [`start`] under the rules upgrades `schedule`.
async fn start_with(
    dir: &TempDir,
    n: usize,
    colluders: &[(usize, &str)],
    schedule: Vec<ScheduledUpgrade>,
    // Honest nodes leave the evidence to the test (`ManualEvidence`)
    // instead of submitting it themselves (ADR-100 §1).
    manual_evidence: bool,
) -> Result<Network> {
    let seeds: Vec<[u8; 32]> = (0..n).map(validator_seed).collect();
    // The operator accounts exist only where the scenario needs them, so
    // that the genesis of the other scenarios stays what it was.
    let mut genesis_accounts = vec![payer_genesis()];
    if schedule.iter().any(|u| u.rules_version >= 5) || !manual_evidence {
        genesis_accounts.extend((0..n).map(operator_genesis));
    }
    let public_keys: Vec<Vec<u8>> = seeds
        .iter()
        .map(|seed| ml_dsa_public_key_from_seed(AlgId::MlDsa65, seed).expect("pk derive"))
        .collect();
    let node_ids: Vec<String> = (1..=n).map(|i| format!("validator-{i}")).collect();
    let libp2p_addrs: Vec<String> = (0..n).map(|_| reserve_local_addr()).collect();
    let multiaddrs: Vec<String> = (0..n)
        .map(|i| {
            let port = libp2p_addrs[i].rsplit(':').next().expect("port");
            let peer_id = pqcd::p2p::deterministic_peer_id(&node_ids[i], None);
            format!("/ip4/127.0.0.1/tcp/{port}/p2p/{peer_id}")
        })
        .collect();
    let p2p_http_addrs: Vec<String> = (0..n).map(|_| reserve_local_addr()).collect();

    let validators_for = |own: usize| -> Vec<ValidatorConfig> {
        (0..n)
            .map(|i| ValidatorConfig {
                node_id: node_ids[i].clone(),
                address_hex: hex::encode(validator_address(i)),
                sig_alg_id: AlgId::MlDsa65.as_u16(),
                public_key_hex: hex::encode(&public_keys[i]),
                commit_seed_hex: (i == own).then(|| hex::encode(seeds[i])),
                archival_sk_hex: None,
            })
            .collect()
    };
    let config_for = |own: usize| -> NodeConfig {
        NodeConfig {
            node_id: node_ids[own].clone(),
            data_dir: Network::data_dir(dir, own),
            chain_id_hex: String::new(),
            anchor_prev_hash_hex: hex::encode(ANCHOR_PREV_HASH),
            fee_params: FeeParams::default(),
            p2p_listen_addr: Some(p2p_http_addrs[own].clone()),
            api_listen_addr: None,
            peers: Vec::new(),
            devnet: DevnetConfig {
                role: NodeRole::Validator,
                sync_interval_ms: 50,
                block_time_ms: 500,
                proposer_address_hex: Some(hex::encode(validator_address(own))),
                quorum_threshold: None,
                validators: validators_for(own),
                snapshot_source: None,
                epoch_duration: 60,
                unbonding_period: 120,
                keystore_path: None,
                distributed_signing: true,
                distributed_signing_quorum_wait_ms: 1500,
                attack_mode: colluders
                    .iter()
                    .find(|(i, _)| *i == own)
                    .map(|(_, condition)| (*condition).to_owned())
                    .or_else(|| manual_evidence.then(|| "ManualEvidence".to_owned())),
                kem_seed_salt_hex: None,
                libp2p_seed_salt_hex: None,
                signer_kind: pqc_hsm::SignerKind::default(),
                signer_config: pqc_hsm::SignerConfig::default(),
                upgrades: schedule.clone(),
                idle_block_interval_ms: None,
            },
            genesis_accounts: genesis_accounts.clone(),
            rate_limit: Default::default(),
            libp2p: Some(Libp2pConfig {
                enable: true,
                validator_listen: Some(libp2p_addrs[own].clone()),
                vfn_listen: None,
                public_listen: None,
                bootstrap_peers: (0..n)
                    .filter(|&i| i != own)
                    .map(|i| multiaddrs[i].clone())
                    .collect(),
                gossip_mesh_n: Some(2),
                gossip_mesh_n_low: Some(1),
                gossip_mesh_n_high: Some(2),
                external_addrs: vec![],
                quic_enabled: Some(false),
                tcp_tls_fallback: Some(true),
                max_peers_per_asn: Some(8),
                validator_peer_ids: Vec::new(),
                identity: Default::default(),
                peering: Default::default(),
            }),
            anchors: Default::default(),
            sender_budget: Default::default(),
            api: Default::default(),
        }
    };

    let mut nodes = Vec::with_capacity(n);
    for i in 0..n {
        let path = dir.path().join(format!("{}.json", node_ids[i]));
        std::fs::write(&path, serde_json::to_string_pretty(&config_for(i))?)?;
        nodes.push(start_from_config_path(&path).await?);
        time::sleep(Duration::from_millis(300)).await;
    }
    Ok(Network {
        nodes,
        fork_digest: pqcd::node::fork_digest_for_validators(&validators_for(0))?,
        honest: (0..n)
            .filter(|i| colluders.iter().all(|(c, _)| c != i))
            .collect(),
    })
}

/// Wait until every node of `nodes` is at `height` or above.
async fn wait_all_at(nodes: &[&DevnetNodeHandle], height: u64, timeout: Duration) -> Result<()> {
    for node in nodes {
        node.wait_for_height(height, timeout).await?;
    }
    Ok(())
}

/// The safety property: at no height do two of `nodes` hold different
/// blocks. Returns the last height all of them hold.
async fn assert_one_chain(nodes: &[&DevnetNodeHandle]) -> u64 {
    let mut common = u64::MAX;
    for node in nodes {
        common = common.min(node.snapshot().await.height);
    }
    for height in 1..=common {
        let mut seen = BTreeSet::new();
        for node in nodes {
            seen.insert(node.block_hash_at(height).await.expect("a committed block"));
        }
        assert_eq!(
            seen.len(),
            1,
            "two different blocks were committed at height {height}: {:?}",
            seen.iter().map(hex::encode).collect::<Vec<_>>()
        );
    }
    common
}

/// The newest proof that `culprit` signed twice among the ones the node
/// with data directory `data_dir` wrote, if it wrote any.
fn newest_evidence(data_dir: &Path, culprit: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
    let suffix = format!("-{}.cbor", hex::encode(culprit));
    let mut found: Option<(u64, PathBuf)> = None;
    for entry in std::fs::read_dir(data_dir.join(pqcd::equivocation::EVIDENCE_DIR)).ok()? {
        let path = entry.ok()?.path();
        let name = path.file_name()?.to_str()?.to_owned();
        if !name.ends_with(&suffix) {
            continue;
        }
        let height: u64 = name.split('-').next()?.parse().ok()?;
        if found.as_ref().is_none_or(|(best, _)| height > *best) {
            found = Some((height, path));
        }
    }
    let (height, path) = found?;
    Some((height, std::fs::read(path).ok()?))
}

/// The proof against `culprit` at the first height the node with data
/// directory `data_dir` wrote one for which `wanted` holds.
fn evidence_where(
    data_dir: &Path,
    culprit: &[u8; 32],
    wanted: impl Fn(u64) -> bool,
) -> Option<(u64, Vec<u8>)> {
    let suffix = format!("-{}.cbor", hex::encode(culprit));
    let mut found: Option<(u64, PathBuf)> = None;
    for entry in std::fs::read_dir(data_dir.join(pqcd::equivocation::EVIDENCE_DIR)).ok()? {
        let path = entry.ok()?.path();
        let name = path.file_name()?.to_str()?.to_owned();
        if !name.ends_with(&suffix) {
            continue;
        }
        let height: u64 = name.split('-').next()?.parse().ok()?;
        if wanted(height) && found.as_ref().is_none_or(|(best, _)| height < *best) {
            found = Some((height, path));
        }
    }
    let (height, path) = found?;
    Some((height, std::fs::read(path).ok()?))
}

/// The same collusion under composite signatures (ADR-088). Seven
/// validators register their classical keys under rules version 5 and
/// cross to version 6, where every proposal and vote is ML-DSA-65 and
/// ECDSA P-384 together; two of them sign everything twice all along.
/// The five others keep one chain across both heights. The proof of a
/// double vote is judged by the rules of the height it was cast at: one
/// colluder is removed with two ML-DSA votes from before the height, the
/// other with two composite votes from after it, both submitted when
/// version 6 is in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_of_seven_sign_everything_twice_across_the_change_to_composite_signatures() -> Result<()>
{
    let dir = TempDir::new("collusion-hybrid-7");
    let colluders = [5usize, 6];
    let net = start_with(
        &dir,
        7,
        &[(5, "Equivocate"), (6, "Equivocate")],
        hybrid_upgrades(),
        true,
    )
    .await?;
    let honest = net.honest();

    // Rules version 5: all seven register (the colluders want to keep
    // voting).
    wait_all_at(
        &honest,
        CLASSICAL_KEYS_FROM,
        scaled(Duration::from_secs(240)),
    )
    .await?;
    for i in 0..7 {
        let raw = pqcd::hybrid::build_signed_register_classical_key_tx(
            &[],
            &net.fork_digest,
            Address(validator_address(i)),
            &validator_seed(i),
            0,
            1_000_000,
            1_000,
        )?;
        honest[i % honest.len()].inject_tx(raw).await?;
    }
    let deadline = Instant::now() + scaled(Duration::from_secs(120));
    loop {
        let status = honest[0].hybrid_status().await;
        if status["ready_validators"] == 7 {
            break;
        }
        assert!(Instant::now() < deadline, "not all ready: {status}");
        time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        honest[0].snapshot().await.height < HYBRID_FROM - 1,
        "the keys were to be registered before the height"
    );

    // Rules version 6: liveness and safety with both colluders having had
    // their turn as proposer.
    let target = HYBRID_FROM + 9;
    wait_all_at(&honest, target, scaled(Duration::from_secs(360))).await?;
    let everyone: Vec<&DevnetNodeHandle> = net.nodes.iter().collect();
    assert_one_chain(&everyone).await;
    assert_eq!(
        honest[0].block_header_version_at(HYBRID_FROM - 1).await,
        Some(5)
    );
    assert_eq!(
        honest[0].block_header_version_at(HYBRID_FROM).await,
        Some(6)
    );
    for height in HYBRID_FROM..=target {
        let commits = honest[0]
            .block_commit_algs_at(height)
            .await
            .expect("committed block");
        assert!(
            commits.len() >= 5,
            "block {height}: {} signatures",
            commits.len()
        );
        assert!(
            commits
                .iter()
                .all(|(_, alg, len)| *alg == AlgId::MlDsa65EcdsaP384 && *len == 3_405),
            "block {height} carries a signature that is not composite"
        );
    }
    let mut proposers = BTreeSet::new();
    for height in HYBRID_FROM..=target {
        proposers.insert(honest[0].block_proposer_at(height).await.expect("block"));
    }
    assert!(
        proposers.len() >= 5,
        "the proposer must rotate: {proposers:?}"
    );

    // The honest nodes hold proofs from both sides of the height.
    let holder = Network::data_dir(&dir, net.honest[0]);
    let before = evidence_where(&holder, &validator_address(5), |h| {
        (TWO_PHASE_FROM..HYBRID_FROM).contains(&h)
    })
    .context("a proof of a double ML-DSA vote, from before the height")?;
    let after = evidence_where(&holder, &validator_address(6), |h| h >= HYBRID_FROM)
        .context("a proof of a double composite vote, from after the height")?;

    // A proof made of ML-DSA votes at a height of composite signatures
    // proves nothing: two ML-DSA signatures are not two votes there. Built
    // here with the colluder's own key, which a forger of ML-DSA would
    // equal; the chain refuses it and the validator stays.
    let forged_height = after.0;
    let forged = {
        let vote = |hash: [u8; 32]| {
            pqcd::p2p::build_signed_vote(
                &net.fork_digest,
                AlgId::MlDsa65,
                &validator_seed(6),
                validator_address(6),
                forged_height,
                0,
                pqc_consensus::VoteStep::Precommit,
                hash,
            )
            .expect("vote")
        };
        let (a, b) = (vote([0x31; 32]), vote([0x32; 32]));
        pqc_types::slashing::encode_equivocation_evidence(&pqcd::equivocation::evidence_from_votes(
            &a, &b,
        )?)
    };
    let submit = |payload: Vec<u8>, nonce: u64| {
        pqcd::equivocation::build_signed_evidence_tx(
            &[],
            &net.fork_digest,
            payer_address(),
            AlgId::MlDsa65,
            &PAYER_SEED,
            payload,
            nonce,
        )
    };
    // Sent by another account than the payer: a transaction no block can
    // take stays in the pool, and would hold the payer's next nonce.
    honest[1]
        .inject_tx(pqcd::equivocation::build_signed_evidence_tx(
            &[],
            &net.fork_digest,
            Address(validator_address(0)),
            AlgId::MlDsa65,
            &validator_seed(0),
            forged,
            1,
        )?)
        .await?;
    let at = honest[1].snapshot().await.height;
    wait_all_at(&honest, at + 4, scaled(Duration::from_secs(120))).await?;
    assert_eq!(
        honest[2].active_validator_addresses().await.len(),
        7,
        "two ML-DSA signatures at a composite height removed a validator"
    );
    assert_eq!(
        honest[1]
            .get_account(&Address(validator_address(0)))
            .await
            .context("operator account")?
            .nonce,
        1,
        "the forged evidence was applied"
    );

    // The real proofs: ML-DSA votes of a height before, composite votes of
    // a height after. Each removes its validator.
    for (n, (culprit, (_, payload))) in [(5usize, before), (6usize, after)].into_iter().enumerate()
    {
        honest[1].inject_tx(submit(payload, n as u64)?).await?;
        let deadline = Instant::now() + scaled(Duration::from_secs(120));
        loop {
            // The next transaction goes to honest[1]: it must have applied
            // this one too, or it still expects the same nonce.
            let active = honest[2].active_validator_addresses().await;
            let seen_by_submitter = !honest[1]
                .active_validator_addresses()
                .await
                .contains(&Address(validator_address(culprit)));
            if !active.contains(&Address(validator_address(culprit))) && seen_by_submitter {
                assert_eq!(active.len(), 6 - n);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the evidence must remove colluder {culprit}"
            );
            time::sleep(Duration::from_millis(100)).await;
        }
    }

    // Five are left and go on, under composite signatures.
    let removed_at = honest[2].snapshot().await.height;
    wait_all_at(&honest, removed_at + 5, scaled(Duration::from_secs(120))).await?;
    assert_one_chain(&honest).await;
    for height in removed_at + 2..=removed_at + 5 {
        let commits = honest[0]
            .block_commit_algs_at(height)
            .await
            .expect("committed block");
        assert!(commits.iter().all(|(v, alg, _)| {
            *alg == AlgId::MlDsa65EcdsaP384
                && colluders
                    .iter()
                    .all(|&c| v.as_slice() != validator_address(c).as_slice())
        }));
    }
    net.shutdown().await
}

/// Seven validators, two of them colluding (`f = 2`): they propose two
/// blocks per round and sign for everything, both of them at every height.
/// The five others agree on one chain and it goes on, across the change
/// from rules version 3 to 4. Each of the five holds the proof of what the
/// two did; put on the chain by any account, it removes them, and the five
/// go on alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_of_seven_sign_everything_twice_and_five_keep_one_chain() -> Result<()> {
    let dir = TempDir::new("collusion-equivocate-7");
    let colluders = [5usize, 6];
    let net = start(&dir, 7, &[(5, "Equivocate"), (6, "Equivocate")]).await?;
    let honest = net.honest();

    // Liveness: past the change of rules, with both colluders having had
    // their turn as proposer under each version.
    let target = ADMISSION_FROM + 8;
    wait_all_at(&honest, target, scaled(Duration::from_secs(240))).await?;
    // Safety, on every node (the colluders' nodes import blocks as any
    // other does).
    let everyone: Vec<&DevnetNodeHandle> = net.nodes.iter().collect();
    let common = assert_one_chain(&everyone).await;
    assert!(common >= TWO_PHASE_FROM, "nothing was agreed in two phases");
    assert_eq!(
        honest[0].block_header_version_at(ADMISSION_FROM - 1).await,
        Some(3)
    );
    assert_eq!(
        honest[0].block_header_version_at(ADMISSION_FROM).await,
        Some(4)
    );
    // The colluders' blocks are still blocks: an equivocating proposer is
    // not thereby silent.
    let mut proposers = BTreeSet::new();
    for height in TWO_PHASE_FROM..=target {
        proposers.insert(honest[0].block_proposer_at(height).await.expect("block"));
    }
    assert!(
        proposers.len() >= 5,
        "the proposer must rotate: {proposers:?}"
    );

    // Every honest node saw both of them sign twice and kept the proof.
    for &i in &net.honest {
        for &c in &colluders {
            assert!(
                newest_evidence(&Network::data_dir(&dir, i), &validator_address(c)).is_some(),
                "validator {i} holds no proof against colluder {c}"
            );
        }
    }

    // The proof goes on the chain, one transaction per colluder, the
    // second when the first has been applied (the account's next nonce).
    assert_eq!(honest[1].active_validator_addresses().await.len(), 7);
    for (nonce, &c) in colluders.iter().enumerate() {
        let (height, payload) = newest_evidence(
            &Network::data_dir(&dir, net.honest[0]),
            &validator_address(c),
        )
        .context("evidence")?;
        honest[1]
            .wait_for_height(height, scaled(Duration::from_secs(60)))
            .await?;
        let raw = pqcd::equivocation::build_signed_evidence_tx(
            &[],
            &net.fork_digest,
            payer_address(),
            AlgId::MlDsa65,
            &PAYER_SEED,
            payload,
            nonce as u64,
        )?;
        honest[1].inject_tx(raw).await?;
        let deadline = Instant::now() + scaled(Duration::from_secs(120));
        loop {
            // The next transaction goes to honest[1]: it must have applied
            // this one too, or it still expects the same nonce.
            let active = honest[2].active_validator_addresses().await;
            let seen_by_submitter = !honest[1]
                .active_validator_addresses()
                .await
                .contains(&Address(validator_address(c)));
            if !active.contains(&Address(validator_address(c))) && seen_by_submitter {
                assert_eq!(active.len(), 6 - nonce);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the evidence must remove colluder {c}; still active: {}",
                active.len()
            );
            time::sleep(Duration::from_millis(100)).await;
        }
    }

    // Five are left, all of them honest: they go on, and no block carries
    // a signature of the two.
    let removed_at = honest[2].snapshot().await.height;
    wait_all_at(&honest, removed_at + 5, scaled(Duration::from_secs(120))).await?;
    assert_one_chain(&honest).await;
    for height in removed_at + 2..=removed_at + 5 {
        let commits = honest[0]
            .block_commit_rounds_at(height)
            .await
            .expect("committed block");
        assert!(
            commits.iter().all(|(v, _)| colluders
                .iter()
                .all(|&c| v.as_slice() != validator_address(c).as_slice())),
            "block {height} carries a signature of a removed validator"
        );
    }
    net.shutdown().await
}

/// Four validators, two of them colluding: one more than the agreement
/// tolerates (`f = 1`). They sign for everything, as above. The agreement
/// promises nothing here; what the test pins down is that over the node's
/// own gossip the two cannot make the two others commit different blocks
/// (see the head of this file for what they would need), and that the two
/// others hold the proof against both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_of_four_signing_everything_twice_do_not_split_the_other_two() -> Result<()> {
    let dir = TempDir::new("collusion-equivocate-4");
    let net = start(&dir, 4, &[(2, "Equivocate"), (3, "Equivocate")]).await?;

    // The two honest validators are not a quorum: every block needs a
    // colluder's signature, and the chain may go on or stop. Watch it for
    // a fixed time, comparing the chains all along.
    let until = Instant::now() + Duration::from_secs(60);
    let everyone: Vec<&DevnetNodeHandle> = net.nodes.iter().collect();
    let mut compared = 0;
    while Instant::now() < until {
        compared = assert_one_chain(&everyone).await;
        if compared >= ADMISSION_FROM + 6 {
            break;
        }
        time::sleep(Duration::from_millis(500)).await;
    }
    eprintln!("[info] two colluders of four: one chain up to height {compared}");
    assert!(
        compared >= TWO_PHASE_FROM - 1,
        "the heights before the two-phase agreement need no collusion to pass"
    );
    for &i in &net.honest {
        for c in [2usize, 3] {
            // No proof where no vote was heard: only if the chain went
            // into the two-phase heights at all.
            if compared >= TWO_PHASE_FROM {
                assert!(
                    newest_evidence(&Network::data_dir(&dir, i), &validator_address(c)).is_some(),
                    "validator {i} holds no proof against colluder {c}"
                );
            }
        }
    }
    net.shutdown().await
}

/// Four validators, two of which stop voting together when the two-phase
/// agreement begins. Two of four are not a quorum: the chain stops, on the
/// same block for everybody, and stays stopped. Nothing else happens: no
/// block is committed by the two that are left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_of_four_abstaining_stop_the_chain_and_nothing_else() -> Result<()> {
    let dir = TempDir::new("collusion-abstain-4");
    let net = start(&dir, 4, &[(2, "Abstain"), (3, "Abstain")]).await?;
    let everyone: Vec<&DevnetNodeHandle> = net.nodes.iter().collect();

    // The heights before the two-phase agreement pass: the condition is
    // not read there.
    wait_all_at(
        &everyone,
        TWO_PHASE_FROM - 1,
        scaled(Duration::from_secs(90)),
    )
    .await?;
    // Unscaled on purpose: a longer window only makes a stopped chain look
    // more stopped.
    time::sleep(Duration::from_secs(20)).await;
    for node in &everyone {
        assert_eq!(
            node.snapshot().await.height,
            TWO_PHASE_FROM - 1,
            "two validators of four must not commit anything"
        );
    }
    assert_eq!(assert_one_chain(&everyone).await, TWO_PHASE_FROM - 1);
    net.shutdown().await
}

/// Seven validators, two of them colluding as proposers: one never
/// proposes, the other proposes the block of the height before again. They
/// vote as everybody else. Their turns are consecutive, so at one height in
/// seven the round passes from one to the other before an honest validator
/// gets it. The cost is rounds, never a block: the chain goes on, it is
/// one, no block of the two-phase heights is theirs, and the heights that
/// were theirs closed in a later round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_proposers_of_seven_silent_or_replaying_cost_rounds_not_blocks() -> Result<()> {
    let dir = TempDir::new("collusion-proposers-7");
    let colluders = [5usize, 6];
    let net = start(&dir, 7, &[(5, "SilentProposer"), (6, "ReplayProposer")]).await?;
    let everyone: Vec<&DevnetNodeHandle> = net.nodes.iter().collect();

    // Heights 5, 6, 12 and 13 are theirs in round 0: two turns each, on
    // both sides of the change of rules.
    let target = 14;
    wait_all_at(&everyone, target, scaled(Duration::from_secs(300))).await?;
    assert_one_chain(&everyone).await;

    let first = &net.nodes[0];
    let mut later_rounds = Vec::new();
    for height in TWO_PHASE_FROM..=target {
        let proposer = first.block_proposer_at(height).await.expect("block");
        assert!(
            colluders
                .iter()
                .all(|&c| proposer.as_slice() != validator_address(c).as_slice()),
            "block {height} was proposed by a validator that proposes nothing valid"
        );
        let rounds = first.block_commit_rounds_at(height).await.expect("block");
        let round = rounds.first().map(|(_, r)| *r).expect("commit signatures");
        assert!(rounds.iter().all(|(_, r)| *r == round));
        if round > 0 {
            later_rounds.push(height);
        }
        // The two vote: their signatures are on the blocks of the others.
    }
    for theirs in [5u64, 6, 12, 13] {
        assert!(
            later_rounds.contains(&theirs),
            "height {theirs} was a colluder's in round 0 and closed in round 0: {later_rounds:?}"
        );
    }
    net.shutdown().await
}

/// ADR-100 §1: nobody submits anything. The honest validators see one of
/// seven sign everything twice, put the proof on the chain with their own
/// operator accounts, and the double signer leaves the set by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_double_signer_is_expelled_with_nobody_submitting_anything() -> Result<()> {
    // What the nodes say: `RUST_LOG`, else warnings.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_test_writer()
        .try_init();
    let dir = TempDir::new("collusion-auto-7");
    let culprit = 6usize;
    let net = start_with(&dir, 7, &[(culprit, "Equivocate")], upgrades(), false).await?;
    let honest = net.honest();
    wait_all_at(
        &honest,
        ADMISSION_FROM + 2,
        scaled(Duration::from_secs(240)),
    )
    .await?;

    let deadline = Instant::now() + scaled(Duration::from_secs(240));
    loop {
        let gone = !honest[0]
            .active_validator_addresses()
            .await
            .contains(&Address(validator_address(culprit)));
        if gone {
            break;
        }
        if Instant::now() >= deadline {
            let held = newest_evidence(
                &Network::data_dir(&dir, net.honest[0]),
                &validator_address(culprit),
            );
            let nonce = honest[0]
                .get_account(&Address(validator_address(0)))
                .await
                .map(|a| (a.nonce, a.balance));
            let height = honest[0].snapshot().await.height;
            panic!(
                "the honest validators must submit the evidence themselves: evidence held {:?}, \
                 operator 0 (nonce, balance) {nonce:?}, height {height}",
                held.map(|(h, _)| h)
            );
        }
        time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(honest[0].active_validator_addresses().await.len(), 6);
    let removed_at = honest[0].snapshot().await.height;
    wait_all_at(&honest, removed_at + 3, scaled(Duration::from_secs(120))).await?;
    assert_one_chain(&honest).await;
    net.shutdown().await
}
