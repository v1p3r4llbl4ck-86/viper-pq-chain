// SPDX-License-Identifier: BUSL-1.1
//! The anchorer against a calendar and a time-stamping authority that run
//! in the test: an HTTP server on the loopback that speaks both protocols,
//! with the toy authority of `pqc-tsa` behind it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use axum::{
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
    Router,
};
use pqc_tsa::testing::{rejection, TestTsa};
use sha2::{Digest, Sha256};
use viper_evidence::ots::Op;

use super::*;

const FORK: [u8; 4] = [0x49, 0xa4, 0x3d, 0xb8];
const BITCOIN_HEIGHT: u64 = 900_000;

/// What the fake services do, switched by the test.
#[derive(Default)]
struct Behaviour {
    /// Bitcoin has confirmed: `GET /timestamp/..` answers.
    confirmed: AtomicBool,
    /// The authority refuses.
    tsa_refuses: AtomicBool,
    /// The calendar answers with bytes that are no proof.
    calendar_garbage: AtomicBool,
    digests_received: AtomicUsize,
    upgrades_asked: AtomicUsize,
}

struct Services {
    url: String,
    behaviour: Arc<Behaviour>,
    _server: tokio::task::JoinHandle<()>,
}

fn test_tsa() -> TestTsa {
    TestTsa::new(&[7u8; 32], "Viper test TSA").unwrap()
}

async fn start_services() -> Services {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let behaviour = Arc::new(Behaviour::default());

    #[derive(Clone)]
    struct Ctx {
        url: String,
        behaviour: Arc<Behaviour>,
    }
    async fn digest(State(ctx): State<Ctx>, body: Bytes) -> (StatusCode, Vec<u8>) {
        ctx.behaviour
            .digests_received
            .fetch_add(1, Ordering::SeqCst);
        if ctx.behaviour.calendar_garbage.load(Ordering::SeqCst) {
            return (StatusCode::OK, b"<html>busy</html>".to_vec());
        }
        // The calendar's part of a proof: a nonce, a hash, a promise.
        let appended = Op::Append(vec![0x5a; 8]);
        let mut timestamp = Timestamp::new(body.to_vec());
        let mut second = Timestamp::new(appended.apply(&body));
        let mut third = Timestamp::new(Op::Sha256.apply(&second.msg));
        third.attestations.push(Attestation::Pending {
            uri: ctx.url.clone(),
        });
        second.ops.push((Op::Sha256, third));
        timestamp.ops.push((appended, second));
        (StatusCode::OK, timestamp.serialize().unwrap())
    }
    async fn timestamp(
        State(ctx): State<Ctx>,
        AxumPath(commitment): AxumPath<String>,
    ) -> (StatusCode, Vec<u8>) {
        ctx.behaviour.upgrades_asked.fetch_add(1, Ordering::SeqCst);
        if !ctx.behaviour.confirmed.load(Ordering::SeqCst) {
            return (
                StatusCode::NOT_FOUND,
                b"Pending confirmation in Bitcoin blockchain".to_vec(),
            );
        }
        let commitment = hex::decode(commitment).unwrap();
        let prepended = Op::Prepend(b"bitcoin transaction".to_vec());
        let mut timestamp = Timestamp::new(commitment.clone());
        let mut second = Timestamp::new(prepended.apply(&commitment));
        let mut third = Timestamp::new(Op::Sha256.apply(&second.msg));
        third.attestations.push(Attestation::Bitcoin {
            height: BITCOIN_HEIGHT,
        });
        second.ops.push((Op::Sha256, third));
        timestamp.ops.push((prepended, second));
        (StatusCode::OK, timestamp.serialize().unwrap())
    }
    async fn tsr(State(ctx): State<Ctx>, body: Bytes) -> (StatusCode, Vec<u8>) {
        if ctx.behaviour.tsa_refuses.load(Ordering::SeqCst) {
            return (StatusCode::OK, rejection("no serial number today"));
        }
        (
            StatusCode::OK,
            test_tsa().respond(&body, unix_now()).unwrap(),
        )
    }

    let app = Router::new()
        .route("/digest", post(digest))
        .route("/timestamp/{commitment}", get(timestamp))
        .route("/tsr", post(tsr))
        .with_state(Ctx {
            url: url.clone(),
            behaviour: behaviour.clone(),
        });
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Services {
        url,
        behaviour,
        _server: server,
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pqcd-anchors-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn block_hash(height: u64) -> [u8; 32] {
    Sha256::digest(format!("block {height}")).into()
}

fn hashes(first: u64, last: u64) -> Vec<[u8; 32]> {
    (first..=last).map(block_hash).collect()
}

fn config(services: &Services) -> AnchorsConfig {
    AnchorsConfig {
        enabled: true,
        window_blocks: 4,
        ots_calendars: vec![services.url.clone()],
        tsa_urls: vec![format!("{}/tsr", services.url)],
        request_timeout_secs: 5,
        ..AnchorsConfig::default()
    }
}

fn new_anchorer(config: AnchorsConfig, dir: &TempDir, use_backoff: bool) -> Anchorer {
    Anchorer::new(
        config,
        AnchorNetwork {
            chain_id: "viper-anchor-test".to_string(),
            fork_digest: FORK,
        },
        &dir.0,
        use_backoff,
    )
    .unwrap()
}

fn status(anchorer: &mut Anchorer) -> AnchorStatus {
    let mut status = AnchorStatus::default();
    anchorer.fill_status(&mut status);
    status
}

#[tokio::test]
async fn windows_are_anchored_then_completed() {
    let services = start_services().await;
    let dir = TempDir::new("flow");
    let mut anchorer = new_anchorer(config(&services), &dir, true);
    let now = unix_now();

    // Tip 9 with windows of 4: two closed windows, the newer first.
    assert_eq!(anchorer.due_windows(3, now), vec![]);
    assert_eq!(anchorer.due_windows(9, now), vec![(5, 8), (1, 4)]);
    for (first, last) in anchorer.due_windows(9, now) {
        let record = anchorer
            .anchor_window(first, last, &hashes(first, last), now)
            .await
            .unwrap()
            .expect("anchored");
        assert_eq!(record.ots.len(), 1);
        assert!(!record.ots[0].complete);
        assert_eq!(record.tsa.len(), 1);
        assert_eq!(record.tsa[0].signer_subject, "CN=Viper test TSA");
        assert_eq!(record.chain_id, "viper-anchor-test");
    }
    assert_eq!(anchorer.due_windows(9, now), vec![]);
    assert_eq!(
        services.behaviour.digests_received.load(Ordering::SeqCst),
        2
    );
    let counts = status(&mut anchorer);
    assert_eq!(
        (
            counts.windows,
            counts.ots_pending,
            counts.ots_complete,
            counts.tsa_tokens
        ),
        (2, 2, 0, 2)
    );
    assert_eq!(counts.last_window, Some((5, 8)));

    // What the evidence builder hands out for block 6: a path that folds to
    // the anchored digest, a proof of that digest, a token over it.
    let index = AnchorIndex::new(&dir.0);
    assert_eq!(index.window_of(6), Some((5, 8)));
    assert_eq!(index.window_of(9), None);
    assert_eq!(index.coverage(), (2, Some((5, 8))));
    let section = evidence_anchors(&index, &FORK, 6, |h| Some(block_hash(h))).expect("anchors");
    let path: Vec<[u8; 32]> = section
        .path
        .iter()
        .map(|h| h.to_array::<32>().unwrap())
        .collect();
    let root = anchor::root_from_path(5, 8, 6, &block_hash(6), &path).unwrap();
    let digest = anchor::window_digest(&FORK, 5, 8, &root);
    let proof = DetachedProof::parse(section.ots[0].proof.as_slice()).unwrap();
    assert_eq!(proof.digest, digest);
    assert_eq!(proof.timestamp.pending()[0].1, services.url);
    pqc_tsa::token::verify_timestamp(
        section.tsa[0].token.as_slice(),
        pqc_tsa::ImprintAlg::Sha256,
        &digest,
        &[test_tsa().certificate_der().to_vec()],
    )
    .expect("the token is over the window digest, under the test authority");
    // A block outside any anchored window, and a node whose blocks differ.
    assert!(evidence_anchors(&index, &FORK, 9, |h| Some(block_hash(h))).is_none());
    // The hashes of a closed window are kept once read (its blocks are
    // final): a second request does not read the blocks again.
    assert!(evidence_anchors(&index, &FORK, 6, |_| None).is_some());
    // A node whose blocks differ, or that lacks them, starts from no cache.
    let other = AnchorIndex::new(&dir.0);
    assert!(evidence_anchors(&other, &FORK, 6, |h| Some(block_hash(h + 100))).is_none());
    let other = AnchorIndex::new(&dir.0);
    assert!(evidence_anchors(&other, &FORK, 6, |_| None).is_none());

    // Bitcoin has not confirmed: asked, still pending, nothing changes.
    let summary = anchorer.upgrade_pending(now).await;
    assert_eq!(
        (summary.asked, summary.upgraded, summary.still_pending),
        (2, 0, 2)
    );
    assert_eq!(status(&mut anchorer).ots_pending, 2);

    // It has: both proofs become complete and the promise is dropped.
    services.behaviour.confirmed.store(true, Ordering::SeqCst);
    let summary = anchorer.upgrade_pending(now).await;
    assert_eq!((summary.asked, summary.upgraded, summary.failed), (2, 2, 0));
    let record = anchorer.store().load(5, 8).unwrap().unwrap();
    assert!(record.ots[0].complete);
    assert_eq!(record.ots[0].bitcoin_height, Some(BITCOIN_HEIGHT));
    assert_eq!(record.ots[0].upgraded_unix, Some(now));
    let proof = DetachedProof::parse(record.ots[0].proof.as_slice()).unwrap();
    assert_eq!(proof.digest, digest);
    assert!(proof.timestamp.is_complete());
    assert!(proof.timestamp.pending().is_empty());
    let counts = status(&mut anchorer);
    assert_eq!((counts.ots_pending, counts.ots_complete), (0, 2));

    // Nothing is asked again once complete.
    let asked = services.behaviour.upgrades_asked.load(Ordering::SeqCst);
    let summary = anchorer.upgrade_pending(now).await;
    assert_eq!(summary.asked, 0);
    assert_eq!(
        services.behaviour.upgrades_asked.load(Ordering::SeqCst),
        asked
    );
}

#[tokio::test]
async fn a_failing_service_costs_a_counter_and_is_retried() {
    let services = start_services().await;
    let dir = TempDir::new("failures");
    let mut anchorer = new_anchorer(config(&services), &dir, true);
    let now = unix_now();

    // The authority refuses: the window is anchored with what answered.
    services.behaviour.tsa_refuses.store(true, Ordering::SeqCst);
    let record = anchorer
        .anchor_window(1, 4, &hashes(1, 4), now)
        .await
        .unwrap()
        .expect("the calendar answered");
    assert_eq!((record.ots.len(), record.tsa.len()), (1, 0));
    assert_eq!(anchorer.failures.tsa, 1);
    assert!(anchorer
        .last_error
        .as_ref()
        .unwrap()
        .contains("did not grant a time-stamp"));

    // The window is still due (a time-stamp is missing), but the authority
    // rests after its failure: no new request, no new failure.
    assert_eq!(anchorer.due_windows(4, now), vec![(1, 4)]);
    services
        .behaviour
        .tsa_refuses
        .store(false, Ordering::SeqCst);
    let record = anchorer
        .anchor_window(1, 4, &hashes(1, 4), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.tsa.len(), 0);
    assert_eq!(anchorer.failures.tsa, 1);
    // Later it is asked again, and the calendar is not asked twice.
    let later = now + MAX_BACKOFF_SECS + 1;
    let record = anchorer
        .anchor_window(1, 4, &hashes(1, 4), later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((record.ots.len(), record.tsa.len()), (1, 1));
    assert_eq!(
        services.behaviour.digests_received.load(Ordering::SeqCst),
        1
    );
    assert_eq!(anchorer.due_windows(4, later), vec![]);

    // A calendar that answers with something else, an authority that is
    // not there: nothing is stored, the window has no file.
    services
        .behaviour
        .calendar_garbage
        .store(true, Ordering::SeqCst);
    let mut broken = config(&services);
    broken.tsa_urls = vec!["http://127.0.0.1:9/tsr".to_string()];
    let other_dir = TempDir::new("nothing");
    let mut nothing = new_anchorer(broken, &other_dir, false);
    let outcome = nothing
        .anchor_window(1, 4, &hashes(1, 4), now)
        .await
        .unwrap();
    assert!(outcome.is_none());
    assert_eq!((nothing.failures.ots_submit, nothing.failures.tsa), (1, 1));
    assert!(nothing.store().windows().unwrap().is_empty());
    assert_eq!(nothing.due_windows(4, now), vec![(1, 4)]);
}

#[tokio::test]
async fn an_anchor_of_other_blocks_is_not_touched() {
    let services = start_services().await;
    let dir = TempDir::new("mismatch");
    let mut anchorer = new_anchorer(config(&services), &dir, false);
    let now = unix_now();
    anchorer
        .anchor_window(1, 4, &hashes(1, 4), now)
        .await
        .unwrap()
        .unwrap();
    let before = std::fs::read(dir.0.join(ANCHORS_DIR).join(file_name(1, 4))).unwrap();
    // The same window with other block hashes (another chain in the same
    // data directory): refused, file unchanged.
    let error = anchorer
        .anchor_window(1, 4, &hashes(101, 104), now)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("not touched"), "{error:#}");
    let after = std::fs::read(dir.0.join(ANCHORS_DIR).join(file_name(1, 4))).unwrap();
    assert_eq!(before, after);
    // The wrong number of hashes.
    assert!(anchorer
        .anchor_window(5, 8, &hashes(5, 7), now)
        .await
        .is_err());
}

#[tokio::test]
async fn start_height_and_the_limit_per_pass() {
    let services = start_services().await;
    let dir = TempDir::new("limits");
    let mut settings = config(&services);
    settings.max_windows_per_run = 2;
    let mut limited = new_anchorer(settings.clone(), &dir, false);
    let now = unix_now();
    // Five closed windows at tip 21; two per pass, newest first.
    assert_eq!(limited.due_windows(21, now), vec![(17, 20), (13, 16)]);
    limited
        .anchor_window(17, 20, &hashes(17, 20), now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(limited.due_windows(21, now), vec![(13, 16), (9, 12)]);

    // Windows that end below the start height are left alone.
    settings.start_height = 10;
    settings.max_windows_per_run = 10;
    let mut late = new_anchorer(settings.clone(), &dir, false);
    assert_eq!(late.due_windows(21, now), vec![(13, 16), (9, 12)]);

    // No service configured: nothing is due.
    settings.ots_calendars.clear();
    settings.tsa_urls.clear();
    assert_eq!(
        new_anchorer(settings, &dir, false).due_windows(21, now),
        vec![]
    );
}

#[test]
fn only_known_calendars_are_asked_for_an_upgrade() {
    let config = AnchorsConfig {
        ots_calendars: vec!["http://127.0.0.1:4000/".to_string()],
        ..AnchorsConfig::default()
    };
    for allowed in [
        "http://127.0.0.1:4000",
        "https://alice.btc.calendar.opentimestamps.org",
        "https://finney.calendar.eternitywall.com",
        "https://btc.calendar.catallaxy.com",
        "https://btc.calendar.catallaxy.com/",
    ] {
        assert!(upgrade_url_allowed(&config, allowed), "{allowed}");
    }
    for refused in [
        "http://alice.btc.calendar.opentimestamps.org",
        "https://calendar.opentimestamps.org.evil.example",
        "https://evilcalendar.opentimestamps.org",
        "https://127.0.0.1:4000",
        "http://127.0.0.1:4001",
        "http://metadata.internal/latest",
        "file:///etc/passwd",
    ] {
        assert!(!upgrade_url_allowed(&config, refused), "{refused}");
    }
}

#[test]
fn window_arithmetic_and_file_names() {
    assert_eq!(window_bounds(0, 600), Some((1, 600)));
    assert_eq!(window_bounds(1, 600), Some((601, 1200)));
    assert_eq!(window_bounds(7, 1), Some((8, 8)));
    assert_eq!(window_bounds(u64::MAX, 600), None);
    assert_eq!(window_bounds(0, 0), None);
    assert_eq!(
        file_name(601, 1200),
        "window-000000000601-000000001200.json"
    );
    assert_eq!(
        parse_file_name("window-000000000601-000000001200.json"),
        Some((601, 1200))
    );
    for bad in [
        "window-5-4.json",
        "window-0-4.json",
        "window-1-4.json.tmp",
        ".window-000000000001-000000000004.json.77.tmp",
        "other.json",
    ] {
        assert_eq!(parse_file_name(bad), None, "{bad}");
    }
}

#[test]
fn a_window_size_out_of_range_is_refused() {
    let dir = TempDir::new("size");
    for window_blocks in [0, anchor::MAX_WINDOW_BLOCKS + 1] {
        let config = AnchorsConfig {
            window_blocks,
            ..AnchorsConfig::default()
        };
        let network = AnchorNetwork {
            chain_id: "x".to_string(),
            fork_digest: FORK,
        };
        assert!(Anchorer::new(config, network, &dir.0, false).is_err());
    }
}

#[test]
fn the_configuration_defaults_to_off_with_public_services() {
    let config: AnchorsConfig = serde_json::from_str("{}").unwrap();
    assert_eq!(config, AnchorsConfig::default());
    assert!(!config.enabled);
    assert_eq!(config.window_blocks, 600);
    assert_eq!(config.ots_calendars.len(), 4);
    assert!(config
        .tsa_urls
        .contains(&"https://freetsa.org/tsr".to_string()));
    let config: AnchorsConfig =
        serde_json::from_str(r#"{"enabled": true, "window_blocks": 50, "tsa_urls": []}"#).unwrap();
    assert!(config.enabled);
    assert_eq!(config.window_blocks, 50);
    assert!(config.tsa_urls.is_empty());
    assert_eq!(config.ots_calendars.len(), 4);
}

/// The manual end-to-end check against the **real** public services, with
/// the default configuration. Not run by CI (it needs the network and
/// depends on free services):
/// `cargo test -p pqcd --lib anchors::tests::live -- --ignored --nocapture`.
/// It anchors one window of made-up block hashes, so nothing of a real
/// chain is sent.
#[tokio::test]
#[ignore = "talks to the public OpenTimestamps calendars and time-stamping authorities"]
async fn live_public_services_anchor_a_window() {
    let dir = TempDir::new("live");
    let mut anchorer = new_anchorer(AnchorsConfig::default(), &dir, false);
    let now = unix_now();
    let record = anchorer
        .anchor_window(1, 600, &hashes(1, 600), now)
        .await
        .unwrap()
        .expect("at least one public service answered");
    let root = anchor::window_root(1, &hashes(1, 600)).unwrap();
    let digest = anchor::window_digest(&FORK, 1, 600, &root);
    assert_eq!(record.digest.as_slice(), digest.as_slice());
    println!("window digest: {}", hex::encode(digest));
    for entry in &record.ots {
        let proof = DetachedProof::parse(entry.proof.as_slice()).unwrap();
        assert_eq!(proof.digest, digest);
        println!(
            "OpenTimestamps {}: {} bytes, complete: {}, pending at: {:?}",
            entry.calendar,
            entry.proof.as_slice().len(),
            proof.timestamp.is_complete(),
            proof
                .timestamp
                .pending()
                .iter()
                .map(|(_, uri)| uri.clone())
                .collect::<Vec<_>>()
        );
    }
    for entry in &record.tsa {
        let token = pqc_tsa::token::verify_timestamp(
            entry.token.as_slice(),
            pqc_tsa::ImprintAlg::Sha256,
            &digest,
            &[],
        )
        .expect("verifies offline");
        println!(
            "time-stamp {}: {} by {} ({}), certificate sha256 {}",
            entry.url,
            token.gen_time,
            token.signer_subject,
            token.signature_algorithm,
            pqc_tsa::token::hex(&token.signer_cert_sha256)
        );
    }
    println!(
        "failures: {:?}; last error: {:?}",
        anchorer.failures, anchorer.last_error
    );
    assert!(!record.ots.is_empty(), "no calendar answered");
    assert!(record.ots.iter().all(|o| !o.complete));
    assert!(!record.tsa.is_empty(), "no authority answered");
    // Bitcoin cannot have confirmed yet: asked, still pending.
    let summary = anchorer.upgrade_pending(now).await;
    println!("upgrade: {summary:?}");
    assert_eq!(summary.upgraded, 0);
}

/// A node reopened on its chain store holds in memory only the blocks above
/// its last checkpoint. Windows older than that must still be anchored: the
/// hashes come from disk (found on viper-testnet-7, where every window was
/// skipped after a restart).
#[test]
fn block_hashes_behind_a_checkpoint_are_read_from_disk() {
    use pqc_consensus::{AssemblyConfig, LocalProposer, LocalProposerConfig, RocksDbChainStore};
    use pqc_mempool::Mempool;
    use pqc_state::StateStore;
    use pqc_types::block::BlockHash;

    let anchor = BlockHash([0x11; 32]);
    let dir = std::env::temp_dir().join(format!(
        "pqcd-anchors-behind-checkpoint-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("rocksdb")).expect("temp dir");
    let mut live = StateStore::new();
    let mut pool = Mempool::new();
    let mut proposer = LocalProposer::new(
        [0xA1; 32],
        LocalProposerConfig {
            assembly: AssemblyConfig::default(),
            initial_prev_hash: anchor.clone(),
        },
    );
    let mut expected = Vec::new();
    {
        let mut disk =
            RocksDbChainStore::open(dir.join("rocksdb"), anchor.clone()).expect("chain store");
        for _ in 0..6 {
            let timestamp = 1_710_000_000 + live.block_height();
            let result = proposer
                .run_once(&mut live, &mut pool, timestamp)
                .expect("block");
            disk.append_block(&result, None).expect("append");
        }
        disk.write_trusted_checkpoint(&live).expect("checkpoint");
        for height in 1..=6 {
            expected.push(block_hash_at(&disk, height).expect("read").expect("held"));
        }
    }
    let disk = RocksDbChainStore::open(dir.join("rocksdb"), anchor).expect("reopen");
    assert!(
        disk.chain().get_metadata_by_height(2).is_none(),
        "the test needs block 2 to be out of the in-memory tail"
    );
    let read: Vec<[u8; 32]> = (1..=6)
        .map(|height| block_hash_at(&disk, height).expect("read").expect("held"))
        .collect();
    assert_eq!(read, expected);
    assert_eq!(block_hash_at(&disk, 7).expect("read"), None);
    drop(disk);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A service that keeps failing leaves recent windows partial. They must not
/// take every slot of every pass: windows never anchored go first (found on
/// viper-testnet-7, where FreeTSA refused and the four newest windows were
/// tried again each minute while the older ones waited).
#[tokio::test]
async fn windows_never_anchored_go_before_partial_ones() {
    let services = start_services().await;
    let dir = TempDir::new("partial-first");
    let mut settings = config(&services);
    settings.max_windows_per_run = 2;
    let mut anchorer = new_anchorer(settings, &dir, true);
    let now = unix_now();

    services.behaviour.tsa_refuses.store(true, Ordering::SeqCst);
    // Tip 16, windows of 4: four closed windows, two per pass.
    let first_pass = anchorer.due_windows(16, now);
    assert_eq!(first_pass, vec![(13, 16), (9, 12)]);
    for (first, last) in first_pass {
        let record = anchorer
            .anchor_window(first, last, &hashes(first, last), now)
            .await
            .unwrap()
            .expect("the calendar answered");
        assert_eq!(record.tsa.len(), 0);
    }
    // The two newest lack their time-stamp; the two older were never done.
    assert_eq!(anchorer.due_windows(16, now), vec![(5, 8), (1, 4)]);
}
