// SPDX-License-Identifier: BUSL-1.1
//! Real-time API (ADR-103): `GET /v1/events` (Server-Sent Events) and
//! `GET /v1/ws` (WebSocket) carry the same stream of committed blocks and
//! their transactions.
//!
//! One watcher task per node looks at the chain tip every
//! [`POLL_INTERVAL`], reads each new block from disk in height order and
//! publishes it on a broadcast channel. Every subscriber filters what it
//! receives on its own. The watcher only reads: it takes the node lock for
//! the time of one height read or one block read, and it never touches
//! consensus or commit code.
//!
//! The watcher starts with the first subscriber and stops at the first poll
//! that finds no subscriber left, so a node nobody listens to pays nothing.

use std::{
    collections::{HashMap, VecDeque},
    convert::Infallible,
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::Duration,
};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Json, Response,
    },
    Extension,
};
use pqc_consensus::StoredBlock;
use pqc_tx::{codec::encode_tx, compute_tx_hash};
use pqc_types::transaction::MsgType;
use tokio::sync::broadcast;

use super::SharedLiveNodeState;

/// How often the watcher looks at the chain tip.
pub(super) const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Blocks the broadcast channel holds for a slow subscriber.
const CHANNEL_CAPACITY: usize = 256;
/// Subscriptions one node serves at the same time.
pub(super) const MAX_SUBSCRIPTIONS: usize = 256;
/// Subscriptions one client address may hold at the same time.
pub(super) const MAX_SUBSCRIPTIONS_PER_IP: usize = 4;
/// How far back a subscriber may ask to resume, in blocks.
pub(super) const MAX_RESUME_BLOCKS: u64 = 100;
/// Heartbeat period: an SSE comment or a WebSocket ping.
const HEARTBEAT: Duration = Duration::from_secs(15);
/// Largest message a WebSocket client may send; the client need send none.
const MAX_CLIENT_MESSAGE: usize = 1024;

/// One committed block as the stream carries it: the `block` event and the
/// `tx` events of its transactions, already in JSON.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct CommittedBlock {
    pub height: u64,
    pub block: serde_json::Value,
    pub txs: Vec<TxInfo>,
}

/// One transaction of a committed block, with the raw fields filters match.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct TxInfo {
    pub hash: [u8; 32],
    pub sender: [u8; 32],
    pub event: serde_json::Value,
}

impl CommittedBlock {
    /// Build the events of a stored block. The transaction hash is computed
    /// the same way the list index computes it (`crate::list_index`).
    pub(super) fn from_stored(stored: &StoredBlock) -> Self {
        let b = &stored.block;
        let height = b.header.height;
        let block = serde_json::json!({
            "height": height,
            "block_hash": hex::encode(stored.metadata.block_hash.0),
            "proposer": hex::encode(&b.header.proposer),
            "timestamp": pqc_types::upgrade::timestamp_unix_secs(b.header.timestamp),
            "tx_count": b.tx_hashes.len(),
            "tx_hashes": b.tx_hashes.iter().map(|h| hex::encode(h.0)).collect::<Vec<_>>(),
            "rules_version": b.header.header_version,
        });
        let txs = stored
            .included_transactions
            .iter()
            .enumerate()
            .filter_map(|(index, tx)| {
                let hash = compute_tx_hash(&encode_tx(tx).ok()?);
                Some(tx_info(
                    height,
                    index,
                    hash,
                    tx.sender.0,
                    tx.msg_type as u16,
                ))
            })
            .collect();
        Self { height, block, txs }
    }
}

/// The `tx` event of one transaction.
pub(super) fn tx_info(
    height: u64,
    index: usize,
    hash: [u8; 32],
    sender: [u8; 32],
    msg_type: u16,
) -> TxInfo {
    TxInfo {
        hash,
        sender,
        event: serde_json::json!({
            "tx_hash": hex::encode(hash),
            "block_height": height,
            "tx_index": index,
            "sender": hex::encode(sender),
            "msg_type": msg_type,
            "op_type": MsgType::from_u16(msg_type).map(|m| format!("{m:?}")),
        }),
    }
}

/// Where the stream reads the chain: the node in production, a fake in
/// tests.
pub(super) trait ChainSource: Clone + Send + Sync + 'static {
    /// Height of the latest committed block.
    fn tip(&self) -> impl Future<Output = u64> + Send;
    /// The committed block at `height`, if the node has it.
    fn block(&self, height: u64) -> impl Future<Output = Option<Arc<CommittedBlock>>> + Send;
}

impl ChainSource for SharedLiveNodeState {
    fn tip(&self) -> impl Future<Output = u64> + Send {
        let state = self.clone();
        async move { state.lock().await.state.block_height() }
    }

    fn block(&self, height: u64) -> impl Future<Output = Option<Arc<CommittedBlock>>> + Send {
        let state = self.clone();
        async move {
            let stored = {
                let guard = state.lock().await;
                guard.disk.read_stored_block_at_height(height)
            };
            match stored {
                Ok(Some(stored)) => Some(Arc::new(CommittedBlock::from_stored(&stored))),
                _ => None,
            }
        }
    }
}

// ── Hub: channel, watcher lifecycle, subscription limits ────────────────

#[derive(Default)]
struct HubInner {
    watcher_running: bool,
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// The shared part of the stream of one node.
pub(super) struct EventHub {
    sender: broadcast::Sender<Arc<CommittedBlock>>,
    inner: StdMutex<HubInner>,
    poll: Duration,
}

/// Why a subscription was refused.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refused {
    NodeFull,
    AddressFull,
}

/// A held subscription slot; dropping it frees the slot.
pub(super) struct Permit {
    hub: Arc<EventHub>,
    ip: IpAddr,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut inner = self.hub.lock_inner();
        inner.total = inner.total.saturating_sub(1);
        if let Some(n) = inner.per_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                inner.per_ip.remove(&self.ip);
            }
        }
    }
}

impl EventHub {
    pub(super) fn new() -> Arc<Self> {
        Self::with_poll(POLL_INTERVAL)
    }

    pub(super) fn with_poll(poll: Duration) -> Arc<Self> {
        let (sender, _) = broadcast::channel(CHANNEL_CAPACITY);
        Arc::new(Self {
            sender,
            inner: StdMutex::new(HubInner::default()),
            poll,
        })
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, HubInner> {
        // A panic while holding this lock leaves plain counters behind;
        // they stay usable.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Take a subscription slot for `ip`.
    pub(super) fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Permit, Refused> {
        let mut inner = self.lock_inner();
        if inner.total >= MAX_SUBSCRIPTIONS {
            return Err(Refused::NodeFull);
        }
        let held = inner.per_ip.get(&ip).copied().unwrap_or(0);
        if held >= MAX_SUBSCRIPTIONS_PER_IP {
            return Err(Refused::AddressFull);
        }
        inner.total += 1;
        inner.per_ip.insert(ip, held + 1);
        Ok(Permit {
            hub: Arc::clone(self),
            ip,
        })
    }

    /// Subscribe to the channel and make sure the watcher runs. The
    /// receiver exists before the watcher can stop, so no block is lost
    /// between the two. `tip` is the height the caller read just before: a
    /// watcher started here publishes every block above it.
    pub(super) fn subscribe<S: ChainSource>(
        self: &Arc<Self>,
        source: &S,
        tip: u64,
    ) -> broadcast::Receiver<Arc<CommittedBlock>> {
        let mut inner = self.lock_inner();
        let rx = self.sender.subscribe();
        if !inner.watcher_running {
            inner.watcher_running = true;
            tokio::spawn(run_watcher(Arc::clone(self), source.clone(), tip));
        }
        rx
    }

    /// True, and the watcher marked stopped, when nobody listens.
    fn stop_if_idle(&self) -> bool {
        let mut inner = self.lock_inner();
        if self.sender.receiver_count() == 0 {
            inner.watcher_running = false;
            true
        } else {
            false
        }
    }
}

/// The watcher: publish every block above `last`, in height order, without
/// gaps. A block the node reports but cannot read yet is retried at the
/// next poll.
async fn run_watcher<S: ChainSource>(hub: Arc<EventHub>, source: S, mut last: u64) {
    loop {
        tokio::time::sleep(hub.poll).await;
        if hub.stop_if_idle() {
            return;
        }
        let tip = source.tip().await;
        while last < tip {
            let next = last + 1;
            let Some(block) = source.block(next).await else {
                break;
            };
            // No receiver is not an error: the next poll stops the watcher.
            let _ = hub.sender.send(block);
            last = next;
            tokio::task::yield_now().await;
        }
    }
}

// ── Filters ──────────────────────────────────────────────────────────────

/// What one subscriber asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Filter {
    pub blocks: bool,
    pub txs: bool,
    pub sender: Option<[u8; 32]>,
    pub tx: Option<[u8; 32]>,
    /// First height to send, read from `?from_height=` or `Last-Event-ID`.
    pub from_height: Option<u64>,
}

const KNOWN_PARAMS: &[&str] = &["types", "sender", "tx", "from_height"];

fn parse_hash(raw: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw).map_err(|_| format!("{what} must be 64 hex characters"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("{what} must be 64 hex characters"))
}

/// Parse the query and the `Last-Event-ID` header. Unknown parameters are
/// refused, as on the list endpoints. `Last-Event-ID` names the last height
/// the client received, so the stream resumes at the next one; it wins over
/// `from_height`.
pub(super) fn parse_filter(
    query: &HashMap<String, String>,
    last_event_id: Option<&str>,
) -> Result<Filter, String> {
    for key in query.keys() {
        if !KNOWN_PARAMS.contains(&key.as_str()) {
            return Err(format!(
                "unknown parameter {key:?}; known: {}",
                KNOWN_PARAMS.join(", ")
            ));
        }
    }
    let (mut blocks, mut txs) = (true, true);
    if let Some(raw) = query.get("types") {
        blocks = false;
        txs = false;
        for kind in raw.split(',').map(str::trim) {
            match kind {
                "block" => blocks = true,
                "tx" => txs = true,
                other => return Err(format!("unknown type {other:?}; known: block, tx")),
            }
        }
    }
    let sender = query
        .get("sender")
        .map(|s| parse_hash(s, "sender"))
        .transpose()?;
    let tx = query.get("tx").map(|s| parse_hash(s, "tx")).transpose()?;
    let from_height = match last_event_id {
        Some(id) => Some(
            id.trim()
                .parse::<u64>()
                .map_err(|_| "Last-Event-ID must be a block height".to_string())?
                .saturating_add(1),
        ),
        None => query
            .get("from_height")
            .map(|h| {
                h.parse::<u64>()
                    .map_err(|_| "from_height must be a number".to_string())
            })
            .transpose()?,
    };
    Ok(Filter {
        blocks,
        txs,
        sender,
        tx,
        from_height,
    })
}

// ── Subscription ─────────────────────────────────────────────────────────

/// One item a subscriber sends.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Outgoing {
    /// A `block` or `tx` event; `id` is the block height on the last event
    /// of a block, so a client that resumes from it misses nothing.
    Event {
        name: &'static str,
        id: Option<u64>,
        data: serde_json::Value,
    },
    /// The subscriber fell behind the channel; `missed` blocks were dropped.
    Lagged { missed: u64 },
    /// The node is shutting down.
    End,
}

impl Outgoing {
    /// The WebSocket text frame of this item.
    pub(super) fn to_ws_json(&self) -> Option<String> {
        let value = match self {
            Self::Event { name, id, data } => {
                serde_json::json!({ "event": name, "id": id, "data": data })
            }
            Self::Lagged { missed } => {
                serde_json::json!({ "event": "lagged", "data": { "missed": missed } })
            }
            Self::End => return None,
        };
        Some(value.to_string())
    }

    fn to_sse(&self) -> Option<Event> {
        match self {
            Self::Event { name, id, data } => {
                let event = Event::default().event(*name).data(data.to_string());
                Some(match id {
                    Some(id) => event.id(id.to_string()),
                    None => event,
                })
            }
            Self::Lagged { missed } => Some(
                Event::default()
                    .event("lagged")
                    .data(serde_json::json!({ "missed": missed }).to_string()),
            ),
            Self::End => None,
        }
    }
}

/// The state of one subscriber: its receiver, its filter, the events of
/// the current block not yet sent, and the last height it sent, which lets
/// it fill from disk a block the watcher published before this subscriber
/// caught up.
pub(super) struct Subscription<S: ChainSource> {
    rx: broadcast::Receiver<Arc<CommittedBlock>>,
    source: S,
    filter: Filter,
    pending: VecDeque<Outgoing>,
    last_sent: Option<u64>,
}

impl<S: ChainSource> Subscription<S> {
    /// Subscribe, then replay from `filter.from_height` up to the tip.
    /// Refused when the resume point is more than [`MAX_RESUME_BLOCKS`]
    /// behind the tip.
    pub(super) async fn start(
        hub: &Arc<EventHub>,
        source: S,
        filter: Filter,
    ) -> Result<Self, String> {
        let tip = source.tip().await;
        let rx = hub.subscribe(&source, tip);
        let mut sub = Self {
            rx,
            source,
            filter,
            pending: VecDeque::new(),
            last_sent: None,
        };
        if let Some(from) = sub.filter.from_height {
            if tip.saturating_sub(from) >= MAX_RESUME_BLOCKS {
                return Err(format!(
                    "can resume at most {MAX_RESUME_BLOCKS} blocks back: the tip is {tip}"
                ));
            }
            let from = from.max(1);
            sub.last_sent = Some(from - 1);
            sub.fill_to(tip).await;
        }
        Ok(sub)
    }

    /// Queue the blocks after `last_sent` up to `height`, read from disk.
    async fn fill_to(&mut self, height: u64) {
        let Some(last) = self.last_sent else {
            return;
        };
        let from = last
            .saturating_add(1)
            .max(height.saturating_sub(MAX_RESUME_BLOCKS));
        for h in from..=height {
            if let Some(block) = self.source.block(h).await {
                self.queue(&block);
            }
        }
        if height > last {
            self.last_sent = Some(height);
        }
    }

    /// Queue the events of one block that pass the filter.
    fn queue(&mut self, block: &CommittedBlock) {
        let start = self.pending.len();
        if self.filter.txs {
            for tx in &block.txs {
                if self.filter.sender.is_some_and(|s| s != tx.sender)
                    || self.filter.tx.is_some_and(|t| t != tx.hash)
                {
                    continue;
                }
                self.pending.push_back(Outgoing::Event {
                    name: "tx",
                    id: None,
                    data: tx.event.clone(),
                });
            }
        }
        if self.filter.blocks {
            // The block event goes first, its transactions after it.
            self.pending.insert(
                start,
                Outgoing::Event {
                    name: "block",
                    id: None,
                    data: block.block.clone(),
                },
            );
        }
        if self.pending.len() > start {
            if let Some(Outgoing::Event { id, .. }) = self.pending.back_mut() {
                *id = Some(block.height);
            }
        }
    }

    /// The next item to send. Waits for the next block when nothing is
    /// queued.
    pub(super) async fn next(&mut self) -> Outgoing {
        loop {
            if let Some(item) = self.pending.pop_front() {
                return item;
            }
            match self.rx.recv().await {
                Ok(block) => {
                    if let Some(last) = self.last_sent {
                        if block.height <= last {
                            continue;
                        }
                        // The watcher was ahead of the replay: fill the gap.
                        self.fill_to(block.height - 1).await;
                    }
                    self.queue(&block);
                    self.last_sent = Some(block.height);
                }
                Err(broadcast::error::RecvError::Lagged(missed)) => {
                    // The client is told; no disk fill after a lag.
                    self.last_sent = None;
                    return Outgoing::Lagged { missed };
                }
                Err(broadcast::error::RecvError::Closed) => return Outgoing::End,
            }
        }
    }
}

// ── HTTP handlers ────────────────────────────────────────────────────────

fn error(status: StatusCode, code: &str, message: String) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": { "code": code, "message": message } })),
    )
        .into_response()
}

/// Admission shared by both endpoints: filter, client address, slot.
async fn open(
    state: &SharedLiveNodeState,
    hub: &Arc<EventHub>,
    peer: SocketAddr,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<(Permit, Subscription<SharedLiveNodeState>), Response> {
    let last_event_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
    let filter = parse_filter(query, last_event_id)
        .map_err(|m| error(StatusCode::BAD_REQUEST, "INVALID_QUERY", m))?;
    let header = state.lock().await.rate_limit.client_ip_header.clone();
    let ip = super::tx_submit::client_ip(header.as_deref(), headers, peer.ip());
    let permit = hub.admit(ip).map_err(|refused| {
        let message = match refused {
            Refused::NodeFull => format!("the node serves at most {MAX_SUBSCRIPTIONS} streams"),
            Refused::AddressFull => {
                format!("at most {MAX_SUBSCRIPTIONS_PER_IP} streams per client address")
            }
        };
        error(StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED", message)
    })?;
    let sub = Subscription::start(hub, state.clone(), filter)
        .await
        .map_err(|m| error(StatusCode::BAD_REQUEST, "INVALID_QUERY", m))?;
    Ok((permit, sub))
}

/// `GET /v1/events` — the stream as Server-Sent Events. After a `lagged`
/// event the stream ends; the client reconnects with `Last-Event-ID`.
pub(super) async fn handle_events(
    State(state): State<SharedLiveNodeState>,
    Extension(hub): Extension<Arc<EventHub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let (permit, sub) = match open(&state, &hub, peer, &headers, &query).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    // `done` ends the stream after a lagged event.
    let stream =
        futures::stream::unfold((sub, permit, false), |(mut sub, permit, done)| async move {
            if done {
                return None;
            }
            let item = sub.next().await;
            let lagged = matches!(item, Outgoing::Lagged { .. });
            let event = item.to_sse()?;
            Some((Ok::<Event, Infallible>(event), (sub, permit, lagged)))
        });
    Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(HEARTBEAT))
        .into_response()
}

/// `GET /v1/ws` — the stream over a WebSocket. After a `lagged` message the
/// stream goes on with the next block.
pub(super) async fn handle_ws(
    State(state): State<SharedLiveNodeState>,
    Extension(hub): Extension<Arc<EventHub>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    ws: WebSocketUpgrade,
) -> Response {
    let (permit, sub) = match open(&state, &hub, peer, &headers, &query).await {
        Ok(opened) => opened,
        Err(response) => return response,
    };
    ws.max_message_size(MAX_CLIENT_MESSAGE)
        .max_frame_size(MAX_CLIENT_MESSAGE)
        .on_upgrade(move |socket| serve_ws(socket, sub, permit))
}

async fn serve_ws(
    mut socket: WebSocket,
    mut sub: Subscription<SharedLiveNodeState>,
    _permit: Permit,
) {
    let mut heartbeat = tokio::time::interval(HEARTBEAT);
    heartbeat.tick().await;
    loop {
        tokio::select! {
            item = sub.next() => {
                let Some(text) = item.to_ws_json() else { break };
                if socket.send(Message::Text(text.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => match incoming {
                // Anything the client sends within the size limit is ignored;
                // a close, an error or an oversized message ends the stream.
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
            _ = heartbeat.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A chain whose tip the test moves; block `h` has `h % 3` transactions.
    #[derive(Clone, Default)]
    struct FakeChain {
        tip: Arc<AtomicU64>,
        missing: Arc<AtomicU64>,
    }

    fn fake_block(height: u64) -> CommittedBlock {
        let txs = (0..height % 3)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..8].copy_from_slice(&height.to_be_bytes());
                hash[31] = i as u8;
                tx_info(height, i as usize, hash, [i as u8; 32], 1)
            })
            .collect();
        CommittedBlock {
            height,
            block: serde_json::json!({ "height": height }),
            txs,
        }
    }

    impl ChainSource for FakeChain {
        fn tip(&self) -> impl Future<Output = u64> + Send {
            let tip = self.tip.load(Ordering::SeqCst);
            async move { tip }
        }
        fn block(&self, height: u64) -> impl Future<Output = Option<Arc<CommittedBlock>>> + Send {
            let ok = height <= self.tip.load(Ordering::SeqCst)
                && height != self.missing.load(Ordering::SeqCst);
            async move { ok.then(|| Arc::new(fake_block(height))) }
        }
    }

    fn all() -> Filter {
        parse_filter(&HashMap::new(), None).unwrap()
    }

    fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    async fn next_event(
        sub: &mut Subscription<FakeChain>,
    ) -> (String, Option<u64>, serde_json::Value) {
        match tokio::time::timeout(Duration::from_secs(5), sub.next())
            .await
            .unwrap()
        {
            Outgoing::Event { name, id, data } => (name.to_string(), id, data),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn filter_defaults_and_types() {
        let f = all();
        assert!(f.blocks && f.txs && f.sender.is_none() && f.tx.is_none());
        let f = parse_filter(&q(&[("types", "tx")]), None).unwrap();
        assert!(!f.blocks && f.txs);
        let f = parse_filter(&q(&[("types", "block, tx")]), None).unwrap();
        assert!(f.blocks && f.txs);
        assert!(parse_filter(&q(&[("types", "blocks")]), None).is_err());
        assert!(parse_filter(&q(&[("types", "")]), None).is_err());
    }

    #[test]
    fn filter_refuses_unknown_and_bad_values() {
        let e = parse_filter(&q(&[("limit", "5")]), None).unwrap_err();
        assert!(e.contains("unknown parameter"));
        assert!(parse_filter(&q(&[("sender", "abcd")]), None).is_err());
        assert!(parse_filter(&q(&[("tx", &"zz".repeat(32))]), None).is_err());
        assert!(parse_filter(&q(&[("from_height", "x")]), None).is_err());
        assert!(parse_filter(&HashMap::new(), Some("nope")).is_err());
        let hex = "ab".repeat(32);
        let f = parse_filter(&q(&[("sender", &hex), ("tx", &hex)]), None).unwrap();
        assert_eq!(f.sender, Some([0xab; 32]));
        assert_eq!(f.tx, Some([0xab; 32]));
    }

    #[test]
    fn last_event_id_wins_and_resumes_after_it() {
        let f = parse_filter(&q(&[("from_height", "3")]), None).unwrap();
        assert_eq!(f.from_height, Some(3));
        let f = parse_filter(&q(&[("from_height", "3")]), Some("41")).unwrap();
        assert_eq!(f.from_height, Some(42));
    }

    #[test]
    fn event_json_shapes() {
        let tx = tx_info(7, 1, [1; 32], [2; 32], 1);
        assert_eq!(tx.event["tx_hash"], hex::encode([1u8; 32]));
        assert_eq!(tx.event["block_height"], 7);
        assert_eq!(tx.event["tx_index"], 1);
        assert_eq!(tx.event["sender"], hex::encode([2u8; 32]));
        assert!(tx.event["op_type"].is_string());
        let out = Outgoing::Event {
            name: "tx",
            id: Some(7),
            data: tx.event,
        };
        let ws: serde_json::Value = serde_json::from_str(&out.to_ws_json().unwrap()).unwrap();
        assert_eq!(ws["event"], "tx");
        assert_eq!(ws["id"], 7);
        let lag: serde_json::Value =
            serde_json::from_str(&Outgoing::Lagged { missed: 3 }.to_ws_json().unwrap()).unwrap();
        assert_eq!(lag["event"], "lagged");
        assert_eq!(lag["data"]["missed"], 3);
        assert!(Outgoing::End.to_ws_json().is_none());
    }

    #[test]
    fn limits_per_ip_and_release_on_drop() {
        let hub = EventHub::new();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..MAX_SUBSCRIPTIONS_PER_IP)
            .map(|_| hub.admit(ip).unwrap())
            .collect();
        assert_eq!(hub.admit(ip).err(), Some(Refused::AddressFull));
        assert!(hub.admit("192.0.2.2".parse().unwrap()).is_ok());
        drop(held);
        assert!(hub.admit(ip).is_ok());
    }

    #[test]
    fn limits_per_node() {
        let hub = EventHub::new();
        let held: Vec<_> = (0..MAX_SUBSCRIPTIONS)
            .map(|i| {
                hub.admit(IpAddr::from([10, 0, (i / 250) as u8, (i % 250) as u8]))
                    .unwrap()
            })
            .collect();
        assert_eq!(
            hub.admit("192.0.2.9".parse().unwrap()).err(),
            Some(Refused::NodeFull)
        );
        drop(held);
    }

    #[tokio::test]
    async fn watcher_emits_every_block_in_order_without_gaps() {
        let chain = FakeChain::default();
        chain.tip.store(10, Ordering::SeqCst);
        let hub = EventHub::with_poll(Duration::from_millis(10));
        let filter = parse_filter(&q(&[("types", "block")]), None).unwrap();
        let mut sub = Subscription::start(&hub, chain.clone(), filter)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        // Three blocks arrive between two polls.
        chain.tip.store(13, Ordering::SeqCst);
        for expected in 11..=13 {
            let (name, id, data) = next_event(&mut sub).await;
            assert_eq!(name, "block");
            assert_eq!(id, Some(expected));
            assert_eq!(data["height"], expected);
        }
    }

    #[tokio::test]
    async fn watcher_retries_a_block_it_cannot_read_yet() {
        let chain = FakeChain::default();
        chain.tip.store(5, Ordering::SeqCst);
        chain.missing.store(6, Ordering::SeqCst);
        let hub = EventHub::with_poll(Duration::from_millis(10));
        let filter = parse_filter(&q(&[("types", "block")]), None).unwrap();
        let mut sub = Subscription::start(&hub, chain.clone(), filter)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        chain.tip.store(7, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        chain.missing.store(0, Ordering::SeqCst);
        assert_eq!(next_event(&mut sub).await.1, Some(6));
        assert_eq!(next_event(&mut sub).await.1, Some(7));
    }

    #[tokio::test]
    async fn tx_events_follow_their_block_and_filters_apply() {
        let chain = FakeChain::default();
        chain.tip.store(4, Ordering::SeqCst);
        let hub = EventHub::with_poll(Duration::from_millis(10));
        let mut sub = Subscription::start(&hub, chain.clone(), all())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        chain.tip.store(5, Ordering::SeqCst); // 5 % 3 = 2 transactions
        let (n1, id1, _) = next_event(&mut sub).await;
        let (n2, id2, t1) = next_event(&mut sub).await;
        let (n3, id3, t2) = next_event(&mut sub).await;
        assert_eq!(
            (n1.as_str(), n2.as_str(), n3.as_str()),
            ("block", "tx", "tx")
        );
        // Only the last event of a block carries its height as id.
        assert_eq!((id1, id2, id3), (None, None, Some(5)));
        assert_eq!(
            (t1["tx_index"].clone(), t2["tx_index"].clone()),
            (0.into(), 1.into())
        );

        // Sender filter: only transactions with sender [1; 32].
        let sender = hex::encode([1u8; 32]);
        let filter = parse_filter(&q(&[("types", "tx"), ("sender", &sender)]), None).unwrap();
        let mut sub = Subscription::start(&hub, chain.clone(), filter)
            .await
            .unwrap();
        chain.tip.store(8, Ordering::SeqCst); // 6: none, 7: one (index 0), 8: two
        let (name, id, data) = next_event(&mut sub).await;
        assert_eq!((name.as_str(), id), ("tx", Some(8)));
        assert_eq!(data["sender"], sender);
    }

    #[tokio::test]
    async fn resume_replays_from_disk_and_refuses_too_far_back() {
        let chain = FakeChain::default();
        chain.tip.store(200, Ordering::SeqCst);
        let hub = EventHub::with_poll(Duration::from_millis(10));
        let filter = parse_filter(&q(&[("types", "block")]), Some("197")).unwrap();
        let mut sub = Subscription::start(&hub, chain.clone(), filter)
            .await
            .unwrap();
        assert_eq!(next_event(&mut sub).await.1, Some(198));
        assert_eq!(next_event(&mut sub).await.1, Some(199));
        assert_eq!(next_event(&mut sub).await.1, Some(200));
        chain.tip.store(201, Ordering::SeqCst);
        assert_eq!(next_event(&mut sub).await.1, Some(201));

        let far = parse_filter(&q(&[("from_height", "50")]), None).unwrap();
        assert!(Subscription::start(&hub, chain.clone(), far).await.is_err());
    }

    #[tokio::test]
    async fn slow_subscriber_gets_lagged() {
        let chain = FakeChain::default();
        let hub = EventHub::with_poll(Duration::from_millis(5));
        let mut sub = Subscription::start(&hub, chain.clone(), all())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        chain
            .tip
            .store(CHANNEL_CAPACITY as u64 + 20, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let first = tokio::time::timeout(Duration::from_secs(5), sub.next())
            .await
            .unwrap();
        assert!(matches!(first, Outgoing::Lagged { missed } if missed >= 20));
    }

    #[tokio::test]
    async fn watcher_stops_without_subscribers() {
        let chain = FakeChain::default();
        let hub = EventHub::with_poll(Duration::from_millis(5));
        let sub = Subscription::start(&hub, chain.clone(), all())
            .await
            .unwrap();
        assert!(hub.lock_inner().watcher_running);
        drop(sub);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!hub.lock_inner().watcher_running);
    }
}
