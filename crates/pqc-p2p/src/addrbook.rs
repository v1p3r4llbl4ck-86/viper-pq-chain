// SPDX-License-Identifier: BUSL-1.1
//! The address book: peers this node has heard of, kept across restarts —
//! ADR-106.
//!
//! Peers enter it from three places: the bootstrap list (once Identify has
//! told their listen addresses), Identify on any connection (the peer's own
//! listen addresses) and Kademlia random walks (addresses other peers
//! report). Nothing else writes to it.
//!
//! **Buckets.** Every entry belongs to the [`NetGroup`] of its *source*:
//! the /16 (IPv4) or /32 (IPv6) of the connection the advertisement came
//! over, or, for a Kademlia result, of the advertised address itself. A
//! bucket holds at most `bucket_cap` entries and the whole book at most
//! `max_entries`, so one source — or one hosting provider — cannot fill the
//! book with addresses of its choosing (SPEC-P2P-002 §3a.6, "address book
//! rate-limit"). A full bucket makes room only by dropping an entry that
//! never worked or keeps failing; entries that connected stay.
//!
//! **Ageing.** A dial that fails counts against the entry; after
//! [`MAX_FAILURES`] failures in a row it is dropped. An entry neither seen
//! nor connected for [`STALE_AFTER_SECS`] is dropped too. Between failures
//! the entry backs off exponentially, so a dead address costs one dial per
//! back-off period, not one per tick.
//!
//! **Anchors.** The last few outbound peers that were up when the book was
//! saved; they are dialled first at the next start (the "anchor
//! connections" of Bitcoin Core: a restart does not hand the choice of
//! peers to whoever answers first).
//!
//! **Bans.** A banned peer is removed and refused until the ban ends; bans
//! are saved with the book so a restart does not lift them.
//!
//! The file (`p2p-addrbook.json` in the data directory) is plain JSON,
//! written to a temporary file, synced and renamed over the old one: a crash
//! mid-write leaves the previous book, never half of one. A file that does
//! not parse is set aside (`.corrupt`) and the book starts empty.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use libp2p::{multiaddr::Protocol, Multiaddr, PeerId};
use serde::{Deserialize, Serialize};

use crate::limits::NetGroup;

/// File name of the address book inside the node's data directory.
pub const ADDRBOOK_FILE: &str = "p2p-addrbook.json";
/// Addresses kept per peer.
pub const MAX_ADDRS_PER_PEER: usize = 4;
/// Failed dials in a row after which an entry is dropped.
pub const MAX_FAILURES: u32 = 5;
/// An entry neither seen nor connected for this long is dropped (7 days).
pub const STALE_AFTER_SECS: u64 = 7 * 24 * 3600;
/// First back-off after a failed dial; it doubles with every failure.
pub const BACKOFF_BASE_SECS: u64 = 30;
/// Longest back-off.
pub const BACKOFF_MAX_SECS: u64 = 3600;
/// Format version of the file.
const FILE_VERSION: u32 = 1;

/// Where an entry was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A configured bootstrap peer.
    Bootstrap,
    /// The peer's own Identify message.
    Identify,
    /// A Kademlia lookup result.
    Kademlia,
}

/// One peer in the book.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Dialable addresses, best first, without a `/p2p/` suffix.
    pub addrs: Vec<Multiaddr>,
    pub source: Source,
    /// The bucket the entry counts against.
    pub bucket: NetGroup,
    /// Unix seconds.
    pub first_seen: u64,
    pub last_seen: u64,
    pub last_success: Option<u64>,
    pub last_attempt: Option<u64>,
    /// Failed dials since the last success.
    pub failures: u32,
}

impl Entry {
    /// Seconds to wait after the last attempt before dialling again.
    fn backoff_secs(&self) -> u64 {
        if self.failures == 0 {
            return 0;
        }
        BACKOFF_BASE_SECS
            .saturating_mul(1u64 << self.failures.min(16))
            .min(BACKOFF_MAX_SECS)
    }

    /// Whether the entry may be dialled at `now`.
    fn due(&self, now: u64) -> bool {
        match self.last_attempt {
            None => true,
            Some(t) => now.saturating_sub(t) >= self.backoff_secs(),
        }
    }

    /// Lower is a better candidate to drop.
    fn keep_rank(&self) -> (bool, u32, u64) {
        (
            self.last_success.is_some(),
            u32::MAX - self.failures,
            self.last_seen,
        )
    }
}

/// What [`AddrBook::insert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inserted {
    /// A new entry.
    New,
    /// An existing entry, its addresses merged.
    Updated,
    /// Refused: banned, no address, or the bucket and the book are full of
    /// entries worth more than this one.
    Refused,
}

/// The address book.
#[derive(Debug, Clone)]
pub struct AddrBook {
    entries: HashMap<PeerId, Entry>,
    anchors: Vec<(PeerId, Vec<Multiaddr>)>,
    banned: HashMap<PeerId, u64>,
    max_entries: usize,
    bucket_cap: usize,
    max_anchors: usize,
    dirty: bool,
}

/// Strip a trailing `/p2p/<id>` so the address can be paired with any
/// PeerId given separately.
pub fn without_p2p(addr: &Multiaddr) -> Multiaddr {
    addr.iter()
        .filter(|p| !matches!(p, Protocol::P2p(_)))
        .collect()
}

impl AddrBook {
    pub fn new(max_entries: usize, bucket_cap: usize, max_anchors: usize) -> Self {
        Self {
            entries: HashMap::new(),
            anchors: Vec::new(),
            banned: HashMap::new(),
            max_entries: max_entries.max(1),
            bucket_cap: bucket_cap.max(1),
            max_anchors,
            dirty: false,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, peer: &PeerId) -> Option<&Entry> {
        self.entries.get(peer)
    }

    /// Entries in `bucket`.
    pub fn bucket_len(&self, bucket: NetGroup) -> usize {
        self.entries.values().filter(|e| e.bucket == bucket).count()
    }

    /// Whether the book changed since the last save.
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Whether `peer` is banned at `now`.
    pub fn is_banned(&self, peer: &PeerId, now: u64) -> bool {
        self.banned.get(peer).is_some_and(|until| *until > now)
    }

    /// Peers banned at `now`, with the unix second their ban ends.
    pub fn bans(&self, now: u64) -> impl Iterator<Item = (&PeerId, u64)> {
        self.banned
            .iter()
            .filter(move |(_, until)| **until > now)
            .map(|(p, u)| (p, *u))
    }

    /// Ban `peer` until `until` (unix seconds): it leaves the book and the
    /// anchors.
    pub fn ban(&mut self, peer: PeerId, until: u64) {
        self.entries.remove(&peer);
        self.anchors.retain(|(p, _)| *p != peer);
        self.banned.insert(peer, until);
        self.dirty = true;
    }

    /// Add or refresh `peer`. `addrs` must already be filtered for
    /// dialability by the caller (`limits::is_dialable`); a `/p2p/` suffix
    /// is stripped here. `bucket` is the group of the source.
    pub fn insert(
        &mut self,
        peer: PeerId,
        addrs: &[Multiaddr],
        source: Source,
        bucket: NetGroup,
        now: u64,
    ) -> Inserted {
        if self.is_banned(&peer, now) {
            return Inserted::Refused;
        }
        let mut clean: Vec<Multiaddr> = Vec::new();
        for a in addrs {
            let a = without_p2p(a);
            if !clean.contains(&a) {
                clean.push(a);
            }
            if clean.len() == MAX_ADDRS_PER_PEER {
                break;
            }
        }
        if clean.is_empty() {
            return Inserted::Refused;
        }
        if let Some(e) = self.entries.get_mut(&peer) {
            // Known peer: merge, newest first, keep the bucket it was first
            // counted in (re-advertising from elsewhere moves nothing).
            let mut merged = clean;
            for a in e.addrs.drain(..) {
                if !merged.contains(&a) {
                    merged.push(a);
                }
            }
            merged.truncate(MAX_ADDRS_PER_PEER);
            e.addrs = merged;
            e.last_seen = now;
            if source == Source::Bootstrap {
                e.source = Source::Bootstrap;
            }
            self.dirty = true;
            return Inserted::Updated;
        }
        if self.bucket_len(bucket) >= self.bucket_cap && !self.evict_from(Some(bucket)) {
            return Inserted::Refused;
        }
        if self.entries.len() >= self.max_entries && !self.evict_from(None) {
            return Inserted::Refused;
        }
        self.entries.insert(
            peer,
            Entry {
                addrs: clean,
                source,
                bucket,
                first_seen: now,
                last_seen: now,
                last_success: None,
                last_attempt: None,
                failures: 0,
            },
        );
        self.dirty = true;
        Inserted::New
    }

    /// Drop the least valuable entry of `bucket` (or of the whole book) to
    /// make room. Only an entry that never connected, or that is failing
    /// now, is given up; `false` when there is none.
    fn evict_from(&mut self, bucket: Option<NetGroup>) -> bool {
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| bucket.is_none_or(|b| e.bucket == b))
            .filter(|(_, e)| e.source != Source::Bootstrap)
            .filter(|(_, e)| e.last_success.is_none() || e.failures > 0)
            .min_by_key(|(_, e)| e.keep_rank())
            .map(|(p, _)| *p);
        match victim {
            Some(p) => {
                self.entries.remove(&p);
                self.dirty = true;
                true
            }
            None => false,
        }
    }

    /// A dial to `peer` is starting.
    pub fn record_attempt(&mut self, peer: &PeerId, now: u64) {
        if let Some(e) = self.entries.get_mut(peer) {
            e.last_attempt = Some(now);
            self.dirty = true;
        }
    }

    /// An outbound connection to `peer` at `addr` was established.
    pub fn record_success(&mut self, peer: &PeerId, addr: &Multiaddr, now: u64) {
        if let Some(e) = self.entries.get_mut(peer) {
            let addr = without_p2p(addr);
            e.addrs.retain(|a| *a != addr);
            e.addrs.insert(0, addr);
            e.addrs.truncate(MAX_ADDRS_PER_PEER);
            e.last_success = Some(now);
            e.last_seen = now;
            e.failures = 0;
            self.dirty = true;
        }
    }

    /// A dial to `peer` failed. After [`MAX_FAILURES`] in a row the entry is
    /// dropped (a bootstrap entry stays: the redial loop owns it anyway).
    pub fn record_failure(&mut self, peer: &PeerId, now: u64) {
        let Some(e) = self.entries.get_mut(peer) else {
            return;
        };
        e.failures = e.failures.saturating_add(1);
        e.last_attempt = Some(now);
        self.dirty = true;
        if e.failures >= MAX_FAILURES && e.source != Source::Bootstrap {
            self.entries.remove(peer);
            self.anchors.retain(|(p, _)| p != peer);
        }
    }

    /// Forget `peer` (it turned out to be this node, or on another chain).
    pub fn remove(&mut self, peer: &PeerId) {
        if self.entries.remove(peer).is_some() {
            self.dirty = true;
        }
    }

    /// Drop stale entries and lapsed bans.
    pub fn prune(&mut self, now: u64) {
        let before = (self.entries.len(), self.banned.len());
        self.entries.retain(|_, e| {
            let last = e.last_success.unwrap_or(0).max(e.last_seen);
            now.saturating_sub(last) < STALE_AFTER_SECS
        });
        self.banned.retain(|_, until| *until > now);
        if (self.entries.len(), self.banned.len()) != before {
            self.dirty = true;
        }
    }

    /// Peers to dial, best first: entries that connected before, then by
    /// fewest failures, then most recently seen. Entries in back-off are left
    /// out.
    pub fn candidates(&self, now: u64) -> Vec<(PeerId, Vec<Multiaddr>)> {
        let mut v: Vec<(&PeerId, &Entry)> = self
            .entries
            .iter()
            .filter(|(p, e)| e.due(now) && !self.is_banned(p, now))
            .collect();
        v.sort_by(|(pa, a), (pb, b)| {
            b.last_success
                .is_some()
                .cmp(&a.last_success.is_some())
                .then(a.failures.cmp(&b.failures))
                .then(b.last_seen.cmp(&a.last_seen))
                .then(pa.cmp(pb))
        });
        v.into_iter().map(|(p, e)| (*p, e.addrs.clone())).collect()
    }

    /// The anchors saved last time, dialled first at start.
    pub fn anchors(&self) -> &[(PeerId, Vec<Multiaddr>)] {
        &self.anchors
    }

    /// Replace the anchors (at most `max_anchors` kept).
    pub fn set_anchors(&mut self, anchors: Vec<(PeerId, Vec<Multiaddr>)>) {
        let mut anchors: Vec<(PeerId, Vec<Multiaddr>)> = anchors
            .into_iter()
            .map(|(p, a)| {
                let mut a: Vec<Multiaddr> = a.iter().map(without_p2p).collect();
                a.dedup();
                a.truncate(MAX_ADDRS_PER_PEER);
                (p, a)
            })
            .filter(|(_, a)| !a.is_empty())
            .collect();
        anchors.truncate(self.max_anchors);
        if anchors != self.anchors {
            self.anchors = anchors;
            self.dirty = true;
        }
    }

    /// Write the book to `path` atomically (temporary file, fsync, rename).
    pub fn save(&mut self, path: &Path, now: u64) -> std::io::Result<()> {
        let file = BookFile {
            version: FILE_VERSION,
            entries: self
                .entries
                .iter()
                .map(|(p, e)| FileEntry {
                    peer: p.to_string(),
                    addrs: e.addrs.iter().map(|a| a.to_string()).collect(),
                    source: e.source,
                    bucket: e.bucket,
                    first_seen: e.first_seen,
                    last_seen: e.last_seen,
                    last_success: e.last_success,
                    failures: e.failures,
                })
                .collect(),
            anchors: self
                .anchors
                .iter()
                .map(|(p, a)| FileAnchor {
                    peer: p.to_string(),
                    addrs: a.iter().map(|a| a.to_string()).collect(),
                })
                .collect(),
            banned: self
                .bans(now)
                .map(|(p, until)| FileBan {
                    peer: p.to_string(),
                    until,
                })
                .collect(),
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(std::io::Error::other)?;
        write_atomic(path, &bytes)?;
        self.dirty = false;
        Ok(())
    }

    /// Read the book at `path`. A missing file is an empty book; a file that
    /// does not parse is renamed to `<path>.corrupt` and the book starts
    /// empty. The caps apply to what is read: a file edited by hand to hold
    /// more than they allow is cut down.
    pub fn load(
        path: &Path,
        max_entries: usize,
        bucket_cap: usize,
        max_anchors: usize,
        now: u64,
    ) -> Self {
        let mut book = Self::new(max_entries, bucket_cap, max_anchors);
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return book,
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "address book unreadable; starting empty");
                return book;
            }
        };
        let file: BookFile = match serde_json::from_slice(&bytes) {
            Ok(f) => f,
            Err(e) => {
                let aside = corrupt_path(path);
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    aside = %aside.display(),
                    "address book does not parse; set aside, starting empty"
                );
                let _ = std::fs::rename(path, &aside);
                return book;
            }
        };
        for b in file.banned {
            if let Ok(p) = b.peer.parse::<PeerId>() {
                if b.until > now {
                    book.banned.insert(p, b.until);
                }
            }
        }
        // Best entries first, so the caps keep the ones worth keeping.
        let mut entries: Vec<(PeerId, Entry)> = file
            .entries
            .into_iter()
            .filter_map(|f| {
                let peer = f.peer.parse::<PeerId>().ok()?;
                let addrs: Vec<Multiaddr> = f
                    .addrs
                    .iter()
                    .filter_map(|a| a.parse().ok())
                    .take(MAX_ADDRS_PER_PEER)
                    .collect();
                if addrs.is_empty() {
                    return None;
                }
                Some((
                    peer,
                    Entry {
                        addrs,
                        source: f.source,
                        bucket: f.bucket,
                        first_seen: f.first_seen,
                        last_seen: f.last_seen,
                        last_success: f.last_success,
                        last_attempt: None,
                        failures: f.failures,
                    },
                ))
            })
            .collect();
        entries.sort_by(|(pa, a), (pb, b)| b.keep_rank().cmp(&a.keep_rank()).then(pa.cmp(pb)));
        for (peer, e) in entries {
            if book.is_banned(&peer, now)
                || book.entries.len() >= book.max_entries
                || book.bucket_len(e.bucket) >= book.bucket_cap
            {
                continue;
            }
            book.entries.insert(peer, e);
        }
        let anchors = file
            .anchors
            .into_iter()
            .filter_map(|a| {
                let p = a.peer.parse::<PeerId>().ok()?;
                let addrs: Vec<Multiaddr> = a.addrs.iter().filter_map(|s| s.parse().ok()).collect();
                Some((p, addrs))
            })
            .filter(|(p, _)| !book.is_banned(p, now))
            .collect();
        book.set_anchors(anchors);
        book.prune(now);
        book.dirty = false;
        book
    }
}

fn corrupt_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".corrupt");
    PathBuf::from(s)
}

/// Write `bytes` to `path` so that a reader sees either the old file or the
/// new one: temporary file in the same directory, fsync, rename, fsync of
/// the directory (best effort).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct BookFile {
    version: u32,
    #[serde(default)]
    entries: Vec<FileEntry>,
    #[serde(default)]
    anchors: Vec<FileAnchor>,
    #[serde(default)]
    banned: Vec<FileBan>,
}

#[derive(Serialize, Deserialize)]
struct FileEntry {
    peer: String,
    addrs: Vec<String>,
    source: Source,
    bucket: NetGroup,
    first_seen: u64,
    last_seen: u64,
    #[serde(default)]
    last_success: Option<u64>,
    #[serde(default)]
    failures: u32,
}

#[derive(Serialize, Deserialize)]
struct FileAnchor {
    peer: String,
    addrs: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct FileBan {
    peer: String,
    until: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerId {
        PeerId::random()
    }

    fn ma(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    fn g(a: u8, b: u8) -> NetGroup {
        NetGroup::V4([a, b])
    }

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pqc-p2p-addrbook-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn one_source_group_cannot_fill_the_book() {
        let mut b = AddrBook::new(100, 4, 2);
        let mut refused = 0;
        for i in 0..20u8 {
            let r = b.insert(
                peer(),
                &[ma(&format!("/ip4/198.51.{i}.1/tcp/26656"))],
                Source::Identify,
                g(203, 0),
                1_000,
            );
            if r == Inserted::Refused {
                refused += 1;
            }
        }
        // Entries that never connected are replaced, so the bucket keeps
        // churning but never holds more than its cap.
        assert_eq!(b.bucket_len(g(203, 0)), 4);
        assert_eq!(b.len(), 4);
        assert_eq!(refused, 0, "unproven entries make room for each other");
        // Another source group has room of its own.
        assert_eq!(
            b.insert(
                peer(),
                &[ma("/ip4/192.0.2.1/tcp/1")],
                Source::Identify,
                g(192, 0),
                1_000
            ),
            Inserted::New
        );
        assert_eq!(b.len(), 5);
    }

    #[test]
    fn proven_entries_are_not_evicted_by_newcomers() {
        let mut b = AddrBook::new(100, 2, 2);
        let (p1, p2) = (peer(), peer());
        for p in [p1, p2] {
            b.insert(
                p,
                &[ma("/ip4/198.51.100.1/tcp/1")],
                Source::Identify,
                g(1, 2),
                10,
            );
            b.record_success(&p, &ma("/ip4/198.51.100.1/tcp/1"), 11);
        }
        let r = b.insert(
            peer(),
            &[ma("/ip4/198.51.100.9/tcp/1")],
            Source::Kademlia,
            g(1, 2),
            12,
        );
        assert_eq!(
            r,
            Inserted::Refused,
            "both entries connected: the newcomer waits"
        );
        assert!(b.get(&p1).is_some() && b.get(&p2).is_some());
    }

    #[test]
    fn the_book_is_bounded_overall() {
        let mut b = AddrBook::new(8, 100, 2);
        for i in 0..50u8 {
            b.insert(
                peer(),
                &[ma("/ip4/198.51.100.1/tcp/1")],
                Source::Identify,
                g(i, 0),
                5,
            );
        }
        assert_eq!(b.len(), 8);
    }

    #[test]
    fn addresses_are_capped_deduplicated_and_lose_their_p2p_suffix() {
        let mut b = AddrBook::new(10, 10, 2);
        let p = peer();
        let with_id = format!("/ip4/198.51.100.1/tcp/1/p2p/{p}");
        let addrs: Vec<Multiaddr> = [
            with_id.as_str(),
            "/ip4/198.51.100.1/tcp/1",
            "/ip4/198.51.100.2/tcp/1",
            "/ip4/198.51.100.3/tcp/1",
            "/ip4/198.51.100.4/tcp/1",
            "/ip4/198.51.100.5/tcp/1",
        ]
        .iter()
        .map(|s| ma(s))
        .collect();
        b.insert(p, &addrs, Source::Identify, g(1, 1), 1);
        let e = b.get(&p).unwrap();
        assert_eq!(e.addrs.len(), MAX_ADDRS_PER_PEER);
        assert_eq!(e.addrs[0], ma("/ip4/198.51.100.1/tcp/1"));
        assert!(e.addrs.iter().all(|a| !a.to_string().contains("/p2p/")));
    }

    #[test]
    fn failing_entries_back_off_and_then_age_out() {
        let mut b = AddrBook::new(10, 10, 2);
        let p = peer();
        b.insert(
            p,
            &[ma("/ip4/198.51.100.1/tcp/1")],
            Source::Kademlia,
            g(1, 1),
            100,
        );
        assert_eq!(b.candidates(100).len(), 1);
        b.record_failure(&p, 100);
        assert!(
            b.candidates(100).is_empty(),
            "backing off right after a failure"
        );
        assert_eq!(b.candidates(100 + 2 * BACKOFF_BASE_SECS).len(), 1);
        for i in 1..MAX_FAILURES {
            b.record_failure(&p, 200 + u64::from(i));
        }
        assert!(b.get(&p).is_none(), "dropped after MAX_FAILURES in a row");
    }

    #[test]
    fn a_success_resets_failures_and_stale_entries_are_pruned() {
        let mut b = AddrBook::new(10, 10, 2);
        let (live, stale) = (peer(), peer());
        b.insert(
            live,
            &[ma("/ip4/198.51.100.1/tcp/1")],
            Source::Identify,
            g(1, 1),
            0,
        );
        b.insert(
            stale,
            &[ma("/ip4/198.51.100.2/tcp/1")],
            Source::Identify,
            g(1, 1),
            0,
        );
        b.record_failure(&live, 1);
        b.record_success(&live, &ma("/ip4/198.51.100.1/tcp/1"), STALE_AFTER_SECS);
        assert_eq!(b.get(&live).unwrap().failures, 0);
        b.prune(STALE_AFTER_SECS + 10);
        assert!(b.get(&live).is_some());
        assert!(b.get(&stale).is_none(), "not seen for STALE_AFTER_SECS");
    }

    #[test]
    fn candidates_prefer_peers_that_connected() {
        let mut b = AddrBook::new(10, 10, 2);
        let (fresh, proven) = (peer(), peer());
        b.insert(
            fresh,
            &[ma("/ip4/198.51.100.1/tcp/1")],
            Source::Kademlia,
            g(1, 1),
            50,
        );
        b.insert(
            proven,
            &[ma("/ip4/198.51.100.2/tcp/1")],
            Source::Identify,
            g(2, 2),
            10,
        );
        b.record_success(&proven, &ma("/ip4/198.51.100.2/tcp/1"), 10);
        let c = b.candidates(60);
        assert_eq!(c[0].0, proven);
        assert_eq!(c[1].0, fresh);
    }

    #[test]
    fn banned_peers_leave_and_cannot_return_until_the_ban_ends() {
        let mut b = AddrBook::new(10, 10, 2);
        let p = peer();
        b.insert(
            p,
            &[ma("/ip4/198.51.100.1/tcp/1")],
            Source::Identify,
            g(1, 1),
            0,
        );
        b.set_anchors(vec![(p, vec![ma("/ip4/198.51.100.1/tcp/1")])]);
        b.ban(p, 100);
        assert!(b.get(&p).is_none());
        assert!(b.anchors().is_empty());
        assert!(b.is_banned(&p, 99));
        assert_eq!(
            b.insert(
                p,
                &[ma("/ip4/198.51.100.1/tcp/1")],
                Source::Identify,
                g(1, 1),
                50
            ),
            Inserted::Refused
        );
        assert!(!b.is_banned(&p, 100), "the ban ends at its deadline");
        assert_eq!(
            b.insert(
                p,
                &[ma("/ip4/198.51.100.1/tcp/1")],
                Source::Identify,
                g(1, 1),
                100
            ),
            Inserted::New
        );
    }

    #[test]
    fn the_book_survives_a_save_and_load_and_keeps_its_caps() {
        let dir = tmpdir("roundtrip");
        let path = dir.join(ADDRBOOK_FILE);
        let mut b = AddrBook::new(10, 10, 2);
        let (p1, p2, banned) = (peer(), peer(), peer());
        b.insert(
            p1,
            &[ma("/ip4/198.51.100.1/tcp/1")],
            Source::Identify,
            g(1, 1),
            1_000,
        );
        b.insert(
            p2,
            &[ma("/dns4/boot.example.org/tcp/1")],
            Source::Bootstrap,
            NetGroup::Named,
            1_000,
        );
        b.record_success(&p1, &ma("/ip4/198.51.100.1/tcp/1"), 1_001);
        b.set_anchors(vec![(p1, vec![ma("/ip4/198.51.100.1/tcp/1")])]);
        b.ban(banned, 5_000);
        assert!(b.is_dirty());
        b.save(&path, 1_002).unwrap();
        assert!(!b.is_dirty());

        let l = AddrBook::load(&path, 10, 10, 2, 1_003);
        assert_eq!(l.len(), 2);
        assert_eq!(l.get(&p1).unwrap().last_success, Some(1_001));
        assert_eq!(l.get(&p2).unwrap().source, Source::Bootstrap);
        assert_eq!(l.anchors(), &[(p1, vec![ma("/ip4/198.51.100.1/tcp/1")])]);
        assert!(l.is_banned(&banned, 1_003));
        assert!(!l.is_dirty());

        // Smaller caps on load cut the book down, best entries first.
        let small = AddrBook::load(&path, 1, 10, 2, 1_003);
        assert_eq!(small.len(), 1);
        assert!(small.get(&p1).is_some(), "the entry that connected is kept");

        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, vec![ADDRBOOK_FILE.to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_file_is_an_empty_book_and_a_corrupt_one_is_set_aside() {
        let dir = tmpdir("corrupt");
        let path = dir.join(ADDRBOOK_FILE);
        assert!(AddrBook::load(&path, 10, 10, 2, 0).is_empty());
        std::fs::write(&path, b"{ not json").unwrap();
        assert!(AddrBook::load(&path, 10, 10, 2, 0).is_empty());
        assert!(!path.exists());
        assert!(corrupt_path(&path).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
