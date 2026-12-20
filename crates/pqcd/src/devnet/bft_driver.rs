// SPDX-License-Identifier: BUSL-1.1
//! Agreement in two voting phases, wired to the node (ADR-077, rules
//! version 3).
//!
//! [`pqc_consensus::bft`] decides; this module gives it a clock, a key and
//! a network. For every height at which rules version 3 is in force and
//! this node holds the key of an active validator, the loop runs one
//! [`Bft`] machine: it builds and signs the proposal when it is this
//! validator's turn, executes the proposals of the others before voting
//! for them, signs prevotes and precommits, arms the three timers of a
//! round, and when the machine decides it writes the block with the
//! precommits of the deciding round as its commit signatures — through the
//! same import path every other node uses for that block.
//!
//! Below rules version 3 the loop is idle and `producer_loop` /
//! `consensus_loop` build the chain as they always did; from the
//! activation height those stand down.
//!
//! **Never signing twice.** Before a proposal or a vote is signed, its
//! `(height, round, step, block)` goes to a small file in the data
//! directory, synced to disk. A validator that restarts in the middle of a
//! height reads it back, re-enters one round above the last it signed in,
//! and still holds the block it had precommitted (the block itself is kept
//! next to the file). Nothing it signs after the restart can contradict
//! what it signed before.
//!
//! **Pace.** A height starts `block_time_ms` after the tip was seen, and
//! with an empty mempool only when the tip is `idle_block_interval_ms` old
//! — unless a proposal or a vote for the height has already arrived, which
//! means another validator had a reason to start.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use crate::release_identity::CannotSign;
use pqc_consensus::bft::{self, Action, Bft, BlockId, Input, TimeoutKind, ValidatorId, VoteType};
use pqc_types::{SignedProposal, SignedVote};
use tokio::sync::mpsc;
use tokio::time::Instant as Clock;

use super::*;

/// Timers of a round (SPEC-CONSENSUS-001 §14): base, plus `DELTA` for
/// every round already spent on the height.
const TIMEOUT_PROPOSE_MS: u64 = 3_000;
const TIMEOUT_PREVOTE_MS: u64 = 1_000;
const TIMEOUT_PRECOMMIT_MS: u64 = 1_000;
const TIMEOUT_DELTA_MS: u64 = 500;

/// How often the loop looks at the tip and at the pace.
const TICK_MS: u64 = 50;

/// Messages for a height not started yet that the loop keeps: votes are a
/// few kilobytes each, proposals carry a block.
const STASH_MAX_VOTES: usize = 4_096;
const STASH_MAX_PROPOSALS: usize = 16;

/// Rounds ahead of its own that a validator still listens to. A proposal
/// further ahead is from a validator that is alone up there.
const ROUND_WINDOW: u32 = 64;

/// A height still open this long after this validator last said something:
/// it says again what it said in its current round. Gossip delivers a
/// message once, to whoever is listening then; a validator that joins the
/// height later — back from a restart, or just caught up — would
/// otherwise wait for votes that were sent before it arrived, and the
/// others for its.
const SAY_AGAIN_AFTER_MS: u64 = 5_000;

/// A proposal or vote already relayed is relayed again when it comes
/// back after this long: that is how a repeated one reaches a validator
/// that is not a direct peer of its author.
const RELAY_AGAIN_AFTER: Duration = Duration::from_millis(2_000);

const WAL_FILE: &str = "bft-signed.json";
const WAL_BLOCK_FILE: &str = "bft-locked-block.bin";
/// The prevotes that locked this validator: the quorum it saw for the
/// locked block in the round of the lock, as the validators signed them.
const WAL_POLKA_FILE: &str = "bft-lock-prevotes.bin";

/// Time between two sendings of the prevotes behind this validator's lock
/// (`Running::say_the_lock_again`). The same bytes every time, so the
/// interval is longer than the network remembers a message it has carried.
const SAY_THE_LOCK_AGAIN_AFTER_MS: u64 = 65_000;

/// A proposal whose signature the network handler has verified, with its
/// block decoded.
pub(super) struct InboundProposal {
    pub(super) proposal: SignedProposal,
    pub(super) block: StoredBlock,
}

/// What the network handlers pass to the loop. Signatures are verified
/// before a message gets here.
pub(super) enum BftEvent {
    Proposal(Box<InboundProposal>),
    Vote(SignedVote),
}

impl BftEvent {
    fn height(&self) -> u64 {
        match self {
            Self::Proposal(p) => p.proposal.height,
            Self::Vote(v) => v.height,
        }
    }
}

/// What to do with a proposal or a vote that reached this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// Not seen before: relay it and hand it to the agreement loop.
    First,
    /// Seen, a while ago: its author is saying it again for those who
    /// were not there. Relay it once more.
    Again,
    /// Seen a moment ago: nothing to do.
    JustNow,
}

/// Proposals and votes of open heights this node has accepted from the
/// network, and when it last relayed each.
#[derive(Default)]
pub(super) struct BftSeen {
    proposals: HashMap<(u64, u32), Instant>,
    votes: HashMap<(u64, u32, u8, ValidatorId), Instant>,
    /// The first vote of each validator per height, round and type, to
    /// know a second, different one for what it is; `true` once it was.
    first_votes: HashMap<(u64, u32, u8, ValidatorId), (pqc_types::SignedVote, bool)>,
}

fn note<K: std::hash::Hash + Eq>(seen: &mut HashMap<K, Instant>, key: K, now: Instant) -> Seen {
    match seen.entry(key) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(now);
            Seen::First
        }
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            if now.duration_since(*slot.get()) >= RELAY_AGAIN_AFTER {
                slot.insert(now);
                Seen::Again
            } else {
                Seen::JustNow
            }
        }
    }
}

impl BftSeen {
    /// Forget the heights at or below `tip`.
    pub(super) fn prune(&mut self, tip: u64) {
        self.proposals.retain(|(h, _), _| *h > tip);
        self.votes.retain(|(h, _, _, _), _| *h > tip);
        self.first_votes.retain(|(h, _, _, _), _| *h > tip);
    }

    /// The vote `vote`'s author signed before for the same height, round
    /// and type, when it was for a different block: the two together are
    /// the proof that the validator signed twice. Given once per validator
    /// and `(height, round, type)`. The caller has verified `vote`'s
    /// signature; the vote kept is the first that passed that check.
    pub(super) fn signed_twice(
        &mut self,
        vote: &pqc_types::SignedVote,
    ) -> Option<pqc_types::SignedVote> {
        let key = (
            vote.height,
            vote.round,
            vote.msg_type,
            vote.validator_address,
        );
        match self.first_votes.entry(key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((vote.clone(), false));
                None
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                let (first, told) = slot.get_mut();
                if *told || first.block_hash == vote.block_hash {
                    return None;
                }
                *told = true;
                Some(first.clone())
            }
        }
    }

    /// One proposal per `(height, round)`: the proposer's first.
    pub(super) fn note_proposal(&mut self, height: u64, round: u32, now: Instant) -> Seen {
        note(&mut self.proposals, (height, round), now)
    }

    /// One vote per validator, type and `(height, round)`.
    pub(super) fn note_vote(
        &mut self,
        height: u64,
        round: u32,
        msg_type: u8,
        validator: ValidatorId,
        now: Instant,
    ) -> Seen {
        note(&mut self.votes, (height, round, msg_type, validator), now)
    }
}

/// How far a node's reading of "time since the tip" may be off: its clock
/// against the proposer's, and the time the tip took to be agreed on.
const ROUND_WINDOW_SLACK_MS: u64 = 30_000;

/// Can an honest validator be in `round` of the height after the tip yet?
///
/// A validator leaves a round when its precommit timeout fires, or when
/// it sees validators already in a later one — and the first of those got
/// there by its timeouts. So round `r` cannot start sooner than the sum of
/// the precommit timeouts of the rounds before it. A proposal or a vote
/// for a round beyond that is not relayed and not remembered: a validator
/// cannot fill the network and the tables of the others with signed
/// messages for rounds nobody is in. The message is ignored, not
/// rejected: said again later (`SAY_AGAIN_AFTER_MS`), it passes.
///
/// The time since the tip is the wall clock against the tip's timestamp.
/// A timestamp this function cannot read as nanoseconds near now (the
/// genesis block, a tip of rules version 1) gives a wide window: the check
/// then lets everything through, as before it existed.
pub(super) fn round_is_plausible(round: u32, tip_timestamp_ns: u64, now_ns: u64) -> bool {
    let since_tip_ms = now_ns.saturating_sub(tip_timestamp_ns) / 1_000_000;
    let r = u64::from(round);
    let earliest_ms = TIMEOUT_PRECOMMIT_MS
        .saturating_mul(r)
        .saturating_add(TIMEOUT_DELTA_MS.saturating_mul(r.saturating_mul(r.saturating_sub(1)) / 2));
    earliest_ms <= since_tip_ms.saturating_add(ROUND_WINDOW_SLACK_MS)
}

/// Is the two-phase engine in charge of `height` on this node?
pub(super) fn bft_rules_at(config: &NodeConfig, height: u64) -> bool {
    config
        .upgrade_schedule()
        .is_ok_and(|s| s.rules_version_at(height) >= pqc_types::RULES_VERSION_V3)
}

/// `true` when the consensus messages of `height` are composite
/// (ML-DSA-65 + ECDSA P-384): rules version 6, ADR-088.
pub(super) fn hybrid_rules_at(config: &NodeConfig, height: u64) -> bool {
    config
        .upgrade_schedule()
        .is_ok_and(|s| pqc_types::hybrid_consensus(s.rules_version_at(height)))
}

/// The key a consensus message of `operator` at `height` is verified
/// against, or `None` when under the rules of that height the validator
/// has none (rules version 6 and no classical key: nothing it signs is
/// valid).
pub(super) fn consensus_message_key(
    config: &NodeConfig,
    state: &pqc_state::StateStore,
    operator: &[u8; 32],
    height: u64,
) -> Option<pqc_crypto::PublicKey> {
    state
        .consensus_verification_key(
            &pqc_types::Address(*operator),
            hybrid_rules_at(config, height),
        )
        .ok()
}

/// When rules version 6 is scheduled at a height still ahead of `height`:
/// that height, and whether `operator` already has what it needs to sign
/// from then on (a classical key on chain, an ML-DSA-65 consensus key).
pub(super) fn upcoming_hybrid_readiness(
    config: &NodeConfig,
    state: &pqc_state::StateStore,
    operator: &[u8; 32],
    height: u64,
) -> Option<(u64, bool)> {
    let schedule = config.upgrade_schedule().ok()?;
    let at = schedule.activation_height_of(pqc_types::RULES_VERSION_V6)?;
    (at > height).then(|| {
        (
            at,
            state.validator_ready_for_hybrid(&pqc_types::Address(*operator)),
        )
    })
}

/// `true` when the next block belongs to the two-phase engine: the loops
/// of the earlier rules skip their tick.
pub(super) async fn bft_owns_next_height(state: &SharedLiveNodeState) -> bool {
    let guard = state.lock().await;
    bft_rules_at(&guard.config, guard.disk.height().saturating_add(1))
}

/// Rules version of `height` on this node (1 without a valid schedule).
fn rules_version_at(config: &NodeConfig, height: u64) -> u16 {
    config
        .upgrade_schedule()
        .map_or(pqc_types::RULES_VERSION_V1, |s| s.rules_version_at(height))
}

/// The last reason each local validator gave for not signing under rules
/// version 11 (ADR-098 §5): the log says it again only when it changes.
static RELEASE_REFUSALS: std::sync::Mutex<Option<HashMap<ValidatorId, String>>> =
    std::sync::Mutex::new(None);

/// Log `CANNOT SIGN` for `me`, once per reason (`None`: it signs again).
fn note_release_refusal(height: u64, me: &ValidatorId, why: Option<&CannotSign>) {
    let mut guard = RELEASE_REFUSALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let refusals = guard.get_or_insert_with(HashMap::new);
    match why {
        None => {
            if refusals.remove(me).is_some() {
                tracing::info!(
                    height,
                    validator = %hex::encode(me),
                    "RELEASE DECLARATION: this validator signs again"
                );
            }
        }
        Some(why) => {
            let reason = why.to_string();
            if refusals.get(me) == Some(&reason) {
                return;
            }
            tracing::error!(
                height,
                validator = %hex::encode(me),
                %reason,
                "CANNOT SIGN: {reason}. From rules version 11 a validator signs only with the \
                 binary of the registered release it declared on the chain. Declare it with \
                 `pqcd release declare <node.json>` (a validator node does it by itself at \
                 start); the node resumes by itself at the height after the declaration"
            );
            refusals.insert(*me, reason);
        }
    }
}

/// Validators of this node that stopped signing because of evidence
/// against their own key (ADR-100 §2): logged once, and again on resuming.
static OWN_EQUIVOCATION: std::sync::Mutex<Option<HashMap<ValidatorId, PathBuf>>> =
    std::sync::Mutex::new(None);

/// Log, once, that `me` stops signing because of `file` (`None`: no such
/// evidence any more, it signs again).
fn note_own_equivocation(height: u64, me: &ValidatorId, file: Option<&std::path::Path>) {
    let mut guard = OWN_EQUIVOCATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let stopped = guard.get_or_insert_with(HashMap::new);
    match file {
        None => {
            if stopped.remove(me).is_some() {
                tracing::warn!(
                    height,
                    validator = %hex::encode(me),
                    "OWN EQUIVOCATION: the evidence against this validator is gone, it signs again"
                );
            }
        }
        Some(file) => {
            if stopped.get(me).map(PathBuf::as_path) == Some(file) {
                return;
            }
            tracing::error!(
                height,
                validator = %hex::encode(me),
                evidence = %file.display(),
                "OWN EQUIVOCATION: this validator's key signed two different votes, so it signs \
                 somewhere else too (a copy of the keystore, a second node). This node signs \
                 nothing while the evidence file is there; it is submitted to the chain, which \
                 tombstones the validator. Find the other signer, then remove the file"
            );
            stopped.insert(*me, file.to_path_buf());
        }
    }
}

/// The evidence file that keeps `me` from signing, if any (ADR-100 §2),
/// for `GET /v1/status`.
pub(super) fn own_equivocation_of(me: &ValidatorId) -> Option<PathBuf> {
    OWN_EQUIVOCATION
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(|m| m.get(me).cloned())
}

// ── The record of what was signed ───────────────────────────────────────────

const STEP_PROPOSAL: u8 = 0;
const STEP_PREVOTE: u8 = 1;
const STEP_PRECOMMIT: u8 = 2;

/// Last thing this validator signed, and the block it is locked on.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SignedRecord {
    height: u64,
    round: u32,
    step: u8,
    /// Hex of the block hash signed; `None` for a nil vote.
    block: Option<String>,
    /// `(round, block hash)` of the lock at that moment.
    locked: Option<(u32, String)>,
    /// Every vote signed at this height, in order: `(round, step, block
    /// hash)`. After a restart the validator is where these put it and says
    /// them again (TASK-254). Absent in a record written before v0.17.0:
    /// then the last signature above is all that is known.
    #[serde(default)]
    said: Vec<(u32, u8, Option<String>)>,
}

impl SignedRecord {
    fn load(dir: &Path) -> Result<Self> {
        match std::fs::read(dir.join(WAL_FILE)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{WAL_FILE} in the data directory does not parse")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {WAL_FILE}")),
        }
    }

    /// May `(height, round, step, block)` be signed after what is on
    /// record? Only something later, or the very same thing again.
    fn allows(&self, height: u64, round: u32, step: u8, block: Option<&BlockId>) -> bool {
        match (height, round, step).cmp(&(self.height, self.round, self.step)) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => self.block == block.map(hex::encode),
            std::cmp::Ordering::Less => false,
        }
    }

    fn locked(&self) -> Option<(u32, BlockId)> {
        let (round, hex_hash) = self.locked.as_ref()?;
        let bytes = hex::decode(hex_hash).ok()?;
        Some((*round, <[u8; 32]>::try_from(bytes.as_slice()).ok()?))
    }

    /// The votes on record as written: `said`, or for a record without it
    /// the last signature when that was a vote.
    fn said_or_last(&self) -> Vec<(u32, u8, Option<String>)> {
        if !self.said.is_empty() {
            self.said.clone()
        } else if self.height > 0 && self.step != STEP_PROPOSAL {
            vec![(self.round, self.step, self.block.clone())]
        } else {
            Vec::new()
        }
    }

    /// The votes on record, for the machine. An entry that does not read is
    /// an error: a validator that does not know what it signed does not
    /// sign.
    fn votes_said(&self) -> Result<Vec<(u32, VoteType, Option<BlockId>)>> {
        self.said_or_last()
            .into_iter()
            .map(|(round, step, block)| {
                let vote_type = match step {
                    STEP_PREVOTE => VoteType::Prevote,
                    STEP_PRECOMMIT => VoteType::Precommit,
                    other => bail!("{WAL_FILE}: step {other} is not a vote"),
                };
                let block = match block {
                    None => None,
                    Some(hex_hash) => Some(
                        hex::decode(&hex_hash)
                            .ok()
                            .and_then(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).ok())
                            .ok_or_else(|| {
                                anyhow!("{WAL_FILE}: {hex_hash:?} is not a block hash")
                            })?,
                    ),
                };
                Ok((round, vote_type, block))
            })
            .collect()
    }
}

/// Write `bytes` to `dir/name` so that a crash leaves either the old file
/// or the new one, and the new one is on disk before this returns.
/// The prevotes of a lock as one file: a CBOR array of signed votes.
fn encode_lock_prevotes(votes: &[SignedVote]) -> Result<Vec<u8>> {
    let encoded: Vec<Vec<u8>> = votes
        .iter()
        .map(pqc_types::encode_signed_vote_bytes)
        .collect();
    let mut out = Vec::new();
    ciborium::into_writer(&encoded, &mut out)
        .map_err(|e| anyhow!("encoding the prevotes of the lock: {e}"))?;
    Ok(out)
}

/// The prevotes written with the lock. A file that is missing or does not
/// read gives none: the lock still binds this validator's votes, it only
/// cannot show the others the quorum behind it.
fn read_lock_prevotes(dir: &Path) -> Vec<SignedVote> {
    let Ok(bytes) = std::fs::read(dir.join(WAL_POLKA_FILE)) else {
        return Vec::new();
    };
    let Ok(encoded) = ciborium::from_reader::<Vec<Vec<u8>>, _>(bytes.as_slice()) else {
        tracing::warn!("two-phase agreement: the prevotes of the lock on disk do not read");
        return Vec::new();
    };
    encoded
        .iter()
        .filter_map(|v| pqc_types::decode_signed_vote(v).ok())
        .collect()
}

fn write_synced(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let tmp = dir.join(format!("{name}.tmp"));
    let mut file = std::fs::File::create(&tmp).with_context(|| format!("creating {name}.tmp"))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, dir.join(name)).with_context(|| format!("renaming {name}.tmp"))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

// ── One height ──────────────────────────────────────────────────────────────

/// What the loop needs to know about the height it is working on, read
/// once under the node lock.
struct HeightContext {
    height: u64,
    me: ValidatorId,
    signer: LocalCommitSigner,
    validators: Vec<ValidatorId>,
    /// Active validators whose votes do not count at this height: no
    /// valid release declaration under rules version 11 (ADR-098 §4).
    /// Empty below version 11.
    ignored: Vec<ValidatorId>,
    alg_ids: HashMap<ValidatorId, AlgId>,
    /// Consensus messages of this height are composite (rules version 6).
    hybrid: bool,
    fork_digest: pqc_types::ForkDigest,
    chain_id: String,
    handle: Option<pqc_p2p::SwarmHandle>,
    data_dir: PathBuf,
    #[cfg_attr(not(feature = "attack-modes"), allow(dead_code))]
    attack_mode: Option<String>,
}

struct Running {
    ctx: HeightContext,
    bft: Bft,
    /// Proposed blocks of this height that passed validation, by hash,
    /// without commit signatures.
    blocks: HashMap<BlockId, StoredBlock>,
    /// First precommit of each validator per round: what it voted for and
    /// its signature. The deciding round's become the commit signatures.
    precommits: HashMap<(u32, ValidatorId), (Option<BlockId>, Vec<u8>)>,
    timers: Vec<(Clock, TimeoutKind, u32)>,
    record: SignedRecord,
    /// What this validator proposed and voted at this height, by round:
    /// what it says again when the height does not move.
    own_proposals: HashMap<u32, (BlockId, Option<u32>)>,
    own_votes: HashMap<(u32, VoteType), Option<BlockId>>,
    last_said: Clock,
    /// The first prevote of each validator per round, as signed: this
    /// validator's own and the ones it received. The quorum among them
    /// for the block it is locked on is what the others need to prevote
    /// that block when it is proposed again.
    prevotes: HashMap<(u32, ValidatorId), SignedVote>,
    /// The lock (or valid block) whose prevotes were last sent again, and
    /// when.
    lock_said: Option<((u32, BlockId), Clock)>,
    /// The block is on disk: the height is over for this node.
    committed: bool,
}

fn timeout_of(kind: TimeoutKind, round: u32) -> Duration {
    let base = match kind {
        TimeoutKind::Propose => TIMEOUT_PROPOSE_MS,
        TimeoutKind::Prevote => TIMEOUT_PREVOTE_MS,
        TimeoutKind::Precommit => TIMEOUT_PRECOMMIT_MS,
    };
    Duration::from_millis(base.saturating_add(TIMEOUT_DELTA_MS.saturating_mul(u64::from(round))))
}

fn stored_from_proposal(proposal: &pqc_consensus::ProposedBlock) -> StoredBlock {
    StoredBlock {
        block: proposal.execution.block.clone(),
        metadata: pqc_consensus::BlockMetadata {
            block_hash: proposal.block_hash.clone(),
            height: proposal.execution.block.header.height,
            prev_hash: proposal.execution.block.header.prev_hash.clone(),
            state_root: proposal.execution.state_root.clone(),
            tx_root: proposal.execution.tx_root.clone(),
            timestamp: proposal.execution.block.header.timestamp,
            bytes_used: proposal.execution.bytes_used,
            included_count: proposal.execution.included.len(),
            deferred_count: proposal.execution.deferred.len(),
            skipped_count: proposal.execution.skipped.len(),
            vc_budget_consumed: proposal.execution.vc_budget_consumed,
        },
        included_transactions: proposal.execution.included_transactions.clone(),
    }
}

/// The wall clock in Unix nanoseconds.
pub(super) fn wall_clock_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

impl LiveNodeState {
    /// The timestamp of the block at the tip, as its header has it; 0
    /// before the first block.
    pub(super) fn tip_timestamp(&self) -> u64 {
        let chain = self.disk.chain();
        chain
            .tip_hash()
            .and_then(|h| chain.get_metadata_by_hash(h))
            .map_or(0, |m| m.timestamp)
    }

    /// Would this node finalise `block` if the others agreed? The verdict
    /// a validator gives a proposal before it prevotes: the rules of the
    /// height, the clock, the parent, the proposer's turn, and the
    /// transactions executed against the state the block claims to extend.
    fn judge_proposed_block(
        &self,
        proposal: &SignedProposal,
        block: &StoredBlock,
        validators: &[ValidatorId],
    ) -> Result<()> {
        let header = &block.block.header;
        if header.height != self.disk.height().saturating_add(1) {
            bail!("not the next height");
        }
        self.config
            .upgrade_schedule()?
            .check_header(header.height, header.header_version)
            .map_err(|e| anyhow!("{e}"))?;
        self.check_block_timestamp(header)?;
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        if header.timestamp > now_ns.saturating_add(MAX_PROPOSAL_CLOCK_LEAD_NS) {
            bail!("dated ahead of this node's clock");
        }
        let tip = self
            .disk
            .tip_hash()
            .cloned()
            .unwrap_or_else(|| self.disk.chain().anchor_prev_hash().clone());
        if header.prev_hash != tip {
            bail!("does not extend this node's tip");
        }
        // Who built it. A fresh block is its proposer's own; a block
        // proposed again in a later round was built by the proposer of an
        // earlier one.
        let built_in_turn = match proposal.valid_round {
            None => header.proposer.as_slice() == proposal.proposer.as_slice(),
            Some(valid_round) => {
                proposer_had_a_turn(validators, header.height, valid_round, &header.proposer)
            }
        };
        if !built_in_turn {
            bail!("built by a validator whose turn it was not");
        }
        replay_remote_blocks_from_state(
            &self.state,
            &tip,
            std::slice::from_ref(block),
            self.fee_params.clone(),
            Default::default(),
            self.validator_pool.clone(),
            self.verifier.as_ref(),
        )
        .context("does not execute to what it claims")?;
        Ok(())
    }
}

/// Was `proposer` the proposer of some round up to `round` at `height`?
/// The rule on `BlockHeader.proposer` from rules version 3.
pub(super) fn proposer_had_a_turn(
    validators: &[ValidatorId],
    height: u64,
    round: u32,
    proposer: &[u8],
) -> bool {
    if validators.is_empty() {
        return false;
    }
    // The rotation repeats every `validators.len()` rounds.
    let last = round.min(u32::try_from(validators.len() - 1).unwrap_or(u32::MAX));
    (0..=last).any(|r| bft::proposer_of(validators, height, r).as_slice() == proposer)
}

/// The one round all commit signatures of a block are of: `None` without
/// signatures, `Err` with two of the rounds found when they differ. The
/// rule on commit signatures from rules version 3.
pub(super) fn single_commit_round(
    commit_signatures: &[pqc_types::block::CommitSig],
) -> Result<Option<u32>, (u32, u32)> {
    let mut rounds = commit_signatures.iter().map(|c| c.round);
    let Some(first) = rounds.next() else {
        return Ok(None);
    };
    match rounds.find(|r| *r != first) {
        Some(other) => Err((first, other)),
        None => Ok(Some(first)),
    }
}

impl Running {
    /// Read the node and start the machine for the next height, or `None`
    /// when this node has no part in it.
    async fn begin(state: &SharedLiveNodeState) -> Result<Option<Self>> {
        refresh_keystore_from_file(state).await;
        // Rules version 11 (ADR-098 §5): the imprint of this binary, taken
        // once per process, off the node lock.
        let declared_quorum = {
            let guard = state.lock().await;
            let height = guard.disk.height().saturating_add(1);
            pqc_types::declared_quorum(rules_version_at(&guard.config, height))
        };
        let local_imprint = if declared_quorum {
            crate::release_identity::local_binary_imprint_async().await
        } else {
            None
        };
        let ctx = {
            let guard = state.lock().await;
            let height = guard.disk.height().saturating_add(1);
            if !bft_rules_at(&guard.config, height) {
                return Ok(None);
            }
            let active: Vec<pqc_types::validator::ValidatorRecord> = guard
                .state
                .active_validators()
                .iter()
                .map(|v| (*v).clone())
                .collect();
            let mut signers = {
                let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
                let refs: Vec<&pqc_types::validator::ValidatorRecord> = active.iter().collect();
                snapshot_block_signers(&keystore, &refs)
            };
            if signers.is_empty() {
                return Ok(None);
            }
            if signers.len() > 1 {
                tracing::error!(
                    height,
                    keys = signers.len(),
                    "this node holds the keys of several active validators: from rules \
                     version 3 a node votes as one validator, the others stay silent"
                );
            }
            let mut signer = signers.swap_remove(0);
            let Ok(me) = <[u8; 32]>::try_from(signer.validator_address.as_slice()) else {
                return Ok(None);
            };
            // ADR-100 §2: proof that this validator's key signed twice
            // means the key signs somewhere else too. Sign nothing while
            // the proof is in the data directory; the operator removes it
            // once the cause is understood.
            if let Some(file) = crate::equivocation::evidence_against(&guard.config.data_dir, &me) {
                note_own_equivocation(height, &me, Some(&file));
                return Ok(None);
            }
            note_own_equivocation(height, &me, None);
            // Rules version 6 (ADR-088): without a classical key on chain
            // and its seed in the keystore this validator cannot sign, and
            // says so instead of sending ML-DSA signatures nobody accepts.
            let hybrid = hybrid_rules_at(&guard.config, height);
            if hybrid {
                let made = {
                    let keystore = guard.keystore.read().expect("keystore RwLock poisoned");
                    signer.into_hybrid(&guard.state, &keystore)
                };
                match made {
                    Ok(hybrid_signer) => signer = hybrid_signer,
                    Err(reason) => {
                        tracing::error!(
                            height,
                            validator = %hex::encode(me),
                            %reason,
                            "HYBRID CONSENSUS: this validator CANNOT SIGN and takes no part \
                             in consensus. From rules version 6 every proposal and vote is \
                             a composite ML-DSA-65 + ECDSA P-384 signature. Register the \
                             classical key (`pqcd wallet register-classical-key`); the node \
                             resumes by itself at the height after the registration"
                        );
                        return Ok(None);
                    }
                }
            } else if let Some((at, ready)) =
                upcoming_hybrid_readiness(&guard.config, &guard.state, &me, height)
            {
                if !ready && height.is_multiple_of(60) {
                    tracing::warn!(
                        height,
                        activation_height = at,
                        blocks_left = at.saturating_sub(height),
                        validator = %hex::encode(me),
                        "HYBRID CONSENSUS: rules version 6 is scheduled and this validator \
                         has NO classical key registered. Without it the validator stops \
                         signing at the activation height. Run `pqcd wallet \
                         register-classical-key`"
                    );
                }
            }
            // Rules version 11 (ADR-098 §4-§5): only validators with a
            // valid release declaration at this height count, and this one
            // signs only the binary it declared. Version 11 comes after
            // version 3, so only this two-phase engine runs under it: the
            // loops of the earlier rules never see a height of version 11.
            let rules_version = rules_version_at(&guard.config, height);
            let mut ignored = Vec::new();
            if pqc_types::declared_quorum(rules_version) {
                let own = guard
                    .state
                    .get_release_declaration(&pqc_types::Address(me))
                    .map(|d| {
                        let valid = pqc_state::declaration_valid_at(
                            &guard.state,
                            &pqc_types::Address(me),
                            height,
                        );
                        (d, valid)
                    });
                if let Err(why) = crate::release_identity::signing_verdict(
                    rules_version,
                    own,
                    local_imprint.as_ref(),
                ) {
                    note_release_refusal(height, &me, Some(&why));
                    return Ok(None);
                }
                ignored = active
                    .iter()
                    .filter(|v| !pqc_state::declaration_valid_at(&guard.state, &v.operator, height))
                    .map(|v| v.operator.0)
                    .collect();
            }
            note_release_refusal(height, &me, None);
            HeightContext {
                height,
                me,
                signer,
                ignored,
                validators: active.iter().map(|v| v.operator.0).collect(),
                alg_ids: active
                    .iter()
                    .map(|v| (v.operator.0, v.consensus_alg_id))
                    .collect(),
                hybrid,
                fork_digest: guard.state.fork_digest(),
                chain_id: guard.config.chain_id_hex.clone(),
                handle: guard.p2p_handle.clone(),
                data_dir: guard.config.data_dir.clone(),
                attack_mode: guard.config.devnet.attack_mode.clone(),
            }
        };

        let record = SignedRecord::load(&ctx.data_dir)?;
        let mut blocks = HashMap::new();
        // The prevotes behind a lock taken before a restart.
        let mut lock_prevotes: HashMap<(u32, ValidatorId), SignedVote> = HashMap::new();
        if record.height == ctx.height && record.locked().is_some() {
            for vote in read_lock_prevotes(&ctx.data_dir) {
                if vote.height == ctx.height && vote.msg_type == pqc_types::MSG_TYPE_PREVOTE {
                    lock_prevotes
                        .entry((vote.round, vote.validator_address))
                        .or_insert(vote);
                }
            }
        }
        let said = if record.height == ctx.height {
            record.votes_said()?
        } else {
            Vec::new()
        };
        let (machine, actions) = if record.height == ctx.height {
            // This validator signed something at this height and then
            // stopped. Back in the round it was in, with its lock and the
            // votes it signed: one round above it would be alone there and
            // missing from the round the others are in (TASK-254).
            let locked = record.locked();
            if let Some((_, hash)) = locked {
                match std::fs::read(ctx.data_dir.join(WAL_BLOCK_FILE))
                    .ok()
                    .and_then(|b| RocksDbChainStore::decode_block_bytes(&b).ok())
                {
                    Some(block) if block.metadata.block_hash.0 == hash => {
                        blocks.insert(hash, block);
                    }
                    _ => tracing::warn!(
                        height = ctx.height,
                        "the block this validator was locked on is not in the data directory; \
                         it will vote for it again when another validator proposes it"
                    ),
                }
            }
            // Without the block in hand the lock still binds the votes;
            // only the block itself cannot be proposed again from here.
            let in_hand = locked.is_some_and(|(_, hash)| blocks.contains_key(&hash));
            let round = record.round;
            tracing::info!(
                height = ctx.height,
                round,
                locked = locked.is_some(),
                votes_on_record = said.len(),
                "two-phase agreement: resuming a height this validator had signed in"
            );
            Bft::resume(
                ctx.me,
                ctx.validators.clone(),
                ctx.height,
                round,
                locked,
                in_hand,
                &said,
            )
        } else {
            Bft::start(ctx.me, ctx.validators.clone(), ctx.height)
        };
        // Rules version 11: votes of validators without a valid release
        // declaration count toward nothing; the quorum stays over all.
        let mut machine = machine;
        machine.ignore_votes_of(ctx.ignored.iter().copied());
        // Test network condition `UnheardAtHeight:<h>`: the link that
        // dropped this validator's votes is back when the validator is. It
        // resumes in the round it was in, so a condition still on there
        // would silence the very votes it comes back to say.
        #[cfg(feature = "attack-modes")]
        let ctx = {
            let mut ctx = ctx;
            if record.height == ctx.height
                && ctx.attack_mode.as_deref()
                    == Some(format!("UnheardAtHeight:{}", ctx.height).as_str())
            {
                ctx.attack_mode = None;
            }
            ctx
        };
        let mut running = Self {
            ctx,
            bft: machine,
            blocks,
            precommits: HashMap::new(),
            timers: Vec::new(),
            record,
            own_proposals: HashMap::new(),
            own_votes: HashMap::new(),
            last_said: Clock::now(),
            prevotes: lock_prevotes,
            lock_said: None,
            committed: false,
        };
        running.say_recorded(&said).await;
        running.perform(state, actions).await;
        Ok(Some(running))
    }

    fn over(&self) -> bool {
        self.committed
    }

    async fn on_event(&mut self, state: &SharedLiveNodeState, event: BftEvent) {
        if self.committed {
            return;
        }
        match event {
            BftEvent::Proposal(inbound) => self.on_proposal(state, *inbound).await,
            BftEvent::Vote(vote) => self.on_vote(state, vote).await,
        }
    }

    async fn on_proposal(&mut self, state: &SharedLiveNodeState, inbound: InboundProposal) {
        let InboundProposal { proposal, block } = inbound;
        let round = proposal.round;
        if round > self.bft.round().saturating_add(ROUND_WINDOW)
            || proposal.proposer != self.bft.proposer(round)
        {
            return;
        }
        let verdict = {
            let guard = state.lock().await;
            guard.judge_proposed_block(&proposal, &block, self.bft.validators())
        };
        let valid = match verdict {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(
                    height = self.ctx.height,
                    round,
                    proposer = %hex::encode(proposal.proposer),
                    block_hash = %hex::encode(proposal.block_hash),
                    error = %format!("{e:#}"),
                    "two-phase agreement: proposal refused, prevoting nil"
                );
                false
            }
        };
        if valid {
            self.blocks.entry(proposal.block_hash).or_insert(block);
        }
        #[cfg(feature = "attack-modes")]
        if valid && self.misbehaves("Equivocate") {
            self.sign_for_whatever_is_proposed(round, proposal.block_hash)
                .await;
        }
        let actions = self.bft.step_with(Input::Proposal {
            round,
            block: proposal.block_hash,
            valid_round: proposal.valid_round,
            valid,
        });
        self.perform(state, actions).await;
    }

    async fn on_vote(&mut self, state: &SharedLiveNodeState, vote: SignedVote) {
        let vote_type = match vote.msg_type {
            pqc_types::MSG_TYPE_PREVOTE => VoteType::Prevote,
            pqc_types::MSG_TYPE_PRECOMMIT => VoteType::Precommit,
            _ => return,
        };
        if vote.round > self.bft.round().saturating_add(ROUND_WINDOW) {
            return;
        }
        let block = (vote.block_hash != pqc_consensus::NIL_HASH).then_some(vote.block_hash);
        match vote_type {
            VoteType::Precommit => {
                self.precommits
                    .entry((vote.round, vote.validator_address))
                    .or_insert((block, vote.signature.clone()));
            }
            VoteType::Prevote => {
                self.prevotes
                    .entry((vote.round, vote.validator_address))
                    .or_insert_with(|| vote.clone());
            }
        }
        let actions = self.bft.step_with(Input::Vote {
            round: vote.round,
            vote_type,
            validator: vote.validator_address,
            block,
        });
        self.perform(state, actions).await;
    }

    /// Feed every timer that is due.
    async fn fire_due(&mut self, state: &SharedLiveNodeState) {
        let now = Clock::now();
        let mut due = Vec::new();
        self.timers.retain(|(at, kind, round)| {
            if *at <= now {
                due.push((*kind, *round));
                false
            } else {
                true
            }
        });
        for (kind, round) in due {
            let actions = self.bft.step_with(Input::Timeout { kind, round });
            self.perform(state, actions).await;
        }
    }

    fn next_timer(&self) -> Option<Clock> {
        self.timers.iter().map(|(at, _, _)| *at).min()
    }

    /// Do what the machine asks, in order. Proposing feeds the machine its
    /// own proposal, which asks for more.
    async fn perform(&mut self, state: &SharedLiveNodeState, actions: Vec<Action>) {
        let mut queue: VecDeque<Action> = actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                // Test condition `SilentProposer`: its turn comes and it
                // says nothing.
                #[cfg(feature = "attack-modes")]
                Action::Propose { round, .. } if self.misbehaves("SilentProposer") => {
                    tracing::warn!(
                        height = self.ctx.height,
                        round,
                        "[ATTACK MODE: SilentProposer] not proposing"
                    );
                    self.arm(TimeoutKind::Propose, round);
                }
                Action::Propose { round, block } => match self.propose(state, round, block).await {
                    Ok(Some((hash, valid_round))) => {
                        #[cfg(feature = "attack-modes")]
                        if valid_round.is_none() && self.misbehaves("Equivocate") {
                            self.propose_a_second_block(state, round, hash).await;
                        }
                        queue.extend(self.bft.step_with(Input::Proposal {
                            round,
                            block: hash,
                            valid_round,
                            valid: true,
                        }));
                    }
                    Ok(None) => self.arm(TimeoutKind::Propose, round),
                    Err(e) => {
                        tracing::error!(
                            height = self.ctx.height,
                            round,
                            error = %format!("{e:#}"),
                            "two-phase agreement: could not propose; the round will time out"
                        );
                        self.arm(TimeoutKind::Propose, round);
                    }
                },
                Action::Vote {
                    round,
                    vote_type,
                    block,
                } => {
                    if let Err(e) = self.vote(state, round, vote_type, block).await {
                        tracing::error!(
                            height = self.ctx.height,
                            round,
                            error = %format!("{e:#}"),
                            "two-phase agreement: could not sign a vote"
                        );
                    }
                }
                Action::ScheduleTimeout { kind, round } => self.arm(kind, round),
                Action::Decide { round, block } => {
                    self.commit(state, round, block).await;
                    return;
                }
            }
        }
    }

    fn arm(&mut self, kind: TimeoutKind, round: u32) {
        self.timers
            .push((Clock::now() + timeout_of(kind, round), kind, round));
    }

    /// Put `(round, step, block)` on record, with the lock as it stands,
    /// before anything is signed. `false` when the record forbids it.
    async fn put_on_record(
        &mut self,
        round: u32,
        step: u8,
        block: Option<BlockId>,
    ) -> Result<bool> {
        if !self
            .record
            .allows(self.ctx.height, round, step, block.as_ref())
        {
            tracing::warn!(
                height = self.ctx.height,
                round,
                step,
                on_record_round = self.record.round,
                on_record_step = self.record.step,
                "two-phase agreement: not signing — this validator already signed at or past \
                 this point of the height"
            );
            return Ok(false);
        }
        let locked = self.bft.locked();
        let lock_changed = locked != self.record.locked();
        let locked_bytes = match locked {
            Some((_, hash)) if lock_changed => match self.blocks.get(&hash) {
                Some(stored) => Some(
                    RocksDbChainStore::encode_block_bytes(stored)
                        .map_err(|e| anyhow!("encoding the locked block: {e}"))?,
                ),
                None => None,
            },
            _ => None,
        };
        // With the lock, the prevotes it was taken on: after a restart this
        // validator can still show the others why it is locked.
        let lock_prevotes = match locked {
            Some(lock) if lock_changed => Some(encode_lock_prevotes(&self.prevotes_for(lock))?),
            _ => None,
        };
        let mut said = if self.record.height == self.ctx.height {
            self.record.said_or_last()
        } else {
            Vec::new()
        };
        if step != STEP_PROPOSAL {
            let vote = (round, step, block.as_ref().map(hex::encode));
            if !said.contains(&vote) {
                said.push(vote);
            }
        }
        let record = SignedRecord {
            height: self.ctx.height,
            round,
            step,
            block: block.as_ref().map(hex::encode),
            locked: locked.map(|(r, hash)| (r, hex::encode(hash))),
            said,
        };
        let dir = self.ctx.data_dir.clone();
        let to_write = record.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if let Some(bytes) = locked_bytes {
                write_synced(&dir, WAL_BLOCK_FILE, &bytes)?;
            }
            if let Some(bytes) = lock_prevotes {
                write_synced(&dir, WAL_POLKA_FILE, &bytes)?;
            }
            write_synced(&dir, WAL_FILE, &serde_json::to_vec(&to_write)?)
        })
        .await
        .context("writing the signing record panicked")??;
        self.record = record;
        Ok(true)
    }

    /// Build (or take again) the block of `round`, sign the proposal and
    /// send it. Returns the block and its `valid_round`, or `None` when the
    /// signing record forbids proposing here.
    async fn propose(
        &mut self,
        state: &SharedLiveNodeState,
        round: u32,
        again: Option<(BlockId, u32)>,
    ) -> Result<Option<(BlockId, Option<u32>)>> {
        let (stored, valid_round) = match again {
            Some((hash, valid_round)) => (
                self.blocks
                    .get(&hash)
                    .cloned()
                    .ok_or_else(|| anyhow!("the block to propose again is not in hand"))?,
                Some(valid_round),
            ),
            None => (self.build(state).await?, None),
        };
        // Test condition `ReplayProposer`: instead of a new block it
        // proposes the block of the height before, again.
        #[cfg(feature = "attack-modes")]
        let stored = if again.is_none() && self.misbehaves("ReplayProposer") {
            match self.block_to_replay(state).await {
                Some(old) => {
                    tracing::warn!(
                        height = self.ctx.height,
                        round,
                        replayed = %hex::encode(old.metadata.block_hash.0),
                        "[ATTACK MODE: ReplayProposer] proposing the block of the height before"
                    );
                    old
                }
                None => stored,
            }
        } else {
            stored
        };
        let hash = stored.metadata.block_hash.0;
        if !self.put_on_record(round, STEP_PROPOSAL, Some(hash)).await? {
            return Ok(None);
        }
        self.blocks.entry(hash).or_insert(stored);
        self.send_proposal(round, hash, valid_round).await?;
        self.own_proposals.insert(round, (hash, valid_round));
        tracing::info!(
            height = self.ctx.height,
            round,
            block_hash = %hex::encode(hash),
            again = valid_round.is_some(),
            "two-phase agreement: proposed"
        );
        tracing::info!(
            target: "viper.audit",
            event = "block_proposed",
            height = self.ctx.height,
            block_hash = %hex::encode(hash),
            proposer = %hex::encode(self.ctx.me),
        );
        Ok(Some((hash, valid_round)))
    }

    /// Sign the proposal of `round` for a block in hand and publish it.
    async fn send_proposal(
        &mut self,
        round: u32,
        hash: BlockId,
        valid_round: Option<u32>,
    ) -> Result<()> {
        let stored = self
            .blocks
            .get(&hash)
            .ok_or_else(|| anyhow!("the proposed block is not in hand"))?;
        let block_bytes = RocksDbChainStore::encode_block_bytes(stored)
            .map_err(|e| anyhow!("encoding the proposed block: {e}"))?;
        let preimage = pqc_consensus::proposal_preimage(
            &self.ctx.fork_digest,
            self.ctx.height,
            round,
            valid_round.map_or(-1, |r| i32::try_from(r).unwrap_or(i32::MAX)),
            &hash,
        );
        let signer = self.ctx.signer.clone();
        let signature = tokio::task::spawn_blocking(move || signer.sign_consensus(&preimage))
            .await
            .context("proposal signing task panicked")?
            .map_err(|e| anyhow!("signing the proposal: {e}"))?;
        let proposal = SignedProposal {
            height: self.ctx.height,
            round,
            valid_round,
            block_hash: hash,
            proposer: self.ctx.me,
            signature,
            block: block_bytes,
        };
        let envelope = crate::p2p::proposal_envelope(&self.ctx.chain_id, &proposal);
        crate::p2p::publish_if_enabled(self.ctx.handle.as_ref(), envelope).await;
        self.last_said = Clock::now();
        Ok(())
    }

    /// Sign a vote and publish it; returns the signature.
    async fn send_vote(
        &mut self,
        round: u32,
        vote_type: VoteType,
        block: Option<BlockId>,
    ) -> Result<SignedVote> {
        let vote_step = match vote_type {
            VoteType::Prevote => pqc_consensus::VoteStep::Prevote,
            VoteType::Precommit => pqc_consensus::VoteStep::Precommit,
        };
        let block_hash = block.unwrap_or(pqc_consensus::NIL_HASH);
        let (fork_digest, signer, me, height) = (
            self.ctx.fork_digest,
            self.ctx.signer.clone(),
            self.ctx.me,
            self.ctx.height,
        );
        let vote = tokio::task::spawn_blocking(move || {
            crate::p2p::build_signed_vote_with(
                |preimage| signer.sign_consensus(preimage),
                &fork_digest,
                me,
                height,
                round,
                vote_step,
                block_hash,
            )
        })
        .await
        .context("vote signing task panicked")?
        .map_err(|e| anyhow!("signing the vote: {e}"))?;
        // Test network condition `UnheardAtHeight:<h>`: in round 0 of that
        // height this validator votes and nobody hears it — what a link
        // that drops its messages does to it, until the validator restarts.
        #[cfg(feature = "attack-modes")]
        if round == 0
            && self.ctx.attack_mode.as_deref()
                == Some(format!("UnheardAtHeight:{}", self.ctx.height).as_str())
        {
            tracing::warn!(
                height = self.ctx.height,
                "[ATTACK MODE: UnheardAtHeight] vote signed and not published"
            );
            self.last_said = Clock::now();
            return Ok(vote);
        }
        let envelope = crate::p2p::consensus_vote_envelope(&self.ctx.chain_id, &vote);
        crate::p2p::publish_if_enabled(self.ctx.handle.as_ref(), envelope).await;
        self.last_said = Clock::now();
        Ok(vote)
    }

    /// Is it time to say again what this validator said in its round?
    fn quiet_too_long(&self) -> bool {
        !self.committed && self.last_said.elapsed() >= Duration::from_millis(SAY_AGAIN_AFTER_MS)
    }

    /// Publish again the votes on the signing record of a height this
    /// validator comes back to, and keep them as its own: the same
    /// statements, signed afresh, so the record has nothing to add. The
    /// others count it where it was; its precommit signature is there if
    /// that round decides.
    async fn say_recorded(&mut self, said: &[(u32, VoteType, Option<BlockId>)]) {
        for (round, vote_type, block) in said.iter().copied() {
            match self.send_vote(round, vote_type, block).await {
                Ok(vote) => {
                    self.own_votes.insert((round, vote_type), block);
                    match vote_type {
                        VoteType::Precommit => {
                            self.precommits
                                .entry((round, self.ctx.me))
                                .or_insert((block, vote.signature));
                        }
                        VoteType::Prevote => {
                            self.prevotes.entry((round, self.ctx.me)).or_insert(vote);
                        }
                    }
                }
                Err(e) => tracing::warn!(
                    height = self.ctx.height,
                    round,
                    error = %format!("{e:#}"),
                    "two-phase agreement: a vote on record could not be said again"
                ),
            }
        }
    }

    /// Publish again this validator's proposal of its current round and
    /// its votes of this height, every round of it: a validator that comes
    /// back to an earlier round needs the votes of that round, not of the
    /// one this validator has reached. The same statements, signed afresh
    /// (a hedged signature differs every time, so the network does not take
    /// them for copies it has already carried): nothing that was not said
    /// before, so the signing record has nothing to add.
    async fn say_again(&mut self) {
        let round = self.bft.round();
        self.last_said = Clock::now();
        if let Some((hash, valid_round)) = self.own_proposals.get(&round).copied() {
            if let Err(e) = self.send_proposal(round, hash, valid_round).await {
                tracing::debug!(error = %format!("{e:#}"), "two-phase agreement: proposal not repeated");
            }
        }
        let mut votes: Vec<((u32, VoteType), Option<BlockId>)> = self
            .own_votes
            .iter()
            .map(|(slot, block)| (*slot, *block))
            .collect();
        votes.sort_unstable();
        for ((vote_round, vote_type), block) in votes {
            if let Err(e) = self.send_vote(vote_round, vote_type, block).await {
                tracing::debug!(error = %format!("{e:#}"), "two-phase agreement: vote not repeated");
            }
        }
        tracing::debug!(
            height = self.ctx.height,
            round,
            "two-phase agreement: height not moving, said again"
        );
        self.say_the_lock_again().await;
    }

    /// The prevotes this validator holds for `block` in `round`.
    fn prevotes_for(&self, (round, block): (u32, BlockId)) -> Vec<SignedVote> {
        let mut votes: Vec<SignedVote> = self
            .prevotes
            .iter()
            .filter(|((r, _), vote)| *r == round && vote.block_hash == block)
            .map(|(_, vote)| vote.clone())
            .collect();
        votes.sort_by_key(|vote| vote.validator_address);
        votes
    }

    /// Send again the prevotes behind this validator's lock, or behind the
    /// block it will propose again, once the round they were cast in is
    /// past and the height is still open.
    ///
    /// A validator that saw a quorum of prevotes for a block in round `r`
    /// votes for nothing else afterwards, and proposes that block again
    /// with `valid_round = r`. The others prevote it only if they have
    /// seen the same quorum (Algorithm 1, line 28). If those prevotes did
    /// not reach them — a link that was down in round `r`, a validator
    /// that was not there — nothing in the later rounds carries them, and
    /// the height does not close: one validator holds to its block, the
    /// others cannot know why. Seen on viper-testnet-7 with two
    /// validators, the first time one of them voted and was not heard.
    /// These are votes already signed, the others' and this validator's:
    /// nothing new is said, so the signing record has nothing to add.
    async fn say_the_lock_again(&mut self) {
        let lock = match (self.bft.locked(), self.bft.valid()) {
            (Some(l), Some(v)) => Some(if v.0 > l.0 { v } else { l }),
            (l, v) => l.or(v),
        };
        let Some(lock) = lock else { return };
        if self.bft.round() <= lock.0 {
            return;
        }
        if let Some((said, when)) = self.lock_said {
            if said == lock && when.elapsed() < Duration::from_millis(SAY_THE_LOCK_AGAIN_AFTER_MS) {
                return;
            }
        }
        let votes = self.prevotes_for(lock);
        if votes.is_empty() {
            return;
        }
        for vote in &votes {
            let envelope = crate::p2p::consensus_vote_envelope(&self.ctx.chain_id, vote);
            crate::p2p::publish_if_enabled(self.ctx.handle.as_ref(), envelope).await;
        }
        self.lock_said = Some((lock, Clock::now()));
        tracing::info!(
            height = self.ctx.height,
            round = self.bft.round(),
            lock_round = lock.0,
            block_hash = %hex::encode(lock.1),
            prevotes = votes.len(),
            "two-phase agreement: sent again the prevotes this validator is locked on"
        );
    }

    /// A new block on the tip, from this node's mempool.
    async fn build(&mut self, state: &SharedLiveNodeState) -> Result<StoredBlock> {
        let timestamp = next_block_timestamp(state).await;
        let mut guard = state.lock().await;
        if guard.disk.height().saturating_add(1) != self.ctx.height {
            bail!("the tip moved");
        }
        let mut proposer = guard
            .proposer
            .take()
            .ok_or_else(|| anyhow!("validator node without a block builder"))?;
        proposer.set_proposer(self.ctx.me);
        let built = {
            let LiveNodeState {
                state: store,
                mempool,
                ..
            } = &mut *guard;
            proposer.build_next_block(store, mempool, timestamp)
        };
        guard.proposer = Some(proposer);
        let proposal = built.context("building the block")?;
        // What does not execute against the tip will not execute against
        // it later either.
        for skipped in &proposal.execution.skipped {
            guard.mempool.evict(&skipped.tx_hash.0);
        }
        Ok(stored_from_proposal(&proposal))
    }

    /// Sign a vote and send it. The machine has already counted it.
    async fn vote(
        &mut self,
        state: &SharedLiveNodeState,
        round: u32,
        vote_type: VoteType,
        block: Option<BlockId>,
    ) -> Result<()> {
        let _ = state;
        let record_step = match vote_type {
            VoteType::Prevote => STEP_PREVOTE,
            VoteType::Precommit => STEP_PRECOMMIT,
        };
        // Test condition `Abstain`: it never votes.
        #[cfg(feature = "attack-modes")]
        if self.misbehaves("Abstain") {
            return Ok(());
        }
        #[cfg(feature = "attack-modes")]
        if vote_type == VoteType::Precommit
            && self.ctx.attack_mode.as_deref() == Some("WithholdPrecommit")
        {
            tracing::warn!(
                height = self.ctx.height,
                round,
                "[ATTACK MODE: WithholdPrecommit] not signing the precommit"
            );
            return Ok(());
        }
        if !self.put_on_record(round, record_step, block).await? {
            return Ok(());
        }
        // Test condition `Equivocate`: with every vote for a block, a vote
        // of the same round and step for nothing. Which of the two goes out
        // first, and is the one the others count, alternates with the
        // height and the round.
        #[cfg(feature = "attack-modes")]
        let nil_first = block.is_some()
            && self.misbehaves("Equivocate")
            && (self.ctx.height + u64::from(round)) % 2 == 1;
        #[cfg(feature = "attack-modes")]
        if nil_first {
            self.send_vote(round, vote_type, None).await?;
        }
        let vote = self.send_vote(round, vote_type, block).await?;
        #[cfg(feature = "attack-modes")]
        if block.is_some() && self.misbehaves("Equivocate") && !nil_first {
            self.send_vote(round, vote_type, None).await?;
        }
        self.own_votes.insert((round, vote_type), block);
        match vote_type {
            VoteType::Precommit => {
                self.precommits
                    .entry((round, self.ctx.me))
                    .or_insert((block, vote.signature));
            }
            VoteType::Prevote => {
                self.prevotes.entry((round, self.ctx.me)).or_insert(vote);
            }
        }
        tracing::debug!(
            height = self.ctx.height,
            round,
            ?vote_type,
            block_hash = %hex::encode(block.unwrap_or(pqc_consensus::NIL_HASH)),
            "two-phase agreement: voted"
        );
        Ok(())
    }

    /// The machine decided: the block, with the precommits of `round`, goes
    /// to disk through the path every imported block takes.
    async fn commit(&mut self, state: &SharedLiveNodeState, round: u32, block: BlockId) {
        let height = self.ctx.height;
        let Some(mut stored) = self.blocks.get(&block).cloned() else {
            tracing::error!(
                height,
                block_hash = %hex::encode(block),
                "two-phase agreement: decided a block that is not in hand; waiting for it \
                 from the network"
            );
            return;
        };
        stored.block.commit_signatures = self
            .bft
            .precommitters(round, block)
            .into_iter()
            .filter_map(|validator| {
                let (voted, signature) = self.precommits.get(&(round, validator))?;
                if *voted != Some(block) {
                    return None;
                }
                Some(pqc_types::block::CommitSig {
                    validator_address: validator.to_vec(),
                    // Rules version 6: the precommits are composite.
                    sig_alg_id: if self.ctx.hybrid {
                        AlgId::MlDsa65EcdsaP384
                    } else {
                        *self.ctx.alg_ids.get(&validator)?
                    },
                    round,
                    signature: signature.clone(),
                })
            })
            .collect();
        let built_here = stored.block.header.proposer.as_slice() == self.ctx.me.as_slice();
        let included = stored.metadata.included_count;
        let outcome = {
            let mut guard = state.lock().await;
            let outcome = guard.import_remote_block(stored);
            if outcome.is_ok() && built_here {
                guard.blocks_produced += 1;
            }
            outcome
        };
        match outcome {
            Ok(ImportOutcome::Imported | ImportOutcome::Duplicate) => {
                self.committed = true;
                tracing::info!(
                    height,
                    round,
                    block_hash = %hex::encode(block),
                    included,
                    "block committed (two-phase agreement)"
                );
                tracing::info!(
                    target: "viper.audit",
                    event = "block_finalized",
                    height,
                    block_hash = %hex::encode(block),
                    included_tx_count = included,
                );
                emit_block_gossip(state, height).await;
                emit_archival_submissions_if_epoch_boundary(state, height).await;
                rotate_kem_if_epoch_boundary(state, height).await;
                emit_light_client_attestation_if_committee_member(state, height).await;
            }
            Ok(other) => tracing::error!(
                height,
                round,
                block_hash = %hex::encode(block),
                outcome = ?other,
                "two-phase agreement: the decided block does not extend this node's tip; \
                 waiting for the chain from the network"
            ),
            Err(e) => tracing::error!(
                height,
                round,
                block_hash = %hex::encode(block),
                error = %format!("{e:#}"),
                "two-phase agreement: the decided block did not import; waiting for it from \
                 the network"
            ),
        }
    }
}

// ── The loop ────────────────────────────────────────────────────────────────

/// What a validator that breaks the rules on purpose does, for the tests
/// of `tests/byzantine_collusion.rs`. None of it is compiled into a
/// release binary.
#[cfg(feature = "attack-modes")]
impl Running {
    /// Is this validator run with the test condition `name`?
    fn misbehaves(&self, name: &str) -> bool {
        self.ctx.attack_mode.as_deref() == Some(name)
    }

    /// `Equivocate`, as proposer: a second, different block for the round
    /// it has just proposed in, and its votes for that one too.
    async fn propose_a_second_block(
        &mut self,
        state: &SharedLiveNodeState,
        round: u32,
        first: BlockId,
    ) {
        let second = match self.build(state).await {
            Ok(stored) if stored.metadata.block_hash.0 != first => stored,
            Ok(_) => return,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "[ATTACK MODE: Equivocate] no second block");
                return;
            }
        };
        let hash = second.metadata.block_hash.0;
        self.blocks.entry(hash).or_insert(second);
        tracing::warn!(
            height = self.ctx.height,
            round,
            first = %hex::encode(first),
            second = %hex::encode(hash),
            "[ATTACK MODE: Equivocate] proposing a second block for the same round"
        );
        if let Err(e) = self.send_proposal(round, hash, None).await {
            tracing::warn!(error = %format!("{e:#}"), "[ATTACK MODE: Equivocate] second proposal not sent");
        }
        self.sign_for_whatever_is_proposed(round, hash).await;
    }

    /// `Equivocate`, as voter: a prevote and a precommit for a block as
    /// soon as it is proposed, whatever this validator has signed before
    /// and whether or not anybody else prevoted the block. Nothing of it
    /// goes on the signing record.
    async fn sign_for_whatever_is_proposed(&mut self, round: u32, block: BlockId) {
        for vote_type in [VoteType::Prevote, VoteType::Precommit] {
            if let Err(e) = self.send_vote(round, vote_type, Some(block)).await {
                tracing::warn!(error = %format!("{e:#}"), "[ATTACK MODE: Equivocate] vote not sent");
            }
        }
    }

    /// `ReplayProposer`: the block at the tip, as it was proposed (without
    /// the signatures that committed it).
    async fn block_to_replay(&self, state: &SharedLiveNodeState) -> Option<StoredBlock> {
        let guard = state.lock().await;
        let mut old = guard
            .disk
            .chain()
            .get_stored_block_by_height(self.ctx.height.checked_sub(1)?)?
            .clone();
        old.block.commit_signatures.clear();
        Some(old)
    }
}

/// Messages that arrived for a height the loop has not started.
#[derive(Default)]
struct Stash {
    votes: VecDeque<SignedVote>,
    proposals: VecDeque<Box<InboundProposal>>,
}

impl Stash {
    fn push(&mut self, event: BftEvent) {
        match event {
            BftEvent::Vote(vote) => {
                if self.votes.len() == STASH_MAX_VOTES {
                    self.votes.pop_front();
                }
                self.votes.push_back(vote);
            }
            BftEvent::Proposal(proposal) => {
                if self.proposals.len() == STASH_MAX_PROPOSALS {
                    self.proposals.pop_front();
                }
                self.proposals.push_back(proposal);
            }
        }
    }

    fn drop_below(&mut self, height: u64) {
        self.votes.retain(|v| v.height >= height);
        self.proposals.retain(|p| p.proposal.height >= height);
    }

    fn has(&self, height: u64) -> bool {
        self.votes.iter().any(|v| v.height == height)
            || self.proposals.iter().any(|p| p.proposal.height == height)
    }

    /// Take out everything for `height`: proposals first, so the votes
    /// that follow find their block.
    fn take(&mut self, height: u64) -> Vec<BftEvent> {
        let mut events = Vec::new();
        let (mine, rest): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.proposals)
            .into_iter()
            .partition(|p| p.proposal.height == height);
        self.proposals = rest;
        events.extend(mine.into_iter().map(BftEvent::Proposal));
        let (mine, rest): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.votes)
            .into_iter()
            .partition(|v| v.height == height);
        self.votes = rest;
        events.extend(mine.into_iter().map(BftEvent::Vote));
        events
    }
}

/// Is it time to start the next height? `block_time` after the tip was
/// seen; with nothing to include, only when the tip is `idle` old or
/// another validator has already spoken for the height.
fn time_to_start(
    since_tip: Duration,
    block_time: Duration,
    idle: Option<Duration>,
    mempool_empty: bool,
    others_started: bool,
) -> bool {
    if since_tip < block_time {
        return false;
    }
    match idle {
        None => true,
        Some(idle) => !mempool_empty || others_started || since_tip >= idle,
    }
}

async fn sleep_until_maybe(at: Option<Clock>) {
    match at {
        Some(at) => time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

pub(super) async fn bft_loop(
    state: SharedLiveNodeState,
    mut shutdown_rx: watch::Receiver<bool>,
    mut events: mpsc::UnboundedReceiver<BftEvent>,
) -> Result<()> {
    let (block_time, idle, mut tip) = {
        let guard = state.lock().await;
        (
            Duration::from_millis(guard.config.devnet.block_time_ms.max(1)),
            guard.config.idle_block_interval()?,
            guard.disk.height(),
        )
    };
    let mut tip_seen = Clock::now();
    let mut stash = Stash::default();
    let mut running: Option<Running> = None;
    let mut ticker = time::interval(Duration::from_millis(TICK_MS));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // A height this node could not start (no validator key for it, or a
    // signing record it cannot read) is tried again once per block time,
    // not at every tick.
    let mut not_before = Clock::now();

    loop {
        let next_timer = running.as_ref().and_then(Running::next_timer);
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            maybe_event = events.recv() => {
                let Some(event) = maybe_event else { break };
                match running.as_mut() {
                    Some(r) if event.height() == r.ctx.height => r.on_event(&state, event).await,
                    Some(r) if event.height() < r.ctx.height => {}
                    _ => stash.push(event),
                }
            }
            () = sleep_until_maybe(next_timer) => {
                if let Some(r) = running.as_mut() {
                    r.fire_due(&state).await;
                }
            }
            _ = ticker.tick() => {}
        }
        if let Some(r) = running.as_mut() {
            if r.quiet_too_long() {
                r.say_again().await;
            }
        }

        // Where the chain is now: the height may have ended here (decided)
        // or elsewhere (the block came from the network).
        let (now_tip, mempool_empty, mine) = {
            let guard = state.lock().await;
            let now_tip = guard.disk.height();
            (
                now_tip,
                guard.mempool.is_empty(),
                bft_rules_at(&guard.config, now_tip.saturating_add(1)),
            )
        };
        if now_tip != tip {
            tip = now_tip;
            tip_seen = Clock::now();
        }
        if running
            .as_ref()
            .is_some_and(|r| r.over() || r.ctx.height <= tip)
        {
            running = None;
        }
        if running.is_some() {
            continue;
        }
        let next = tip.saturating_add(1);
        stash.drop_below(next);
        if !mine
            || Clock::now() < not_before
            || !time_to_start(
                tip_seen.elapsed(),
                block_time,
                idle,
                mempool_empty,
                stash.has(next),
            )
        {
            continue;
        }
        match Running::begin(&state).await {
            Ok(Some(mut r)) => {
                for event in stash.take(r.ctx.height) {
                    r.on_event(&state, event).await;
                }
                running = Some(r);
            }
            // Not a validator at this height: nothing to do until the tip
            // moves. Messages for it are of no use to this node.
            Ok(None) => {
                stash.take(next);
                not_before = Clock::now() + block_time;
            }
            Err(e) => {
                not_before = Clock::now() + block_time;
                tracing::error!(
                    height = next,
                    error = %format!("{e:#}"),
                    "two-phase agreement: cannot start the height"
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pqcd-bft-record-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_prevotes_of_a_lock_survive_a_restart() {
        let dir = dir("lock-prevotes");
        assert!(read_lock_prevotes(&dir).is_empty(), "no file, no prevotes");
        let vote = |validator: u8| SignedVote {
            msg_type: pqc_types::MSG_TYPE_PREVOTE,
            height: 12,
            round: 3,
            block_hash: [9u8; 32],
            validator_address: [validator; 32],
            signature: vec![validator; 16],
        };
        let votes = vec![vote(1), vote(2), vote(3)];
        write_synced(
            &dir,
            WAL_POLKA_FILE,
            &encode_lock_prevotes(&votes).expect("encode"),
        )
        .expect("write");
        assert_eq!(read_lock_prevotes(&dir), votes);
        // A file that does not read is a lock without its proof, not a crash.
        std::fs::write(dir.join(WAL_POLKA_FILE), b"not cbor").expect("write");
        assert!(read_lock_prevotes(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_second_vote_for_another_block_is_told_apart_from_a_vote_said_again() {
        let vote = |block: u8, sig: u8| pqc_types::SignedVote {
            msg_type: pqc_types::MSG_TYPE_PREVOTE,
            height: 9,
            round: 1,
            block_hash: [block; 32],
            validator_address: [7u8; 32],
            signature: vec![sig; 4],
        };
        let mut seen = BftSeen::default();
        assert!(seen.signed_twice(&vote(1, 1)).is_none());
        // Said again: a new signature over the same vote.
        assert!(seen.signed_twice(&vote(1, 2)).is_none());
        // Another block: the first vote comes back, once.
        assert_eq!(seen.signed_twice(&vote(2, 3)), Some(vote(1, 1)));
        assert!(seen.signed_twice(&vote(2, 3)).is_none());
        assert!(seen.signed_twice(&vote(3, 4)).is_none());
        // Another round, type or validator is another vote.
        let mut other = vote(2, 5);
        other.round = 2;
        assert!(seen.signed_twice(&other).is_none());
        let mut other = vote(2, 5);
        other.msg_type = pqc_types::MSG_TYPE_PRECOMMIT;
        assert!(seen.signed_twice(&other).is_none());
        let mut other = vote(2, 5);
        other.validator_address = [8u8; 32];
        assert!(seen.signed_twice(&other).is_none());
        // A closed height is forgotten.
        seen.prune(9);
        assert!(seen.signed_twice(&vote(2, 6)).is_none());
    }

    #[test]
    fn a_round_nobody_can_be_in_yet_is_outside_the_window() {
        let tip = 1_000_000_000_000_000_000u64;
        let at = |ms: u64| tip + ms * 1_000_000;
        // At once: the first rounds are inside the slack, a far one is not.
        assert!(round_is_plausible(0, tip, at(0)));
        assert!(round_is_plausible(9, tip, at(0)));
        assert!(!round_is_plausible(10, tip, at(0)));
        assert!(!round_is_plausible(1_000, tip, at(0)));
        assert!(!round_is_plausible(u32::MAX, tip, at(0)));
        // Time opens the window: round 20 starts 115 s after the tip.
        assert!(!round_is_plausible(20, tip, at(80_000)));
        assert!(round_is_plausible(20, tip, at(85_000)));
        // A clock behind the tip's timestamp reads as "no time passed".
        assert!(round_is_plausible(9, tip, tip - 5_000_000_000));
        assert!(!round_is_plausible(10, tip, tip - 5_000_000_000));
        // Genesis (0) or a timestamp in seconds: the window is wide open.
        assert!(round_is_plausible(1_000, 0, at(0)));
        assert!(round_is_plausible(1_000, 1_800_000_000, at(0)));
    }

    #[test]
    fn an_empty_record_allows_the_first_signature() {
        let record = SignedRecord::default();
        assert!(record.allows(1, 0, STEP_PROPOSAL, Some(&[1; 32])));
    }

    #[test]
    fn the_record_allows_only_what_comes_after_or_the_same_again() {
        let record = SignedRecord {
            height: 10,
            round: 2,
            step: STEP_PREVOTE,
            block: Some(hex::encode([7u8; 32])),
            locked: None,
            said: Vec::new(),
        };
        // The same vote again.
        assert!(record.allows(10, 2, STEP_PREVOTE, Some(&[7; 32])));
        // Another block, or nil, at the same point: that is signing twice.
        assert!(!record.allows(10, 2, STEP_PREVOTE, Some(&[8; 32])));
        assert!(!record.allows(10, 2, STEP_PREVOTE, None));
        // Earlier points of the height, and earlier heights.
        assert!(!record.allows(10, 2, STEP_PROPOSAL, Some(&[7; 32])));
        assert!(!record.allows(10, 1, STEP_PRECOMMIT, Some(&[7; 32])));
        assert!(!record.allows(9, 5, STEP_PRECOMMIT, Some(&[7; 32])));
        // Later points.
        assert!(record.allows(10, 2, STEP_PRECOMMIT, None));
        assert!(record.allows(10, 3, STEP_PROPOSAL, Some(&[9; 32])));
        assert!(record.allows(11, 0, STEP_PREVOTE, None));
    }

    #[test]
    fn the_record_survives_a_restart_with_its_lock() {
        let dir = dir("roundtrip");
        let record = SignedRecord {
            height: 4,
            round: 1,
            step: STEP_PRECOMMIT,
            block: Some(hex::encode([3u8; 32])),
            locked: Some((1, hex::encode([3u8; 32]))),
            said: vec![
                (0, STEP_PREVOTE, None),
                (0, STEP_PRECOMMIT, None),
                (1, STEP_PREVOTE, Some(hex::encode([3u8; 32]))),
                (1, STEP_PRECOMMIT, Some(hex::encode([3u8; 32]))),
            ],
        };
        write_synced(&dir, WAL_FILE, &serde_json::to_vec(&record).unwrap()).unwrap();
        let back = SignedRecord::load(&dir).unwrap();
        assert_eq!(back, record);
        assert_eq!(back.locked(), Some((1, [3u8; 32])));
        assert_eq!(
            back.votes_said().unwrap(),
            vec![
                (0, VoteType::Prevote, None),
                (0, VoteType::Precommit, None),
                (1, VoteType::Prevote, Some([3u8; 32])),
                (1, VoteType::Precommit, Some([3u8; 32])),
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_of_an_earlier_release_gives_its_last_vote() {
        // v0.16.0 wrote no `said`: the last signature is the one vote known.
        let dir = dir("legacy");
        let json = format!(
            r#"{{"height":9,"round":2,"step":1,"block":"{}","locked":null}}"#,
            hex::encode([5u8; 32])
        );
        std::fs::write(dir.join(WAL_FILE), json).unwrap();
        let record = SignedRecord::load(&dir).unwrap();
        assert_eq!(
            record.votes_said().unwrap(),
            vec![(2, VoteType::Prevote, Some([5u8; 32]))]
        );
        // A proposal is not a vote, and a validator that never signed said
        // nothing.
        let proposal = SignedRecord {
            step: STEP_PROPOSAL,
            ..record.clone()
        };
        assert!(proposal.votes_said().unwrap().is_empty());
        assert!(SignedRecord::default().votes_said().unwrap().is_empty());
        // A hash that does not read stops the height.
        let broken = SignedRecord {
            said: vec![(0, STEP_PREVOTE, Some("zz".to_string()))],
            ..record
        };
        assert!(broken.votes_said().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_data_directory_without_a_record_is_a_validator_that_never_signed() {
        let dir = dir("fresh");
        assert_eq!(SignedRecord::load(&dir).unwrap(), SignedRecord::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_record_that_does_not_parse_stops_the_height() {
        let dir = dir("broken");
        std::fs::write(dir.join(WAL_FILE), b"{not json").unwrap();
        assert!(SignedRecord::load(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_height_waits_for_the_block_time_whatever_else_is_true() {
        let block = Duration::from_secs(6);
        let idle = Some(Duration::from_secs(60));
        assert!(!time_to_start(
            Duration::from_secs(5),
            block,
            idle,
            false,
            true
        ));
        assert!(!time_to_start(
            Duration::from_secs(5),
            block,
            None,
            false,
            false
        ));
        assert!(time_to_start(
            Duration::from_secs(6),
            block,
            None,
            true,
            false
        ));
    }

    #[test]
    fn an_idle_network_waits_for_the_heartbeat_unless_someone_started() {
        let block = Duration::from_secs(6);
        let idle = Some(Duration::from_secs(60));
        assert!(!time_to_start(
            Duration::from_secs(30),
            block,
            idle,
            true,
            false
        ));
        assert!(time_to_start(
            Duration::from_secs(60),
            block,
            idle,
            true,
            false
        ));
        // A transaction waiting, or a proposal or vote already here.
        assert!(time_to_start(
            Duration::from_secs(7),
            block,
            idle,
            false,
            false
        ));
        assert!(time_to_start(
            Duration::from_secs(7),
            block,
            idle,
            true,
            true
        ));
    }

    #[test]
    fn timers_grow_with_the_round() {
        assert_eq!(
            timeout_of(TimeoutKind::Propose, 0),
            Duration::from_millis(3_000)
        );
        assert_eq!(
            timeout_of(TimeoutKind::Propose, 2),
            Duration::from_millis(4_000)
        );
        assert_eq!(
            timeout_of(TimeoutKind::Prevote, 1),
            Duration::from_millis(1_500)
        );
        assert_eq!(
            timeout_of(TimeoutKind::Precommit, 0),
            Duration::from_millis(1_000)
        );
    }

    #[test]
    fn the_proposer_of_a_block_must_have_had_its_turn_by_the_commit_round() {
        let validators: Vec<ValidatorId> = (1u8..=4).map(|n| [n; 32]).collect();
        // Height 8, four validators: round 0 → validator 1, round 1 → 2.
        let first = bft::proposer_of(&validators, 8, 0);
        let second = bft::proposer_of(&validators, 8, 1);
        assert!(proposer_had_a_turn(&validators, 8, 0, &first));
        assert!(!proposer_had_a_turn(&validators, 8, 0, &second));
        assert!(proposer_had_a_turn(&validators, 8, 1, &first));
        assert!(proposer_had_a_turn(&validators, 8, 1, &second));
        // After a full rotation everybody had one.
        assert!(validators
            .iter()
            .all(|v| proposer_had_a_turn(&validators, 8, 3, v)));
        assert!(!proposer_had_a_turn(&validators, 8, 9, &[9u8; 32]));
        assert!(!proposer_had_a_turn(&[], 8, 0, &first));
    }

    #[test]
    fn a_vote_is_relayed_once_and_again_only_after_a_while() {
        let mut seen = BftSeen::default();
        let t0 = Instant::now();
        let voter = [7u8; 32];
        let prevote = pqc_types::MSG_TYPE_PREVOTE;
        assert_eq!(seen.note_vote(9, 0, prevote, voter, t0), Seen::First);
        // A copy right behind it goes no further.
        assert_eq!(
            seen.note_vote(9, 0, prevote, voter, t0 + Duration::from_millis(300)),
            Seen::JustNow
        );
        // Its author saying it again, later, for a validator that was not
        // there the first time.
        let later = t0 + RELAY_AGAIN_AFTER;
        assert_eq!(seen.note_vote(9, 0, prevote, voter, later), Seen::Again);
        assert_eq!(
            seen.note_vote(9, 0, prevote, voter, later + Duration::from_millis(10)),
            Seen::JustNow
        );
        // Another type, round or validator is another vote.
        assert_eq!(
            seen.note_vote(9, 0, pqc_types::MSG_TYPE_PRECOMMIT, voter, t0),
            Seen::First
        );
        assert_eq!(seen.note_vote(9, 1, prevote, voter, t0), Seen::First);
        assert_eq!(seen.note_vote(9, 0, prevote, [8u8; 32], t0), Seen::First);
        assert_eq!(seen.note_proposal(9, 0, t0), Seen::First);
        assert_eq!(seen.note_proposal(9, 0, t0), Seen::JustNow);
        // A finished height is forgotten.
        seen.prune(9);
        assert_eq!(seen.note_vote(9, 0, prevote, voter, later), Seen::First);
    }

    #[test]
    fn commit_signatures_must_all_be_of_one_round() {
        let sig = |round| pqc_types::block::CommitSig {
            validator_address: vec![1; 32],
            sig_alg_id: AlgId::MlDsa65,
            round,
            signature: vec![0],
        };
        assert_eq!(single_commit_round(&[]), Ok(None));
        assert_eq!(single_commit_round(&[sig(0), sig(0), sig(0)]), Ok(Some(0)));
        assert_eq!(single_commit_round(&[sig(2), sig(2)]), Ok(Some(2)));
        // A third of the validators in round 0 and another in round 1 are
        // not a quorum of either.
        assert_eq!(single_commit_round(&[sig(0), sig(0), sig(1)]), Err((0, 1)));
        assert_eq!(single_commit_round(&[sig(1), sig(0)]), Err((1, 0)));
    }

    #[test]
    fn the_stash_gives_back_a_height_proposals_first_and_forgets_the_past() {
        let vote = |height| SignedVote {
            msg_type: pqc_types::MSG_TYPE_PREVOTE,
            height,
            round: 0,
            block_hash: [0; 32],
            validator_address: [1; 32],
            signature: vec![1],
        };
        let mut stash = Stash::default();
        stash.push(BftEvent::Vote(vote(5)));
        stash.push(BftEvent::Vote(vote(6)));
        stash.push(BftEvent::Vote(vote(6)));
        assert!(stash.has(5) && stash.has(6) && !stash.has(7));
        stash.drop_below(6);
        assert!(!stash.has(5));
        assert_eq!(stash.take(6).len(), 2);
        assert!(!stash.has(6));
    }
}
