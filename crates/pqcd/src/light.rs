// SPDX-License-Identifier: BUSL-1.1
//! Light client that follows the validator set (ADR-107,
//! `specs/light-client.md`).
//!
//! A [`TrustedState`] is a height, the hash and state root of the block at
//! that height, the rules schedule and fork digest of the network, and the
//! validator set in force for the next block, with the history of the sets
//! since the trust point. It moves forward only through
//! [`TrustedState::apply_handoff`] (a block signed by the trusted set whose
//! state commits to a different active set) and
//! [`TrustedState::verify_and_update`] (the head, signed by the trusted set,
//! with the validator list of its state). The checks are
//! `viper_evidence::verify_block_by` and `viper_evidence::verify_handoff_by`,
//! the code that evidence files and snapshot proofs are checked with: the
//! signature rules of every rules version (ML-DSA-65, the composite with
//! ECDSA P-384 from version 6, the precommit preimage from version 3) come
//! from there, not from here.
//!
//! [`LightClient`] fetches what the steps need from a node: the
//! `/v1/light/*` routes of a 0.36 node, or the evidence file of any
//! attestation from an older one (it carries the same handoffs, the tip and
//! the validator list of the tip).

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use viper_evidence::{
    hashing, light_network, validator_set_of, verify::rules_version_at, verify_block_by,
    verify_handoff_by, Evidence, EvidenceBlock, FinalizedBlock, GenesisFile, Handoff, HexBytes,
    LightNetwork, NetworkAnchor, RulesUpgrade, SignerEntry, SignerSet, ValidatorSetProof,
    VerifyError,
};

/// Format name of a saved [`TrustedState`].
pub const LIGHT_STATE_FORMAT: &str = "viper-light-state-v1";
/// Format name of a [`HandoffsPage`].
pub const HANDOFFS_FORMAT: &str = "viper-light-handoffs-v1";
/// Format name of a [`LightTip`].
pub const TIP_FORMAT: &str = "viper-light-tip-v1";
/// The most handoffs one page of `GET /v1/light/handoffs` carries.
pub const MAX_HANDOFFS_PER_PAGE: usize = 32;

// ── Wire formats of the node routes ─────────────────────────────────────────

/// `GET /v1/light/handoffs?after=H&limit=N`: the validator-set changes above
/// `H`, oldest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HandoffsPage {
    pub format: String,
    /// Last block the node's validator-set index has seen.
    pub index_height: u64,
    pub handoffs: Vec<Handoff>,
    /// More changes follow the last one of this page.
    pub more: bool,
}

/// `GET /v1/light/tip`: the tip block with its commit signatures and the
/// validator records of the state after it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LightTip {
    pub format: String,
    pub block: EvidenceBlock,
    pub validators: ValidatorSetProof,
}

// ── Trusted state ───────────────────────────────────────────────────────────

/// Where the trust of a [`TrustedState`] comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustRoot {
    /// The genesis file of the network, by its SHA-256.
    Genesis { genesis_sha256: HexBytes },
    /// A block named by height and hash, after which the set changed.
    Checkpoint { height: u64, block_hash: HexBytes },
}

/// A validator set and the block after which it is in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetChange {
    /// The block whose state holds the set; 0 for the genesis set. The set
    /// signs the blocks from `height + 1` until the next change.
    pub height: u64,
    /// Hash of that block; empty for the genesis set.
    pub block_hash: HexBytes,
    pub validators: Vec<SignerEntry>,
}

/// What a light client keeps between runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedState {
    pub format: String,
    pub chain_id: String,
    pub fork_digest: HexBytes,
    /// Rules upgrades, oldest first.
    pub rules_schedule: Vec<RulesUpgrade>,
    pub trusted_from: TrustRoot,
    /// The latest block verified.
    pub height: u64,
    /// Its hash; empty at the genesis (height 0).
    pub block_hash: HexBytes,
    /// Its state root; empty at the genesis.
    pub state_root: HexBytes,
    /// The rules version of that block (1 at the genesis).
    pub rules_version: u16,
    /// Every set since the trust point, oldest first. The last one is in
    /// force for block `height + 1`.
    pub history: Vec<SetChange>,
}

/// Why a step was refused.
#[derive(Debug)]
pub enum LightError {
    /// A signature, a quorum, a witness or a header does not hold.
    Verify(VerifyError),
    /// The block is not above the trusted height.
    NotAhead { height: u64, trusted: u64 },
    /// Another block at the trusted height: two blocks finalized at one
    /// height, or a node lying about one of them.
    Conflict {
        height: u64,
        trusted: String,
        offered: String,
    },
    /// The node describes another network than the trusted one.
    WrongNetwork(String),
    /// The node declares rules upgrades that contradict the trusted ones.
    Schedule(String),
    /// The light state cannot say which set was in force there.
    Unknown(String),
    /// The saved state is malformed.
    State(String),
}

impl fmt::Display for LightError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verify(e) => write!(f, "{e}"),
            Self::NotAhead { height, trusted } => {
                write!(f, "block {height} is not above the trusted block {trusted}")
            }
            Self::Conflict {
                height,
                trusted,
                offered,
            } => write!(
                f,
                "CONFLICT at block {height}: the light state trusts {trusted}, the node offers \
                 {offered}"
            ),
            Self::WrongNetwork(m) => write!(f, "wrong network: {m}"),
            Self::Schedule(m) => write!(f, "rules schedule: {m}"),
            Self::Unknown(m) => write!(f, "{m}"),
            Self::State(m) => write!(f, "light state: {m}"),
        }
    }
}

impl std::error::Error for LightError {}

impl From<VerifyError> for LightError {
    fn from(e: VerifyError) -> Self {
        Self::Verify(e)
    }
}

/// A validator-set change crossed by a step, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeReport {
    pub height: u64,
    pub block_hash: [u8; 32],
    pub rules_version: u16,
    /// Signatures of the previous set on the block.
    pub signed_by: usize,
    pub size_before: usize,
    pub size_after: usize,
    /// Operators that entered the active set.
    pub joined: Vec<HexBytes>,
    /// Operators that left it.
    pub left: Vec<HexBytes>,
    /// Operators whose consensus key changed.
    pub rotated: Vec<HexBytes>,
    /// Operators whose classical key appeared or changed.
    pub classical: Vec<HexBytes>,
}

impl ChangeReport {
    fn new(finalized: &FinalizedBlock, before: &[SignerEntry], after: &[SignerEntry]) -> Self {
        let find = |set: &[SignerEntry], address: &HexBytes| {
            set.iter().find(|m| &m.address == address).cloned()
        };
        let mut report = Self {
            height: finalized.height,
            block_hash: finalized.hash,
            rules_version: finalized.rules_version,
            signed_by: finalized.signed_by,
            size_before: before.len(),
            size_after: after.len(),
            joined: Vec::new(),
            left: Vec::new(),
            rotated: Vec::new(),
            classical: Vec::new(),
        };
        for member in after {
            match find(before, &member.address) {
                None => report.joined.push(member.address.clone()),
                Some(old) => {
                    if old.consensus_alg_id != member.consensus_alg_id
                        || old.consensus_pk != member.consensus_pk
                    {
                        report.rotated.push(member.address.clone());
                    }
                    if old.classical_pk != member.classical_pk {
                        report.classical.push(member.address.clone());
                    }
                }
            }
        }
        for member in before {
            if find(after, &member.address).is_none() {
                report.left.push(member.address.clone());
            }
        }
        report
    }
}

impl fmt::Display for ChangeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let short = |list: &[HexBytes]| {
            list.iter()
                .map(|a| a.to_hex().chars().take(16).collect::<String>())
                .collect::<Vec<_>>()
                .join(", ")
        };
        write!(
            f,
            "block {} ({}…, rules v{}, signed by {} of {}): {} -> {} validators",
            self.height,
            &hex::encode(self.block_hash)[..16],
            self.rules_version,
            self.signed_by,
            self.size_before,
            self.size_before,
            self.size_after
        )?;
        for (what, list) in [
            ("joined", &self.joined),
            ("left", &self.left),
            ("consensus key rotated", &self.rotated),
            ("classical key registered", &self.classical),
        ] {
            if !list.is_empty() {
                write!(f, "; {what}: {}", short(list))?;
            }
        }
        Ok(())
    }
}

/// What [`TrustedState::apply_handoff`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandoffStep {
    /// The change was verified and the new set is trusted.
    Changed(ChangeReport),
    /// The light state already holds this change (pages overlap).
    AlreadyKnown,
}

/// What [`TrustedState::verify_and_update`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadStep {
    /// The block is the trusted one already.
    Unchanged,
    /// The block was verified and is the new trusted head; `change` when its
    /// state holds a different set (the head was itself a handoff).
    Advanced {
        height: u64,
        signed_by: usize,
        change: Option<ChangeReport>,
    },
}

fn hex32(bytes: &HexBytes, what: &str) -> Result<[u8; 32], LightError> {
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| LightError::State(format!("{what} is not 32 bytes")))
}

impl TrustedState {
    /// The state a genesis file gives: height 0, the genesis validators, the
    /// rules schedule this build knows for the network, extended by
    /// `node_anchor`'s when that one lists more (see [`Self::adopt_anchor`]).
    pub fn from_genesis(
        genesis: &GenesisFile,
        node_anchor: Option<&NetworkAnchor>,
    ) -> Result<Self, LightError> {
        let anchor = NetworkAnchor {
            chain_id: genesis.chain_id.clone(),
            fork_version: genesis.fork_version,
            genesis_validators: genesis.genesis_validators.clone(),
            rules_schedule: Vec::new(),
        };
        let (network, set) = light_network(&anchor)?;
        let mut state = Self {
            format: LIGHT_STATE_FORMAT.to_string(),
            chain_id: network.chain_id.clone(),
            fork_digest: network.fork_digest.as_slice().into(),
            rules_schedule: network.schedule.clone(),
            trusted_from: TrustRoot::Genesis {
                genesis_sha256: genesis.sha256.as_slice().into(),
            },
            height: 0,
            block_hash: HexBytes(Vec::new()),
            state_root: HexBytes(Vec::new()),
            rules_version: 1,
            history: vec![SetChange {
                height: 0,
                block_hash: HexBytes(Vec::new()),
                validators: set.members(),
            }],
        };
        if let Some(node_anchor) = node_anchor {
            state.adopt_anchor(node_anchor)?;
        }
        Ok(state)
    }

    /// The state a checkpoint gives: the handoff at `height`, whose block
    /// must hash to `block_hash`, on the network of `anchor` (the node's;
    /// for a network this build knows, its fork digest is compared with the
    /// compiled one). The block's signatures are not checked: the hash is
    /// the trust. Its validator list is checked against its state root.
    pub fn from_checkpoint(
        anchor: &NetworkAnchor,
        handoff: &Handoff,
        block_hash: &[u8; 32],
    ) -> Result<Self, LightError> {
        let (network, _) = light_network(anchor)?;
        let block = &handoff.block;
        let height = block.header.height;
        let hash = hashing::block_hash(block);
        if &hash != block_hash {
            return Err(LightError::Conflict {
                height,
                trusted: hex::encode(block_hash),
                offered: hex::encode(hash),
            });
        }
        let rules_version = rules_version_at(&network.schedule, height);
        if block.header.header_version != rules_version {
            return Err(LightError::Schedule(format!(
                "block {height} states rules version {}, the schedule gives {rules_version}",
                block.header.header_version
            )));
        }
        let state_root = <[u8; 32]>::try_from(block.header.state_root.as_slice())
            .map_err(|_| LightError::Unknown(format!("block {height}: state_root size")))?;
        let set = validator_set_of(&handoff.validators, &state_root, height)?;
        if set.is_empty() {
            return Err(LightError::Unknown(format!(
                "the state of block {height} has no active validator"
            )));
        }
        Ok(Self {
            format: LIGHT_STATE_FORMAT.to_string(),
            chain_id: network.chain_id.clone(),
            fork_digest: network.fork_digest.as_slice().into(),
            rules_schedule: network.schedule.clone(),
            trusted_from: TrustRoot::Checkpoint {
                height,
                block_hash: block_hash.as_slice().into(),
            },
            height,
            block_hash: hash.as_slice().into(),
            state_root: state_root.as_slice().into(),
            rules_version,
            history: vec![SetChange {
                height,
                block_hash: hash.as_slice().into(),
                validators: set.members(),
            }],
        })
    }

    /// Compare a node's description of the network with the trusted one:
    /// same chain id and fork digest; the rules upgrades both list must be
    /// equal, and upgrades the node lists beyond the trusted ones are taken
    /// only when they activate above the trusted height (a node cannot
    /// rewrite the rules of blocks already verified).
    pub fn adopt_anchor(&mut self, anchor: &NetworkAnchor) -> Result<(), LightError> {
        if anchor.chain_id != self.chain_id {
            return Err(LightError::WrongNetwork(format!(
                "the node is on {:?}, the light state on {:?}",
                anchor.chain_id, self.chain_id
            )));
        }
        let (network, _) = light_network(anchor)?;
        if network.fork_digest.as_slice() != self.fork_digest.as_slice() {
            return Err(LightError::WrongNetwork(format!(
                "the node's genesis validators give fork digest {}, the light state has {}",
                hex::encode(network.fork_digest),
                self.fork_digest.to_hex()
            )));
        }
        let theirs = &network.schedule;
        let common = theirs.len().min(self.rules_schedule.len());
        if theirs[..common] != self.rules_schedule[..common] {
            return Err(LightError::Schedule(format!(
                "the node's rules upgrades {theirs:?} differ from the trusted {:?}",
                self.rules_schedule
            )));
        }
        for upgrade in &theirs[common..] {
            if upgrade.activation_height <= self.height {
                return Err(LightError::Schedule(format!(
                    "the node declares rules version {} from block {}, at or below the trusted \
                     block {}",
                    upgrade.rules_version, upgrade.activation_height, self.height
                )));
            }
            self.rules_schedule.push(*upgrade);
        }
        Ok(())
    }

    /// The network the steps check against.
    pub fn network(&self) -> Result<LightNetwork, LightError> {
        let fork_digest = <[u8; 4]>::try_from(self.fork_digest.as_slice())
            .map_err(|_| LightError::State("fork_digest is not 4 bytes".into()))?;
        Ok(LightNetwork {
            chain_id: self.chain_id.clone(),
            fork_digest,
            schedule: self.rules_schedule.clone(),
        })
    }

    fn last_change(&self) -> Result<&SetChange, LightError> {
        self.history
            .last()
            .ok_or_else(|| LightError::State("no validator set".into()))
    }

    /// The set in force for block `height + 1`.
    pub fn current_set(&self) -> Result<SignerSet, LightError> {
        SignerSet::from_members(&self.last_change()?.validators).map_err(LightError::State)
    }

    /// The set that signs block `height`, when the light state knows it:
    /// above the trust point and at most one block above the trusted head
    /// (further up a change may lie that the state has not seen yet).
    pub fn set_in_force_at(&self, height: u64) -> Result<SignerSet, LightError> {
        let first = self
            .history
            .first()
            .ok_or_else(|| LightError::State("no validator set".into()))?;
        if height <= first.height {
            return Err(LightError::Unknown(format!(
                "block {height} is at or below the trust point (block {}): the light state \
                 does not know the set that signed it",
                first.height
            )));
        }
        if height > self.height.saturating_add(1) {
            return Err(LightError::Unknown(format!(
                "block {height} is above the light state (block {}): run `pqcd light sync` \
                 first",
                self.height
            )));
        }
        let change = self
            .history
            .iter()
            .rev()
            .find(|c| c.height < height)
            .ok_or_else(|| LightError::State("history does not reach the block".into()))?;
        SignerSet::from_members(&change.validators).map_err(LightError::State)
    }

    /// Check a block the light state knows the signing set of (see
    /// [`Self::set_in_force_at`]), without moving the state.
    pub fn verify_block(&self, block: &EvidenceBlock) -> Result<FinalizedBlock, LightError> {
        let set = self.set_in_force_at(block.header.height)?;
        Ok(verify_block_by(&self.network()?, &set, block)?)
    }

    fn advance(&mut self, finalized: &FinalizedBlock) {
        self.height = finalized.height;
        self.block_hash = finalized.hash.as_slice().into();
        self.state_root = finalized.state_root.as_slice().into();
        self.rules_version = finalized.rules_version;
    }

    /// Sequential step across one validator-set change: `handoff.block` must
    /// be above the trusted head and finalized by the trusted set, and its
    /// state must commit to a different active set, which becomes the
    /// trusted one. A handoff the history already holds (same height and
    /// hash) is skipped; another block at a height the state passed is a
    /// conflict or out of order.
    pub fn apply_handoff(&mut self, handoff: &Handoff) -> Result<HandoffStep, LightError> {
        let height = handoff.block.header.height;
        if height <= self.height {
            let hash = hashing::block_hash(&handoff.block);
            if let Some(known) = self.history.iter().find(|c| c.height == height) {
                if known.block_hash.as_slice() == hash.as_slice() {
                    return Ok(HandoffStep::AlreadyKnown);
                }
                return Err(LightError::Conflict {
                    height,
                    trusted: known.block_hash.to_hex(),
                    offered: hex::encode(hash),
                });
            }
            if height == self.height {
                return Err(LightError::Conflict {
                    height,
                    trusted: self.block_hash.to_hex(),
                    offered: hex::encode(hash),
                });
            }
            return Err(LightError::NotAhead {
                height,
                trusted: self.height,
            });
        }
        let before = self.last_change()?.validators.clone();
        let set = self.current_set()?;
        let (finalized, new_set) = verify_handoff_by(&self.network()?, &set, handoff)?;
        let after = new_set.members();
        let report = ChangeReport::new(&finalized, &before, &after);
        self.history.push(SetChange {
            height,
            block_hash: finalized.hash.as_slice().into(),
            validators: after,
        });
        self.advance(&finalized);
        Ok(HandoffStep::Changed(report))
    }

    /// Verify a new head and move the state to it: `block` above the
    /// trusted head (or the trusted block itself, which changes nothing),
    /// finalized by the trusted set; `validators` the complete validator
    /// list of its state, checked against its state root. When that list's
    /// active set differs from the trusted one, the head is a handoff and
    /// its set becomes the trusted one.
    pub fn verify_and_update(
        &mut self,
        block: &EvidenceBlock,
        validators: &ValidatorSetProof,
    ) -> Result<HeadStep, LightError> {
        let height = block.header.height;
        if height <= self.height {
            let hash = hashing::block_hash(block);
            if height == self.height && hash.as_slice() == self.block_hash.as_slice() {
                return Ok(HeadStep::Unchanged);
            }
            if height == self.height {
                return Err(LightError::Conflict {
                    height,
                    trusted: self.block_hash.to_hex(),
                    offered: hex::encode(hash),
                });
            }
            return Err(LightError::NotAhead {
                height,
                trusted: self.height,
            });
        }
        let set = self.current_set()?;
        let finalized = verify_block_by(&self.network()?, &set, block)?;
        let after = validator_set_of(validators, &finalized.state_root, height)?;
        let change = if after != set {
            let before = self.last_change()?.validators.clone();
            let members = after.members();
            let report = ChangeReport::new(&finalized, &before, &members);
            self.history.push(SetChange {
                height,
                block_hash: finalized.hash.as_slice().into(),
                validators: members,
            });
            Some(report)
        } else {
            None
        };
        self.advance(&finalized);
        Ok(HeadStep::Advanced {
            height,
            signed_by: finalized.signed_by,
            change,
        })
    }

    /// Read a saved state. The file is the caller's own: it is trusted as
    /// it is, only its shape is checked.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let bytes = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("failed to read {}: {e}", path.display()))?;
        let state: Self = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow::anyhow!("{} is not a light state: {e}", path.display()))?;
        state.check_shape()?;
        Ok(state)
    }

    fn check_shape(&self) -> Result<(), LightError> {
        if self.format != LIGHT_STATE_FORMAT {
            return Err(LightError::State(format!(
                "format is {:?}, this version reads {LIGHT_STATE_FORMAT}",
                self.format
            )));
        }
        self.network()?;
        self.current_set()?;
        if self.height > 0 {
            hex32(&self.block_hash, "block_hash")?;
            hex32(&self.state_root, "state_root")?;
        }
        let mut previous: Option<u64> = None;
        for change in &self.history {
            if previous.is_some_and(|p| change.height <= p) || change.height > self.height {
                return Err(LightError::State("history is out of order".into()));
            }
            previous = Some(change.height);
        }
        Ok(())
    }

    /// Write the state: a temporary file beside `path`, synced, renamed.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        use std::io::Write as _;
        let bytes = serde_json::to_vec_pretty(self)?;
        let tmp = path.with_extension("tmp");
        {
            let mut file = std::fs::File::create(&tmp)
                .map_err(|e| anyhow::anyhow!("failed to create {}: {e}", tmp.display()))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            anyhow::anyhow!(
                "failed to rename {} to {}: {e}",
                tmp.display(),
                path.display()
            )
        })?;
        Ok(())
    }
}

// ── Client ──────────────────────────────────────────────────────────────────

/// Where the node's answers come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeApi {
    /// The `/v1/light/*` routes (0.36 and later).
    Light,
    /// The evidence file of an attestation (nodes before 0.36).
    Evidence,
}

/// What the node gave for one sync: its network, the changes, the tip.
struct Fetched {
    anchor: NetworkAnchor,
    handoffs: Vec<Handoff>,
    tip: Option<(EvidenceBlock, ValidatorSetProof)>,
}

/// The outcome of [`LightClient::sync`].
#[derive(Debug, Clone)]
pub struct SyncReport {
    pub api: NodeApi,
    pub from_height: u64,
    pub to_height: u64,
    pub tip_hash: String,
    /// Signatures of the trusted set on the tip block.
    pub tip_signed_by: Option<usize>,
    pub validators: usize,
    pub changes: Vec<ChangeReport>,
}

/// A transaction listed in a finalized block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInclusion {
    pub tx_hash: [u8; 32],
    pub height: u64,
    pub block_hash: [u8; 32],
    pub tx_index: usize,
    pub signed_by: usize,
    pub validators: usize,
}

/// An HTTP client of one node.
pub struct LightClient {
    http: reqwest::Client,
    base: String,
}

impl LightClient {
    pub fn new(base: &str) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .user_agent(concat!("pqcd-light/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            http,
            base: base.trim_end_matches('/').to_string(),
        })
    }

    /// `GET path`: `None` on 404, the body otherwise; other errors in words.
    async fn get(&self, path: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let url = format!("{}{path}", self.base);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("failed to reach {url}: {e}"))?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| anyhow::anyhow!("{url} did not answer in full: {e}"))?;
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            let message = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v["message"]
                        .as_str()
                        .or_else(|| v["error"].as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
            anyhow::bail!("{url} answered HTTP {status} {message}");
        }
        Ok(Some(body.to_vec()))
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> anyhow::Result<Option<T>> {
        match self.get(path).await? {
            None => Ok(None),
            Some(body) => serde_json::from_slice(&body)
                .map(Some)
                .map_err(|e| anyhow::anyhow!("{}{path}: unexpected answer: {e}", self.base)),
        }
    }

    /// Which API the node speaks, and its network.
    async fn probe(&self) -> anyhow::Result<(NodeApi, Option<NetworkAnchor>)> {
        match self.get_json::<NetworkAnchor>("/v1/light/network").await? {
            Some(anchor) => Ok((NodeApi::Light, Some(anchor))),
            None => Ok((NodeApi::Evidence, None)),
        }
    }

    /// The evidence file of the latest attestation the node lists: the
    /// handoffs, the tip and its validator list of a node before 0.36.
    async fn any_evidence(&self) -> anyhow::Result<Evidence> {
        let list: serde_json::Value = self
            .get_json("/v1/attestations?limit=1")
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "the node has neither the light-client routes nor an attestation list"
                )
            })?;
        let id = list["data"][0]["attestation_id"]
            .as_str()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "the node has no light-client routes and no attestation to fetch the \
                     evidence of"
                )
            })?
            .to_string();
        self.evidence_of(&id).await
    }

    async fn evidence_of(&self, id_hex: &str) -> anyhow::Result<Evidence> {
        let body = self
            .get(&format!("/v1/evidence/{id_hex}"))
            .await?
            .ok_or_else(|| anyhow::anyhow!("the node serves no evidence for {id_hex}"))?;
        viper_evidence::parse_evidence(&body)
            .map_err(|e| anyhow::anyhow!("the evidence of {id_hex} is not readable: {e}"))
    }

    async fn fetch(&self, after: u64) -> anyhow::Result<(NodeApi, Fetched)> {
        let (api, anchor) = self.probe().await?;
        match (api, anchor) {
            (NodeApi::Light, Some(anchor)) => {
                let mut handoffs = Vec::new();
                let mut from = after;
                loop {
                    let page: HandoffsPage = self
                        .get_json(&format!(
                            "/v1/light/handoffs?after={from}&limit={MAX_HANDOFFS_PER_PAGE}"
                        ))
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("the node lost its handoffs route"))?;
                    if page.format != HANDOFFS_FORMAT {
                        anyhow::bail!("unknown handoffs format {:?}", page.format);
                    }
                    let last = page.handoffs.last().map(|h| h.block.header.height);
                    handoffs.extend(page.handoffs);
                    match last {
                        Some(last) if page.more && last > from => from = last,
                        _ => break,
                    }
                }
                let tip: Option<LightTip> = self.get_json("/v1/light/tip").await?;
                let tip = match tip {
                    Some(tip) if tip.format == TIP_FORMAT => Some((tip.block, tip.validators)),
                    Some(tip) => anyhow::bail!("unknown tip format {:?}", tip.format),
                    None => None,
                };
                Ok((
                    api,
                    Fetched {
                        anchor,
                        handoffs,
                        tip,
                    },
                ))
            }
            _ => {
                let evidence = self.any_evidence().await?;
                Ok((
                    NodeApi::Evidence,
                    Fetched {
                        anchor: evidence.network,
                        handoffs: evidence
                            .handoffs
                            .into_iter()
                            .filter(|h| h.block.header.height > after)
                            .collect(),
                        tip: Some((evidence.state.block, evidence.state.validators)),
                    },
                ))
            }
        }
    }

    /// A light state from a checkpoint `height:hash`: the node must list a
    /// validator-set change at that height.
    pub async fn checkpoint(&self, height: u64, hash: &[u8; 32]) -> anyhow::Result<TrustedState> {
        let (_, fetched) = self.fetch(height.saturating_sub(1)).await?;
        let handoff = fetched
            .handoffs
            .iter()
            .find(|h| h.block.header.height == height)
            .ok_or_else(|| {
                let heights: Vec<u64> = fetched
                    .handoffs
                    .iter()
                    .map(|h| h.block.header.height)
                    .collect();
                anyhow::anyhow!(
                    "the node lists no validator-set change at block {height} (changes at or \
                     above it: {heights:?}). A checkpoint must be a block after which the set \
                     changed; or trust the genesis file."
                )
            })?;
        Ok(TrustedState::from_checkpoint(
            &fetched.anchor,
            handoff,
            hash,
        )?)
    }

    /// The node's network description, for a state started from a genesis.
    pub async fn anchor(&self) -> anyhow::Result<Option<NetworkAnchor>> {
        Ok(self.probe().await?.1)
    }

    /// Follow from `state` to the node's tip: every change the node lists
    /// above the trusted height, then the tip. `state` is changed only by
    /// verified steps; on an error it holds the last verified one.
    pub async fn sync(
        &self,
        state: &mut TrustedState,
        mut on_change: impl FnMut(&ChangeReport),
    ) -> anyhow::Result<SyncReport> {
        let from_height = state.height;
        let mut changes = Vec::new();
        let mut tip_signed_by = None;
        let mut attempt = 0;
        let api = loop {
            attempt += 1;
            let (api, fetched) = self.fetch(state.height).await?;
            state.adopt_anchor(&fetched.anchor)?;
            for handoff in &fetched.handoffs {
                if let HandoffStep::Changed(report) = state.apply_handoff(handoff)? {
                    on_change(&report);
                    changes.push(report);
                }
            }
            let Some((block, validators)) = &fetched.tip else {
                break api;
            };
            // A tip at or below the head (a node behind the last change it
            // listed, or the head itself) moves nothing.
            if block.header.height < state.height {
                break api;
            }
            match state.verify_and_update(block, validators) {
                Ok(HeadStep::Advanced {
                    signed_by, change, ..
                }) => {
                    tip_signed_by = Some(signed_by);
                    if let Some(report) = change {
                        on_change(&report);
                        changes.push(report);
                    }
                    break api;
                }
                Ok(HeadStep::Unchanged) => break api,
                // The set may have changed between the list of changes and
                // the tip: ask once more from where the state now is.
                Err(LightError::Verify(_)) if attempt < 2 => continue,
                Err(e) => return Err(e.into()),
            }
        };
        Ok(SyncReport {
            api,
            from_height,
            to_height: state.height,
            tip_hash: state.block_hash.to_hex(),
            tip_signed_by,
            validators: state.current_set()?.len(),
            changes,
        })
    }

    /// Is the transaction `tx_hash` listed in a block finalized by the set
    /// the light state holds for that block? The block comes from
    /// `/v1/light/blocks/{height}`, or, from a node before 0.36, from the
    /// evidence file when the transaction is an attestation.
    pub async fn verify_tx(
        &self,
        state: &TrustedState,
        tx_hash: &[u8; 32],
    ) -> anyhow::Result<TxInclusion> {
        let hash_hex = hex::encode(tx_hash);
        let tx: serde_json::Value = self
            .get_json(&format!("/v1/txs/{hash_hex}"))
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("the node knows no transaction {hash_hex} in a block")
            })?;
        let height = tx["block_height"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("the node gives no block height for {hash_hex}"))?;
        let block = match self
            .get_json::<EvidenceBlock>(&format!("/v1/light/blocks/{height}"))
            .await?
        {
            Some(block) => block,
            None => {
                let evidence = self.evidence_of(&hash_hex).await.map_err(|e| {
                    anyhow::anyhow!(
                        "the node serves neither /v1/light/blocks nor the evidence of this \
                         transaction: {e}"
                    )
                })?;
                evidence.inclusion.block
            }
        };
        if block.header.height != height {
            anyhow::bail!(
                "the node says block {height}, and sent block {}",
                block.header.height
            );
        }
        let finalized = state.verify_block(&block)?;
        let tx_index = block
            .tx_hashes
            .iter()
            .position(|h| h.as_slice() == tx_hash.as_slice())
            .ok_or_else(|| {
                anyhow::anyhow!("block {height} is finalized but does not list {hash_hex}")
            })?;
        Ok(TxInclusion {
            tx_hash: *tx_hash,
            height,
            block_hash: finalized.hash,
            tx_index,
            signed_by: finalized.signed_by,
            validators: finalized.signers.len(),
        })
    }
}

#[cfg(test)]
#[path = "light/tests.rs"]
mod tests;
