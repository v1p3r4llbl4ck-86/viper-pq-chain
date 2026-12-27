// SPDX-License-Identifier: Apache-2.0
//! Rule upgrades at a block height.
//!
//! A network is born once. After that, a change of consensus rules does not
//! come with a new genesis: it is scheduled at a block height, every node
//! applies the old rules below that height and the new ones from it, and a
//! node replaying the chain from block 1 crosses the boundary the same way
//! the network did.
//!
//! The schedule of a public network is compiled in ([`builtin_schedule`])
//! and mirrored for humans in `UPGRADES.md` (a test keeps the two equal).
//! A header states the rules it was built under in `header_version`, and a
//! header whose version is not the one the schedule gives for its height is
//! invalid ([`UpgradeSchedule::check_header`]). `header_version` is hashed
//! into the block hash, and votes are over block hashes: a validator that
//! missed an upgrade cannot help finalise a block of the upgraded chain,
//! nor the other way round.

use core::fmt;

/// Rules a network is born with.
pub const RULES_VERSION_V1: u16 = 1;

/// Highest rules version this build can apply. A header above it is not
/// "invalid", it is from the future: the node must stop following and tell
/// the operator to upgrade.
#[cfg(not(feature = "test-rules-v15"))]
pub const MAX_SUPPORTED_RULES_VERSION: u16 = RULES_VERSION_V14;
/// With `test-rules-v15` the build also knows a version 15 that changes
/// nothing but the header version: it exists to exercise a boundary this
/// release has no real rule for yet (an old node meeting a newer network).
#[cfg(feature = "test-rules-v15")]
pub const MAX_SUPPORTED_RULES_VERSION: u16 = 15;

/// Rules version 2 — block time as the specification has it (ADR-053
/// §T1.1): `BlockHeader.timestamp` is Unix **nanoseconds** and is strictly
/// greater than the parent's. Version 1 nodes wrote Unix seconds and
/// checked nothing.
pub const RULES_VERSION_V2: u16 = 2;

/// Rules version 3 — agreement in two voting phases with rounds (ADR-077).
/// A block is final with a quorum of precommits **of one round**, and its
/// `proposer` is a validator whose turn had come by that round. Version 2
/// accepted precommits of mixed rounds and did not look at `proposer`.
pub const RULES_VERSION_V3: u16 = 3;

/// Rules version 4 — admission of validators (ADR-078). A
/// `ValidatorRegister` needs a self-bond of at least
/// [`crate::validator::VALIDATOR_MIN_SELF_BOND`] and enters the validator
/// as a candidate; candidates become active at heights that are multiples
/// of [`crate::validator::VALIDATOR_ACTIVATION_PERIOD_BLOCKS`], in
/// registration order, under the churn limit. Up to version 3 any bond
/// above zero was enough and the validator was active from the next block.
pub const RULES_VERSION_V4: u16 = 4;

/// Rules version 5 — classical keys (ADR-088). The composite signature
/// ML-DSA-65 + ECDSA P-384 (`AlgId::MlDsa65EcdsaP384`) enters the algorithm
/// registry, so accounts can hold and sign with composite keys, and a
/// validator can register the P-384 key that will stand next to its ML-DSA
/// consensus key (`ValidatorRegisterClassicalKey`). Consensus messages are
/// signed as before. Up to version 4 the algorithm and the transaction do
/// not exist.
pub const RULES_VERSION_V5: u16 = 5;

/// Rules version 6 — hybrid consensus signatures (ADR-088). Proposals,
/// prevotes, precommits (and so the commit signatures of a block),
/// light-client attestations and the votes inside equivocation evidence
/// are composite signatures: ML-DSA-65 **and** ECDSA P-384 with the key
/// the validator registered under version 5. A consensus message with an
/// ML-DSA signature alone is invalid. Up to version 5 they carry ML-DSA
/// alone.
pub const RULES_VERSION_V6: u16 = 6;

/// Are consensus messages composite under `rules_version` (ADR-088)?
pub fn hybrid_consensus(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V6
}

/// Rules version 7 — validator accountability (ADR-090,
/// SPEC-ACCOUNTABILITY-001 §8, TASK-253). A bond stays slashable for as
/// long as evidence against it can be submitted: unbonding lasts
/// [`crate::validator::VALIDATOR_UNBONDING_PERIOD_V7`] blocks, the
/// evidence window is no longer than that, a released bond is zero in the
/// record and a slash never credits more than it took; retired consensus
/// keys are kept with the heights they were valid for and evidence is
/// checked against the key of its height; the slash fraction is the one of
/// the slashing-verifier registry; a slash tombstones the validator's keys
/// as well as its address; a slashed validator can unbond what is left of
/// its bond and never validate again. Up to version 6 none of this
/// applies. On `viper-testnet-7` from block 16 600.
pub const RULES_VERSION_V7: u16 = 7;

/// Are the accountability rules of version 7 in force under
/// `rules_version` (ADR-090)?
pub fn bonded_accountability(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V7
}

/// Rules version 8 — a transaction is checked again when it is executed
/// (KNOWN-ISSUES G-08 and G-12). Its nonce must equal the sender's nonce in
/// the state the block is applied to, and the fee the execution charges
/// must not exceed the fee the sender signed. A transaction that fails
/// either check is not executed: a proposer leaves it out, and a block that
/// carries one is invalid. Up to version 7 both were checked only when a
/// transaction entered a pool, so a block could carry a transaction already
/// executed and every node would execute it again, and a sender could be
/// charged more than it signed when the base fee rose after admission.
pub const RULES_VERSION_V8: u16 = 8;

/// Is a transaction checked again at execution under `rules_version`
/// (nonce and signed fee, rules version 8)?
pub fn execution_rechecks_tx(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V8
}

/// Rules version 9 — versions of an object and links between objects
/// (ADR-096 part 2, `specs/imprint.md`). The payload of
/// `attestation_create_lt` may carry `previous` (key 11: this attestation is
/// the next version of that one) and `links` (key 12: this object refers to
/// those). The chain checks them when the transaction is executed and
/// writes them in the attestation record. Up to version 8 a transaction
/// that carries either is not executed, as one with an unknown key was.
pub const RULES_VERSION_V9: u16 = 9;

/// May a long-lived attestation name a previous version and link to other
/// attestations under `rules_version` (rules version 9)?
pub fn object_relations(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V9
}

/// Rules version 10 — release publishers and release declarations
/// (ADR-098 §1-§3). At the first block of version 10 the state takes the
/// release publishers compiled in for the network
/// ([`builtin_release_publishers`]); from then on governance changes them
/// (`ReleasePublisherUpdate`). A validator declares which registered
/// release it runs (`ValidatorDeclareRelease`), and the chain checks the
/// declaration against the attestation of the release and the object proof
/// of the binary. Declarations do not change agreement yet. Up to version 9
/// the proposal type and the transaction do not exist.
pub const RULES_VERSION_V10: u16 = 10;

/// Are release publishers and release declarations in the state under
/// `rules_version` (rules version 10)?
pub fn release_declarations(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V10
}

/// Rules version 11 — declared quorum (ADR-098 §4-§5). The quorum stays
/// two thirds plus one of all active validators, but a commit signature, a
/// prevote or a precommit counts only when its validator holds a valid
/// release declaration at that height. Up to version 10 every vote of an
/// active validator counts.
pub const RULES_VERSION_V11: u16 = 11;

/// Do only votes of validators with a valid release declaration count
/// under `rules_version` (rules version 11)?
pub fn declared_quorum(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V11
}

/// Rules version 12 — protected mode (ADR-100 §3). Applying a valid
/// `SubmitEquivocationEvidence` puts the chain in protected mode for
/// [`PROTECTED_MODE_BLOCKS`]: no governance proposal, no passed proposal
/// takes effect, no `ValidatorRegister` and no `ValidatorUnjail`. Up to
/// version 11 a slash changes nothing but the slashed validator.
pub const RULES_VERSION_V12: u16 = 12;

/// Does a slash put the chain in protected mode under `rules_version`
/// (rules version 12)?
pub fn protected_mode(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V12
}

/// Rules version 13 — delegation and open validator entry (ADR-109). An
/// account can bond stake to a validator (`Delegate`), take it back after
/// the unbonding period (`Undelegate`); a validator sets the commission it
/// keeps on the fees it earns (`ValidatorSetCommission`), and shares the
/// rest with its delegators. A candidate enters the active set on stake:
/// self-bond plus delegations of at least
/// [`crate::staking::VALIDATOR_MIN_POWER`], one per activation height,
/// highest first; one that entered so and lost its stake leaves. Votes
/// still count one per validator. Up to version 12 none of this exists.
pub const RULES_VERSION_V13: u16 = 13;

/// Are delegation and open entry in force under `rules_version` (rules
/// version 13)?
pub fn delegation(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V13
}

/// Rules version 14 — a silent validator leaves (ADR-110). A validator
/// that entered on stake and has not been the proposer of a block for
/// [`crate::staking::LIVENESS_WINDOW_BLOCKS`] starts unbonding at the next
/// activation height, without a penalty. Up to version 13 nothing removes
/// a validator that stops working.
pub const RULES_VERSION_V14: u16 = 14;

/// Does a silent validator leave the set under `rules_version` (rules
/// version 14)?
pub fn liveness_exit(rules_version: u16) -> bool {
    rules_version >= RULES_VERSION_V14
}

/// How long protected mode lasts after a slash, in blocks (ADR-100 §3):
/// one day at the six-second block time. A later slash extends it.
pub const PROTECTED_MODE_BLOCKS: u64 = 14_400;

/// Smallest timestamp a version 2 header may carry: 2020-01-01T00:00:00Z
/// in nanoseconds. A value below it is not a nanosecond clock reading (a
/// seconds value is nine orders of magnitude smaller), so the unit is a
/// rule a node can check, not a convention.
pub const MIN_TIMESTAMP_NS_V2: u64 = 1_577_836_800 * 1_000_000_000;

/// A header timestamp in Unix seconds, whichever rules wrote it: version 1
/// headers carry seconds, later ones nanoseconds, and the two ranges do
/// not overlap ([`MIN_TIMESTAMP_NS_V2`] in seconds is the year 5 × 10¹⁰).
/// This is what the read API has always published as `timestamp`.
pub fn timestamp_unix_secs(header_timestamp: u64) -> u64 {
    if header_timestamp >= MIN_TIMESTAMP_NS_V2 {
        header_timestamp / 1_000_000_000
    } else {
        header_timestamp
    }
}

/// A header timestamp in Unix nanoseconds, whichever rules wrote it.
pub fn timestamp_unix_nanos(header_timestamp: u64) -> u64 {
    if header_timestamp >= MIN_TIMESTAMP_NS_V2 {
        header_timestamp
    } else {
        header_timestamp.saturating_mul(1_000_000_000)
    }
}

/// Why a header's timestamp is not valid under the rules of its height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampError {
    /// Not a Unix-nanosecond reading (below [`MIN_TIMESTAMP_NS_V2`]).
    NotNanoseconds { timestamp: u64 },
    /// Not strictly greater than the parent's.
    NotAfterParent { parent: u64, timestamp: u64 },
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNanoseconds { timestamp } => write!(
                f,
                "block timestamp {timestamp} is not Unix nanoseconds (rules version 2)"
            ),
            Self::NotAfterParent { parent, timestamp } => write!(
                f,
                "block timestamp {timestamp} is not after its parent's {parent} (rules version 2)"
            ),
        }
    }
}

/// The timestamp rule of `rules_version`. Version 1 has none. From version
/// 2 a timestamp is Unix nanoseconds and strictly greater than the
/// parent's (`parent_timestamp` is 0 for the first block).
pub fn check_timestamp(
    rules_version: u16,
    parent_timestamp: u64,
    timestamp: u64,
) -> Result<(), TimestampError> {
    if rules_version < RULES_VERSION_V2 {
        return Ok(());
    }
    if timestamp < MIN_TIMESTAMP_NS_V2 {
        return Err(TimestampError::NotNanoseconds { timestamp });
    }
    if timestamp <= parent_timestamp {
        return Err(TimestampError::NotAfterParent {
            parent: parent_timestamp,
            timestamp,
        });
    }
    Ok(())
}

/// The timestamp a proposer writes at `rules_version`, from its clock
/// (`now_ns`, Unix nanoseconds) and the parent's timestamp. Version 1:
/// Unix seconds, as those nodes always wrote. From version 2: the clock in
/// nanoseconds, pushed just past the parent if the clock is behind it, so
/// a proposer whose clock stepped back still builds a valid block.
pub fn proposer_timestamp(rules_version: u16, parent_timestamp: u64, now_ns: u64) -> u64 {
    if rules_version < RULES_VERSION_V2 {
        return now_ns / 1_000_000_000;
    }
    now_ns
        .max(MIN_TIMESTAMP_NS_V2)
        .max(parent_timestamp.saturating_add(1))
}

/// One scheduled change of rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Upgrade {
    /// Rules in force from `activation_height` on.
    pub rules_version: u16,
    /// First block built under `rules_version`.
    pub activation_height: u64,
}

/// Why a list of upgrades is not a schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleError {
    /// Version `found` follows version `previous`: versions go up one at a
    /// time, starting from 2.
    VersionGap { previous: u16, found: u16 },
    /// An upgrade activates at or before the previous one (or at height 0,
    /// which belongs to the genesis rules).
    HeightNotIncreasing { rules_version: u16, height: u64 },
    /// The schedule names rules this build cannot apply.
    Unsupported { rules_version: u16, supported: u16 },
}

impl fmt::Display for ScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionGap { previous, found } => write!(
                f,
                "upgrade schedule: rules version {found} follows {previous}; versions go up by one"
            ),
            Self::HeightNotIncreasing {
                rules_version,
                height,
            } => write!(
                f,
                "upgrade schedule: rules version {rules_version} activates at height {height}, \
                 not after the previous upgrade"
            ),
            Self::Unsupported {
                rules_version,
                supported,
            } => write!(
                f,
                "upgrade schedule: rules version {rules_version} is scheduled but this build \
                 applies versions up to {supported}; upgrade the node"
            ),
        }
    }
}

impl std::error::Error for ScheduleError {}

/// Why a header's version is not acceptable at its height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderVersionError {
    /// The header is built under rules this build does not know. The chain
    /// has moved on: the node must stop and be upgraded.
    FromTheFuture {
        height: u64,
        found: u16,
        supported: u16,
    },
    /// The header's version is known but is not the one in force at its
    /// height: the block is invalid (its producer missed an upgrade, or
    /// applied one this network has not scheduled).
    Mismatch {
        height: u64,
        expected: u16,
        found: u16,
    },
}

impl fmt::Display for HeaderVersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FromTheFuture {
                height,
                found,
                supported,
            } => write!(
                f,
                "block {height} is built under rules version {found}; this build applies \
                 versions up to {supported}. The network has upgraded: install a newer pqcd \
                 (see UPGRADES.md)"
            ),
            Self::Mismatch {
                height,
                expected,
                found,
            } => write!(
                f,
                "block {height} states rules version {found}, but version {expected} is in \
                 force at that height"
            ),
        }
    }
}

impl std::error::Error for HeaderVersionError {}

/// The rules in force at every height of one network.
///
/// Version 1 from height 0 is implicit; `upgrades` lists what comes after.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UpgradeSchedule {
    upgrades: Vec<Upgrade>,
}

impl UpgradeSchedule {
    /// A network that never changed its rules.
    pub fn genesis_only() -> Self {
        Self::default()
    }

    /// Build a schedule from the upgrades after genesis, in order.
    pub fn new(upgrades: Vec<Upgrade>) -> Result<Self, ScheduleError> {
        let mut previous_version = RULES_VERSION_V1;
        let mut previous_height = 0u64;
        for upgrade in &upgrades {
            if upgrade.rules_version != previous_version + 1 {
                return Err(ScheduleError::VersionGap {
                    previous: previous_version,
                    found: upgrade.rules_version,
                });
            }
            if upgrade.activation_height <= previous_height {
                return Err(ScheduleError::HeightNotIncreasing {
                    rules_version: upgrade.rules_version,
                    height: upgrade.activation_height,
                });
            }
            if upgrade.rules_version > MAX_SUPPORTED_RULES_VERSION {
                return Err(ScheduleError::Unsupported {
                    rules_version: upgrade.rules_version,
                    supported: MAX_SUPPORTED_RULES_VERSION,
                });
            }
            previous_version = upgrade.rules_version;
            previous_height = upgrade.activation_height;
        }
        Ok(Self { upgrades })
    }

    /// The upgrades after genesis, in order.
    pub fn upgrades(&self) -> &[Upgrade] {
        &self.upgrades
    }

    /// Rules in force for the block at `height`.
    pub fn rules_version_at(&self, height: u64) -> u16 {
        self.upgrades
            .iter()
            .rev()
            .find(|u| u.activation_height <= height)
            .map_or(RULES_VERSION_V1, |u| u.rules_version)
    }

    /// The height at which `rules_version` comes into force, if scheduled.
    pub fn activation_height_of(&self, rules_version: u16) -> Option<u64> {
        self.upgrades
            .iter()
            .find(|u| u.rules_version == rules_version)
            .map(|u| u.activation_height)
    }

    /// The first upgrade that activates after `height`, if one is scheduled.
    pub fn next_after(&self, height: u64) -> Option<Upgrade> {
        self.upgrades
            .iter()
            .copied()
            .find(|u| u.activation_height > height)
    }

    /// Is `header_version` the version a block at `height` must state?
    pub fn check_header(&self, height: u64, header_version: u16) -> Result<(), HeaderVersionError> {
        let expected = self.rules_version_at(height);
        if header_version == expected {
            return Ok(());
        }
        if header_version > MAX_SUPPORTED_RULES_VERSION {
            return Err(HeaderVersionError::FromTheFuture {
                height,
                found: header_version,
                supported: MAX_SUPPORTED_RULES_VERSION,
            });
        }
        Err(HeaderVersionError::Mismatch {
            height,
            expected,
            found: header_version,
        })
    }
}

/// Upgrades of the public networks: `(chain_id, &[(rules_version,
/// activation_height)])`. This table is the authority; `UPGRADES.md` is its
/// human-readable mirror and a test fails when they differ.
///
/// A network listed here ignores any schedule in the node configuration.
pub const BUILTIN_SCHEDULES: &[(&str, &[(u16, u64)])] = &[(
    "viper-testnet-7",
    &[
        (2, 2_400),
        (3, 2_500),
        (4, 4_000),
        (5, 13_600),
        (6, 15_100),
        (7, 16_600),
        (8, 21_000),
        (9, 22_400),
        (10, 29_000),
        (11, 32_000),
        (12, 34_000),
        (13, 42_000),
        (14, 48_000),
    ],
)];

/// The compiled-in schedule of `chain_id`, if it is a public network.
pub fn builtin_schedule(chain_id: &str) -> Option<UpgradeSchedule> {
    let (_, upgrades) = BUILTIN_SCHEDULES.iter().find(|(id, _)| *id == chain_id)?;
    let upgrades = upgrades
        .iter()
        .map(|&(rules_version, activation_height)| Upgrade {
            rules_version,
            activation_height,
        })
        .collect();
    // A built-in schedule this build cannot apply is a release bug; the
    // `builtin_schedules_are_valid` test catches it before it ships.
    UpgradeSchedule::new(upgrades).ok()
}

/// Release publishers of the public networks (ADR-097 §2, ADR-098 §1):
/// `(chain_id, &[account address])`. An attestation of a release folder
/// counts only when one of these accounts made it. From rules version 10
/// the state takes this list at the first block of the version and
/// governance changes it from then on; before, and for offline checks,
/// this table is the list (`viper_evidence::networks` reads it too).
pub const BUILTIN_RELEASE_PUBLISHERS: &[(&str, &[[u8; 32]])] = &[(
    "viper-testnet-7",
    &[[
        0xfb, 0xad, 0x2a, 0xa4, 0x40, 0xa6, 0x91, 0xa5, 0x12, 0xda, 0xa0, 0x46, 0xbe, 0xd2, 0xcd,
        0xe5, 0x44, 0xbe, 0x45, 0x3f, 0xb1, 0xb8, 0x24, 0x90, 0xcd, 0xde, 0x7f, 0xda, 0x3e, 0x9e,
        0x80, 0xd3,
    ]],
)];

/// Test only (`test-release-publishers`): the release publisher of the
/// local network [`TEST_RELEASE_NETWORK`], so that a test network can
/// register a release and its validators declare it.
#[cfg(feature = "test-release-publishers")]
pub const TEST_RELEASE_PUBLISHER: [u8; 32] = [0x9B; 32];

/// Test only (`test-release-publishers`): the network that has
/// [`TEST_RELEASE_PUBLISHER`].
#[cfg(feature = "test-release-publishers")]
pub const TEST_RELEASE_NETWORK: &str = "viper-release-test";

/// The compiled-in release publishers of `chain_id`; empty for a network
/// that has none (it registers no release).
pub fn builtin_release_publishers(chain_id: &str) -> &'static [[u8; 32]] {
    #[cfg(feature = "test-release-publishers")]
    if chain_id == TEST_RELEASE_NETWORK {
        return std::slice::from_ref(&TEST_RELEASE_PUBLISHER);
    }
    BUILTIN_RELEASE_PUBLISHERS
        .iter()
        .find(|(id, _)| *id == chain_id)
        .map_or(&[], |(_, publishers)| publishers)
}

/// ADR-101 K3: the rules version of a height never goes back, each
/// upgrade takes effect exactly at its height, and the switches of rules
/// versions 11 and 12 stay on once on. Proved by Kani for every schedule of
/// up to three upgrades that [`UpgradeSchedule::new`] accepts.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_upgrade() -> Upgrade {
        Upgrade {
            rules_version: kani::any(),
            activation_height: kani::any(),
        }
    }

    fn any_schedule() -> UpgradeSchedule {
        // One allocation of a fixed size per case: a symbolic length makes
        // the checker model the growth of the vector and runs out of memory.
        let len: u8 = kani::any();
        let upgrades = match len {
            0 => vec![],
            1 => vec![any_upgrade()],
            2 => vec![any_upgrade(), any_upgrade()],
            _ => vec![any_upgrade(), any_upgrade(), any_upgrade()],
        };
        let schedule = UpgradeSchedule::new(upgrades);
        kani::assume(schedule.is_ok());
        match schedule {
            Ok(schedule) => schedule,
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn the_rules_version_never_goes_back() {
        let schedule = any_schedule();
        let low: u64 = kani::any();
        let high: u64 = kani::any();
        kani::assume(low <= high);
        assert!(schedule.rules_version_at(low) <= schedule.rules_version_at(high));
        assert!(schedule.rules_version_at(high) <= MAX_SUPPORTED_RULES_VERSION);
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn each_upgrade_takes_effect_exactly_at_its_height() {
        let schedule = any_schedule();
        let index: usize = kani::any();
        kani::assume(index < schedule.upgrades().len());
        let upgrade = schedule.upgrades()[index];
        assert!(upgrade.activation_height > 0);
        assert!(schedule.rules_version_at(upgrade.activation_height) == upgrade.rules_version);
        assert!(schedule.rules_version_at(upgrade.activation_height - 1) < upgrade.rules_version);
    }

    #[kani::proof]
    fn the_switches_of_versions_11_and_12_stay_on() {
        let low: u16 = kani::any();
        let high: u16 = kani::any();
        kani::assume(low <= high);
        assert!(!declared_quorum(low) || declared_quorum(high));
        assert!(!protected_mode(low) || protected_mode(high));
        assert!(!release_declarations(low) || release_declarations(high));
        assert!(declared_quorum(RULES_VERSION_V11) && !declared_quorum(RULES_VERSION_V10));
        assert!(protected_mode(RULES_VERSION_V12) && !protected_mode(RULES_VERSION_V11));
    }

    #[kani::proof]
    fn the_switch_of_version_13_stays_on() {
        let low: u16 = kani::any();
        let high: u16 = kani::any();
        kani::assume(low <= high);
        assert!(!delegation(low) || delegation(high));
        assert!(delegation(RULES_VERSION_V13) && !delegation(RULES_VERSION_V12));
    }

    #[kani::proof]
    fn the_switch_of_version_14_stays_on() {
        let low: u16 = kani::any();
        let high: u16 = kani::any();
        kani::assume(low <= high);
        assert!(!liveness_exit(low) || liveness_exit(high));
        assert!(liveness_exit(RULES_VERSION_V14) && !liveness_exit(RULES_VERSION_V13));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(rules_version: u16, activation_height: u64) -> Upgrade {
        Upgrade {
            rules_version,
            activation_height,
        }
    }

    #[test]
    fn a_network_without_upgrades_runs_v1_forever() {
        let s = UpgradeSchedule::genesis_only();
        assert_eq!(s.rules_version_at(0), 1);
        assert_eq!(s.rules_version_at(u64::MAX), 1);
        assert_eq!(s.next_after(0), None);
        assert_eq!(s.check_header(10, 1), Ok(()));
    }

    #[test]
    fn release_publishers_are_per_network() {
        let publishers = builtin_release_publishers("viper-testnet-7");
        assert_eq!(publishers.len(), 1);
        let hex: String = publishers[0].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "fbad2aa440a691a512daa046bed2cde544be453fb1b82490cdde7fda3e9e80d3"
        );
        assert!(builtin_release_publishers("some-local-net").is_empty());
        assert!(!release_declarations(RULES_VERSION_V9));
        assert!(release_declarations(RULES_VERSION_V10));
        assert!(!declared_quorum(RULES_VERSION_V10));
        assert!(declared_quorum(RULES_VERSION_V11));
        assert!(!protected_mode(RULES_VERSION_V11));
        assert!(protected_mode(RULES_VERSION_V12));
    }

    #[test]
    fn builtin_schedules_are_valid() {
        for (chain_id, _) in BUILTIN_SCHEDULES {
            assert!(
                builtin_schedule(chain_id).is_some(),
                "{chain_id}: built-in schedule does not validate on this build"
            );
        }
        assert!(builtin_schedule("some-local-net").is_none());
    }

    /// `UPGRADES.md` at the repository root is the human-readable copy of
    /// [`BUILTIN_SCHEDULES`]. Every network of the table must be in the
    /// register with version 1 from block 0 and one row per upgrade, and the
    /// register must not name a network or an upgrade the table lacks.
    #[test]
    fn upgrades_md_matches_the_compiled_schedule() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../UPGRADES.md");
        let text = std::fs::read_to_string(path).expect("UPGRADES.md at the repository root");
        let mut documented: std::collections::BTreeMap<String, Vec<(u16, u64)>> =
            std::collections::BTreeMap::new();
        for line in text.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            // | `network` | version | from block | release | what |
            if cells.len() < 6 || !cells[1].starts_with('`') {
                continue;
            }
            let network = cells[1].trim_matches('`').to_owned();
            let version: u16 = cells[2].parse().expect("rules version is a number");
            let height: u64 = cells[3].parse().expect("from block is a number");
            documented
                .entry(network)
                .or_default()
                .push((version, height));
        }
        let mut compiled: std::collections::BTreeMap<String, Vec<(u16, u64)>> =
            std::collections::BTreeMap::new();
        for (chain_id, upgrades) in BUILTIN_SCHEDULES {
            let mut rows = vec![(RULES_VERSION_V1, 0u64)];
            rows.extend_from_slice(upgrades);
            compiled.insert((*chain_id).to_owned(), rows);
        }
        assert_eq!(
            documented, compiled,
            "UPGRADES.md and BUILTIN_SCHEDULES disagree"
        );
    }

    #[test]
    fn versions_go_up_by_one_and_heights_increase() {
        assert_eq!(
            UpgradeSchedule::new(vec![up(3, 10)]),
            Err(ScheduleError::VersionGap {
                previous: 1,
                found: 3
            })
        );
        assert_eq!(
            UpgradeSchedule::new(vec![up(1, 10)]),
            Err(ScheduleError::VersionGap {
                previous: 1,
                found: 1
            })
        );
        assert!(matches!(
            UpgradeSchedule::new(vec![up(2, 0)]),
            Err(ScheduleError::HeightNotIncreasing { .. } | ScheduleError::Unsupported { .. })
        ));
    }

    #[cfg(not(feature = "test-rules-v15"))]
    #[test]
    fn a_schedule_this_build_cannot_apply_is_refused() {
        assert_eq!(
            UpgradeSchedule::new(vec![
                up(2, 100),
                up(3, 200),
                up(4, 300),
                up(5, 400),
                up(6, 500),
                up(7, 600),
                up(8, 700),
                up(9, 800),
                up(10, 900),
                up(11, 1_000),
                up(12, 1_100),
                up(13, 1_200),
                up(14, 1_300),
                up(15, 1_400)
            ]),
            Err(ScheduleError::Unsupported {
                rules_version: 15,
                supported: 14
            })
        );
    }

    #[cfg(not(feature = "test-rules-v15"))]
    #[test]
    fn a_header_from_newer_rules_is_from_the_future_not_merely_invalid() {
        let s = UpgradeSchedule::genesis_only();
        assert_eq!(
            s.check_header(50, 15),
            Err(HeaderVersionError::FromTheFuture {
                height: 50,
                found: 15,
                supported: 14
            })
        );
        assert_eq!(
            s.check_header(50, 0),
            Err(HeaderVersionError::Mismatch {
                height: 50,
                expected: 1,
                found: 0
            })
        );
    }

    #[test]
    fn the_boundary_block_is_the_first_under_the_new_rules() {
        let s = UpgradeSchedule::new(vec![up(2, 100)]).unwrap();
        assert_eq!(s.rules_version_at(99), 1);
        assert_eq!(s.rules_version_at(100), 2);
        assert_eq!(s.rules_version_at(101), 2);
        assert_eq!(s.next_after(99), Some(up(2, 100)));
        assert_eq!(s.next_after(100), None);

        assert_eq!(s.check_header(99, 1), Ok(()));
        assert_eq!(s.check_header(100, 2), Ok(()));
        // A producer that missed the upgrade.
        assert_eq!(
            s.check_header(100, 1),
            Err(HeaderVersionError::Mismatch {
                height: 100,
                expected: 2,
                found: 1
            })
        );
        // A producer that upgraded early.
        assert_eq!(
            s.check_header(99, 2),
            Err(HeaderVersionError::Mismatch {
                height: 99,
                expected: 1,
                found: 2
            })
        );
    }

    const T0: u64 = MIN_TIMESTAMP_NS_V2 + 1_000;

    #[test]
    fn the_read_api_sees_seconds_and_nanoseconds_under_either_rules() {
        // A version 1 header (seconds) and the same instant under version 2.
        assert_eq!(timestamp_unix_secs(1_796_145_390), 1_796_145_390);
        assert_eq!(
            timestamp_unix_secs(1_796_145_390_123_456_789),
            1_796_145_390
        );
        assert_eq!(
            timestamp_unix_nanos(1_796_145_390),
            1_796_145_390_000_000_000
        );
        assert_eq!(
            timestamp_unix_nanos(1_796_145_390_123_456_789),
            1_796_145_390_123_456_789
        );
    }

    #[test]
    fn version_1_has_no_timestamp_rule() {
        for (parent, timestamp) in [(0, 0), (1_796_145_390, 1_796_145_390), (10, 3)] {
            assert_eq!(check_timestamp(1, parent, timestamp), Ok(()));
        }
    }

    #[test]
    fn version_2_wants_nanoseconds_strictly_after_the_parent() {
        assert_eq!(check_timestamp(2, T0, T0 + 1), Ok(()));
        // The first version 2 block follows a version 1 parent in seconds.
        assert_eq!(check_timestamp(2, 1_796_145_390, T0), Ok(()));
        assert_eq!(
            check_timestamp(2, T0, T0),
            Err(TimestampError::NotAfterParent {
                parent: T0,
                timestamp: T0
            })
        );
        assert_eq!(
            check_timestamp(2, T0, T0 - 1),
            Err(TimestampError::NotAfterParent {
                parent: T0,
                timestamp: T0 - 1
            })
        );
        // A seconds value, as version 1 nodes wrote.
        assert_eq!(
            check_timestamp(2, 0, 1_796_145_390),
            Err(TimestampError::NotNanoseconds {
                timestamp: 1_796_145_390
            })
        );
    }

    #[test]
    fn a_proposer_always_writes_a_timestamp_its_own_rules_accept() {
        // Version 1: seconds, untouched.
        assert_eq!(
            proposer_timestamp(1, 99, 1_796_145_390_123_456_789),
            1_796_145_390
        );
        // Version 2: the clock when it is ahead of the parent.
        assert_eq!(proposer_timestamp(2, T0, T0 + 500), T0 + 500);
        // Clock behind the parent (stepped back, or two blocks in the same
        // nanosecond): one past the parent.
        assert_eq!(proposer_timestamp(2, T0 + 500, T0), T0 + 501);
        assert_eq!(proposer_timestamp(2, T0, T0), T0 + 1);
        // A clock that reads nonsense still yields a nanosecond value.
        assert_eq!(proposer_timestamp(2, 0, 0), MIN_TIMESTAMP_NS_V2);
        for (parent, now) in [(T0, T0 + 500), (T0 + 500, T0), (1_796_145_390, 0), (0, 0)] {
            let timestamp = proposer_timestamp(2, parent, now);
            assert_eq!(check_timestamp(2, parent, timestamp), Ok(()));
        }
    }
}
