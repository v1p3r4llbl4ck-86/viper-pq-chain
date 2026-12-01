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
#[cfg(not(feature = "test-rules-v2"))]
pub const MAX_SUPPORTED_RULES_VERSION: u16 = RULES_VERSION_V1;
/// With `test-rules-v2` the build also knows version 2, which changes
/// nothing but the header version: it exists to exercise the boundary.
#[cfg(feature = "test-rules-v2")]
pub const MAX_SUPPORTED_RULES_VERSION: u16 = 2;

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
pub const BUILTIN_SCHEDULES: &[(&str, &[(u16, u64)])] = &[("viper-testnet-7", &[])];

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

    #[cfg(not(feature = "test-rules-v2"))]
    #[test]
    fn a_schedule_this_build_cannot_apply_is_refused() {
        assert_eq!(
            UpgradeSchedule::new(vec![up(2, 100)]),
            Err(ScheduleError::Unsupported {
                rules_version: 2,
                supported: 1
            })
        );
    }

    #[cfg(not(feature = "test-rules-v2"))]
    #[test]
    fn a_header_from_newer_rules_is_from_the_future_not_merely_invalid() {
        let s = UpgradeSchedule::genesis_only();
        assert_eq!(
            s.check_header(50, 2),
            Err(HeaderVersionError::FromTheFuture {
                height: 50,
                found: 2,
                supported: 1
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

    #[cfg(feature = "test-rules-v2")]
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
}
