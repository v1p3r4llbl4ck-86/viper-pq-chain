// SPDX-License-Identifier: Apache-2.0
//! Networks this build knows by name.
//!
//! For a known `chain_id` the evidence must carry exactly this fork digest
//! and these rules upgrades: a file cannot claim to be from the network while
//! anchoring itself to another validator set. For any other `chain_id` the
//! verifier has nothing to compare with and says so in the report; the
//! person verifying must then get the genesis file from a source they trust
//! and pass it in.
//!
//! A known network may also name its release publishers: the accounts whose
//! attestations of a release folder make a binary a registered release
//! (`crate::release`, ADR-097). The chain proves who attested; this list,
//! compiled into the binary, says whose attestation counts.

/// A network compiled into the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownNetwork {
    pub chain_id: &'static str,
    /// Fork digest of the genesis validator set (4 bytes).
    pub fork_digest: [u8; 4],
    /// `(rules_version, activation_height)`, oldest first.
    pub rules_schedule: &'static [(u16, u64)],
    /// Addresses (64 lowercase hex characters) of the accounts that attest
    /// the release folders of this network's software. Empty: this network
    /// has no registered releases.
    pub release_publishers: &'static [&'static str],
}

pub const KNOWN_NETWORKS: &[KnownNetwork] = &[KnownNetwork {
    chain_id: "viper-testnet-7",
    fork_digest: [0x49, 0xa4, 0x3d, 0xb8],
    rules_schedule: &[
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
    // The release publisher of the testnet (TASK-270): attested v0.26.1 as
    // (equal to `pqc_types::builtin_release_publishers`, a test checks it)
    // an object at block 24 901 (attestation 36c35e34…).
    release_publishers: &["fbad2aa440a691a512daa046bed2cde544be453fb1b82490cdde7fda3e9e80d3"],
}];

pub fn known_network(chain_id: &str) -> Option<&'static KnownNetwork> {
    KNOWN_NETWORKS.iter().find(|n| n.chain_id == chain_id)
}

/// The release publishers of `chain_id`: empty for a network this build does
/// not know, or one without registered releases.
pub fn release_publishers(chain_id: &str) -> &'static [&'static str] {
    known_network(chain_id).map_or(&[], |n| n.release_publishers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state of a network takes its release publishers from
    /// `pqc_types::upgrade::BUILTIN_RELEASE_PUBLISHERS` at rules version 10
    /// (ADR-098 §1); the offline check reads this table. They are one list.
    #[test]
    fn release_publishers_are_the_ones_the_state_takes() {
        for (chain_id, publishers) in pqc_types::upgrade::BUILTIN_RELEASE_PUBLISHERS {
            let hex: Vec<String> = publishers.iter().map(hex::encode).collect();
            assert_eq!(release_publishers(chain_id), hex, "{chain_id}");
        }
        for network in KNOWN_NETWORKS {
            let compiled: Vec<String> = pqc_types::builtin_release_publishers(network.chain_id)
                .iter()
                .map(hex::encode)
                .collect();
            assert_eq!(network.release_publishers, compiled, "{}", network.chain_id);
        }
    }
}
