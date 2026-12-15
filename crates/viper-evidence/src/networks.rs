// SPDX-License-Identifier: Apache-2.0
//! Networks this build knows by name.
//!
//! For a known `chain_id` the evidence must carry exactly this fork digest
//! and these rules upgrades: a file cannot claim to be from the network while
//! anchoring itself to another validator set. For any other `chain_id` the
//! verifier has nothing to compare with and says so in the report; the
//! person verifying must then get the genesis file from a source they trust
//! and pass it in.

/// A network compiled into the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownNetwork {
    pub chain_id: &'static str,
    /// Fork digest of the genesis validator set (4 bytes).
    pub fork_digest: [u8; 4],
    /// `(rules_version, activation_height)`, oldest first.
    pub rules_schedule: &'static [(u16, u64)],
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
    ],
}];

pub fn known_network(chain_id: &str) -> Option<&'static KnownNetwork> {
    KNOWN_NETWORKS.iter().find(|n| n.chain_id == chain_id)
}
