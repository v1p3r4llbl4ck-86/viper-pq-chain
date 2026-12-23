// SPDX-License-Identifier: Apache-2.0
//! viper-evidence — offline verification of `viper-evidence-v1` files.
//!
//! An evidence file proves that an attestation is on a Viper PQ Chain
//! network, to someone who has only the file and the network's genesis. No
//! node is contacted: [`verify`] is a pure function of the file and the
//! options.
//!
//! ```text
//! genesis validators ──► fork digest
//!        │
//!        ▼   (each change: a block finalized by the previous set, whose
//!        │    state root commits to the complete new set)
//! validator set in force
//!        │
//!        ├─► block H finalized ──► transaction in H ──► attestation id
//!        │
//!        └─► block T finalized ──► state root ──► account (public keys)
//!                                             └─► attestation (status)
//!                                                      │
//!                 signatures on the transaction ◄──────┘
//! ```
//!
//! The crate depends on the permissively licensed protocol crates only
//! (`pqc-crypto`, `pqc-types`, `pqc-tx`). Everything the node computes in
//! its state and consensus crates is re-implemented in [`hashing`] and
//! [`witness`], and compared with the node's code by the node's tests.
//!
//! # External anchors
//!
//! A file may also carry `anchors`: the block of the transaction is a leaf
//! of a window of blocks ([`anchor`]) whose digest was given to public
//! OpenTimestamps calendars ([`ots`], Bitcoin) and to RFC 3161 time-stamping
//! authorities (the `tsa` feature, on by default). They show that the block
//! existed before a time that does not depend on the network's validators.
//!
//! # Trust limits
//!
//! See [`TRUST_LIMITS`] and [`long_range_limit`]: the root of trust is the
//! genesis validator set and the ML-DSA signatures that finalize blocks; a
//! quorum of the keys of a past validator set could sign another history,
//! from a time the external anchors bound when the file has them; the status
//! is as of the state block in the file.

pub mod anchor;
pub mod bundle;
pub mod hashing;
mod hex;
pub mod networks;
pub mod object;
pub mod ots;
pub mod release;
pub mod report;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod types;
pub mod verify;
mod verify_anchors;
pub mod witness;

pub use crate::hex::HexBytes;
pub use bundle::{
    is_bundle, parse_bundle, verify_bundle, BundleReport, EvidenceBundle, PointerReport,
    BUNDLE_FORMAT, MAX_BUNDLE_LINKED,
};
pub use networks::{known_network, release_publishers, KnownNetwork, KNOWN_NETWORKS};
pub use ots::BitcoinHeader;
pub use release::{
    check_live, judge_release, verify_release, verify_release_with, LiveAttestation, ReleaseReport,
};
pub use report::{
    long_range_limit, AnchorsReport, Check, CheckOutcome, CheckStatus, Report, VerifyError,
    TRUST_LIMITS,
};
pub use types::*;
pub use verify::{
    fingerprint_reader, light_network, parse_evidence, validator_set_of, verify, verify_block_by,
    verify_finalized_block, verify_handoff_by, DocumentCheck, DocumentFingerprints, DocumentHasher,
    FinalizedBlock, GenesisFile, LightNetwork, SignerEntry, SignerSet, VerifyOptions,
};

#[cfg(test)]
mod tests;
