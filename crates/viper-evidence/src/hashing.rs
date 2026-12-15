// SPDX-License-Identifier: Apache-2.0
//! Every hash and signing preimage the verifier needs, written out here.
//!
//! These are independent re-implementations of what the node computes in its
//! state, consensus and types crates. The node's own test suites compare the
//! two on the same inputs, so a drift on either side fails a test.
//!
//! Building blocks (from `pqc-crypto`, FIPS 202 SHAKE-256 underneath):
//!
//! * `tagged_hash(tag, data) = SHAKE-256(SHAKE-256(tag, 32) || SHAKE-256(tag, 32) || data, 32)`
//! * a *tagged hasher* starts the same way and then absorbs *chunks*: each
//!   chunk is `u64_be(len) || bytes`; an integer is the chunk of its 8
//!   big-endian bytes.

use pqc_crypto::{shake256_n, tagged_hash, TaggedHasher};

use crate::types::{
    AccountEntry, AttestationEntry, AttestationStatusName, EvidenceBlock, GenesisValidator,
    KeyStatusName, ValidatorEntry, ValidatorStatusName,
};

pub const BLOCK_HASH_DOMAIN: &[u8] = b"VIPER-BLOCK-HASH-V1";
pub const TX_ROOT_DOMAIN: &[u8] = b"PQC-TX-ROOT-V1";
pub const STATE_LEAF_DOMAIN: &[u8] = b"VIPER-STATE-LEAF-V1";
pub const STATE_BRANCH_DOMAIN: &[u8] = b"VIPER-STATE-BRANCH-V1";
pub const ACCOUNT_LEAF_DOMAIN: &[u8] = b"PQC-ACCOUNT-LEAF-V1";
pub const ATTESTATION_LEAF_DOMAIN: &[u8] = b"PQC-ATTESTATION-LEAF-V1";
pub const VALIDATOR_LEAF_DOMAIN: &[u8] = b"PQC-VALIDATOR-LEAF-V1";
pub const LEGACY_COMMIT_DOMAIN: &[u8] = b"PQC-COMMIT-V1";
pub const VOTE_DOMAIN: &[u8] = b"VIPER-VOTE-V1";
pub const FORK_DIGEST_DOMAIN: &[u8] = b"VIPER-FORK-V1";
pub const GENESIS_VALIDATOR_LEAF_DOMAIN: &[u8] = b"VIPER-VALIDATOR-GENESIS-LEAF-V1";
pub const GENESIS_VALIDATORS_ROOT_DOMAIN: &[u8] = b"VIPER-VALIDATORS-ROOT-V1";
pub const LT_CONTENT_HASH_DOMAIN: &[u8] = b"VIPER-ATTEST-LT-FP-V1";

/// Vote step byte of a precommit in the vote preimage.
pub const VOTE_STEP_PRECOMMIT: u8 = 0x02;

/// State tree category of the account leaves.
pub const CATEGORY_ACCOUNT: u8 = 0x01;
/// State tree category of the attestation leaves.
pub const CATEGORY_ATTESTATION: u8 = 0x02;
/// State tree category of the validator leaves.
pub const CATEGORY_VALIDATOR: u8 = 0x07;
/// Classical keys of validators (ADR-088).
pub const CATEGORY_CLASSICAL_KEY: u8 = 0x12;
/// Domain of a classical-key leaf.
pub const CLASSICAL_KEY_LEAF_DOMAIN: &[u8] = b"VIPER-CLASSICAL-KEYS-V1";

/// Transaction hash: SHAKE-256 of the canonical transaction bytes, 32 bytes.
/// The id of an attestation is the hash of the transaction that created it.
pub fn tx_hash(tx_bytes: &[u8]) -> [u8; 32] {
    shake256_n::<32>(&[tx_bytes])
}

/// Root over the ordered transaction hashes of a block.
pub fn tx_root(tx_hashes: &[impl AsRef<[u8]>]) -> [u8; 32] {
    let mut h = TaggedHasher::new(TX_ROOT_DOMAIN);
    h.push_u64(tx_hashes.len() as u64);
    for tx_hash in tx_hashes {
        h.push_chunk(tx_hash.as_ref());
    }
    h.finish()
}

/// Hash of a block: its header fields, then its transaction hashes.
pub fn block_hash(block: &EvidenceBlock) -> [u8; 32] {
    let header = &block.header;
    let mut h = TaggedHasher::new(BLOCK_HASH_DOMAIN);
    h.push_u64(u64::from(header.header_version));
    h.push_u64(header.height);
    h.push_chunk(header.prev_hash.as_slice());
    h.push_chunk(header.state_root.as_slice());
    h.push_chunk(header.tx_root.as_slice());
    h.push_u64(header.timestamp);
    h.push_chunk(header.proposer.as_slice());
    h.push_chunk(header.extension_root.as_slice());
    h.push_u64(block.tx_hashes.len() as u64);
    for tx_hash in &block.tx_hashes {
        h.push_chunk(tx_hash.as_slice());
    }
    h.finish()
}

/// What a validator signs to commit a block under the rules before version 3
/// on a network without distributed signing.
pub fn legacy_commit_digest(fork_digest: &[u8; 4], height: u64, block_hash: &[u8; 32]) -> [u8; 32] {
    let mut body = Vec::with_capacity(4 + 8 + 32);
    body.extend_from_slice(fork_digest);
    body.extend_from_slice(&height.to_be_bytes());
    body.extend_from_slice(block_hash);
    tagged_hash(LEGACY_COMMIT_DOMAIN, &body)
}

/// What a validator signs as its precommit for a block in `round`.
pub fn precommit_digest(
    fork_digest: &[u8; 4],
    height: u64,
    round: u32,
    block_hash: &[u8; 32],
) -> [u8; 32] {
    let mut body = Vec::with_capacity(4 + 8 + 4 + 1 + 32);
    body.extend_from_slice(fork_digest);
    body.extend_from_slice(&height.to_be_bytes());
    body.extend_from_slice(&round.to_be_bytes());
    body.push(VOTE_STEP_PRECOMMIT);
    body.extend_from_slice(block_hash);
    tagged_hash(VOTE_DOMAIN, &body)
}

/// Commitment to the genesis validator set: one leaf per validator, ordered
/// by address, absorbed as chunks.
pub fn genesis_validators_root(validators: &[GenesisValidator]) -> [u8; 32] {
    let mut entries: Vec<(&[u8], [u8; 32])> = validators
        .iter()
        .map(|v| {
            let mut h = TaggedHasher::new(GENESIS_VALIDATOR_LEAF_DOMAIN);
            h.push_chunk(v.address.as_slice());
            h.push_chunk(&v.consensus_alg_id.to_be_bytes());
            h.push_u64(v.consensus_pk.0.len() as u64);
            h.push_chunk(v.consensus_pk.as_slice());
            (v.address.as_slice(), h.finish())
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let mut h = TaggedHasher::new(GENESIS_VALIDATORS_ROOT_DOMAIN);
    for (_, leaf) in &entries {
        h.push_chunk(leaf);
    }
    h.finish()
}

/// Four bytes that scope every signature to one network:
/// `SHAKE-256(domain || fork_version_be32 || genesis_validators_root)[..4]`.
pub fn fork_digest(fork_version: u32, genesis_validators_root: &[u8; 32]) -> [u8; 4] {
    shake256_n::<4>(&[
        FORK_DIGEST_DOMAIN,
        &fork_version.to_be_bytes(),
        genesis_validators_root,
    ])
}

/// A leaf of the state tree: `tagged_hash(leaf domain, category || sort_key
/// || payload)`.
pub fn state_leaf(category: u8, sort_key: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(1 + sort_key.len() + payload.len());
    data.push(category);
    data.extend_from_slice(sort_key);
    data.extend_from_slice(payload);
    tagged_hash(STATE_LEAF_DOMAIN, &data)
}

/// An inner node of the state tree.
pub fn state_branch(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut data = [0u8; 64];
    let (l, r) = data.split_at_mut(32);
    l.copy_from_slice(left);
    r.copy_from_slice(right);
    tagged_hash(STATE_BRANCH_DOMAIN, &data)
}

fn push_optional(h: &mut TaggedHasher, value: Option<&[u8]>) {
    match value {
        Some(bytes) => {
            h.push_chunk(&[1]);
            h.push_chunk(bytes);
        }
        None => h.push_chunk(&[0]),
    }
}

/// Category leaf hash of an account.
pub fn account_leaf_hash(account: &AccountEntry) -> [u8; 32] {
    let mut h = TaggedHasher::new(ACCOUNT_LEAF_DOMAIN);
    h.push_chunk(account.address.as_slice());
    h.push_chunk(&account.balance.to_be_bytes());
    h.push_chunk(&account.nonce.to_be_bytes());
    // Ascending key_version; entries with the same version keep file order.
    let mut keys: Vec<_> = account.keys.iter().collect();
    keys.sort_by_key(|k| k.key_version);
    h.push_u64(keys.len() as u64);
    for key in keys {
        h.push_chunk(&key.alg_id.to_be_bytes());
        h.push_chunk(&key.key_version.to_be_bytes());
        h.push_chunk(&key.valid_from_height.to_be_bytes());
        h.push_chunk(&[match key.status {
            KeyStatusName::Pending => 0,
            KeyStatusName::Active => 1,
            KeyStatusName::Revoked => 2,
        }]);
        h.push_chunk(&key.allowed_tx_types.to_be_bytes());
        h.push_chunk(key.public_key.as_slice());
    }
    h.push_chunk(&account.policy_version.to_be_bytes());
    push_optional(&mut h, account.policy_hash.as_ref().map(|p| p.as_slice()));
    h.push_chunk(&account.verifier_template_id.to_be_bytes());
    h.push_chunk(account.auth_data.as_slice());
    h.finish()
}

/// Category leaf hash of an attestation.
pub fn attestation_leaf_hash(attestation: &AttestationEntry) -> [u8; 32] {
    let mut h = TaggedHasher::new(ATTESTATION_LEAF_DOMAIN);
    h.push_chunk(attestation.attestation_id.as_slice());
    h.push_chunk(attestation.attester.as_slice());
    h.push_chunk(attestation.subject.as_slice());
    h.push_chunk(&attestation.attestation_type.to_be_bytes());
    h.push_chunk(attestation.content_hash.as_slice());
    h.push_chunk(attestation.schema_id.as_slice());
    push_optional(
        &mut h,
        attestation.metadata_hash.as_ref().map(|m| m.as_slice()),
    );
    h.push_chunk(&attestation.anchor_height.to_be_bytes());
    push_optional(
        &mut h,
        attestation
            .expires_at_height
            .map(u64::to_be_bytes)
            .as_ref()
            .map(|b| b.as_slice()),
    );
    h.push_chunk(&[match attestation.status {
        AttestationStatusName::Active => 0,
        AttestationStatusName::Revoked => 1,
    }]);
    match &attestation.revocation {
        Some(revocation) => {
            h.push_chunk(&[1]);
            h.push_chunk(&revocation.revoked_at_height.to_be_bytes());
            h.push_chunk(revocation.revoker.as_slice());
            push_optional(
                &mut h,
                revocation
                    .revocation_reason_hash
                    .as_ref()
                    .map(|r| r.as_slice()),
            );
        }
        None => h.push_chunk(&[0]),
    }
    // Nothing is appended for an attestation that is not long-term.
    if let Some(lt) = &attestation.long_term {
        h.push_chunk(b"LT");
        h.push_chunk(&[lt.fingerprint_alg.as_u8()]);
        h.push_chunk(lt.fingerprint.as_slice());
        h.push_chunk(&lt.sig_alg_id.to_be_bytes());
        h.push_chunk(&lt.sig_key_version.to_be_bytes());
        h.push_chunk(&lt.cosig_alg_id.to_be_bytes());
        h.push_chunk(&lt.cosig_key_version.to_be_bytes());
    }
    // Versions and links (rules version 9): each group only when present.
    if let Some(relations) = &attestation.relations {
        if let Some(version) = &relations.version {
            h.push_chunk(b"VN");
            h.push_chunk(version.origin.as_slice());
            h.push_chunk(&version.version.to_be_bytes());
            h.push_chunk(version.previous.as_slice());
        }
        if let Some(successor) = &relations.successor {
            h.push_chunk(b"NX");
            h.push_chunk(successor.as_slice());
        }
        if !relations.links.is_empty() {
            h.push_chunk(b"LK");
            h.push_chunk(
                &u16::try_from(relations.links.len())
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            for link in &relations.links {
                h.push_chunk(&link.relation.to_be_bytes());
                h.push_chunk(link.target.as_slice());
            }
        }
    }
    h.finish()
}

/// Category leaf hash of a validator record.
///
/// An `unbonding` record without its start height has no leaf: the caller
/// rejects the record.
pub fn validator_leaf_hash(record: &ValidatorEntry) -> Option<[u8; 32]> {
    let mut h = TaggedHasher::new(VALIDATOR_LEAF_DOMAIN);
    h.push_chunk(record.operator.as_slice());
    h.push_chunk(record.node_id.as_bytes());
    h.push_chunk(&record.consensus_alg_id.to_be_bytes());
    h.push_u64(record.consensus_pk.0.len() as u64);
    h.push_chunk(record.consensus_pk.as_slice());
    h.push_chunk(&record.self_bond.to_be_bytes());
    h.push_chunk(&record.registered_height.to_be_bytes());
    h.push_chunk(&[match record.status {
        ValidatorStatusName::Candidate => 0,
        ValidatorStatusName::Active => 1,
        ValidatorStatusName::Jailed => 2,
        ValidatorStatusName::Unbonding => 3,
        ValidatorStatusName::Exited => 4,
    }]);
    match (record.status, record.unbonding_start_height) {
        (ValidatorStatusName::Unbonding, Some(start_height)) => {
            h.push_chunk(&start_height.to_be_bytes());
        }
        (ValidatorStatusName::Unbonding, None) => return None,
        (_, Some(_)) => return None,
        (_, None) => {}
    }
    h.push_chunk(&[u8::from(record.tombstoned)]);
    Some(h.finish())
}

/// Leaf hash of a validator's classical key (category `0x12`).
pub fn classical_key_leaf_hash(entry: &crate::types::ClassicalKeyEntry) -> [u8; 32] {
    let mut h = TaggedHasher::new(CLASSICAL_KEY_LEAF_DOMAIN);
    h.push_chunk(entry.operator.as_slice());
    h.push_chunk(&entry.composite_alg_id.to_be_bytes());
    h.push_u64(entry.classical_pk.0.len() as u64);
    h.push_chunk(entry.classical_pk.as_slice());
    h.push_chunk(&entry.registered_at_height.to_be_bytes());
    h.push_u64(entry.retired.len() as u64);
    for retired in &entry.retired {
        h.push_chunk(retired.classical_pk.as_slice());
        h.push_chunk(&retired.retired_at_height.to_be_bytes());
    }
    h.finish()
}

/// The 32-byte content hash the chain stores for a long-term attestation:
/// `SHAKE-256(domain || fingerprint_alg || fingerprint, 32)`.
pub fn long_term_content_hash(fingerprint_alg: u8, fingerprint: &[u8]) -> [u8; 32] {
    shake256_n::<32>(&[LT_CONTENT_HASH_DOMAIN, &[fingerprint_alg], fingerprint])
}
