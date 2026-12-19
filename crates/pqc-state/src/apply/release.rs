// SPDX-License-Identifier: BUSL-1.1
//! `ValidatorDeclareRelease` — ADR-098.
//!
//! A validator declares on the chain which registered release it runs: the
//! attestation of the release folder by a release publisher, and the tree
//! steps from that folder down to the `pqcd` binary. The transaction is
//! valid from rules version 10; declaring again replaces the declaration.
//! [`declaration_valid_at`] says whether a declaration counts at a height
//! (ADR-098 §3).

use pqc_types::{
    attestation::{AttestationStatus, FingerprintAlg},
    imprint::{follow_proof, ObjectKind, ProofStep, Proved},
    transaction::Transaction,
    validator::ValidatorStatus,
    Address, DeclareReleasePayload, ReleaseDeclaration, RELEASE_BINARY_NAME, RELEASE_GRACE_BLOCKS,
};

use crate::{error::ApplyError, store::StateStore};

/// Apply a `ValidatorDeclareRelease` transaction.
///
/// In this order:
/// 1. rules version 10 or later (before it the transaction does not exist);
/// 2. the payload decodes (tree steps only, within the bounds);
/// 3. the sender is a validator that is, or can again be, in the active set
///    (candidate, active or jailed, not tombstoned);
/// 4. the attestation exists, was made by a release publisher, is active
///    and not expired at the height of the block;
/// 5. it anchors a tree: the `schema_id` of a tree and a 48-byte SHA3-384
///    long-lived fingerprint, the imprint of the folder;
/// 6. the steps lead from that tree to a blob, and the last is named
///    `pqcd`.
pub fn apply_validator_declare_release(
    store: &mut StateStore,
    tx: &Transaction,
) -> Result<(), ApplyError> {
    if !pqc_types::release_declarations(store.rules_version()) {
        return Err(ApplyError::ReleaseDeclarationNotActive);
    }

    let payload = DeclareReleasePayload::decode(&tx.payload).map_err(ApplyError::PayloadDecode)?;

    let record = store
        .get_validator(&tx.sender)
        .ok_or(ApplyError::ReleaseValidatorNotEligible)?;
    let eligible = !record.tombstoned
        && matches!(
            record.status,
            ValidatorStatus::Candidate | ValidatorStatus::Active | ValidatorStatus::Jailed
        );
    if !eligible {
        return Err(ApplyError::ReleaseValidatorNotEligible);
    }

    let height = store.block_height().saturating_add(1);
    let attestation = store
        .get_attestation(&payload.attestation_id)
        .ok_or(ApplyError::ReleaseAttestationNotFound)?;
    if !store.is_release_publisher(&attestation.attester.0) {
        return Err(ApplyError::ReleaseAttesterNotPublisher);
    }
    let expired = attestation
        .expires_at_height
        .is_some_and(|expires| height >= expires);
    if attestation.status != AttestationStatus::Active || expired {
        return Err(ApplyError::ReleaseAttestationNotActive);
    }

    let is_tree = ObjectKind::from_schema_id(&attestation.schema_id) == Some(ObjectKind::Tree);
    let root = attestation
        .long_term
        .as_ref()
        .filter(|lt| lt.fingerprint_alg == FingerprintAlg::Sha3_384)
        .and_then(|lt| <[u8; 48]>::try_from(lt.fingerprint.as_slice()).ok())
        .filter(|_| is_tree)
        .ok_or(ApplyError::ReleaseNotATree)?;

    // The payload decodes tree steps only; said again here because a chunk
    // step would make the proof end somewhere a declaration cannot.
    let Some(ProofStep::Tree { name, .. }) = payload.steps.last() else {
        return Err(ApplyError::ReleaseNotTheBinary);
    };
    if payload
        .steps
        .iter()
        .any(|step| !matches!(step, ProofStep::Tree { .. }))
    {
        return Err(ApplyError::ReleaseNotTheBinary);
    }
    let proved = follow_proof(ObjectKind::Tree, &root, &payload.steps, None)
        .map_err(|e| ApplyError::ReleaseProofInvalid(e.to_string()))?;
    let binary_imprint = match proved {
        Proved::Object {
            kind: ObjectKind::Blob,
            imprint,
        } if name == RELEASE_BINARY_NAME => imprint,
        _ => return Err(ApplyError::ReleaseNotTheBinary),
    };

    tracing::info!(
        validator = %tx.sender,
        attestation_id = %payload.attestation_id.to_hex(),
        binary_imprint = %binary_imprint.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        height,
        "release declared"
    );
    store.insert_release_declaration(ReleaseDeclaration {
        validator: tx.sender.0,
        attestation_id: payload.attestation_id,
        binary_imprint,
        declared_at_height: height,
    });
    Ok(())
}

/// Does `validator` hold a valid release declaration at `height`
/// (ADR-098 §3)? It does when it declared, the attester of the declared
/// release is still a publisher, and the attestation is neither revoked
/// nor expired, or was revoked or expired less than
/// [`RELEASE_GRACE_BLOCKS`] blocks before `height`. A successor does not
/// end a release; a revocation does.
pub fn declaration_valid_at(store: &StateStore, validator: &Address, height: u64) -> bool {
    let Some(declaration) = store.get_release_declaration(validator) else {
        return false;
    };
    let Some(attestation) = store.get_attestation(&declaration.attestation_id) else {
        return false;
    };
    if !store.is_release_publisher(&attestation.attester.0) {
        return false;
    }
    let revoked_at = match attestation.status {
        AttestationStatus::Active => None,
        // A revoked record always carries its revocation; without one the
        // release ended at an unknown height, so it counts as ended long ago.
        AttestationStatus::Revoked => Some(
            attestation
                .revocation
                .as_ref()
                .map_or(0, |r| r.revoked_at_height),
        ),
    };
    let ended_at = match (revoked_at, attestation.expires_at_height) {
        (Some(revoked), Some(expires)) => Some(revoked.min(expires)),
        (one, other) => one.or(other),
    };
    match ended_at {
        None => true,
        Some(end) => height < end.saturating_add(RELEASE_GRACE_BLOCKS),
    }
}
