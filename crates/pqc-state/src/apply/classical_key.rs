// SPDX-License-Identifier: BUSL-1.1
//! `ValidatorRegisterClassicalKey` — ADR-088, SPEC-VAL-001 §4.7.
//!
//! A validator registers the ECDSA P-384 public key that stands next to
//! its ML-DSA-65 consensus key in the composite signature of consensus
//! messages (rules version 6). The transaction is valid from rules
//! version 5; registering again replaces the key.

use pqc_crypto::{
    composite::{
        composite_public_key_join, COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN, ECDSA_P384_PK_LEN,
    },
    sign::{PublicKey, Signature, SignatureVerifier},
    AlgId,
};
use pqc_types::{
    classical_key_registration_preimage, transaction::Transaction, validator::ValidatorStatus,
    RegisterClassicalKeyPayload, ValidatorClassicalKey, MAX_RETIRED_CLASSICAL_KEYS,
};

use super::slashing::EVIDENCE_VALIDITY_WINDOW_BLOCKS;

use crate::{error::ApplyError, store::StateStore};

/// Apply a `ValidatorRegisterClassicalKey` transaction.
///
/// In this order:
/// 1. rules version 5 or later (before it the transaction does not exist);
/// 2. the payload decodes, names the composite ML-DSA-65 + ECDSA P-384 and
///    carries a 97-byte uncompressed point and a 3 405-byte proof;
/// 3. the sender is a validator that is, or can again be, in the active
///    set (candidate, active or jailed, not tombstoned) and whose consensus
///    key is ML-DSA-65;
/// 4. no other validator has registered the same classical key;
/// 5. a replacement leaves at most four replaced keys on record (they
///    age out with the equivocation evidence window);
/// 6. the proof verifies: a composite signature, by the validator's
///    current consensus key and by the key being registered, over
///    [`classical_key_registration_preimage`].
pub fn apply_validator_register_classical_key<V: SignatureVerifier>(
    store: &mut StateStore,
    tx: &Transaction,
    verifier: &V,
) -> Result<(), ApplyError> {
    if store.rules_version() < pqc_types::RULES_VERSION_V5 {
        return Err(ApplyError::ClassicalKeyRulesNotActive);
    }

    let payload =
        RegisterClassicalKeyPayload::decode(&tx.payload).map_err(ApplyError::PayloadDecode)?;
    if payload.composite_alg_id != AlgId::MlDsa65EcdsaP384.as_u16() {
        return Err(ApplyError::ClassicalKeyAlgorithmNotAllowed);
    }
    if payload.classical_pk.len() != ECDSA_P384_PK_LEN
        || payload.classical_pk.first() != Some(&0x04)
        || payload.proof.len() != COMPOSITE_MLDSA65_ECDSA_P384_SIG_LEN
    {
        return Err(ApplyError::ClassicalKeyMalformed);
    }

    let consensus_pk = {
        let record = store
            .get_validator(&tx.sender)
            .ok_or(ApplyError::ClassicalKeyValidatorNotEligible)?;
        let eligible = !record.tombstoned
            && matches!(
                record.status,
                ValidatorStatus::Candidate | ValidatorStatus::Active | ValidatorStatus::Jailed
            );
        if !eligible {
            return Err(ApplyError::ClassicalKeyValidatorNotEligible);
        }
        if record.consensus_alg_id != AlgId::MlDsa65 {
            return Err(ApplyError::ClassicalKeyAlgorithmNotAllowed);
        }
        record.consensus_pk.clone()
    };

    // Rules version 7 (ADR-090, W-4): the key of a slashed validator is
    // refused from any address, and said so before the conflict below,
    // which a slashed validator's key also is while its record holds it.
    if pqc_types::bonded_accountability(store.rules_version())
        && store.key_tombstoned(&payload.classical_pk)
    {
        return Err(ApplyError::ClassicalKeyTombstoned);
    }
    if store.classical_key_in_use_by_another(&tx.sender, &payload.classical_pk) {
        return Err(ApplyError::ClassicalKeyConflict);
    }

    let composite_pk = composite_public_key_join(&consensus_pk, &payload.classical_pk)
        .map_err(|_| ApplyError::ClassicalKeyMalformed)?;
    let preimage = classical_key_registration_preimage(
        &store.fork_digest(),
        &tx.sender,
        payload.composite_alg_id,
        &consensus_pk,
        &payload.classical_pk,
    );
    verifier
        .verify(
            &PublicKey {
                alg_id: AlgId::MlDsa65EcdsaP384,
                bytes: composite_pk,
            },
            &preimage,
            &Signature {
                alg_id: AlgId::MlDsa65EcdsaP384,
                bytes: payload.proof,
            },
        )
        .map_err(|_| ApplyError::ClassicalKeyProofInvalid)?;

    // A replaced key stays on record while a vote signed with it can
    // still be shown in equivocation evidence.
    let height = store.block_height();
    let mut retired = Vec::new();
    if let Some(current) = store.get_classical_key(&tx.sender) {
        if current.classical_pk == payload.classical_pk {
            return Ok(());
        }
        retired = current
            .retired
            .iter()
            .filter(|(_, at)| height.saturating_sub(*at) <= EVIDENCE_VALIDITY_WINDOW_BLOCKS)
            .cloned()
            .collect();
        if retired.len() >= MAX_RETIRED_CLASSICAL_KEYS {
            return Err(ApplyError::ClassicalKeyReplacementLimit);
        }
        retired.push((current.classical_pk.clone(), height));
    }
    store.insert_classical_key(ValidatorClassicalKey {
        operator: tx.sender.0,
        composite_alg_id: AlgId::MlDsa65EcdsaP384,
        classical_pk: payload.classical_pk,
        registered_at_height: height,
        retired,
    });
    Ok(())
}
