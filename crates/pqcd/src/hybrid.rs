// SPDX-License-Identifier: BUSL-1.1
//! Hybrid signatures (ADR-088): the transaction that registers a
//! validator's classical key, built from seeds.
//!
//! `pqcd wallet register-classical-key` builds the same transaction from
//! an encrypted keystore; this is the form tests and tools use.

use anyhow::{anyhow, Result};
use pqc_crypto::{
    composite_sign_hedged_with_seeds, ecdsa_p384_public_key_from_seed, ml_dsa_public_key_from_seed,
    ml_dsa_sign_with_seed_hedged, AlgId,
};
use pqc_tx::codec::encode_tx;
use pqc_types::{
    account::Address,
    classical_key_registration_preimage,
    transaction::{MsgType, Transaction},
    ForkDigest, RegisterClassicalKeyPayload,
};

/// Payload of `ValidatorRegisterClassicalKey` for the validator `operator`
/// whose consensus key comes from `consensus_seed`: the ECDSA P-384 key of
/// `classical_seed` and the proof by both keys.
pub fn register_classical_key_payload(
    fork_digest: &ForkDigest,
    operator: &Address,
    consensus_seed: &[u8; 32],
    classical_seed: &[u8; 32],
) -> Result<Vec<u8>> {
    let consensus_pk = ml_dsa_public_key_from_seed(AlgId::MlDsa65, consensus_seed)
        .map_err(|e| anyhow!("deriving the consensus key: {e}"))?;
    let classical_pk = ecdsa_p384_public_key_from_seed(classical_seed)
        .map_err(|e| anyhow!("deriving the classical key: {e}"))?;
    let preimage = classical_key_registration_preimage(
        fork_digest,
        operator,
        AlgId::MlDsa65EcdsaP384.as_u16(),
        &consensus_pk,
        &classical_pk,
    );
    let proof = composite_sign_hedged_with_seeds(consensus_seed, classical_seed, &preimage)
        .map_err(|e| anyhow!("signing the registration proof: {e}"))?;
    Ok(RegisterClassicalKeyPayload {
        composite_alg_id: AlgId::MlDsa65EcdsaP384.as_u16(),
        classical_pk,
        proof,
    }
    .encode())
}

/// A signed `ValidatorRegisterClassicalKey` transaction: sent by the
/// operator account, whose key 1 is the ML-DSA-65 key of `consensus_seed`,
/// registering the classical key of the same seed.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_register_classical_key_tx(
    chain_id: &[u8],
    fork_digest: &ForkDigest,
    operator: Address,
    consensus_seed: &[u8; 32],
    nonce: u64,
    fee: u64,
    gas_limit: u64,
) -> Result<Vec<u8>> {
    let payload =
        register_classical_key_payload(fork_digest, &operator, consensus_seed, consensus_seed)?;
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: chain_id.to_vec(),
        msg_type: MsgType::ValidatorRegisterClassicalKey,
        sender: operator,
        nonce,
        fee,
        fee_tip: 0,
        gas_limit,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: Vec::new(),
    };
    let preimage = pqc_tx::preimage::build_preimage(fork_digest, &tx)
        .map_err(|e| anyhow!("build ValidatorRegisterClassicalKey preimage: {e}"))?;
    tx.signature = ml_dsa_sign_with_seed_hedged(AlgId::MlDsa65, consensus_seed, &preimage)
        .map_err(|e| anyhow!("signing ValidatorRegisterClassicalKey: {e}"))?;
    encode_tx(&tx).map_err(|e| anyhow!("encode signed ValidatorRegisterClassicalKey: {e}"))
}
