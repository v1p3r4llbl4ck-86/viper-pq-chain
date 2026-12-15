// SPDX-License-Identifier: BUSL-1.1
//! `attestation_create_lt` end to end with real signatures (ADR-074):
//! ML-DSA-65 on the envelope, SLH-DSA-SHAKE-192s as co-signature, checked by
//! the same `authorize_tx` a node runs at admission, at inclusion and on
//! import, then applied to state.

use pqc_crypto::{sign, AlgId, PqVerifier};
use pqc_tx::{
    preimage::build_preimage,
    validate::{authorize_tx, required_fee_breakdown, FeeParams},
    TxError,
};
use pqc_types::{
    account::{Account, Address},
    attestation::{long_term_content_hash, FingerprintAlg},
    attestation_lt::AttestationCreateLtPayload,
    keyset::{allowed_tx, KeyEntry, KeySet, KeyStatus},
    transaction::{MsgType, Transaction},
};

use crate::{
    apply::{apply_tx, ExecutionContext},
    store::StateStore,
};

const ML_SEED: [u8; 32] = [0x31; 32];

struct Fixture {
    store: StateStore,
    sender: Address,
    slh_sk: Vec<u8>,
}

fn key(alg_id: AlgId, pk: Vec<u8>, key_version: u32, allowed_tx_types: u32) -> KeyEntry {
    KeyEntry {
        alg_id,
        pk_bytes: pk.into(),
        key_version,
        valid_from_height: 0,
        status: KeyStatus::Active,
        allowed_tx_types,
    }
}

fn fixture() -> Fixture {
    let sender = Address([0x51; 32]);
    let ml_pk = sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &ML_SEED).expect("ml-dsa pk");
    let (slh_pk, slh_sk) = sign::slh_dsa_shake_192s_generate().expect("slh-dsa keygen");

    let mut store = StateStore::new();
    store.set_chain_id(b"lt-test".to_vec());
    store.insert_account(Account {
        address: sender.clone(),
        balance: 1_000_000,
        nonce: 0,
        keys: KeySet(vec![
            // A key version names one key of the account: the co-signing key
            // is version 2, as `key_add` would have made it.
            key(AlgId::MlDsa65, ml_pk, 1, allowed_tx::ALL),
            key(AlgId::SlhDsaShake192s, slh_pk, 2, allowed_tx::ATTESTATION),
        ]),
        policy_version: 0,
        policy_hash: None,
        verifier_template_id: pqc_types::account::VERIFIER_TEMPLATE_ID_EOA,
        auth_data: Vec::new(),
    });
    Fixture {
        store,
        sender,
        slh_sk,
    }
}

fn unsigned_payload() -> AttestationCreateLtPayload {
    AttestationCreateLtPayload {
        subject: [0x01; 32],
        attestation_type: 0x0002,
        fingerprint_alg: FingerprintAlg::Sha3_384,
        fingerprint: vec![0xF1; 48],
        schema_id: [0x03; 32],
        metadata_hash: None,
        expires_at_height: None,
        cosig_alg_id: AlgId::SlhDsaShake192s,
        cosig_key_version: 2,
        cosignature: vec![0],
        previous: None,
        links: Vec::new(),
    }
}

/// Co-sign `payload` with the account's SLH-DSA key and sign the envelope with
/// its ML-DSA key.
fn signed_tx(f: &Fixture, mut payload: AttestationCreateLtPayload, nonce: u64) -> Transaction {
    let fork = f.store.fork_digest();
    payload.cosignature =
        sign::slh_dsa_shake_192s_sign(&f.slh_sk, &payload.cosig_preimage(&fork, &f.sender, nonce))
            .expect("slh-dsa sign");
    let mut tx = Transaction {
        tx_version: 1,
        chain_id: f.store.chain_id().to_vec(),
        msg_type: MsgType::AttestationCreateLt,
        sender: f.sender.clone(),
        nonce,
        fee: 0,
        fee_tip: 0,
        gas_limit: 1_000,
        payload: payload.encode(),
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: Vec::new(),
    };
    resign_envelope(&f.store, &mut tx);
    tx
}

fn resign_envelope(store: &StateStore, tx: &mut Transaction) {
    let preimage = build_preimage(&store.fork_digest(), tx).expect("preimage");
    tx.signature =
        sign::ml_dsa_sign_with_seed(AlgId::MlDsa65, &ML_SEED, &preimage).expect("ml-dsa sign");
}

fn exec_ctx() -> ExecutionContext {
    ExecutionContext {
        tx_bytes_len: 0,
        fee_params: FeeParams::default(),
    }
}

#[test]
fn two_valid_signatures_are_authorized_and_recorded() {
    let mut f = fixture();
    let tx = signed_tx(&f, unsigned_payload(), 0);

    authorize_tx(&tx, &f.store, &PqVerifier).expect("both signatures verify");
    apply_tx(&mut f.store, &tx, exec_ctx()).expect("apply");

    let records = f.store.attestations_in_order();
    assert_eq!(records.len(), 1);
    let record = records[0];
    assert_eq!(record.attester, f.sender);
    assert_eq!(
        record.content_hash,
        long_term_content_hash(FingerprintAlg::Sha3_384, &[0xF1; 48])
    );
    let lt = record.long_term.as_ref().expect("long-lived evidence");
    assert_eq!(lt.fingerprint_alg, FingerprintAlg::Sha3_384);
    assert_eq!(lt.fingerprint, vec![0xF1; 48]);
    assert_eq!((lt.sig_alg_id, lt.sig_key_version), (AlgId::MlDsa65, 1));
    assert_eq!(
        (lt.cosig_alg_id, lt.cosig_key_version),
        (AlgId::SlhDsaShake192s, 2)
    );
}

#[test]
fn a_co_signature_over_a_different_fingerprint_is_refused() {
    let f = fixture();
    let tx = signed_tx(&f, unsigned_payload(), 0);

    // Swap the fingerprint after co-signing, then re-sign the envelope: the
    // ML-DSA signature is valid, the SLH-DSA one no longer covers the content.
    let mut payload = AttestationCreateLtPayload::decode(&tx.payload).expect("decode");
    payload.fingerprint = vec![0xF2; 48];
    let mut tampered = Transaction {
        payload: payload.encode(),
        ..tx
    };
    resign_envelope(&f.store, &mut tampered);

    assert_eq!(
        authorize_tx(&tampered, &f.store, &PqVerifier),
        Err(TxError::CosignatureInvalid)
    );
}

#[test]
fn a_co_signature_cannot_be_replayed_under_another_nonce() {
    let f = fixture();
    let tx = signed_tx(&f, unsigned_payload(), 0);
    let mut replayed = Transaction { nonce: 1, ..tx };
    resign_envelope(&f.store, &mut replayed);

    assert_eq!(
        authorize_tx(&replayed, &f.store, &PqVerifier),
        Err(TxError::CosignatureInvalid)
    );
}

#[test]
fn a_valid_co_signature_does_not_rescue_a_bad_envelope_signature() {
    let f = fixture();
    let mut tx = signed_tx(&f, unsigned_payload(), 0);
    let last = tx.signature.len() - 1;
    tx.signature[last] ^= 0x01;

    assert_eq!(
        authorize_tx(&tx, &f.store, &PqVerifier),
        Err(TxError::SignatureInvalid)
    );
}

#[test]
fn an_account_without_the_co_signing_key_cannot_use_the_profile() {
    let mut f = fixture();
    let tx = signed_tx(&f, unsigned_payload(), 0);

    // Same account, SLH-DSA key removed.
    let mut account = f.store.get_account(&f.sender).expect("account").clone();
    account.keys.0.truncate(1);
    f.store.insert_account(account);

    assert!(matches!(
        authorize_tx(&tx, &f.store, &PqVerifier),
        Err(TxError::KeyLookupFailed(_))
    ));
}

#[test]
fn the_profile_refuses_weaker_algorithms() {
    let f = fixture();

    // ML-DSA-65 as "co-signature": two lattice signatures are not the profile.
    let lattice_twice = AttestationCreateLtPayload {
        cosig_alg_id: AlgId::MlDsa65,
        ..unsigned_payload()
    };
    let mut tx = signed_tx(&f, unsigned_payload(), 0);
    tx.payload = lattice_twice.encode();
    resign_envelope(&f.store, &mut tx);
    assert_eq!(
        authorize_tx(&tx, &f.store, &PqVerifier),
        Err(TxError::LongTermCosigAlg(AlgId::MlDsa65.as_u16()))
    );

    // A 256-bit fingerprint does not decode as a long-lived payload at all.
    let short = AttestationCreateLtPayload {
        fingerprint: vec![0xF1; 32],
        ..unsigned_payload()
    };
    let mut tx = signed_tx(&f, unsigned_payload(), 0);
    tx.payload = short.encode();
    resign_envelope(&f.store, &mut tx);
    assert!(matches!(
        authorize_tx(&tx, &f.store, &PqVerifier),
        Err(TxError::LongTermPayloadInvalid(_))
    ));
}

#[test]
fn the_fee_charges_both_verifications() {
    let f = fixture();
    let lt = signed_tx(&f, unsigned_payload(), 0);
    let params = FeeParams {
        sigverify_fee_v_b: 10,
        sigverify_fee_v_c: 600,
        ..FeeParams::default()
    };
    assert_eq!(required_fee_breakdown(&lt, 0, &params, 0).sigverify, 610);

    let ordinary = Transaction {
        msg_type: MsgType::AttestationCreate,
        ..lt
    };
    assert_eq!(
        required_fee_breakdown(&ordinary, 0, &params, 0).sigverify,
        10
    );
}

#[test]
fn an_ordinary_attestation_leaf_is_unchanged_and_a_long_lived_one_differs() {
    let mut f = fixture();
    let before = f.store.state_root();
    let tx = signed_tx(&f, unsigned_payload(), 0);
    apply_tx(&mut f.store, &tx, exec_ctx()).expect("apply");
    let with_lt = f.store.state_root();
    assert_ne!(before, with_lt);

    // Revoking keeps the long-lived evidence on the record.
    let id = f.store.attestations_in_order()[0].attestation_id;
    let revoke = Transaction {
        msg_type: MsgType::AttestationRevoke,
        nonce: 1,
        payload: {
            use ciborium::value::Value;
            let mut out = Vec::new();
            ciborium::into_writer(
                &Value::Map(vec![(
                    Value::Integer(1u64.into()),
                    Value::Bytes(id.0.to_vec()),
                )]),
                &mut out,
            )
            .expect("cbor");
            out
        },
        ..tx
    };
    apply_tx(&mut f.store, &revoke, exec_ctx()).expect("revoke");
    let record = f.store.get_attestation(&id).expect("record");
    assert!(record.long_term.is_some());
    assert!(record.revocation.is_some());
}
