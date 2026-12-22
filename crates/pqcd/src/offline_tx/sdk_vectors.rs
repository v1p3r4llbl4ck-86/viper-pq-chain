// SPDX-License-Identifier: BUSL-1.1
//! The signing vectors the client SDKs are tested against (ADR-105):
//! `sdk/test-vectors/signing.json`, read by the TypeScript (jest) and Python
//! (pytest) suites.
//!
//! Every deterministic value in the file (public keys, addresses, the
//! unsigned CBOR, the signing preimage, the offline files) is recomputed
//! here and must be equal; the signatures are hedged (fresh randomness), so
//! for them the file holds one signature made by this code and the test
//! checks that it verifies and that the transaction hash is its SHAKE-256.
//!
//! To write the file again (new signatures, a new keystore salt):
//! `VIPER_WRITE_SDK_VECTORS=1 cargo test -p pqcd --lib sdk_vectors`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use pqc_crypto::{PublicKey, Signature, SignatureVerifier as _};
use serde_json::{json, Value};

const CHAIN: &str = "viper-testnet-7";
/// `fork_digest` of viper-testnet-7 (`GET /v1/status`).
const FORK_DIGEST: &str = "49a43db8";
const PASSPHRASE: &str = "sdk-test-vectors";
const SEED: [u8; 32] = [
    0x5d, 0x1e, 0x0f, 0x9a, 0x23, 0x47, 0x88, 0xb2, 0x01, 0x6c, 0xd4, 0x3e, 0x70, 0x91, 0xaa, 0x5f,
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
];

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdk/test-vectors/signing.json")
}

fn digest() -> ForkDigest {
    ForkDigest::from_hex(FORK_DIGEST).unwrap()
}

fn key_add_payload(alg: u16, pk: &[u8], version: u32, valid_from: u64, allowed: u32) -> Vec<u8> {
    // As `pqcd wallet lt-key-add` writes it (`cli/wallet/long_term.rs`).
    use ciborium::value::Value as C;
    let mut out = Vec::new();
    ciborium::into_writer(
        &C::Map(vec![
            (C::Integer(1u64.into()), C::Integer(u64::from(alg).into())),
            (C::Integer(2u64.into()), C::Bytes(pk.to_vec())),
            (
                C::Integer(3u64.into()),
                C::Integer(u64::from(version).into()),
            ),
            (C::Integer(4u64.into()), C::Integer(valid_from.into())),
            (
                C::Integer(5u64.into()),
                C::Integer(u64::from(allowed).into()),
            ),
        ]),
        &mut out,
    )
    .unwrap();
    out
}

struct Case {
    name: &'static str,
    tx: Transaction,
}

fn cases(sender: [u8; 32], slh_pk: &[u8]) -> Vec<Case> {
    let base = |msg_type: MsgType, payload: Vec<u8>, gas_limit: u64| Transaction {
        tx_version: 1,
        chain_id: CHAIN.as_bytes().to_vec(),
        msg_type,
        sender: Address(sender),
        nonce: 7,
        fee: 12_345,
        fee_tip: 0,
        gas_limit,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![],
    };
    let mut big = base(
        MsgType::TokenTransfer,
        encode_transfer_payload(&[0x42; 32], u128::from(u64::MAX) + 1).unwrap(),
        200,
    );
    big.nonce = 70_000;
    big.fee = 4_294_967_296;
    big.fee_tip = 25;
    vec![
        Case {
            name: "transfer",
            tx: base(
                MsgType::TokenTransfer,
                encode_transfer_payload(&[0x42; 32], 1000).unwrap(),
                200,
            ),
        },
        Case {
            name: "transfer_u128_amount_with_tip",
            tx: big,
        },
        Case {
            name: "attestation_short",
            tx: base(
                MsgType::AttestationCreate,
                pqc_types::attestation_lt::encode_short_attestation_payload(
                    &sender,
                    1,
                    &[0xab; 32],
                    &[0u8; 32],
                    Some(&[0xcd; 32]),
                    Some(99_999),
                ),
                20,
            ),
        },
        Case {
            name: "key_add_co_signing_key",
            tx: base(
                MsgType::KeyAdd,
                key_add_payload(AlgId::SlhDsaShake192s.as_u16(), slh_pk, 2, 35_700, 1 << 1),
                50,
            ),
        },
    ]
}

fn unsigned(tx: &Transaction) -> Transaction {
    let mut t = tx.clone();
    t.signature = vec![];
    t
}

fn offline_fields(sender: [u8; 32]) -> TxFields {
    TxFields {
        sender: hex::encode(sender),
        nonce: 3,
        fee: 50_000,
        fee_tip: 0,
        gas_limit: 200,
        sig_alg_id: AlgId::MlDsa65.as_u16(),
        sig_key_version: 1,
        body: TxBody::Transfer {
            recipient: hex::encode([0x42u8; 32]),
            amount: "1000".to_owned(),
        },
    }
}

fn offline_attest_fields(sender: [u8; 32]) -> TxFields {
    let mut f = offline_fields(sender);
    f.gas_limit = 20;
    f.fee_tip = 5;
    f.body = TxBody::Attest {
        subject: hex::encode(sender),
        attestation_type: 1,
        content_hash: hex::encode([0xabu8; 32]),
        schema_id: hex::encode([0u8; 32]),
        metadata_hash: None,
        expires_at_height: Some(99),
    };
    f
}

fn pretty(v: &impl Serialize) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

fn verify(pk: &[u8], preimage: &[u8], tx: &Transaction) {
    pqc_crypto::MlDsaVerifier
        .verify(
            &PublicKey {
                alg_id: AlgId::MlDsa65,
                bytes: pk.to_vec(),
            },
            preimage,
            &Signature {
                alg_id: tx.sig_alg_id,
                bytes: tx.signature.clone(),
            },
        )
        .unwrap();
}

/// The vector keystore again, encrypted under light argon2id parameters
/// (1 MiB, one pass) and a fixed salt and nonce: the same format, which a
/// reader takes the parameters of from the file, cheap enough for test
/// suites that run argon2id in an interpreter. Deterministic, so the test
/// compares it whole.
fn light_keystore(ks: &pqc_keystore::Keystore) -> pqc_keystore::Keystore {
    use chacha20poly1305::aead::{Aead, KeyInit};
    let salt = [0x5au8; 32];
    let nonce = [0xa5u8; 24];
    let params = argon2::Params::new(1024, 1, 1, Some(32)).unwrap();
    let mut key = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(PASSPHRASE.as_bytes(), &salt, &mut key)
        .unwrap();
    let ciphertext = chacha20poly1305::XChaCha20Poly1305::new((&key).into())
        .encrypt(chacha20poly1305::XNonce::from_slice(&nonce), SEED.as_ref())
        .unwrap();
    let mut light = ks.clone();
    light.crypto = pqc_keystore::KeystoreCrypto {
        kdf: "argon2id".to_owned(),
        kdf_params: pqc_keystore::KdfParams {
            m_cost: 1024,
            t_cost: 1,
            p_cost: 1,
            salt: hex::encode(salt),
        },
        cipher: "xchacha20-poly1305".to_owned(),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    };
    light
}

fn write() {
    let ks = pqc_keystore::Keystore::create_from_seed(
        CHAIN.as_bytes(),
        AlgId::MlDsa65,
        &SEED,
        PASSPHRASE,
    )
    .unwrap();
    let sender = ks.address().unwrap();
    let pk = ks.public_key_bytes().unwrap();
    let slh_pk = ks.long_term_cosigning_public_key(PASSPHRASE).unwrap();

    let mut txs = Vec::new();
    for case in cases(sender, &slh_pk) {
        let cbor = encode_unsigned(&case.tx).unwrap();
        let preimage = pqc_tx::preimage::build_preimage(&digest(), &case.tx).unwrap();
        let signed = ks.sign_transaction(PASSPHRASE, &digest(), &cbor).unwrap();
        let back = pqc_tx::codec::decode_tx(&signed).unwrap();
        let t = &case.tx;
        txs.push(json!({
            "name": case.name,
            "tx": {
                "chain_id": CHAIN,
                "msg_type": t.msg_type as u16,
                "sender": hex::encode(sender),
                "nonce": t.nonce,
                "fee": t.fee,
                "fee_tip": t.fee_tip,
                "gas_limit": t.gas_limit,
                "payload": hex::encode(&t.payload),
                "sig_alg_id": t.sig_alg_id.as_u16(),
                "sig_key_version": t.sig_key_version,
            },
            "unsigned_cbor": hex::encode(&cbor),
            "signing_preimage": hex::encode(&preimage),
            "signature": hex::encode(&back.signature),
            "signature_envelope": hex::encode(
                pqc_crypto::encode_sig_envelope(AlgId::MlDsa65, &back.signature)
                    .unwrap()
            ),
            "signed_cbor": hex::encode(&signed),
            "tx_hash": hex::encode(pqc_crypto::shake256_32(&signed)),
        }));
    }

    let unsigned_file = prepare(CHAIN, &digest(), offline_fields(sender)).unwrap();
    let signed_file = sign(&unsigned_file, &ks, PASSPHRASE).unwrap();
    let attest_file = prepare(CHAIN, &digest(), offline_attest_fields(sender)).unwrap();

    let doc = json!({
        "description": "Signing vectors for the Viper PQ Chain SDKs (ADR-105), written by \
            crates/pqcd/src/offline_tx/sdk_vectors.rs. Signatures are hedged: verify them, \
            do not compare them. Throwaway key: never fund it on a network.",
        "chain_id": CHAIN,
        "fork_digest": FORK_DIGEST,
        "key": {
            "seed": hex::encode(SEED),
            "alg_id": AlgId::MlDsa65.as_u16(),
            "public_key": hex::encode(&pk),
            "address": hex::encode(sender),
            "co_signing_alg_id": AlgId::SlhDsaShake192s.as_u16(),
            "co_signing_public_key": hex::encode(&slh_pk),
        },
        "tagged_hash": [
            {"tag": "PQC-TX-V1", "data": "", "hash": hex::encode(pqc_crypto::hash::tagged_hash(b"PQC-TX-V1", b""))},
            {"tag": "VIPER-ADDR-V1", "data": "00010203", "hash": hex::encode(pqc_crypto::hash::tagged_hash(b"VIPER-ADDR-V1", &[0, 1, 2, 3]))},
        ],
        "keystore": {
            "passphrase": PASSPHRASE,
            "file": serde_json::to_value(&ks).unwrap(),
            "light_file": serde_json::to_value(light_keystore(&ks)).unwrap(),
        },
        "transactions": txs,
        "offline": {
            "unsigned_file_text": pretty(&unsigned_file),
            "signed_file_text": pretty(&signed_file),
            "attest_unsigned_file_text": pretty(&attest_file),
        },
    });
    let p = path();
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, serde_json::to_string_pretty(&doc).unwrap() + "\n").unwrap();
}

#[test]
fn sdk_vectors() {
    if std::env::var_os("VIPER_WRITE_SDK_VECTORS").is_some() {
        write();
    }
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    let s = |v: &Value| v.as_str().unwrap().to_owned();

    // The keystore opens to the seed, the key derives as recorded.
    let ks: pqc_keystore::Keystore =
        serde_json::from_value(doc["keystore"]["file"].clone()).unwrap();
    assert_eq!(ks.decrypt_seed(PASSPHRASE).unwrap(), SEED);
    assert!(ks.decrypt_seed("not the passphrase").is_err());
    let light = light_keystore(&ks);
    assert_eq!(
        doc["keystore"]["light_file"],
        serde_json::to_value(&light).unwrap()
    );
    assert_eq!(light.decrypt_seed(PASSPHRASE).unwrap(), SEED);
    let pk = pqc_crypto::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &SEED).unwrap();
    let sender = pqc_crypto::derive_address(CHAIN.as_bytes(), AlgId::MlDsa65, &pk);
    assert_eq!(s(&doc["key"]["public_key"]), hex::encode(&pk));
    assert_eq!(s(&doc["key"]["address"]), hex::encode(sender));
    let slh_pk = ks.long_term_cosigning_public_key(PASSPHRASE).unwrap();
    assert_eq!(
        s(&doc["key"]["co_signing_public_key"]),
        hex::encode(&slh_pk)
    );
    for th in doc["tagged_hash"].as_array().unwrap() {
        let data = hex::decode(s(&th["data"])).unwrap();
        assert_eq!(
            s(&th["hash"]),
            hex::encode(pqc_crypto::hash::tagged_hash(
                s(&th["tag"]).as_bytes(),
                &data
            ))
        );
    }

    // Every transaction: the same unsigned bytes and preimage; the recorded
    // signature verifies and the hash is the SHAKE-256 of the signed bytes.
    let recorded = doc["transactions"].as_array().unwrap();
    let cases = cases(sender, &slh_pk);
    assert_eq!(recorded.len(), cases.len());
    for (case, v) in cases.iter().zip(recorded) {
        assert_eq!(s(&v["name"]), case.name);
        let cbor = encode_unsigned(&case.tx).unwrap();
        assert_eq!(s(&v["unsigned_cbor"]), hex::encode(&cbor), "{}", case.name);
        assert_eq!(s(&v["tx"]["payload"]), hex::encode(&case.tx.payload));
        let preimage = pqc_tx::preimage::build_preimage(&digest(), &case.tx).unwrap();
        assert_eq!(s(&v["signing_preimage"]), hex::encode(&preimage));
        let signed = hex::decode(s(&v["signed_cbor"])).unwrap();
        let back = pqc_tx::codec::decode_tx(&signed).unwrap();
        assert_eq!(
            pqc_tx::codec::encode_tx(&back).unwrap(),
            signed,
            "canonical"
        );
        assert_eq!(encode_unsigned(&unsigned(&back)).unwrap(), cbor);
        assert_eq!(s(&v["signature"]), hex::encode(&back.signature));
        verify(&pk, &preimage, &back);
        assert_eq!(
            s(&v["tx_hash"]),
            hex::encode(pqc_crypto::shake256_32(&signed))
        );
    }

    // The offline files: `prepare` writes the recorded text; the recorded
    // signed file is one `broadcast` accepts and covers the same preimage.
    let off = &doc["offline"];
    let unsigned_file = prepare(CHAIN, &digest(), offline_fields(sender)).unwrap();
    assert_eq!(s(&off["unsigned_file_text"]), pretty(&unsigned_file));
    let attest_file = prepare(CHAIN, &digest(), offline_attest_fields(sender)).unwrap();
    assert_eq!(s(&off["attest_unsigned_file_text"]), pretty(&attest_file));
    let signed_file: SignedTxFile = serde_json::from_str(&s(&off["signed_file_text"])).unwrap();
    assert_eq!(s(&off["signed_file_text"]), pretty(&signed_file));
    let bytes = signed_bytes(&signed_file).unwrap();
    let back = pqc_tx::codec::decode_tx(&bytes).unwrap();
    let checked = check_unsigned(&unsigned_file).unwrap();
    assert_eq!(
        pqc_tx::preimage::build_preimage(&digest(), &unsigned(&back)).unwrap(),
        checked.preimage
    );
    verify(&pk, &checked.preimage, &back);
}
