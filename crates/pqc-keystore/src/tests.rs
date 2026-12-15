// SPDX-License-Identifier: Apache-2.0
//! Tests for `wallet`.
//!
//! Extracted from `wallet.rs` 2026-05-10. `use super::*;`
//! brings every private item from the parent module into scope.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use pqc_crypto::alg::AlgId;

const TEST_CHAIN_ID: &[u8] = b"test-chain";

#[test]
fn test_derive_address_domain_separation() {
    // Same pk bytes with different alg_id produces different addresses.
    let pk = [0xABu8; 1952]; // ML-DSA-65 pk size
    let addr_44 = pqc_crypto::derive_address(TEST_CHAIN_ID, AlgId::MlDsa44, &pk);
    let addr_65 = pqc_crypto::derive_address(TEST_CHAIN_ID, AlgId::MlDsa65, &pk);
    assert_ne!(
        addr_44, addr_65,
        "different alg_id must produce different addresses"
    );
}

#[test]
fn test_bech32m_roundtrip() {
    let raw = [0x42u8; 32];
    let encoded = pqc_crypto::address_to_bech32m(&raw, "vpr").expect("encode failed");
    assert!(encoded.starts_with("vpr1"));
    let decoded = pqc_crypto::bech32m_to_address(&encoded).expect("bech32m decode should succeed");
    assert_eq!(decoded, raw);

    // Also test testnet HRP.
    let encoded_t = pqc_crypto::address_to_bech32m(&raw, "vpt").expect("encode failed");
    assert!(encoded_t.starts_with("vpt1"));
    let decoded_t =
        pqc_crypto::bech32m_to_address(&encoded_t).expect("bech32m decode should succeed");
    assert_eq!(decoded_t, raw);
}

#[test]
fn test_keystore_encrypt_decrypt_roundtrip() {
    let seed = [0x77u8; 32];
    let passphrase = "test-passphrase-123";

    let ks = Keystore::create_from_seed(TEST_CHAIN_ID, AlgId::MlDsa65, &seed, passphrase)
        .expect("create_from_seed should succeed");

    // Save and reload.
    let tmp_dir = std::env::temp_dir().join("pqcd_wallet_test_roundtrip");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let path = tmp_dir.join("test_keystore.json");
    ks.save(&path).expect("save should succeed");

    let loaded = Keystore::load(&path).expect("load should succeed");
    let decrypted = loaded
        .decrypt_seed(passphrase)
        .expect("decrypt should succeed");
    assert_eq!(decrypted, seed, "decrypted seed must match original");

    // Wrong passphrase should fail.
    let err = loaded.decrypt_seed("wrong-passphrase");
    assert!(err.is_err(), "wrong passphrase must fail");

    // Cleanup.
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_mnemonic_derivation_deterministic() {
    // Use a fixed mnemonic for determinism.
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let passphrase = "wallet-passphrase";

    let ks1 = Keystore::create_from_mnemonic(TEST_CHAIN_ID, AlgId::MlDsa65, mnemonic, passphrase)
        .expect("first create_from_mnemonic should succeed");
    let ks2 = Keystore::create_from_mnemonic(TEST_CHAIN_ID, AlgId::MlDsa65, mnemonic, passphrase)
        .expect("second create_from_mnemonic should succeed");

    assert_eq!(
        ks1.address, ks2.address,
        "same mnemonic must produce same address"
    );
    assert_eq!(
        ks1.public_key, ks2.public_key,
        "same mnemonic must produce same pk"
    );

    // Different alg_id with same mnemonic must produce different address.
    let ks3 = Keystore::create_from_mnemonic(TEST_CHAIN_ID, AlgId::MlDsa44, mnemonic, passphrase)
        .expect("create_from_mnemonic with different alg should succeed");
    assert_ne!(
        ks1.address, ks3.address,
        "different alg must produce different address"
    );
}

#[test]
fn test_sign_and_verify_roundtrip() {
    let seed = [0x55u8; 32];
    let alg_id = AlgId::MlDsa65;
    let passphrase = "sign-test";

    let ks = Keystore::create_from_seed(TEST_CHAIN_ID, alg_id, &seed, passphrase)
        .expect("create_from_seed should succeed");

    // Build a minimal unsigned transaction.
    let pk_bytes = pqc_crypto::ml_dsa_public_key_from_seed(alg_id, &seed)
        .expect("pk derivation should succeed");
    let address = pqc_crypto::derive_address(TEST_CHAIN_ID, alg_id, &pk_bytes);

    use pqc_types::account::Address;
    use pqc_types::transaction::{MsgType, Transaction};

    let unsigned_tx = Transaction {
        tx_version: 1,
        chain_id: b"test-chain".to_vec(),
        msg_type: MsgType::TokenTransfer,
        sender: Address(address),
        nonce: 1,
        fee: 1000,
        fee_tip: 0,
        gas_limit: 100,
        payload: vec![],
        sig_alg_id: alg_id,
        sig_key_version: 1,
        signature: vec![], // empty — unsigned
    };

    let unsigned_cbor = pqc_tx::codec::encode_tx(&unsigned_tx).expect("encode_tx should succeed");

    // Sign.
    let signed_cbor = ks
        .sign_transaction(
            passphrase,
            &pqc_types::ForkDigest::viper_research_1(),
            &unsigned_cbor,
        )
        .expect("sign_transaction should succeed");

    // Decode the signed tx and verify signature.
    let signed_tx =
        pqc_tx::codec::decode_tx(&signed_cbor).expect("decode signed tx should succeed");
    assert!(
        !signed_tx.signature.is_empty(),
        "signature must not be empty"
    );

    // Verify using PqVerifier.
    let verifier = pqc_crypto::MlDsaVerifier;
    let pk = pqc_crypto::PublicKey {
        alg_id,
        bytes: pk_bytes,
    };
    let sig = pqc_crypto::Signature {
        alg_id,
        bytes: signed_tx.signature.clone(),
    };
    let fork_digest = pqc_types::ForkDigest::viper_research_1();
    let preimage = pqc_tx::preimage::build_preimage(&fork_digest, &signed_tx)
        .expect("build_preimage should succeed");

    use pqc_crypto::SignatureVerifier;
    verifier
        .verify(&pk, &preimage, &sig)
        .expect("signature verification should succeed");
}

#[test]
fn test_hkdf_shake256_deterministic() {
    // Same inputs always produce same output.
    let ikm = [0x01u8; 64];
    let salt = b"test-salt";
    let info = [0x00, 0x02];
    let a = hkdf_shake256(&ikm, salt, &info, 32);
    let b = hkdf_shake256(&ikm, salt, &info, 32);
    assert_eq!(a, b);

    // Different info produces different output.
    let c = hkdf_shake256(&ikm, salt, &[0x00, 0x03], 32);
    assert_ne!(a, c);
}

#[test]
fn test_parse_alg_flag() {
    assert_eq!(parse_alg_flag("ml-dsa-44").unwrap(), AlgId::MlDsa44);
    assert_eq!(parse_alg_flag("ml-dsa-65").unwrap(), AlgId::MlDsa65);
    assert_eq!(parse_alg_flag("ml-dsa-87").unwrap(), AlgId::MlDsa87);
    assert!(parse_alg_flag("unknown").is_err());
}

// ── Hedged signing and the long-lived attestation profile (ADR-074) ────────

/// A digest that is not the historical default: what a real chain has.
const TEST_FORK: pqc_types::ForkDigest = pqc_types::ForkDigest([0xC4, 0x11, 0x7E, 0x05]);

fn lt_unsigned_tx(address: [u8; 32], alg_id: AlgId) -> pqc_types::transaction::Transaction {
    use pqc_types::account::Address;
    use pqc_types::transaction::{MsgType, Transaction};
    Transaction {
        tx_version: 1,
        chain_id: TEST_CHAIN_ID.to_vec(),
        msg_type: MsgType::AttestationCreateLt,
        sender: Address(address),
        nonce: 4,
        fee: 90_000,
        fee_tip: 0,
        gas_limit: 100,
        payload: vec![],
        sig_alg_id: alg_id,
        sig_key_version: 1,
        signature: vec![],
    }
}

fn lt_payload() -> pqc_types::attestation_lt::AttestationCreateLtPayload {
    pqc_types::attestation_lt::AttestationCreateLtPayload {
        subject: [1; 32],
        attestation_type: 0x0002,
        fingerprint_alg: pqc_types::FingerprintAlg::Sha3_384,
        fingerprint: vec![0xAB; 48],
        schema_id: [3; 32],
        metadata_hash: None,
        expires_at_height: None,
        cosig_alg_id: AlgId::SlhDsaShake192s,
        cosig_key_version: 2,
        cosignature: vec![0],
        previous: None,
        links: Vec::new(),
    }
}

#[test]
fn signing_the_same_transaction_twice_gives_two_different_valid_signatures() {
    use pqc_crypto::SignatureVerifier;

    let seed = [0x56u8; 32];
    let alg_id = AlgId::MlDsa65;
    let ks = Keystore::create_from_seed(TEST_CHAIN_ID, alg_id, &seed, "pw").expect("keystore");
    let pk_bytes = pqc_crypto::ml_dsa_public_key_from_seed(alg_id, &seed).expect("pk");
    let address = pqc_crypto::derive_address(TEST_CHAIN_ID, alg_id, &pk_bytes);

    let mut unsigned = lt_unsigned_tx(address, alg_id);
    unsigned.msg_type = pqc_types::transaction::MsgType::TokenTransfer;
    let unsigned_cbor = pqc_tx::codec::encode_tx(&unsigned).expect("encode");

    let a = ks
        .sign_transaction("pw", &TEST_FORK, &unsigned_cbor)
        .expect("sign");
    let b = ks
        .sign_transaction("pw", &TEST_FORK, &unsigned_cbor)
        .expect("sign");
    assert_ne!(a, b, "hedged signing must not repeat a signature");

    let pk = pqc_crypto::PublicKey {
        alg_id,
        bytes: pk_bytes,
    };
    for signed in [a, b] {
        let tx = pqc_tx::codec::decode_tx(&signed).expect("decode");
        let preimage = pqc_tx::preimage::build_preimage(&TEST_FORK, &tx).expect("preimage");
        let sig = pqc_crypto::Signature {
            alg_id,
            bytes: tx.signature,
        };
        assert!(pqc_crypto::PqVerifier.verify(&pk, &preimage, &sig).is_ok());
    }
}

#[test]
fn long_term_attestation_carries_two_signatures_that_verify() {
    use pqc_crypto::SignatureVerifier;
    use pqc_types::attestation_lt::AttestationCreateLtPayload;

    let seed = [0x57u8; 32];
    let alg_id = AlgId::MlDsa65;
    let ks = Keystore::create_from_seed(TEST_CHAIN_ID, alg_id, &seed, "pw").expect("keystore");
    let ml_pk = pqc_crypto::ml_dsa_public_key_from_seed(alg_id, &seed).expect("pk");
    let address = pqc_crypto::derive_address(TEST_CHAIN_ID, alg_id, &ml_pk);

    // The co-signing key is a function of the seed: stable across calls and
    // equal to what pqc-crypto derives.
    let slh_pk = ks.long_term_cosigning_public_key("pw").expect("slh pk");
    assert_eq!(slh_pk.len(), 48);
    assert_eq!(
        slh_pk,
        ks.long_term_cosigning_public_key("pw").expect("slh pk")
    );
    let (expected_pk, _) =
        pqc_crypto::sign::slh_dsa_shake_192s_keypair_from_seed(&seed).expect("derive");
    assert_eq!(slh_pk, expected_pk);

    let unsigned_cbor = pqc_tx::codec::encode_tx(&lt_unsigned_tx(address, alg_id)).expect("encode");
    let signed = ks
        .sign_long_term_attestation("pw", &TEST_FORK, &unsigned_cbor, lt_payload())
        .expect("sign long-lived attestation");
    let tx = pqc_tx::codec::decode_tx(&signed).expect("decode");
    let fork = TEST_FORK;

    // Envelope: ML-DSA-65 over the whole transaction.
    let preimage = pqc_tx::preimage::build_preimage(&fork, &tx).expect("preimage");
    assert!(pqc_crypto::PqVerifier
        .verify(
            &pqc_crypto::PublicKey {
                alg_id,
                bytes: ml_pk
            },
            &preimage,
            &pqc_crypto::Signature {
                alg_id,
                bytes: tx.signature.clone()
            },
        )
        .is_ok());

    // Co-signature: SLH-DSA-SHAKE-192s over the co-signature preimage.
    let payload = AttestationCreateLtPayload::decode(&tx.payload).expect("payload");
    assert_eq!(payload.cosignature.len(), 16_224);
    assert_eq!(payload.fingerprint, vec![0xAB; 48]);
    let cosig_preimage = payload.cosig_preimage(&fork, &tx.sender, tx.nonce);
    assert!(pqc_crypto::PqVerifier
        .verify(
            &pqc_crypto::PublicKey {
                alg_id: AlgId::SlhDsaShake192s,
                bytes: slh_pk
            },
            &cosig_preimage,
            &pqc_crypto::Signature {
                alg_id: AlgId::SlhDsaShake192s,
                bytes: payload.cosignature
            },
        )
        .is_ok());
}

#[test]
fn long_term_attestation_refuses_an_ml_dsa_44_wallet_and_a_wrong_tx_type() {
    let seed = [0x58u8; 32];
    let weak =
        Keystore::create_from_seed(TEST_CHAIN_ID, AlgId::MlDsa44, &seed, "pw").expect("keystore");
    let unsigned_cbor =
        pqc_tx::codec::encode_tx(&lt_unsigned_tx([9; 32], AlgId::MlDsa44)).expect("encode");
    assert!(weak
        .sign_long_term_attestation("pw", &TEST_FORK, &unsigned_cbor, lt_payload())
        .is_err());

    let ok =
        Keystore::create_from_seed(TEST_CHAIN_ID, AlgId::MlDsa65, &seed, "pw").expect("keystore");
    let mut other = lt_unsigned_tx([9; 32], AlgId::MlDsa65);
    other.msg_type = pqc_types::transaction::MsgType::AttestationCreate;
    let other_cbor = pqc_tx::codec::encode_tx(&other).expect("encode");
    assert!(ok
        .sign_long_term_attestation("pw", &TEST_FORK, &other_cbor, lt_payload())
        .is_err());
}

// ── Composite keys: ML-DSA-65 with ECDSA P-384 (ADR-088) ───────────────────

fn verify_signed(signed: &[u8], pk_bytes: Vec<u8>) -> pqc_types::transaction::Transaction {
    use pqc_crypto::SignatureVerifier;
    let tx = pqc_tx::codec::decode_tx(signed).unwrap();
    let preimage = pqc_tx::preimage::build_preimage(&TEST_FORK, &tx).unwrap();
    pqc_crypto::PqVerifier
        .verify(
            &pqc_crypto::PublicKey {
                alg_id: tx.sig_alg_id,
                bytes: pk_bytes,
            },
            &preimage,
            &pqc_crypto::Signature {
                alg_id: tx.sig_alg_id,
                bytes: tx.signature.clone(),
            },
        )
        .expect("the signature verifies under the key the transaction names");
    tx
}

#[test]
fn a_composite_wallet_signs_every_transaction_with_both_keys() {
    assert_eq!(
        parse_alg_flag("ml-dsa-65-ecdsa-p384").unwrap(),
        AlgId::MlDsa65EcdsaP384
    );
    assert_eq!(parse_alg_flag("hybrid").unwrap(), AlgId::MlDsa65EcdsaP384);

    let seed = [0x61u8; 32];
    let ks = Keystore::create_from_seed(TEST_CHAIN_ID, AlgId::MlDsa65EcdsaP384, &seed, "pw")
        .expect("a composite keystore");
    let pk = ks.public_key_bytes().unwrap();
    assert_eq!(pk.len(), 2_049);
    assert_eq!(
        pk,
        pqc_crypto::composite_public_key_from_seed(&seed).unwrap()
    );
    // The address is that of the composite key: another account than the
    // ML-DSA-65 wallet of the same seed.
    assert_eq!(
        ks.address().unwrap(),
        pqc_crypto::derive_address(TEST_CHAIN_ID, AlgId::MlDsa65EcdsaP384, &pk)
    );
    let plain = Keystore::create_from_seed(TEST_CHAIN_ID, AlgId::MlDsa65, &seed, "pw").unwrap();
    assert_ne!(ks.address().unwrap(), plain.address().unwrap());
    assert_eq!(ks.signing_key().unwrap(), (AlgId::MlDsa65EcdsaP384, 1));

    let mut unsigned = lt_unsigned_tx(ks.address().unwrap(), AlgId::MlDsa65EcdsaP384);
    unsigned.msg_type = pqc_types::transaction::MsgType::TokenTransfer;
    let signed = ks
        .sign_transaction(
            "pw",
            &TEST_FORK,
            &pqc_tx::codec::encode_tx(&unsigned).unwrap(),
        )
        .unwrap();
    let tx = verify_signed(&signed, pk.clone());
    assert_eq!(tx.sig_alg_id, AlgId::MlDsa65EcdsaP384);
    assert_eq!(tx.signature.len(), 3_405);

    // Neither half alone is the wallet's signature: the ML-DSA half does
    // not verify as an ML-DSA-65 signature of the transaction.
    use pqc_crypto::SignatureVerifier;
    let preimage = pqc_tx::preimage::build_preimage(&TEST_FORK, &tx).unwrap();
    assert!(pqc_crypto::PqVerifier
        .verify(
            &pqc_crypto::PublicKey {
                alg_id: AlgId::MlDsa65,
                bytes: pk[..1_952].to_vec(),
            },
            &preimage,
            &pqc_crypto::Signature {
                alg_id: AlgId::MlDsa65,
                bytes: tx.signature[..3_309].to_vec(),
            },
        )
        .is_err());

    // A composite wallet has no long-lived co-signing profile of its own.
    assert!(ks.hybrid_public_key("pw").is_err());
}

#[test]
fn an_ml_dsa_wallet_with_a_composite_key_added_signs_with_the_key_the_transaction_names() {
    let seed = [0x62u8; 32];
    let mut ks = Keystore::create_from_seed(TEST_CHAIN_ID, AlgId::MlDsa65, &seed, "pw").unwrap();
    let address = ks.address().unwrap();
    assert_eq!(ks.signing_key().unwrap(), (AlgId::MlDsa65, 1));
    // A keystore written before this release has no such field and reads
    // as before; one without a composite key does not write it.
    assert!(!serde_json::to_string(&ks).unwrap().contains("hybrid"));

    let composite_pk = ks.hybrid_public_key("pw").unwrap();
    assert_eq!(
        composite_pk,
        pqc_crypto::composite_public_key_from_seed(&seed).unwrap()
    );
    // Its ML-DSA half is the wallet's own key: one seed, two keys.
    assert_eq!(composite_pk[..1_952], ks.public_key_bytes().unwrap()[..]);
    assert!(ks.hybrid_public_key("wrong").is_err());

    ks.set_hybrid_key(3, &composite_pk);
    assert_eq!(ks.signing_key().unwrap(), (AlgId::MlDsa65EcdsaP384, 3));
    let json = serde_json::to_string(&ks).unwrap();
    let back: Keystore = serde_json::from_str(&json).unwrap();
    assert_eq!(back.signing_key().unwrap(), (AlgId::MlDsa65EcdsaP384, 3));
    assert_eq!(back.address().unwrap(), address, "the account is the same");

    // A transaction that names the composite key is signed with it.
    let mut unsigned = lt_unsigned_tx(address, AlgId::MlDsa65EcdsaP384);
    unsigned.msg_type = pqc_types::transaction::MsgType::TokenTransfer;
    unsigned.sig_key_version = 3;
    let signed = back
        .sign_transaction(
            "pw",
            &TEST_FORK,
            &pqc_tx::codec::encode_tx(&unsigned).unwrap(),
        )
        .unwrap();
    let tx = verify_signed(&signed, composite_pk.clone());
    assert_eq!(
        (tx.sig_alg_id, tx.sig_key_version),
        (AlgId::MlDsa65EcdsaP384, 3)
    );

    // A transaction that names the wallet's own key (a key addition, a
    // validator registration) is signed with ML-DSA-65 as before.
    let unsigned = lt_unsigned_tx(address, AlgId::MlDsa65);
    let signed = back
        .sign_transaction(
            "pw",
            &TEST_FORK,
            &pqc_tx::codec::encode_tx(&unsigned).unwrap(),
        )
        .unwrap();
    let tx = verify_signed(&signed, back.public_key_bytes().unwrap());
    assert_eq!((tx.sig_alg_id, tx.sig_key_version), (AlgId::MlDsa65, 1));
    assert_eq!(tx.signature.len(), 3_309);

    // A composite signature for a key version the wallet does not hold is
    // not produced: the transaction is signed with the wallet's own key.
    let mut unsigned = lt_unsigned_tx(address, AlgId::MlDsa65EcdsaP384);
    unsigned.sig_key_version = 9;
    let signed = back
        .sign_transaction(
            "pw",
            &TEST_FORK,
            &pqc_tx::codec::encode_tx(&unsigned).unwrap(),
        )
        .unwrap();
    assert_eq!(
        pqc_tx::codec::decode_tx(&signed).unwrap().sig_alg_id,
        AlgId::MlDsa65
    );
}
