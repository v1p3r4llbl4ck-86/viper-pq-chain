// SPDX-License-Identifier: Apache-2.0
//! Transaction encoding, decoding, hashing and signing preimage (TASK-280).
//!
//! The transaction is a token transfer as `pqcd wallet send` builds it,
//! with an ML-DSA-65 signature field of the real length (3,309 bytes). The
//! codec never looks at the signature bytes, so they are a fixed pattern
//! rather than a real signature: the cost of a real one is in
//! `pqc-crypto`'s benches.
//!
//! Run with:
//!   cargo bench -p pqc-tx --bench tx_codec

use ciborium::value::Value;
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use pqc_crypto::AlgId;
use pqc_tx::{
    codec::{decode_tx, encode_tx},
    compute_tx_hash,
    preimage::build_preimage,
};
use pqc_types::{
    account::Address,
    transaction::{MsgType, Transaction},
    ForkDigest,
};

const ML_DSA_65_SIGNATURE_BYTES: usize = 3_309;

fn transfer() -> Transaction {
    let mut payload = Vec::new();
    ciborium::into_writer(
        &Value::Map(vec![
            (Value::Integer(1u64.into()), Value::Bytes(vec![0xE0; 32])),
            (Value::Integer(2u64.into()), Value::Integer(1_000u64.into())),
        ]),
        &mut payload,
    )
    .expect("payload");
    Transaction {
        tx_version: 1,
        chain_id: b"viper-testnet-7".to_vec(),
        msg_type: MsgType::TokenTransfer,
        sender: Address([0x5A; 32]),
        nonce: 7,
        fee: 50_000,
        fee_tip: 0,
        gas_limit: 5,
        payload,
        sig_alg_id: AlgId::MlDsa65,
        sig_key_version: 1,
        signature: vec![0x3C; ML_DSA_65_SIGNATURE_BYTES],
    }
}

fn bench_codec(c: &mut Criterion) {
    let tx = transfer();
    let bytes = encode_tx(&tx).expect("encode");
    assert_eq!(
        encode_tx(&decode_tx(&bytes).expect("decode")).expect("re-encode"),
        bytes
    );
    let fork = ForkDigest([0x49, 0xa4, 0x3d, 0xb8]);
    println!("tx_codec: an ML-DSA-65 transfer is {} bytes", bytes.len());

    c.bench_function("tx_codec/encode_transfer", |b| {
        b.iter(|| encode_tx(black_box(&tx)).expect("encode"));
    });
    c.bench_function("tx_codec/decode_transfer", |b| {
        b.iter(|| decode_tx(black_box(&bytes)).expect("decode"));
    });
    c.bench_function("tx_codec/tx_hash", |b| {
        b.iter(|| compute_tx_hash(black_box(&bytes)));
    });
    c.bench_function("tx_codec/signing_preimage", |b| {
        b.iter(|| build_preimage(black_box(&fork), black_box(&tx)).expect("preimage"));
    });
}

criterion_group!(benches, bench_codec);
criterion_main!(benches);
