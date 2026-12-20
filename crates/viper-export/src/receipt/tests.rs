// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use ciborium::value::Value;
use pqc_crypto::{sign, AlgId};

use super::*;

struct SeedSigner {
    seed: [u8; 32],
    public_key: Vec<u8>,
}

impl SeedSigner {
    fn new(byte: u8) -> Self {
        let seed = [byte; 32];
        Self {
            seed,
            public_key: sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).unwrap(),
        }
    }
}

impl Signer for SeedSigner {
    fn alg_id(&self) -> u16 {
        AlgId::MlDsa65.as_u16()
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        sign::ml_dsa_sign_with_seed_hedged(AlgId::MlDsa65, &self.seed, message)
            .map_err(|e| e.to_string())
    }
}

/// A small signed statement of `issuer`, with something in its unprotected
/// header.
fn statement(issuer: &SeedSigner, n: u8) -> Vec<u8> {
    let alg = cose::cose_alg(issuer.alg_id()).unwrap();
    let protected = cbor::map(vec![
        (cbor::int(cose::HDR_ALG), cbor::int(alg)),
        (
            cbor::int(cose::HDR_KID),
            cbor::bytes(&cose::cose_key_thumbprint(alg, issuer.public_key())),
        ),
        (
            cbor::int(cose::HDR_CWT_CLAIMS),
            cbor::map(vec![
                (cbor::int(cose::CWT_ISS), cbor::text("issuer")),
                (cbor::int(cose::CWT_SUB), cbor::text(&format!("doc-{n}"))),
            ]),
        ),
    ]);
    cose::sign1(
        issuer,
        &protected,
        vec![(cbor::int(-70002), cbor::bytes(b"removable"))],
        &[n; 32],
    )
    .unwrap()
}

/// A tree of `n` statements and the receipt of statement `m`.
fn receipt_of(service: &SeedSigner, n: u8, m: u8) -> (Vec<u8>, Vec<u8>) {
    let issuer = SeedSigner::new(9);
    let statements: Vec<Vec<u8>> = (0..n).map(|i| statement(&issuer, i)).collect();
    let leaves: Vec<Hash> = statements
        .iter()
        .map(|s| statement_leaf(s).unwrap())
        .collect();
    let root = merkle::root(&leaves);
    let inclusion = Inclusion {
        tree_size: u64::from(n),
        leaf_index: u64::from(m),
        path: merkle::inclusion_proof(&leaves, u64::from(m)).unwrap(),
    };
    let receipt = issue(
        service,
        "https://ts.example",
        &hex::encode(leaves[m as usize]),
        1_800_000_000,
        &root,
        &inclusion,
        None,
    )
    .unwrap();
    (statements[m as usize].clone(), receipt)
}

#[test]
fn a_receipt_verifies_for_its_statement_under_the_service_key() {
    let service = SeedSigner::new(1);
    for (n, m) in [(1, 0), (2, 1), (7, 3), (7, 6), (13, 12)] {
        let (statement, receipt) = receipt_of(&service, n, m);
        let entry = statement_entry(&statement).unwrap();
        let v = verify(&receipt, &entry, service.public_key()).unwrap();
        assert_eq!((v.tree_size, v.leaf_index), (u64::from(n), u64::from(m)));
        assert_eq!(v.issuer, "https://ts.example");
        assert_eq!(v.issued_at, 1_800_000_000);
    }
}

#[test]
fn the_entry_ignores_the_unprotected_header_and_a_transparent_statement_keeps_its_leaf() {
    let service = SeedSigner::new(1);
    let (statement, receipt) = receipt_of(&service, 5, 2);
    let ts = attach(&statement, &receipt).unwrap();
    assert_eq!(
        statement_leaf(&ts).unwrap(),
        statement_leaf(&statement).unwrap()
    );
    assert_eq!(receipts_of(&ts).unwrap(), vec![receipt.clone()]);
    // The issuer's signature still verifies on the transparent statement,
    // and what else was in the unprotected header stays.
    let parsed = cose::parse_sign1(&ts).unwrap();
    parsed.verify(SeedSigner::new(9).public_key()).unwrap();
    assert!(cbor::get(&parsed.unprotected, -70002).is_some());
    let twice = attach(&ts, &receipt).unwrap();
    assert_eq!(receipts_of(&twice).unwrap().len(), 2);
    verify(
        &receipts_of(&ts).unwrap()[0],
        &statement_entry(&ts).unwrap(),
        service.public_key(),
    )
    .unwrap();
}

#[test]
fn a_receipt_for_another_entry_another_key_or_tampered_with_is_refused() {
    let service = SeedSigner::new(1);
    let (statement, receipt) = receipt_of(&service, 7, 4);
    let entry = statement_entry(&statement).unwrap();
    let (other, _) = receipt_of(&service, 7, 5);
    let err = |r: &[u8], e: &[u8], k: &[u8]| verify(r, e, k).unwrap_err().check;
    assert_eq!(
        err(
            &receipt,
            &statement_entry(&other).unwrap(),
            service.public_key()
        ),
        "cose.signature"
    );
    assert_eq!(
        err(&receipt, &entry, SeedSigner::new(2).public_key()),
        "cose.key"
    );

    // Rewrite the unprotected proof: another leaf index, or another tree
    // size, with the signed position unchanged.
    let r = cose::parse_sign1_detached(&receipt).unwrap();
    let Value::Map(vdp) = cbor::get(&r.unprotected, HDR_VDP).unwrap().clone() else {
        panic!()
    };
    let Value::Array(p) = cbor::get(&vdp, VDP_INCLUSION).unwrap().clone() else {
        panic!()
    };
    let Value::Bytes(proof) = &p[0] else { panic!() };
    let Value::Array(parts) = cbor::decode(proof, "p").unwrap() else {
        panic!()
    };
    for (size, index) in [(8u64, 4u64), (7, 5)] {
        let forged = cbor::encode(&Value::Array(vec![
            Value::Integer(size.into()),
            Value::Integer(index.into()),
            parts[2].clone(),
        ]));
        let unprotected = vec![(
            cbor::int(HDR_VDP),
            cbor::map(vec![(
                cbor::int(VDP_INCLUSION),
                Value::Array(vec![cbor::bytes(&forged)]),
            )]),
        )];
        let bytes = cbor::encode(&Value::Tag(
            cose::TAG_SIGN1,
            Box::new(Value::Array(vec![
                cbor::bytes(&r.protected_bytes),
                cbor::map(unprotected),
                Value::Null,
                cbor::bytes(&r.signature),
            ])),
        ));
        assert_eq!(err(&bytes, &entry, service.public_key()), "receipt.proof");
    }
    // A receipt with the payload inside is not one.
    assert_eq!(
        err(&statement, &entry, service.public_key()),
        "cose.payload"
    );
}

/// Writes a statement, its receipt, the entry and both public keys to
/// `$VIPER_SCITT_INTEROP_OUT` for `tools/scitt-interop/run.sh`. Skipped
/// without the variable.
#[test]
fn write_interop_files_when_asked() {
    let Ok(dir) = std::env::var("VIPER_SCITT_INTEROP_OUT") else {
        return;
    };
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let service = SeedSigner::new(1);
    let (statement, receipt) = receipt_of(&service, 7, 4);
    let entry = statement_entry(&statement).unwrap();
    std::fs::write(dir.join("statement.cose"), &statement).unwrap();
    std::fs::write(
        dir.join("transparent.cose"),
        attach(&statement, &receipt).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("receipt.cose"), &receipt).unwrap();
    std::fs::write(dir.join("entry.hex"), hex::encode(&entry)).unwrap();
    std::fs::write(
        dir.join("service.pub.hex"),
        hex::encode(service.public_key()),
    )
    .unwrap();
    std::fs::write(
        dir.join("issuer.pub.hex"),
        hex::encode(SeedSigner::new(9).public_key()),
    )
    .unwrap();
}
