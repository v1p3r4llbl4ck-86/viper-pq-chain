// SPDX-License-Identifier: BUSL-1.1
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use pqc_crypto::{sign, AlgId};

use super::*;

struct Key {
    seed: [u8; 32],
    public_key: Vec<u8>,
}

impl Key {
    fn new(b: u8) -> Self {
        let seed = [b; 32];
        Self {
            seed,
            public_key: sign::ml_dsa_public_key_from_seed(AlgId::MlDsa65, &seed).unwrap(),
        }
    }
}

impl Signer for Key {
    fn alg_id(&self) -> u16 {
        AlgId::MlDsa65.as_u16()
    }
    fn public_key(&self) -> &[u8] {
        &self.public_key
    }
    fn sign(&self, m: &[u8]) -> std::result::Result<Vec<u8>, String> {
        sign::ml_dsa_sign_with_seed_hedged(AlgId::MlDsa65, &self.seed, m).map_err(|e| e.to_string())
    }
}

fn statement(k: &Key, claims: bool, n: u8) -> Vec<u8> {
    let alg = cose::cose_alg(k.alg_id()).unwrap();
    let mut p = vec![
        (Value::Integer(1.into()), Value::Integer(alg.into())),
        (
            Value::Integer(4.into()),
            Value::Bytes(cose::cose_key_thumbprint(alg, &k.public_key).to_vec()),
        ),
    ];
    if claims {
        p.push((
            Value::Integer(15.into()),
            Value::Map(vec![
                (Value::Integer(1.into()), Value::Text("me".into())),
                (Value::Integer(2.into()), Value::Text(format!("thing-{n}"))),
            ]),
        ));
    }
    cose::sign1(k, &viper_export::cbor::map(p), vec![], &[n; 32]).unwrap()
}

fn policy(trusted: &[&Key]) -> Policy {
    Policy {
        trusted_issuers: trusted.iter().map(|k| k.public_key.clone()).collect(),
        options: VerifyOptions::default(),
    }
}

#[test]
fn a_trusted_issuer_is_registered_and_others_are_refused_by_name() {
    let (alice, bob) = (Key::new(3), Key::new(4));
    let st = statement(&alice, true, 1);
    let entry = admit(&st, &policy(&[&alice])).unwrap();
    assert_eq!(entry, receipt::statement_entry(&st).unwrap());
    assert_eq!(
        admit(&statement(&bob, true, 1), &policy(&[&alice]))
            .unwrap_err()
            .title,
        "Unknown issuer"
    );
    assert_eq!(
        admit(&statement(&alice, false, 1), &policy(&[&alice]))
            .unwrap_err()
            .title,
        "Missing claims"
    );
    assert_eq!(
        admit(b"not cose", &policy(&[&alice])).unwrap_err().title,
        "Not a signed statement"
    );
    // A statement signed by bob but naming alice's kid does not verify.
    let mut forged = statement(&alice, true, 1);
    let len = forged.len();
    forged[len - 1] ^= 1;
    assert_eq!(
        admit(&forged, &policy(&[&alice])).unwrap_err().title,
        "Statement does not verify"
    );
}

#[test]
fn a_receipt_names_the_newest_checkpoint_that_holds_its_entry() {
    let dir = std::env::temp_dir().join(format!("pqcd-scitt-mod-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut log = log::Log::open(&dir).unwrap();
    let (service, alice) = (Key::new(1), Key::new(3));
    let entries: Vec<Vec<u8>> = (0..5)
        .map(|n| admit(&statement(&alice, true, n), &policy(&[&alice])).unwrap())
        .collect();
    for e in &entries[..3] {
        log.append(e, e).unwrap();
    }
    log.add_checkpoint(
        log::Checkpoint {
            tree_size: 3,
            root: hex::encode(log.root_at(3).unwrap()),
            attestation_id: "ab".repeat(32),
            attested_at: 1,
        },
        b"{}",
    )
    .unwrap();
    for e in &entries[3..] {
        log.append(e, e).unwrap();
    }
    let held = receipt::verify(
        &receipt_for(&log, 1, &service, "https://ts", 9).unwrap(),
        &entries[1],
        &service.public_key,
    )
    .unwrap();
    assert_eq!((held.tree_size, held.checkpoint), (3, Some([0xab; 32])));
    let fresh = receipt::verify(
        &receipt_for(&log, 4, &service, "https://ts", 9).unwrap(),
        &entries[4],
        &service.public_key,
    )
    .unwrap();
    assert_eq!((fresh.tree_size, fresh.checkpoint), (5, None));
    assert_ne!(
        checkpoint_fingerprint("https://ts", 3, &held.root),
        checkpoint_fingerprint("https://ts", 5, &held.root)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
