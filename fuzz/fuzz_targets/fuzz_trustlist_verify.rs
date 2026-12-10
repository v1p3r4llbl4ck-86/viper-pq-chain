// SPDX-License-Identifier: BUSL-1.1
//! cargo-fuzz target: the whole path of a trusted list through
//! `viper-trustlist`: parse, verify the enveloped XML signature against the
//! allowed certificates, read the list (`TrustStore::open`,
//! `TrustStore::add_list`), and the list reader on its own
//! (`tsl::TrustList::from_document`), which the signature check would
//! otherwise shield from most mutated inputs.
//!
//! # Running
//!
//! ```bash
//! fuzz/seed-trustlist.sh
//! cargo +nightly fuzz run fuzz_trustlist_verify --fuzz-dir fuzz \
//!     -- -dict=fuzz/dict/xml.dict
//! ```
//!
//! # Invariants
//!
//! 1. No panic, whatever the input: every failure is a `TrustError`.
//! 2. A list accepted as the list of the lists is signed by one of the
//!    pinned certificates and says it is a list of the lists.

#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use roxmltree::{Document, ParsingOptions};
use viper_trustlist::tsl::TrustList;
use viper_trustlist::xmldsig::verify_enveloped;
use viper_trustlist::{hex, pem_certificates, TrustStore};

const LOTL: &[u8] = include_bytes!("../../crates/viper-trustlist/tests/fixtures/lotl.xml");
const PINS: &str = include_str!("../../crates/viper-trustlist/tests/fixtures/lotl-signer.pem");

struct Keys {
    pins: Vec<Vec<u8>>,
    /// The pins and the certificates the fixture list of the lists names for
    /// the member state lists.
    all: Vec<Vec<u8>>,
    store: TrustStore,
}

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        let pins = pem_certificates(PINS);
        let store = TrustStore::open(LOTL, &pins).expect("fixture list of the lists");
        let mut all = pins.clone();
        for pointer in &store.lotl().pointers {
            all.extend(pointer.certificates.iter().cloned());
        }
        Keys { pins, all, store }
    })
}

fuzz_target!(|data: &[u8]| {
    let keys = keys();

    // 1. The entry points.
    if let Ok(store) = TrustStore::open(data, &keys.pins) {
        // 2. What was accepted.
        assert!(store.lotl().is_list_of_lists());
        let signer = &store.lotl_record().signer_sha256;
        assert!(
            keys.pins.iter().any(|pin| &hex(&sha256(pin)) == signer),
            "accepted a list of the lists not signed by a pin"
        );
    }
    let _ = viper_trustlist::TrustStore::open(data, &keys.all);
    let mut store = keys.store.clone();
    for territory in ["XX", "YY"] {
        let _ = store.add_list(territory, data);
    }

    // The list reader and the signature check, each on its own.
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let options = ParsingOptions {
        allow_dtd: false,
        ..ParsingOptions::default()
    };
    let Ok(doc) = Document::parse_with_options(text, options) else {
        return;
    };
    if let Ok(list) = TrustList::from_document(&doc) {
        let _ = list.is_list_of_lists();
        let _ = list.announced_own_signers();
        let _ = list.territories();
        for service in &list.services {
            let _ = service.state_at(0);
            let _ = service.state_at(i64::MAX);
            let _ = service.state_at(i64::MIN);
        }
    }
    let _ = verify_enveloped(&doc, &keys.all);
});

fn sha256(data: &[u8]) -> Vec<u8> {
    viper_trustlist::sig::Digest::Sha256.hash(data)
}
