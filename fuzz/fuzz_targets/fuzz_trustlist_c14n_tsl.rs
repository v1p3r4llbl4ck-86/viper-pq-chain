// SPDX-License-Identifier: BUSL-1.1
//! cargo-fuzz target: the exclusive XML canonicalisation of
//! `viper-trustlist`, on real trusted-list XML with a piece replaced by the
//! fuzzer's bytes.
//!
//! Arbitrary bytes (`fuzz_trustlist_c14n`) rarely make a document as deep
//! and as namespace-heavy as a trusted list. Here the document is always one
//! of the lists of the crate's test fixtures, with `data` spliced in: the
//! structure stays, the content around the splice point is the fuzzer's.
//!
//! # Running
//!
//! ```bash
//! cargo +nightly fuzz run fuzz_trustlist_c14n_tsl --fuzz-dir fuzz \
//!     -- -dict=fuzz/dict/xml.dict
//! ```
//!
//! # Input layout
//!
//! `[list: u8][offset: u16 LE][cut: u8][bytes...]`: in fixture `list % 5`,
//! the `cut` bytes at `offset % len` are replaced with `bytes`.
//!
//! # Invariants
//!
//! The same as `fuzz_trustlist_c14n`: no panic on any element, with or
//! without the enveloped signature left out; the canonical form of the
//! document element is well-formed and a fixed point.

#![no_main]
use libfuzzer_sys::fuzz_target;
use roxmltree::{Document, ParsingOptions};
use viper_trustlist::c14n::exclusive;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(
            "../../crates/viper-trustlist/tests/fixtures/",
            $name
        ))
    };
}

const LISTS: [&str; 5] = [
    fixture!("lotl.xml"),
    fixture!("lotl-next.xml"),
    fixture!("tsl-xx.xml"),
    fixture!("tsl-xx-stranger.xml"),
    fixture!("tsl-yy-says-xx.xml"),
];

/// The options `viper-trustlist` parses a list with.
fn options<'a>() -> ParsingOptions<'a> {
    ParsingOptions {
        allow_dtd: false,
        ..ParsingOptions::default()
    }
}

fuzz_target!(|data: &[u8]| {
    let [list, lo, hi, cut, bytes @ ..] = data else {
        return;
    };
    let base = LISTS[usize::from(*list) % LISTS.len()].as_bytes();
    let offset = usize::from(u16::from_le_bytes([*lo, *hi])) % base.len();
    let end = (offset + usize::from(*cut)).min(base.len());
    let mut xml = Vec::with_capacity(base.len() + bytes.len());
    xml.extend_from_slice(&base[..offset]);
    xml.extend_from_slice(bytes);
    xml.extend_from_slice(&base[end..]);

    let Ok(text) = std::str::from_utf8(&xml) else {
        return;
    };
    let Ok(doc) = Document::parse_with_options(text, options()) else {
        return;
    };
    let root = doc.root_element();
    for element in doc.descendants().filter(|n| n.is_element()).take(64) {
        let _ = exclusive(&doc, element, None);
    }
    // The enveloped-signature transform, as `xmldsig` applies it.
    if let Some(signature) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Signature")
    {
        let _ = exclusive(&doc, root, Some(signature));
    }

    let Ok(canonical) = exclusive(&doc, root, None) else {
        return;
    };
    let canonical_text =
        std::str::from_utf8(&canonical).expect("canonical form is UTF-8 when the input is");
    let again = Document::parse_with_options(canonical_text, options())
        .unwrap_or_else(|e| panic!("canonical form is not well-formed XML: {e}"));
    let twice = exclusive(&again, again.root_element(), None)
        .unwrap_or_else(|e| panic!("canonical form does not canonicalise: {e}"));
    assert_eq!(
        canonical, twice,
        "canonicalising the canonical form changed it"
    );
});
