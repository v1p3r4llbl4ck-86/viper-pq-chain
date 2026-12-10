// SPDX-License-Identifier: BUSL-1.1
//! cargo-fuzz target: the exclusive XML canonicalisation of
//! `viper-trustlist` (`c14n::exclusive`), on arbitrary bytes.
//!
//! The canonical form is what the signature of a trusted list is computed
//! over, and the list is a file fetched from the network: every byte of it
//! is chosen by whoever serves it.
//!
//! # Running
//!
//! ```bash
//! fuzz/seed-trustlist.sh   # seeds fuzz/corpus/ from the crate's test fixtures
//! cargo +nightly fuzz run fuzz_trustlist_c14n --fuzz-dir fuzz \
//!     -- -dict=fuzz/dict/xml.dict
//! ```
//!
//! # Invariants
//!
//! 1. Canonicalising any element of any document `roxmltree` accepts, with
//!    or without a descendant left out, never panics.
//! 2. The canonical form of the document element is well-formed XML, and
//!    canonicalising it again gives the same bytes (canonical form is a
//!    fixed point).

#![no_main]
use libfuzzer_sys::fuzz_target;
use roxmltree::{Document, ParsingOptions};
use viper_trustlist::c14n::exclusive;

/// The options `viper-trustlist` parses a list with.
fn options<'a>() -> ParsingOptions<'a> {
    ParsingOptions {
        allow_dtd: false,
        ..ParsingOptions::default()
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(doc) = Document::parse_with_options(text, options()) else {
        return;
    };

    // 1. Every element (the first 32: the work is quadratic), and once with
    //    a descendant chosen by the input left out.
    let elements: Vec<_> = doc.descendants().filter(|n| n.is_element()).collect();
    for element in elements.iter().take(32) {
        let _ = exclusive(&doc, *element, None);
    }
    let root = doc.root_element();
    let pick = data.last().map_or(0, |b| usize::from(*b));
    if let Some(omit) = elements.get(pick % elements.len().max(1)) {
        let _ = exclusive(&doc, root, Some(*omit));
    }

    // 2. Fixed point.
    let Ok(canonical) = exclusive(&doc, root, None) else {
        return;
    };
    let canonical_text =
        std::str::from_utf8(&canonical).expect("canonical form is UTF-8 when the input is");
    let again = Document::parse_with_options(canonical_text, options())
        .unwrap_or_else(|e| panic!("canonical form is not well-formed XML: {e}\n{canonical_text}"));
    let twice = exclusive(&again, again.root_element(), None)
        .unwrap_or_else(|e| panic!("canonical form does not canonicalise: {e}"));
    assert_eq!(
        canonical, twice,
        "canonicalising the canonical form changed it"
    );
});
