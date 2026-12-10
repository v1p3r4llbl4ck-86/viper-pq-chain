// SPDX-License-Identifier: BUSL-1.1
//! cargo-fuzz target: the OCSP response and CRL checks of `viper-trustlist`
//! (`revocation::check_ocsp_response`, `revocation::check_crl`).
//!
//! An OCSP answer and a CRL come from a responder or a distribution point
//! over plain HTTP: their bytes are anyone's.
//!
//! # Running
//!
//! ```bash
//! fuzz/seed-trustlist.sh
//! cargo +nightly fuzz run fuzz_trustlist_ocsp --fuzz-dir fuzz
//! ```
//!
//! # Input layout
//!
//! `[selector: u8][response...]`: bit 0 picks the certificate pair of the
//! test fixtures (direct signer under the qualified CA, or qualified signer
//! under the sub-CA), bit 1 picks a CRL instead of an OCSP response.
//!
//! # Invariant
//!
//! Neither check panics, whatever the bytes. (A mutated response can still
//! be accepted when only unsigned parts changed; that is not a finding.)

#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use viper_trustlist::revocation::{check_crl, check_ocsp_response};
use viper_trustlist::x509::Certificate;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../crates/viper-trustlist/tests/fixtures/",
            $name
        ))
        .as_slice()
    };
}

fn pairs() -> &'static [(Certificate, Certificate); 2] {
    static PAIRS: OnceLock<[(Certificate, Certificate); 2]> = OnceLock::new();
    PAIRS.get_or_init(|| {
        let parse = |der: &[u8]| Certificate::parse(der).expect("fixture certificate");
        [
            (
                parse(fixture!("signer-direct.der")),
                parse(fixture!("qca.der")),
            ),
            (
                parse(fixture!("signer-qualified.der")),
                parse(fixture!("qca-sub.der")),
            ),
        ]
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((selector, response)) = data.split_first() else {
        return;
    };
    let (cert, issuer) = &pairs()[usize::from(selector & 1)];
    if selector & 2 == 0 {
        let _ = check_ocsp_response(response, cert, issuer);
    } else {
        let _ = check_crl(response, cert, issuer);
    }
});
