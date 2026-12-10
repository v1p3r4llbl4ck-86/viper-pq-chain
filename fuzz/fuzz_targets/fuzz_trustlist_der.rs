// SPDX-License-Identifier: BUSL-1.1
//! cargo-fuzz target: the DER reader of `viper-trustlist` (`der.rs`) and the
//! certificate parser built on it (`x509::Certificate::parse`).
//!
//! The reader walks OCSP responses, CRLs and certificate extensions fetched
//! from the network or carried in a trusted list.
//!
//! # Running
//!
//! ```bash
//! cargo +nightly fuzz run fuzz_trustlist_der --fuzz-dir fuzz
//! ```
//!
//! # Invariants
//!
//! 1. Walking any bytes as nested TLVs, and every helper on the contents
//!    (`oid_to_string`, `integer_magnitude`, `bit_string_bytes`,
//!    `parse_generalized_time`), never panics.
//! 2. Every element read is a prefix of what was left: `raw` ends with
//!    `content`, and the reader moves past exactly `raw`.
//! 3. Round trip: `encode(tag, content)` reads back as the same tag and
//!    content, whole; and when the input used the shortest length form
//!    (DER), `encode` gives back the input bytes exactly.
//! 4. `Certificate::parse` never panics.
//! 5. Times: `parse_xs_datetime` never panics on the input as text, and a
//!    time it reads, within years 0000 to 9999 in UTC, formats
//!    (`format_unix`) to a text that reads back the same.

#![no_main]
use libfuzzer_sys::fuzz_target;
use viper_trustlist::der::{encode, integer_magnitude, oid_to_string, Reader};
use viper_trustlist::time::{format_unix, parse_generalized_time, parse_xs_datetime};
use viper_trustlist::x509::Certificate;

const CONSTRUCTED: u8 = 0x20;
/// 0000-01-01T00:00:00Z to 9999-12-31T23:59:59Z: a zone can carry a time
/// read from those years just outside them, where no four-digit year is.
const UTC_YEARS: std::ops::RangeInclusive<i64> = -62_167_219_200..=253_402_300_799;

fn walk(data: &[u8], depth: u32) {
    let mut reader = Reader::new(data);
    let mut left = data;
    while !reader.is_empty() {
        let Ok(tlv) = reader.any() else {
            return;
        };
        // 2. Prefix of what was left, content at the end of raw.
        assert!(left.starts_with(tlv.raw), "raw is not where the reader was");
        assert!(
            tlv.raw.ends_with(tlv.content),
            "content is not the tail of raw"
        );
        assert_eq!(tlv.raw.first(), Some(&tlv.tag));
        left = &left[tlv.raw.len()..];

        // 3. Round trip.
        let encoded = encode(tlv.tag, tlv.content);
        let mut again = Reader::new(&encoded);
        let back = again.any().expect("encode output reads back");
        assert!(again.is_empty(), "encode output has trailing bytes");
        assert_eq!(back.tag, tlv.tag);
        assert_eq!(back.content, tlv.content);
        if encoded.len() == tlv.raw.len() {
            assert_eq!(
                encoded.as_slice(),
                tlv.raw,
                "shortest form differs from encode"
            );
        } else {
            assert!(
                encoded.len() < tlv.raw.len(),
                "encode is longer than the input"
            );
        }

        // 1. Helpers on the content.
        let _ = oid_to_string(tlv.content);
        let magnitude = integer_magnitude(tlv.content);
        assert!(tlv.content.ends_with(magnitude));
        let _ = tlv.bit_string_bytes();
        let _ = parse_generalized_time(tlv.content);

        if tlv.tag & CONSTRUCTED != 0 && depth < 16 {
            walk(tlv.content, depth + 1);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    walk(data, 0);
    // Also read the content of the outermost element as if it were
    // primitive-but-nested, as the crate does for OCTET STRING wrappers.
    if let Ok(tlv) = Reader::new(data).any() {
        if tlv.tag & CONSTRUCTED == 0 {
            walk(tlv.content, 1);
        }
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(unix) = parse_xs_datetime(text).filter(|t| UTC_YEARS.contains(t)) {
            let formatted = format_unix(unix);
            assert_eq!(parse_xs_datetime(&formatted), Some(unix), "{formatted}");
        }
    }
    if let Some(unix) = parse_generalized_time(data) {
        assert_eq!(parse_xs_datetime(&format_unix(unix)), Some(unix));
    }
    if let Ok(cert) = Certificate::parse(data) {
        let _ = cert.sha256();
        let _ = cert.serial_hex();
        let _ = cert.is_self_issued();
        let _ = cert.claims_qualified();
        let _ = cert.is_ocsp_signer();
        let _ = cert.ocsp_urls();
        let _ = cert.crl_urls();
        let _ = cert.valid_at(0);
        let _ = cert.verify_signed_with(&cert.spki);
    }
});
