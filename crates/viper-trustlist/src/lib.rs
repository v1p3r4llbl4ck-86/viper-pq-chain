// SPDX-License-Identifier: Apache-2.0
//! EU trusted lists, read and checked without a network.
//!
//! The European Commission publishes a signed *list of the lists* (LOTL);
//! it names, for every member state, where its trusted list is and which
//! certificates its signature is expected from. A member state's list names
//! the trust services of that country, their certificates, and their status
//! over time (ETSI TS 119 612).
//!
//! This crate answers one question about a classical signature that was
//! already verified against the certificate beside it: *who is that
//! certificate, according to the lists?* It
//!
//! - verifies the XML signature of a list ([`xmldsig`], over the exclusive
//!   canonical form computed by [`c14n`]);
//! - reads the list ([`tsl`]);
//! - builds the path from a signer certificate to a listed service and reads
//!   the status of the service at a given time ([`chain`]);
//! - judges an OCSP response or a CRL the caller obtained ([`revocation`]).
//!
//! [`TrustStore`] ties the first three together. Nothing here opens a
//! socket: the caller fetches the bytes, or reads them from a package.
//!
//! What this is not: a validator in the sense of ETSI EN 319 102-1. The
//! limits are listed in the module documentation of [`chain`], [`xmldsig`]
//! and [`revocation`], and in `specs/renewal.md` ("EU trusted lists").

pub mod c14n;
pub mod chain;
pub mod der;
pub mod revocation;
pub mod sig;
mod store;
pub mod time;
pub mod tsl;
pub mod x509;
pub mod xmldsig;

pub use store::{
    eu_lotl_pins, pem_certificates, ListRecord, TrustError, TrustStore, EU_LOTL_PINS_DATE,
    EU_LOTL_URL,
};

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
