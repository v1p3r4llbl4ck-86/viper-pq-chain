// SPDX-License-Identifier: BUSL-1.1
//! QR on printed documents (`specs/print-qr.md`, ADR-084).
//!
//! A chain proves bytes, not paper. For a document that was born digital the
//! printed sheet can still point at the attestation of its digital original:
//!
//! - [`reference`]: the URL a QR carries (`<base>/v/<attestation id>?d=<document
//!   digest>`), its encoding and its strict parser;
//! - [`qr`]: the QR symbol of that URL, as a matrix, an SVG, a PNG, or the
//!   path operators of a PDF;
//! - [`pdf`]: the stamp put on the pages of a PDF by an incremental update,
//!   which leaves the original bytes as a prefix of the output;
//! - [`page`]: the verification page a node serves at `GET /v/{id}`.
//!
//! What this gives is a pointer, not a proof: the proof stays the evidence
//! file (`viper-evidence-v1`). And it ties a *text* to an anchored digital
//! original: it does not show that a given sheet is not a photocopy, and it
//! says nothing about paper that was never digital.

pub mod page;
pub mod pdf;
pub mod qr;
pub mod reference;

pub use reference::{PrintReference, ReferenceError};
