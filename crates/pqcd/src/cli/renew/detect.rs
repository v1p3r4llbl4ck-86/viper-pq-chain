// SPDX-License-Identifier: BUSL-1.1
//! What classical protection a file carries, read from its bytes without
//! trusting them (specs/renewal.md section 4).
//!
//! Recognised: a CMS `SignedData` (`.p7m`, `.p7s`, CAdES; DER, BER, PEM or
//! bare base64), the signatures and document time-stamps of a PDF (found
//! through `/ByteRange` and `/Contents`, with no PDF parser), an RFC 3161
//! time-stamp response or token, an OpenTimestamps proof, an XML signature
//! (XMLDSig, XAdES; found by scanning the text, with no XML parser).
//!
//! For each signature the description says who signed (the certificate the
//! file carries), with what algorithm, whether a quantum computer breaks
//! that algorithm, and the outcome of checking the signature against the
//! carried certificate: `verified`, `failed`, or `not-checked` with the
//! reason. Nothing here judges the certificate: no trust list, no
//! revocation, no validity period. A renewal preserves what is there; it
//! does not vouch for it.
//!
//! Detection never fails: a file that looks like one of the formats and
//! does not parse is described with a note, and any other file is a plain
//! document.

use std::borrow::Cow;
use std::path::PathBuf;

use base64::Engine as _;
use pqc_tsa::cms::{self, CertificateInfo, SignatureCheck, SignedDataInfo, SignerDetails};
use sha2::Digest as _;
use viper_evidence::ots;
use viper_evidence::report::unix_seconds_utc;

use super::manifest::{
    CertificateEntry, OtsEntry, Protection, SignatureEntry, TimestampEntry, CHECK_FAILED,
    CHECK_NOT_CHECKED, CHECK_VERIFIED, ROLE_DETACHED_SIGNATURE, ROLE_DOCUMENT, ROLE_OTS_PROOF,
    ROLE_TIMESTAMP,
};

/// A file larger than this is fingerprinted and renewed like any other, but
/// its content is not looked into.
pub(crate) const INSPECT_LIMIT: u64 = 256 * 1024 * 1024;
/// How deep signed content inside signed content is followed.
const MAX_NESTING: u8 = 3;
/// How far around a `/ByteRange` its `/SubFilter` is looked for.
const PDF_DICTIONARY_WINDOW: usize = 2048;

const NOT_FOUND: &str = "not found among the files scanned";

/// One file of the set being scanned or verified.
#[derive(Debug, Clone)]
pub(crate) struct FileRef {
    /// Path as the manifest writes it.
    pub(crate) path: String,
    pub(crate) abs: PathBuf,
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
}

/// The files a detached signature, a token or a proof may be about.
#[derive(Debug, Default)]
pub(crate) struct FileSet {
    pub(crate) files: Vec<FileRef>,
}

impl FileSet {
    fn by_sha256(&self, digest: &[u8]) -> Option<&FileRef> {
        self.files.iter().find(|f| f.sha256.as_slice() == digest)
    }

    fn by_path(&self, path: &str) -> Option<&FileRef> {
        self.files.iter().find(|f| f.path == path)
    }

    fn read(file: &FileRef) -> Option<Vec<u8>> {
        if file.size > INSPECT_LIMIT {
            return None;
        }
        std::fs::read(&file.abs).ok()
    }
}

/// What was found in one file.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Detection {
    pub(crate) role: &'static str,
    pub(crate) protections: Vec<Protection>,
    /// Paths of the files this one protects from outside.
    pub(crate) protects: Vec<String>,
    /// Every certificate carried by the CMS structures of the file (DER):
    /// what a path from a signer to a trust service is built from.
    pub(crate) certificates: Vec<Vec<u8>>,
}

fn remember_certificates(info: &SignedDataInfo, out: &mut Detection) {
    for cert in &info.certificates {
        if !out.certificates.contains(&cert.der) {
            out.certificates.push(cert.der.clone());
        }
    }
}

fn digest_named(name: &str, data: &[u8]) -> Option<Vec<u8>> {
    match name {
        "SHA-256" => Some(sha2::Sha256::digest(data).to_vec()),
        "SHA-384" => Some(sha2::Sha384::digest(data).to_vec()),
        "SHA-512" => Some(sha2::Sha512::digest(data).to_vec()),
        _ => None,
    }
}

fn certificate_entry(cert: &CertificateInfo) -> CertificateEntry {
    CertificateEntry {
        subject: cert.subject.clone(),
        issuer: cert.issuer.clone(),
        serial: cert.serial.clone(),
        not_before: unix_seconds_utc(cert.not_before_unix),
        not_after: unix_seconds_utc(cert.not_after_unix),
        public_key_algorithm: cert.public_key_algorithm.clone(),
        signature_algorithm: cert.signature_algorithm.clone(),
        sha256: hex::encode(cert.sha256),
    }
}

fn signature_entry(signer: &SignerDetails) -> SignatureEntry {
    let (check, check_detail) = match &signer.check {
        SignatureCheck::Verified => (CHECK_VERIFIED, None),
        SignatureCheck::Failed(why) => (CHECK_FAILED, Some(why.clone())),
        SignatureCheck::NotChecked(why) => (CHECK_NOT_CHECKED, Some(why.clone())),
    };
    SignatureEntry {
        algorithm: signer.signature_algorithm.clone(),
        family: signer.family.name().to_string(),
        quantum_vulnerable: signer.family.quantum_vulnerable(),
        digest_algorithm: signer.digest_algorithm.clone(),
        claimed_signing_time: signer.signing_time_unix.map(unix_seconds_utc),
        signer: signer.certificate.as_ref().map(certificate_entry),
        check: check.to_string(),
        check_detail,
        signature_timestamps: signer
            .signature_timestamps
            .iter()
            .filter_map(|stamp| {
                timestamp_entry(
                    &stamp.token,
                    match stamp.covers_signature {
                        Some(true) => "the signature value beside it",
                        Some(false) => {
                            "something else: the imprint is not the digest of the signature value"
                        }
                        None => "not determined",
                    },
                )
            })
            .collect(),
        trust: None,
    }
}

/// The time-stamp a token states, with the signature of its authority.
fn timestamp_entry(token: &SignedDataInfo, covers: &str) -> Option<TimestampEntry> {
    let stamp = token.timestamp.as_ref()?;
    Some(TimestampEntry {
        gen_time: unix_seconds_utc(stamp.gen_time_unix),
        imprint_algorithm: stamp.imprint_algorithm.clone(),
        imprint: hex::encode(&stamp.imprint),
        serial: stamp.serial.clone(),
        policy: stamp.policy.clone(),
        covers: covers.to_string(),
        signature: token
            .signers
            .first()
            .map(|signer| Box::new(signature_entry(signer))),
    })
}

/// A path without its last extension: `a.pdf.p7s` gives `a.pdf`.
fn without_extension(path: &str) -> Option<&str> {
    let (stem, extension) = path.rsplit_once('.')?;
    (!stem.is_empty() && !stem.ends_with('/') && !extension.contains('/')).then_some(stem)
}

/// The DER (or BER) bytes of a file that may be armoured: PEM, or base64
/// alone when the file name says it is a signature.
pub(crate) fn unarmoured<'a>(path: &str, bytes: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    if bytes.first() == Some(&0x30) {
        return Some(Cow::Borrowed(bytes));
    }
    if bytes.len() > 64 * 1024 * 1024 {
        return None;
    }
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    let body: String = if let Some(start) = text.find("-----BEGIN ") {
        let after = text.get(start..)?;
        let (header, rest) = after.split_once('\n')?;
        if !(header.contains("PKCS7") || header.contains("CMS")) {
            return None;
        }
        rest.split("-----END").next()?.to_string()
    } else {
        let lower = path.to_ascii_lowercase();
        if ![".p7m", ".p7s", ".p7c", ".tsr", ".tst"]
            .iter()
            .any(|extension| lower.ends_with(extension))
        {
            return None;
        }
        text.to_string()
    };
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(compact)
        .ok()?;
    (decoded.first() == Some(&0x30)).then_some(Cow::Owned(decoded))
}

// ── CMS and RFC 3161 ────────────────────────────────────────────────────────

/// The file a detached signature is about: the one whose SHA-256 the signer
/// states, or the one named like the signature without its extension.
fn detached_target<'a>(path: &str, info: &SignedDataInfo, set: &'a FileSet) -> Option<&'a FileRef> {
    let by_digest = info.signers.iter().find_map(|signer| {
        signer
            .message_digest
            .as_deref()
            .filter(|_| signer.digest_algorithm == "SHA-256")
            .and_then(|digest| set.by_sha256(digest))
    });
    by_digest
        .or_else(|| without_extension(path).and_then(|stem| set.by_path(stem)))
        .filter(|target| target.path != path)
}

/// The file a time-stamp token is about, by its imprint.
fn imprint_target<'a>(
    path: &str,
    algorithm: &str,
    imprint: &[u8],
    set: &'a FileSet,
) -> Option<&'a FileRef> {
    if algorithm == "SHA-256" {
        if let Some(found) = set.by_sha256(imprint).filter(|f| f.path != path) {
            return Some(found);
        }
    }
    let candidate = without_extension(path).and_then(|stem| set.by_path(stem))?;
    let content = FileSet::read(candidate)?;
    (digest_named(algorithm, &content)?.as_slice() == imprint).then_some(candidate)
}

/// A `SignedData` over a `TSTInfo`, as a protection.
fn token_protection(
    token_bytes: &[u8],
    info: &SignedDataInfo,
    container: &str,
    covers: &str,
) -> Protection {
    let mut notes = Vec::new();
    if let Some(stamp) = &info.timestamp {
        let alg = match stamp.imprint_algorithm.as_str() {
            "SHA-256" => Some(pqc_tsa::ImprintAlg::Sha256),
            "SHA-384" => Some(pqc_tsa::ImprintAlg::Sha384),
            "SHA-512" => Some(pqc_tsa::ImprintAlg::Sha512),
            _ => None,
        };
        // The stricter reading of RFC 3161: a time-stamping certificate
        // valid at the time stated, and a token that commits to it.
        match alg.map(|alg| pqc_tsa::token::verify_timestamp(token_bytes, alg, &stamp.imprint, &[]))
        {
            Some(Ok(_)) => {}
            Some(Err(e)) => notes.push(format!(
                "the token does not pass the RFC 3161 profile check of this program: {e}"
            )),
            None => notes.push(format!(
                "imprint algorithm {}: the RFC 3161 profile check was not run",
                stamp.imprint_algorithm
            )),
        }
    } else {
        notes.push("the TSTInfo inside does not parse".to_string());
    }
    Protection {
        kind: "rfc3161".to_string(),
        container: container.to_string(),
        covers: covers.to_string(),
        timestamp: timestamp_entry(info, covers),
        notes,
        ..Protection::default()
    }
}

fn detect_cms(
    path: &str,
    der: &[u8],
    armoured: bool,
    set: &FileSet,
    depth: u8,
    out: &mut Detection,
) -> bool {
    // A time-stamp response wraps its token: take the token out first.
    let (token, response) = match pqc_tsa::token::token_from_response(der) {
        Ok(token) => (token, token.len() != der.len()),
        Err(pqc_tsa::token::TokenError::NotGranted { status, text }) => {
            out.role = ROLE_TIMESTAMP;
            out.protections.push(Protection {
                kind: "rfc3161".to_string(),
                container: "time-stamp response".to_string(),
                covers: "nothing".to_string(),
                notes: vec![format!(
                    "the authority did not grant a time-stamp (status {status}{}{text}): the \
                     file holds no token",
                    if text.is_empty() { "" } else { ": " }
                )],
                ..Protection::default()
            });
            return true;
        }
        Err(_) => (der, false),
    };
    let Ok(alone) = cms::inspect(token, None) else {
        return false;
    };
    remember_certificates(&alone, out);
    let encoding = match (alone.indefinite_length, armoured) {
        (true, _) => "BER",
        (false, true) => "DER in base64",
        (false, false) => "DER",
    };

    if alone.content_type == "TSTInfo" {
        let target = alone
            .timestamp
            .as_ref()
            .and_then(|t| imprint_target(path, &t.imprint_algorithm, &t.imprint, set));
        let covers = target.map_or(NOT_FOUND, |t| t.path.as_str());
        out.protections.push(token_protection(
            token,
            &alone,
            &format!(
                "RFC 3161 time-stamp {} ({encoding})",
                if response { "response" } else { "token" }
            ),
            covers,
        ));
        if depth == 0 {
            out.role = ROLE_TIMESTAMP;
            out.protects.extend(target.map(|t| t.path.clone()));
        }
        return true;
    }

    let (info, covers) = if alone.detached {
        let target = detached_target(path, &alone, set);
        let content = target.and_then(FileSet::read);
        let info = match &content {
            Some(content) => cms::inspect(token, Some(content)).unwrap_or(alone),
            None => alone,
        };
        if depth == 0 {
            out.role = ROLE_DETACHED_SIGNATURE;
            out.protects.extend(target.map(|t| t.path.clone()));
        }
        (
            info,
            target.map_or(NOT_FOUND, |t| t.path.as_str()).to_string(),
        )
    } else {
        (alone, "the content inside the file".to_string())
    };
    out.protections.push(Protection {
        kind: "cms".to_string(),
        container: format!(
            "CMS SignedData, {} ({encoding})",
            if info.detached {
                "detached signature"
            } else {
                "content inside"
            }
        ),
        covers,
        signatures: info.signers.iter().map(signature_entry).collect(),
        ..Protection::default()
    });

    // The signed content may be a signed file itself (a PDF with its own
    // signatures, a second envelope).
    if !info.detached && depth < MAX_NESTING {
        if let Ok(Some(inner)) = cms::attached_content(token) {
            let mut nested = Detection::default();
            detect_into(path, &inner, set, depth + 1, &mut nested);
            for mut protection in nested.protections {
                protection.container =
                    format!("inside the signed content: {}", protection.container);
                out.protections.push(protection);
            }
        }
    }
    true
}

// ── PDF ─────────────────────────────────────────────────────────────────────

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|at| at + from)
}

fn is_pdf_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x0c | 0)
}

/// The four numbers of a `/ByteRange [a b c d]` whose name starts at `at`.
/// The first DER element of `bytes` (tag, definite length, content), or
/// all of `bytes` when it does not start with one (BER of indefinite length,
/// a length past the end).
pub(crate) fn der_element(bytes: &[u8]) -> &[u8] {
    let element = || -> Option<&[u8]> {
        let first = *bytes.get(1)?;
        let (header, length) = if first < 0x80 {
            (2, usize::from(first))
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let mut length = 0usize;
            for b in bytes.get(2..2 + count)? {
                length = (length << 8) | usize::from(*b);
            }
            (2 + count, length)
        };
        bytes.get(..header.checked_add(length)?)
    };
    element().unwrap_or(bytes)
}

fn byte_range_at(bytes: &[u8], at: usize) -> Option<[usize; 4]> {
    let mut i = at + b"/ByteRange".len();
    let skip = |i: &mut usize| {
        while bytes.get(*i).is_some_and(|b| is_pdf_space(*b)) {
            *i += 1;
        }
    };
    skip(&mut i);
    if bytes.get(i) != Some(&b'[') {
        return None;
    }
    i += 1;
    let mut numbers = [0usize; 4];
    for number in &mut numbers {
        skip(&mut i);
        let start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        // At most 15 digits: more is not a file offset.
        if i == start || i - start > 15 {
            return None;
        }
        *number = std::str::from_utf8(bytes.get(start..i)?)
            .ok()?
            .parse()
            .ok()?;
    }
    skip(&mut i);
    (bytes.get(i) == Some(&b']')).then_some(numbers)
}

/// The name after `/SubFilter` nearest to a signature dictionary.
fn sub_filter(bytes: &[u8], range_at: usize, gap: (usize, usize)) -> Option<String> {
    let key = b"/SubFilter";
    let name_at = |at: usize| -> Option<String> {
        let mut i = at + key.len();
        while bytes.get(i).is_some_and(|b| is_pdf_space(*b)) {
            i += 1;
        }
        if bytes.get(i) != Some(&b'/') {
            return None;
        }
        let start = i + 1;
        let mut end = start;
        while bytes
            .get(end)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            end += 1;
        }
        Some(String::from_utf8_lossy(bytes.get(start..end)?).into_owned())
    };
    // Between the range and the signature, then after the signature, then
    // before the range.
    if let Some(at) = find(bytes, key, range_at).filter(|at| *at < gap.0) {
        return name_at(at);
    }
    let after_end = gap.1.saturating_add(PDF_DICTIONARY_WINDOW).min(bytes.len());
    if let Some(at) = find(bytes.get(..after_end)?, key, gap.1) {
        return name_at(at);
    }
    let before_start = range_at.saturating_sub(PDF_DICTIONARY_WINDOW);
    let before = bytes.get(before_start..range_at)?;
    before
        .windows(key.len())
        .rposition(|w| w == key)
        .and_then(|at| name_at(before_start + at))
}

fn detect_pdf(bytes: &[u8], out: &mut Detection) {
    struct Found {
        range: [usize; 4],
        contents: Result<Vec<u8>, String>,
        sub_filter: Option<String>,
    }
    let mut found: Vec<Found> = Vec::new();
    let mut from = 0;
    while let Some(at) = find(bytes, b"/ByteRange", from) {
        from = at + 1;
        let Some(range) = byte_range_at(bytes, at) else {
            continue;
        };
        let [a, b, c, d] = range;
        let (Some(gap_start), Some(end)) = (a.checked_add(b), c.checked_add(d)) else {
            continue;
        };
        if gap_start > c || end > bytes.len() || found.iter().any(|f| f.range == range) {
            continue;
        }
        // The hole the range leaves is the value of `/Contents`: a hex
        // string between angle brackets.
        let gap = bytes.get(gap_start..c).unwrap_or(&[]);
        let inner = gap
            .iter()
            .position(|b| *b == b'<')
            .zip(gap.iter().rposition(|b| *b == b'>'))
            .filter(|(open, close)| open < close)
            .and_then(|(open, close)| gap.get(open + 1..close));
        let contents = match inner {
            Some(text) => {
                let digits: Vec<u8> = text.iter().copied().filter(|b| !is_pdf_space(*b)).collect();
                hex::decode(&digits).map_err(|_| "/Contents is not a hex string".to_string())
            }
            None => Err("no hex string where the byte range leaves a hole".to_string()),
        };
        found.push(Found {
            range,
            contents,
            sub_filter: sub_filter(bytes, at, (gap_start, c)),
        });
    }
    let total = found.len();
    for (n, sig) in found.into_iter().enumerate() {
        let [a, b, c, d] = sig.range;
        let filter = sig.sub_filter.unwrap_or_else(|| "unknown".to_string());
        let container = format!(
            "PDF signature dictionary {} of {total} (/SubFilter {filter})",
            n + 1
        );
        let covers = format!("bytes {a}..{} and {c}..{} of this file", a + b, c + d);
        let mut notes = Vec::new();
        if a != 0 || c + d != bytes.len() {
            notes.push(format!(
                "the byte range ends at {} of {} bytes: the file was extended after this \
                 signature (a later revision or signature)",
                c + d,
                bytes.len()
            ));
        }
        let mut signed = Vec::with_capacity(b + d);
        signed.extend_from_slice(bytes.get(a..a + b).unwrap_or(&[]));
        signed.extend_from_slice(bytes.get(c..c + d).unwrap_or(&[]));
        let document_timestamp = filter == "ETSI.RFC3161";
        let kind = if document_timestamp {
            "pdf-document-timestamp"
        } else {
            "pdf-signature"
        };
        let contents = match sig.contents {
            Ok(contents) => contents,
            Err(why) => {
                notes.push(why);
                out.protections.push(Protection {
                    kind: kind.to_string(),
                    container,
                    covers,
                    notes,
                    ..Protection::default()
                });
                continue;
            }
        };
        let info = match cms::inspect(&contents, Some(&signed)) {
            Ok(info) => info,
            Err(e) => {
                notes.push(format!(
                    "/Contents is not a CMS SignedData and was not looked into ({e})"
                ));
                out.protections.push(Protection {
                    kind: kind.to_string(),
                    container,
                    covers,
                    notes,
                    ..Protection::default()
                });
                continue;
            }
        };
        if info.content_type == "TSTInfo" {
            let about_range = info.timestamp.as_ref().and_then(|t| {
                digest_named(&t.imprint_algorithm, &signed).map(|digest| digest == t.imprint)
            });
            let stamp_covers = match about_range {
                Some(true) => covers.clone(),
                Some(false) => {
                    "something else: the imprint is not the digest of the byte range".to_string()
                }
                None => "not determined".to_string(),
            };
            // `/Contents` is reserved larger than the token and padded with
            // zeros: the token is the DER element at its start.
            let token = der_element(&contents);
            let mut protection = token_protection(token, &info, &container, &stamp_covers);
            protection.kind = kind.to_string();
            protection.notes.extend(notes);
            out.protections.push(protection);
            continue;
        }
        let mut signatures: Vec<SignatureEntry> =
            info.signers.iter().map(signature_entry).collect();
        if !info.detached {
            // `adbe.pkcs7.sha1` and the like: the CMS signs a digest it
            // carries, and what ties that digest to the PDF is not checked.
            for signature in &mut signatures {
                if signature.check == CHECK_VERIFIED {
                    signature.check = CHECK_NOT_CHECKED.to_string();
                    signature.check_detail = Some(
                        "the CMS carries its own content: the signature verifies over that \
                         content, and its link to the bytes of the PDF was not checked"
                            .to_string(),
                    );
                }
            }
        }
        out.protections.push(Protection {
            kind: kind.to_string(),
            container,
            covers,
            signatures,
            notes,
            ..Protection::default()
        });
    }
}

// ── OpenTimestamps ──────────────────────────────────────────────────────────

fn detect_ots(path: &str, bytes: &[u8], set: &FileSet, out: &mut Detection) {
    out.role = ROLE_OTS_PROOF;
    let proof = match ots::DetachedProof::parse(bytes) {
        Ok(proof) => proof,
        Err(e) => {
            out.protections.push(Protection {
                kind: "opentimestamps".to_string(),
                container: "OpenTimestamps proof".to_string(),
                covers: "not determined".to_string(),
                notes: vec![format!("the proof does not parse: {e}")],
                ..Protection::default()
            });
            return;
        }
    };
    let target = set.by_sha256(&proof.digest).filter(|f| f.path != path);
    let mut bitcoin_heights: Vec<u64> = proof
        .timestamp
        .all_attestations()
        .into_iter()
        .filter_map(|(_, attestation)| match attestation {
            ots::Attestation::Bitcoin { height } => Some(*height),
            _ => None,
        })
        .collect();
    bitcoin_heights.sort_unstable();
    bitcoin_heights.dedup();
    let mut pending_calendars: Vec<String> = proof
        .timestamp
        .pending()
        .into_iter()
        .map(|(_, uri)| uri)
        .collect();
    pending_calendars.sort();
    pending_calendars.dedup();
    let complete = proof.timestamp.is_complete();
    out.protects.extend(target.map(|t| t.path.clone()));
    out.protections.push(Protection {
        kind: "opentimestamps".to_string(),
        container: "OpenTimestamps proof".to_string(),
        covers: target.map_or(NOT_FOUND, |t| t.path.as_str()).to_string(),
        opentimestamps: Some(OtsEntry {
            digest_algorithm: "SHA-256".to_string(),
            digest: hex::encode(proof.digest),
            status: if complete { "complete" } else { "pending" }.to_string(),
            bitcoin_heights,
            pending_calendars,
        }),
        notes: vec![if complete {
            "the proof ends in a Bitcoin block: it rests on SHA-256 and on Bitcoin's proof of \
             work, not on a signature. Whether that block is in the Bitcoin chain was not \
             checked here."
                .to_string()
        } else {
            "the proof is pending: no Bitcoin block confirms it yet, and as it stands it \
             proves nothing"
                .to_string()
        }],
        ..Protection::default()
    });
}

// ── XML signatures ──────────────────────────────────────────────────────────

const XMLDSIG_NAMESPACE: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_NAMESPACE: &str = "http://uri.etsi.org/01903";

/// An opening tag found by scanning: where it starts, the text of the tag
/// and the local part of its name.
struct XmlTag<'a> {
    at: usize,
    end: usize,
    qualified: &'a str,
    local: &'a str,
    text: &'a str,
}

/// The opening tags of `text`, in order. Comments, processing instructions
/// and closing tags are skipped. This is a scan, not a parser: it reads
/// well-formed signatures and is not fooled into claiming a check it did
/// not make, because it makes none.
fn xml_tags(text: &str) -> Vec<XmlTag<'_>> {
    let mut tags = Vec::new();
    let mut from = 0;
    while let Some(offset) = text.get(from..).and_then(|rest| rest.find('<')) {
        let at = from + offset;
        let rest = text.get(at + 1..).unwrap_or("");
        if rest.starts_with("!--") {
            from = rest.find("-->").map_or(text.len(), |end| at + 1 + end + 3);
            continue;
        }
        let Some(close) = rest.find('>') else {
            break;
        };
        let end = at + 1 + close + 1;
        from = end;
        if rest.starts_with('/') || rest.starts_with('?') || rest.starts_with('!') {
            continue;
        }
        let inside = rest.get(..close).unwrap_or("");
        let qualified = inside
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if qualified.is_empty() {
            continue;
        }
        tags.push(XmlTag {
            at,
            end,
            qualified,
            local: qualified.rsplit(':').next().unwrap_or(qualified),
            text: inside,
        });
    }
    tags
}

fn xml_attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(offset) = tag.get(from..).and_then(|rest| rest.find(name)) {
        let at = from + offset;
        from = at + name.len();
        let before_ok = at == 0
            || tag
                .get(..at)
                .and_then(|s| s.chars().next_back())
                .is_some_and(char::is_whitespace);
        let rest = tag.get(at + name.len()..)?.trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let quote = rest.chars().next()?;
        if !before_ok || !(quote == '"' || quote == '\'') {
            continue;
        }
        let value = rest.get(1..)?;
        return value.find(quote).and_then(|end| value.get(..end));
    }
    None
}

/// Name, family and digest of an XML signature method.
pub(super) fn xml_signature_method(uri: &str) -> (String, &'static str, Option<bool>, String) {
    let name = uri.rsplit(['#', '/', ':']).next().unwrap_or(uri);
    let lower = name.to_ascii_lowercase();
    let digest = ["sha1", "sha224", "sha256", "sha384", "sha512", "md5"]
        .iter()
        .find(|d| lower.ends_with(*d))
        .map(|d| match *d {
            "sha1" => "SHA-1",
            "sha224" => "SHA-224",
            "sha256" => "SHA-256",
            "sha384" => "SHA-384",
            "sha512" => "SHA-512",
            _ => "MD5",
        })
        .unwrap_or("unknown")
        .to_string();
    let (family, vulnerable) = if lower.starts_with("rsa") || lower.contains("-rsa-") {
        ("RSA", Some(true))
    } else if lower.starts_with("ecdsa") {
        ("ECDSA", Some(true))
    } else if lower.starts_with("eddsa")
        || lower.starts_with("ed25519")
        || lower.starts_with("ed448")
    {
        ("EdDSA", Some(true))
    } else if lower.starts_with("dsa") {
        ("DSA", Some(true))
    } else {
        ("unknown", None)
    };
    let algorithm = if family == "unknown" {
        format!("XML signature method {uri}")
    } else {
        format!("{family} with {digest} ({name})")
    };
    (algorithm, family, vulnerable, digest)
}

/// `YYYY-MM-DDThh:mm:ss` with `Z` or an offset: the same instant in UTC.
/// A time that does not read is kept as written.
pub(super) fn xml_time(text: &str) -> String {
    let t = text.trim();
    let parse = || -> Option<u64> {
        let num = |range: std::ops::Range<usize>| t.get(range)?.parse::<u64>().ok();
        if t.len() < 19
            || t.get(4..5) != Some("-")
            || t.get(7..8) != Some("-")
            || t.get(10..11) != Some("T")
        {
            return None;
        }
        let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
        let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
        if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }
        // Days from civil, as in pqc-tsa's reader.
        let y = if month <= 2 { year - 1 } else { year };
        let era = y / 400;
        let yoe = y - era * 400;
        let mp = (month + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = (era * 146_097 + doe).checked_sub(719_468)?;
        let local = days * 86_400 + hour * 3_600 + minute * 60 + second;
        let zone = t
            .get(19..)?
            .trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
        match zone {
            "Z" | "z" => Some(local),
            _ => {
                let sign = zone.chars().next()?;
                let (h, m) = zone.get(1..)?.split_once(':')?;
                let offset = h.parse::<u64>().ok()? * 3_600 + m.parse::<u64>().ok()? * 60;
                match sign {
                    '+' => local.checked_sub(offset),
                    '-' => local.checked_add(offset),
                    _ => None,
                }
            }
        }
    };
    parse().map_or_else(|| t.to_string(), unix_seconds_utc)
}

fn detect_xml(text: &str, out: &mut Detection) {
    if !text.contains(XMLDSIG_NAMESPACE) || !text.contains("SignatureValue") {
        return;
    }
    let tags = xml_tags(text);
    let element_text = |tag: &XmlTag<'_>| -> Option<String> {
        let rest = text.get(tag.end..)?;
        let close = rest.find("</")?;
        Some(rest.get(..close)?.trim().to_string())
    };
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    for tag in tags.iter().filter(|t| t.local == "Signature") {
        if blocks.iter().any(|(_, end)| tag.at < *end) {
            // A signature inside a signature (a counter-signature) is
            // described with the one that holds it.
            continue;
        }
        let closing = format!("</{}>", tag.qualified);
        let end = text
            .get(tag.end..)
            .and_then(|rest| rest.find(&closing))
            .map_or(text.len(), |offset| tag.end + offset);
        blocks.push((tag.at, end));
    }
    let total = blocks.len();
    for (n, (start, end)) in blocks.into_iter().enumerate() {
        let inside: Vec<&XmlTag<'_>> = tags.iter().filter(|t| t.at > start && t.at < end).collect();
        let Some(method) = inside
            .iter()
            .find(|t| t.local == "SignatureMethod")
            .and_then(|t| xml_attribute(t.text, "Algorithm"))
        else {
            continue;
        };
        let block = text.get(start..end).unwrap_or("");
        let xades = block.contains(XADES_NAMESPACE)
            || inside.iter().any(|t| t.local == "QualifyingProperties");
        let (algorithm, family, quantum_vulnerable, digest_algorithm) =
            xml_signature_method(method);
        let mut notes = vec![format!("signature method {method}")];
        let mut digests: Vec<&str> = inside
            .iter()
            .filter(|t| t.local == "DigestMethod")
            .filter_map(|t| xml_attribute(t.text, "Algorithm"))
            .collect();
        digests.sort_unstable();
        digests.dedup();
        if !digests.is_empty() {
            notes.push(format!("digest methods {}", digests.join(", ")));
        }
        let decode = |tag: &XmlTag<'_>| -> Option<Vec<u8>> {
            let compact: String = element_text(tag)?
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(compact)
                .ok()
        };
        let signer = inside
            .iter()
            .find(|t| t.local == "X509Certificate")
            .and_then(|t| decode(t))
            .and_then(|der| cms::certificate_info(&der).ok())
            .map(|cert| certificate_entry(&cert));
        let signature_timestamps = inside
            .iter()
            .filter(|t| t.local == "EncapsulatedTimeStamp")
            .filter_map(|t| decode(t))
            .filter_map(|token| {
                let info = cms::inspect(&token, None).ok()?;
                timestamp_entry(
                    &info,
                    "not determined (XML canonicalisation is not implemented)",
                )
            })
            .collect();
        out.protections.push(Protection {
            kind: "xml-signature".to_string(),
            container: format!(
                "{} signature {} of {total}",
                if xades { "XAdES" } else { "XML (XMLDSig)" },
                n + 1
            ),
            covers: "what its references name (not resolved)".to_string(),
            signatures: vec![SignatureEntry {
                algorithm,
                family: family.to_string(),
                quantum_vulnerable,
                digest_algorithm,
                claimed_signing_time: inside
                    .iter()
                    .find(|t| t.local == "SigningTime")
                    .and_then(|t| element_text(t))
                    .map(|t| xml_time(&t)),
                signer,
                check: CHECK_NOT_CHECKED.to_string(),
                check_detail: Some(
                    "XML signatures need canonicalisation, which is not implemented".to_string(),
                ),
                signature_timestamps,
                trust: None,
            }],
            notes,
            ..Protection::default()
        });
    }
}

// ── Entry point ─────────────────────────────────────────────────────────────

fn detect_into(path: &str, bytes: &[u8], set: &FileSet, depth: u8, out: &mut Detection) {
    if bytes.starts_with(ots::HEADER_MAGIC) {
        if depth == 0 {
            detect_ots(path, bytes, set, out);
        }
        return;
    }
    // An envelope first: one that holds a PDF has `%PDF-` near its start too.
    if let Some(der) = unarmoured(path, bytes) {
        let armoured = matches!(der, Cow::Owned(_));
        if detect_cms(path, &der, armoured, set, depth, out) {
            return;
        }
    }
    let head = bytes.get(..bytes.len().min(1024)).unwrap_or(&[]);
    if find(head, b"%PDF-", 0).is_some() {
        detect_pdf(bytes, out);
        return;
    }
    let start = bytes
        .strip_prefix(&[0xef, 0xbb, 0xbf])
        .unwrap_or(bytes)
        .iter()
        .find(|b| !b.is_ascii_whitespace());
    if start == Some(&b'<') && bytes.len() <= 64 * 1024 * 1024 {
        detect_xml(&String::from_utf8_lossy(bytes), out);
    }
}

/// Describe the classical protection in `bytes`, the content of the file at
/// `path`. `set` holds the files a detached signature may be about.
pub(crate) fn detect(path: &str, bytes: &[u8], set: &FileSet) -> Detection {
    let mut out = Detection {
        role: ROLE_DOCUMENT,
        ..Detection::default()
    };
    detect_into(path, bytes, set, 0, &mut out);
    out
}
