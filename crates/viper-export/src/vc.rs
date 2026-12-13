// SPDX-License-Identifier: Apache-2.0
//! A W3C verifiable credential about an attested document, secured with
//! COSE.
//!
//! * The credential follows the Verifiable Credentials Data Model v2.0 (W3C
//!   Recommendation, 15 May 2025): `@context` starts with the v2 context,
//!   `type` has `VerifiableCredential`, `issuer` is a URL, `validFrom` is a
//!   date-time stamp, `credentialSubject` and `evidence` are objects with a
//!   `type`.
//! * It is secured as "Securing Verifiable Credentials using JOSE and COSE"
//!   (W3C Recommendation) says for COSE: a `COSE_Sign1` whose payload is the
//!   credential in JSON, with `typ` `application/vc+cose` and content type
//!   `application/vc` in the protected header.
//! * The signature is ML-DSA as RFC 9964 registers it for COSE.
//!
//! The issuer is the attester: the key that signs is the account key that
//! signed the attestation, and it is named by thumbprint (`issuer` is the
//! JWK Thumbprint URI of RFC 9278, `kid` the COSE Key Thumbprint of
//! RFC 9679). No resolver is needed: the key itself is in the evidence file
//! the credential embeds, proven by the chain to be the account's.
//!
//! The terms of the subject and of the evidence entry are not in the v2
//! context. A second, inline context gives them a vocabulary
//! ([`VOCABULARY`]) so the document is well-formed JSON-LD; the vocabulary
//! is defined by `specs/exports.md` and nothing is served at that address.
//!
//! No Data Integrity proof is written. The only published suite for
//! ML-DSA-65 is in a W3C draft marked experimental ("Quantum-Resistant
//! Cryptosuites"), and it wants a verification method (a DID or a
//! controller document) that an account of this chain does not have.

use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha384};
use viper_evidence::report::unix_seconds_utc;
use viper_evidence::{Report, VerifyOptions};

use crate::cose::{self, HDR_ALG, HDR_CONTENT_TYPE, HDR_KID, HDR_TYP};
use crate::{
    cbor, check_key_usable, fail, json_difference, open_evidence, sha256_file, signer_report,
    DocumentReport, ExportError, ExportReport, Facts, Signer, Source, REPORT_FORMAT,
};

/// The base context of the data model.
pub const VC_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";
/// The vocabulary of the terms the base context does not define. An
/// identifier: nothing is served there.
pub const VOCABULARY: &str = "https://pqchain.agwswebconsulting.it/ns/export/v1#";
/// Media type of the secured credential, and the `typ` header.
pub const MEDIA_TYPE: &str = "application/vc+cose";
/// The content type header: the payload is an unsecured credential.
pub const CONTENT_TYPE: &str = "application/vc";
pub const CREDENTIAL_TYPE: &str = "ViperAttestationCredential";

/// A credential larger than this is not read.
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

const STANDARDS: &[&str] = &[
    "W3C Verifiable Credentials Data Model v2.0",
    "W3C Securing Verifiable Credentials using JOSE and COSE (application/vc+cose)",
    "RFC 9052 (COSE_Sign1)",
    "RFC 9964 (ML-DSA for COSE)",
];

fn anchors_summary(report: &Report) -> Option<Value> {
    let anchors = report.anchors.as_ref()?;
    Some(json!({
        "windowFirstHeight": anchors.first_height,
        "windowLastHeight": anchors.last_height,
        "windowDigest": anchors.digest,
        "timestamps": anchors.tsa.iter().map(|tsa| json!({
            "genTime": unix_seconds_utc(tsa.gen_time_unix),
            "authority": tsa.signer_subject,
            "certificateSha256": tsa.signer_cert_sha256,
        })).collect::<Vec<_>>(),
        "opentimestamps": anchors.ots.iter().map(|ots| json!({
            "calendar": ots.calendar,
            "status": ots.status,
            "bitcoinHeights": ots.bitcoin.iter().map(|b| b.height).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    }))
}

/// The credential, unsecured: everything in it but the two things only the
/// issuer states (`sha256` of the document, its `name`) is read from the
/// verified evidence.
pub fn credential(
    facts: &Facts,
    report: &Report,
    cose_alg: i64,
    sha256: &[u8; 32],
    name: Option<&str>,
    evidence_bytes: &[u8],
) -> Value {
    let mut attestation = json!({
        "attestationId": facts.attestation_id,
        "network": facts.chain_id,
        "forkDigest": facts.fork_digest,
        "attester": facts.attester,
        "blockHeight": facts.block_height,
        "blockHash": facts.block_hash,
        "blockTime": unix_seconds_utc(facts.block_time_unix),
        "status": facts.status,
        "statusAsOfHeight": facts.state_height,
        "statusAsOfTime": unix_seconds_utc(facts.state_time_unix),
    });
    if let (Some(batch), Some(object)) = (&facts.batch, attestation.as_object_mut()) {
        object.insert(
            "batch".into(),
            json!({ "root": batch.root, "index": batch.index, "count": batch.count }),
        );
    }
    let mut subject = json!({
        "id": cose::ni_sha256(sha256),
        "type": "AttestedDocument",
        "digest": {
            "sha-256": hex::encode(sha256),
            facts.fingerprint_alg.as_str(): facts.fingerprint,
        },
        "attestation": attestation,
    });
    if let Some(object) = subject.as_object_mut() {
        if let Some(name) = name {
            object.insert("name".into(), json!(name));
        }
        if let Some(anchors) = anchors_summary(report) {
            object.insert("externalAnchors".into(), anchors);
        }
    }
    json!({
        "@context": [VC_CONTEXT, { "@vocab": VOCABULARY }],
        "type": ["VerifiableCredential", CREDENTIAL_TYPE],
        "issuer": cose::jwk_thumbprint_uri(cose_alg, &facts.key.public_key).unwrap_or_default(),
        "validFrom": unix_seconds_utc(facts.block_time_unix),
        "credentialSubject": subject,
        "evidence": [{
            "type": ["ViperEvidence"],
            "format": viper_evidence::EVIDENCE_FORMAT,
            "mediaType": "application/json",
            "digestSRI": format!("sha384-{}", STANDARD.encode(Sha384::digest(evidence_bytes))),
            "encoding": "base64",
            "content": STANDARD.encode(evidence_bytes),
        }],
    })
}

/// Write the secured credential of a document: `application/vc+cose`.
pub fn export(source: &Source, signer: &dyn Signer) -> Result<Vec<u8>, ExportError> {
    let cose_alg = source.check_signer(signer)?;
    let facts = &source.opened.facts;
    let payload = credential(
        facts,
        &source.opened.report,
        cose_alg,
        &source.sha256,
        source.name.as_deref(),
        &source.evidence_bytes,
    );
    let payload = serde_json::to_vec(&payload)
        .map_err(|e| ExportError::new("vc.model", format!("the credential is not JSON: {e}")))?;
    let protected = cbor::map(vec![
        (cbor::int(HDR_ALG), cbor::int(cose_alg)),
        (cbor::int(HDR_CONTENT_TYPE), cbor::text(CONTENT_TYPE)),
        (
            cbor::int(HDR_KID),
            cbor::bytes(&cose::cose_key_thumbprint(cose_alg, &facts.key.public_key)),
        ),
        (cbor::int(HDR_TYP), cbor::text(MEDIA_TYPE)),
    ]);
    cose::sign1(signer, &protected, Vec::new(), &payload)
}

/// Whether a `COSE_Sign1` says it is a secured credential.
pub fn is_credential(message: &cose::Sign1) -> bool {
    message.protected_text(HDR_TYP) == Some(MEDIA_TYPE)
}

/// Verify a secured credential with no network: the envelope, the evidence
/// file inside, that the key that signed the envelope is the attester's
/// key of the evidence, and that every claim is what the evidence shows.
/// With `document`, the file must have both digests.
pub fn verify(
    data: &[u8],
    document: Option<&Path>,
    options: &VerifyOptions,
) -> Result<ExportReport, ExportError> {
    if data.len() > MAX_BYTES {
        return fail(
            "cose.encoding",
            format!("{} bytes, more than the {MAX_BYTES} read", data.len()),
        );
    }
    let message = cose::parse_sign1(data)?;
    message.only_protected(&[HDR_ALG, HDR_CONTENT_TYPE, HDR_KID, HDR_TYP])?;
    if !is_credential(&message) {
        return fail(
            "cose.header",
            format!("typ (16) is not {MEDIA_TYPE:?}: not a credential secured with COSE"),
        );
    }
    if message.protected_text(HDR_CONTENT_TYPE) != Some(CONTENT_TYPE) {
        return fail(
            "cose.header",
            format!("the content type (3) is not {CONTENT_TYPE:?}"),
        );
    }
    if !message.unprotected.is_empty() {
        return fail("cose.header", "the unprotected header is not empty");
    }
    let cose_alg = message.alg()?;

    const MODEL: &str = "vc.model";
    let stated: Value = serde_json::from_slice(&message.payload)
        .map_err(|e| ExportError::new(MODEL, format!("the payload is not JSON: {e}")))?;
    if stated.pointer("/@context/0").and_then(Value::as_str) != Some(VC_CONTEXT) {
        return fail(MODEL, format!("@context does not start with {VC_CONTEXT}"));
    }
    let types = stated.get("type").and_then(Value::as_array);
    if !types.is_some_and(|t| t.iter().any(|v| v == "VerifiableCredential")) {
        return fail(MODEL, "type does not have VerifiableCredential");
    }
    if !types.is_some_and(|t| t.iter().any(|v| v == CREDENTIAL_TYPE)) {
        return fail(MODEL, format!("type does not have {CREDENTIAL_TYPE}"));
    }

    const EVIDENCE: &str = "vc.evidence";
    let entry = stated
        .pointer("/evidence/0")
        .ok_or_else(|| ExportError::new(EVIDENCE, "the credential has no evidence entry"))?;
    if entry.get("format").and_then(Value::as_str) != Some(viper_evidence::EVIDENCE_FORMAT)
        || entry.get("encoding").and_then(Value::as_str) != Some("base64")
    {
        return fail(
            EVIDENCE,
            "the evidence entry is not a viper-evidence-v1 file in base64",
        );
    }
    let evidence_bytes = entry
        .get("content")
        .and_then(Value::as_str)
        .and_then(|content| STANDARD.decode(content).ok())
        .ok_or_else(|| ExportError::new(EVIDENCE, "the evidence content is not base64"))?;
    let digest = format!(
        "sha384-{}",
        STANDARD.encode(Sha384::digest(&evidence_bytes))
    );
    if entry.get("digestSRI").and_then(Value::as_str) != Some(digest.as_str()) {
        return fail(
            EVIDENCE,
            "digestSRI is not the SHA-384 of the evidence content",
        );
    }

    let opened = open_evidence(&evidence_bytes, document, options)?;
    let facts = &opened.facts;
    check_key_usable(&facts.key, facts.state_height)?;
    if cose::cose_alg(facts.key.alg_id) != Some(cose_alg) {
        return fail(
            "export.key",
            format!("alg {cose_alg} is not the algorithm of the key that signed the attestation"),
        );
    }
    message.verify(&facts.key.public_key).map_err(|e| {
        if e.check == "cose.key" {
            ExportError::new(
                "export.key",
                "the credential is not signed with the key that signed the attestation: kid is \
                 not the thumbprint of the attester's key in the evidence",
            )
        } else {
            e
        }
    })?;

    // Every claim, rebuilt from the evidence. Only the SHA-256 of the
    // document and its name are the issuer's own words.
    const CLAIMS: &str = "vc.claims";
    let sha256_hex = stated
        .pointer("/credentialSubject/digest/sha-256")
        .and_then(Value::as_str)
        .ok_or_else(|| ExportError::new(CLAIMS, "the subject states no SHA-256 digest"))?;
    let sha256: [u8; 32] = hex::decode(sha256_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| ExportError::new(CLAIMS, "the SHA-256 digest is not 64 hex characters"))?;
    let name = stated
        .pointer("/credentialSubject/name")
        .and_then(Value::as_str);
    let mut shown = credential(
        facts,
        &opened.report,
        cose_alg,
        &sha256,
        name,
        &evidence_bytes,
    );
    // Credentials written up to v0.20.0 name the attestation `id`. That
    // member is `@id` under the W3C context and a bare hex string is no
    // IRI, so it became `attestationId`; the older files still verify.
    if stated
        .pointer("/credentialSubject/attestation/id")
        .is_some()
    {
        if let Some(attestation) = shown
            .pointer_mut("/credentialSubject/attestation")
            .and_then(Value::as_object_mut)
        {
            if let Some(id) = attestation.remove("attestationId") {
                attestation.insert("id".into(), id);
            }
        }
    }
    if let Some(difference) = json_difference(&stated, &shown, "") {
        return fail(CLAIMS, difference);
    }
    if let Some(path) = document {
        let actual = sha256_file(path)
            .map_err(|e| ExportError::new("export.document", format!("{}: {e}", path.display())))?;
        if actual != sha256 {
            return fail(
                "export.document",
                format!(
                    "the SHA-256 of {} is {}, the credential states {sha256_hex}",
                    path.display(),
                    hex::encode(actual)
                ),
            );
        }
    }

    let mut notes = vec![
        "The issuer is the attester's key, named by thumbprint: who is behind that key is for \
         the reader to establish."
            .to_string(),
        format!(
            "The terms of the subject are in the vocabulary {VOCABULARY}, defined by \
             specs/exports.md."
        ),
    ];
    if document.is_none() {
        notes.push(
            "No document was given: that the SHA-256 and the fingerprint on the chain are of \
             the same bytes is the issuer's statement."
                .to_string(),
        );
    }
    Ok(ExportReport {
        format: REPORT_FORMAT,
        verified: true,
        export: "vc+cose",
        standards: STANDARDS.to_vec(),
        document: DocumentReport {
            name: name.map(str::to_string),
            sha256: sha256_hex.to_string(),
            fingerprint_alg: facts.fingerprint_alg.clone(),
            fingerprint: facts.fingerprint.clone(),
            compared_with_file: document.is_some(),
        },
        signer: Some(signer_report(facts, cose_alg)?),
        time_stamp: None,
        notes,
        evidence: opened.report,
    })
}
