// SPDX-License-Identifier: Apache-2.0
//! Revocation of a certificate: OCSP (RFC 6960) and CRL (RFC 5280).
//!
//! This module builds an OCSP request and judges an OCSP response or a CRL
//! that the caller obtained; it makes no network request.
//!
//! An OCSP response is accepted when it is signed by the issuer of the
//! certificate, or by a certificate that the issuer issued for OCSP signing
//! (`id-kp-OCSPSigning`) and that came inside the response. A CRL is
//! accepted when it is signed by the issuer. Indirect CRLs, delta CRLs and
//! responders authorised in any other way are not.

use sha1::Digest as _;

use crate::{
    der::{
        encode, integer_magnitude, oid_to_string, Reader, Tlv, TAG_BIT_STRING, TAG_ENUMERATED,
        TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    },
    sig::{self, SigError},
    time::parse_generalized_time,
    x509::Certificate,
};

const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
/// DER content of the OID 1.3.14.3.2.26 (SHA-1).
const SHA1_OID_CONTENT: [u8; 5] = [0x2b, 0x0e, 0x03, 0x02, 0x1a];

/// What a responder or a CRL says of a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationStatus {
    Good,
    Revoked {
        at_unix: i64,
        /// CRL reason code, when one is given.
        reason: Option<u8>,
    },
    /// The responder does not know the certificate.
    Unknown,
}

/// A verified statement about the revocation of one certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEvidence {
    pub status: RevocationStatus,
    /// `ocsp` or `crl`.
    pub source: &'static str,
    /// OCSP `producedAt`, or CRL `thisUpdate`.
    pub produced_unix: i64,
    pub this_update_unix: i64,
    pub next_update_unix: Option<i64>,
    /// Subject of the certificate whose key signed the statement.
    pub signed_by: String,
}

/// Why a response or a CRL was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationError(pub String);

impl std::fmt::Display for RevocationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for RevocationError {}

fn err<T>(why: impl Into<String>) -> Result<T, RevocationError> {
    Err(RevocationError(why.into()))
}

fn malformed(why: String) -> RevocationError {
    RevocationError(format!("malformed: {why}"))
}

fn sha1(data: &[u8]) -> Vec<u8> {
    sha1::Sha1::digest(data).to_vec()
}

fn issuer_key_bytes(issuer: &Certificate) -> Result<&[u8], RevocationError> {
    sig::spki_key_bytes(&issuer.spki).map_err(|e| RevocationError(e.to_string()))
}

/// DER of an `OCSPRequest` for `cert`, issued by `issuer`: one request,
/// SHA-1 `CertID` (the form every responder understands), no nonce, no
/// signature.
pub fn ocsp_request(cert: &Certificate, issuer: &Certificate) -> Result<Vec<u8>, RevocationError> {
    let algorithm = encode(
        TAG_SEQUENCE,
        &[encode(TAG_OID, &SHA1_OID_CONTENT), vec![0x05, 0x00]].concat(),
    );
    let mut serial = cert.serial.clone();
    if serial.first().is_some_and(|b| b & 0x80 != 0) {
        serial.insert(0, 0);
    }
    let cert_id = encode(
        TAG_SEQUENCE,
        &[
            algorithm,
            encode(TAG_OCTET_STRING, &sha1(&cert.issuer)),
            encode(TAG_OCTET_STRING, &sha1(issuer_key_bytes(issuer)?)),
            encode(TAG_INTEGER, &serial),
        ]
        .concat(),
    );
    let request = encode(TAG_SEQUENCE, &cert_id);
    let request_list = encode(TAG_SEQUENCE, &request);
    let tbs = encode(TAG_SEQUENCE, &request_list);
    Ok(encode(TAG_SEQUENCE, &tbs))
}

fn generalized(tlv: &Tlv<'_>, what: &str) -> Result<i64, RevocationError> {
    parse_generalized_time(tlv.content)
        .ok_or_else(|| RevocationError(format!("malformed: {what} is not a time")))
}

fn signature_parts<'a>(fields: &mut Reader<'a>) -> Result<(String, &'a [u8]), RevocationError> {
    let algorithm = fields
        .expect(TAG_SEQUENCE, "signature algorithm")
        .map_err(malformed)?;
    let oid = sig::algorithm_name(algorithm.content).map_err(malformed)?;
    let signature = fields
        .expect(TAG_BIT_STRING, "signature")
        .and_then(|t| t.bit_string_bytes())
        .map_err(malformed)?;
    Ok((oid, signature))
}

fn verify_with(
    signer: &Certificate,
    oid: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigError> {
    let (scheme, digest) = sig::x509_algorithm(oid)?;
    sig::verify(&signer.spki, scheme, digest, message, signature).map(|_| ())
}

/// Judge an OCSP response (DER `OCSPResponse`) about `cert`, issued by
/// `issuer`.
pub fn check_ocsp_response(
    response: &[u8],
    cert: &Certificate,
    issuer: &Certificate,
) -> Result<RevocationEvidence, RevocationError> {
    let mut outer = Reader::new(response);
    let envelope = outer
        .expect(TAG_SEQUENCE, "OCSPResponse")
        .map_err(malformed)?;
    let mut fields = envelope.reader();
    let status = fields
        .expect(TAG_ENUMERATED, "responseStatus")
        .map_err(malformed)?;
    if status.content != [0] {
        let name = match status.content.first() {
            Some(1) => "malformedRequest",
            Some(2) => "internalError",
            Some(3) => "tryLater",
            Some(5) => "sigRequired",
            Some(6) => "unauthorized",
            _ => "an unknown status",
        };
        return err(format!("the responder answered {name}"));
    }
    let bytes = fields
        .expect(0xa0, "responseBytes")
        .and_then(|t| t.reader().expect(TAG_SEQUENCE, "responseBytes"))
        .map_err(malformed)?;
    let mut bytes_fields = bytes.reader();
    let kind = bytes_fields
        .expect(TAG_OID, "responseType")
        .map_err(malformed)?;
    if oid_to_string(kind.content) != OID_OCSP_BASIC {
        return err("not a basic OCSP response");
    }
    let basic_der = bytes_fields
        .expect(TAG_OCTET_STRING, "response")
        .map_err(malformed)?;
    let basic = Reader::new(basic_der.content)
        .expect(TAG_SEQUENCE, "BasicOCSPResponse")
        .map_err(malformed)?;
    let mut basic_fields = basic.reader();
    let tbs = basic_fields
        .expect(TAG_SEQUENCE, "tbsResponseData")
        .map_err(malformed)?;
    let (signature_oid, signature) = signature_parts(&mut basic_fields)?;

    // Who signed: the issuer itself, or a responder it authorised.
    let mut signed_by = None;
    match verify_with(issuer, &signature_oid, tbs.raw, signature) {
        Ok(()) => signed_by = Some(issuer.subject_text.clone()),
        Err(SigError::Unsupported(what)) => {
            return err(format!(
                "the response is signed with {what}, which is not implemented"
            ))
        }
        Err(_) => {}
    }
    let produced_at;
    let mut data = tbs.reader();
    if data.peek_tag() == Some(0xa0) {
        data.any().map_err(malformed)?; // version
    }
    data.any().map_err(malformed)?; // responderID
    {
        let produced = data
            .expect(TAG_GENERALIZED_TIME, "producedAt")
            .map_err(malformed)?;
        produced_at = generalized(&produced, "producedAt")?;
    }
    if signed_by.is_none() {
        if let Some(certs) = basic_fields.optional(0xa0).map_err(malformed)? {
            let list = certs
                .reader()
                .expect(TAG_SEQUENCE, "certs")
                .map_err(malformed)?;
            let mut reader = list.reader();
            while let Ok(der) = reader.expect(TAG_SEQUENCE, "certificate") {
                let Ok(responder) = Certificate::parse(der.raw) else {
                    continue;
                };
                let delegated = responder.issuer == issuer.subject
                    && responder.is_ocsp_signer()
                    && responder.valid_at(produced_at)
                    && responder.verify_signed_with(&issuer.spki).is_ok();
                if delegated && verify_with(&responder, &signature_oid, tbs.raw, signature).is_ok()
                {
                    signed_by = Some(responder.subject_text.clone());
                    break;
                }
            }
        }
    }
    let Some(signed_by) = signed_by else {
        return err(
            "the response is not signed by the issuer of the certificate, nor by a responder \
             the issuer authorised",
        );
    };

    // The answer about this certificate.
    let responses = data.expect(TAG_SEQUENCE, "responses").map_err(malformed)?;
    let mut reader = responses.reader();
    while let Ok(single) = reader.expect(TAG_SEQUENCE, "SingleResponse") {
        let mut single_fields = single.reader();
        let cert_id = single_fields
            .expect(TAG_SEQUENCE, "certID")
            .map_err(malformed)?;
        let mut id = cert_id.reader();
        let hash_oid = oid_to_string(
            id.expect(TAG_SEQUENCE, "hashAlgorithm")
                .and_then(|t| t.reader().expect(TAG_OID, "hashAlgorithm"))
                .map_err(malformed)?
                .content,
        );
        let name_hash = id
            .expect(TAG_OCTET_STRING, "issuerNameHash")
            .map_err(malformed)?;
        let key_hash = id
            .expect(TAG_OCTET_STRING, "issuerKeyHash")
            .map_err(malformed)?;
        let serial = id.expect(TAG_INTEGER, "serialNumber").map_err(malformed)?;
        let hash: fn(&[u8]) -> Vec<u8> = match hash_oid.as_str() {
            OID_SHA1 => sha1,
            OID_SHA256 => |d| sig::Digest::Sha256.hash(d),
            _ => continue,
        };
        if integer_magnitude(serial.content) != cert.serial.as_slice()
            || name_hash.content != hash(&cert.issuer).as_slice()
            || key_hash.content != hash(issuer_key_bytes(issuer)?).as_slice()
        {
            continue;
        }
        let state = single_fields.any().map_err(malformed)?;
        let status = match state.tag {
            0x80 => RevocationStatus::Good,
            0xa1 => {
                let mut revoked = state.reader();
                let at = revoked
                    .expect(TAG_GENERALIZED_TIME, "revocationTime")
                    .map_err(malformed)?;
                let reason = revoked
                    .optional(0xa0)
                    .map_err(malformed)?
                    .and_then(|t| t.reader().expect(TAG_ENUMERATED, "reason").ok())
                    .and_then(|t| t.content.first().copied());
                RevocationStatus::Revoked {
                    at_unix: generalized(&at, "revocationTime")?,
                    reason,
                }
            }
            0x82 => RevocationStatus::Unknown,
            other => return err(format!("malformed: certStatus tag 0x{other:02x}")),
        };
        let this_update = single_fields
            .expect(TAG_GENERALIZED_TIME, "thisUpdate")
            .map_err(malformed)?;
        let next_update = match single_fields.optional(0xa0).map_err(malformed)? {
            Some(wrapper) => Some(generalized(
                &wrapper
                    .reader()
                    .expect(TAG_GENERALIZED_TIME, "nextUpdate")
                    .map_err(malformed)?,
                "nextUpdate",
            )?),
            None => None,
        };
        return Ok(RevocationEvidence {
            status,
            source: "ocsp",
            produced_unix: produced_at,
            this_update_unix: generalized(&this_update, "thisUpdate")?,
            next_update_unix: next_update,
            signed_by,
        });
    }
    err("the response says nothing about this certificate")
}

/// Judge a CRL (DER `CertificateList`) about `cert`, issued by `issuer`.
pub fn check_crl(
    crl: &[u8],
    cert: &Certificate,
    issuer: &Certificate,
) -> Result<RevocationEvidence, RevocationError> {
    use x509_cert::der::{Decode as _, Encode as _};

    let parsed = <x509_cert::crl::CertificateList>::from_der(crl)
        .map_err(|e| RevocationError(format!("malformed: not a CRL: {e}")))?;
    let mut outer = Reader::new(crl);
    let list = outer
        .expect(TAG_SEQUENCE, "CertificateList")
        .map_err(malformed)?;
    let mut fields = list.reader();
    let tbs = fields
        .expect(TAG_SEQUENCE, "tbsCertList")
        .map_err(malformed)?;
    let (signature_oid, signature) = signature_parts(&mut fields)?;

    let crl_issuer = parsed
        .tbs_cert_list
        .issuer
        .to_der()
        .map_err(|e| RevocationError(format!("malformed: CRL issuer: {e}")))?;
    if crl_issuer != issuer.subject || cert.issuer != issuer.subject {
        return err("the CRL is not issued by the issuer of the certificate");
    }
    match verify_with(issuer, &signature_oid, tbs.raw, signature) {
        Ok(()) => {}
        Err(SigError::Unsupported(what)) => {
            return err(format!(
                "the CRL is signed with {what}, which is not implemented"
            ))
        }
        Err(e) => return err(format!("the CRL is not signed by the issuer: {e}")),
    }
    let seconds = |t: &x509_cert::time::Time| {
        i64::try_from(t.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
    };
    let this_update = seconds(&parsed.tbs_cert_list.this_update);
    let mut status = RevocationStatus::Good;
    for revoked in parsed.tbs_cert_list.revoked_certificates.iter().flatten() {
        if integer_magnitude(revoked.serial_number.as_bytes()) == cert.serial.as_slice() {
            status = RevocationStatus::Revoked {
                at_unix: seconds(&revoked.revocation_date),
                reason: None,
            };
            break;
        }
    }
    Ok(RevocationEvidence {
        status,
        source: "crl",
        produced_unix: this_update,
        this_update_unix: this_update,
        next_update_unix: parsed.tbs_cert_list.next_update.as_ref().map(seconds),
        signed_by: issuer.subject_text.clone(),
    })
}
