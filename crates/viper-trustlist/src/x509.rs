// SPDX-License-Identifier: Apache-2.0
//! The parts of an X.509 certificate the checks of this crate need.

use x509_cert::der::{Decode as _, Encode as _};

use crate::{
    der::{oid_to_string, Reader, TAG_BIT_STRING, TAG_OID, TAG_SEQUENCE},
    sig::{self, SigError},
};

const OID_QC_STATEMENTS: &str = "1.3.6.1.5.5.7.1.3";
const OID_QCS_COMPLIANCE: &str = "0.4.0.1862.1.1";
const OID_AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";
const OID_AD_OCSP: &str = "1.3.6.1.5.5.7.48.1";
const OID_CRL_DISTRIBUTION_POINTS: &str = "2.5.29.31";
const OID_EXTENDED_KEY_USAGE: &str = "2.5.29.37";
const OID_KP_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
/// `[6] IMPLICIT IA5String`: a URI in a `GeneralName`.
const TAG_GENERAL_NAME_URI: u8 = 0x86;

/// A certificate, parsed once.
#[derive(Debug, Clone)]
pub struct Certificate {
    pub der: Vec<u8>,
    /// `tbsCertificate`, tag and length included: what the issuer signed.
    tbs: Vec<u8>,
    signature_oid: String,
    signature: Vec<u8>,
    /// DER of the issuer name.
    pub issuer: Vec<u8>,
    /// DER of the subject name.
    pub subject: Vec<u8>,
    /// DER of the `SubjectPublicKeyInfo`.
    pub spki: Vec<u8>,
    /// Serial number, without leading zero bytes.
    pub serial: Vec<u8>,
    pub subject_text: String,
    pub issuer_text: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub is_ca: bool,
    /// `(extension OID, extension value)`.
    extensions: Vec<(String, Vec<u8>)>,
}

impl Certificate {
    pub fn parse(der: &[u8]) -> Result<Self, String> {
        let parsed = x509_cert::Certificate::from_der(der)
            .map_err(|e| format!("not an X.509 certificate: {e}"))?;
        let mut outer = Reader::new(der);
        let cert = outer.expect(TAG_SEQUENCE, "certificate")?;
        let mut fields = cert.reader();
        let tbs = fields.expect(TAG_SEQUENCE, "tbsCertificate")?;
        let algorithm = fields.expect(TAG_SEQUENCE, "signature algorithm")?;
        let signature_oid = sig::algorithm_name(algorithm.content)?;
        let signature = fields
            .expect(TAG_BIT_STRING, "signature")?
            .bit_string_bytes()?
            .to_vec();

        let tbs_parsed = parsed.tbs_certificate();
        let encode = |what: &str, r: x509_cert::der::Result<Vec<u8>>| {
            r.map_err(|e| format!("certificate {what}: {e}"))
        };
        let validity = tbs_parsed.validity();
        let seconds = |d: core::time::Duration| i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
        let is_ca = tbs_parsed
            .get_extension::<x509_cert::ext::pkix::BasicConstraints>()
            .ok()
            .flatten()
            .is_some_and(|(_, constraints)| constraints.ca);
        let extensions = tbs_parsed
            .extensions()
            .map(|list| {
                list.iter()
                    .map(|e| (e.extn_id.to_string(), e.extn_value.as_bytes().to_vec()))
                    .collect()
            })
            .unwrap_or_default();
        let serial = tbs_parsed.serial_number().as_bytes();
        Ok(Self {
            der: der.to_vec(),
            tbs: tbs.raw.to_vec(),
            signature_oid,
            signature,
            issuer: encode("issuer", tbs_parsed.issuer().to_der())?,
            subject: encode("subject", tbs_parsed.subject().to_der())?,
            spki: encode("public key", tbs_parsed.subject_public_key_info().to_der())?,
            serial: crate::der::integer_magnitude(serial).to_vec(),
            subject_text: tbs_parsed.subject().to_string(),
            issuer_text: tbs_parsed.issuer().to_string(),
            not_before_unix: seconds(validity.not_before.to_unix_duration()),
            not_after_unix: seconds(validity.not_after.to_unix_duration()),
            is_ca,
            extensions,
        })
    }

    pub fn sha256(&self) -> String {
        crate::hex(&sig::Digest::Sha256.hash(&self.der))
    }

    pub fn serial_hex(&self) -> String {
        crate::hex(&self.serial)
    }

    pub fn valid_at(&self, unix: i64) -> bool {
        self.not_before_unix <= unix && unix <= self.not_after_unix
    }

    pub fn is_self_issued(&self) -> bool {
        self.issuer == self.subject
    }

    fn extension(&self, oid: &str) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(id, _)| id == oid)
            .map(|(_, value)| value.as_slice())
    }

    /// This certificate carries a signature of the key in `issuer_spki`.
    /// Names are not compared here.
    pub fn verify_signed_with(&self, issuer_spki: &[u8]) -> Result<String, SigError> {
        let (scheme, digest) = sig::x509_algorithm(&self.signature_oid)?;
        sig::verify(issuer_spki, scheme, digest, &self.tbs, &self.signature)
    }

    /// The certificate states it is a qualified certificate
    /// (`id-etsi-qcs-QcCompliance` in `qcStatements`).
    pub fn claims_qualified(&self) -> bool {
        let Some(value) = self.extension(OID_QC_STATEMENTS) else {
            return false;
        };
        let Ok(statements) = Reader::new(value).expect(TAG_SEQUENCE, "qcStatements") else {
            return false;
        };
        let mut reader = statements.reader();
        while let Ok(statement) = reader.expect(TAG_SEQUENCE, "QCStatement") {
            if let Ok(id) = statement.reader().expect(TAG_OID, "statementId") {
                if oid_to_string(id.content) == OID_QCS_COMPLIANCE {
                    return true;
                }
            }
        }
        false
    }

    /// The certificate may sign OCSP responses for its issuer.
    pub fn is_ocsp_signer(&self) -> bool {
        let Some(value) = self.extension(OID_EXTENDED_KEY_USAGE) else {
            return false;
        };
        let Ok(usages) = Reader::new(value).expect(TAG_SEQUENCE, "extKeyUsage") else {
            return false;
        };
        let mut reader = usages.reader();
        while let Ok(usage) = reader.expect(TAG_OID, "KeyPurposeId") {
            if oid_to_string(usage.content) == OID_KP_OCSP_SIGNING {
                return true;
            }
        }
        false
    }

    /// OCSP responder addresses (`authorityInfoAccess`), `http(s)` only.
    pub fn ocsp_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Some(value) = self.extension(OID_AUTHORITY_INFO_ACCESS) else {
            return out;
        };
        let Ok(list) = Reader::new(value).expect(TAG_SEQUENCE, "authorityInfoAccess") else {
            return out;
        };
        let mut reader = list.reader();
        while let Ok(description) = reader.expect(TAG_SEQUENCE, "AccessDescription") {
            let mut fields = description.reader();
            let Ok(method) = fields.expect(TAG_OID, "accessMethod") else {
                continue;
            };
            if oid_to_string(method.content) != OID_AD_OCSP {
                continue;
            }
            if let Ok(location) = fields.expect(TAG_GENERAL_NAME_URI, "accessLocation") {
                push_http_url(location.content, &mut out);
            }
        }
        out
    }

    /// CRL addresses (`cRLDistributionPoints`), `http(s)` only.
    pub fn crl_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(value) = self.extension(OID_CRL_DISTRIBUTION_POINTS) {
            collect_uris(value, 0, &mut out);
        }
        out
    }
}

fn push_http_url(bytes: &[u8], out: &mut Vec<String>) {
    if let Ok(url) = std::str::from_utf8(bytes) {
        let lower = url.to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && !out.iter().any(|u| u == url)
        {
            out.push(url.to_string());
        }
    }
}

/// Every URI general name in a nest of constructed elements.
fn collect_uris(data: &[u8], depth: u8, out: &mut Vec<String>) {
    if depth > 8 {
        return;
    }
    let mut reader = Reader::new(data);
    while let Ok(tlv) = reader.any() {
        if tlv.tag == TAG_GENERAL_NAME_URI {
            push_http_url(tlv.content, out);
        } else if tlv.tag & 0x20 != 0 {
            collect_uris(tlv.content, depth + 1, out);
        }
    }
}
