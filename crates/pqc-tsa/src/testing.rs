// SPDX-License-Identifier: Apache-2.0
//! A toy time-stamping authority for tests. **Never for production**: its
//! key comes from a seed in the test source and its certificate is
//! self-signed.
//!
//! It answers an RFC 3161 request the way a real authority does — a
//! `TimeStampResp` holding a CMS `SignedData` over a `TSTInfo`, signed with
//! ECDSA P-256 / SHA-256, with its certificate inside — so the crates that
//! consume tokens can be tested end to end without a network.

use p256::ecdsa::signature::Signer as _;

use crate::der::{Reader, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE};
use crate::token::{sha256, OID_CURVE_P256, OID_ECDSA_SHA256, OID_EC_PUBLIC_KEY, OID_SHA256};
use crate::{
    der_boolean, der_integer_u64, der_null, der_object_identifier, der_octet_string, der_sequence,
    der_tag,
};

/// The CMS signed-data content type.
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_TST_INFO: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const OID_ATTR_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_ATTR_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_ATTR_SIGNING_CERT_V2: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
];
/// X.520 `commonName`.
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
/// The `extKeyUsage` certificate extension.
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_KP_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];
/// A policy under the example arc of RFC 5612 (private enterprise 32473).
const OID_TEST_POLICY: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x81, 0xfd, 0x59, 0x01];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    der_tag(tag, content, &mut out);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    der_sequence(&parts.concat(), &mut out);
    out
}

fn oid(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    der_object_identifier(content, &mut out);
    out
}

fn int(n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    der_integer_u64(n, &mut out);
    out
}

fn octets(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    der_octet_string(bytes, &mut out);
    out
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(bytes);
    tlv(0x03, &content)
}

fn two_digits(n: u64) -> String {
    format!("{n:02}")
}

/// `YYYYMMDDhhmmssZ` of a Unix time.
fn generalized_time_text(unix: u64) -> String {
    let days = unix / 86_400;
    let rem = unix % 86_400;
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}{}{}{}{}{}Z",
        two_digits(month),
        two_digits(day),
        two_digits(rem / 3_600),
        two_digits(rem % 3_600 / 60),
        two_digits(rem % 60)
    )
}

/// A time-stamping authority with a fixed key.
pub struct TestTsa {
    key: p256::ecdsa::SigningKey,
    certificate: Vec<u8>,
}

impl TestTsa {
    /// An authority whose key is `seed` (a P-256 scalar: any 32 bytes that
    /// are not zero and are below the group order) and whose certificate
    /// names `common_name`. `None` when the seed is not a valid scalar.
    pub fn new(seed: &[u8; 32], common_name: &str) -> Option<Self> {
        let key = p256::ecdsa::SigningKey::from_slice(seed).ok()?;
        let sig_alg = seq(&[&oid(OID_ECDSA_SHA256)]);
        let name = seq(&[&tlv(
            0x31,
            &seq(&[&oid(OID_COMMON_NAME), &tlv(0x0c, common_name.as_bytes())]),
        )]);
        // Valid from 2020 to the end of 2049 (UTCTime).
        let validity = seq(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"491231235959Z")]);
        let point = key.verifying_key().to_sec1_point(false);
        let spki = seq(&[
            &seq(&[&oid(OID_EC_PUBLIC_KEY), &oid(OID_CURVE_P256)]),
            &bit_string(point.as_bytes()),
        ]);
        let mut critical = Vec::new();
        der_boolean(true, &mut critical);
        let extensions = tlv(
            0xa3,
            &seq(&[&seq(&[
                &oid(OID_EXT_KEY_USAGE),
                &critical,
                &octets(&seq(&[&oid(OID_KP_TIME_STAMPING)])),
            ])]),
        );
        let tbs = seq(&[
            &tlv(0xa0, &int(2)),
            &int(1),
            &sig_alg,
            &name,
            &validity,
            &name,
            &spki,
            &extensions,
        ]);
        let signature: p256::ecdsa::DerSignature = key.sign(&tbs);
        let certificate = seq(&[&tbs, &sig_alg, &bit_string(signature.as_bytes())]);
        Some(Self { key, certificate })
    }

    /// The self-signed certificate of this authority, DER.
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate
    }

    /// A granted `TimeStampResp` over a SHA-256 digest, stating `gen_time`.
    pub fn stamp(&self, digest: &[u8; 32], gen_time_unix: u64) -> Vec<u8> {
        let mut sha256_alg_body = oid(OID_SHA256);
        der_null(&mut sha256_alg_body);
        let sha256_alg = tlv(TAG_SEQUENCE, &sha256_alg_body);

        // The serial is derived from what is stamped: distinct tokens,
        // deterministic tests.
        let mut serial_seed = digest.to_vec();
        serial_seed.extend_from_slice(&gen_time_unix.to_be_bytes());
        let serial = u64::from_be_bytes(
            sha256(&serial_seed)
                .first_chunk::<8>()
                .copied()
                .unwrap_or([1; 8]),
        ) >> 1;
        let tst_info = seq(&[
            &int(1),
            &oid(OID_TEST_POLICY),
            &seq(&[&sha256_alg, &octets(digest)]),
            &int(serial),
            &tlv(0x18, generalized_time_text(gen_time_unix).as_bytes()),
        ]);

        let attribute = |attr: &[u8], value: &[u8]| seq(&[&oid(attr), &tlv(0x31, value)]);
        let mut attributes = [
            attribute(OID_ATTR_CONTENT_TYPE, &oid(OID_TST_INFO)),
            attribute(OID_ATTR_MESSAGE_DIGEST, &octets(&sha256(&tst_info))),
            // SigningCertificateV2 { certs { ESSCertIDv2 { certHash } } }, SHA-256 by default.
            attribute(
                OID_ATTR_SIGNING_CERT_V2,
                &seq(&[&seq(&[&seq(&[&octets(&sha256(&self.certificate))])])]),
            ),
        ];
        // DER orders the elements of a SET OF by their encoding.
        attributes.sort();
        let attributes = attributes.concat();
        let signature: p256::ecdsa::DerSignature = self.key.sign(&tlv(0x31, &attributes));

        // The signer is named by issuer and serial of the certificate.
        let mut cert_reader = Reader::new(&self.certificate);
        let issuer = cert_reader
            .any()
            .ok()
            .and_then(|cert| cert.reader().any().ok())
            .and_then(|tbs| {
                let mut r = tbs.reader();
                r.any().ok()?; // version
                r.expect(TAG_INTEGER, "serial").ok()?;
                r.any().ok()?; // signature algorithm
                Some(r.any().ok()?.raw.to_vec())
            })
            .unwrap_or_default();
        let signer_info = seq(&[
            &int(1),
            &seq(&[&issuer, &int(1)]),
            &sha256_alg,
            &tlv(0xa0, &attributes),
            &seq(&[&oid(OID_ECDSA_SHA256)]),
            &octets(signature.as_bytes()),
        ]);
        let signed_data = seq(&[
            &int(3),
            &tlv(0x31, &sha256_alg),
            &seq(&[&oid(OID_TST_INFO), &tlv(0xa0, &octets(&tst_info))]),
            &tlv(0xa0, &self.certificate),
            &tlv(0x31, &signer_info),
        ]);
        let token = seq(&[&oid(OID_SIGNED_DATA), &tlv(0xa0, &signed_data)]);
        // TimeStampResp { status PKIStatusInfo { granted(0) }, timeStampToken }
        seq(&[&seq(&[&int(0)]), &token])
    }

    /// Answer a `TimeStampReq` (SHA-256 imprint) as [`Self::stamp`] does.
    pub fn respond(&self, request_der: &[u8], gen_time_unix: u64) -> Result<Vec<u8>, String> {
        let mut outer = Reader::new(request_der);
        let request = outer.expect(TAG_SEQUENCE, "TimeStampReq")?;
        let mut r = request.reader();
        r.expect(TAG_INTEGER, "version")?;
        let imprint = r.expect(TAG_SEQUENCE, "messageImprint")?;
        let mut m = imprint.reader();
        let alg = m.expect(TAG_SEQUENCE, "hashAlgorithm")?;
        if alg.reader().any()?.content != OID_SHA256 {
            return Err("the test authority stamps SHA-256 digests only".to_string());
        }
        let digest: [u8; 32] = m
            .expect(TAG_OCTET_STRING, "hashedMessage")?
            .content
            .try_into()
            .map_err(|_| "the digest is not 32 bytes".to_string())?;
        Ok(self.stamp(&digest, gen_time_unix))
    }
}

/// A `TimeStampResp` that refuses: status `rejection` (2) with a text.
pub fn rejection(text: &str) -> Vec<u8> {
    seq(&[&seq(&[&int(2), &seq(&[&tlv(0x0c, text.as_bytes())])])])
}
