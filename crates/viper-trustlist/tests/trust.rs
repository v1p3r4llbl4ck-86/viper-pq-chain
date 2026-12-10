// SPDX-License-Identifier: Apache-2.0
//! The trusted lists end to end, on generated fixtures
//! (`fixtures/generate.py`): a toy list of the lists, the toy list of the
//! territory XX, toy services and signers. No network.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use viper_trustlist::{
    chain::TrustLevel,
    pem_certificates,
    revocation::{check_crl, check_ocsp_response, ocsp_request, RevocationStatus},
    time::parse_xs_datetime,
    x509::Certificate,
    xmldsig::XmlSigError,
    TrustError, TrustStore,
};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/", $name)).as_slice()
    };
}

const LOTL: &[u8] = fixture!("lotl.xml");
const LOTL_NEXT: &[u8] = fixture!("lotl-next.xml");
const TSL_XX: &[u8] = fixture!("tsl-xx.xml");
const QCA: &[u8] = fixture!("qca.der");
const QCA_SUB: &[u8] = fixture!("qca-sub.der");

fn pins() -> Vec<Vec<u8>> {
    pem_certificates(include_str!("fixtures/lotl-signer.pem"))
}

fn store() -> TrustStore {
    let mut store = TrustStore::open(LOTL, &pins()).expect("list of the lists");
    store.add_list("XX", TSL_XX).expect("list of XX");
    store
}

fn at(text: &str) -> i64 {
    parse_xs_datetime(text).expect("time")
}

fn cert(der: &[u8]) -> Certificate {
    Certificate::parse(der).expect("certificate")
}

const SIGNED: &str = "2026-11-30T10:00:00Z";

#[test]
fn the_lists_verify_and_say_what_they_are() {
    let store = store();
    let lotl = store.lotl_record();
    assert_eq!((lotl.territory.as_str(), lotl.sequence_number), ("EU", 1));
    assert_eq!(lotl.issued_unix, at("2026-12-01T09:00:00Z"));
    assert_eq!(lotl.next_update_unix, Some(at("2027-06-01T00:00:00Z")));
    assert_eq!(lotl.signature_algorithm, "RSA PKCS#1 v1.5 with SHA-512");
    assert_eq!(store.lotl().scheme.operator, "Test scheme operator & sons");
    assert_eq!(store.lotl().territories(), ["XX", "YY"]);
    assert_eq!(
        store.location_of("xx"),
        Some("https://lists.fixtures.invalid/tsl-xx.xml")
    );
    let records: Vec<_> = store.list_records().collect();
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].territory.as_str(), records[0].sequence_number),
        ("XX", 42)
    );
    assert_eq!(records[0].signature_algorithm, "ECDSA P-256 with SHA-256");
    assert_eq!(records[0].sha256.len(), 64);
}

#[test]
fn a_list_of_the_lists_from_an_unexpected_signer_is_refused() {
    // Without the pin.
    let err = TrustStore::open(LOTL, &[]).expect_err("no pin");
    assert!(matches!(
        err,
        TrustError::Signature(XmlSigError::SignerNotAllowed { .. })
    ));
    // The built-in pins are those of the real list, not of this one.
    assert!(TrustStore::open(LOTL, &viper_trustlist::eu_lotl_pins()).is_err());
    assert!(viper_trustlist::eu_lotl_pins().len() >= 2);
    // The next list is signed with a certificate the first one announced.
    assert!(TrustStore::open(LOTL_NEXT, &pins()).is_err());
    let announced = TrustStore::open(LOTL, &pins())
        .expect("first")
        .lotl()
        .announced_own_signers();
    assert_eq!(announced.len(), 2);
    let next = TrustStore::open(LOTL_NEXT, &announced).expect("next");
    assert_eq!(next.lotl_record().sequence_number, 2);
    // A member state list is not a list of the lists.
    let tsl_signer = store()
        .lotl()
        .pointer_to("XX")
        .expect("pointer")
        .certificates
        .clone();
    assert!(matches!(
        TrustStore::open(TSL_XX, &tsl_signer),
        Err(TrustError::Mismatch(_))
    ));
}

#[test]
fn a_changed_list_is_refused() {
    let text = String::from_utf8(TSL_XX.to_vec()).expect("utf8");
    let mut store = TrustStore::open(LOTL, &pins()).expect("list of the lists");

    // One service status changed.
    let changed = text.replacen("Svcstatus/withdrawn", "Svcstatus/granted", 1);
    assert_ne!(changed, text);
    assert!(matches!(
        store.add_list("XX", changed.as_bytes()),
        Err(TrustError::Signature(XmlSigError::DigestMismatch(_)))
    ));
    // An element added after the signature.
    let appended = text.replacen(
        "</TrustServiceStatusList>",
        "<Extra xmlns=\"\">x</Extra></TrustServiceStatusList>",
        1,
    );
    assert!(matches!(
        store.add_list("XX", appended.as_bytes()),
        Err(TrustError::Signature(XmlSigError::DigestMismatch(_)))
    ));
    // The signed properties changed.
    let props = text.replacen("2026-12-01T10:00:00Z", "2026-12-01T10:00:01Z", 1);
    assert_ne!(props, text);
    assert!(matches!(
        store.add_list("XX", props.as_bytes()),
        Err(TrustError::Signature(XmlSigError::DigestMismatch(_)))
    ));
    // A digest in SignedInfo replaced by the right one for changed content
    // would need a new signature: flip one bit of the signature value.
    let value_at = text.find("<ds:SignatureValue>\n").expect("value") + 20;
    let mut flipped = text.clone().into_bytes();
    flipped[value_at + 10] = if flipped[value_at + 10] == b'A' {
        b'B'
    } else {
        b'A'
    };
    assert!(matches!(
        store.add_list("XX", &flipped),
        Err(TrustError::Signature(
            XmlSigError::BadSignature(_) | XmlSigError::Malformed(_)
        ))
    ));
    // Insignificant changes outside the canonical form do not matter:
    // attribute quotes and the XML declaration.
    let cosmetic = text.replacen("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n", "", 1);
    assert!(store.add_list("XX", cosmetic.as_bytes()).is_ok());
    // A DTD is refused before anything is read.
    let dtd = text.replacen("?>\n", "?>\n<!DOCTYPE x [<!ENTITY e \"x\">]>\n", 1);
    assert!(matches!(
        store.add_list("XX", dtd.as_bytes()),
        Err(TrustError::Xml(_))
    ));
    // No signature at all.
    let start = text.find("<ds:Signature ").expect("start");
    let end = text.find("</ds:Signature>").expect("end") + "</ds:Signature>".len();
    let unsigned = format!("{}{}", &text[..start], &text[end..]);
    assert!(matches!(
        store.add_list("XX", unsigned.as_bytes()),
        Err(TrustError::Signature(XmlSigError::NoSignature(_)))
    ));
}

#[test]
fn a_list_signed_by_someone_else_or_for_another_territory_is_refused() {
    let mut store = TrustStore::open(LOTL, &pins()).expect("list of the lists");
    // A valid signature, of a certificate the list of the lists does not
    // name for XX.
    assert!(matches!(
        store.add_list("XX", fixture!("tsl-xx-stranger.xml")),
        Err(TrustError::Signature(XmlSigError::SignerNotAllowed { .. }))
    ));
    // The signer of YY cannot publish a list for XX under the name of YY.
    assert!(matches!(
        store.add_list("YY", fixture!("tsl-yy-says-xx.xml")),
        Err(TrustError::Mismatch(_))
    ));
    assert!(matches!(
        store.add_list("ZZ", TSL_XX),
        Err(TrustError::Mismatch(_))
    ));
    assert!(!store.has_list("XX"));
    assert_eq!(
        store
            .evaluate(fixture!("signer-direct.der"), &[], at(SIGNED))
            .level,
        TrustLevel::NotTrusted
    );
}

#[test]
fn a_qualified_signer_is_found_through_the_certificates_of_the_signature() {
    let store = store();
    let signer = fixture!("signer-qualified.der");
    let outcome = store.evaluate(signer, &[QCA_SUB.to_vec()], at(SIGNED));
    assert_eq!(outcome.level, TrustLevel::Qualified, "{}", outcome.reason);
    assert!(outcome.signer_claims_qualified);
    assert_eq!(outcome.path.len(), 2);
    assert_eq!(outcome.signer_issuer.as_deref(), Some(QCA_SUB));
    let service = outcome.service.expect("service");
    assert_eq!(service.territory, "XX");
    assert_eq!(service.list_sequence_number, 42);
    assert_eq!(service.name, "Test qualified certificates");
    assert_eq!(service.provider, "Test provider");
    assert_eq!(service.state_at_time.expect("state").status(), "granted");

    // Without the intermediate certificate there is no path.
    let outcome = store.evaluate(signer, &[], at(SIGNED));
    assert_eq!(outcome.level, TrustLevel::NotTrusted);
    assert!(outcome.service.is_none());
    // Unrelated and unreadable certificates beside it change nothing.
    let pool = vec![
        b"junk".to_vec(),
        fixture!("rogue-ca.der").to_vec(),
        QCA_SUB.to_vec(),
    ];
    assert_eq!(
        store.evaluate(signer, &pool, at(SIGNED)).level,
        TrustLevel::Qualified
    );
}

#[test]
fn the_status_of_the_service_is_read_at_the_time_asked() {
    let store = store();
    let signer = fixture!("signer-direct.der");
    // Issued by the qualified CA, without the qualified statement.
    let outcome = store.evaluate(signer, &[], at(SIGNED));
    assert_eq!(outcome.level, TrustLevel::Trusted, "{}", outcome.reason);
    assert_eq!(outcome.signer_issuer.as_deref(), Some(QCA));

    let revoked = fixture!("signer-revoked.der");
    assert_eq!(
        store.evaluate(revoked, &[], at(SIGNED)).level,
        TrustLevel::Qualified
    );
    // Certificates are valid from 2024: an earlier time is outside validity,
    // and the service history is still read.
    let early = store.evaluate(revoked, &[], at("2020-06-01T00:00:00Z"));
    assert_eq!(
        early.level,
        TrustLevel::ServiceNotApproved,
        "{}",
        early.reason
    );
    assert_eq!(
        early
            .service
            .expect("service")
            .state_at_time
            .expect("state")
            .status(),
        "withdrawn"
    );
    let supervised = store.evaluate(revoked, &[], at("2016-06-01T00:00:00Z"));
    assert_eq!(supervised.level, TrustLevel::OutsideValidity);
    let before_listing = store.evaluate(revoked, &[], at("2010-06-01T00:00:00Z"));
    assert_eq!(before_listing.level, TrustLevel::ServiceNotApproved);
    assert!(before_listing
        .service
        .expect("service")
        .state_at_time
        .is_none());

    // A service withdrawn in 2025: fine before, not after.
    let withdrawn = fixture!("signer-withdrawn.der");
    assert_eq!(
        store
            .evaluate(withdrawn, &[], at("2025-01-01T00:00:00Z"))
            .level,
        TrustLevel::Qualified
    );
    let after = store.evaluate(withdrawn, &[], at(SIGNED));
    assert_eq!(after.level, TrustLevel::ServiceNotApproved);
    assert!(after.reason.contains("withdrawn"), "{}", after.reason);

    // An expired signer certificate.
    let expired = fixture!("signer-expired.der");
    assert_eq!(
        store
            .evaluate(expired, &[], at("2024-06-01T00:00:00Z"))
            .level,
        TrustLevel::Qualified
    );
    assert_eq!(
        store.evaluate(expired, &[], at(SIGNED)).level,
        TrustLevel::OutsideValidity
    );
}

#[test]
fn a_listed_service_that_is_not_qualified_is_only_trusted() {
    let store = store();
    // The certificate says "qualified"; the service is not one for qualified
    // certificates: the list decides.
    let outcome = store.evaluate(fixture!("signer-plain.der"), &[], at(SIGNED));
    assert_eq!(outcome.level, TrustLevel::Trusted, "{}", outcome.reason);
    assert!(outcome.signer_claims_qualified);
    assert_eq!(
        outcome
            .service
            .expect("service")
            .state_at_time
            .expect("state")
            .status(),
        "recognisedatnationallevel"
    );
    // An elliptic-curve signer key under the qualified CA.
    assert_eq!(
        store
            .evaluate(fixture!("signer-ec.der"), &[], at(SIGNED))
            .level,
        TrustLevel::Qualified
    );
}

#[test]
fn nobody_gets_in_by_name() {
    let store = store();
    // A CA that is in no list, with its certificate beside the signature.
    let rogue_pool = vec![fixture!("rogue-ca.der").to_vec()];
    let outcome = store.evaluate(fixture!("signer-rogue.der"), &rogue_pool, at(SIGNED));
    assert_eq!(outcome.level, TrustLevel::NotTrusted);
    assert_eq!(outcome.path.len(), 2);
    assert!(
        outcome.reason.contains("Test Rogue CA"),
        "{}",
        outcome.reason
    );
    // A certificate that names the qualified CA as issuer and is signed by
    // another key, with a look-alike CA certificate beside it.
    let fake_pool = vec![fixture!("fake-qca.der").to_vec()];
    let outcome = store.evaluate(fixture!("signer-impostor.der"), &fake_pool, at(SIGNED));
    assert_eq!(outcome.level, TrustLevel::NotTrusted, "{}", outcome.reason);
    assert!(outcome.service.is_none());
    // Not a certificate.
    assert_eq!(
        store.evaluate(b"nothing", &[], at(SIGNED)).level,
        TrustLevel::NotTrusted
    );
    // The certificate of a listed service is that service (a time-stamping
    // unit is listed that way); it is not a qualified certificate.
    assert_eq!(
        store.evaluate(QCA, &[], at(SIGNED)).level,
        TrustLevel::Trusted
    );
}

#[test]
fn an_ocsp_answer_counts_when_the_issuer_stands_behind_it() {
    let qualified = cert(fixture!("signer-qualified.der"));
    let sub = cert(QCA_SUB);
    let qca = cert(QCA);

    // The request is the one another implementation builds.
    assert_eq!(
        ocsp_request(&qualified, &sub).expect("request"),
        fixture!("ocsp-request-qualified.der")
    );
    assert_eq!(qualified.ocsp_urls(), ["http://ocsp.fixtures.invalid/sub"]);
    assert!(qualified.crl_urls().is_empty());

    // Signed by a responder the issuer authorised.
    let good =
        check_ocsp_response(fixture!("ocsp-qualified-good.der"), &qualified, &sub).expect("good");
    assert_eq!(good.status, RevocationStatus::Good);
    assert_eq!(good.source, "ocsp");
    assert_eq!(good.this_update_unix, at("2026-12-01T12:00:00Z"));
    assert_eq!(good.next_update_unix, Some(at("2040-01-01T00:00:00Z")));
    let stale = check_ocsp_response(
        fixture!("ocsp-direct-stale.der"),
        &cert(fixture!("signer-direct.der")),
        &qca,
    )
    .expect("stale");
    assert_eq!(stale.next_update_unix, Some(at("2026-12-02T12:00:00Z")));
    assert!(
        good.signed_by.contains("Test OCSP responder"),
        "{}",
        good.signed_by
    );
    // The same answer is not an answer about another certificate, nor one
    // the root can be said to have issued.
    let direct = cert(fixture!("signer-direct.der"));
    assert!(check_ocsp_response(fixture!("ocsp-qualified-good.der"), &direct, &qca).is_err());
    assert!(check_ocsp_response(fixture!("ocsp-qualified-good.der"), &qualified, &qca).is_err());

    // Signed by the issuer itself.
    let good = check_ocsp_response(fixture!("ocsp-direct-good.der"), &direct, &qca).expect("good");
    assert_eq!(good.status, RevocationStatus::Good);
    assert!(good.signed_by.contains("Test Qualified CA"));

    let revoked = cert(fixture!("signer-revoked.der"));
    let answer =
        check_ocsp_response(fixture!("ocsp-revoked.der"), &revoked, &qca).expect("revoked");
    assert_eq!(
        answer.status,
        RevocationStatus::Revoked {
            at_unix: at("2026-06-01T08:00:00Z"),
            reason: Some(1)
        }
    );
    // "Good", signed by a CA that is not the issuer.
    let forged = check_ocsp_response(fixture!("ocsp-revoked-forged-good.der"), &revoked, &qca);
    assert!(forged
        .expect_err("forged")
        .0
        .contains("not signed by the issuer"));
    // A responder that does not answer, and bytes that are no response.
    assert!(
        check_ocsp_response(fixture!("ocsp-try-later.der"), &revoked, &qca)
            .expect_err("try later")
            .0
            .contains("tryLater")
    );
    assert!(check_ocsp_response(b"\x30\x03\x0a\x01", &revoked, &qca).is_err());
    let mut cut = fixture!("ocsp-revoked.der").to_vec();
    cut.truncate(cut.len() - 7);
    assert!(check_ocsp_response(&cut, &revoked, &qca).is_err());
    // One bit of the answer changed.
    let mut changed = fixture!("ocsp-direct-good.der").to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(check_ocsp_response(&changed, &direct, &qca).is_err());
}

#[test]
fn a_crl_counts_when_the_issuer_signed_it() {
    let qca = cert(QCA);
    let revoked = cert(fixture!("signer-revoked.der"));
    let direct = cert(fixture!("signer-direct.der"));
    assert_eq!(revoked.crl_urls(), ["http://crl.fixtures.invalid/qca.crl"]);

    let answer = check_crl(fixture!("qca.crl"), &revoked, &qca).expect("crl");
    assert_eq!(
        answer.status,
        RevocationStatus::Revoked {
            at_unix: at("2026-06-01T08:00:00Z"),
            reason: None
        }
    );
    assert_eq!(answer.source, "crl");
    assert_eq!(answer.next_update_unix, Some(at("2040-01-01T00:00:00Z")));
    assert_eq!(
        check_crl(fixture!("qca.crl"), &direct, &qca)
            .expect("crl")
            .status,
        RevocationStatus::Good
    );
    // An empty CRL under the name of the CA, signed with another key.
    assert!(check_crl(fixture!("qca-forged.crl"), &revoked, &qca).is_err());
    // The CRL of the root says nothing about a certificate of the sub CA.
    let qualified = cert(fixture!("signer-qualified.der"));
    assert!(check_crl(fixture!("qca.crl"), &qualified, &cert(QCA_SUB)).is_err());
    assert!(check_crl(b"junk", &revoked, &qca).is_err());
}

#[test]
fn certificates_say_what_they_claim() {
    assert!(cert(fixture!("signer-qualified.der")).claims_qualified());
    assert!(!cert(fixture!("signer-direct.der")).claims_qualified());
    assert!(cert(QCA).is_ca);
    assert!(!cert(fixture!("signer-direct.der")).is_ca);
    assert!(!cert(QCA).is_ocsp_signer());
    assert!(Certificate::parse(b"junk").is_err());
}

/// The real lists, when a copy is at hand:
/// `VIPER_TRUSTLIST_REAL_DIR=<dir with eu-lotl.xml and TSL-IT.xml>`.
/// The network test that fetches them is in `pqcd` (`renew_trust_network`).
#[test]
#[ignore = "needs a local copy of the real lists"]
fn the_real_lists_verify() {
    let dir = std::env::var("VIPER_TRUSTLIST_REAL_DIR").expect("VIPER_TRUSTLIST_REAL_DIR");
    let lotl = std::fs::read(format!("{dir}/eu-lotl.xml")).expect("eu-lotl.xml");
    let mut store = TrustStore::open(&lotl, &viper_trustlist::eu_lotl_pins()).expect("LOTL");
    println!("LOTL {:?}", store.lotl_record());
    println!("territories {:?}", store.lotl().territories());
    let it = std::fs::read(format!("{dir}/TSL-IT.xml")).expect("TSL-IT.xml");
    let record = store.add_list("IT", &it).expect("TSL-IT").clone();
    println!("IT {record:?}");
}

/// Some national lists, and the certificates of some trust services, are
/// signed with RSASSA-PSS, whose algorithm identifier names its hash and
/// salt length in its parameters.
#[test]
fn certificates_signed_with_rsassa_pss_verify() {
    let ca = cert(fixture!("pss-ca.der"));
    let leaf = cert(fixture!("pss-leaf.der"));
    assert_eq!(
        ca.verify_signed_with(&ca.spki).unwrap(),
        "RSASSA-PSS with SHA-256"
    );
    assert_eq!(
        leaf.verify_signed_with(&ca.spki).unwrap(),
        "RSASSA-PSS with SHA-384"
    );
    // Not by another key, and not once a signed byte has changed.
    assert!(leaf.verify_signed_with(&leaf.spki).is_err());
    let mut changed = fixture!("pss-leaf.der").to_vec();
    let serial_at = 15;
    changed[serial_at] ^= 0x01;
    assert!(Certificate::parse(&changed)
        .map_err(|_| ())
        .and_then(|c| c.verify_signed_with(&ca.spki).map_err(|_| ()))
        .is_err());
}
