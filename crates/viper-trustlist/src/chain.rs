// SPDX-License-Identifier: Apache-2.0
//! From a signer certificate to a trust service of a trusted list.
//!
//! The path is built upwards: the issuer of each certificate is looked for
//! first among the digital identities of the listed services (same subject
//! name, and the signature verifies with the listed key), then among the
//! certificates that came with the signature. The first listed service
//! reached ends the path; the root above it is not needed and not looked at.
//!
//! What is checked: every signature on the path; that every certificate of
//! the path was within its validity at the reference time; that an
//! intermediate certificate is a CA; the status of the service at the
//! reference time, from its history.
//!
//! What is not: name constraints, policy constraints, key usage, path
//! length, and the `Sie` qualifiers of the list (`QCWithSSCD`,
//! `QCForESig`, ...). "Qualified" here means: issued under a `CA/QC` service
//! that was approved at the reference time, to a certificate that states
//! `QcCompliance`. Whether the key sat in a qualified device is not decided.

use crate::{
    tsl::{Service, ServiceState, TrustList},
    x509::Certificate,
};

/// Longest path walked, signer included.
const MAX_PATH: usize = 8;

/// How far the path of a signer certificate reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLevel {
    /// A `CA/QC` service approved at the reference time, and a certificate
    /// that states it is qualified.
    Qualified,
    /// A listed service that was approved or nationally recognised at the
    /// reference time, without the conditions of `Qualified`.
    Trusted,
    /// A listed service whose status at the reference time was not an
    /// approved one (withdrawn, ceased, or not listed yet).
    ServiceNotApproved,
    /// The path is right and reaches an approved service, but a certificate
    /// on it was outside its validity at the reference time.
    OutsideValidity,
    /// No path to a listed service.
    NotTrusted,
    /// The path could not be checked: a certificate on it is signed with an
    /// algorithm this crate does not implement.
    NotChecked,
}

/// The service a path ends at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedService {
    pub territory: String,
    pub list_sequence_number: u64,
    pub provider: String,
    pub name: String,
    /// The state at the reference time; `None` before the service was listed.
    pub state_at_time: Option<ServiceState>,
    /// The state at the `notBefore` of the signer certificate.
    pub state_at_issuance: Option<ServiceState>,
    /// SHA-256 of the listed certificate that verified the path.
    pub identity_sha256: String,
}

/// A certificate of the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathCertificate {
    pub subject: String,
    pub serial: String,
    pub sha256: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
}

/// The outcome for one signer certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainOutcome {
    pub level: TrustLevel,
    /// One sentence a reader can act on.
    pub reason: String,
    /// The signer first, then each issuer found among the certificates that
    /// came with the signature.
    pub path: Vec<PathCertificate>,
    pub service: Option<MatchedService>,
    /// DER of the certificate that issued the signer certificate, when it
    /// was found: what a revocation check needs.
    pub signer_issuer: Option<Vec<u8>>,
    pub signer_claims_qualified: bool,
}

fn path_entry(cert: &Certificate) -> PathCertificate {
    PathCertificate {
        subject: cert.subject_text.clone(),
        serial: cert.serial_hex(),
        sha256: cert.sha256(),
        not_before_unix: cert.not_before_unix,
        not_after_unix: cert.not_after_unix,
    }
}

struct Anchor<'a> {
    list: &'a TrustList,
    service: &'a Service,
    identity: &'a [u8],
    identity_sha256: String,
}

/// How good a service is as the end of a path at `unix`: the best is kept.
fn rank(service: &Service, unix: i64) -> u8 {
    match service.state_at(unix) {
        Some(state) if state.is_approved() && state.is_ca_qc() => 4,
        Some(state) if state.is_approved() => 3,
        Some(state) if state.is_recognised_nationally() => 2,
        Some(_) => 1,
        None => 0,
    }
}

/// A listed service whose identity issued `cert`. `unsupported` is set when
/// a name matched and the signature could not be checked.
fn find_anchor<'a>(
    cert: &Certificate,
    lists: &[&'a TrustList],
    unix: i64,
    unsupported: &mut Option<String>,
) -> Option<Anchor<'a>> {
    let mut best: Option<(u8, Anchor<'a>)> = None;
    for list in lists {
        for service in &list.services {
            for identity in &service.identities {
                if identity.subject != cert.issuer {
                    continue;
                }
                match cert.verify_signed_with(&identity.spki) {
                    Ok(_) => {
                        let score = rank(service, unix);
                        if best.as_ref().is_none_or(|(s, _)| score > *s) {
                            best = Some((
                                score,
                                Anchor {
                                    list,
                                    service,
                                    identity: &identity.der,
                                    identity_sha256: crate::hex(
                                        &crate::sig::Digest::Sha256.hash(&identity.der),
                                    ),
                                },
                            ));
                        }
                    }
                    Err(crate::sig::SigError::Unsupported(what)) => *unsupported = Some(what),
                    Err(_) => {}
                }
            }
        }
    }
    best.map(|(_, anchor)| anchor)
}

/// Build and judge the path of `signer_der` at `unix`.
///
/// `extra` are the certificates that came with the signature (DER);
/// unreadable ones are skipped. `lists` are trusted lists whose signatures
/// the caller has verified.
pub fn evaluate(
    signer_der: &[u8],
    extra: &[Vec<u8>],
    lists: &[&TrustList],
    unix: i64,
) -> ChainOutcome {
    let not_trusted = |level, reason: String, path, signer_issuer, qualified| ChainOutcome {
        level,
        reason,
        path,
        service: None,
        signer_issuer,
        signer_claims_qualified: qualified,
    };
    let signer = match Certificate::parse(signer_der) {
        Ok(cert) => cert,
        Err(e) => {
            return not_trusted(
                TrustLevel::NotTrusted,
                format!("the signer certificate cannot be read: {e}"),
                Vec::new(),
                None,
                false,
            )
        }
    };
    let pool: Vec<Certificate> = extra
        .iter()
        .filter(|der| der.as_slice() != signer_der)
        .filter_map(|der| Certificate::parse(der).ok())
        .collect();
    let qualified_claim = signer.claims_qualified();

    let mut path = vec![path_entry(&signer)];
    let mut all_valid = signer.valid_at(unix);
    let mut signer_issuer: Option<Vec<u8>> = None;
    let mut unsupported: Option<String> = None;
    let mut current = signer.clone();
    loop {
        if let Some(anchor) = find_anchor(&current, lists, unix, &mut unsupported) {
            if path.len() == 1 {
                signer_issuer = Some(anchor.identity.to_vec());
            }
            let state_at_time = anchor.service.state_at(unix).cloned();
            let service = MatchedService {
                territory: anchor.list.scheme.territory.clone(),
                list_sequence_number: anchor.list.scheme.sequence_number,
                provider: anchor.service.provider.clone(),
                name: anchor.service.name.clone(),
                state_at_issuance: anchor.service.state_at(signer.not_before_unix).cloned(),
                state_at_time: state_at_time.clone(),
                identity_sha256: anchor.identity_sha256,
            };
            let (level, reason) = match &state_at_time {
                None => (
                    TrustLevel::ServiceNotApproved,
                    format!(
                        "the service \"{}\" was not listed yet at the reference time",
                        service.name
                    ),
                ),
                Some(state) if !state.is_approved() && !state.is_recognised_nationally() => (
                    TrustLevel::ServiceNotApproved,
                    format!(
                        "the service \"{}\" had status {} at the reference time",
                        service.name,
                        state.status()
                    ),
                ),
                Some(_) if !all_valid => (
                    TrustLevel::OutsideValidity,
                    "a certificate of the path was outside its validity at the reference time"
                        .to_string(),
                ),
                Some(state) if state.is_approved() && state.is_ca_qc() && qualified_claim => (
                    TrustLevel::Qualified,
                    format!(
                        "qualified certificate issued under the service \"{}\" ({}, {})",
                        service.name,
                        service.territory,
                        state.status()
                    ),
                ),
                Some(state) => (
                    TrustLevel::Trusted,
                    if state.is_ca_qc() && state.is_approved() {
                        format!(
                            "issued under the qualified service \"{}\" ({}), but the certificate \
                             does not state it is qualified",
                            service.name, service.territory
                        )
                    } else {
                        format!(
                            "issued under the listed service \"{}\" ({}, {}), which is not a \
                             service for qualified certificates",
                            service.name,
                            service.territory,
                            state.status()
                        )
                    },
                ),
            };
            return ChainOutcome {
                level,
                reason,
                path,
                service: Some(service),
                signer_issuer,
                signer_claims_qualified: qualified_claim,
            };
        }

        // Not issued by a listed service: one step up among the certificates
        // of the signature.
        if current.is_self_issued() || path.len() >= MAX_PATH {
            break;
        }
        let mut next = None;
        for candidate in &pool {
            if candidate.subject != current.issuer || !candidate.is_ca {
                continue;
            }
            match current.verify_signed_with(&candidate.spki) {
                Ok(_) => {
                    next = Some(candidate.clone());
                    break;
                }
                Err(crate::sig::SigError::Unsupported(what)) => unsupported = Some(what),
                Err(_) => {}
            }
        }
        let Some(issuer) = next else {
            break;
        };
        if path.len() == 1 {
            signer_issuer = Some(issuer.der.clone());
        }
        all_valid &= issuer.valid_at(unix);
        path.push(path_entry(&issuer));
        current = issuer;
    }

    match unsupported {
        Some(what) => not_trusted(
            TrustLevel::NotChecked,
            format!("a certificate of the path is signed with {what}, which is not implemented"),
            path,
            signer_issuer,
            qualified_claim,
        ),
        None => not_trusted(
            TrustLevel::NotTrusted,
            format!(
                "no path from the signer certificate to a service of the trusted lists (issuer: {})",
                current.issuer_text
            ),
            path,
            signer_issuer,
            qualified_claim,
        ),
    }
}
