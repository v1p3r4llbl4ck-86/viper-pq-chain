// SPDX-License-Identifier: BUSL-1.1
//! Signer certificates looked up in the EU trusted lists (ADR-086,
//! specs/renewal.md, "EU trusted lists").
//!
//! `pqcd renew scan --eu-trust` fetches the list of the lists, the lists of
//! the member states it needs and an OCSP answer or a CRL per signer
//! certificate, checks them with `viper-trustlist`, and puts the files it
//! relied on into the package under `trust/`, where they are objects of the
//! batch like any document. The manifest records what was concluded.
//!
//! `pqcd renew verify` concludes again, offline, from those files: the
//! signatures of the lists, the path of every signer certificate, the
//! stored revocation answer. Nothing is taken from the record but the place
//! of the files and the time of the check.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use sha2::Digest as _;
use viper_evidence::report::unix_seconds_utc;
use viper_trustlist::{
    chain::{ChainOutcome, TrustLevel},
    revocation::{self, RevocationEvidence, RevocationStatus},
    time::parse_xs_datetime,
    x509::Certificate,
    xmldsig::XmlSigError,
    ListRecord, TrustError, TrustStore,
};

use super::manifest::{
    ListEntry, ListFailure, RevocationEntry, RevocationFile, ServiceEntry, SignatureEntry,
    TrustEntry, TrustRecord, CHECK_FAILED, CHECK_VERIFIED,
};

pub(crate) const TRUST_DIR: &str = "trust";
pub(crate) const ROLE_TRUST_LIST: &str = "trust-list";
pub(crate) const ROLE_REVOCATION_ANSWER: &str = "revocation-answer";
const LOTL_FILE: &str = "eu-lotl.xml";

pub(crate) const CLASS_QUALIFIED: &str = "eu-trusted-qualified";
pub(crate) const CLASS_TRUSTED: &str = "eu-trusted";
pub(crate) const CLASS_CHAIN_NOT_TRUSTED: &str = "chain-not-trusted";
pub(crate) const CLASS_SERVICE_NOT_APPROVED: &str = "service-not-approved";
pub(crate) const CLASS_OUTSIDE_VALIDITY: &str = "certificate-not-valid-at-time";
pub(crate) const CLASS_REVOKED: &str = "revoked";
pub(crate) const CLASS_REVOCATION_UNCHECKED: &str = "revocation-unchecked";
pub(crate) const CLASS_SIGNATURE_INVALID: &str = "signature-invalid";
pub(crate) const CLASS_NOT_CHECKED: &str = "not-checked";

const TIME_FROM_TIMESTAMP: &str = "signature-timestamp";
const TIME_CLAIMED: &str = "claimed-signing-time";
pub(crate) const TIME_OF_CHECK: &str = "validation-time";
/// The words `detect` uses for a time-stamp whose imprint is the digest of
/// the signature value.
const COVERS_SIGNATURE: &str = "the signature value beside it";

/// A cached list younger than this is used without asking again.
const CACHE_MAX_AGE: Duration = Duration::from_secs(6 * 3600);
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LIST_BYTES: usize = 64 * 1024 * 1024;
const MAX_OCSP_BYTES: usize = 1024 * 1024;
/// A larger CRL is not fetched into the package.
const MAX_CRL_BYTES: usize = 16 * 1024 * 1024;
/// Clock difference tolerated on a revocation answer.
const CLOCK_SKEW: i64 = 300;

/// What `--eu-trust` was asked with.
#[derive(Debug, Clone)]
pub(crate) struct TrustOptions {
    pub(crate) offline: bool,
    pub(crate) cache: PathBuf,
    pub(crate) lotl_url: String,
    /// Certificates the list of the lists is accepted from, instead of the
    /// built-in ones.
    pub(crate) lotl_certs: Vec<Vec<u8>>,
    /// `(prefix, replacement)`: a URL that starts with the prefix is asked
    /// at the replacement instead (a mirror of the lists; the signatures
    /// are checked all the same).
    pub(crate) mirrors: Vec<(String, String)>,
}

/// Where lists are cached when no directory is named.
pub(crate) fn default_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir).join("viper").join("eu-trust");
    }
    match std::env::var_os("HOME").filter(|d| !d.is_empty()) {
        Some(home) => PathBuf::from(home)
            .join(".cache")
            .join("viper")
            .join("eu-trust"),
        // Windows has no HOME: the per-user data folder takes its place.
        None => match std::env::var_os("LOCALAPPDATA").filter(|d| !d.is_empty()) {
            Some(data) => PathBuf::from(data).join("viper").join("eu-trust"),
            None => PathBuf::from(".viper-eu-trust"),
        },
    }
}

/// Certificates in a file: PEM (one or more) or one DER certificate.
pub(crate) fn read_certificates(path: &Path) -> Result<Vec<Vec<u8>>> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let certs = match std::str::from_utf8(&bytes) {
        Ok(text) if text.contains("-----BEGIN CERTIFICATE-----") => {
            viper_trustlist::pem_certificates(text)
        }
        _ => vec![bytes],
    };
    for der in &certs {
        Certificate::parse(der).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    }
    if certs.is_empty() {
        bail!("{}: no certificate", path.display());
    }
    Ok(certs)
}

fn pins(given: &[Vec<u8>]) -> Vec<Vec<u8>> {
    if given.is_empty() {
        viper_trustlist::eu_lotl_pins()
    } else {
        given.to_vec()
    }
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(data))
}

fn utc(unix: i64) -> String {
    unix_seconds_utc(u64::try_from(unix).unwrap_or(0))
}

fn list_entry(record: &ListRecord, path: Option<String>) -> ListEntry {
    ListEntry {
        territory: record.territory.clone(),
        sequence_number: record.sequence_number,
        issued: utc(record.issued_unix),
        next_update: record.next_update_unix.map(utc),
        sha256: record.sha256.clone(),
        signer_sha256: record.signer_sha256.clone(),
        signature_algorithm: record.signature_algorithm.clone(),
        path,
    }
}

/// A file the package takes under `trust/`.
#[derive(Debug, Clone)]
pub(crate) struct TrustFile {
    /// Path inside the package.
    pub(crate) path: String,
    /// Where the bytes are now.
    pub(crate) abs: PathBuf,
    pub(crate) role: &'static str,
}

/// One stored revocation answer: `ocsp` or `crl`, and its bytes.
type Answer = (&'static str, Vec<u8>);

/// Verified lists and revocation answers: what a judgement rests on.
pub(crate) struct TrustContext {
    store: TrustStore,
    /// By SHA-256 of the certificate the answer is about.
    answers: BTreeMap<String, Answer>,
    pub(crate) record: TrustRecord,
    /// Files to put into the package (empty when read back from one).
    pub(crate) files: Vec<TrustFile>,
    checked_unix: i64,
}

/// A signer certificate seen in the files, and what came with it.
#[derive(Debug, Clone)]
pub(crate) struct SignerSeen {
    pub(crate) der: Vec<u8>,
    pub(crate) pool: Vec<Vec<u8>>,
    /// `None`: judged at the time of the check.
    pub(crate) reference_unix: Option<i64>,
}

/// The time a signature is judged at, and where that time comes from.
pub(crate) fn reference_time(signature: &SignatureEntry, checked_unix: i64) -> (i64, &'static str) {
    let stamped = signature
        .signature_timestamps
        .iter()
        .filter(|stamp| stamp.covers == COVERS_SIGNATURE)
        .filter_map(|stamp| parse_xs_datetime(&stamp.gen_time))
        .min();
    if let Some(unix) = stamped {
        return (unix, TIME_FROM_TIMESTAMP);
    }
    match signature
        .claimed_signing_time
        .as_deref()
        .and_then(parse_xs_datetime)
    {
        Some(unix) => (unix, TIME_CLAIMED),
        None => (checked_unix, TIME_OF_CHECK),
    }
}

fn signer_der<'a>(signature: &SignatureEntry, pool: &'a [Vec<u8>]) -> Option<&'a [u8]> {
    let wanted = signature.signer.as_ref()?.sha256.as_str();
    pool.iter()
        .find(|der| sha256_hex(der) == wanted)
        .map(Vec::as_slice)
}

fn revocation_entry(evidence: &RevocationEvidence, path: Option<String>) -> RevocationEntry {
    let (status, revoked_at) = match &evidence.status {
        RevocationStatus::Good => ("good", None),
        RevocationStatus::Revoked { at_unix, .. } => ("revoked", Some(utc(*at_unix))),
        RevocationStatus::Unknown => ("unknown", None),
    };
    RevocationEntry {
        source: evidence.source.to_string(),
        status: status.to_string(),
        produced_at: utc(evidence.produced_unix),
        this_update: utc(evidence.this_update_unix),
        next_update: evidence.next_update_unix.map(utc),
        signed_by: evidence.signed_by.clone(),
        revoked_at,
        path,
    }
}

fn check_answer(
    answer: &Answer,
    cert: &Certificate,
    issuer: &Certificate,
) -> std::result::Result<RevocationEvidence, String> {
    match answer.0 {
        "ocsp" => revocation::check_ocsp_response(&answer.1, cert, issuer),
        _ => revocation::check_crl(&answer.1, cert, issuer),
    }
    .map_err(|e| e.0)
}

impl TrustContext {
    /// What the lists say of the certificate behind `signature`. `pool` are
    /// the certificates found in the same file.
    pub(crate) fn judge(&self, signature: &SignatureEntry, pool: &[Vec<u8>]) -> TrustEntry {
        let (reference_unix, source) = reference_time(signature, self.checked_unix);
        let mut entry = TrustEntry {
            class: CLASS_NOT_CHECKED.to_string(),
            detail: String::new(),
            reference_time: utc(reference_unix),
            reference_time_source: source.to_string(),
            qualified_certificate_claimed: None,
            service: None,
            path: Vec::new(),
            revocation: None,
        };
        if signature.check == CHECK_FAILED {
            entry.class = CLASS_SIGNATURE_INVALID.to_string();
            entry.detail = "the signature does not verify against the certificate beside it: \
                            the certificate was not looked up"
                .to_string();
            return entry;
        }
        if signature.check != CHECK_VERIFIED {
            entry.detail = "the signature itself was not checked, so the lists were not asked \
                            who signed"
                .to_string();
            return entry;
        }
        let Some(der) = signer_der(signature, pool) else {
            entry.detail = "the signer certificate is not in the file".to_string();
            return entry;
        };
        let outcome = self.store.evaluate(der, pool, reference_unix);
        self.entry_of(entry, der, &outcome)
    }

    fn entry_of(&self, mut entry: TrustEntry, der: &[u8], outcome: &ChainOutcome) -> TrustEntry {
        entry.detail = outcome.reason.clone();
        entry.qualified_certificate_claimed = Some(outcome.signer_claims_qualified);
        entry.path = outcome.path.iter().map(|c| c.sha256.clone()).collect();
        entry.service = outcome.service.as_ref().map(|service| ServiceEntry {
            territory: service.territory.clone(),
            list_sequence_number: service.list_sequence_number,
            provider: service.provider.clone(),
            name: service.name.clone(),
            service_type: service
                .state_at_time
                .as_ref()
                .map(|s| s.type_uri.clone())
                .unwrap_or_default(),
            status_at_time: service
                .state_at_time
                .as_ref()
                .map(|s| s.status().to_string()),
            status_since: service.state_at_time.as_ref().map(|s| utc(s.since_unix)),
            certificate_sha256: service.identity_sha256.clone(),
        });
        let class = match outcome.level {
            TrustLevel::Qualified => CLASS_QUALIFIED,
            TrustLevel::Trusted => CLASS_TRUSTED,
            TrustLevel::ServiceNotApproved => CLASS_SERVICE_NOT_APPROVED,
            TrustLevel::OutsideValidity => CLASS_OUTSIDE_VALIDITY,
            TrustLevel::NotTrusted => CLASS_CHAIN_NOT_TRUSTED,
            TrustLevel::NotChecked => CLASS_NOT_CHECKED,
        };
        entry.class = class.to_string();
        if !matches!(outcome.level, TrustLevel::Qualified | TrustLevel::Trusted) {
            return entry;
        }

        // Trusted so far: was the certificate revoked?
        let sha = sha256_hex(der);
        let unchecked = |entry: &mut TrustEntry, why: String| {
            entry.class = CLASS_REVOCATION_UNCHECKED.to_string();
            entry.detail = format!("{}; revocation not checked: {why}", entry.detail);
        };
        let Some(answer) = self.answers.get(&sha) else {
            let why = self
                .record
                .revocation_not_checked
                .iter()
                .find(|n| n.certificate_sha256 == sha)
                .map_or_else(|| "no answer was stored".to_string(), |n| n.reason.clone());
            unchecked(&mut entry, why);
            return entry;
        };
        let path = self
            .record
            .revocation_files
            .iter()
            .find(|f| f.certificate_sha256 == sha)
            .map(|f| f.path.clone());
        let parsed = Certificate::parse(der).ok().zip(
            outcome
                .signer_issuer
                .as_deref()
                .and_then(|issuer| Certificate::parse(issuer).ok()),
        );
        let Some((cert, issuer)) = parsed else {
            unchecked(
                &mut entry,
                "the issuer certificate is not at hand".to_string(),
            );
            return entry;
        };
        match check_answer(answer, &cert, &issuer) {
            Ok(evidence) => {
                match &evidence.status {
                    RevocationStatus::Good => {}
                    RevocationStatus::Revoked { at_unix, .. } => {
                        entry.class = CLASS_REVOKED.to_string();
                        entry.detail = format!(
                            "{}; the certificate was revoked on {} (the signature is judged at \
                             {}, a time taken from: {})",
                            entry.detail,
                            utc(*at_unix),
                            entry.reference_time,
                            entry.reference_time_source
                        );
                    }
                    RevocationStatus::Unknown => unchecked(
                        &mut entry,
                        "the responder does not know the certificate".to_string(),
                    ),
                }
                entry.revocation = Some(revocation_entry(&evidence, path));
            }
            Err(why) => unchecked(
                &mut entry,
                format!("the stored answer is not accepted ({why})"),
            ),
        }
        entry
    }

    /// The context a package recorded, rebuilt from the files of the
    /// package: every list signature is verified again.
    pub(crate) fn from_package(
        dir: &Path,
        record: &TrustRecord,
        lotl_certs: &[Vec<u8>],
    ) -> std::result::Result<Self, String> {
        let read = |path: &str| -> std::result::Result<Vec<u8>, String> {
            let relative =
                super::checked_relative(path, "trust file").map_err(|e| e.to_string())?;
            std::fs::read(dir.join(relative)).map_err(|e| format!("{path}: {e}"))
        };
        let lotl_path = record
            .lotl
            .path
            .as_deref()
            .ok_or("the record names no list of the lists")?;
        let mut store = TrustStore::open(&read(lotl_path)?, &pins(lotl_certs)).map_err(|e| {
            let hint = match &e {
                TrustError::Signature(XmlSigError::SignerNotAllowed { .. }) => {
                    " (give the certificate with --lotl-cert if you know it to be right)"
                }
                _ => "",
            };
            format!("the list of the lists in the package: {e}{hint}")
        })?;
        for list in &record.lists {
            let Some(path) = list.path.as_deref() else {
                continue;
            };
            store
                .add_list(&list.territory, &read(path)?)
                .map_err(|e| format!("the list of {} in the package: {e}", list.territory))?;
        }
        let mut answers = BTreeMap::new();
        for file in &record.revocation_files {
            let kind = if file.path.ends_with(".ocsp") {
                "ocsp"
            } else {
                "crl"
            };
            answers.insert(file.certificate_sha256.clone(), (kind, read(&file.path)?));
        }
        Ok(Self {
            store,
            answers,
            record: record.clone(),
            files: Vec::new(),
            checked_unix: parse_xs_datetime(&record.checked_at).unwrap_or(0),
        })
    }
}

// ── Gathering: network or cache ─────────────────────────────────────────────

struct Fetcher {
    client: reqwest::Client,
    offline: bool,
    mirrors: Vec<(String, String)>,
}

impl Fetcher {
    fn new(offline: bool, mirrors: &[(String, String)]) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .user_agent(concat!("pqcd/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("failed to build the HTTP client")?;
        Ok(Self {
            client,
            offline,
            mirrors: mirrors.to_vec(),
        })
    }

    fn address(&self, url: &str) -> String {
        self.mirrors
            .iter()
            .find_map(|(prefix, replacement)| {
                url.strip_prefix(prefix.as_str())
                    .map(|rest| format!("{replacement}{rest}"))
            })
            .unwrap_or_else(|| url.to_string())
    }

    async fn body(
        response: reqwest::Response,
        limit: usize,
    ) -> std::result::Result<Vec<u8>, String> {
        if !response.status().is_success() {
            return Err(format!("HTTP {}", response.status().as_u16()));
        }
        read_limited(response, limit).await
    }

    async fn get(&self, url: &str, limit: usize) -> std::result::Result<Vec<u8>, String> {
        let response = self
            .client
            .get(self.address(url))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        Self::body(response, limit).await
    }

    async fn ocsp(&self, url: &str, request: Vec<u8>) -> std::result::Result<Vec<u8>, String> {
        let response = self
            .client
            .post(self.address(url))
            .header("Content-Type", "application/ocsp-request")
            .header("Accept", "application/ocsp-response")
            .body(request)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        Self::body(response, MAX_OCSP_BYTES).await
    }

    /// A list: from the cache when offline or when the cached copy is
    /// recent, from `url` otherwise (the cached copy is the fallback).
    async fn list(&self, url: &str, cached: &Path) -> std::result::Result<Vec<u8>, String> {
        let recent = std::fs::metadata(cached)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age < CACHE_MAX_AGE);
        if self.offline || recent {
            return std::fs::read(cached).map_err(|_| {
                format!(
                    "not in the cache ({}): run once without --offline",
                    cached.display()
                )
            });
        }
        match self.get(url, MAX_LIST_BYTES).await {
            Ok(bytes) => Ok(bytes),
            Err(why) => std::fs::read(cached).map_err(|_| {
                format!("could not be fetched from {url} ({why}) and is not in the cache")
            }),
        }
    }
}

/// The body of an answer, refused when it is longer than `limit` bytes
/// (before it is read when its length is announced, as it arrives when not).
pub(crate) async fn read_limited(
    mut response: reqwest::Response,
    limit: usize,
) -> std::result::Result<Vec<u8>, String> {
    let too_large = || {
        if limit >= 1024 * 1024 {
            format!("larger than {} MiB", limit / (1024 * 1024))
        } else {
            format!("larger than {limit} bytes")
        }
    };
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_large());
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > limit {
            return Err(too_large());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    if std::fs::read(path).is_ok_and(|old| old == bytes) {
        return Ok(());
    }
    std::fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))
}

/// The country of a name in RFC 4514 text, as the lists name territories.
fn country_of(name: &str) -> Option<String> {
    let value = name
        .split(',')
        .find_map(|part| part.trim().strip_prefix("C="))?
        .trim()
        .to_ascii_uppercase();
    Some(match value.as_str() {
        "GR" => "EL".to_string(),
        "GB" => "UK".to_string(),
        _ => value,
    })
}

struct Gathering<'a> {
    fetcher: Fetcher,
    options: &'a TrustOptions,
    store: TrustStore,
    tried: BTreeSet<String>,
    failures: Vec<ListFailure>,
    now: i64,
}

impl Gathering<'_> {
    fn cached(&self, territory: &str) -> PathBuf {
        self.options.cache.join(format!("tsl-{territory}.xml"))
    }

    /// Load the list of `territory` into the store, once.
    async fn ensure_list(&mut self, territory: &str) -> Result<()> {
        if !self.tried.insert(territory.to_string()) {
            return Ok(());
        }
        let Some(url) = self.store.location_of(territory).map(str::to_string) else {
            return Ok(());
        };
        let cached = self.cached(territory);
        let outcome = match self.fetcher.list(&url, &cached).await {
            Ok(bytes) => match self.store.add_list(territory, &bytes) {
                Ok(_) => {
                    save(&cached, &bytes)?;
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            },
            Err(why) => Err(why),
        };
        if let Err(reason) = outcome {
            self.failures.push(ListFailure {
                territory: territory.to_string(),
                reason,
            });
        }
        Ok(())
    }

    /// The path of one signer, loading the lists it may be in: first those
    /// of the countries its certificate names, then every other one.
    async fn evaluate(&mut self, signer: &SignerSeen) -> Result<ChainOutcome> {
        let mut first: Vec<String> = Vec::new();
        if let Ok(cert) = Certificate::parse(&signer.der) {
            first.extend(country_of(&cert.issuer_text));
            first.extend(country_of(&cert.subject_text));
        }
        for territory in &first {
            self.ensure_list(territory).await?;
        }
        let outcome = self.store.evaluate(
            &signer.der,
            &signer.pool,
            signer.reference_unix.unwrap_or(self.now),
        );
        if !matches!(
            outcome.level,
            TrustLevel::NotTrusted | TrustLevel::NotChecked
        ) {
            return Ok(outcome);
        }
        for territory in self.store.lotl().territories() {
            self.ensure_list(&territory).await?;
        }
        Ok(self.store.evaluate(
            &signer.der,
            &signer.pool,
            signer.reference_unix.unwrap_or(self.now),
        ))
    }

    /// An answer about the revocation of `cert` that verifies and is not
    /// stale, or why there is none.
    async fn revocation(
        &self,
        cert: &Certificate,
        issuer: &Certificate,
    ) -> std::result::Result<Answer, String> {
        if self.fetcher.offline {
            return Err("offline: no responder was asked".to_string());
        }
        let fresh = |evidence: &RevocationEvidence| -> std::result::Result<(), String> {
            if evidence.this_update_unix > self.now + CLOCK_SKEW {
                return Err("the answer is dated in the future".to_string());
            }
            match evidence.next_update_unix {
                Some(next) if next + CLOCK_SKEW < self.now => {
                    Err(format!("the answer expired on {}", utc(next)))
                }
                _ => Ok(()),
            }
        };
        let mut problems = Vec::new();
        let request = revocation::ocsp_request(cert, issuer).map_err(|e| e.0)?;
        for url in cert.ocsp_urls() {
            let checked = match self.fetcher.ocsp(&url, request.clone()).await {
                Ok(bytes) => revocation::check_ocsp_response(&bytes, cert, issuer)
                    .map_err(|e| e.0)
                    .and_then(|evidence| fresh(&evidence).map(|()| bytes)),
                Err(why) => Err(why),
            };
            match checked {
                Ok(bytes) => return Ok(("ocsp", bytes)),
                Err(why) => problems.push(format!("OCSP {url}: {why}")),
            }
        }
        for url in cert.crl_urls() {
            let checked = match self.fetcher.get(&url, MAX_CRL_BYTES).await {
                Ok(bytes) => revocation::check_crl(&bytes, cert, issuer)
                    .map_err(|e| e.0)
                    .and_then(|evidence| fresh(&evidence).map(|()| bytes)),
                Err(why) => Err(why),
            };
            match checked {
                Ok(bytes) => return Ok(("crl", bytes)),
                Err(why) => problems.push(format!("CRL {url}: {why}")),
            }
        }
        if problems.is_empty() {
            return Err("the certificate names no OCSP responder and no CRL".to_string());
        }
        Err(problems.join("; "))
    }
}

/// Open the list of the lists: against the pins, or against what the last
/// list that verified against the pins announced for its successor.
fn open_lotl(
    bytes: &[u8],
    previous: Option<&[u8]>,
    pins: &[Vec<u8>],
) -> Result<(TrustStore, String)> {
    match TrustStore::open(bytes, pins) {
        Ok(store) => Ok((store, "expected".to_string())),
        Err(TrustError::Signature(XmlSigError::SignerNotAllowed {
            certificates_sha256,
        })) => {
            let announced = previous
                .and_then(|old| TrustStore::open(old, pins).ok())
                .map(|old| {
                    (
                        old.lotl_record().sequence_number,
                        old.lotl().announced_own_signers(),
                    )
                });
            if let Some((sequence, allowed)) = announced {
                if let Ok(store) = TrustStore::open(bytes, &allowed) {
                    return Ok((
                        store,
                        format!("announced by the list of the lists number {sequence}"),
                    ));
                }
            }
            bail!(
                "the EU list of the lists is signed with a certificate that is not expected \
                 (SHA-256 {}). If the Commission changed its signing certificate, check the new \
                 one against the Official Journal and give it with --lotl-cert",
                certificates_sha256.join(", ")
            )
        }
        Err(e) => bail!("the EU list of the lists was not accepted: {e}"),
    }
}

/// Fetch (or read from the cache) and check everything the signers need.
pub(crate) async fn gather(signers: &[SignerSeen], options: &TrustOptions) -> Result<TrustContext> {
    let now = i64::try_from(super::unix_now()).unwrap_or(i64::MAX);
    let fetcher = Fetcher::new(options.offline, &options.mirrors)?;
    let lotl_cached = options.cache.join(LOTL_FILE);
    let previous = std::fs::read(&lotl_cached).ok();
    let lotl_bytes = fetcher
        .list(&options.lotl_url, &lotl_cached)
        .await
        .map_err(|why| anyhow!("the EU list of the lists {why}"))?;
    let (store, accepted_as) =
        open_lotl(&lotl_bytes, previous.as_deref(), &pins(&options.lotl_certs))?;
    save(&lotl_cached, &lotl_bytes)?;

    let mut gathering = Gathering {
        fetcher,
        options,
        store,
        tried: BTreeSet::new(),
        failures: Vec::new(),
        now,
    };
    let mut used: BTreeSet<String> = BTreeSet::new();
    let mut answers: BTreeMap<String, Answer> = BTreeMap::new();
    let mut not_checked: BTreeMap<String, String> = BTreeMap::new();
    for signer in signers {
        let outcome = gathering.evaluate(signer).await?;
        if let Some(service) = &outcome.service {
            used.insert(service.territory.to_ascii_uppercase());
        }
        if !matches!(outcome.level, TrustLevel::Qualified | TrustLevel::Trusted) {
            continue;
        }
        let sha = sha256_hex(&signer.der);
        if answers.contains_key(&sha) {
            continue;
        }
        let parsed = Certificate::parse(&signer.der).ok().zip(
            outcome
                .signer_issuer
                .as_deref()
                .and_then(|issuer| Certificate::parse(issuer).ok()),
        );
        let Some((cert, issuer)) = parsed else {
            continue;
        };
        match gathering.revocation(&cert, &issuer).await {
            Ok(answer) => {
                not_checked.remove(&sha);
                answers.insert(sha, answer);
            }
            Err(why) => {
                not_checked.insert(sha, why);
            }
        }
    }

    // The record, and the files the package keeps: the list of the lists,
    // the lists a path ended in, the revocation answers.
    let mut files = vec![TrustFile {
        path: format!("{TRUST_DIR}/{LOTL_FILE}"),
        abs: lotl_cached,
        role: ROLE_TRUST_LIST,
    }];
    let mut lists = Vec::new();
    for record in gathering.store.list_records() {
        let path = used.contains(&record.territory).then(|| {
            let path = format!("{TRUST_DIR}/tsl-{}.xml", record.territory);
            files.push(TrustFile {
                path: path.clone(),
                abs: gathering.cached(&record.territory),
                role: ROLE_TRUST_LIST,
            });
            path
        });
        lists.push(list_entry(record, path));
    }
    lists.sort_by(|a, b| a.territory.cmp(&b.territory));
    let mut revocation_files = Vec::new();
    for (sha, (kind, bytes)) in &answers {
        let name = format!("revocation/{sha}.{kind}");
        let abs = options.cache.join(&name);
        save(&abs, bytes)?;
        let path = format!("{TRUST_DIR}/{name}");
        files.push(TrustFile {
            path: path.clone(),
            abs,
            role: ROLE_REVOCATION_ANSWER,
        });
        revocation_files.push(RevocationFile {
            certificate_sha256: sha.clone(),
            path,
        });
    }
    let record = TrustRecord {
        checked_at: utc(now),
        mode: if options.offline { "offline" } else { "online" }.to_string(),
        lotl_url: options.lotl_url.clone(),
        lotl_signer: if options.lotl_certs.is_empty() {
            format!(
                "{accepted_as}: built into this version (as of {})",
                viper_trustlist::EU_LOTL_PINS_DATE
            )
        } else {
            format!("{accepted_as}: given with --lotl-cert")
        },
        lotl: list_entry(
            gathering.store.lotl_record(),
            Some(format!("{TRUST_DIR}/{LOTL_FILE}")),
        ),
        lists,
        lists_not_loaded: gathering.failures,
        revocation_files,
        revocation_not_checked: not_checked
            .into_iter()
            .map(
                |(certificate_sha256, reason)| super::manifest::RevocationGap {
                    certificate_sha256,
                    reason,
                },
            )
            .collect(),
    };
    Ok(TrustContext {
        store: gathering.store,
        answers,
        record,
        files,
        checked_unix: now,
    })
}

/// The line `verify` and `scan` print for a judgement.
pub(crate) fn trust_line(entry: &TrustEntry) -> String {
    let mut line = format!("EU trusted lists: {}", entry.class);
    if let Some(service) = &entry.service {
        line.push_str(&format!(
            " (service \"{}\" of {}, {}, list number {})",
            service.name, service.provider, service.territory, service.list_sequence_number
        ));
    }
    line
}
