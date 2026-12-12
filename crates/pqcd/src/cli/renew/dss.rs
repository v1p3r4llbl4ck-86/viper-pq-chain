// SPDX-License-Identifier: BUSL-1.1
//! Validation reports of a DSS instance chosen by the user (ADR-091,
//! specs/renewal.md, "DSS validation reports").
//!
//! `pqcd renew scan --dss <url>` sends every file in which a signature was
//! found to the REST validation service of a DSS (the European
//! Commission's Digital Signature Service, `esig/dss`), and keeps what it
//! answered, byte for byte, under `dss/` in the package, where each answer
//! is an object of the batch like any document. The manifest records where
//! the files went, when, and what the simple report of each answer states.
//!
//! This program does not validate anything here and does not judge the
//! answer: the indications are the DSS's, as that instance gave them on that
//! day. A file the DSS was not asked about, or that got no usable answer, is
//! recorded as such with the reason, never as valid.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use serde_json::Value;
use viper_evidence::report::unix_seconds_utc;

use super::manifest::{DssEntry, DssRecord, DssVerdict, ObjectEntry, LOCATION_PACKAGE};

pub(crate) const DSS_DIR: &str = "dss";
pub(crate) const ROLE_DSS_REPORT: &str = "dss-report";
/// The validation service of the DSS web application, under its address.
pub(crate) const VALIDATE_PATH: &str = "services/rest/validation/validateSignature";

pub(crate) const STATUS_REPORT: &str = "report";
pub(crate) const STATUS_NO_REPORT: &str = "no-report";
pub(crate) const STATUS_NOT_SENT: &str = "not-sent";

/// `sent` of an entry: the time-stamp token taken out of an RFC 3161
/// response, sent in place of the file (a DSS takes the token, not the
/// response). Absent: the file was sent as it is.
pub(crate) const SENT_TIME_STAMP_TOKEN: &str = "time-stamp-token";

pub(crate) const TRANSPORT_HTTPS: &str = "https";
pub(crate) const TRANSPORT_HTTP_LOOPBACK: &str = "http-loopback";
pub(crate) const TRANSPORT_HTTP_ALLOWED: &str = "http-allowed";

/// How long one file may take, answer included. A DSS loads the trusted
/// lists on its first request: a minute is not unusual.
pub(crate) const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A longer answer is not kept: the file is recorded without a report.
pub(crate) const MAX_ANSWER_BYTES: usize = 64 * 1024 * 1024;
/// A file, with the files sent beside it, is not sent above this size (the
/// inspection limit: nothing larger is looked into either).
pub(crate) const MAX_SENT_BYTES: u64 = super::detect::INSPECT_LIMIT;
/// What is kept of an error message of the DSS.
const MAX_REASON_CHARS: usize = 300;

/// What `--dss` was asked with.
#[derive(Debug, Clone)]
pub(crate) struct DssOptions {
    pub(crate) url: String,
    /// `--dss-insecure-http`: plain HTTP to an address that is not loopback.
    pub(crate) insecure_http: bool,
    pub(crate) timeout: Duration,
    pub(crate) max_answer: usize,
}

impl DssOptions {
    pub(crate) fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            insecure_http: false,
            timeout: DEFAULT_TIMEOUT,
            max_answer: MAX_ANSWER_BYTES,
        }
    }
}

/// Where the files are posted, and how.
#[derive(Debug, Clone)]
pub(crate) struct Target {
    pub(crate) endpoint: reqwest::Url,
    pub(crate) transport: &'static str,
}

fn is_loopback_host(url: &reqwest::Url) -> bool {
    url.host_str()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|host| host.parse::<IpAddr>().ok())
        .is_some_and(|ip| ip.is_loopback())
}

/// The address the files go to, refused unless it is HTTPS, plain HTTP to a
/// loopback address, or plain HTTP allowed with `--dss-insecure-http`.
pub(crate) fn target(options: &DssOptions) -> Result<Target> {
    let url = reqwest::Url::parse(&options.url)
        .with_context(|| format!("--dss {}: not an address", options.url))?;
    if !url.username().is_empty() || url.password().is_some() {
        bail!(
            "--dss: give no user or password in the address: the address is written into the \
             manifest"
        );
    }
    if url.query().is_some() || url.fragment().is_some() {
        bail!(
            "--dss {}: give the address of the DSS without a query",
            options.url
        );
    }
    let transport = match url.scheme() {
        "https" => TRANSPORT_HTTPS,
        "http" if is_loopback_host(&url) => TRANSPORT_HTTP_LOOPBACK,
        "http" if options.insecure_http => TRANSPORT_HTTP_ALLOWED,
        "http" => bail!(
            "--dss {}: plain HTTP is accepted only to a loopback address (127.0.0.1, [::1]): \
             the documents would cross the network unencrypted. Use https, or \
             --dss-insecure-http if the network between you and the DSS is your own",
            options.url
        ),
        other => bail!("--dss {}: {other} is not https or http", options.url),
    };
    let endpoint = if url
        .path()
        .trim_end_matches('/')
        .ends_with("/validateSignature")
    {
        url
    } else {
        let mut base = url;
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        base.join(VALIDATE_PATH)
            .with_context(|| format!("--dss {}: not an address", options.url))?
    };
    Ok(Target {
        endpoint,
        transport,
    })
}

/// A PDF that says it is encrypted: `/Encrypt` as a key of the trailer or
/// of a cross-reference stream (any `/Encrypt` name followed by a
/// delimiter, which is conservative: such a file is not sent).
pub(crate) fn is_encrypted_pdf(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    if !head.windows(5).any(|w| w == b"%PDF-") {
        return false;
    }
    const KEY: &[u8] = b"/Encrypt";
    bytes.windows(KEY.len() + 1).any(|w| {
        w.starts_with(KEY)
            && w.last()
                .is_some_and(|b| matches!(b, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ' | b'<'))
    })
}

/// What is sent for a file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Payload {
    /// The file as it is.
    File,
    /// The `TimeStampToken` of an RFC 3161 time-stamp response (DER, or
    /// base64 or PEM the way detection reads it): a DSS validates a token
    /// and refuses the response around it ("A CMS file is expected").
    Token(Vec<u8>),
    /// A time-stamp response in which the authority granted nothing: there
    /// is no token to send.
    NoToken(String),
}

/// What to send to the DSS for the file at `path`: the token, when the file
/// is a time-stamp response as detection reads it; the file otherwise (a
/// bare token, armoured or not, is sent as it is).
pub(crate) fn payload(path: &str, bytes: &[u8]) -> Payload {
    let Some(der) = super::detect::unarmoured(path, bytes) else {
        return Payload::File;
    };
    match pqc_tsa::token::token_from_response(&der) {
        Ok(token) if token.len() != der.len() => Payload::Token(token.to_vec()),
        Err(pqc_tsa::token::TokenError::NotGranted { status, text }) => Payload::NoToken(format!(
            "a time-stamp response in which the authority granted no time-stamp (status \
             {status}{}{text}): there is no token to send",
            if text.is_empty() { "" } else { ": " }
        )),
        _ => Payload::File,
    }
}

/// One file of the scan, as `--dss` treats it.
pub(crate) enum Item {
    /// Sent, with the files a detached signature or a time-stamp in it is
    /// about.
    Send {
        path: String,
        abs: PathBuf,
        sha256: [u8; 32],
        /// `(path in the manifest, where the bytes are)`.
        originals: Vec<(String, PathBuf)>,
        /// The token of a time-stamp response, sent in place of the file.
        token: Option<Vec<u8>>,
    },
    /// Not sent, and why.
    NotSent { path: String, reason: String },
}

/// A directory the answers wait in until the package is written; removed
/// with the context.
pub(crate) struct Staging(PathBuf);

impl Staging {
    fn new() -> Result<Self> {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("pqcd-dss-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create {}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What `--dss` adds to a package.
pub(crate) struct DssContext {
    pub(crate) record: DssRecord,
    /// By path of the object, as the manifest writes it.
    pub(crate) entries: HashMap<String, DssEntry>,
    /// The reports: `(path in the package, where the bytes wait)`.
    pub(crate) files: Vec<(String, PathBuf)>,
    _staging: Staging,
}

impl DssContext {
    /// Files recorded without a report.
    pub(crate) fn incomplete(record: &DssRecord) -> usize {
        record.no_report + record.not_sent
    }
}

fn not_sent(reason: String) -> DssEntry {
    DssEntry {
        status: STATUS_NOT_SENT.to_string(),
        reason: Some(reason),
        ..DssEntry::default()
    }
}

/// The message of an error answer, cut short and without control
/// characters.
fn short(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let clean = clean.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() > MAX_REASON_CHARS {
        let cut: String = clean.chars().take(MAX_REASON_CHARS).collect();
        format!("{cut}...")
    } else {
        clean
    }
}

fn file_name(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

fn remote_document(name: &str, bytes: &[u8]) -> Value {
    serde_json::json!({
        "bytes": base64::engine::general_purpose::STANDARD.encode(bytes),
        "digestAlgorithm": Value::Null,
        "name": name,
    })
}

/// What one request gave: the entry, the answer to keep, and the `Server`
/// header.
struct Asked {
    entry: DssEntry,
    answer: Option<Vec<u8>>,
    server: Option<String>,
}

async fn ask(
    client: &reqwest::Client,
    target: &Target,
    options: &DssOptions,
    path: &str,
    abs: &Path,
    originals: &[(String, PathBuf)],
    token: Option<Vec<u8>>,
) -> Asked {
    let mut entry = DssEntry {
        status: STATUS_NO_REPORT.to_string(),
        sent_as: Some(file_name(path)),
        sent: token.as_ref().map(|_| SENT_TIME_STAMP_TOKEN.to_string()),
        originals: originals.iter().map(|(p, _)| p.clone()).collect(),
        ..DssEntry::default()
    };
    let failed = |mut entry: DssEntry, status: &str, reason: String, server: Option<String>| {
        entry.status = status.to_string();
        entry.reason = Some(reason);
        Asked {
            entry,
            answer: None,
            server,
        }
    };
    let signed = match token.map_or_else(|| std::fs::read(abs), Ok) {
        Ok(bytes) => bytes,
        Err(e) => {
            return failed(
                entry,
                STATUS_NOT_SENT,
                format!("could not be read: {e}"),
                None,
            )
        }
    };
    let mut sent_with = Vec::with_capacity(originals.len());
    for (original, original_abs) in originals {
        match std::fs::read(original_abs) {
            Ok(bytes) => sent_with.push(remote_document(&file_name(original), &bytes)),
            Err(e) => {
                return failed(
                    entry,
                    STATUS_NOT_SENT,
                    format!(
                        "{original}, the data its signature or time-stamp is about, could not \
                         be read: {e}"
                    ),
                    None,
                )
            }
        }
    }
    let body = serde_json::json!({
        "signedDocument": remote_document(&file_name(path), &signed),
        "originalDocuments": sent_with,
        "policy": Value::Null,
        "tokenExtractionStrategy": "NONE",
        "signatureId": Value::Null,
    });
    drop(signed);
    let body = match serde_json::to_vec(&body) {
        Ok(body) => body,
        Err(e) => {
            return failed(
                entry,
                STATUS_NOT_SENT,
                format!("the request could not be written: {e}"),
                None,
            )
        }
    };
    entry.asked_at = Some(unix_seconds_utc(super::unix_now()));
    let response = client
        .post(target.endpoint.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(reqwest::header::ACCEPT, "application/json")
        .body(body)
        .send()
        .await;
    let response = match response {
        Ok(response) => response,
        Err(e) if e.is_timeout() => {
            return failed(
                entry,
                STATUS_NO_REPORT,
                format!("no answer within {} s", options.timeout.as_secs()),
                None,
            )
        }
        Err(e) if e.is_connect() => {
            return failed(
                entry,
                STATUS_NO_REPORT,
                format!("the DSS could not be reached: {}", short(&error_chain(&e))),
                None,
            )
        }
        Err(e) => {
            return failed(
                entry,
                STATUS_NO_REPORT,
                format!("the request failed: {}", short(&error_chain(&e))),
                None,
            )
        }
    };
    let server = response
        .headers()
        .get(reqwest::header::SERVER)
        .and_then(|v| v.to_str().ok())
        .map(short);
    let status = response.status();
    if status.is_redirection() {
        return failed(
            entry,
            STATUS_NO_REPORT,
            format!(
                "HTTP {}: the DSS answered with a redirection, which is not followed (a \
                 document goes only where it was addressed)",
                status.as_u16()
            ),
            server,
        );
    }
    if !status.is_success() {
        let message = super::trust::read_limited(response, 64 * 1024)
            .await
            .map(|bytes| short(&String::from_utf8_lossy(&bytes)))
            .unwrap_or_default();
        return failed(
            entry,
            STATUS_NO_REPORT,
            if message.is_empty() {
                format!("HTTP {}", status.as_u16())
            } else {
                format!("HTTP {}: {message}", status.as_u16())
            },
            server,
        );
    }
    let answer = match super::trust::read_limited(response, options.max_answer).await {
        Ok(answer) => answer,
        Err(why) if why.starts_with("larger than") => {
            return failed(
                entry,
                STATUS_NO_REPORT,
                format!("the answer is {why}: not kept"),
                server,
            )
        }
        Err(why) => {
            return failed(
                entry,
                STATUS_NO_REPORT,
                format!("the answer could not be read: {}", short(&why)),
                server,
            )
        }
    };
    match read_report(&answer) {
        Ok(reading) => {
            entry.status = STATUS_REPORT.to_string();
            entry.policy = reading.policy;
            entry.validation_time = reading.validation_time;
            entry.signatures = reading.signatures;
            entry.timestamps = reading.timestamps;
            Asked {
                entry,
                answer: Some(answer),
                server,
            }
        }
        Err(why) => failed(
            entry,
            STATUS_NO_REPORT,
            format!("the answer is not a DSS validation report: {why}"),
            server,
        ),
    }
}

/// The message of an error with its causes: reqwest keeps the useful part
/// (connection refused, a certificate refused) in the source.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Send the files to the DSS and keep the answers, to go into the package
/// as `dss/<SHA-256 of the file>.json`. A failure for one file is recorded
/// for that file; only a failure to write an answer down stops the scan.
pub(crate) async fn gather(items: Vec<Item>, options: &DssOptions) -> Result<DssContext> {
    let target = target(options)?;
    let client = reqwest::Client::builder()
        .timeout(options.timeout)
        .connect_timeout(CONNECT_TIMEOUT.min(options.timeout))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("pqcd/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("failed to build the HTTP client")?;
    let mut record = DssRecord {
        url: options.url.clone(),
        endpoint: target.endpoint.to_string(),
        transport: target.transport.to_string(),
        server: None,
        asked_at: unix_seconds_utc(super::unix_now()),
        reports: 0,
        no_report: 0,
        not_sent: 0,
    };
    let staging = Staging::new()?;
    let mut entries = HashMap::new();
    let mut files = Vec::new();
    // Files with the same bytes are asked about once.
    let mut by_digest: HashMap<[u8; 32], DssEntry> = HashMap::new();
    let total = items
        .iter()
        .filter(|i| matches!(i, Item::Send { .. }))
        .count();
    let mut sent = 0usize;
    for item in items {
        let (path, entry) = match item {
            Item::NotSent { path, reason } => (path, not_sent(reason)),
            Item::Send {
                path,
                abs,
                sha256,
                originals,
                token,
            } => {
                if let Some(entry) = by_digest.get(&sha256) {
                    let entry = entry.clone();
                    (path, entry)
                } else {
                    sent += 1;
                    eprintln!("asking the DSS about {path} ({sent} of {total})");
                    let asked =
                        ask(&client, &target, options, &path, &abs, &originals, token).await;
                    if record.server.is_none() {
                        record.server = asked.server;
                    }
                    let mut entry = asked.entry;
                    if let Some(answer) = asked.answer {
                        let name = format!("{DSS_DIR}/{}.json", hex::encode(sha256));
                        let file = staging.0.join(format!("{}.json", hex::encode(sha256)));
                        std::fs::write(&file, &answer)
                            .with_context(|| format!("failed to write {}", file.display()))?;
                        entry.report_sha3_384 = Some(hex::encode(sha3_384(&answer)));
                        entry.report_size = Some(answer.len() as u64);
                        entry.report = Some(name.clone());
                        files.push((name, file));
                    }
                    by_digest.insert(sha256, entry.clone());
                    (path, entry)
                }
            }
        };
        match entry.status.as_str() {
            STATUS_REPORT => record.reports += 1,
            STATUS_NO_REPORT => record.no_report += 1,
            _ => record.not_sent += 1,
        }
        entries.insert(path, entry);
    }
    Ok(DssContext {
        record,
        entries,
        files,
        _staging: staging,
    })
}

fn sha3_384(bytes: &[u8]) -> [u8; 48] {
    use sha3::Digest as _;
    sha3::Sha3_384::digest(bytes).into()
}

// ── Reading an answer ───────────────────────────────────────────────────────

/// What the simple report of an answer states.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reading {
    pub(crate) policy: Option<String>,
    pub(crate) validation_time: Option<String>,
    pub(crate) signatures: Vec<DssVerdict>,
    pub(crate) timestamps: Vec<DssVerdict>,
}

/// A member of a JSON object under the name the DSS gives it: the web
/// application writes the names of its XML schemas (`SimpleReport`), a
/// Jackson mapper without the XML-binding module writes Java names
/// (`simpleReport`).
fn member<'a>(object: &'a Value, name: &str) -> Option<&'a Value> {
    let map = object.as_object()?;
    map.get(name).or_else(|| {
        let mut chars = name.chars();
        let first = chars.next()?;
        let lower: String = first.to_lowercase().chain(chars).collect();
        map.get(&lower)
    })
}

/// A time as the DSS writes it: text (`2026-12-12T10:24:35Z`), or the
/// milliseconds of a Java `Date` when the mapper writes dates as numbers.
fn time_of(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(n) => n
            .as_u64()
            .map(|ms| unix_seconds_utc(ms / 1000))
            .or_else(|| Some(n.to_string())),
        _ => None,
    }
}

fn text_of(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        // `SignatureLevel` and `TimestampLevel`: a value with a description.
        object @ Value::Object(_) => member(object, "value")
            .and_then(Value::as_str)
            .map(str::to_string),
        _ => None,
    }
}

fn verdict(token: &Value, signature: bool, parent: Option<&str>) -> Result<DssVerdict, String> {
    let indication = member(token, "Indication")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            format!(
                "a {} without an indication",
                if signature { "signature" } else { "time-stamp" }
            )
        })?;
    Ok(DssVerdict {
        id: text_of(member(token, "Id")),
        parent: parent.map(str::to_string),
        indication: indication.to_string(),
        sub_indication: text_of(member(token, "SubIndication")),
        level: text_of(member(
            token,
            if signature {
                "SignatureLevel"
            } else {
                "TimestampLevel"
            },
        )),
        format: if signature {
            text_of(member(token, "SignatureFormat"))
        } else {
            None
        },
        signed_by: text_of(member(
            token,
            if signature { "SignedBy" } else { "ProducedBy" },
        )),
        time: time_of(member(
            token,
            if signature {
                "SigningTime"
            } else {
                "ProductionTime"
            },
        )),
    })
}

/// Read the simple report of an answer of `validateSignature`. The answer
/// must be a JSON object with a simple report; a signature or a time-stamp
/// in it must carry an indication. Nothing else is required of it.
pub(crate) fn read_report(bytes: &[u8]) -> Result<Reading, String> {
    let answer: Value = serde_json::from_slice(bytes).map_err(|e| format!("not JSON ({e})"))?;
    if !answer.is_object() {
        return Err("not a JSON object".to_string());
    }
    let simple = member(&answer, "SimpleReport")
        .filter(|s| s.is_object())
        .ok_or("no simple report")?;
    let mut reading = Reading {
        policy: member(simple, "ValidationPolicy").and_then(|p| text_of(member(p, "PolicyName"))),
        validation_time: time_of(member(simple, "ValidationTime")),
        ..Reading::default()
    };
    // `signatureOrTimestampOrEvidenceRecord` in DSS 6.x (with
    // `OrAttestation` later, `signatureOrTimestamp` in 5.x): a list of
    // objects of one member each, named by the kind of token.
    let tokens = simple
        .as_object()
        .into_iter()
        .flatten()
        .find(|(name, _)| name.starts_with("signatureOrTimestamp"))
        .map(|(_, list)| list);
    let tokens: &[Value] = match tokens {
        None | Some(Value::Null) => &[],
        Some(Value::Array(list)) => list,
        Some(_) => return Err("the list of signatures is not a list".to_string()),
    };
    for token in tokens {
        if let Some(signature) = member(token, "Signature") {
            let read = verdict(signature, true, None)?;
            let nested = member(signature, "Timestamps")
                .and_then(|t| member(t, "Timestamp"))
                .and_then(Value::as_array);
            for stamp in nested.into_iter().flatten() {
                reading
                    .timestamps
                    .push(verdict(stamp, false, read.id.as_deref())?);
            }
            reading.signatures.push(read);
        } else if let Some(stamp) = member(token, "Timestamp") {
            reading.timestamps.push(verdict(stamp, false, None)?);
        }
    }
    Ok(reading)
}

// ── At verification ─────────────────────────────────────────────────────────

/// What `verify` says of the DSS answer about one file.
#[derive(Debug, serde::Serialize)]
pub(crate) struct DssOutcome {
    /// The instance asked and the time, as the scan recorded them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) dss_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) asked_at: Option<String>,
    pub(crate) status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    /// `time-stamp-token` when the token of a time-stamp response was sent
    /// in place of the file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) sent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) report: Option<String>,
    /// The report was read again from the package, its bytes are those of
    /// the object anchored, and what is shown was read from it in this run.
    pub(crate) reproduced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) failure: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) validation_time: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) signatures: Vec<DssVerdict>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) timestamps: Vec<DssVerdict>,
}

/// The DSS answer about one file, read again from the package: the record
/// gives where the report is; what it says comes from its bytes, which must
/// be those of the object of the package that holds them.
pub(crate) fn reproduce(
    dir: &Path,
    objects: &[ObjectEntry],
    entry: &DssEntry,
    record: Option<&DssRecord>,
) -> DssOutcome {
    let mut outcome = DssOutcome {
        dss_url: record.map(|r| r.url.clone()),
        asked_at: entry
            .asked_at
            .clone()
            .or_else(|| record.map(|r| r.asked_at.clone())),
        status: entry.status.clone(),
        reason: entry.reason.clone(),
        sent: entry.sent.clone(),
        report: entry.report.clone(),
        reproduced: false,
        failure: None,
        policy: None,
        validation_time: None,
        signatures: Vec::new(),
        timestamps: Vec::new(),
    };
    if entry.status != STATUS_REPORT {
        return outcome;
    }
    let read = || -> Result<Reading, String> {
        let path = entry
            .report
            .as_deref()
            .ok_or("the record names no report")?;
        let relative = super::checked_relative(path, "report path").map_err(|e| e.to_string())?;
        let object = objects
            .iter()
            .find(|o| o.path == path && o.location == LOCATION_PACKAGE)
            .ok_or_else(|| format!("{path} is not an object of the package"))?;
        let bytes = std::fs::read(dir.join(relative)).map_err(|e| format!("{path}: {e}"))?;
        let digest = hex::encode(sha3_384(&bytes));
        if digest != object.sha3_384.to_ascii_lowercase()
            || entry
                .report_sha3_384
                .as_deref()
                .is_some_and(|recorded| recorded.to_ascii_lowercase() != digest)
        {
            return Err(format!(
                "{path} is not the report that was received and anchored (its SHA3-384 is now \
                 {digest})"
            ));
        }
        read_report(&bytes).map_err(|why| format!("{path} does not read as a report: {why}"))
    };
    match read() {
        Ok(reading) => {
            if reading.signatures != entry.signatures || reading.timestamps != entry.timestamps {
                outcome.failure = Some(
                    "the manifest does not repeat what the report says: shown as the report says"
                        .to_string(),
                );
            }
            outcome.reproduced = true;
            outcome.policy = reading.policy;
            outcome.validation_time = reading.validation_time;
            outcome.signatures = reading.signatures;
            outcome.timestamps = reading.timestamps;
        }
        Err(why) => outcome.failure = Some(why),
    }
    outcome
}

/// One line for a verdict of the DSS, in its own words.
pub(crate) fn verdict_line(kind: &str, verdict: &DssVerdict) -> String {
    let mut line = format!(
        "{kind} {}: {}",
        verdict.id.as_deref().unwrap_or("(no id)"),
        verdict.indication
    );
    if let Some(sub) = &verdict.sub_indication {
        line.push_str(&format!(" / {sub}"));
    }
    if let Some(level) = &verdict.level {
        line.push_str(&format!("; level {level}"));
    }
    if let Some(format) = &verdict.format {
        line.push_str(&format!("; format {format}"));
    }
    if let Some(by) = &verdict.signed_by {
        line.push_str(&format!("; by {by}"));
    }
    if let Some(time) = &verdict.time {
        line.push_str(&format!("; dated {time}"));
    }
    if let Some(parent) = &verdict.parent {
        line.push_str(&format!("; on {parent}"));
    }
    line
}

/// The lines `verify` prints for the DSS answer about one file.
pub(crate) fn outcome_lines(outcome: &DssOutcome) -> Vec<String> {
    let at = outcome
        .dss_url
        .as_deref()
        .unwrap_or("an unrecorded address");
    let when = outcome.asked_at.as_deref().unwrap_or("an unrecorded time");
    let sent = sent_note(outcome.sent.as_deref());
    let reason = outcome.reason.as_deref().unwrap_or_default();
    let mut lines = Vec::new();
    match outcome.status.as_str() {
        STATUS_REPORT => {
            match (&outcome.failure, outcome.reproduced) {
                (Some(why), false) => {
                    lines.push(format!(
                        "    DSS at {at}, asked {when}{sent}: report NOT REPRODUCED: {why}"
                    ));
                    return lines;
                }
                (Some(why), true) => lines.push(format!("    DSS report: {why}")),
                (None, _) => {}
            }
            lines.push(format!(
                "    what the DSS at {at} answered on {when} (its clock {}, policy \"{}\"; \
                 read again from {}), not a judgement of this program{sent}:",
                outcome.validation_time.as_deref().unwrap_or("not stated"),
                outcome.policy.as_deref().unwrap_or("not stated"),
                outcome.report.as_deref().unwrap_or_default(),
            ));
            if outcome.signatures.is_empty() && outcome.timestamps.is_empty() {
                lines.push("      no signature and no time-stamp found by the DSS".to_string());
            }
            for verdict in &outcome.signatures {
                lines.push(format!("      {}", verdict_line("signature", verdict)));
            }
            for verdict in &outcome.timestamps {
                lines.push(format!("      {}", verdict_line("time-stamp", verdict)));
            }
        }
        STATUS_NO_REPORT => lines.push(format!(
            "    NOT VALIDATED by the DSS at {at} ({when}){sent}: {reason}"
        )),
        _ => lines.push(format!("    NOT SENT to the DSS: {reason}")),
    }
    lines
}

/// What a printed line adds when the file was not sent as it is.
pub(crate) fn sent_note(sent: Option<&str>) -> &'static str {
    match sent {
        Some(SENT_TIME_STAMP_TOKEN) => " [sent: the time-stamp token taken out of the response]",
        Some(_) => " [sent: not the file as it is]",
        None => "",
    }
}

/// The sentence that goes with every DSS result shown.
pub(crate) const DSS_NOTE: &str = "The DSS lines say what that DSS instance answered on the day \
     shown, under its own policy and trusted lists; this program did not check its conclusions. \
     A report is as trustworthy as the instance that wrote it, and it is not the report of a \
     qualified validation service unless that instance is one, offered by a qualified trust \
     service provider.";
