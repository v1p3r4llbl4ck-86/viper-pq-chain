// SPDX-License-Identifier: BUSL-1.1
//! Offline evidence (`viper-evidence-v1`): a file that proves an attestation
//! is on the chain to someone who trusts only the network genesis.
//!
//! - `pqcd evidence fetch --node <url> --attestation <id> [--batch-proof
//!   <proof.json>] --out <evidence.json>` asks a node for the evidence file
//!   of an attestation, checks it, and writes it. With `--batch-proof` the
//!   inclusion proof of one document of a batch is put inside, so the file
//!   alone ties that document to the chain.
//! - `pqcd evidence verify <evidence.json> [--file <document> |
//!   --fingerprint <hex>] [--genesis <genesis.json>] [--bitcoin-header
//!   <hex|file>]... [--tsa-cert <file>]... [--json]` checks a file with the
//!   `viper-evidence` crate alone: no node, no network. It exits non-zero
//!   and names the check that failed. The last two flags bear on the
//!   external anchors of the file (ADR-081): a Bitcoin block header to
//!   check an OpenTimestamps proof against, and a certificate the reader
//!   trusts for time-stamps.
//! - `pqcd evidence reindex <node-config.json>` rebuilds, with the node
//!   stopped, the validator-set history index a node needs to serve
//!   evidence.
//! - `pqcd evidence seed <node-config.json> --proof <file>` completes, with
//!   the node stopped, the index of a node that started from a snapshot,
//!   from a snapshot proof or an evidence file of another node (G-09).

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use viper_evidence::{
    is_bundle, parse_bundle, parse_evidence, verify, verify_bundle, BatchProofFile, BundleReport,
    DocumentCheck, Evidence, EvidenceBundle, GenesisFile, Report, VerifyError, VerifyOptions,
    MAX_BUNDLE_LINKED,
};

pub const EVIDENCE_USAGE: &str = "Usage:
  pqcd evidence fetch --node <url> [--attestation <id>] \
[--batch-proof <proof.json> | --object-proof <proof.json>] [--follow <depth>] \
--out <evidence.json>
  pqcd evidence verify <evidence.json> [--file <document or folder> | --fingerprint <hex>] \
[--genesis <genesis.json>] [--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--json]
  pqcd evidence reindex <node-config.json>
  pqcd evidence seed <node-config.json> --proof <proof.json | evidence.json>

fetch    asks a node for the evidence of an attestation and writes it to a file.
         --attestation may be left out when the proof names one.
         --object-proof    the proof that a file, a folder or a chunk is part of
                           the object the attestation anchors (`pqcd imprint prove`).
         --follow          also fetch the evidence of what the attestation points at
                           (its previous version, its link targets), then of what
                           those point at, <depth> times, and write one bundle
                           (viper-evidence-bundle-v1) that verifies with no network.
verify   checks an evidence file, or a bundle of them, offline, against the
         network genesis alone.
         --bitcoin-header  an 80-byte Bitcoin block header (160 hex characters, or a
                           file with one per line): the block an OpenTimestamps proof
                           of the file ends in. Its Merkle root and proof of work are
                           checked; that it is in the Bitcoin chain is yours to check.
         --tsa-cert        a certificate you trust for time-stamps (PEM or DER): the
                           one of the authority, or of a certification authority
                           above it. At least one time-stamp must lead to it.
reindex  rebuilds the validator-set history index of a stopped node.
seed     completes that index on a stopped node that started from a snapshot,
         from a proof checked against its genesis: a snapshot proof, or the
         evidence file of any attestation from a node with a complete index
         (`fetch` it while this node runs and is in sync, then stop it).";

fn flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str> {
    args.get(i + 1)
        .map(String::as_str)
        .with_context(|| format!("{flag} requires a value\n{EVIDENCE_USAGE}"))
}

fn parse_attestation_id(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))
        .context("the attestation id must be hex")?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow!("the attestation id must be 32 bytes (64 hex characters)"))
}

#[derive(Debug, PartialEq, Eq)]
struct FetchArgs {
    node: String,
    attestation: Option<String>,
    batch_proof: Option<PathBuf>,
    object_proof: Option<PathBuf>,
    /// How many times to follow the pointers; `None` writes a plain file.
    follow: Option<usize>,
    out: PathBuf,
}

/// The most `--follow` accepts: a line of versions is followed one step at a
/// time, and a bundle holds [`MAX_BUNDLE_LINKED`] files at most.
const MAX_FOLLOW_DEPTH: usize = 64;

fn parse_follow_depth(value: &str) -> Result<usize> {
    match value.parse::<usize>() {
        Ok(depth) if (1..=MAX_FOLLOW_DEPTH).contains(&depth) => Ok(depth),
        _ => bail!("--follow takes a depth from 1 to {MAX_FOLLOW_DEPTH}, not {value:?}"),
    }
}

/// Arguments of `pqcd evidence fetch` (`args[0..3]` = `pqcd evidence fetch`).
fn parse_fetch_args(args: &[String]) -> Result<FetchArgs> {
    let mut node = None;
    let mut attestation = None;
    let mut batch_proof = None;
    let mut object_proof = None;
    let mut follow = None;
    let mut out = None;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--node" => node = Some(flag_value(args, i, flag)?.to_string()),
            "--attestation" => attestation = Some(flag_value(args, i, flag)?.to_string()),
            "--batch-proof" => batch_proof = Some(PathBuf::from(flag_value(args, i, flag)?)),
            "--object-proof" => object_proof = Some(PathBuf::from(flag_value(args, i, flag)?)),
            "--follow" => follow = Some(parse_follow_depth(flag_value(args, i, flag)?)?),
            "--out" => out = Some(PathBuf::from(flag_value(args, i, flag)?)),
            _ => bail!("unknown flag: {flag}\n{EVIDENCE_USAGE}"),
        }
        i += 2;
    }
    let node = node.with_context(|| format!("--node is required\n{EVIDENCE_USAGE}"))?;
    let out = out.with_context(|| format!("--out is required\n{EVIDENCE_USAGE}"))?;
    if batch_proof.is_some() && object_proof.is_some() {
        bail!("give --batch-proof or --object-proof, not both\n{EVIDENCE_USAGE}");
    }
    if attestation.is_none() && batch_proof.is_none() && object_proof.is_none() {
        bail!("give --attestation <id> (or a proof that names one)\n{EVIDENCE_USAGE}");
    }
    Ok(FetchArgs {
        node,
        attestation,
        batch_proof,
        object_proof,
        follow,
        out,
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct VerifyArgs {
    pub(crate) evidence: PathBuf,
    pub(crate) file: Option<PathBuf>,
    pub(crate) fingerprint: Option<String>,
    pub(crate) genesis: Option<PathBuf>,
    pub(crate) bitcoin_headers: Vec<String>,
    pub(crate) tsa_certs: Vec<PathBuf>,
    pub(crate) json: bool,
}

/// Arguments of `pqcd evidence verify` (`args[0..3]` = `pqcd evidence
/// verify`).
fn parse_verify_args(args: &[String]) -> Result<VerifyArgs> {
    let mut evidence = None;
    let mut file = None;
    let mut fingerprint = None;
    let mut genesis = None;
    let mut bitcoin_headers = Vec::new();
    let mut tsa_certs = Vec::new();
    let mut json = false;
    let mut i = 3;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--json" => {
                json = true;
                i += 1;
            }
            "--file" => {
                file = Some(PathBuf::from(flag_value(args, i, arg)?));
                i += 2;
            }
            "--fingerprint" => {
                fingerprint = Some(flag_value(args, i, arg)?.to_string());
                i += 2;
            }
            "--genesis" => {
                genesis = Some(PathBuf::from(flag_value(args, i, arg)?));
                i += 2;
            }
            "--bitcoin-header" => {
                bitcoin_headers.push(flag_value(args, i, arg)?.to_string());
                i += 2;
            }
            "--tsa-cert" => {
                tsa_certs.push(PathBuf::from(flag_value(args, i, arg)?));
                i += 2;
            }
            _ if arg.starts_with("--") => bail!("unknown flag: {arg}\n{EVIDENCE_USAGE}"),
            _ => {
                if evidence.replace(PathBuf::from(arg)).is_some() {
                    bail!("give one evidence file\n{EVIDENCE_USAGE}");
                }
                i += 1;
            }
        }
    }
    let evidence = evidence.with_context(|| format!("no evidence file given\n{EVIDENCE_USAGE}"))?;
    if file.is_some() && fingerprint.is_some() {
        bail!("give at most one of --file and --fingerprint\n{EVIDENCE_USAGE}");
    }
    Ok(VerifyArgs {
        evidence,
        file,
        fingerprint,
        genesis,
        bitcoin_headers,
        tsa_certs,
        json,
    })
}

/// The Bitcoin block headers of `--bitcoin-header` values: each value is a
/// header in hex, or a file with one header in hex per line (blank lines
/// and lines that start with `#` are skipped).
pub(crate) fn read_bitcoin_headers(
    values: &[String],
) -> Result<Vec<viper_evidence::BitcoinHeader>> {
    let mut headers = Vec::new();
    for value in values {
        let path = Path::new(value);
        if path.is_file() {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("--bitcoin-header {value}: unreadable"))?;
            for line in text.lines().map(str::trim) {
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                headers.push(
                    viper_evidence::BitcoinHeader::from_hex(line)
                        .map_err(|e| anyhow!("--bitcoin-header {value}: {e}"))?,
                );
            }
        } else {
            headers.push(
                viper_evidence::BitcoinHeader::from_hex(value)
                    .map_err(|e| anyhow!("--bitcoin-header: {e}"))?,
            );
        }
    }
    Ok(headers)
}

/// The certificates of `--tsa-cert` files, DER.
pub(crate) fn read_tsa_certs(paths: &[PathBuf]) -> Result<Vec<Vec<u8>>> {
    let mut certs = Vec::new();
    for path in paths {
        let bytes = std::fs::read(path)
            .with_context(|| format!("--tsa-cert {}: unreadable", path.display()))?;
        certs.extend(
            pqc_tsa::token::parse_certificates(&bytes)
                .map_err(|e| anyhow!("--tsa-cert {}: {e}", path.display()))?,
        );
    }
    Ok(certs)
}

/// Why `pqcd evidence verify` did not end in a verified report.
#[derive(Debug)]
pub(crate) enum VerifyFailure {
    /// The command line or a file beside the evidence is unusable.
    Usage(anyhow::Error),
    /// The evidence failed a check.
    Check(VerifyError),
}

/// Everything `pqcd evidence verify` does before printing. Reads local
/// files only.
pub(crate) fn run_verify(args: &VerifyArgs) -> std::result::Result<Report, VerifyFailure> {
    Ok(match run_verify_any(args)? {
        Verdict::One(report) => *report,
        // To a caller that shows one attestation a bundle is its first
        // evidence, verified only when every file of the bundle is.
        Verdict::Bundle(bundle) => {
            let mut report = bundle.evidence;
            report.verified = bundle.verified;
            report
        }
    })
}

/// What `pqcd evidence verify` found the file to be, verified.
#[derive(Debug)]
pub(crate) enum Verdict {
    /// A `viper-evidence-v1` or `-v2` file.
    One(Box<Report>),
    /// A `viper-evidence-bundle-v1` file.
    Bundle(Box<BundleReport>),
}

impl Verdict {
    /// The report of the attestation the file is about.
    pub(crate) fn first(&self) -> &Report {
        match self {
            Verdict::One(report) => report,
            Verdict::Bundle(bundle) => &bundle.evidence,
        }
    }
}

/// [`run_verify`] for a file that may be a bundle.
pub(crate) fn run_verify_any(args: &VerifyArgs) -> std::result::Result<Verdict, VerifyFailure> {
    let genesis = match &args.genesis {
        Some(path) => Some(
            GenesisFile::from_path(path)
                .map_err(|e| VerifyFailure::Usage(anyhow!("--genesis {}: {e}", path.display())))?,
        ),
        None => None,
    };
    let document = match (&args.file, &args.fingerprint) {
        (Some(path), _) => {
            if !path.is_file() && !path.is_dir() {
                return Err(VerifyFailure::Usage(anyhow!(
                    "--file {}: no such file or folder",
                    path.display()
                )));
            }
            Some(DocumentCheck::File(path.clone()))
        }
        (None, Some(hexval)) => Some(DocumentCheck::Fingerprint(
            hex::decode(hexval.trim().trim_start_matches("0x"))
                .map_err(|_| VerifyFailure::Usage(anyhow!("--fingerprint must be hex")))?,
        )),
        (None, None) => None,
    };
    let bytes = std::fs::read(&args.evidence).map_err(|e| {
        VerifyFailure::Usage(anyhow!("failed to read {}: {e}", args.evidence.display()))
    })?;
    let bitcoin_headers =
        read_bitcoin_headers(&args.bitcoin_headers).map_err(VerifyFailure::Usage)?;
    let tsa_trusted_certs = read_tsa_certs(&args.tsa_certs).map_err(VerifyFailure::Usage)?;
    let options = VerifyOptions {
        genesis,
        document,
        bitcoin_headers,
        tsa_trusted_certs,
    };
    if is_bundle(&bytes) {
        let bundle = parse_bundle(&bytes).map_err(VerifyFailure::Check)?;
        return verify_bundle(&bundle, &options)
            .map(|report| Verdict::Bundle(Box::new(report)))
            .map_err(VerifyFailure::Check);
    }
    let evidence = parse_evidence(&bytes).map_err(VerifyFailure::Check)?;
    verify(&evidence, &options)
        .map(|report| Verdict::One(Box::new(report)))
        .map_err(VerifyFailure::Check)
}

/// The network anchor of the report was compared with nothing: the build
/// does not know the chain id and no genesis file was given.
pub(crate) fn anchor_unverified(report: &Report) -> bool {
    !report.network.known_network && report.network.genesis_file_sha256.is_none()
}

pub(crate) fn anchor_warning(chain_id: &str) -> String {
    format!(
        "\
==============================================================================
WARNING: THE NETWORK ANCHOR IS UNVERIFIED.
This build does not know the network {chain_id:?} and no --genesis file was
given. Every check below was made against the genesis validator set written
INSIDE the evidence file, and anyone can write a file with validators of
their own. Get the genesis.json of the network from a source you trust and
run again with --genesis <genesis.json>.
=============================================================================="
    )
}

fn failure_json(error: &VerifyError) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "verified": false,
        "check": error.check.name(),
        "detail": error.detail,
    }))
    .unwrap_or_else(|_| "{\"verified\": false}".to_string())
}

fn cmd_evidence_verify(args: &[String]) -> Result<()> {
    let parsed = parse_verify_args(args)?;
    match run_verify_any(&parsed) {
        Ok(verdict) => {
            let report = verdict.first();
            let unverified = anchor_unverified(report);
            if unverified {
                eprintln!("{}", anchor_warning(&report.network.chain_id));
            }
            let (json, text) = match &verdict {
                Verdict::One(report) => (report.to_json(), report.render_text()),
                Verdict::Bundle(bundle) => (bundle.to_json(), bundle.render_text()),
            };
            if parsed.json {
                println!("{json}");
            } else {
                if unverified {
                    println!("{}\n", anchor_warning(&report.network.chain_id));
                }
                print!("{text}");
            }
            if unverified {
                bail!(
                    "NOT VERIFIED: {} — network {:?} is not recognised and no --genesis file was given",
                    parsed.evidence.display(),
                    report.network.chain_id
                );
            }
            Ok(())
        }
        Err(VerifyFailure::Usage(e)) => Err(e),
        Err(VerifyFailure::Check(error)) => {
            if parsed.json {
                println!("{}", failure_json(&error));
            }
            bail!("NOT VERIFIED: {} — {error}", parsed.evidence.display())
        }
    }
}

pub(crate) fn read_batch_proof(path: &Path) -> Result<BatchProofFile> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("{} is not a batch proof file", path.display()))
}

/// Which attestation to ask for: the one given, the one the batch proof
/// names, and never two different ones.
fn resolve_attestation(given: Option<&str>, proof: Option<&BatchProofFile>) -> Result<[u8; 32]> {
    resolve_named(
        given,
        proof
            .and_then(|p| p.anchor.as_ref())
            .map(|a| a.attestation_id.as_str()),
    )
}

/// The same choice, between the id given and the one a proof names.
fn resolve_named(given: Option<&str>, named: Option<&str>) -> Result<[u8; 32]> {
    match (given, named) {
        (Some(given), Some(named)) => {
            let id = parse_attestation_id(given)?;
            if parse_attestation_id(named).ok() != Some(id) {
                bail!("--attestation {given} differs from the one the proof names ({named})");
            }
            Ok(id)
        }
        (Some(given), None) => parse_attestation_id(given),
        (None, Some(named)) => {
            parse_attestation_id(named).context("the attestation id inside the proof is not valid")
        }
        (None, None) => {
            bail!("the proof names no attestation (it was not stamped): give --attestation <id>")
        }
    }
}

/// `GET <node>/v1/evidence/<id>`, with the node's answer turned into words.
pub(crate) async fn fetch_evidence(node: &str, id: &[u8; 32]) -> Result<Evidence> {
    let id_hex = hex::encode(id);
    let url = format!("{}/v1/evidence/{id_hex}", node.trim_end_matches('/'));
    let resp = reqwest::Client::new()
        .get(&url)
        .send()
        .await
        .with_context(|| format!("failed to reach node at {url}"))?;
    let status = resp.status();
    let body = resp
        .bytes()
        .await
        .with_context(|| format!("{url} did not answer in full"))?;
    if !status.is_success() {
        let message = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or_default();
        match status {
            reqwest::StatusCode::NOT_FOUND => {
                bail!("NOT FOUND: the node has no attestation {id_hex} (or serves no evidence)")
            }
            reqwest::StatusCode::SERVICE_UNAVAILABLE => bail!(
                "the node cannot build evidence: {message}\nAsk another node of the network, \
                 or its operator."
            ),
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                bail!("the node is rate limiting this address: {message}")
            }
            _ => bail!("{url} answered HTTP {status} {message}"),
        }
    }
    let evidence = parse_evidence(&body)
        .map_err(|e| anyhow!("{url} did not answer with an evidence file: {e}"))?;
    if evidence.attestation_id.as_slice() != id.as_slice() {
        bail!("{url} answered with the evidence of another attestation");
    }
    Ok(evidence)
}

/// The evidence of an attestation as a node gives it, with the batch proof of
/// one document put inside when there is one, and checked: the node is not
/// trusted, so what it sent is verified before anyone keeps it.
pub(crate) async fn fetch_checked_evidence(
    node: &str,
    id: &[u8; 32],
    proof: Option<BatchProofFile>,
) -> Result<(Evidence, Report)> {
    check_fetched(fetch_evidence(node, id).await?, proof)
}

/// What a node sent, with the batch proof of one document put inside when
/// there is one, verified offline before it is kept.
pub(crate) fn check_fetched(
    mut evidence: Evidence,
    proof: Option<BatchProofFile>,
) -> Result<(Evidence, Report)> {
    evidence.batch_proof = proof;
    let report = verify(&evidence, &VerifyOptions::default()).map_err(|e| {
        anyhow!("the evidence the node sent does not verify ({e}); nothing was written")
    })?;
    Ok((evidence, report))
}

/// An evidence file as it is written to disk.
pub(crate) fn evidence_text(evidence: &Evidence) -> Result<String> {
    let mut text = serde_json::to_string_pretty(evidence).context("failed to encode evidence")?;
    text.push('\n');
    Ok(text)
}

/// A bundle as it is written to disk.
pub(crate) fn bundle_text(bundle: &EvidenceBundle) -> Result<String> {
    let mut text = serde_json::to_string_pretty(bundle).context("failed to encode the bundle")?;
    text.push('\n');
    Ok(text)
}

/// What `--follow` gathered.
pub(crate) struct Followed {
    /// The evidence of the attestations reached, in the order they were.
    pub(crate) linked: Vec<Evidence>,
    /// Targets within the depth whose evidence could not be had, with why.
    pub(crate) skipped: Vec<String>,
}

/// The evidence of what `first` points at, then of what those point at,
/// `depth` times, each checked as it arrives. A target the node cannot give
/// evidence for is left out and named: the bundle then reports that pointer
/// as not followed.
pub(crate) async fn follow_pointers(node: &str, first: &Report, depth: usize) -> Result<Followed> {
    let targets = |report: &Report| -> Vec<String> {
        viper_evidence::bundle::pointers_of(report)
            .into_iter()
            .map(|(_, _, _, target)| target)
            .collect()
    };
    let mut seen = std::collections::BTreeSet::from([first.attestation.attestation_id.clone()]);
    let mut frontier = targets(first);
    let mut followed = Followed {
        linked: Vec::new(),
        skipped: Vec::new(),
    };
    for _ in 0..depth {
        let mut next = Vec::new();
        for target in std::mem::take(&mut frontier) {
            if !seen.insert(target.clone()) {
                continue;
            }
            if followed.linked.len() >= MAX_BUNDLE_LINKED {
                followed.skipped.push(format!(
                    "{target}: a bundle holds {MAX_BUNDLE_LINKED} files at most"
                ));
                continue;
            }
            let id = parse_attestation_id(&target)?;
            match fetch_checked_evidence(node, &id, None).await {
                Ok((evidence, report)) => {
                    next.extend(targets(&report));
                    followed.linked.push(evidence);
                }
                Err(error) => followed.skipped.push(format!("{target}: {error}")),
            }
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }
    Ok(followed)
}

/// What a node sent, with the proof of a part of the anchored object put
/// inside. A proof that ends at a chunk cannot be followed without the chunk,
/// so the node's evidence is verified first, and the proof must start from
/// the object it shows; any other proof is then verified whole.
pub(crate) fn check_fetched_object(
    evidence: Evidence,
    mut proof: viper_evidence::ObjectProofFile,
) -> Result<(Evidence, Report)> {
    let (mut evidence, report) = check_fetched(evidence, None)?;
    let parsed = viper_evidence::object::parse_object_proof(&proof).map_err(|e| anyhow!(e))?;
    let anchored = report.object.as_ref().is_some_and(|object| {
        object.kind == parsed.root_kind.name() && object.imprint == hex::encode(parsed.root)
    });
    if !anchored {
        bail!(
            "attestation {} does not anchor the object the proof starts from ({} {}); nothing \
             was written",
            report.attestation.attestation_id,
            parsed.root_kind.name(),
            hex::encode(parsed.root)
        );
    }
    if proof.anchor.is_none() {
        proof = viper_evidence::object::with_anchor(
            proof,
            &report.network.chain_id,
            &report.attestation.attestation_id,
        );
    }
    evidence.object_proof = Some(proof);
    if parsed.ends_at_chunk() {
        return Ok((evidence, report));
    }
    let report = verify(&evidence, &VerifyOptions::default())
        .map_err(|e| anyhow!("the object proof does not verify ({e}); nothing was written"))?;
    Ok((evidence, report))
}

async fn cmd_evidence_fetch(args: &[String]) -> Result<()> {
    let parsed = parse_fetch_args(args)?;
    let proof = parsed
        .batch_proof
        .as_deref()
        .map(read_batch_proof)
        .transpose()?;
    let object_proof = parsed
        .object_proof
        .as_deref()
        .map(super::imprint::read_object_proof)
        .transpose()?;
    let (evidence, report) = match object_proof {
        Some(object_proof) => {
            let id = resolve_named(
                parsed.attestation.as_deref(),
                object_proof
                    .anchor
                    .as_ref()
                    .map(|a| a.attestation_id.as_str()),
            )?;
            check_fetched_object(fetch_evidence(&parsed.node, &id).await?, object_proof)?
        }
        None => {
            let id = resolve_attestation(parsed.attestation.as_deref(), proof.as_ref())?;
            fetch_checked_evidence(&parsed.node, &id, proof).await?
        }
    };
    let chunk_proof = evidence.object_proof.as_ref().is_some_and(|p| {
        matches!(
            p.steps.last(),
            Some(viper_evidence::ObjectProofStep::Chunk { .. })
        )
    });
    let followed = match parsed.follow {
        Some(depth) => Some(follow_pointers(&parsed.node, &report, depth).await?),
        None => None,
    };
    let (text, bundle_report) = match &followed {
        Some(followed) => {
            let bundle = EvidenceBundle::new(evidence.clone(), followed.linked.clone());
            let bundle_report = verify_bundle(&bundle, &VerifyOptions::default()).map_err(|e| {
                anyhow!(
                    "the evidence the node sent does not make a bundle ({e}); nothing was written"
                )
            })?;
            (bundle_text(&bundle)?, Some(bundle_report))
        }
        None => (evidence_text(&evidence)?, None),
    };
    std::fs::write(&parsed.out, text)
        .with_context(|| format!("failed to write {}", parsed.out.display()))?;

    if anchor_unverified(&report) {
        eprintln!("{}", anchor_warning(&report.network.chain_id));
    }
    println!("evidence written to {}", parsed.out.display());
    println!("network: {}", report.network.chain_id);
    println!("attestation_id: {}", report.attestation.attestation_id);
    println!("created in block: {}", report.block.height);
    println!("state as of block: {}", report.state_block.height);
    println!(
        "validator-set changes carried: {}",
        report.validator_set_changes.len()
    );
    if let Some(batch) = &report.batch {
        println!(
            "batch proof inside: document {} ({})",
            batch.document_index, batch.document_name
        );
    }
    if let Some(object) = &report.object {
        println!("object: {} {}", object.kind, object.imprint);
    }
    if let Some(proof) = &evidence.object_proof {
        let part = viper_evidence::object::parse_object_proof(proof)
            .map(|p| p.part())
            .unwrap_or_default();
        println!(
            "object proof inside: {}{}",
            if part.is_empty() {
                "(the object)"
            } else {
                &part
            },
            if chunk_proof {
                ", one chunk (checked when you verify with --file <chunk>)"
            } else {
                ""
            }
        );
    }
    match &report.anchors {
        Some(anchors) => println!(
            "external anchors: window {}..={}, {} time-stamp(s), {} OpenTimestamps proof(s) \
             ({} complete)",
            anchors.first_height,
            anchors.last_height,
            anchors.tsa.len(),
            anchors.ots.len(),
            anchors
                .ots
                .iter()
                .filter(|o| o.status == "complete")
                .count()
        ),
        None => println!(
            "external anchors: none yet for block {} (fetch again later if the node anchors)",
            report.block.height
        ),
    }
    if let (Some(followed), Some(bundle)) = (&followed, &bundle_report) {
        println!(
            "bundle: {} evidence file(s) of what it points at inside, {} pointer(s) not followed",
            bundle.linked.len(),
            bundle.pointers_not_followed
        );
        for line in &followed.skipped {
            println!("  not fetched: {line}");
        }
    }
    println!(
        "Check it anywhere, with no node and no network:\n  pqcd evidence verify {}{}",
        parsed.out.display(),
        if chunk_proof {
            " --file <chunk>"
        } else if report.object.is_some() {
            " --file <file or folder>"
        } else if report.batch.is_some() || report.attestation.fingerprint.is_some() {
            " --file <document>"
        } else {
            ""
        }
    );
    println!(
        "note: the file says what the chain held at block {}. A later revocation is not in \
         it: fetch again for a newer one.",
        report.state_block.height
    );
    Ok(())
}

fn cmd_evidence_reindex(args: &[String]) -> Result<()> {
    let config_path = args
        .get(3)
        .with_context(|| format!("no node configuration given\n{EVIDENCE_USAGE}"))?;
    if args.len() > 4 {
        bail!("{EVIDENCE_USAGE}");
    }
    eprintln!("replaying the stored blocks from genesis (the node must be stopped)...");
    let report = pqcd::evidence::reindex_from_config_path(Path::new(config_path), |height| {
        if height.is_multiple_of(10_000) {
            eprintln!("  block {height}");
        }
    })?;
    println!("REINDEX_OK");
    println!("indexed from genesis to height: {}", report.height);
    println!(
        "validator-set changes: {}{}",
        report.validator_set_changes.len(),
        if report.validator_set_changes.is_empty() {
            String::new()
        } else {
            format!(
                " (at heights {})",
                report
                    .validator_set_changes
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    );
    println!("Start the node again: it serves GET /v1/evidence/<attestation_id>.");
    Ok(())
}

fn cmd_evidence_seed(args: &[String]) -> Result<()> {
    let config_path = args
        .get(3)
        .with_context(|| format!("no node configuration given\n{EVIDENCE_USAGE}"))?;
    let proof_path = match args.get(4).map(String::as_str) {
        Some("--proof") => flag_value(args, 4, "--proof")?,
        _ => bail!("{EVIDENCE_USAGE}"),
    };
    if args.len() > 6 {
        bail!("{EVIDENCE_USAGE}");
    }
    eprintln!("checking the proof against this node's genesis (the node must be stopped)...");
    let report =
        pqcd::evidence::seed_from_config_path(Path::new(config_path), Path::new(proof_path))?;
    println!("SEED_OK");
    println!("index complete from genesis to height: {}", report.height);
    println!(
        "validator-set changes: {}",
        report
            .validator_set_changes
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("Start the node again: it serves GET /v1/evidence/<attestation_id> and proves its snapshots.");
    Ok(())
}

/// `pqcd evidence <fetch|verify|reindex|seed>`.
pub async fn cmd_evidence(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("fetch") => cmd_evidence_fetch(args).await,
        Some("verify") => cmd_evidence_verify(args),
        Some("reindex") => cmd_evidence_reindex(args),
        Some("seed") => cmd_evidence_seed(args),
        _ => bail!("{EVIDENCE_USAGE}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(rest: &[&str]) -> Vec<String> {
        ["pqcd", "evidence"]
            .iter()
            .chain(rest)
            .map(|s| (*s).to_string())
            .collect()
    }

    fn temp_file(tag: &str, contents: &[u8]) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pqcd-evidence-cli-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::write(&path, contents).expect("write");
        path
    }

    #[test]
    fn fetch_arguments_are_parsed() {
        let id = "ab".repeat(32);
        let parsed = parse_fetch_args(&args(&[
            "fetch",
            "--node",
            "http://127.0.0.1:1",
            "--attestation",
            &id,
            "--batch-proof",
            "p.json",
            "--follow",
            "3",
            "--out",
            "e.json",
        ]))
        .expect("parses");
        assert_eq!(
            parsed,
            FetchArgs {
                node: "http://127.0.0.1:1".to_string(),
                attestation: Some(id),
                batch_proof: Some(PathBuf::from("p.json")),
                object_proof: None,
                follow: Some(3),
                out: PathBuf::from("e.json"),
            }
        );
    }

    #[test]
    fn follow_takes_a_depth_and_nothing_else() {
        let id = "ab".repeat(32);
        let with = |depth: &str| {
            parse_fetch_args(&args(&[
                "fetch",
                "--node",
                "http://n",
                "--attestation",
                &id,
                "--out",
                "e.json",
                "--follow",
                depth,
            ]))
        };
        assert_eq!(with("1").expect("parses").follow, Some(1));
        assert_eq!(with("64").expect("parses").follow, Some(64));
        for bad in ["0", "65", "all", "-1", ""] {
            let error = with(bad).expect_err("must be refused").to_string();
            assert!(error.contains("--follow takes a depth"), "{bad}: {error}");
        }
        let plain = parse_fetch_args(&args(&[
            "fetch",
            "--node",
            "http://n",
            "--attestation",
            &id,
            "--out",
            "e.json",
        ]))
        .expect("parses");
        assert_eq!(plain.follow, None);
    }

    /// The bundle made on `viper-testnet-7` that the tests of
    /// `viper-evidence` read: a result, the version it derives from, and the
    /// version before.
    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../viper-evidence/tests/fixtures")
            .join(name)
    }

    #[test]
    fn a_bundle_is_verified_whole_and_its_first_document_compared() {
        let parsed = VerifyArgs {
            evidence: fixture("testnet7-links.bundle.json"),
            file: Some(fixture("testnet7-links-document.txt")),
            ..VerifyArgs::default()
        };
        let Verdict::Bundle(bundle) = run_verify_any(&parsed).expect("verifies") else {
            panic!("a bundle must be read as a bundle");
        };
        assert!(bundle.verified);
        assert!(bundle.evidence.document_matched);
        assert_eq!(bundle.linked.len(), 2);
        assert_eq!(bundle.pointers.len(), 3);
        assert_eq!(bundle.pointers_not_followed, 0);
        // A caller that shows one attestation gets the first of the bundle.
        let first = run_verify(&parsed).expect("verifies");
        assert_eq!(first, bundle.evidence);

        // Another document is refused on the first evidence.
        let other = VerifyArgs {
            file: Some(fixture("hello-world.txt.ots")),
            ..parsed
        };
        match run_verify_any(&other) {
            Err(VerifyFailure::Check(error)) => {
                assert_eq!(error.check.name(), "document.fingerprint")
            }
            other => panic!("expected a failed check, got {other:?}"),
        }
    }

    #[test]
    fn fetch_needs_a_node_an_output_and_an_attestation() {
        let id = "ab".repeat(32);
        for missing in [
            vec!["fetch", "--attestation", &id, "--out", "e.json"],
            vec!["fetch", "--node", "http://n", "--attestation", &id],
            vec!["fetch", "--node", "http://n", "--out", "e.json"],
            vec!["fetch", "--node", "http://n", "--out"],
            vec![
                "fetch", "--node", "http://n", "--out", "e.json", "--what", "x",
            ],
        ] {
            let err = parse_fetch_args(&args(&missing)).expect_err("must not parse");
            assert!(err.to_string().contains("Usage:"), "{err}");
        }
    }

    #[test]
    fn the_attestation_comes_from_the_flag_or_the_batch_proof_never_two_different() {
        let id = [0xAB; 32];
        let id_hex = hex::encode(id);
        let proof = |anchor: Option<&str>| BatchProofFile {
            format: "viper-batch-proof-v1".to_string(),
            tree_hash: "sha3-384".to_string(),
            root: String::new(),
            schema_id: String::new(),
            anchor: anchor.map(|a| viper_evidence::BatchAnchor {
                chain_id: "x".to_string(),
                attestation_id: a.to_string(),
            }),
            count: 1,
            document: viper_evidence::BatchDocument {
                index: 0,
                name: "d".to_string(),
                fingerprint_alg: "sha3-384".to_string(),
                fingerprint: String::new(),
            },
            path: Vec::new(),
        };
        assert_eq!(resolve_attestation(Some(&id_hex), None).expect("flag"), id);
        assert_eq!(
            resolve_attestation(Some(&format!("0x{}", id_hex.to_uppercase())), None)
                .expect("0x and upper case"),
            id
        );
        assert_eq!(
            resolve_attestation(None, Some(&proof(Some(&id_hex)))).expect("proof"),
            id
        );
        assert_eq!(
            resolve_attestation(Some(&id_hex), Some(&proof(Some(&id_hex)))).expect("both"),
            id
        );
        assert!(resolve_attestation(Some(&"cd".repeat(32)), Some(&proof(Some(&id_hex)))).is_err());
        assert!(resolve_attestation(None, Some(&proof(None))).is_err());
        assert!(resolve_attestation(Some("abcd"), None).is_err());
    }

    #[test]
    fn verify_arguments_are_parsed_in_any_order() {
        let parsed = parse_verify_args(&args(&[
            "verify",
            "--json",
            "--genesis",
            "g.json",
            "e.json",
            "--file",
            "doc.pdf",
        ]))
        .expect("parses");
        assert_eq!(
            parsed,
            VerifyArgs {
                evidence: PathBuf::from("e.json"),
                file: Some(PathBuf::from("doc.pdf")),
                fingerprint: None,
                genesis: Some(PathBuf::from("g.json")),
                bitcoin_headers: Vec::new(),
                tsa_certs: Vec::new(),
                json: true,
            }
        );
        let plain = parse_verify_args(&args(&["verify", "e.json"])).expect("parses");
        assert!(!plain.json);
        assert_eq!(plain.file, None);
    }

    #[test]
    fn verify_refuses_bad_command_lines() {
        for bad in [
            vec!["verify"],
            vec!["verify", "a.json", "b.json"],
            vec!["verify", "a.json", "--file", "d", "--fingerprint", "00"],
            vec!["verify", "a.json", "--genesis"],
            vec!["verify", "a.json", "--node", "http://n"],
        ] {
            let err = parse_verify_args(&args(&bad)).expect_err("must not parse");
            assert!(err.to_string().contains("Usage:"), "{err}");
        }
    }

    #[test]
    fn a_file_that_is_not_evidence_fails_the_format_check() {
        let path = temp_file("not-evidence", b"{\"format\": \"something-else\"}");
        let parsed =
            parse_verify_args(&args(&["verify", path.to_str().expect("utf-8")])).expect("parses");
        let failure = run_verify(&parsed).expect_err("must fail");
        let _ = std::fs::remove_file(&path);
        match failure {
            VerifyFailure::Check(error) => {
                assert_eq!(error.check.name(), "format");
                let json: serde_json::Value =
                    serde_json::from_str(&failure_json(&error)).expect("json");
                assert_eq!(json["verified"], false);
                assert_eq!(json["check"], "format");
            }
            VerifyFailure::Usage(e) => panic!("expected a failed check, got {e}"),
        }
    }

    #[test]
    fn a_missing_file_is_a_usage_error_not_a_failed_check() {
        let parsed =
            parse_verify_args(&args(&["verify", "/nonexistent/evidence.json"])).expect("parses");
        assert!(matches!(run_verify(&parsed), Err(VerifyFailure::Usage(_))));
        let evidence = temp_file("missing-doc", b"{}");
        let parsed = parse_verify_args(&args(&[
            "verify",
            evidence.to_str().expect("utf-8"),
            "--file",
            "/nonexistent/document",
        ]))
        .expect("parses");
        let outcome = run_verify(&parsed);
        let _ = std::fs::remove_file(&evidence);
        assert!(matches!(outcome, Err(VerifyFailure::Usage(_))));
    }

    #[test]
    fn the_unverified_anchor_warning_names_the_network_and_the_remedy() {
        let warning = anchor_warning("my-devnet");
        assert!(warning.contains("UNVERIFIED"));
        assert!(warning.contains("\"my-devnet\""));
        assert!(warning.contains("--genesis"));
    }

    #[tokio::test]
    async fn the_subcommand_is_required() {
        let err = cmd_evidence(&args(&[])).await.expect_err("usage");
        assert!(err.to_string().contains("pqcd evidence verify"));
        let err = cmd_evidence(&args(&["reindex"])).await.expect_err("usage");
        assert!(err.to_string().contains("no node configuration given"));
    }
}
