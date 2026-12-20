// SPDX-License-Identifier: BUSL-1.1
//! `pqcd export`: an evidence file (`viper-evidence-v1`) written in the
//! formats other systems already read, and their offline verification
//! (`specs/exports.md`, ADR-083).
//!
//! - `pqcd export ers <evidence.json> --file <document> --out <file>` asks a
//!   time-stamping authority for an RFC 3161 time-stamp and writes an
//!   RFC 4998 evidence record over the document and its evidence file.
//! - `pqcd export vc ... --wallet <keystore>` writes a W3C verifiable
//!   credential secured with COSE, signed with the wallet's ML-DSA key.
//! - `pqcd export scitt ... --wallet <keystore>` writes an IETF SCITT
//!   signed statement over the hash of the document, with the evidence in
//!   its unprotected header.
//! - Given a renewal package instead of an evidence file, each of the three
//!   writes one file per document into `--out <dir>` and an index.
//! - `pqcd export verify <file>` checks any of them with no node and no
//!   network, ending with the verification of the evidence file.
//!
//! The formats, what each conforms to and what it does not, are in the
//! `viper-export` crate; this module reads files, asks the authority, holds
//! the wallet and prints.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use viper_evidence::{GenesisFile, VerifyOptions};
use viper_export::{ers, kind, scitt, vc, ExportError, ExportReport, Kind, Signer, Source};
use zeroize::Zeroizing;

use super::evidence::{
    anchor_unverified, anchor_warning, read_batch_proof, read_bitcoin_headers, read_tsa_certs,
};
use super::renew::{export_objects, is_renewal_package, ExportObject};
use super::wallet::batch::{read_json, write_json};
use super::wallet::long_term::{flag_value, read_passphrase};

pub const EXPORT_USAGE: &str = "Usage:
  pqcd export ers   <evidence.json> --file <document> --out <file.ers> [--tsa <url>] \
[--batch-proof <proof.json>] [--genesis <genesis.json>]
  pqcd export vc    <evidence.json> --file <document> --wallet <keystore> --out <file.vc.cose> \
[--batch-proof <proof.json>] [--genesis <genesis.json>]
  pqcd export scitt <evidence.json> --file <document> --wallet <keystore> \
--out <file.scitt.cose> [--batch-proof <proof.json>] [--genesis <genesis.json>]
  pqcd export <ers|vc|scitt> <package> --out <dir> [--root <dir>] [--wallet <keystore>] \
[--tsa <url>] [--genesis <genesis.json>]
  pqcd export verify <file> [--file <document>] [--evidence <evidence.json>] \
[--genesis <genesis.json>] [--bitcoin-header <hex|file>]... [--tsa-cert <file>]... \
[--ers-tsa-cert <file>]... [--json]
  pqcd export verify <dir> --package <package> [--root <dir>] [same flags]

ers      an RFC 4998 evidence record (DER) over the document and its evidence file,
         with a new RFC 3161 time-stamp asked of --tsa (default
         http://timestamp.digicert.com). Only two hashes leave this machine. Keep the
         evidence file beside the record: it is one of the two files the record covers.
vc       a W3C verifiable credential (data model 2.0) in a COSE_Sign1
         (application/vc+cose), signed with ML-DSA (RFC 9964) by the wallet that signed
         the attestation. The evidence file is inside.
scitt    an IETF SCITT signed statement (RFC 9943) over the SHA-256 of the document
         (RFC 9995), signed the same way, with the evidence file in the unprotected
         header. It is not a transparent statement: there is no receipt.
         A renewal package gives one file per document and an index in --out <dir>.
         --batch-proof  put this proof into the evidence first, when the evidence file
                        was fetched without it; the evidence with the proof is written
                        beside the export as <out>.evidence.json
         --root         where the documents of the package are now
verify   checks an export offline: its own structure and signature, then the evidence
         file it carries or covers. An evidence record needs --file and --evidence.
         --evidence      the evidence file of a record, or one to use instead of the one
                         inside a statement
         --tsa-cert      a certificate trusted for the time-stamps inside the evidence
         --ers-tsa-cert  a certificate trusted for the time-stamp of an evidence record
         --package       verify every export an index in <dir> lists, with the documents
                         and evidence files of this package";

pub(crate) const DEFAULT_TSA: &str = "http://timestamp.digicert.com";
const INDEX_FORMAT: &str = "viper-export-index-v1";
const CREATED_BY: &str = concat!("pqcd ", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Ers,
    Vc,
    Scitt,
}

impl Format {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "ers" => Some(Self::Ers),
            "vc" => Some(Self::Vc),
            "scitt" => Some(Self::Scitt),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Ers => "ers",
            Self::Vc => "vc",
            Self::Scitt => "scitt",
        }
    }

    /// What is added to the name of a document in a package export.
    const fn extension(self) -> &'static str {
        match self {
            Self::Ers => "ers",
            Self::Vc => "vc.cose",
            Self::Scitt => "scitt.cose",
        }
    }

    const fn needs_wallet(self) -> bool {
        !matches!(self, Self::Ers)
    }
}

/// The index a package export writes: which file is the export of which
/// object, so `verify` finds the document and the evidence of each.
#[derive(Debug, Serialize, Deserialize)]
struct Index {
    format: String,
    export: String,
    created_by: String,
    records: Vec<IndexRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct IndexRecord {
    /// Index of the object in the manifest of the package.
    index: usize,
    /// Path of the object as the manifest writes it.
    path: String,
    /// The evidence file, relative to the package.
    evidence: String,
    /// The export, relative to the directory of the index.
    file: String,
    /// SHA-256 of the export. Informative.
    sha256: String,
}

fn index_name(format: Format) -> String {
    format!("{}.index.json", format.name())
}

// ── The wallet ──────────────────────────────────────────────────────────────

/// The ML-DSA key of a keystore, decrypted once for a run.
pub(crate) struct WalletSigner {
    alg: pqc_crypto::AlgId,
    seed: Zeroizing<[u8; 32]>,
    public_key: Vec<u8>,
}

impl WalletSigner {
    pub(crate) fn open(path: &str) -> Result<Self> {
        Self::open_with(path, &Zeroizing::new(read_passphrase()?))
    }

    /// [`WalletSigner::open`] with the passphrase the caller holds.
    pub(crate) fn open_with(path: &str, passphrase: &Zeroizing<String>) -> Result<Self> {
        let keystore = pqcd::wallet::Keystore::load(Path::new(path))?;
        let alg = keystore.parsed_alg_id()?;
        let public_key = keystore.public_key_bytes()?;
        let seed = Zeroizing::new(keystore.decrypt_seed(passphrase)?);
        let derived = pqc_crypto::sign::ml_dsa_public_key_from_seed(alg, &seed)
            .map_err(|e| anyhow!("{path}: not an ML-DSA wallet ({e})"))?;
        if derived != public_key {
            bail!("{path}: the public key written in the keystore is not the one of its seed");
        }
        Ok(Self {
            alg,
            seed,
            public_key,
        })
    }
}

impl Signer for WalletSigner {
    fn alg_id(&self) -> u16 {
        self.alg.as_u16()
    }

    fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, String> {
        pqc_crypto::sign::ml_dsa_sign_with_seed_hedged(self.alg, &self.seed, message)
            .map_err(|e| e.to_string())
    }
}

// ── The time-stamping authority ─────────────────────────────────────────────

/// `POST <url>` with an RFC 3161 request for a SHA-256 digest: the answer,
/// checked to be a granted time-stamp over that digest.
async fn request_time_stamp(url: &str, digest: &[u8; 32]) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("pqcd-export/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("building the HTTP client")?;
    let mut response = client
        .post(url)
        .header("content-type", "application/timestamp-query")
        .header("accept", "application/timestamp-reply")
        .body(pqc_tsa::build_timestamp_request(digest))
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    if !response.status().is_success() {
        bail!(
            "the time-stamping authority {url} answered HTTP {}",
            response.status().as_u16()
        );
    }
    let max = pqc_tsa::token::MAX_TOKEN_BYTES;
    let mut body = Vec::new();
    while let Some(piece) = response.chunk().await.context("reading the answer")? {
        if body.len() + piece.len() > max {
            bail!("the answer of {url} is larger than {max} bytes");
        }
        body.extend_from_slice(&piece);
    }
    pqc_tsa::token::verify_timestamp(&body, pqc_tsa::ImprintAlg::Sha256, digest, &[])
        .map_err(|e| anyhow!("the time-stamping authority {url} gave no usable time-stamp: {e}"))?;
    Ok(body)
}

// ── export ──────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
struct ExportArgs {
    format: Format,
    input: PathBuf,
    out: PathBuf,
    file: Option<PathBuf>,
    batch_proof: Option<PathBuf>,
    wallet: Option<String>,
    tsa: String,
    root: Option<PathBuf>,
    genesis: Option<PathBuf>,
}

/// Arguments of `pqcd export <format> <input> ...` (`args[0..3]` = `pqcd
/// export <format>`).
fn parse_export_args(format: Format, args: &[String]) -> Result<ExportArgs> {
    let mut input = None;
    let mut out = None;
    let mut file = None;
    let mut batch_proof = None;
    let mut wallet = None;
    let mut tsa = None;
    let mut root = None;
    let mut genesis = None;
    let mut i = 3;
    while i < args.len() {
        let arg = args[i].as_str();
        if !arg.starts_with("--") {
            if input.replace(PathBuf::from(arg)).is_some() {
                bail!("give one evidence file or one package\n{EXPORT_USAGE}");
            }
            i += 1;
            continue;
        }
        let value = flag_value(args, i, arg)?;
        match arg {
            "--out" => out = Some(PathBuf::from(value)),
            "--file" => file = Some(PathBuf::from(value)),
            "--batch-proof" => batch_proof = Some(PathBuf::from(value)),
            "--wallet" => wallet = Some(value.to_string()),
            "--tsa" => tsa = Some(value.to_string()),
            "--root" => root = Some(PathBuf::from(value)),
            "--genesis" => genesis = Some(PathBuf::from(value)),
            _ => bail!("unknown flag: {arg}\n{EXPORT_USAGE}"),
        }
        i += 2;
    }
    let parsed = ExportArgs {
        format,
        input: input
            .with_context(|| format!("no evidence file or package given\n{EXPORT_USAGE}"))?,
        out: out.with_context(|| format!("--out is required\n{EXPORT_USAGE}"))?,
        file,
        batch_proof,
        wallet,
        tsa: tsa.clone().unwrap_or_else(|| DEFAULT_TSA.to_string()),
        root,
        genesis,
    };
    if format.needs_wallet() && parsed.wallet.is_none() {
        bail!(
            "--wallet <keystore> is required: the {} is signed with the key that signed the \
             attestation",
            if format == Format::Vc {
                "credential"
            } else {
                "statement"
            }
        );
    }
    if !format.needs_wallet() && parsed.wallet.is_some() {
        bail!("--wallet has no use for an evidence record: the time-stamping authority signs it");
    }
    if format.needs_wallet() && tsa.is_some() {
        bail!("--tsa is for evidence records (`pqcd export ers`)");
    }
    Ok(parsed)
}

fn verify_options(genesis: Option<&Path>) -> Result<VerifyOptions> {
    Ok(VerifyOptions {
        genesis: match genesis {
            Some(path) => Some(
                GenesisFile::from_path(path)
                    .map_err(|e| anyhow!("--genesis {}: {e}", path.display()))?,
            ),
            None => None,
        },
        ..VerifyOptions::default()
    })
}

fn refused(what: &Path, error: &ExportError) -> anyhow::Error {
    anyhow!("{}: {error}", what.display())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        bail!("{} exists: remove it or give another --out", path.display());
    }
    std::fs::write(path, bytes).with_context(|| format!("failed to write {}", path.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The time-stamp of a record just made, in a line.
fn time_stamp_line(answer: &[u8], root: &[u8; 32], url: &str) -> String {
    match pqc_tsa::token::verify_timestamp(answer, pqc_tsa::ImprintAlg::Sha256, root, &[]) {
        Ok(token) => format!(
            "time-stamp: {} by {} ({}), certificate SHA-256 {}",
            viper_evidence::report::unix_seconds_utc(token.gen_time_unix),
            token.signer_subject,
            url,
            pqc_tsa::token::hex(&token.signer_cert_sha256)
        ),
        Err(e) => format!("time-stamp: {e}"),
    }
}

/// The sources of an export, the bytes of each export, and the time-stamp
/// line when a record was made.
async fn make_exports(
    format: Format,
    sources: &[Source],
    wallet: Option<&str>,
    tsa: &str,
) -> Result<(Vec<Vec<u8>>, Option<String>)> {
    let export_error = |e: ExportError| anyhow!("{e}");
    match format {
        Format::Ers => {
            let tree = ers::tree(sources).map_err(export_error)?;
            let root: [u8; 32] = tree
                .root
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("the root of the hash tree is not a SHA-256 digest"))?;
            let answer = request_time_stamp(tsa, &root).await?;
            let records = (0..sources.len())
                .map(|index| ers::record(&tree, sources, index, &answer).map_err(export_error))
                .collect::<Result<Vec<_>>>()?;
            Ok((records, Some(time_stamp_line(&answer, &root, tsa))))
        }
        Format::Vc | Format::Scitt => {
            let signer = WalletSigner::open(wallet.context("--wallet <keystore> is required")?)?;
            let files = sources
                .iter()
                .map(|source| {
                    if format == Format::Vc {
                        vc::export(source, &signer)
                    } else {
                        scitt::export(source, &signer)
                    }
                    .map_err(export_error)
                })
                .collect::<Result<Vec<_>>>()?;
            Ok((files, None))
        }
    }
}

fn warn_unverified_anchor(source: &Source) {
    if anchor_unverified(&source.opened.report) {
        eprintln!("{}", anchor_warning(&source.opened.report.network.chain_id));
    }
}

async fn export_one(args: &ExportArgs) -> Result<()> {
    let document = args
        .file
        .as_deref()
        .with_context(|| format!("--file <document> is required\n{EXPORT_USAGE}"))?;
    if !document.is_file() {
        bail!("--file {}: no such file", document.display());
    }
    let mut evidence_bytes = std::fs::read(&args.input)
        .with_context(|| format!("failed to read {}", args.input.display()))?;
    let mut evidence_path = args.input.clone();
    if let Some(proof_path) = &args.batch_proof {
        let mut evidence = viper_evidence::parse_evidence(&evidence_bytes)
            .map_err(|e| anyhow!("{}: {e}", args.input.display()))?;
        evidence.batch_proof = Some(read_batch_proof(proof_path)?);
        let mut text =
            serde_json::to_string_pretty(&evidence).context("failed to encode evidence")?;
        text.push('\n');
        evidence_bytes = text.into_bytes();
        evidence_path = PathBuf::from(format!("{}.evidence.json", args.out.display()));
    }
    let options = verify_options(args.genesis.as_deref())?;
    let source =
        Source::open(evidence_bytes, document, &options).map_err(|e| refused(&args.input, &e))?;
    warn_unverified_anchor(&source);
    if args.out.exists() {
        bail!(
            "{} exists: remove it or give another --out",
            args.out.display()
        );
    }
    let sources = [source];
    let (files, stamp) =
        make_exports(args.format, &sources, args.wallet.as_deref(), &args.tsa).await?;
    let [source] = &sources;
    let bytes = files.first().context("nothing was exported")?;
    if args.batch_proof.is_some() {
        write_new(&evidence_path, &source.evidence_bytes)?;
        println!(
            "evidence with the batch proof written to {}",
            evidence_path.display()
        );
    }
    write_new(&args.out, bytes)?;

    let facts = &source.opened.facts;
    println!(
        "{} written to {} ({} bytes)",
        match args.format {
            Format::Ers => "evidence record (RFC 4998)",
            Format::Vc => "verifiable credential (application/vc+cose)",
            Format::Scitt => "signed statement (application/scitt-statement+cose)",
        },
        args.out.display(),
        bytes.len()
    );
    println!("document: {}", document.display());
    println!("SHA-256: {}", hex::encode(source.sha256));
    println!(
        "attestation: {} on {}",
        facts.attestation_id, facts.chain_id
    );
    if let Some(stamp) = stamp {
        println!("{stamp}");
        println!(
            "The record covers two files: the document and {}. Keep them together.",
            evidence_path.display()
        );
        println!(
            "Check it anywhere, with no node and no network:\n  pqcd export verify {} --file {} \
             --evidence {}",
            args.out.display(),
            document.display(),
            evidence_path.display()
        );
    } else {
        println!(
            "Check it anywhere, with no node and no network:\n  pqcd export verify {} --file {}",
            args.out.display(),
            document.display()
        );
    }
    Ok(())
}

/// The name of the export of an object: the name of its evidence file with
/// the extension of the format in place of `evidence.json`.
fn export_file_name(object: &ExportObject, format: Format) -> String {
    let name = Path::new(&object.evidence)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("{}", object.index));
    let stem = name.strip_suffix(".evidence.json").unwrap_or(&name);
    format!("{stem}.{}", format.extension())
}

async fn export_package(args: &ExportArgs) -> Result<()> {
    if args.file.is_some() || args.batch_proof.is_some() {
        bail!("--file and --batch-proof are for one evidence file; a package has its own");
    }
    let objects = export_objects(&args.input, args.root.clone())?;
    if objects.is_empty() {
        bail!("{} has no object", args.input.display());
    }
    let index_path = args.out.join(index_name(args.format));
    if index_path.exists() {
        bail!(
            "{} exists: this package was already exported there",
            index_path.display()
        );
    }
    let options = verify_options(args.genesis.as_deref())?;
    let mut sources = Vec::with_capacity(objects.len());
    for object in &objects {
        if !object.evidence_file.is_file() {
            bail!(
                "{} has no evidence file for {} yet: run `pqcd renew anchor` first",
                args.input.display(),
                object.path
            );
        }
        if !object.document.is_file() {
            bail!(
                "{}: no such file (object {}); say where the documents are with --root",
                object.document.display(),
                object.path
            );
        }
        let evidence_bytes = std::fs::read(&object.evidence_file)
            .with_context(|| format!("failed to read {}", object.evidence_file.display()))?;
        sources.push(
            Source::open(evidence_bytes, &object.document, &options)
                .map_err(|e| refused(&object.evidence_file, &e))?,
        );
    }
    if let Some(first) = sources.first() {
        warn_unverified_anchor(first);
    }
    let (files, stamp) =
        make_exports(args.format, &sources, args.wallet.as_deref(), &args.tsa).await?;

    std::fs::create_dir_all(&args.out)
        .with_context(|| format!("failed to create {}", args.out.display()))?;
    let mut records = Vec::with_capacity(objects.len());
    for (object, bytes) in objects.iter().zip(&files) {
        let file = export_file_name(object, args.format);
        write_new(&args.out.join(&file), bytes)?;
        records.push(IndexRecord {
            index: object.index,
            path: object.path.clone(),
            evidence: object.evidence.clone(),
            file,
            sha256: sha256_hex(bytes),
        });
    }
    write_json(
        &index_path,
        &Index {
            format: INDEX_FORMAT.to_string(),
            export: args.format.name().to_string(),
            created_by: CREATED_BY.to_string(),
            records,
        },
    )?;
    println!(
        "{} {} written to {} (index: {})",
        files.len(),
        match args.format {
            Format::Ers => "evidence record(s) (RFC 4998)",
            Format::Vc => "verifiable credential(s) (application/vc+cose)",
            Format::Scitt => "signed statement(s) (application/scitt-statement+cose)",
        },
        args.out.display(),
        index_path.display()
    );
    if let Some(stamp) = stamp {
        println!("{stamp}");
        println!(
            "One time-stamp for the package: each record ties its document and its evidence \
             file to it."
        );
    }
    println!(
        "Check them anywhere, with no node and no network:\n  pqcd export verify {} --package {}",
        args.out.display(),
        args.input.display()
    );
    Ok(())
}

async fn cmd_export_format(format: Format, args: &[String]) -> Result<()> {
    let parsed = parse_export_args(format, args)?;
    if parsed.input.is_dir() {
        if !is_renewal_package(&parsed.input) {
            bail!(
                "{} is a directory but not a renewal package",
                parsed.input.display()
            );
        }
        export_package(&parsed).await
    } else {
        export_one(&parsed).await
    }
}

// ── verify ──────────────────────────────────────────────────────────────────

#[derive(Debug, Default, PartialEq, Eq)]
struct VerifyArgs {
    input: PathBuf,
    file: Option<PathBuf>,
    evidence: Option<PathBuf>,
    package: Option<PathBuf>,
    root: Option<PathBuf>,
    genesis: Option<PathBuf>,
    bitcoin_headers: Vec<String>,
    tsa_certs: Vec<PathBuf>,
    ers_tsa_certs: Vec<PathBuf>,
    json: bool,
}

/// Arguments of `pqcd export verify` (`args[0..3]` = `pqcd export verify`).
fn parse_verify_args(args: &[String]) -> Result<VerifyArgs> {
    let mut parsed = VerifyArgs::default();
    let mut input = None;
    let mut i = 3;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--json" {
            parsed.json = true;
            i += 1;
            continue;
        }
        if !arg.starts_with("--") {
            if input.replace(PathBuf::from(arg)).is_some() {
                bail!("give one file or one directory\n{EXPORT_USAGE}");
            }
            i += 1;
            continue;
        }
        let value = flag_value(args, i, arg)?;
        match arg {
            "--file" => parsed.file = Some(PathBuf::from(value)),
            "--evidence" => parsed.evidence = Some(PathBuf::from(value)),
            "--package" => parsed.package = Some(PathBuf::from(value)),
            "--root" => parsed.root = Some(PathBuf::from(value)),
            "--genesis" => parsed.genesis = Some(PathBuf::from(value)),
            "--bitcoin-header" => parsed.bitcoin_headers.push(value.to_string()),
            "--tsa-cert" => parsed.tsa_certs.push(PathBuf::from(value)),
            "--ers-tsa-cert" => parsed.ers_tsa_certs.push(PathBuf::from(value)),
            _ => bail!("unknown flag: {arg}\n{EXPORT_USAGE}"),
        }
        i += 2;
    }
    parsed.input = input.with_context(|| format!("no file given\n{EXPORT_USAGE}"))?;
    Ok(parsed)
}

/// What the reader trusts, read once.
struct Trust {
    options: VerifyOptions,
    ers_certs: Vec<Vec<u8>>,
}

impl Trust {
    fn read(args: &VerifyArgs) -> Result<Self> {
        let mut options = verify_options(args.genesis.as_deref())?;
        options.bitcoin_headers = read_bitcoin_headers(&args.bitcoin_headers)?;
        options.tsa_trusted_certs = read_tsa_certs(&args.tsa_certs)?;
        Ok(Self {
            options,
            ers_certs: read_tsa_certs(&args.ers_tsa_certs).map_err(|e| {
                anyhow!("{}", e.to_string().replace("--tsa-cert", "--ers-tsa-cert"))
            })?,
        })
    }
}

/// Why an export did not end in a verified report.
enum Failure {
    /// The command line or a file beside the export is unusable.
    Usage(anyhow::Error),
    /// The export failed a check.
    Check(ExportError),
}

/// Verify one export. Reads local files only.
fn verify_file(
    export: &Path,
    document: Option<&Path>,
    evidence: Option<&Path>,
    trust: &Trust,
) -> std::result::Result<ExportReport, Failure> {
    let usage = |e: anyhow::Error| Failure::Usage(e);
    let data = std::fs::read(export)
        .map_err(|e| usage(anyhow!("failed to read {}: {e}", export.display())))?;
    if let Some(path) = document {
        if !path.is_file() {
            return Err(usage(anyhow!("--file {}: no such file", path.display())));
        }
    }
    let evidence_bytes = match evidence {
        Some(path) => Some(std::fs::read(path).map_err(|e| {
            usage(anyhow!(
                "--evidence {}: failed to read: {e}",
                path.display()
            ))
        })?),
        None => None,
    };
    match kind(&data).map_err(Failure::Check)? {
        Kind::EvidenceRecord => {
            let (Some(document), Some(evidence_bytes)) = (document, &evidence_bytes) else {
                return Err(usage(anyhow!(
                    "an evidence record is checked against the two files it covers: give \
                     --file <document> and --evidence <evidence.json>"
                )));
            };
            ers::verify(
                &data,
                document,
                evidence_bytes,
                &trust.ers_certs,
                &trust.options,
            )
        }
        Kind::Credential => {
            if evidence.is_some() {
                return Err(usage(anyhow!(
                    "--evidence has no use for a credential: its evidence is inside and signed"
                )));
            }
            vc::verify(&data, document, &trust.options)
        }
        Kind::Statement => {
            scitt::verify(&data, document, evidence_bytes.as_deref(), &trust.options)
        }
    }
    .map_err(Failure::Check)
}

fn failure_json(file: &Path, error: &ExportError) -> serde_json::Value {
    serde_json::json!({
        "file": file.display().to_string(),
        "verified": false,
        "check": error.check,
        "detail": error.detail,
    })
}

fn verify_single(args: &VerifyArgs) -> Result<()> {
    if args.root.is_some() {
        bail!("--root goes with --package");
    }
    let trust = Trust::read(args)?;
    match verify_file(
        &args.input,
        args.file.as_deref(),
        args.evidence.as_deref(),
        &trust,
    ) {
        Ok(report) => {
            let unverified = anchor_unverified(&report.evidence);
            if unverified {
                eprintln!("{}", anchor_warning(&report.evidence.network.chain_id));
            }
            if args.json {
                println!("{}", report.to_json());
            } else {
                if unverified {
                    println!("{}\n", anchor_warning(&report.evidence.network.chain_id));
                }
                print!("{}", report.render_text());
            }
            Ok(())
        }
        Err(Failure::Usage(e)) => Err(e),
        Err(Failure::Check(error)) => {
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&failure_json(&args.input, &error))
                        .unwrap_or_default()
                );
            }
            bail!("NOT VERIFIED: {} — {error}", args.input.display())
        }
    }
}

fn verify_directory(args: &VerifyArgs) -> Result<()> {
    let package_dir = args
        .package
        .as_deref()
        .context("a directory of exports is checked against its package: give --package <dir>")?;
    if args.file.is_some() || args.evidence.is_some() {
        bail!("--file and --evidence are for one export; with --package they come from it");
    }
    let objects = export_objects(package_dir, args.root.clone())?;
    let trust = Trust::read(args)?;
    let mut indexes = Vec::new();
    for format in [Format::Ers, Format::Vc, Format::Scitt] {
        let path = args.input.join(index_name(format));
        if path.is_file() {
            let index: Index = read_json(&path)?;
            if index.format != INDEX_FORMAT || index.export != format.name() {
                bail!(
                    "{} is not a {INDEX_FORMAT} of {}",
                    path.display(),
                    format.name()
                );
            }
            indexes.push((format, index));
        }
    }
    if indexes.is_empty() {
        bail!(
            "{} has no export index (ers.index.json, vc.index.json, scitt.index.json)",
            args.input.display()
        );
    }

    let mut reports = Vec::new();
    let mut failed = 0usize;
    let mut unverified_network = None;
    for (format, index) in &indexes {
        // Every object of the package must have its export, and no other.
        let listed: Vec<usize> = index.records.iter().map(|r| r.index).collect();
        let expected: Vec<usize> = objects.iter().map(|o| o.index).collect();
        if listed != expected {
            bail!(
                "{}: the index lists objects {listed:?}, the package holds {expected:?}",
                args.input.join(index_name(*format)).display()
            );
        }
        for (record, object) in index.records.iter().zip(&objects) {
            let file = args.input.join(
                Path::new(&record.file)
                    .file_name()
                    .context("an index entry without a file name")?,
            );
            let outcome = if record.evidence != object.evidence || record.path != object.path {
                Err(Failure::Check(ExportError::new(
                    "export.index",
                    "the index and the package disagree on the path or the evidence of the object",
                )))
            } else {
                // A record covers the evidence file of the package; a
                // credential and a statement carry their own.
                let evidence = (*format == Format::Ers).then_some(object.evidence_file.as_path());
                verify_file(&file, Some(&object.document), evidence, &trust)
            };
            match outcome {
                Ok(report) => {
                    if anchor_unverified(&report.evidence) {
                        unverified_network = Some(report.evidence.network.chain_id.clone());
                    }
                    if !args.json {
                        println!(
                            "VERIFIED      {:<6} {}  ({})",
                            format.name(),
                            record.path,
                            file.display()
                        );
                    }
                    reports.push(serde_json::json!({
                        "file": file.display().to_string(),
                        "object": record.path,
                        "report": report,
                    }));
                }
                Err(Failure::Usage(e)) => return Err(e),
                Err(Failure::Check(error)) => {
                    failed += 1;
                    if !args.json {
                        println!(
                            "NOT VERIFIED  {:<6} {}  ({}) — {error}",
                            format.name(),
                            record.path,
                            file.display()
                        );
                    }
                    let mut entry = failure_json(&file, &error);
                    entry["object"] = record.path.clone().into();
                    reports.push(entry);
                }
            }
        }
    }
    if let Some(chain_id) = &unverified_network {
        eprintln!("{}", anchor_warning(chain_id));
    }
    let total = reports.len();
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "format": "viper-export-verification-v1",
                "verified": failed == 0,
                "exports": reports,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "{} of {total} export(s) verified, against the documents and the evidence files of {}",
            total - failed,
            package_dir.display()
        );
    }
    if failed > 0 {
        bail!(
            "NOT VERIFIED: {failed} of {total} export(s) in {}",
            args.input.display()
        );
    }
    Ok(())
}

fn cmd_export_verify(args: &[String]) -> Result<()> {
    let parsed = parse_verify_args(args)?;
    if parsed.input.is_dir() {
        verify_directory(&parsed)
    } else {
        if parsed.package.is_some() {
            bail!("--package goes with a directory of exports");
        }
        verify_single(&parsed)
    }
}

pub async fn cmd_export(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("verify") => cmd_export_verify(args),
        Some(name) => match Format::parse(name) {
            Some(format) => cmd_export_format(format, args).await,
            None => bail!("{EXPORT_USAGE}"),
        },
        None => bail!("{EXPORT_USAGE}"),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn args(rest: &[&str]) -> Vec<String> {
        ["pqcd", "export"]
            .iter()
            .chain(rest)
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn export_arguments_are_parsed() {
        let parsed = parse_export_args(
            Format::Ers,
            &args(&["ers", "e.json", "--file", "a.pdf", "--out", "a.ers"]),
        )
        .unwrap();
        assert_eq!(parsed.input, PathBuf::from("e.json"));
        assert_eq!(parsed.file, Some(PathBuf::from("a.pdf")));
        assert_eq!(parsed.out, PathBuf::from("a.ers"));
        assert_eq!(parsed.tsa, DEFAULT_TSA);

        let parsed = parse_export_args(
            Format::Ers,
            &args(&[
                "ers",
                "--tsa",
                "https://freetsa.org/tsr",
                "--out",
                "out",
                "pkg",
                "--root",
                "/srv/archive",
            ]),
        )
        .unwrap();
        assert_eq!(parsed.tsa, "https://freetsa.org/tsr");
        assert_eq!(parsed.root, Some(PathBuf::from("/srv/archive")));

        let parsed = parse_export_args(
            Format::Vc,
            &args(&[
                "vc",
                "e.json",
                "--file",
                "a.pdf",
                "--wallet",
                "w.json",
                "--out",
                "a.vc.cose",
                "--batch-proof",
                "p.json",
                "--genesis",
                "g.json",
            ]),
        )
        .unwrap();
        assert_eq!(parsed.wallet.as_deref(), Some("w.json"));
        assert_eq!(parsed.batch_proof, Some(PathBuf::from("p.json")));
        assert_eq!(parsed.genesis, Some(PathBuf::from("g.json")));
    }

    #[test]
    fn export_refuses_bad_command_lines() {
        for (format, rest, why) in [
            (
                Format::Vc,
                vec!["vc", "e.json", "--out", "o"],
                "--wallet <keystore> is required",
            ),
            (
                Format::Scitt,
                vec!["scitt", "e.json", "--out", "o"],
                "--wallet",
            ),
            (
                Format::Ers,
                vec!["ers", "e.json", "--out", "o", "--wallet", "w.json"],
                "no use for an evidence record",
            ),
            (
                Format::Vc,
                vec!["vc", "e.json", "--out", "o", "--wallet", "w", "--tsa", "u"],
                "--tsa is for evidence records",
            ),
            (Format::Ers, vec!["ers", "e.json"], "--out is required"),
            (
                Format::Ers,
                vec!["ers", "--out", "o"],
                "no evidence file or package",
            ),
            (
                Format::Ers,
                vec!["ers", "a", "b", "--out", "o"],
                "give one evidence file",
            ),
            (Format::Ers, vec!["ers", "a", "--out"], "requires a value"),
            (
                Format::Ers,
                vec!["ers", "a", "--out", "o", "--frob", "x"],
                "unknown flag",
            ),
        ] {
            let err = parse_export_args(format, &args(&rest))
                .unwrap_err()
                .to_string();
            assert!(err.contains(why), "{rest:?}: {err}");
        }
    }

    #[test]
    fn verify_arguments_are_parsed_in_any_order() {
        let parsed = parse_verify_args(&args(&[
            "verify",
            "--json",
            "--file",
            "a.pdf",
            "a.ers",
            "--evidence",
            "e.json",
            "--ers-tsa-cert",
            "digicert.pem",
            "--tsa-cert",
            "t.pem",
            "--bitcoin-header",
            "00",
            "--genesis",
            "g.json",
        ]))
        .unwrap();
        assert_eq!(
            parsed,
            VerifyArgs {
                input: PathBuf::from("a.ers"),
                file: Some(PathBuf::from("a.pdf")),
                evidence: Some(PathBuf::from("e.json")),
                package: None,
                root: None,
                genesis: Some(PathBuf::from("g.json")),
                bitcoin_headers: vec!["00".into()],
                tsa_certs: vec![PathBuf::from("t.pem")],
                ers_tsa_certs: vec![PathBuf::from("digicert.pem")],
                json: true,
            }
        );
        assert!(parse_verify_args(&args(&["verify"])).is_err());
        assert!(parse_verify_args(&args(&["verify", "a", "b"])).is_err());
        assert!(parse_verify_args(&args(&["verify", "a", "--nope", "x"])).is_err());
    }

    #[test]
    fn names_of_the_files_of_a_package_export() {
        let object = ExportObject {
            index: 3,
            path: "verbali/verbale.txt.tsr".into(),
            document: PathBuf::from("/srv/verbali/verbale.txt.tsr"),
            evidence: "evidence/3-verbale.txt.tsr.evidence.json".into(),
            evidence_file: PathBuf::from("/pkg/evidence/3-verbale.txt.tsr.evidence.json"),
        };
        assert_eq!(
            export_file_name(&object, Format::Ers),
            "3-verbale.txt.tsr.ers"
        );
        assert_eq!(
            export_file_name(&object, Format::Vc),
            "3-verbale.txt.tsr.vc.cose"
        );
        assert_eq!(
            export_file_name(&object, Format::Scitt),
            "3-verbale.txt.tsr.scitt.cose"
        );
        assert_eq!(index_name(Format::Scitt), "scitt.index.json");
        assert_eq!(Format::parse("vc"), Some(Format::Vc));
        assert_eq!(Format::parse("jwt"), None);
    }

    #[tokio::test]
    async fn the_subcommand_is_required() {
        assert!(cmd_export(&args(&[])).await.is_err());
        assert!(cmd_export(&args(&["pdf"])).await.is_err());
        let err = cmd_export(&args(&["verify", "/nonexistent/x.ers"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("failed to read"), "{err}");
    }
}
