// SPDX-License-Identifier: BUSL-1.1
//! QR on printed documents (`specs/print-qr.md`, ADR-084).
//!
//! A chain proves bytes, not paper. For a document born digital, the printed
//! sheet carries a QR that points at the attestation of the digital
//! original:
//!
//! - `pqcd print stamp <original.pdf> --evidence <file> --out <printable.pdf>`
//!   draws the QR on the pages of a PDF, after checking that the PDF is the
//!   document the evidence covers. The output starts with the original,
//!   byte for byte.
//! - `pqcd print qr --evidence <file|package> --out <file.svg|file.png>`
//!   makes the same QR as an image, for documents that are not PDFs.
//! - `pqcd print check <qr-url> [--file <copy>]` reads what a QR says,
//!   fetches the evidence of the attestation, verifies it offline and says
//!   whether the document of the QR, and a copy at hand, are the attested
//!   one.
//! - `pqcd print page --out <file.html>` writes the verification page a node
//!   serves at `/v/<attestation id>`, for whoever works on it.
//!
//! The QR is a reference, not a proof: a post-quantum signature does not
//! fit in one. The proof is the evidence file.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use pqc_types::batch::batch_schema_id;
use pqcd::print::{
    page,
    pdf::{self, Corner, PageSelection, StampOptions},
    qr::{Ecc, QrMatrix},
    reference::{known_base_url, network_of_base_url, normalize_base_url},
    PrintReference,
};
use viper_evidence::{
    fingerprint_reader, parse_evidence, report::unix_seconds_utc, verify, Check, DocumentCheck,
    Evidence, GenesisFile, Report, VerifyOptions,
};

use super::evidence::{anchor_unverified, anchor_warning, fetch_evidence};

pub const PRINT_USAGE: &str = "Usage:
  pqcd print stamp <original.pdf> --evidence <file.evidence.json> --out <printable.pdf>
                   [--all-pages | --page <n>]... [--corner <corner>] [--margin-mm <n>]
                   [--size-mm <n>] [--ecc <m|q>] [--base-url <url>] [--no-text]
  pqcd print qr --evidence <file.evidence.json | package> [--document <digest|index>]
                [--file <document>] --out <file.svg | file.png>
                [--size-mm <n>] [--ecc <m|q>] [--base-url <url>]
  pqcd print check <qr-url> [--file <digital copy>] [--api <url>] [--evidence <file>]
                   [--genesis <genesis.json>]
  pqcd print page --out <file.html> [--lang <it|en>] [--view <ok|notfound|badid>]

stamp  draws on a PDF the QR that points at the attestation of that PDF. It first
       hashes the PDF and refuses when it is not the document the evidence covers.
       The stamp is added by an incremental update: the output starts with the
       original, byte for byte.
         --all-pages     every page (default: the last page)
         --page <n>      this page, from 1; may be repeated
         --corner        bottom-right (default), bottom-left, top-right, top-left,
                         as the reader sees the page
         --margin-mm     distance from the edges of the corner (default 10)
         --size-mm       side of the QR, quiet zone included (default 25; made
                         larger when a module would print under 0.30 mm)
         --ecc           error correction: m (default) or q
         --base-url      where the verification page of the network lives, for a
                         network this build does not know
         --no-text       the QR alone, without the lines of text beside it
qr     makes the same QR as an image (SVG, or PNG), for a document that is not a
       PDF. --evidence may be a renewal package: --document then picks the
       document, by its index in the batch or by its digest in hex. With --file
       the document is hashed and compared first.
check  reads the address a QR carries, fetches the evidence of the attestation
       (from the node of the address, from --api, or from a file with --evidence),
       verifies it offline against the genesis of the network, checks that the
       document of the QR is in the attestation and, with --file, that the copy
       you hold is that document. Exits non-zero unless everything holds.
page   writes the verification page a node serves at /v/<attestation id>, and
       prints the Content-Security-Policy it is served with.

What a QR establishes: that the text corresponds to a digital original anchored
on the chain. It does not show that a sheet is not a photocopy, and it says
nothing about paper that was never digital.";

fn flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str> {
    args.get(i + 1)
        .map(String::as_str)
        .with_context(|| format!("{flag} requires a value\n{PRINT_USAGE}"))
}

fn parse_mm(flag: &str, value: &str) -> Result<f64> {
    value
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
        .with_context(|| format!("{flag} takes a number of millimetres, got {value:?}"))
}

fn parse_ecc(value: &str) -> Result<Ecc> {
    Ecc::from_name(value).with_context(|| format!("--ecc takes m or q, got {value:?}"))
}

fn read_evidence(path: &Path) -> Result<Evidence> {
    let bytes =
        std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    parse_evidence(&bytes).map_err(|e| anyhow!("{}: {e}", path.display()))
}

/// Where the verification page of the network of `evidence` lives.
fn base_url_for(evidence: &Evidence, given: Option<&str>) -> Result<String> {
    match given {
        Some(url) => normalize_base_url(url).map_err(|e| anyhow!("--base-url: {e}")),
        None => known_base_url(&evidence.network.chain_id)
            .map(str::to_string)
            .with_context(|| {
                format!(
                    "this build knows no verification page for the network {:?}: give \
                     --base-url <url> (the address in front of /v/)",
                    evidence.network.chain_id
                )
            }),
    }
}

/// Verify `evidence` against `document`, and build the reference of that
/// document. Fails with a message that says which of the two went wrong.
fn verified_reference(
    evidence: &Evidence,
    evidence_path: &Path,
    document: Option<&Path>,
    base_url: Option<&str>,
) -> Result<(PrintReference, Report)> {
    let options = VerifyOptions {
        document: document.map(|path| DocumentCheck::File(path.to_path_buf())),
        ..VerifyOptions::default()
    };
    let report = verify(evidence, &options).map_err(|error| match (error.check, document) {
        (Check::DocumentFingerprint, Some(document)) => anyhow!(
            "REFUSED: {} is not the document {} covers: {}. Nothing was written.",
            document.display(),
            evidence_path.display(),
            error.detail
        ),
        _ => anyhow!(
            "{} does not verify ({error}). Nothing was written.",
            evidence_path.display()
        ),
    })?;
    let base_url = base_url_for(evidence, base_url)?;
    let reference = PrintReference::from_evidence(evidence, &base_url)
        .map_err(|e| anyhow!("{}: {e}", evidence_path.display()))?;
    Ok((reference, report))
}

/// The lines beside the QR: what a person reads on the sheet.
fn stamp_lines(reference: &PrintReference, chain_id: &str) -> Vec<String> {
    let (host, path) = reference.short_form();
    let digest = hex::encode(&reference.digest);
    vec![
        "Verifica / Verify:".to_string(),
        host,
        path,
        format!(
            "{} {}...",
            reference.alg.name(),
            digest.get(..16).unwrap_or(&digest)
        ),
        chain_id.to_string(),
    ]
}

fn describe_qr(qr: &QrMatrix, side_mm: f64) -> String {
    format!(
        "QR: version {} ({} x {} modules), error correction {}, {:.1} mm a side with the quiet \
         zone, {:.2} mm a module",
        qr.version(),
        qr.size(),
        qr.size(),
        qr.ecc().name(),
        side_mm,
        side_mm / qr.size_with_quiet_zone() as f64
    )
}

const LIMIT_NOTE: &str = "note: the QR ties the text to an anchored digital original. It does \
                          not show that a sheet is not a photocopy.";

// ── stamp ───────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
pub(crate) struct StampArgs {
    pub(crate) original: PathBuf,
    pub(crate) evidence: PathBuf,
    pub(crate) out: PathBuf,
    pub(crate) options: StampOptions,
    pub(crate) ecc: Ecc,
    pub(crate) base_url: Option<String>,
    pub(crate) text: bool,
}

/// Arguments of `pqcd print stamp` (`args[0..3]` = `pqcd print stamp`).
fn parse_stamp_args(args: &[String]) -> Result<StampArgs> {
    let mut original = None;
    let mut evidence = None;
    let mut out = None;
    let mut options = StampOptions::default();
    let mut pages = Vec::new();
    let mut all_pages = false;
    let mut ecc = Ecc::default();
    let mut base_url = None;
    let mut text = true;
    let mut i = 3;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--all-pages" => {
                all_pages = true;
                i += 1;
                continue;
            }
            "--no-text" => {
                text = false;
                i += 1;
                continue;
            }
            "--evidence" => evidence = Some(PathBuf::from(flag_value(args, i, arg)?)),
            "--out" => out = Some(PathBuf::from(flag_value(args, i, arg)?)),
            "--page" => {
                let value = flag_value(args, i, arg)?;
                pages.push(
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|page| *page > 0)
                        .with_context(|| {
                            format!("--page takes a page number from 1, got {value:?}")
                        })?,
                );
            }
            "--corner" => {
                let value = flag_value(args, i, arg)?;
                options.corner = Corner::from_name(value).with_context(|| {
                    format!(
                        "--corner takes bottom-right, bottom-left, top-right or top-left, got \
                         {value:?}"
                    )
                })?;
            }
            "--margin-mm" => options.margin_mm = parse_mm(arg, flag_value(args, i, arg)?)?,
            "--size-mm" => options.size_mm = parse_mm(arg, flag_value(args, i, arg)?)?,
            "--ecc" => ecc = parse_ecc(flag_value(args, i, arg)?)?,
            "--base-url" => base_url = Some(flag_value(args, i, arg)?.to_string()),
            _ if arg.starts_with("--") => bail!("unknown flag: {arg}\n{PRINT_USAGE}"),
            _ => {
                if original.replace(PathBuf::from(arg)).is_some() {
                    bail!("one PDF at a time\n{PRINT_USAGE}");
                }
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    if all_pages && !pages.is_empty() {
        bail!("--all-pages and --page exclude each other");
    }
    options.pages = if all_pages {
        PageSelection::All
    } else if pages.is_empty() {
        PageSelection::Last
    } else {
        PageSelection::Pages(pages)
    };
    Ok(StampArgs {
        original: original.with_context(|| format!("no PDF given\n{PRINT_USAGE}"))?,
        evidence: evidence.with_context(|| format!("--evidence is required\n{PRINT_USAGE}"))?,
        out: out.with_context(|| format!("--out is required\n{PRINT_USAGE}"))?,
        options,
        ecc,
        base_url,
        text,
    })
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Everything `pqcd print stamp` does but print. Returns the lines of its
/// report.
pub(crate) fn run_stamp(args: &StampArgs) -> Result<Vec<String>> {
    if !args.original.is_file() {
        bail!("{}: no such file", args.original.display());
    }
    if same_file(&args.original, &args.out) {
        bail!("--out is the original itself: the original is never written over");
    }
    let evidence = read_evidence(&args.evidence)?;
    let (reference, report) = verified_reference(
        &evidence,
        &args.evidence,
        Some(&args.original),
        args.base_url.as_deref(),
    )?;
    let url = reference.to_url();
    let qr = QrMatrix::encode(&url, args.ecc)?;
    let lines = if args.text {
        stamp_lines(&reference, &report.network.chain_id)
    } else {
        Vec::new()
    };
    let original = std::fs::read(&args.original)
        .with_context(|| format!("failed to read {}", args.original.display()))?;
    // The file was hashed by the verifier a moment ago; the bytes stamped
    // must be those bytes.
    let digest = fingerprint_reader(reference.alg, original.as_slice())
        .context("failed to hash the original")?;
    if digest != reference.digest {
        bail!(
            "REFUSED: {} changed while it was being read. Nothing was written.",
            args.original.display()
        );
    }
    let stamped = pdf::stamp(&original, &qr, &lines, &args.options)
        .with_context(|| format!("{} was not stamped", args.original.display()))?;
    // Read the result back the way any reader would before keeping it.
    let found = pdf::stamps_of(&stamped.pdf).context("the stamped PDF does not read back")?;
    for page in &stamped.pages {
        if !found.iter().any(|(number, _, _)| number == page) {
            bail!("internal error: page {page} of the stamped PDF does not carry the stamp");
        }
    }
    std::fs::write(&args.out, &stamped.pdf)
        .with_context(|| format!("failed to write {}", args.out.display()))?;

    let pages = stamped
        .pages
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = vec![
        format!("stamped PDF written to {}", args.out.display()),
        format!("reference: {url}"),
        format!(
            "attestation: {} on {} (block {}, {})",
            report.attestation.attestation_id,
            report.network.chain_id,
            report.block.height,
            unix_seconds_utc(report.block.timestamp_unix_seconds)
        ),
        format!(
            "document: {} {}",
            reference.alg.name(),
            hex::encode(&reference.digest)
        ),
        describe_qr(&qr, stamped.side_mm),
        format!(
            "stamp: {:.0} x {:.0} mm on page {pages} of {}, vector only",
            stamped.width_mm, stamped.height_mm, stamped.page_count
        ),
        format!(
            "original kept: the first {} bytes of {} are {}, byte for byte ({} bytes added \
             after them)",
            original.len(),
            args.out.display(),
            args.original.display(),
            stamped.pdf.len() - original.len()
        ),
    ];
    if stamped.original_table_rebuilt {
        out.push(
            "note: the original has no readable cross-reference table (readers repair it when \
             they open it). The stamp carries a table of every object."
                .to_string(),
        );
    }
    if stamped.original_is_signed {
        out.push(
            "note: the original carries a PDF signature. It still covers the bytes it covered; \
             a PDF reader reports the stamp as a change made after signing."
                .to_string(),
        );
    }
    if anchor_unverified(&report) {
        out.push(anchor_warning(&report.network.chain_id));
    }
    out.push(LIMIT_NOTE.to_string());
    Ok(out)
}

// ── qr ──────────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq)]
pub(crate) struct QrArgs {
    pub(crate) evidence: PathBuf,
    pub(crate) document: Option<String>,
    pub(crate) file: Option<PathBuf>,
    pub(crate) out: PathBuf,
    pub(crate) size_mm: f64,
    pub(crate) ecc: Ecc,
    pub(crate) base_url: Option<String>,
}

/// Arguments of `pqcd print qr` (`args[0..3]` = `pqcd print qr`).
fn parse_qr_args(args: &[String]) -> Result<QrArgs> {
    let mut evidence = None;
    let mut document = None;
    let mut file = None;
    let mut out = None;
    let mut size_mm = StampOptions::default().size_mm;
    let mut ecc = Ecc::default();
    let mut base_url = None;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--evidence" => evidence = Some(PathBuf::from(flag_value(args, i, flag)?)),
            "--document" => document = Some(flag_value(args, i, flag)?.to_string()),
            "--file" => file = Some(PathBuf::from(flag_value(args, i, flag)?)),
            "--out" => out = Some(PathBuf::from(flag_value(args, i, flag)?)),
            "--size-mm" => size_mm = parse_mm(flag, flag_value(args, i, flag)?)?,
            "--ecc" => ecc = parse_ecc(flag_value(args, i, flag)?)?,
            "--base-url" => base_url = Some(flag_value(args, i, flag)?.to_string()),
            _ => bail!("unknown argument: {flag}\n{PRINT_USAGE}"),
        }
        i += 2;
    }
    if !(10.0..=100.0).contains(&size_mm) {
        bail!("--size-mm must be between 10 and 100");
    }
    Ok(QrArgs {
        evidence: evidence.with_context(|| format!("--evidence is required\n{PRINT_USAGE}"))?,
        document,
        file,
        out: out.with_context(|| format!("--out is required\n{PRINT_USAGE}"))?,
        size_mm,
        ecc,
        base_url,
    })
}

/// What `--document` names: a place in the batch, or a digest.
#[derive(Debug, PartialEq, Eq)]
enum DocumentSelector {
    Index(usize),
    Digest(Vec<u8>),
}

fn parse_document_selector(value: &str) -> Result<DocumentSelector> {
    let value = value.trim();
    if value.len() <= 7 && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        let index = value.parse().context("--document: not an index")?;
        return Ok(DocumentSelector::Index(index));
    }
    match hex::decode(value.trim_start_matches("0x")) {
        Ok(digest) if digest.len() == 48 || digest.len() == 64 => {
            Ok(DocumentSelector::Digest(digest))
        }
        _ => bail!(
            "--document takes the index of the document in its batch, or its digest in hex \
             (96 or 128 characters), got {value:?}"
        ),
    }
}

/// The document an evidence file is about: `(index in the batch, digest)`.
fn document_of(evidence: &Evidence) -> (Option<usize>, Option<Vec<u8>>) {
    match &evidence.batch_proof {
        Some(proof) => (
            Some(proof.document.index),
            hex::decode(&proof.document.fingerprint).ok(),
        ),
        None => (
            None,
            evidence
                .state
                .attestation
                .record
                .long_term
                .as_ref()
                .map(|lt| lt.fingerprint.as_slice().to_vec()),
        ),
    }
}

fn selector_matches(selector: &DocumentSelector, evidence: &Evidence) -> bool {
    let (index, digest) = document_of(evidence);
    match selector {
        DocumentSelector::Index(wanted) => index == Some(*wanted),
        DocumentSelector::Digest(wanted) => digest.as_ref() == Some(wanted),
    }
}

/// The evidence files of a package: `<package>/evidence/*.evidence.json`,
/// or the ones in the directory itself.
fn evidence_files_in(dir: &Path) -> Result<Vec<PathBuf>> {
    let inner = dir.join("evidence");
    let dir = if inner.is_dir() { inner.as_path() } else { dir };
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".evidence.json"))
        })
        .collect();
    files.sort();
    if files.is_empty() {
        bail!("{} holds no *.evidence.json file", dir.display());
    }
    Ok(files)
}

/// The evidence file `--evidence` and `--document` name.
fn select_evidence(path: &Path, document: Option<&str>) -> Result<(PathBuf, Evidence)> {
    let selector = document.map(parse_document_selector).transpose()?;
    if !path.is_dir() {
        let evidence = read_evidence(path)?;
        if let Some(selector) = &selector {
            if !selector_matches(selector, &evidence) {
                bail!(
                    "{} is not about the document --document names: it is about {}",
                    path.display(),
                    describe_document(&evidence)
                );
            }
        }
        return Ok((path.to_path_buf(), evidence));
    }
    let files = evidence_files_in(path)?;
    let Some(selector) = &selector else {
        if let [only] = files.as_slice() {
            return Ok((only.clone(), read_evidence(only)?));
        }
        bail!(
            "{} holds {} evidence files: say which document with --document <index|digest>",
            path.display(),
            files.len()
        );
    };
    for file in &files {
        let evidence = read_evidence(file)?;
        if selector_matches(selector, &evidence) {
            return Ok((file.clone(), evidence));
        }
    }
    bail!(
        "no evidence file of {} is about the document --document names",
        path.display()
    )
}

fn describe_document(evidence: &Evidence) -> String {
    match document_of(evidence) {
        (Some(index), Some(digest)) => {
            format!(
                "document {index} of its batch, digest {}",
                hex::encode(digest)
            )
        }
        (None, Some(digest)) => format!("the document with digest {}", hex::encode(digest)),
        _ => "no document with a named digest".to_string(),
    }
}

pub(crate) fn run_qr(args: &QrArgs) -> Result<Vec<String>> {
    let extension = args
        .out
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let png = match extension.as_deref() {
        Some("svg") => false,
        Some("png") => true,
        _ => bail!("--out must end in .svg or .png"),
    };
    if let Some(file) = &args.file {
        if !file.is_file() {
            bail!("--file {}: no such file", file.display());
        }
    }
    let (path, evidence) = select_evidence(&args.evidence, args.document.as_deref())?;
    let (reference, report) = verified_reference(
        &evidence,
        &path,
        args.file.as_deref(),
        args.base_url.as_deref(),
    )?;
    let url = reference.to_url();
    let qr = QrMatrix::encode(&url, args.ecc)?;
    let side_mm = qr.printed_side_mm(args.size_mm);
    let bytes = if png {
        // 600 dots an inch at the printed side, at least 4 pixels a module.
        let module_mm = side_mm / qr.size_with_quiet_zone() as f64;
        let scale = ((module_mm / 25.4 * 600.0).round() as usize).max(4);
        qr.to_png(scale)
    } else {
        qr.to_svg(side_mm, &url).into_bytes()
    };
    std::fs::write(&args.out, bytes)
        .with_context(|| format!("failed to write {}", args.out.display()))?;
    let mut out = vec![
        format!("QR written to {}", args.out.display()),
        format!("reference: {url}"),
        format!(
            "attestation: {} on {} (block {}, {})",
            report.attestation.attestation_id,
            report.network.chain_id,
            report.block.height,
            unix_seconds_utc(report.block.timestamp_unix_seconds)
        ),
        format!(
            "document: {} {}{}",
            reference.alg.name(),
            hex::encode(&reference.digest),
            match &args.file {
                Some(file) => format!(" (matches {})", file.display()),
                None => " (as the evidence file names it; no file was compared)".to_string(),
            }
        ),
        describe_qr(&qr, side_mm),
    ];
    if anchor_unverified(&report) {
        out.push(anchor_warning(&report.network.chain_id));
    }
    out.push(format!(
        "Print it at {side_mm:.1} mm a side or larger, with its white margin."
    ));
    out.push(LIMIT_NOTE.to_string());
    Ok(out)
}

// ── check ───────────────────────────────────────────────────────────────────

#[derive(Debug, PartialEq, Eq)]
struct CheckArgs {
    url: String,
    file: Option<PathBuf>,
    api: Option<String>,
    evidence: Option<PathBuf>,
    genesis: Option<PathBuf>,
}

/// Arguments of `pqcd print check` (`args[0..3]` = `pqcd print check`).
fn parse_check_args(args: &[String]) -> Result<CheckArgs> {
    let mut url = None;
    let mut file = None;
    let mut api = None;
    let mut evidence = None;
    let mut genesis = None;
    let mut i = 3;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--file" => file = Some(PathBuf::from(flag_value(args, i, arg)?)),
            "--api" => api = Some(flag_value(args, i, arg)?.to_string()),
            "--evidence" => evidence = Some(PathBuf::from(flag_value(args, i, arg)?)),
            "--genesis" => genesis = Some(PathBuf::from(flag_value(args, i, arg)?)),
            _ if arg.starts_with("--") => bail!("unknown flag: {arg}\n{PRINT_USAGE}"),
            _ => {
                if url.replace(arg.to_string()).is_some() {
                    bail!("one address at a time\n{PRINT_USAGE}");
                }
                i += 1;
                continue;
            }
        }
        i += 2;
    }
    if api.is_some() && evidence.is_some() {
        bail!("--api and --evidence exclude each other");
    }
    Ok(CheckArgs {
        url: url.with_context(|| format!("no address given\n{PRINT_USAGE}"))?,
        file,
        api,
        evidence,
        genesis,
    })
}

/// The outcome of a check: what to print, and whether everything held.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CheckOutcome {
    pub(crate) lines: Vec<String>,
    /// `None` when everything held, else why not.
    pub(crate) failure: Option<String>,
}

fn short(hex_text: &str) -> String {
    match (
        hex_text.get(..12),
        hex_text.get(hex_text.len().saturating_sub(8)..),
    ) {
        (Some(head), Some(tail)) if hex_text.len() > 24 => format!("{head}...{tail}"),
        _ => hex_text.to_string(),
    }
}

/// Check what a QR says against the evidence of its attestation. Reads
/// local files only: `evidence` was fetched or read by the caller, from
/// `source`.
pub(crate) fn check_reference(
    reference: &PrintReference,
    mut evidence: Evidence,
    source: &str,
    file: Option<&Path>,
    genesis: Option<GenesisFile>,
) -> CheckOutcome {
    let mut lines = vec![
        "reference".to_string(),
        format!(
            "  page:        {}{}",
            reference.base_url,
            match network_of_base_url(&reference.base_url) {
                Some(chain) => format!(" (the page of {chain})"),
                None => " (not a page this build knows)".to_string(),
            }
        ),
        format!("  attestation: {}", hex::encode(reference.attestation_id)),
        format!(
            "  document:    {} {}",
            reference.alg.name(),
            hex::encode(&reference.digest)
        ),
    ];
    if let Some(path) = &reference.path {
        lines.push(format!("  batch path:  {} step(s)", path.len()));
    }
    let fail = |mut lines: Vec<String>, reason: String| {
        lines.push(format!("[FAIL] {reason}"));
        lines.push(format!("VERDICT: FAIL - {reason}"));
        CheckOutcome {
            lines,
            failure: Some(reason),
        }
    };

    if evidence.attestation_id.as_slice() != reference.attestation_id.as_slice() {
        return fail(
            lines,
            format!("the evidence from {source} is of another attestation"),
        );
    }
    let chain_id = evidence.network.chain_id.clone();
    // The path of the QR, when it has one, is what gets checked: a proof
    // already inside the evidence file is put aside.
    match reference.to_batch_proof(&chain_id) {
        Some(Ok(proof)) => evidence.batch_proof = Some(proof),
        Some(Err(err)) => {
            return fail(
                lines,
                format!("the batch path of the QR is unusable: {err}"),
            )
        }
        None => {}
    }
    let options = VerifyOptions {
        genesis,
        document: Some(DocumentCheck::Fingerprint(reference.digest.clone())),
        ..VerifyOptions::default()
    };
    let report = match verify(&evidence, &options) {
        Ok(report) => report,
        Err(error) => {
            let reason = match error.check {
                Check::DocumentFingerprint | Check::BatchProof | Check::BatchAnchored => format!(
                    "the document of the QR is not in the attestation: {}",
                    error.detail
                ),
                _ => format!("the evidence from {source} does not verify: {error}"),
            };
            return fail(lines, reason);
        }
    };
    let passed = report
        .checks
        .iter()
        .filter(|check| check.status == viper_evidence::CheckStatus::Passed)
        .count();
    lines.push(format!(
        "[ok] evidence of the attestation from {source}, verified offline against the genesis \
         of the network ({passed} checks passed)"
    ));
    lines.push(format!(
        "     network {}{}",
        report.network.chain_id,
        if report.network.known_network {
            " (known to this build)"
        } else if report.network.genesis_file_sha256.is_some() {
            " (compared with the genesis file given)"
        } else {
            " (NOT known to this build, and no --genesis given)"
        }
    ));
    lines.push(format!(
        "     block {} of {}, signed by {} of {} validators",
        report.block.height,
        unix_seconds_utc(report.block.timestamp_unix_seconds),
        report.block.signed_by.len(),
        report.block.validator_set_size
    ));
    lines.push(format!("     attester {}", report.attestation.attester));
    lines.push(format!(
        "     status {} as of block {} ({})",
        report.attestation.status,
        report.state_block.height,
        unix_seconds_utc(report.state_block.timestamp_unix_seconds)
    ));
    match &report.anchors {
        Some(anchors) => {
            for ots in &anchors.ots {
                match ots.bitcoin.first() {
                    Some(bitcoin) => lines.push(format!(
                        "     anchored in Bitcoin block {} (OpenTimestamps, {}; the block \
                         header is yours to compare)",
                        bitcoin.height, ots.calendar
                    )),
                    None => lines.push(format!(
                        "     OpenTimestamps proof of {} not confirmed by Bitcoin yet",
                        ots.calendar
                    )),
                }
            }
            for tsa in &anchors.tsa {
                lines.push(format!(
                    "     RFC 3161 time-stamp of {} by {} (signature valid; whether you trust \
                     the authority is yours to say)",
                    tsa.gen_time, tsa.signer_subject
                ));
            }
        }
        None => lines.push(format!(
            "     no external anchor yet for block {}",
            report.block.height
        )),
    }

    // The page of a known network serves that network and no other.
    if let Some(expected) = network_of_base_url(&reference.base_url) {
        if expected != report.network.chain_id {
            return fail(
                lines,
                format!(
                    "the QR points at the page of {expected}, the evidence is of {}",
                    report.network.chain_id
                ),
            );
        }
    }
    if anchor_unverified(&report) {
        return fail(
            lines,
            format!(
                "the network {:?} is not known to this build and no --genesis was given: the \
                 evidence was checked against validators written inside it, which proves \
                 nothing. Give --genesis <genesis.json> from a source you trust",
                report.network.chain_id
            ),
        );
    }

    // The document of the QR and the attestation.
    let record = &evidence.state.attestation.record;
    let is_batch = record.schema_id.as_slice() == batch_schema_id().as_slice();
    match (&report.batch, &reference.path) {
        (Some(_), Some(path)) => lines.push(format!(
            "[ok] the document of the QR is in the batch the attestation anchors (path of {} \
             step(s) to the attested root)",
            path.len()
        )),
        (Some(batch), None) => lines.push(format!(
            "[ok] the document of the QR is document {} of the batch the attestation anchors, \
             by the batch proof inside the evidence file (the QR itself carries no path)",
            batch.document_index
        )),
        (None, _) if is_batch => {
            return fail(
                lines,
                "the attestation anchors a batch and the QR carries no path (p=): it does not \
                 show that the document is in the batch"
                    .to_string(),
            );
        }
        (None, _) => {
            let attested_alg = record.long_term.as_ref().map(|lt| lt.fingerprint_alg);
            if attested_alg != Some(reference.alg) {
                return fail(
                    lines,
                    match attested_alg {
                        Some(alg) => format!(
                            "the QR names a {} digest, the attestation fingerprints with {}",
                            reference.alg.name(),
                            alg.name()
                        ),
                        None => "the attestation carries a 32-byte content hash without naming \
                                 a hash function: it cannot be compared with a document digest"
                            .to_string(),
                    },
                );
            }
            lines.push(
                "[ok] the document of the QR is the document the attestation fingerprints"
                    .to_string(),
            );
        }
    }
    if report.attestation.status != "active" {
        return fail(
            lines,
            format!(
                "the attestation is {} as of block {}",
                report.attestation.status, report.state_block.height
            ),
        );
    }
    if report.attestation.expired_at_state_block {
        return fail(
            lines,
            format!(
                "the attestation expired before block {}",
                report.state_block.height
            ),
        );
    }

    // The copy at hand.
    match file {
        Some(path) => {
            let digest =
                std::fs::File::open(path).and_then(|file| fingerprint_reader(reference.alg, file));
            match digest {
                Ok(digest) if digest == reference.digest => lines.push(format!(
                    "[ok] {} has the digest of the QR: it is the attested document",
                    path.display()
                )),
                Ok(digest) => {
                    return fail(
                        lines,
                        format!(
                            "{} is not the attested document: its {} digest is {}, the QR \
                             names {}",
                            path.display(),
                            reference.alg.name(),
                            short(&hex::encode(digest)),
                            short(&hex::encode(&reference.digest))
                        ),
                    );
                }
                Err(err) => {
                    return fail(lines, format!("failed to read {}: {err}", path.display()));
                }
            }
        }
        None => lines.push(
            "[--] no --file given: no copy of the document was compared with the digest"
                .to_string(),
        ),
    }
    lines.push(format!(
        "VERDICT: OK - the document {} {} was attested on {} in block {} ({}){}",
        reference.alg.name(),
        short(&hex::encode(&reference.digest)),
        report.network.chain_id,
        report.block.height,
        unix_seconds_utc(report.block.timestamp_unix_seconds),
        if file.is_some() {
            ", and the file given is that document"
        } else {
            ""
        }
    ));
    lines.push(
        "What this does not show: that a printed sheet is not a photocopy, or that its text is \
         the text of the attested file. Who the attester is, is yours to judge."
            .to_string(),
    );
    CheckOutcome {
        lines,
        failure: None,
    }
}

async fn cmd_print_check(args: &[String]) -> Result<()> {
    let parsed = parse_check_args(args)?;
    let reference = PrintReference::parse(&parsed.url)
        .map_err(|e| anyhow!("not a reference of a printed document: {e}"))?;
    if let Some(file) = &parsed.file {
        if !file.is_file() {
            bail!("--file {}: no such file", file.display());
        }
    }
    let genesis = match &parsed.genesis {
        Some(path) => Some(
            GenesisFile::from_path(path)
                .map_err(|e| anyhow!("--genesis {}: {e}", path.display()))?,
        ),
        None => None,
    };
    let (evidence, source) = match &parsed.evidence {
        Some(path) => (read_evidence(path)?, path.display().to_string()),
        None => {
            let api = match &parsed.api {
                Some(api) => normalize_base_url(api).map_err(|e| anyhow!("--api: {e}"))?,
                None => reference.base_url.clone(),
            };
            (fetch_evidence(&api, &reference.attestation_id).await?, api)
        }
    };
    let outcome = check_reference(
        &reference,
        evidence,
        &source,
        parsed.file.as_deref(),
        genesis,
    );
    for line in &outcome.lines {
        println!("{line}");
    }
    match outcome.failure {
        None => Ok(()),
        Some(reason) => bail!("print check failed: {reason}"),
    }
}

// ── page ────────────────────────────────────────────────────────────────────

fn cmd_print_page(args: &[String]) -> Result<()> {
    let mut out = None;
    let mut lang = page::Lang::It;
    let mut view = page::View::Attestation;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = flag_value(args, i, flag)?;
        match flag {
            "--out" => out = Some(PathBuf::from(value)),
            "--lang" => {
                lang = match value {
                    "it" => page::Lang::It,
                    "en" => page::Lang::En,
                    _ => bail!("--lang takes it or en"),
                }
            }
            "--view" => {
                view = match value {
                    "ok" => page::View::Attestation,
                    "notfound" => page::View::NotFound,
                    "badid" => page::View::BadId,
                    _ => bail!("--view takes ok, notfound or badid"),
                }
            }
            _ => bail!("unknown flag: {flag}\n{PRINT_USAGE}"),
        }
        i += 2;
    }
    let out = out.with_context(|| format!("--out is required\n{PRINT_USAGE}"))?;
    std::fs::write(&out, page::render(view, lang))
        .with_context(|| format!("failed to write {}", out.display()))?;
    println!("page written to {}", out.display());
    println!(
        "Content-Security-Policy: {}",
        page::content_security_policy()
    );
    Ok(())
}

/// `pqcd print <stamp|qr|check|page>`.
pub async fn cmd_print(args: &[String]) -> Result<()> {
    let report = match args.get(2).map(String::as_str) {
        Some("stamp") => run_stamp(&parse_stamp_args(args)?)?,
        Some("qr") => run_qr(&parse_qr_args(args)?)?,
        Some("check") => return cmd_print_check(args).await,
        Some("page") => return cmd_print_page(args),
        _ => bail!("{PRINT_USAGE}"),
    };
    for line in report {
        println!("{line}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
