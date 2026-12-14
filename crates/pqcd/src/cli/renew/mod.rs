// SPDX-License-Identifier: BUSL-1.1
//! Post-quantum renewal of existing archives (`viper-renewal-v1`,
//! specs/renewal.md, ADR-082).
//!
//! An archive holds documents protected by classical signatures and
//! time-stamps. When their algorithms fall, those protections prove nothing
//! unless, before that, the exact bytes that carry them were tied to a time
//! by something that still holds. A renewal package does that with the
//! chain: one long-lived attestation (ML-DSA + SLH-DSA) of a batch over the
//! bytes of every file, and one offline evidence file per document.
//!
//! - `pqcd renew scan <dir|file>... --out <pkg>` reads the files, describes
//!   the classical protection it finds in them, builds the batch and writes
//!   the package. Nothing touches the network.
//! - `pqcd renew anchor <pkg> --wallet <keystore> --node <url>` anchors the
//!   batch with one attestation and fetches the evidence of every document.
//!   Run again, it goes on from where it stopped.
//! - `pqcd renew verify <pkg>` checks the package offline: fingerprints
//!   recomputed from the files, evidence against the network genesis, and
//!   the classical protection detected again in the bytes just proven.
//! - `pqcd renew scan ... --dss <url>` also sends every file in which a
//!   signature was found to a DSS chosen by the user and keeps its answers
//!   in the package (`dss.rs`, ADR-091).
//! - `pqcd renew scan <previous-pkg> --out <pkg>` renews a package: its
//!   documents, its manifest and its evidence files become objects of the
//!   new one.
//! - `pqcd renew watch <folder> --archive <dir>` does all of it without a
//!   hand, round after round (`watch.rs`).

mod detect;
mod dss;
#[cfg(test)]
mod dss_tests;
mod manifest;
#[cfg(test)]
mod tests;
mod trust;
#[cfg(test)]
mod trust_tests;
mod watch;

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use pqc_types::attestation::FingerprintAlg;
use sha2::Digest as _;
use viper_evidence::report::unix_seconds_utc;
use viper_evidence::{parse_evidence, verify, DocumentCheck, GenesisFile, Report, VerifyOptions};

use super::evidence::{
    anchor_unverified, anchor_warning, fetch_evidence, read_batch_proof, read_bitcoin_headers,
    read_tsa_certs,
};
use super::wallet::batch::{
    build_batch, load_batch, proof_file_name, read_json, stamp_batch, write_json, BatchFile,
    BATCH_FILE, PROOFS_DIR, TREE_HASH,
};
use super::wallet::long_term::{attest_lt_submit, flag_value, AttestLtRequest, Node};
use detect::{detect, Detection, FileRef, FileSet, INSPECT_LIMIT};
use dss::{DssContext, DssOptions};
use manifest::{
    AnchorState, Manifest, ObjectEntry, PreviousRenewal, Protection, SignatureEntry,
    ANCHOR_STATE_FILE, CHECK_FAILED, CHECK_NOT_CHECKED, CHECK_VERIFIED, EVIDENCE_DIR,
    LOCATION_PACKAGE, LOCATION_ROOT, MANIFEST_FILE, MANIFEST_FORMAT, OBJECTS_DIR, PREVIOUS_DIR,
    ROLE_DETACHED_SIGNATURE, ROLE_DOCUMENT, ROLE_OTS_PROOF, ROLE_RENEWAL_BATCH,
    ROLE_RENEWAL_EVIDENCE, ROLE_RENEWAL_MANIFEST, ROLE_TIMESTAMP,
};

pub const RENEW_USAGE: &str = "Usage:
  pqcd renew scan <dir|file>... --out <package> [--copy] [--root <dir>]
                  [--eu-trust [--offline] [--trust-cache <dir>] [--lotl-cert <file>]...
                   [--lotl-url <url>] [--trust-mirror <url prefix>=<replacement>]...]
                  [--dss <url> [--dss-insecure-http] [--dss-timeout <seconds>]]
  pqcd renew anchor <package> --node <url> [--wallet <keystore>] [--root <dir>] \
[--wait-secs <n>] [--fee <venom>] [--resubmit] [--refresh]
  pqcd renew verify <package> [--root <dir>] [--file <path>]... [--genesis <genesis.json>] \
[--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--lotl-cert <file>]... [--json]

scan     reads the files (a directory is walked), describes the signatures and
         time-stamps found in them, and writes a renewal package: a manifest, a
         batch over the bytes of every file and one proof per file. No network.
         Given one earlier package, it renews that package: its documents, its
         manifest and its evidence files become objects of the new one.
         --copy   also copy the documents into <package>/objects/
         --root   where the documents of the earlier package are now
         --eu-trust  also look every signer certificate up in the EU trusted
                  lists. THIS USES THE NETWORK: the list of the lists at
                  ec.europa.eu, the lists of the member states, and the OCSP
                  responder or CRL each certificate names. The lists and
                  answers relied on go into <package>/trust/ and are anchored
                  with the documents. Not a validation under eIDAS: see
                  specs/renewal.md (EU trusted lists) for what is and is not checked.
         --offline   with --eu-trust: no network. Lists come from the cache
                  of an earlier run, revocation is recorded as not checked
         --trust-cache  where lists are cached (default ~/.cache/viper/eu-trust)
         --lotl-cert    accept the list of the lists from this certificate
                  (PEM or DER) instead of the ones built into this version
         --lotl-url     where the list of the lists is, when not at ec.europa.eu
         --trust-mirror  ask <replacement>... where a list or a responder is
                  at <url prefix>...; what comes back is checked all the same
         --dss <url>  also send every file in which a signature was found to
                  the DSS (Digital Signature Service of the European
                  Commission) at <url>, and keep its validation report in
                  <package>/dss/, anchored with the documents. THE FILES LEAVE
                  THIS MACHINE: name an instance you trust with them (your
                  own, or your provider's); the Commission's public demo is a
                  demonstration without guarantees, not for real documents.
                  The report is what that instance concluded that day; this
                  program does not judge it, and it is not a qualified
                  validation service unless the instance is one. https; http
                  only to a loopback address. Encrypted PDFs are not sent.
                  Exit status 3: the package was written, but a file in which
                  a signature was found got no report (each says why)
         --dss-insecure-http  allow http to an address that is not loopback
         --dss-timeout  seconds one file may take (default 120)
anchor   anchors the batch with one long-lived attestation (ML-DSA + SLH-DSA),
         waits for its block and fetches one evidence file per document into
         <package>/evidence/. Run again, it continues where it stopped; on a
         package already anchored it needs no wallet and only fetches evidence.
         --resubmit  send a new attestation though one was sent and not seen
         --refresh   replace the evidence files with what the node has now
verify   checks the package with no node and no network: every file against its
         fingerprint, its batch proof and its evidence file, and says what the
         bytes of each file carry. Exits non-zero and names what failed.
         --file   check only these (path as in the manifest, or a path on disk)
         --lotl-cert  as for scan: needed when the package was scanned with it
         --root   where the documents are, when not where they were scanned";

const CREATED_BY: &str = concat!("pqcd ", env!("CARGO_PKG_VERSION"));
const REPORT_FORMAT: &str = "viper-renewal-report-v1";
/// `renew scan` wrote the package, and some file in which a signature was
/// found has no DSS report (`--dss`).
pub(crate) const EXIT_DSS_INCOMPLETE: i32 = 3;

pub async fn cmd_renew(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("scan") => cmd_scan(args).await,
        Some("anchor") => cmd_anchor(args).await,
        Some("verify") => cmd_verify(args),
        Some("watch") => watch::cmd_watch(args).await,
        _ => bail!("{RENEW_USAGE}\n\n{}", watch::WATCH_USAGE),
    }
}

// ── Files ───────────────────────────────────────────────────────────────────

struct Hashes {
    sha3_384: [u8; 48],
    sha256: [u8; 32],
    size: u64,
}

/// SHA3-384 and SHA-256 of a file in one streaming read.
fn hash_file(path: &Path) -> Result<Hashes> {
    use std::io::Read;
    let mut file =
        std::fs::File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut sha3 = sha3::Sha3_384::new();
    let mut sha2 = sha2::Sha256::new();
    let mut size = 0u64;
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        sha3.update(chunk);
        sha2.update(chunk);
        size += n as u64;
    }
    Ok(Hashes {
        sha3_384: sha3.finalize().into(),
        sha256: sha2.finalize().into(),
        size,
    })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A path of the manifest: relative, `/` separators, no `..`.
fn checked_relative(path: &str, what: &str) -> Result<PathBuf> {
    let candidate = Path::new(path);
    let plain = !path.is_empty()
        && !path.contains('\\')
        && candidate
            .components()
            .all(|c| matches!(c, Component::Normal(_)));
    if !plain {
        bail!("{what} {path:?} is not a plain relative path");
    }
    Ok(candidate.to_path_buf())
}

/// The path of `file` under `root`, with `/` separators.
fn relative_text(root: &Path, file: &Path) -> Result<String> {
    let relative = file
        .strip_prefix(root)
        .with_context(|| format!("{} is not under {}", file.display(), root.display()))?;
    let parts = relative
        .components()
        .map(|c| match c {
            Component::Normal(part) => part
                .to_str()
                .map(str::to_string)
                .with_context(|| format!("{}: the name is not UTF-8", file.display())),
            _ => bail!("{}: unexpected path", file.display()),
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(parts.join("/"))
}

/// Every regular file under `dir`, sorted by name at each level. Symbolic
/// links are not followed; `skip` (the package being written) is left out.
fn walk(dir: &Path, skip: &Path, out: &mut Vec<PathBuf>, links: &mut usize) -> Result<()> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .with_context(|| format!("failed to read {}", dir.display()))?
        .map(|e| e.map(|e| e.path()))
        .collect::<std::io::Result<_>>()
        .with_context(|| format!("failed to read {}", dir.display()))?;
    entries.sort();
    for path in entries {
        if path == skip {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat {}", path.display()))?;
        if meta.file_type().is_symlink() {
            *links += 1;
        } else if meta.is_dir() {
            walk(&path, skip, out, links)?;
        } else if meta.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn common_ancestor(paths: &[PathBuf]) -> Option<PathBuf> {
    let mut ancestor = paths.first()?.clone();
    for path in paths.iter().skip(1) {
        while !path.starts_with(&ancestor) {
            ancestor = ancestor.parent()?.to_path_buf();
        }
    }
    Some(ancestor)
}

// ── A package on disk ───────────────────────────────────────────────────────

struct Package {
    dir: PathBuf,
    manifest: Manifest,
    /// `--root`, when given.
    root: Option<PathBuf>,
}

fn read_manifest(path: &Path) -> Result<Manifest> {
    let manifest: Manifest = read_json(path)?;
    if manifest.format != MANIFEST_FORMAT || manifest.tree_hash != TREE_HASH {
        bail!(
            "{} is a {:?} / {:?} file, this version reads {MANIFEST_FORMAT} / {TREE_HASH}",
            path.display(),
            manifest.format,
            manifest.tree_hash
        );
    }
    for (position, entry) in manifest.objects.iter().enumerate() {
        if entry.index != position {
            bail!(
                "{}: object {position} says index {}",
                path.display(),
                entry.index
            );
        }
        checked_relative(&entry.path, "object path")?;
        checked_relative(&entry.proof, "proof path")?;
        checked_relative(&entry.evidence, "evidence path")?;
        if entry.location != LOCATION_ROOT && entry.location != LOCATION_PACKAGE {
            bail!("{}: unknown location {:?}", path.display(), entry.location);
        }
        if let Some(original) = entry.duplicate_of {
            let holds_leaf = manifest
                .objects
                .get(original)
                .is_some_and(|o| o.batch_index.is_some() && o.sha3_384 == entry.sha3_384);
            if !holds_leaf || original >= position {
                bail!(
                    "{}: object {position} is said to duplicate object {original}, which does \
                     not hold its leaf",
                    path.display()
                );
            }
        } else if entry.batch_index.is_none() {
            bail!(
                "{}: object {position} has no place in the batch",
                path.display()
            );
        }
    }
    for previous in &manifest.previous {
        checked_relative(&previous.path, "previous package path")?;
    }
    Ok(manifest)
}

impl Package {
    fn open(dir: &Path, root: Option<PathBuf>) -> Result<Self> {
        let manifest_path = dir.join(MANIFEST_FILE);
        if !manifest_path.is_file() {
            bail!(
                "{} is not a renewal package (no {MANIFEST_FILE})",
                dir.display()
            );
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            manifest: read_manifest(&manifest_path)?,
            root,
        })
    }

    /// Where the bytes of an object are.
    fn object_path(&self, entry: &ObjectEntry) -> PathBuf {
        if entry.location == LOCATION_PACKAGE {
            return self.dir.join(&entry.path);
        }
        if let Some(root) = &self.root {
            return root.join(&entry.path);
        }
        let copied = self.dir.join(OBJECTS_DIR).join(&entry.path);
        if copied.is_file() {
            copied
        } else {
            Path::new(&self.manifest.root_hint).join(&entry.path)
        }
    }

    /// The object that holds the leaf of `entry`: itself, or the earlier
    /// object with the same bytes.
    fn leaf_holder<'a>(&'a self, entry: &'a ObjectEntry) -> &'a ObjectEntry {
        entry
            .duplicate_of
            .and_then(|original| self.manifest.objects.get(original))
            .unwrap_or(entry)
    }

    fn batch(&self) -> Result<BatchFile> {
        read_json(&self.dir.join(BATCH_FILE))
    }
}

// ── For `pqcd export` ───────────────────────────────────────────────────────

/// A leaf of a package as `pqcd export` needs it: where the bytes of the
/// object are, and its evidence file.
pub(crate) struct ExportObject {
    /// Index of the object in the manifest.
    pub(crate) index: usize,
    /// Path of the object as the manifest writes it.
    pub(crate) path: String,
    /// Where its bytes are on this machine.
    pub(crate) document: PathBuf,
    /// Its evidence file, relative to the package and on disk.
    pub(crate) evidence: String,
    pub(crate) evidence_file: PathBuf,
}

/// The objects of the package in `dir` that hold a leaf of its batch, in
/// order. An object with the same bytes as an earlier one has no evidence
/// file of its own and is left out.
pub(crate) fn export_objects(dir: &Path, root: Option<PathBuf>) -> Result<Vec<ExportObject>> {
    let package = Package::open(dir, root)?;
    Ok(package
        .manifest
        .objects
        .iter()
        .filter(|entry| entry.duplicate_of.is_none())
        .map(|entry| ExportObject {
            index: entry.index,
            path: entry.path.clone(),
            document: package.object_path(entry),
            evidence: entry.evidence.clone(),
            evidence_file: package.dir.join(&entry.evidence),
        })
        .collect())
}

/// Whether `dir` is a renewal package.
pub(crate) fn is_renewal_package(dir: &Path) -> bool {
    is_package(dir)
}

// ── scan ────────────────────────────────────────────────────────────────────

/// A file to renew, before it is fingerprinted.
struct Source {
    path: String,
    location: &'static str,
    abs: PathBuf,
    /// The role is known without looking into the file (the files of an
    /// earlier package).
    fixed_role: Option<String>,
}

/// What a scan is over: the root of the documents, the files, and the
/// earlier package when the scan renews one.
struct ScanPlan {
    root: PathBuf,
    sources: Vec<Source>,
    generation: u32,
    previous: Vec<PreviousRenewal>,
}

fn is_package(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join(MANIFEST_FILE))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .is_some_and(|value| value["format"].as_str() == Some(MANIFEST_FORMAT))
}

fn plan_fresh(inputs: &[PathBuf], out: &Path) -> Result<ScanPlan> {
    let canonical: Vec<PathBuf> = inputs
        .iter()
        .map(|p| {
            p.canonicalize()
                .with_context(|| format!("{}: no such file or directory", p.display()))
        })
        .collect::<Result<_>>()?;
    let root = match canonical.as_slice() {
        [single] if single.is_dir() => single.clone(),
        _ => {
            let parents: Vec<PathBuf> = canonical
                .iter()
                .map(|p| p.parent().map_or_else(|| p.clone(), Path::to_path_buf))
                .collect();
            common_ancestor(&parents).context("the inputs have no common directory")?
        }
    };
    let skip = std::path::absolute(out).unwrap_or_else(|_| out.to_path_buf());
    let mut files = Vec::new();
    let mut links = 0usize;
    for input in &canonical {
        if input.is_dir() {
            walk(input, &skip, &mut files, &mut links)?;
        } else {
            files.push(input.clone());
        }
    }
    files.sort();
    files.dedup();
    if links > 0 {
        eprintln!("note: {links} symbolic link(s) were not followed and are not in the package");
    }
    let sources = files
        .into_iter()
        .map(|abs| {
            Ok(Source {
                path: relative_text(&root, &abs)?,
                location: LOCATION_ROOT,
                abs,
                fixed_role: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ScanPlan {
        root,
        sources,
        generation: 1,
        previous: Vec::new(),
    })
}

/// The plan of a scan that renews the package at `old_dir`: its documents
/// where they are, and its own files under `previous/gen-<n>/`.
fn plan_renewal(old_dir: &Path, root: Option<PathBuf>) -> Result<ScanPlan> {
    let old = Package::open(old_dir, root)?;
    let batch = old.batch()?;
    let anchor = batch.anchor.with_context(|| {
        format!(
            "{} was never anchored: there is nothing to renew. Run `pqcd renew anchor` on it \
             first.",
            old_dir.display()
        )
    })?;
    // A renewal is sound when the earlier evidence still verifies on the
    // day it is renewed: check that before building on it.
    let outcome = verify_package(&old, &VerifyOptions::default(), None)?;
    if let Some(failed) = outcome.files.iter().find(|f| f.failure.is_some()) {
        bail!(
            "the earlier package does not verify, so it is not renewed: {}: {}",
            failed.path,
            failed.failure.as_deref().unwrap_or_default()
        );
    }
    let generation = old.manifest.generation;
    let mut sources: Vec<Source> = old
        .manifest
        .objects
        .iter()
        .map(|entry| Source {
            path: entry.path.clone(),
            location: if entry.location == LOCATION_PACKAGE {
                LOCATION_PACKAGE
            } else {
                LOCATION_ROOT
            },
            abs: old.object_path(entry),
            fixed_role: (entry.location == LOCATION_PACKAGE).then(|| entry.role.clone()),
        })
        .collect();
    let own = format!("{PREVIOUS_DIR}/gen-{generation}");
    let mut push_own = |name: &str, role: &str| {
        sources.push(Source {
            path: format!("{own}/{name}"),
            location: LOCATION_PACKAGE,
            abs: old_dir.join(name),
            fixed_role: Some(role.to_string()),
        });
    };
    push_own(MANIFEST_FILE, ROLE_RENEWAL_MANIFEST);
    push_own(BATCH_FILE, ROLE_RENEWAL_BATCH);
    let mut evidence: Vec<String> = old
        .manifest
        .objects
        .iter()
        .filter(|entry| entry.batch_index.is_some())
        .map(|entry| entry.evidence.clone())
        .collect();
    evidence.sort();
    for file in &evidence {
        push_own(file, ROLE_RENEWAL_EVIDENCE);
    }
    let manifest_hash = hash_file(&old_dir.join(MANIFEST_FILE))?;
    let mut previous = old.manifest.previous.clone();
    previous.push(PreviousRenewal {
        generation,
        path: own,
        manifest_sha3_384: hex::encode(manifest_hash.sha3_384),
        batch_root: old.manifest.batch_root.clone(),
        chain_id: anchor.chain_id,
        attestation_id: anchor.attestation_id,
    });
    let root = match &old.root {
        Some(root) => root.clone(),
        None if old_dir.join(OBJECTS_DIR).is_dir() => old_dir.join(OBJECTS_DIR),
        None => PathBuf::from(&old.manifest.root_hint),
    };
    Ok(ScanPlan {
        root,
        sources,
        generation: generation + 1,
        previous,
    })
}

/// Fingerprint the sources, describe them and write the package under
/// `out`. Returns the manifest written.
#[cfg(test)]
fn build_package(plan: ScanPlan, out: &Path, copy: bool) -> Result<Manifest> {
    build_package_with(plan, out, copy, None, None)
}

/// The signer certificates in the files of a plan, each with the
/// certificates beside it and the time its signature is judged at: what
/// `--eu-trust` has to look up before the package is built.
fn signers_of(plan: &ScanPlan) -> Result<Vec<trust::SignerSeen>> {
    let set = file_set(plan)?;
    let mut seen: Vec<trust::SignerSeen> = Vec::new();
    for (source, file) in plan.sources.iter().zip(&set.files) {
        if source.fixed_role.is_some() || file.size > INSPECT_LIMIT {
            continue;
        }
        let bytes = std::fs::read(&source.abs)
            .with_context(|| format!("failed to read {}", source.abs.display()))?;
        let detection = detect(&source.path, &bytes, &set);
        for signature in detection.protections.iter().flat_map(|p| &p.signatures) {
            if signature.check != CHECK_VERIFIED {
                continue;
            }
            let Some(der) = signature.signer.as_ref().and_then(|signer| {
                detection
                    .certificates
                    .iter()
                    .find(|der| hex::encode(sha2::Sha256::digest(der)) == signer.sha256)
            }) else {
                continue;
            };
            let reference_unix = match trust::reference_time(signature, 0) {
                (_, trust::TIME_OF_CHECK) => None,
                (unix, _) => Some(unix),
            };
            if !seen
                .iter()
                .any(|s| &s.der == der && s.reference_unix == reference_unix)
            {
                seen.push(trust::SignerSeen {
                    der: der.clone(),
                    pool: detection.certificates.clone(),
                    reference_unix,
                });
            }
        }
    }
    Ok(seen)
}

/// Look the signers of the plan up in the trusted lists, and make the
/// lists and answers relied on objects of the package.
async fn add_trust(
    plan: &mut ScanPlan,
    options: &trust::TrustOptions,
) -> Result<trust::TrustContext> {
    let signers = signers_of(plan)?;
    let context = trust::gather(&signers, options).await?;
    for file in &context.files {
        if plan.sources.iter().any(|s| s.path == file.path) {
            bail!(
                "the documents already hold a file named {}: scan them from another root",
                file.path
            );
        }
        plan.sources.push(Source {
            path: file.path.clone(),
            location: LOCATION_PACKAGE,
            abs: file.abs.clone(),
            fixed_role: Some(file.role.to_string()),
        });
    }
    Ok(context)
}

/// The fingerprints and descriptions of the files of a plan, as
/// `FileSet` needs them.
fn file_set(plan: &ScanPlan) -> Result<FileSet> {
    let mut files = Vec::with_capacity(plan.sources.len());
    for source in &plan.sources {
        let hash = hash_file(&source.abs)?;
        files.push(FileRef {
            path: source.path.clone(),
            abs: source.abs.clone(),
            size: hash.size,
            sha256: hash.sha256,
        });
    }
    Ok(FileSet { files })
}

/// Send the files of the plan in which a signature is found to the DSS,
/// keep its answers in a staging directory and make them objects of the
/// package (they are copied to `<out>/dss/` with the other files of the
/// package).
async fn add_dss(plan: &mut ScanPlan, options: &DssOptions) -> Result<DssContext> {
    let set = file_set(plan)?;
    let mut items = Vec::new();
    for (source, file) in plan.sources.iter().zip(&set.files) {
        if source.fixed_role.is_some() {
            continue;
        }
        if file.size > INSPECT_LIMIT {
            items.push(dss::Item::NotSent {
                path: source.path.clone(),
                reason: format!(
                    "larger than {} MiB: not looked into for signatures, and not sent",
                    INSPECT_LIMIT / (1024 * 1024)
                ),
            });
            continue;
        }
        let bytes = std::fs::read(&source.abs)
            .with_context(|| format!("failed to read {}", source.abs.display()))?;
        if dss::is_encrypted_pdf(&bytes) {
            items.push(dss::Item::NotSent {
                path: source.path.clone(),
                reason: "an encrypted PDF: not sent (its signatures cannot be read without its \
                         password, here or at the DSS)"
                    .to_string(),
            });
            continue;
        }
        let detection = detect(&source.path, &bytes, &set);
        let time_stamp = detection.protections.iter().any(|p| p.kind == "rfc3161");
        let token = match dss::payload(&source.path, &bytes) {
            dss::Payload::Token(token) if time_stamp => Some(token),
            dss::Payload::NoToken(reason) if time_stamp => {
                items.push(dss::Item::NotSent {
                    path: source.path.clone(),
                    reason,
                });
                continue;
            }
            _ => None,
        };
        drop(bytes);
        if all_signatures(&detection.protections).is_empty() {
            continue;
        }
        let originals: Vec<&FileRef> = detection
            .protects
            .iter()
            .filter_map(|path| set.files.iter().find(|f| &f.path == path))
            .collect();
        let size = file.size + originals.iter().map(|f| f.size).sum::<u64>();
        if size > dss::MAX_SENT_BYTES {
            items.push(dss::Item::NotSent {
                path: source.path.clone(),
                reason: format!(
                    "with the files its signature is about, larger than {} MiB: not sent",
                    dss::MAX_SENT_BYTES / (1024 * 1024)
                ),
            });
            continue;
        }
        items.push(dss::Item::Send {
            path: source.path.clone(),
            abs: source.abs.clone(),
            sha256: file.sha256,
            originals: originals
                .iter()
                .map(|f| (f.path.clone(), f.abs.clone()))
                .collect(),
            token,
        });
    }
    let context = dss::gather(items, options).await?;
    for (path, abs) in &context.files {
        if plan.sources.iter().any(|s| &s.path == path) {
            bail!("the documents already hold a file named {path}: scan them from another root");
        }
        plan.sources.push(Source {
            path: path.clone(),
            location: LOCATION_PACKAGE,
            abs: abs.clone(),
            fixed_role: Some(dss::ROLE_DSS_REPORT.to_string()),
        });
    }
    Ok(context)
}

fn judge_protections(
    protections: &mut [Protection],
    pool: &[Vec<u8>],
    judge: &dyn Fn(&SignatureEntry, &[Vec<u8>]) -> manifest::TrustEntry,
) {
    for protection in protections {
        for signature in &mut protection.signatures {
            signature.trust = Some(judge(signature, pool));
        }
    }
}

fn build_package_with(
    plan: ScanPlan,
    out: &Path,
    copy: bool,
    trust: Option<&trust::TrustContext>,
    dss: Option<&DssContext>,
) -> Result<Manifest> {
    if plan.sources.is_empty() {
        bail!("there is no file to renew");
    }
    let hashes: Vec<Hashes> = plan
        .sources
        .iter()
        .map(|source| hash_file(&source.abs))
        .collect::<Result<_>>()?;
    let set = FileSet {
        files: plan
            .sources
            .iter()
            .zip(&hashes)
            .map(|(source, hash)| FileRef {
                path: source.path.clone(),
                abs: source.abs.clone(),
                size: hash.size,
                sha256: hash.sha256,
            })
            .collect(),
    };

    // Two files with the same bytes are one leaf: the batch lists a
    // document once.
    let mut first_with: HashMap<[u8; 48], usize> = HashMap::new();
    let mut batch_files: Vec<PathBuf> = Vec::new();
    let mut placement: Vec<(Option<usize>, Option<usize>)> = Vec::new();
    for (index, (source, hash)) in plan.sources.iter().zip(&hashes).enumerate() {
        match first_with.get(&hash.sha3_384) {
            Some(original) => placement.push((None, Some(*original))),
            None => {
                first_with.insert(hash.sha3_384, index);
                placement.push((Some(batch_files.len()), None));
                batch_files.push(source.abs.clone());
            }
        }
    }
    let width = batch_files.len().saturating_sub(1).to_string().len();
    let leaf_name = |index: usize| -> String {
        let (batch_index, original) = placement.get(index).copied().unwrap_or((None, None));
        let holder = original.unwrap_or(index);
        let batch_index = batch_index
            .or_else(|| placement.get(holder).and_then(|p| p.0))
            .unwrap_or(0);
        let name = plan
            .sources
            .get(holder)
            .and_then(|s| s.abs.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        proof_file_name(batch_index, width, &name)
    };

    let mut objects = Vec::with_capacity(plan.sources.len());
    for (index, (source, hash)) in plan.sources.iter().zip(&hashes).enumerate() {
        let mut not_inspected = None;
        let mut detection = match &source.fixed_role {
            Some(role) => Detection {
                role: fixed_role_name(role),
                ..Detection::default()
            },
            None if hash.size > INSPECT_LIMIT => {
                not_inspected = Some(format!(
                    "larger than {} MiB: fingerprinted and renewed, not looked into",
                    INSPECT_LIMIT / (1024 * 1024)
                ));
                Detection {
                    role: ROLE_DOCUMENT,
                    ..Detection::default()
                }
            }
            None => {
                let bytes = std::fs::read(&source.abs)
                    .with_context(|| format!("failed to read {}", source.abs.display()))?;
                detect(&source.path, &bytes, &set)
            }
        };
        if let Some(context) = trust {
            let pool = std::mem::take(&mut detection.certificates);
            judge_protections(&mut detection.protections, &pool, &|signature, pool| {
                context.judge(signature, pool)
            });
        }
        let proof_name = leaf_name(index);
        let (batch_index, duplicate_of) = placement.get(index).copied().unwrap_or((None, None));
        objects.push(ObjectEntry {
            index,
            path: source.path.clone(),
            location: source.location.to_string(),
            role: detection.role.to_string(),
            size: hash.size,
            sha3_384: hex::encode(hash.sha3_384),
            sha256: hex::encode(hash.sha256),
            batch_index,
            duplicate_of,
            evidence: format!(
                "{EVIDENCE_DIR}/{}",
                proof_name.replace(".proof.json", ".evidence.json")
            ),
            proof: format!("{PROOFS_DIR}/{proof_name}"),
            protects: detection
                .protects
                .iter()
                .filter_map(|path| plan.sources.iter().position(|s| &s.path == path))
                .collect(),
            not_inspected,
            protections: detection.protections,
            dss: dss.and_then(|context| context.entries.get(&source.path).cloned()),
        });
    }

    let root = build_batch(out, &batch_files, FingerprintAlg::Sha3_384)?;
    for source in plan
        .sources
        .iter()
        .filter(|s| s.location == LOCATION_PACKAGE || copy)
    {
        let target = if source.location == LOCATION_PACKAGE {
            out.join(&source.path)
        } else {
            out.join(OBJECTS_DIR).join(&source.path)
        };
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
        }
        std::fs::copy(&source.abs, &target).with_context(|| {
            format!(
                "failed to copy {} to {}",
                source.abs.display(),
                target.display()
            )
        })?;
    }
    let manifest = Manifest {
        format: MANIFEST_FORMAT.to_string(),
        generation: plan.generation,
        created_by: CREATED_BY.to_string(),
        scanned_at: unix_seconds_utc(unix_now()),
        root_hint: plan.root.display().to_string(),
        tree_hash: TREE_HASH.to_string(),
        batch_root: hex::encode(root),
        objects,
        previous: plan.previous,
        trust: trust.map(|context| context.record.clone()),
        dss: dss.map(|context| context.record.clone()),
    };
    write_json(&out.join(MANIFEST_FILE), &manifest)?;
    Ok(manifest)
}

fn fixed_role_name(role: &str) -> &'static str {
    [
        ROLE_DOCUMENT,
        ROLE_DETACHED_SIGNATURE,
        ROLE_TIMESTAMP,
        ROLE_OTS_PROOF,
        ROLE_RENEWAL_MANIFEST,
        ROLE_RENEWAL_BATCH,
        ROLE_RENEWAL_EVIDENCE,
        trust::ROLE_TRUST_LIST,
        trust::ROLE_REVOCATION_ANSWER,
        dss::ROLE_DSS_REPORT,
    ]
    .into_iter()
    .find(|known| *known == role)
    .unwrap_or(ROLE_DOCUMENT)
}

/// Every signature described in the protections of an object, the ones on
/// time-stamp tokens included.
fn all_signatures(protections: &[Protection]) -> Vec<&SignatureEntry> {
    let mut out = Vec::new();
    for protection in protections {
        for signature in &protection.signatures {
            out.push(signature);
            for stamp in &signature.signature_timestamps {
                out.extend(stamp.signature.as_deref());
            }
        }
        if let Some(stamp) = &protection.timestamp {
            out.extend(stamp.signature.as_deref());
        }
    }
    out
}

fn print_scan_summary(manifest: &Manifest, out: &Path) {
    let objects = &manifest.objects;
    let leaves = objects.iter().filter(|o| o.batch_index.is_some()).count();
    println!("generation: {}", manifest.generation);
    println!(
        "objects: {} ({} distinct, {} with the bytes of another)",
        objects.len(),
        leaves,
        objects.len() - leaves
    );
    let count = |role: &str| objects.iter().filter(|o| o.role == role).count();
    println!(
        "roles: {} document(s), {} detached signature(s), {} time-stamp(s), {} OpenTimestamps \
         proof(s), {} file(s) of earlier renewals",
        count(ROLE_DOCUMENT),
        count(ROLE_DETACHED_SIGNATURE),
        count(ROLE_TIMESTAMP),
        count(ROLE_OTS_PROOF),
        count(ROLE_RENEWAL_MANIFEST) + count(ROLE_RENEWAL_BATCH) + count(ROLE_RENEWAL_EVIDENCE)
    );
    let signatures: Vec<&SignatureEntry> = objects
        .iter()
        .flat_map(|o| all_signatures(&o.protections))
        .collect();
    let mut families: Vec<&str> = signatures.iter().map(|s| s.family.as_str()).collect();
    families.sort_unstable();
    families.dedup();
    let by_check = |check: &str| signatures.iter().filter(|s| s.check == check).count();
    println!(
        "classical signatures found: {} ({}), {} quantum-vulnerable",
        signatures.len(),
        if families.is_empty() {
            "none".to_string()
        } else {
            families.join(", ")
        },
        signatures
            .iter()
            .filter(|s| s.quantum_vulnerable == Some(true))
            .count()
    );
    println!(
        "signature checks against the carried certificate: {} verified, {} failed, {} not checked",
        by_check(CHECK_VERIFIED),
        by_check(CHECK_FAILED),
        by_check(CHECK_NOT_CHECKED)
    );
    for object in objects {
        for signature in all_signatures(&object.protections) {
            if signature.check == CHECK_FAILED {
                println!(
                    "  FAILED CHECK: {}: {} — {}",
                    object.path,
                    signature.algorithm,
                    signature.check_detail.as_deref().unwrap_or_default()
                );
            }
        }
    }
    if let Some(record) = &manifest.trust {
        println!(
            "EU trusted lists ({}): list of the lists number {} of {}, {} member state list(s) \
             read, {} kept in the package",
            record.mode,
            record.lotl.sequence_number,
            record.lotl.issued,
            record.lists.len(),
            record.lists.iter().filter(|l| l.path.is_some()).count()
        );
        for failure in &record.lists_not_loaded {
            println!(
                "  list of {} NOT USED: {}",
                failure.territory, failure.reason
            );
        }
        let mut classes: std::collections::BTreeMap<&str, usize> = Default::default();
        for object in objects {
            for signature in object.protections.iter().flat_map(|p| &p.signatures) {
                if let Some(entry) = &signature.trust {
                    *classes.entry(entry.class.as_str()).or_default() += 1;
                    println!(
                        "  {}: {} — {}",
                        object.path,
                        trust::trust_line(entry),
                        entry.detail
                    );
                }
            }
        }
        let counts: Vec<String> = classes.iter().map(|(c, n)| format!("{n} {c}")).collect();
        println!("signer certificates in the lists: {}", counts.join(", "));
    }
    if let Some(record) = &manifest.dss {
        print_dss_summary(manifest, record);
    }
    println!("batch root ({TREE_HASH}): {}", manifest.batch_root);
    println!("written: {}", out.join(MANIFEST_FILE).display());
    if manifest.trust.is_some() {
        println!(
            "note: the class says where the signer certificate stands in the EU trusted lists \
             at the time shown. It is not a validation report under eIDAS (specs/renewal.md, \
             \"EU trusted lists\")."
        );
    } else {
        println!(
            "note: a check \"verified\" says the signature matches the certificate inside the \
             file. It says nothing about that certificate (issuer, validity, revocation); \
             --eu-trust looks it up in the EU trusted lists."
        );
    }
    if manifest.dss.is_some() {
        println!("note: {}", dss::DSS_NOTE);
    }
    println!(
        "next: pqcd renew anchor {} --wallet <keystore> --node <url>",
        out.display()
    );
}

fn print_dss_summary(manifest: &Manifest, record: &manifest::DssRecord) {
    println!(
        "DSS at {} ({}{}), asked on {} by the clock of this machine: {} report(s) in the \
         package, {} file(s) asked without a report, {} not sent",
        record.url,
        record.transport,
        record
            .server
            .as_deref()
            .map(|s| format!(", says it is \"{s}\""))
            .unwrap_or_default(),
        record.asked_at,
        record.reports,
        record.no_report,
        record.not_sent
    );
    for object in &manifest.objects {
        let Some(entry) = &object.dss else {
            continue;
        };
        match entry.status.as_str() {
            dss::STATUS_REPORT => {
                println!(
                    "  {}{}: the DSS says (its clock {}, policy \"{}\"):",
                    object.path,
                    dss::sent_note(entry.sent.as_deref()),
                    entry.validation_time.as_deref().unwrap_or("not stated"),
                    entry.policy.as_deref().unwrap_or("not stated")
                );
                if entry.signatures.is_empty() && entry.timestamps.is_empty() {
                    println!("      no signature and no time-stamp found by the DSS");
                }
                for verdict in &entry.signatures {
                    println!("      {}", dss::verdict_line("signature", verdict));
                }
                for verdict in &entry.timestamps {
                    println!("      {}", dss::verdict_line("time-stamp", verdict));
                }
            }
            dss::STATUS_NO_REPORT => println!(
                "  {}{}: NOT VALIDATED by the DSS: {}",
                object.path,
                dss::sent_note(entry.sent.as_deref()),
                entry.reason.as_deref().unwrap_or_default()
            ),
            _ => println!(
                "  {}: NOT SENT to the DSS: {}",
                object.path,
                entry.reason.as_deref().unwrap_or_default()
            ),
        }
    }
}

async fn cmd_scan(args: &[String]) -> Result<()> {
    let mut out: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut copy = false;
    let mut eu_trust = false;
    let mut offline = false;
    let mut trust_cache: Option<PathBuf> = None;
    let mut lotl_url = viper_trustlist::EU_LOTL_URL.to_string();
    let mut lotl_certs: Vec<Vec<u8>> = Vec::new();
    let mut mirrors: Vec<(String, String)> = Vec::new();
    let mut dss_url: Option<String> = None;
    let mut dss_insecure_http = false;
    let mut dss_timeout: Option<std::time::Duration> = None;
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out = Some(PathBuf::from(flag_value(args, i, "--out")?));
                i += 2;
            }
            "--root" => {
                root = Some(PathBuf::from(flag_value(args, i, "--root")?));
                i += 2;
            }
            "--copy" => {
                copy = true;
                i += 1;
            }
            "--eu-trust" => {
                eu_trust = true;
                i += 1;
            }
            "--offline" => {
                offline = true;
                i += 1;
            }
            "--trust-cache" => {
                trust_cache = Some(PathBuf::from(flag_value(args, i, "--trust-cache")?));
                i += 2;
            }
            "--lotl-url" => {
                lotl_url = flag_value(args, i, "--lotl-url")?.to_string();
                i += 2;
            }
            "--lotl-cert" => {
                let path = PathBuf::from(flag_value(args, i, "--lotl-cert")?);
                lotl_certs.extend(trust::read_certificates(&path)?);
                i += 2;
            }
            "--trust-mirror" => {
                let (from, to) = flag_value(args, i, "--trust-mirror")?
                    .split_once('=')
                    .filter(|(from, to)| !from.is_empty() && !to.is_empty())
                    .context("--trust-mirror takes <url prefix>=<replacement>")?;
                mirrors.push((from.to_string(), to.to_string()));
                i += 2;
            }
            "--dss" => {
                dss_url = Some(flag_value(args, i, "--dss")?.to_string());
                i += 2;
            }
            "--dss-insecure-http" => {
                dss_insecure_http = true;
                i += 1;
            }
            "--dss-timeout" => {
                let seconds: u64 = flag_value(args, i, "--dss-timeout")?
                    .parse()
                    .ok()
                    .filter(|s| *s > 0)
                    .context("--dss-timeout takes a number of seconds")?;
                dss_timeout = Some(std::time::Duration::from_secs(seconds));
                i += 2;
            }
            flag if flag.starts_with("--") => bail!("unknown flag: {flag}\n{RENEW_USAGE}"),
            input => {
                inputs.push(PathBuf::from(input));
                i += 1;
            }
        }
    }
    let out = out.context(RENEW_USAGE)?;
    if dss_url.is_none() && (dss_insecure_http || dss_timeout.is_some()) {
        bail!("--dss-insecure-http and --dss-timeout go with --dss\n{RENEW_USAGE}");
    }
    let dss = dss_url.map(|url| {
        let mut options = DssOptions::new(&url);
        options.insecure_http = dss_insecure_http;
        if let Some(timeout) = dss_timeout {
            options.timeout = timeout;
        }
        options
    });
    let manifest = scan_package(ScanRequest {
        inputs,
        out: out.clone(),
        root,
        copy,
        eu_trust,
        offline,
        trust_cache,
        lotl_url,
        lotl_certs,
        mirrors,
        dss,
    })
    .await?;
    print_scan_summary(&manifest, &out);
    if let Some(record) = &manifest.dss {
        let incomplete = DssContext::incomplete(record);
        if incomplete > 0 {
            eprintln!(
                "{incomplete} file(s) in which a signature was found have no DSS report (listed \
                 above with the reason); the package was written. Exit status \
                 {EXIT_DSS_INCOMPLETE}."
            );
            std::process::exit(EXIT_DSS_INCOMPLETE);
        }
    }
    Ok(())
}

/// What `renew scan` is asked to do, after the command line is read.
pub(crate) struct ScanRequest {
    pub(crate) inputs: Vec<PathBuf>,
    pub(crate) out: PathBuf,
    pub(crate) root: Option<PathBuf>,
    pub(crate) copy: bool,
    pub(crate) eu_trust: bool,
    pub(crate) offline: bool,
    pub(crate) trust_cache: Option<PathBuf>,
    pub(crate) lotl_url: String,
    pub(crate) lotl_certs: Vec<Vec<u8>>,
    pub(crate) mirrors: Vec<(String, String)>,
    /// `--dss`: the DSS the signed files are sent to.
    pub(crate) dss: Option<DssOptions>,
}

impl ScanRequest {
    /// A first scan of `inputs` into `out`, with the defaults of the command.
    pub(crate) fn new(inputs: Vec<PathBuf>, out: PathBuf) -> Self {
        Self {
            inputs,
            out,
            root: None,
            copy: false,
            eu_trust: false,
            offline: false,
            trust_cache: None,
            lotl_url: viper_trustlist::EU_LOTL_URL.to_string(),
            lotl_certs: Vec::new(),
            mirrors: Vec::new(),
            dss: None,
        }
    }
}

/// Everything `renew scan` does but read its command line and print: the
/// package is written under `out`, and its manifest is returned.
pub(crate) async fn scan_package(req: ScanRequest) -> Result<Manifest> {
    let ScanRequest {
        inputs,
        out,
        root,
        copy,
        eu_trust,
        offline,
        trust_cache,
        lotl_url,
        lotl_certs,
        mirrors,
        dss,
    } = req;
    if inputs.is_empty() {
        bail!("give at least one file or directory\n{RENEW_USAGE}");
    }
    if !eu_trust
        && (offline || trust_cache.is_some() || !lotl_certs.is_empty() || !mirrors.is_empty())
    {
        bail!(
            "--offline, --trust-cache, --trust-mirror and --lotl-cert go with --eu-trust\n\
             {RENEW_USAGE}"
        );
    }
    let packages: Vec<&PathBuf> = inputs.iter().filter(|p| is_package(p)).collect();
    if eu_trust && !packages.is_empty() {
        bail!(
            "--eu-trust is for a first scan. A renewal carries the record and the lists of the \
             earlier package forward (they are objects of it) and does not ask again"
        );
    }
    if dss.is_some() && !packages.is_empty() {
        bail!(
            "--dss is for a first scan. A renewal carries the reports of the earlier package \
             forward (they are objects of it) and does not ask again"
        );
    }
    // The address, and the place the package goes, are checked before any
    // file is read or sent.
    if let Some(options) = &dss {
        dss::target(options)?;
        let occupied = std::fs::read_dir(&out)
            .map(|mut entries| entries.next().is_some())
            .unwrap_or(false);
        if occupied {
            bail!("{} is not empty: choose a new directory", out.display());
        }
    }
    let mut plan = match packages.as_slice() {
        [] => {
            if root.is_some() {
                bail!("--root is for renewing an earlier package");
            }
            plan_fresh(&inputs, &out)?
        }
        [package] if inputs.len() == 1 => plan_renewal(package, root)?,
        _ => bail!(
            "an earlier renewal package is renewed alone: give it as the only input, and put \
             new documents in a package of their own"
        ),
    };
    let context = if eu_trust {
        let options = trust::TrustOptions {
            offline,
            cache: trust_cache.unwrap_or_else(trust::default_cache_dir),
            lotl_url,
            lotl_certs,
            mirrors,
        };
        Some(add_trust(&mut plan, &options).await?)
    } else {
        None
    };
    let dss_context = match &dss {
        Some(options) => Some(add_dss(&mut plan, options).await?),
        None => None,
    };
    build_package_with(plan, &out, copy, context.as_ref(), dss_context.as_ref())
}

/// One signature of an object of a package, as a person is told about it.
pub(crate) struct SignatureSummary {
    /// Path of the object in the package.
    pub(crate) path: String,
    pub(crate) algorithm: String,
    pub(crate) family: String,
    pub(crate) quantum_vulnerable: Option<bool>,
    pub(crate) signer: Option<String>,
    /// `verified`, `failed` or `not-checked`.
    pub(crate) check: String,
    /// The class of the signer certificate in the EU trusted lists
    /// (`trust::CLASS_*`), when they were asked.
    pub(crate) trust_class: Option<String>,
    pub(crate) trust_detail: Option<String>,
    /// The line `scan` prints for that class.
    pub(crate) trust_line: Option<String>,
}

/// The signatures of the documents of a manifest, in the order `scan` lists
/// them.
pub(crate) fn signature_summaries(manifest: &Manifest) -> Vec<SignatureSummary> {
    let mut out = Vec::new();
    for object in &manifest.objects {
        for signature in object.protections.iter().flat_map(|p| &p.signatures) {
            out.push(SignatureSummary {
                path: object.path.clone(),
                algorithm: signature.algorithm.clone(),
                family: signature.family.clone(),
                quantum_vulnerable: signature.quantum_vulnerable,
                signer: signature.signer.as_ref().map(|c| c.subject.clone()),
                check: signature.check.clone(),
                trust_class: signature.trust.as_ref().map(|t| t.class.clone()),
                trust_detail: signature.trust.as_ref().map(|t| t.detail.clone()),
                trust_line: signature.trust.as_ref().map(trust::trust_line),
            });
        }
    }
    out
}

/// Counts of a manifest for a summary: `(objects, documents)`.
pub(crate) fn manifest_counts(manifest: &Manifest) -> (usize, usize) {
    (
        manifest.objects.len(),
        manifest
            .objects
            .iter()
            .filter(|o| o.role == ROLE_DOCUMENT)
            .count(),
    )
}

// ── anchor ──────────────────────────────────────────────────────────────────

/// The files of the package are still the ones that were scanned: a wallet
/// must not sign a root over bytes that are no longer there.
fn check_unchanged(package: &Package) -> Result<()> {
    for entry in &package.manifest.objects {
        let path = package.object_path(entry);
        if !path.is_file() {
            bail!("MISSING: {}: no file at {}", entry.path, path.display());
        }
        let now = hex::encode(hash_file(&path)?.sha3_384);
        if now != entry.sha3_384 {
            bail!(
                "CHANGED: {}: the file is not the one that was scanned (SHA3-384 is now {now}, \
                 the package was built over {}). Scan again.",
                entry.path,
                entry.sha3_384
            );
        }
    }
    Ok(())
}

async fn attestation_on_chain(node: &Node, id_hex: &str, wait_secs: u64) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
    loop {
        if node
            .get_json(&format!("/v1/attestations/{id_hex}"))
            .await?
            .is_some()
        {
            return Ok(true);
        }
        if tokio::time::Instant::now() >= deadline {
            return Ok(false);
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

pub(crate) struct AnchorArgs {
    pub(crate) package: PathBuf,
    pub(crate) node_url: String,
    pub(crate) wallet: Option<String>,
    pub(crate) root: Option<PathBuf>,
    pub(crate) wait_secs: u64,
    pub(crate) fee: Option<u64>,
    pub(crate) resubmit: bool,
    pub(crate) refresh: bool,
    /// The passphrase of the wallet, when the caller already holds it (the
    /// graphical interface). `None`: `VIPER_PASSPHRASE`, or the terminal.
    pub(crate) passphrase: Option<zeroize::Zeroizing<String>>,
}

fn parse_anchor_args(args: &[String]) -> Result<AnchorArgs> {
    let package = PathBuf::from(args.get(3).context(RENEW_USAGE)?);
    let mut node_url = None;
    let mut wallet = None;
    let mut root = None;
    let mut wait_secs = 90u64;
    let mut fee = None;
    let mut resubmit = false;
    let mut refresh = false;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--resubmit" => {
                resubmit = true;
                i += 1;
                continue;
            }
            "--refresh" => {
                refresh = true;
                i += 1;
                continue;
            }
            _ => {}
        }
        let value = flag_value(args, i, flag)?;
        match flag {
            "--node" => node_url = Some(value.to_string()),
            "--wallet" => wallet = Some(value.to_string()),
            "--root" => root = Some(PathBuf::from(value)),
            "--wait-secs" => {
                wait_secs = value
                    .parse()
                    .context("--wait-secs must be a number of seconds")?;
            }
            "--fee" => fee = Some(value.parse().context("--fee must be an integer")?),
            _ => bail!("unknown flag: {flag}\n{RENEW_USAGE}"),
        }
        i += 2;
    }
    Ok(AnchorArgs {
        package,
        node_url: node_url.context("--node <url> is required")?,
        wallet,
        root,
        wait_secs,
        fee,
        resubmit,
        refresh,
        passphrase: None,
    })
}

/// Make sure the batch is anchored and stamped. Returns `(chain id,
/// attestation id)`.
async fn ensure_anchored(args: &AnchorArgs, package: &Package) -> Result<(String, String)> {
    let batch_path = package.dir.join(BATCH_FILE);
    let loaded = load_batch(&batch_path)?;
    if hex::encode(loaded.root) != package.manifest.batch_root.to_ascii_lowercase() {
        bail!(
            "{} and {} disagree on the root: the package is damaged",
            batch_path.display(),
            package.dir.join(MANIFEST_FILE).display()
        );
    }
    if let Some(anchor) = package.batch()?.anchor {
        println!(
            "already anchored: attestation {} on {}",
            anchor.attestation_id, anchor.chain_id
        );
        return Ok((anchor.chain_id, anchor.attestation_id));
    }
    let node = Node::new(&args.node_url);
    let state_path = package.dir.join(ANCHOR_STATE_FILE);
    let pending: Option<AnchorState> = if state_path.is_file() && !args.resubmit {
        Some(read_json(&state_path)?)
    } else {
        None
    };
    let (chain_id, id_hex) = match pending {
        Some(state) => {
            let (node_chain, _, _) = node.status().await?;
            if node_chain != state.chain_id.as_bytes() {
                bail!(
                    "the batch was submitted to {}, the node is on {}",
                    state.chain_id,
                    String::from_utf8_lossy(&node_chain)
                );
            }
            println!(
                "submitted earlier ({}): attestation {}; waiting for its block",
                state.submitted_at, state.attestation_id
            );
            (state.chain_id, state.attestation_id)
        }
        None => {
            let wallet = args.wallet.as_deref().context(
                "the package is not anchored yet: --wallet <keystore> is required to anchor it",
            )?;
            check_unchanged(package)?;
            let mut request = AttestLtRequest::new(wallet);
            request.node_url = Some(args.node_url.clone());
            request.batch_path = Some(batch_path.display().to_string());
            request.fee_override = args.fee;
            request.passphrase = args.passphrase.clone();
            let submitted = attest_lt_submit(request).await?;
            let state = AnchorState {
                chain_id: submitted.chain_name,
                attestation_id: hex::encode(submitted.tx_hash),
                submitted_at: unix_seconds_utc(unix_now()),
            };
            // Written before waiting: a run that is interrupted here is
            // resumed, not repeated.
            write_json(&state_path, &state)?;
            (state.chain_id, state.attestation_id)
        }
    };
    if !attestation_on_chain(&node, &id_hex, args.wait_secs).await? {
        bail!(
            "attestation {id_hex} is not in a block after {} s. Run the same command again to \
             keep waiting. If it never lands (the node dropped it), add --resubmit to send a new \
             one.",
            args.wait_secs
        );
    }
    let id: [u8; 32] = hex::decode(&id_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .context("the attestation id is not 32 bytes")?;
    let stamped = stamp_batch(&package.dir, &chain_id, &id)?;
    let _ = std::fs::remove_file(&state_path);
    println!("included in a block; stamped {stamped} proofs");
    Ok((chain_id, id_hex))
}

/// What the external anchors of an evidence file amount to, to tell whether
/// a newer file says more.
fn anchor_weight(evidence: &viper_evidence::Evidence) -> (usize, usize) {
    match &evidence.anchors {
        Some(anchors) => (
            anchors.tsa.len() + anchors.ots.len(),
            serde_json::to_string(anchors).map_or(0, |text| text.len()),
        ),
        None => (0, 0),
    }
}

/// What `renew anchor` did.
pub(crate) struct AnchorOutcome {
    pub(crate) chain_id: String,
    pub(crate) attestation_id: String,
    /// The report of the first evidence file checked.
    pub(crate) report: Report,
    pub(crate) written: usize,
    pub(crate) kept: usize,
    pub(crate) evidence_dir: PathBuf,
    pub(crate) package_dir: PathBuf,
}

async fn cmd_anchor(args: &[String]) -> Result<()> {
    let args = parse_anchor_args(args)?;
    let AnchorOutcome {
        chain_id,
        attestation_id: id_hex,
        report,
        written,
        kept,
        evidence_dir,
        package_dir,
    } = anchor_package(&args).await?;
    if anchor_unverified(&report) {
        eprintln!("{}", anchor_warning(&report.network.chain_id));
    }
    println!("network: {chain_id}");
    println!("attestation_id: {id_hex}");
    println!(
        "anchored in block: {} ({})",
        report.block.height,
        unix_seconds_utc(report.block.timestamp_unix_seconds)
    );
    println!(
        "evidence files: {written} written, {kept} kept, under {}",
        evidence_dir.display()
    );
    match &report.anchors {
        Some(anchors) => println!(
            "external anchors: window {}..={}, {} time-stamp(s), {} OpenTimestamps proof(s)",
            anchors.first_height,
            anchors.last_height,
            anchors.tsa.len(),
            anchors.ots.len()
        ),
        None => println!(
            "external anchors: none yet for block {}. If the node anchors its windows outside \
             the chain, run this command again later: the evidence files are replaced when \
             the node has more to say.",
            report.block.height
        ),
    }
    println!(
        "Check it anywhere, with no node and no network:\n  pqcd renew verify {}",
        package_dir.display()
    );
    Ok(())
}

/// Everything `renew anchor` does but read its command line and print its
/// summary: the batch anchored (or found anchored), one checked evidence
/// file per document written into the package.
pub(crate) async fn anchor_package(args: &AnchorArgs) -> Result<AnchorOutcome> {
    let package = Package::open(&args.package, args.root.clone())?;
    let (chain_id, id_hex) = ensure_anchored(args, &package).await?;
    let id: [u8; 32] = hex::decode(&id_hex)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .context("the attestation id in batch.json is not 32 bytes")?;

    // One request: the evidence of the attestation is the same for every
    // document, and only the batch proof put inside differs. A node needs
    // the block after the attestation's to build it: retry for a while.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(args.wait_secs);
    let fetched = loop {
        match fetch_evidence(&args.node_url, &id).await {
            Ok(evidence) => break evidence,
            Err(e) if tokio::time::Instant::now() < deadline => {
                tracing::debug!("evidence not available yet: {e}");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(e) => {
                return Err(e.context(
                    "the batch is anchored, the evidence could not be fetched: run the same \
                     command again",
                ))
            }
        }
    };
    let evidence_dir = package.dir.join(EVIDENCE_DIR);
    std::fs::create_dir_all(&evidence_dir)
        .with_context(|| format!("failed to create {}", evidence_dir.display()))?;
    let (mut written, mut kept) = (0usize, 0usize);
    let mut first_report: Option<Report> = None;
    for entry in package
        .manifest
        .objects
        .iter()
        .filter(|entry| entry.batch_index.is_some())
    {
        let mut evidence = fetched.clone();
        evidence.batch_proof = Some(read_batch_proof(&package.dir.join(&entry.proof))?);
        let fingerprint = hex::decode(&entry.sha3_384).context("manifest fingerprint")?;
        // The node is not trusted: what it sent is checked, with this
        // document's proof inside, before it is kept.
        let report = verify(
            &evidence,
            &VerifyOptions {
                document: Some(DocumentCheck::Fingerprint(fingerprint)),
                ..VerifyOptions::default()
            },
        )
        .map_err(|e| {
            anyhow!(
                "{}: the evidence the node sent does not verify ({e}); nothing was written for it",
                entry.path
            )
        })?;
        let target = package.dir.join(&entry.evidence);
        let existing = std::fs::read(&target)
            .ok()
            .and_then(|bytes| parse_evidence(&bytes).ok());
        let replace = match &existing {
            None => true,
            Some(old) => args.refresh || anchor_weight(&evidence) > anchor_weight(old),
        };
        if replace {
            let mut text =
                serde_json::to_string_pretty(&evidence).context("failed to encode evidence")?;
            text.push('\n');
            let temporary = target.with_extension("json.tmp");
            std::fs::write(&temporary, text)
                .with_context(|| format!("failed to write {}", temporary.display()))?;
            std::fs::rename(&temporary, &target)
                .with_context(|| format!("failed to write {}", target.display()))?;
            written += 1;
        } else {
            kept += 1;
        }
        first_report.get_or_insert(report);
    }
    let report = first_report.context("the package has no object")?;
    Ok(AnchorOutcome {
        chain_id,
        attestation_id: id_hex,
        report,
        written,
        kept,
        evidence_dir,
        package_dir: package.dir.clone(),
    })
}

// ── verify ──────────────────────────────────────────────────────────────────

/// Where and when the chain holds the leaf of a file.
#[derive(Debug, Clone, serde::Serialize)]
struct Anchored {
    generation: u32,
    chain_id: String,
    attestation_id: String,
    block: u64,
    block_time: String,
    block_time_unix: u64,
    /// The algorithms of the attestation: envelope, then co-signature.
    proven_with: Vec<String>,
    /// `active` or `revoked`, as of the state block of the evidence.
    attestation_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_existed_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_source: Option<String>,
    external_timestamps: usize,
    external_opentimestamps: usize,
}

#[derive(Debug, serde::Serialize)]
struct FileOutcome {
    path: String,
    role: String,
    verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anchored: Option<Anchored>,
    /// Earlier generations that hold the same bytes, oldest first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    earlier_renewals: Vec<Anchored>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
    /// Detected again in the bytes that were just checked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    protections: Vec<Protection>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    protected_by: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    statement: Option<String>,
    /// What the DSS answered about the file, read again from its report.
    #[serde(skip_serializing_if = "Option::is_none")]
    dss: Option<dss::DssOutcome>,
}

struct PackageOutcome {
    files: Vec<FileOutcome>,
    /// The first verified report, for what is common to the package.
    report: Option<Report>,
    /// The EU trusted lists of the package, when the scan used them.
    trust: Option<TrustOutcome>,
}

/// The trust record of a package and whether its files still support it.
#[derive(Debug, serde::Serialize)]
struct TrustOutcome {
    /// The lists in the package were read and their signatures verified
    /// again; the classes shown were computed from them in this run.
    reproduced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure: Option<String>,
    record: manifest::TrustRecord,
}

fn anchored_of(generation: u32, report: &Report) -> Anchored {
    let key = |role: &str| {
        report
            .keys
            .iter()
            .find(|k| k.role == role)
            .map(|k| k.algorithm.clone())
    };
    Anchored {
        generation,
        chain_id: report.network.chain_id.clone(),
        attestation_id: report.attestation.attestation_id.clone(),
        block: report.block.height,
        block_time: unix_seconds_utc(report.block.timestamp_unix_seconds),
        block_time_unix: report.block.timestamp_unix_seconds,
        proven_with: [key("envelope"), key("cosignature")]
            .into_iter()
            .flatten()
            .collect(),
        attestation_status: report.attestation.status.to_string(),
        external_existed_before: report
            .anchors
            .as_ref()
            .and_then(|a| a.existed_before_unix)
            .map(unix_seconds_utc),
        external_source: report
            .anchors
            .as_ref()
            .and_then(|a| a.existed_before_source.clone()),
        external_timestamps: report.anchors.as_ref().map_or(0, |a| a.tsa.len()),
        external_opentimestamps: report.anchors.as_ref().map_or(0, |a| a.ots.len()),
    }
}

/// Check one evidence file against a fingerprint computed from the file.
fn check_evidence(
    evidence_path: &Path,
    fingerprint: &[u8; 48],
    options: &VerifyOptions,
) -> std::result::Result<Report, String> {
    let bytes = std::fs::read(evidence_path).map_err(|_| {
        format!(
            "NOT ANCHORED: no evidence file at {} (run `pqcd renew anchor`)",
            evidence_path.display()
        )
    })?;
    let evidence = parse_evidence(&bytes)
        .map_err(|e| format!("NOT VERIFIED: {}: {e}", evidence_path.display()))?;
    if evidence.batch_proof.is_none() {
        return Err(format!(
            "NOT VERIFIED: {} carries no batch proof: it cannot tie a file to the attestation",
            evidence_path.display()
        ));
    }
    verify(
        &evidence,
        &VerifyOptions {
            document: Some(DocumentCheck::Fingerprint(fingerprint.to_vec())),
            ..options.clone()
        },
    )
    .map_err(|e| format!("NOT VERIFIED: {} — {e}", e.check.name()))
}

fn join_names(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

fn signature_words(signature: &SignatureEntry) -> String {
    let who = signature
        .signer
        .as_ref()
        .map_or_else(|| "an unnamed signer".to_string(), |c| c.subject.clone());
    let when = match (
        &signature.claimed_signing_time,
        signature.signature_timestamps.first(),
    ) {
        (Some(time), _) => format!("dated {time} by the signer's own clock"),
        (None, Some(stamp)) => format!("time-stamped {}", stamp.gen_time),
        (None, None) => "undated".to_string(),
    };
    let check = match signature.check.as_str() {
        CHECK_FAILED => {
            " (its check against the carried certificate FAILED: the renewal \
                         preserves the bytes, it does not make the signature good)"
        }
        _ => "",
    };
    format!("{} signature by {who} {when}{check}", signature.family)
}

/// The sentence a verified file earns.
fn statement(
    entry_role: &str,
    protections: &[Protection],
    anchored: &Anchored,
    earlier: &[Anchored],
) -> String {
    let mut vulnerable: Vec<String> = all_signatures(protections)
        .iter()
        .filter(|s| s.quantum_vulnerable == Some(true))
        .map(|s| s.family.clone())
        .collect();
    vulnerable.sort();
    vulnerable.dedup();

    let what = match entry_role {
        ROLE_TIMESTAMP => protections
            .first()
            .and_then(|p| p.timestamp.as_ref().map(|t| (p, t)))
            .map_or_else(
                || "the bytes of this file".to_string(),
                |(protection, stamp)| {
                    let signature = stamp.signature.as_deref();
                    format!(
                        "the bytes of this file, the {} time-stamp by {} dated {} over {}",
                        signature.map_or("unknown", |s| s.family.as_str()),
                        signature
                            .and_then(|s| s.signer.as_ref())
                            .map_or("an unnamed authority", |c| c.subject.as_str()),
                        stamp.gen_time,
                        protection.covers
                    )
                },
            ),
        ROLE_OTS_PROOF => protections
            .first()
            .and_then(|p| p.opentimestamps.as_ref().map(|o| (p, o)))
            .map_or_else(
                || "the bytes of this file".to_string(),
                |(protection, proof)| {
                    format!(
                        "the bytes of this file, a {} OpenTimestamps proof over {}",
                        proof.status, protection.covers
                    )
                },
            ),
        ROLE_DETACHED_SIGNATURE => {
            let signatures: Vec<String> = protections
                .iter()
                .flat_map(|p| p.signatures.iter())
                .map(signature_words)
                .collect();
            let covers = protections.first().map_or("", |p| p.covers.as_str());
            if signatures.is_empty() {
                "the bytes of this file".to_string()
            } else {
                format!(
                    "the bytes of this file, the {} over {covers}",
                    join_names(&signatures)
                )
            }
        }
        _ => {
            let signatures: Vec<String> = protections
                .iter()
                .flat_map(|p| p.signatures.iter())
                .map(signature_words)
                .collect();
            let stamps: Vec<String> = protections
                .iter()
                .filter(|p| p.signatures.is_empty())
                .filter_map(|p| p.timestamp.as_ref())
                .map(|stamp| {
                    format!(
                        "{} time-stamp by {} dated {}",
                        stamp
                            .signature
                            .as_deref()
                            .map_or("unknown", |s| s.family.as_str()),
                        stamp
                            .signature
                            .as_deref()
                            .and_then(|s| s.signer.as_ref())
                            .map_or("an unnamed authority", |c| c.subject.as_str()),
                        stamp.gen_time
                    )
                })
                .collect();
            let inside: Vec<String> = signatures.into_iter().chain(stamps).collect();
            if inside.is_empty() {
                "the bytes of this file".to_string()
            } else {
                format!(
                    "the bytes of this file, including its {}",
                    join_names(&inside)
                )
            }
        }
    };
    let first = earlier
        .iter()
        .chain(std::iter::once(anchored))
        .min_by_key(|a| a.block_time_unix)
        .unwrap_or(anchored);
    // "the bytes of this file existed", "the bytes of this file, including
    // its signature, existed".
    let comma = if what.contains(',') { "," } else { "" };
    let mut text = format!(
        "{what}{comma} existed no later than {} (block {} of {}",
        first.block_time, first.block, first.chain_id
    );
    if earlier.is_empty() {
        text.push(')');
    } else {
        text.push_str(&format!(
            ", generation {} of {} renewals)",
            first.generation,
            earlier.len() + 1
        ));
    }
    text.push_str(&format!(", proven with {}", first.proven_with.join(" + ")));
    if !vulnerable.is_empty() {
        text.push_str(&format!(", independent of {}", join_names(&vulnerable)));
    }
    text.push('.');
    text
}

/// Check a package offline. `only` limits the files checked against the
/// chain (paths as the manifest writes them); every file is still
/// fingerprinted, to tell which file a detached signature is about.
fn verify_package(
    package: &Package,
    options: &VerifyOptions,
    only: Option<&[String]>,
) -> Result<PackageOutcome> {
    verify_package_with(package, options, only, &[])
}

fn verify_package_with(
    package: &Package,
    options: &VerifyOptions,
    only: Option<&[String]>,
    lotl_certs: &[Vec<u8>],
) -> Result<PackageOutcome> {
    let manifest = &package.manifest;
    // The lists the scan relied on, read again from the package: their
    // signatures are verified here, nothing is taken from the record.
    let trust_context = manifest
        .trust
        .as_ref()
        .map(|record| trust::TrustContext::from_package(&package.dir, record, lotl_certs));
    // Fingerprints, from the files as they are now.
    let hashes: Vec<std::result::Result<Hashes, String>> = manifest
        .objects
        .iter()
        .map(|entry| {
            let path = package.object_path(entry);
            if !path.is_file() {
                return Err(format!("MISSING: no file at {}", path.display()));
            }
            hash_file(&path).map_err(|e| format!("UNREADABLE: {e}"))
        })
        .collect();
    let set = FileSet {
        files: manifest
            .objects
            .iter()
            .zip(&hashes)
            .filter_map(|(entry, hash)| {
                let hash = hash.as_ref().ok()?;
                Some(FileRef {
                    path: entry.path.clone(),
                    abs: package.object_path(entry),
                    size: hash.size,
                    sha256: hash.sha256,
                })
            })
            .collect(),
    };

    // The manifests of the earlier generations, which are objects of this
    // package and are checked as such below.
    let earlier_generations: Vec<(u32, PathBuf, Option<Manifest>)> = manifest
        .previous
        .iter()
        .map(|previous| {
            let dir = package.dir.join(&previous.path);
            let old = read_manifest(&dir.join(MANIFEST_FILE)).ok();
            (previous.generation, dir, old)
        })
        .collect();

    let mut files = Vec::new();
    let mut first_report = None;
    // What each object protects, read again from the bytes.
    let mut protected_by: HashMap<String, Vec<String>> = HashMap::new();
    for (entry, hash) in manifest.objects.iter().zip(&hashes) {
        if only.is_some_and(|only| !only.contains(&entry.path)) {
            continue;
        }
        let mut outcome = FileOutcome {
            path: entry.path.clone(),
            role: entry.role.clone(),
            verified: false,
            failure: None,
            anchored: None,
            earlier_renewals: Vec::new(),
            notes: Vec::new(),
            protections: Vec::new(),
            protected_by: Vec::new(),
            statement: None,
            dss: None,
        };
        let hash = match hash {
            Ok(hash) => hash,
            Err(why) => {
                outcome.failure = Some(why.clone());
                files.push(outcome);
                continue;
            }
        };
        let now = hex::encode(hash.sha3_384);
        if now != entry.sha3_384.to_ascii_lowercase() {
            outcome.failure = Some(format!(
                "CHANGED: the file is not the one that was renewed: its SHA3-384 is now {now}, \
                 the package was built over {}",
                entry.sha3_384
            ));
            files.push(outcome);
            continue;
        }
        let holder = package.leaf_holder(entry);
        let report =
            match check_evidence(&package.dir.join(&holder.evidence), &hash.sha3_384, options) {
                Ok(report) => report,
                Err(why) => {
                    outcome.failure = Some(why);
                    files.push(outcome);
                    continue;
                }
            };
        let anchored = anchored_of(manifest.generation, &report);
        if anchored.attestation_status == "revoked" {
            outcome.notes.push(
                "the attester revoked the attestation after making it: that the bytes existed \
                 when its block was made still stands"
                    .to_string(),
            );
        }

        // Earlier generations that hold these same bytes.
        for (generation, dir, old) in &earlier_generations {
            let Some(old) = old else {
                outcome.notes.push(format!(
                    "generation {generation}: its manifest does not read with this version"
                ));
                continue;
            };
            let Some(old_entry) = old
                .objects
                .iter()
                .find(|o| o.path == entry.path && o.location == entry.location)
            else {
                continue;
            };
            let old_holder = old_entry
                .duplicate_of
                .and_then(|original| old.objects.get(original))
                .unwrap_or(old_entry);
            // Only the genesis of a network this build knows is used here:
            // options given for the current network do not apply to an
            // earlier one.
            match check_evidence(
                &dir.join(&old_holder.evidence),
                &hash.sha3_384,
                &VerifyOptions::default(),
            ) {
                Ok(old_report) => outcome
                    .earlier_renewals
                    .push(anchored_of(*generation, &old_report)),
                Err(why) => outcome.notes.push(format!(
                    "generation {generation}: its evidence does not verify with this version \
                     ({why}); its bytes are covered by the later generations"
                )),
            }
        }

        // What the bytes just proven carry.
        let mut detection = if entry.location == LOCATION_PACKAGE {
            Detection {
                role: fixed_role_name(&entry.role),
                ..Detection::default()
            }
        } else if hash.size > INSPECT_LIMIT {
            outcome
                .notes
                .push("the file is too large to be looked into".to_string());
            Detection {
                role: ROLE_DOCUMENT,
                ..Detection::default()
            }
        } else {
            match std::fs::read(package.object_path(entry)) {
                Ok(bytes) => detect(&entry.path, &bytes, &set),
                Err(e) => {
                    outcome.notes.push(format!("could not be read again: {e}"));
                    Detection {
                        role: ROLE_DOCUMENT,
                        ..Detection::default()
                    }
                }
            }
        };
        for target in &detection.protects {
            protected_by
                .entry(target.clone())
                .or_default()
                .push(entry.path.clone());
        }
        match &trust_context {
            Some(Ok(context)) => {
                let pool = std::mem::take(&mut detection.certificates);
                judge_protections(&mut detection.protections, &pool, &|signature, pool| {
                    context.judge(signature, pool)
                });
            }
            Some(Err(why)) => {
                judge_protections(&mut detection.protections, &[], &|_, _| {
                    manifest::TrustEntry {
                        class: trust::CLASS_NOT_CHECKED.to_string(),
                        detail: format!(
                            "the trust record of the package was not reproduced: {why}"
                        ),
                        ..manifest::TrustEntry::default()
                    }
                });
            }
            None => {}
        }
        outcome.role = detection.role.to_string();
        outcome.statement = Some(statement(
            detection.role,
            &detection.protections,
            &anchored,
            &outcome.earlier_renewals,
        ));
        outcome.protections = detection.protections;
        outcome.dss = entry.dss.as_ref().map(|recorded| {
            dss::reproduce(
                &package.dir,
                &manifest.objects,
                recorded,
                manifest.dss.as_ref(),
            )
        });
        outcome.anchored = Some(anchored);
        outcome.verified = true;
        first_report.get_or_insert(report);
        files.push(outcome);
    }
    for outcome in &mut files {
        if let Some(by) = protected_by.remove(&outcome.path) {
            outcome.protected_by = by;
        }
    }
    Ok(PackageOutcome {
        files,
        report: first_report,
        trust: manifest.trust.clone().map(|record| TrustOutcome {
            reproduced: matches!(trust_context, Some(Ok(_))),
            failure: match &trust_context {
                Some(Err(why)) => Some(why.clone()),
                _ => None,
            },
            record,
        }),
    })
}

fn print_protection(protection: &Protection) {
    println!(
        "    - {} — over {}",
        protection.container, protection.covers
    );
    let print_signature = |signature: &SignatureEntry, indent: &str| {
        println!(
            "{indent}{}: {}; quantum-vulnerable: {}",
            signature.family,
            signature.algorithm,
            match signature.quantum_vulnerable {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }
        );
        if let Some(cert) = &signature.signer {
            println!(
                "{indent}  signer: {} (issuer {}, serial {}, key {}, valid to {})",
                cert.subject, cert.issuer, cert.serial, cert.public_key_algorithm, cert.not_after
            );
        }
        if let Some(time) = &signature.claimed_signing_time {
            println!("{indent}  signing time claimed by the signer: {time}");
        }
        println!(
            "{indent}  check against the carried certificate: {}{}",
            signature.check,
            signature
                .check_detail
                .as_ref()
                .map(|d| format!(" ({d})"))
                .unwrap_or_default()
        );
        if let Some(entry) = &signature.trust {
            println!("{indent}  {}", trust::trust_line(entry));
            println!("{indent}    {}", entry.detail);
            println!(
                "{indent}    judged at {} (time from: {})",
                entry.reference_time, entry.reference_time_source
            );
            if let Some(answer) = &entry.revocation {
                println!(
                    "{indent}    revocation: {} by {} of {}, signed by {}{}",
                    answer.status,
                    answer.source,
                    answer.produced_at,
                    answer.signed_by,
                    answer
                        .revoked_at
                        .as_ref()
                        .map(|at| format!("; revoked on {at}"))
                        .unwrap_or_default()
                );
            }
        }
    };
    for signature in &protection.signatures {
        print_signature(signature, "      ");
        for stamp in &signature.signature_timestamps {
            println!(
                "        time-stamp {} over {}",
                stamp.gen_time, stamp.covers
            );
            if let Some(authority) = stamp.signature.as_deref() {
                print_signature(authority, "          ");
            }
        }
    }
    if let Some(stamp) = &protection.timestamp {
        println!(
            "      time-stamp {} ({} imprint {})",
            stamp.gen_time, stamp.imprint_algorithm, stamp.imprint
        );
        if let Some(authority) = stamp.signature.as_deref() {
            print_signature(authority, "      ");
        }
    }
    if let Some(proof) = &protection.opentimestamps {
        println!(
            "      OpenTimestamps: {} over {} {}{}",
            proof.status,
            proof.digest_algorithm,
            proof.digest,
            if proof.bitcoin_heights.is_empty() {
                String::new()
            } else {
                format!(
                    ", Bitcoin block(s) {}",
                    proof
                        .bitcoin_heights
                        .iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
    }
    for note in &protection.notes {
        println!("      note: {note}");
    }
}

fn print_outcome(outcome: &FileOutcome) {
    match &outcome.failure {
        Some(why) => {
            println!("[FAILED] {}", outcome.path);
            println!("    {why}");
            return;
        }
        None => println!("[ok] {} ({})", outcome.path, outcome.role),
    }
    let line = |anchored: &Anchored| {
        println!(
            "    generation {}: block {} of {} ({}), attestation {}",
            anchored.generation,
            anchored.block,
            anchored.chain_id,
            anchored.block_time,
            anchored.attestation_id
        );
        match (&anchored.external_existed_before, &anchored.external_source) {
            (Some(time), Some(source)) => {
                println!("      outside the chain: existed before {time} ({source})");
            }
            _ if anchored.external_timestamps + anchored.external_opentimestamps > 0 => println!(
                "      outside the chain: {} time-stamp(s), {} OpenTimestamps proof(s), none \
                 that sets a time yet",
                anchored.external_timestamps, anchored.external_opentimestamps
            ),
            _ => println!("      outside the chain: no external anchor in the evidence file"),
        }
    };
    for earlier in &outcome.earlier_renewals {
        line(earlier);
    }
    if let Some(anchored) = &outcome.anchored {
        line(anchored);
    }
    if outcome.protections.is_empty() {
        println!("    classical protection in these bytes: none found");
    } else {
        println!("    classical protection in these bytes:");
        for protection in &outcome.protections {
            print_protection(protection);
        }
    }
    if !outcome.protected_by.is_empty() {
        println!(
            "    protected from outside by: {} (renewed in this package too)",
            outcome.protected_by.join(", ")
        );
    }
    if let Some(dss) = &outcome.dss {
        print_dss_outcome(dss);
    }
    for note in &outcome.notes {
        println!("    note: {note}");
    }
    if let Some(statement) = &outcome.statement {
        println!("    => {statement}");
    }
}

fn print_dss_outcome(outcome: &dss::DssOutcome) {
    for line in dss::outcome_lines(outcome) {
        println!("{line}");
    }
}

fn print_trust(trust: &TrustOutcome) {
    let record = &trust.record;
    println!(
        "EU trusted lists, as checked on {} ({}):",
        record.checked_at, record.mode
    );
    let print_list = |what: &str, list: &manifest::ListEntry| {
        println!(
            "    {what}: number {}, issued {}, next update {}, {}",
            list.sequence_number,
            list.issued,
            list.next_update.as_deref().unwrap_or("none (closed)"),
            match &list.path {
                Some(path) => format!("in the package at {path}"),
                None => format!("not kept (SHA-256 {})", list.sha256),
            }
        );
    };
    print_list("list of the lists", &record.lotl);
    println!("      signer: {}", record.lotl_signer);
    for list in record.lists.iter().filter(|l| l.path.is_some()) {
        print_list(&format!("list of {}", list.territory), list);
    }
    let others: Vec<&str> = record
        .lists
        .iter()
        .filter(|l| l.path.is_none())
        .map(|l| l.territory.as_str())
        .collect();
    if !others.is_empty() {
        println!("    also read, no path ended there: {}", others.join(" "));
    }
    for failure in &record.lists_not_loaded {
        println!(
            "    list of {} NOT USED: {}",
            failure.territory, failure.reason
        );
    }
    match &trust.failure {
        None => println!(
            "    the signatures of the lists in the package verify; the classes below were \
             computed again from them, offline"
        ),
        Some(why) => println!("    NOT REPRODUCED: {why}"),
    }
}

fn cmd_verify(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(args.get(3).context(RENEW_USAGE)?);
    let mut root = None;
    let mut wanted: Vec<String> = Vec::new();
    let mut genesis = None;
    let mut bitcoin_headers: Vec<String> = Vec::new();
    let mut tsa_certs: Vec<PathBuf> = Vec::new();
    let mut lotl_certs: Vec<Vec<u8>> = Vec::new();
    let mut json = false;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--json" {
            json = true;
            i += 1;
            continue;
        }
        let value = flag_value(args, i, flag)?;
        match flag {
            "--root" => root = Some(PathBuf::from(value)),
            "--file" => wanted.push(value.to_string()),
            "--genesis" => genesis = Some(PathBuf::from(value)),
            "--bitcoin-header" => bitcoin_headers.push(value.to_string()),
            "--tsa-cert" => tsa_certs.push(PathBuf::from(value)),
            "--lotl-cert" => lotl_certs.extend(trust::read_certificates(Path::new(value))?),
            _ => bail!("unknown flag: {flag}\n{RENEW_USAGE}"),
        }
        i += 2;
    }
    let package = Package::open(&dir, root)?;
    let options = VerifyOptions {
        genesis: match &genesis {
            Some(path) => Some(
                GenesisFile::from_path(path)
                    .map_err(|e| anyhow!("--genesis {}: {e}", path.display()))?,
            ),
            None => None,
        },
        document: None,
        bitcoin_headers: read_bitcoin_headers(&bitcoin_headers)?,
        tsa_trusted_certs: read_tsa_certs(&tsa_certs)?,
    };
    // `--file` takes the path the manifest writes, or a path on disk that
    // is one of the package's files.
    let only: Option<Vec<String>> = if wanted.is_empty() {
        None
    } else {
        Some(
            wanted
                .iter()
                .map(|given| {
                    let on_disk = Path::new(given).canonicalize().ok();
                    package
                        .manifest
                        .objects
                        .iter()
                        .find(|entry| {
                            entry.path == *given
                                || on_disk.as_ref().is_some_and(|disk| {
                                    package.object_path(entry).canonicalize().ok().as_ref()
                                        == Some(disk)
                                })
                        })
                        .map(|entry| entry.path.clone())
                        .with_context(|| format!("--file {given}: not a file of this package"))
                })
                .collect::<Result<_>>()?,
        )
    };
    let outcome = verify_package_with(&package, &options, only.as_deref(), &lotl_certs)?;
    let failed = outcome.files.iter().filter(|f| !f.verified).count();
    let unverified_network = outcome.report.as_ref().is_some_and(anchor_unverified);
    if let (true, Some(report)) = (unverified_network, &outcome.report) {
        eprintln!("{}", anchor_warning(&report.network.chain_id));
    }
    if json {
        let report = serde_json::json!({
            "format": REPORT_FORMAT,
            "verified": failed == 0,
            "generation": package.manifest.generation,
            "batch_root": package.manifest.batch_root,
            "network_anchor_verified": !unverified_network,
            "eu_trust": outcome.trust,
            "dss": package.manifest.dss,
            "files": outcome.files,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("failed to encode the report")?
        );
    } else {
        println!(
            "renewal package: generation {}, {} object(s), batch root {}",
            package.manifest.generation,
            package.manifest.objects.len(),
            package.manifest.batch_root
        );
        if let Some(trust) = &outcome.trust {
            print_trust(trust);
        }
        for file in &outcome.files {
            print_outcome(file);
        }
        println!(
            "checked: {} file(s), {} verified, {} failed",
            outcome.files.len(),
            outcome.files.len() - failed,
            failed
        );
        if failed == 0 {
            println!(
                "What this shows: these exact bytes existed when the block above was made, by \
                 signatures a quantum computer is not known to break. It does not show that a \
                 classical signature inside them was valid, only that it was already there."
            );
        }
        if package.manifest.dss.is_some() {
            println!("{}", dss::DSS_NOTE);
        }
    }
    if failed > 0 {
        let names: Vec<&str> = outcome
            .files
            .iter()
            .filter(|f| !f.verified)
            .map(|f| f.path.as_str())
            .take(5)
            .collect();
        bail!(
            "NOT VERIFIED: {failed} of {} file(s) failed: {}{}",
            outcome.files.len(),
            names.join(", "),
            if failed > names.len() { ", ..." } else { "" }
        );
    }
    Ok(())
}
