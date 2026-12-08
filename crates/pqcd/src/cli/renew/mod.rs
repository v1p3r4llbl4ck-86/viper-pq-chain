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
//! - `pqcd renew scan <previous-pkg> --out <pkg>` renews a package: its
//!   documents, its manifest and its evidence files become objects of the
//!   new one.

mod detect;
mod manifest;
#[cfg(test)]
mod tests;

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
use manifest::{
    AnchorState, Manifest, ObjectEntry, PreviousRenewal, Protection, SignatureEntry,
    ANCHOR_STATE_FILE, CHECK_FAILED, CHECK_NOT_CHECKED, CHECK_VERIFIED, EVIDENCE_DIR,
    LOCATION_PACKAGE, LOCATION_ROOT, MANIFEST_FILE, MANIFEST_FORMAT, OBJECTS_DIR, PREVIOUS_DIR,
    ROLE_DETACHED_SIGNATURE, ROLE_DOCUMENT, ROLE_OTS_PROOF, ROLE_RENEWAL_BATCH,
    ROLE_RENEWAL_EVIDENCE, ROLE_RENEWAL_MANIFEST, ROLE_TIMESTAMP,
};

pub const RENEW_USAGE: &str = "Usage:
  pqcd renew scan <dir|file>... --out <package> [--copy] [--root <dir>]
  pqcd renew anchor <package> --node <url> [--wallet <keystore>] [--root <dir>] \
[--wait-secs <n>] [--fee <venom>] [--resubmit] [--refresh]
  pqcd renew verify <package> [--root <dir>] [--file <path>]... [--genesis <genesis.json>] \
[--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--json]

scan     reads the files (a directory is walked), describes the signatures and
         time-stamps found in them, and writes a renewal package: a manifest, a
         batch over the bytes of every file and one proof per file. No network.
         Given one earlier package, it renews that package: its documents, its
         manifest and its evidence files become objects of the new one.
         --copy   also copy the documents into <package>/objects/
         --root   where the documents of the earlier package are now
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
         --root   where the documents are, when not where they were scanned";

const CREATED_BY: &str = concat!("pqcd ", env!("CARGO_PKG_VERSION"));
const REPORT_FORMAT: &str = "viper-renewal-report-v1";

pub async fn cmd_renew(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("scan") => cmd_scan(args),
        Some("anchor") => cmd_anchor(args).await,
        Some("verify") => cmd_verify(args),
        _ => bail!("{RENEW_USAGE}"),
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
fn build_package(plan: ScanPlan, out: &Path, copy: bool) -> Result<Manifest> {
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
        let detection = match &source.fixed_role {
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
    println!("batch root ({TREE_HASH}): {}", manifest.batch_root);
    println!("written: {}", out.join(MANIFEST_FILE).display());
    println!(
        "note: a check \"verified\" says the signature matches the certificate inside the file. \
         It says nothing about that certificate (issuer, validity, revocation)."
    );
    println!(
        "next: pqcd renew anchor {} --wallet <keystore> --node <url>",
        out.display()
    );
}

fn cmd_scan(args: &[String]) -> Result<()> {
    let mut out: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut copy = false;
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
            flag if flag.starts_with("--") => bail!("unknown flag: {flag}\n{RENEW_USAGE}"),
            input => {
                inputs.push(PathBuf::from(input));
                i += 1;
            }
        }
    }
    let out = out.context(RENEW_USAGE)?;
    if inputs.is_empty() {
        bail!("give at least one file or directory\n{RENEW_USAGE}");
    }
    let packages: Vec<&PathBuf> = inputs.iter().filter(|p| is_package(p)).collect();
    let plan = match packages.as_slice() {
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
    let manifest = build_package(plan, &out, copy)?;
    print_scan_summary(&manifest, &out);
    Ok(())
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

struct AnchorArgs {
    package: PathBuf,
    node_url: String,
    wallet: Option<String>,
    root: Option<PathBuf>,
    wait_secs: u64,
    fee: Option<u64>,
    resubmit: bool,
    refresh: bool,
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

async fn cmd_anchor(args: &[String]) -> Result<()> {
    let args = parse_anchor_args(args)?;
    let package = Package::open(&args.package, args.root.clone())?;
    let (chain_id, id_hex) = ensure_anchored(&args, &package).await?;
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
        package.dir.display()
    );
    Ok(())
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
}

struct PackageOutcome {
    files: Vec<FileOutcome>,
    /// The first verified report, for what is common to the package.
    report: Option<Report>,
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
    let manifest = &package.manifest;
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
        let detection = if entry.location == LOCATION_PACKAGE {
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
        outcome.role = detection.role.to_string();
        outcome.statement = Some(statement(
            detection.role,
            &detection.protections,
            &anchored,
            &outcome.earlier_renewals,
        ));
        outcome.protections = detection.protections;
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
    for note in &outcome.notes {
        println!("    note: {note}");
    }
    if let Some(statement) = &outcome.statement {
        println!("    => {statement}");
    }
}

fn cmd_verify(args: &[String]) -> Result<()> {
    let dir = PathBuf::from(args.get(3).context(RENEW_USAGE)?);
    let mut root = None;
    let mut wanted: Vec<String> = Vec::new();
    let mut genesis = None;
    let mut bitcoin_headers: Vec<String> = Vec::new();
    let mut tsa_certs: Vec<PathBuf> = Vec::new();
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
    let outcome = verify_package(&package, &options, only.as_deref())?;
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
