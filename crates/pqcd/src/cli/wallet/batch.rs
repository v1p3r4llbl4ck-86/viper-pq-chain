// SPDX-License-Identifier: BUSL-1.1
//! Document batches (`pqc_types::batch`): many documents under one
//! long-lived attestation.
//!
//! - `pqcd batch build --out <dir> <file>...` fingerprints the files, builds
//!   the tree and writes `<dir>/batch.json` plus one inclusion proof per
//!   document under `<dir>/proofs/`. Nothing touches the network.
//! - `pqcd wallet attest-lt <keystore> --node <url> --batch <dir>/batch.json`
//!   anchors the root, then writes the attestation id into the proofs.
//! - `pqcd batch stamp <dir> --attestation <id> --chain <chain-id>` does that
//!   last step by hand, when the anchoring was not seen landing.
//! - `pqcd batch verify --proof <file> (--file <doc> | --fingerprint <hex>)
//!   [--node <url>]` checks a document against its proof and, with a node,
//!   against the attestation on chain.
//! - `pqcd evidence fetch --node <url> --batch-proof <proof> --out <file>`
//!   then `pqcd evidence verify <file> --file <doc>` is the same check with
//!   no node to trust: the evidence file carries the proof and the chain's
//!   own signatures, and is verified offline against the network genesis.
//!
//! The owner of a document needs the document and its proof file, nothing
//! else of the batch: a proof names no other document.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use pqc_types::attestation::FingerprintAlg;
use pqc_types::batch::{
    batch_leaf, batch_root_from_proof, batch_schema_id, BatchNode, BatchProofStep, BatchTree,
    SiblingSide,
};
use serde::{Deserialize, Serialize};

use super::long_term::{fingerprint_file, flag_value, parse_fingerprint_alg, Node};

const BATCH_USAGE: &str = "Usage:
  pqcd batch build --out <dir> [--hash sha3-384|sha-384|sha3-512|sha-512] <file>...
  pqcd batch stamp <dir> --attestation <id> --chain <chain-id>
  pqcd batch verify --proof <proof.json> (--file <document> | --fingerprint <hex>) \
[--node <url>] [--attestation <id>] [--issuer <address>]

`batch verify --node` believes what that node answers. For a check that needs no
node and trusts only the network genesis, put the proof in an evidence file:
  pqcd evidence fetch --node <url> --batch-proof <proof.json> --out <evidence.json>
  pqcd evidence verify <evidence.json> --file <document>";

/// Where to go for a check that does not rest on a node's word.
const OFFLINE_HINT: &str = "offline check, trusting only the network genesis: \
    `pqcd evidence fetch --node <url> --batch-proof <proof.json> --out <evidence.json>` once, \
    then `pqcd evidence verify <evidence.json> --file <document>` anywhere.";

const BATCH_FORMAT: &str = "viper-batch-v1";
const PROOF_FORMAT: &str = "viper-batch-proof-v1";
/// Hash of the tree. The only one this version knows.
pub(crate) const TREE_HASH: &str = "sha3-384";
pub(crate) const BATCH_FILE: &str = "batch.json";
pub(crate) const PROOFS_DIR: &str = "proofs";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DocumentEntry {
    pub(crate) index: usize,
    pub(crate) name: String,
    pub(crate) fingerprint_alg: String,
    pub(crate) fingerprint: String,
}

/// Where a batch was anchored. Absent until the attestation is on chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Anchor {
    pub(crate) chain_id: String,
    pub(crate) attestation_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct BatchFile {
    pub(crate) format: String,
    pub(crate) tree_hash: String,
    pub(crate) root: String,
    pub(crate) schema_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) anchor: Option<Anchor>,
    pub(crate) documents: Vec<DocumentEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProofStepJson {
    /// Side the sibling sits on: `left` or `right`.
    side: String,
    hash: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProofFile {
    format: String,
    tree_hash: String,
    root: String,
    schema_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<Anchor>,
    /// Number of documents in the batch. Informative: the check does not use it.
    count: usize,
    document: DocumentEntry,
    path: Vec<ProofStepJson>,
}

pub(crate) fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut text = serde_json::to_string_pretty(value).context("failed to encode JSON")?;
    text.push('\n');
    std::fs::write(path, text).with_context(|| format!("failed to write {}", path.display()))
}

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not valid", path.display()))
}

fn decode_node(hexval: &str, what: &str) -> Result<BatchNode> {
    let bytes = hex::decode(hexval).with_context(|| format!("{what} must be hex"))?;
    BatchNode::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("{what} must be 48 bytes (96 hex characters)"))
}

fn document_leaf(doc: &DocumentEntry) -> Result<BatchNode> {
    let alg = parse_fingerprint_alg(&doc.fingerprint_alg)?;
    let fingerprint = hex::decode(&doc.fingerprint)
        .with_context(|| format!("fingerprint of {:?} must be hex", doc.name))?;
    Ok(batch_leaf(alg, &fingerprint)?)
}

/// A file name that is safe inside `proofs/`: the document's own name with
/// anything but letters, digits, `.`, `-` and `_` replaced.
pub(crate) fn proof_file_name(index: usize, width: usize, name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect();
    format!("{index:0width$}-{safe}.proof.json")
}

fn proof_path_json(steps: &[BatchProofStep]) -> Vec<ProofStepJson> {
    steps
        .iter()
        .map(|step| ProofStepJson {
            side: step.side.name().to_string(),
            hash: hex::encode(step.sibling),
        })
        .collect()
}

/// Build a batch over `files` and write it under `out`. Returns the root.
pub(crate) fn build_batch(out: &Path, files: &[PathBuf], alg: FingerprintAlg) -> Result<BatchNode> {
    if files.is_empty() {
        bail!("give at least one file\n{BATCH_USAGE}");
    }
    // Never write into a directory that already holds something: a batch
    // directory is evidence, and a second build must not overwrite the first.
    if out.exists() {
        let occupied = std::fs::read_dir(out)
            .with_context(|| format!("{} exists and is not a directory", out.display()))?
            .next()
            .is_some();
        if occupied {
            bail!("{} is not empty: choose a new directory", out.display());
        }
    }

    let mut documents = Vec::with_capacity(files.len());
    let mut leaves = Vec::with_capacity(files.len());
    for (index, file) in files.iter().enumerate() {
        let fingerprint = fingerprint_file(file, alg)?;
        leaves.push(batch_leaf(alg, &fingerprint)?);
        documents.push(DocumentEntry {
            index,
            name: file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| file.display().to_string()),
            fingerprint_alg: alg.name().to_string(),
            fingerprint: hex::encode(&fingerprint),
        });
    }
    let tree = BatchTree::build(leaves).map_err(|e| match e {
        pqc_types::batch::BatchError::DuplicateDocument(a, b) => anyhow::anyhow!(
            "{} and {} have the same content: a batch lists a document once",
            files
                .get(a)
                .map_or_else(String::new, |p| p.display().to_string()),
            files
                .get(b)
                .map_or_else(String::new, |p| p.display().to_string()),
        ),
        other => anyhow::anyhow!(other),
    })?;
    let root = hex::encode(tree.root());
    let schema_id = hex::encode(batch_schema_id());

    let proofs_dir = out.join(PROOFS_DIR);
    std::fs::create_dir_all(&proofs_dir)
        .with_context(|| format!("failed to create {}", proofs_dir.display()))?;
    let width = files.len().saturating_sub(1).to_string().len();
    for doc in &documents {
        let steps = tree
            .proof(doc.index)
            .context("document index out of range")?;
        let proof = ProofFile {
            format: PROOF_FORMAT.to_string(),
            tree_hash: TREE_HASH.to_string(),
            root: root.clone(),
            schema_id: schema_id.clone(),
            anchor: None,
            count: documents.len(),
            document: doc.clone(),
            path: proof_path_json(&steps),
        };
        write_json(
            &proofs_dir.join(proof_file_name(doc.index, width, &doc.name)),
            &proof,
        )?;
    }
    write_json(
        &out.join(BATCH_FILE),
        &BatchFile {
            format: BATCH_FORMAT.to_string(),
            tree_hash: TREE_HASH.to_string(),
            root,
            schema_id,
            anchor: None,
            documents,
        },
    )?;
    Ok(tree.root())
}

/// A batch file read back and checked: its documents rebuild its root.
#[derive(Clone)]
pub(crate) struct LoadedBatch {
    pub(crate) root: BatchNode,
    pub(crate) documents: usize,
    pub(crate) already_anchored: Option<String>,
}

/// Read `batch.json` and recompute the root from the documents it lists. A
/// wallet must not sign a root it has not recomputed.
pub(crate) fn load_batch(path: &Path) -> Result<LoadedBatch> {
    let batch: BatchFile = read_json(path)?;
    if batch.format != BATCH_FORMAT || batch.tree_hash != TREE_HASH {
        bail!(
            "{} is a {:?} / {:?} file, this version reads {BATCH_FORMAT} / {TREE_HASH}",
            path.display(),
            batch.format,
            batch.tree_hash
        );
    }
    let leaves = batch
        .documents
        .iter()
        .map(document_leaf)
        .collect::<Result<Vec<_>>>()?;
    let tree = BatchTree::build(leaves)?;
    if hex::encode(tree.root()) != batch.root.to_ascii_lowercase() {
        bail!(
            "{}: the documents listed do not give the root written in the file",
            path.display()
        );
    }
    if batch.schema_id.to_ascii_lowercase() != hex::encode(batch_schema_id()) {
        bail!("{}: unknown schema_id", path.display());
    }
    Ok(LoadedBatch {
        root: tree.root(),
        documents: batch.documents.len(),
        already_anchored: batch.anchor.map(|a| a.attestation_id),
    })
}

/// Write where the batch was anchored into `batch.json` and every proof under
/// `dir`. Returns the number of proofs written.
pub(crate) fn stamp_batch(dir: &Path, chain_id: &str, attestation_id: &[u8; 32]) -> Result<usize> {
    let batch_path = dir.join(BATCH_FILE);
    let loaded = load_batch(&batch_path)?;
    let anchor = Anchor {
        chain_id: chain_id.to_string(),
        attestation_id: hex::encode(attestation_id),
    };
    let mut batch: BatchFile = read_json(&batch_path)?;
    if let Some(existing) = &batch.anchor {
        if *existing != anchor {
            bail!(
                "{} already names attestation {} on {}: not overwriting it",
                batch_path.display(),
                existing.attestation_id,
                existing.chain_id
            );
        }
    }
    let root = hex::encode(loaded.root);
    let proofs_dir = dir.join(PROOFS_DIR);
    let mut written = 0usize;
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&proofs_dir)
        .with_context(|| format!("failed to read {}", proofs_dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.to_string_lossy().ends_with(".proof.json"))
        .collect();
    entries.sort();
    for path in entries {
        let mut proof: ProofFile = read_json(&path)?;
        if proof.root.to_ascii_lowercase() != root {
            bail!("{} belongs to another batch", path.display());
        }
        proof.anchor = Some(anchor.clone());
        write_json(&path, &proof)?;
        written += 1;
    }
    batch.anchor = Some(anchor);
    write_json(&batch_path, &batch)?;
    Ok(written)
}

/// What a proof establishes once the document checks out against it.
#[derive(Debug)]
struct CheckedProof {
    root: BatchNode,
    anchor: Option<Anchor>,
    document_name: String,
}

/// Check that a document with this fingerprint is in the batch the proof
/// names. Purely local: says nothing about the chain.
fn check_proof(proof: &ProofFile, alg: FingerprintAlg, fingerprint: &[u8]) -> Result<CheckedProof> {
    if proof.format != PROOF_FORMAT || proof.tree_hash != TREE_HASH {
        bail!(
            "the proof is a {:?} / {:?} file, this version reads {PROOF_FORMAT} / {TREE_HASH}",
            proof.format,
            proof.tree_hash
        );
    }
    if proof.schema_id.to_ascii_lowercase() != hex::encode(batch_schema_id()) {
        bail!("the proof names an unknown schema_id");
    }
    let steps = proof
        .path
        .iter()
        .map(|step| {
            Ok(BatchProofStep {
                side: SiblingSide::from_name(&step.side).with_context(|| {
                    format!("proof step side {:?} is not left/right", step.side)
                })?,
                sibling: decode_node(&step.hash, "proof step hash")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let root = decode_node(&proof.root, "proof root")?;
    let leaf = batch_leaf(alg, fingerprint)?;
    if batch_root_from_proof(leaf, &steps)? != root {
        bail!("NOT IN THE BATCH: this document does not lead to the root the proof names");
    }
    Ok(CheckedProof {
        root,
        anchor: proof.anchor.clone(),
        document_name: proof.document.name.clone(),
    })
}

/// Check the attestation a node returns against the batch root.
fn check_attestation(
    body: &serde_json::Value,
    root: &BatchNode,
    issuer: Option<&str>,
) -> Result<()> {
    let lt = &body["long_term"];
    if lt.is_null() {
        bail!("the attestation is not a long-lived one: it cannot anchor a batch");
    }
    if lt["fingerprint_alg"].as_str() != Some(TREE_HASH) {
        bail!("the attestation's fingerprint is not {TREE_HASH}");
    }
    if lt["fingerprint"].as_str().map(str::to_ascii_lowercase) != Some(hex::encode(root)) {
        bail!("NOT ANCHORED HERE: the attestation anchors a different fingerprint");
    }
    if body["schema_id"].as_str().map(str::to_ascii_lowercase)
        != Some(hex::encode(batch_schema_id()))
    {
        bail!("the attestation does not declare the batch schema: its fingerprint is not a batch root");
    }
    if let Some(height) = body["revoked_at_height"].as_u64() {
        bail!("REVOKED: the attester revoked this attestation at height {height}");
    }
    if let Some(wanted) = issuer {
        let got = body["issuer"].as_str().unwrap_or_default();
        if !got.eq_ignore_ascii_case(wanted.trim_start_matches("0x")) {
            bail!("the attestation was issued by {got}, not by {wanted}");
        }
    }
    Ok(())
}

async fn cmd_batch_verify(args: &[String]) -> Result<()> {
    let mut proof_path: Option<String> = None;
    let mut file: Option<String> = None;
    let mut fingerprint_hex: Option<String> = None;
    let mut node_url: Option<String> = None;
    let mut attestation: Option<String> = None;
    let mut issuer: Option<String> = None;
    let mut i = 3;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = flag_value(args, i, flag)?.to_string();
        match flag {
            "--proof" => proof_path = Some(value),
            "--file" => file = Some(value),
            "--fingerprint" => fingerprint_hex = Some(value),
            "--node" => node_url = Some(value),
            "--attestation" => attestation = Some(value),
            "--issuer" => issuer = Some(value),
            _ => bail!("unknown flag: {flag}\n{BATCH_USAGE}"),
        }
        i += 2;
    }
    let proof_path = proof_path.context(BATCH_USAGE)?;
    let proof: ProofFile = read_json(Path::new(&proof_path))?;
    // The proof says which algorithm fingerprinted the document; the
    // fingerprint itself is always recomputed or supplied, never read from it.
    let alg = parse_fingerprint_alg(&proof.document.fingerprint_alg)?;
    let fingerprint = match (&file, &fingerprint_hex) {
        (Some(path), None) => fingerprint_file(Path::new(path), alg)?,
        (None, Some(hexval)) => {
            hex::decode(hexval.trim_start_matches("0x")).context("--fingerprint must be hex")?
        }
        _ => bail!("give exactly one of --file and --fingerprint\n{BATCH_USAGE}"),
    };
    let checked = check_proof(&proof, alg, &fingerprint)?;
    println!("document: {}", checked.document_name);
    println!(
        "fingerprint ({}): {}",
        alg.name(),
        hex::encode(&fingerprint)
    );
    println!("batch root: {}", hex::encode(checked.root));
    println!("in the batch: yes");

    let Some(node_url) = node_url else {
        println!(
            "chain: NOT CHECKED (no --node). The proof alone shows the document is in a batch \
             with this root, not that anyone anchored it."
        );
        println!("{OFFLINE_HINT}");
        return Ok(());
    };
    let attestation_id = match (&attestation, &checked.anchor) {
        (Some(given), Some(anchor)) if !given.eq_ignore_ascii_case(&anchor.attestation_id) => {
            bail!(
                "--attestation {given} differs from the one the proof names ({})",
                anchor.attestation_id
            )
        }
        (Some(given), _) => given.trim_start_matches("0x").to_ascii_lowercase(),
        (None, Some(anchor)) => anchor.attestation_id.to_ascii_lowercase(),
        (None, None) => bail!(
            "the proof names no attestation (the batch was not stamped): give --attestation <id>"
        ),
    };
    let node = Node::new(&node_url);
    let (chain_id, height, _) = node.status().await?;
    let chain_id = String::from_utf8_lossy(&chain_id).into_owned();
    if let Some(anchor) = &checked.anchor {
        if anchor.chain_id != chain_id {
            bail!(
                "the proof was anchored on {}, the node is on {chain_id}",
                anchor.chain_id
            );
        }
    }
    let body = node
        .get_json(&format!("/v1/attestations/{attestation_id}"))
        .await?
        .with_context(|| format!("NOT FOUND: {chain_id} has no attestation {attestation_id}"))?;
    check_attestation(&body, &checked.root, issuer.as_deref())?;
    println!("chain: {chain_id} (height {height})");
    println!("attestation_id: {attestation_id}");
    println!(
        "anchored at height: {}",
        body["issued_at_height"].as_u64().unwrap_or_default()
    );
    println!("issuer: {}", body["issuer"].as_str().unwrap_or_default());
    println!("anchored and not revoked: yes");
    println!(
        "note: this is what the node at {node_url} answered; nothing here checks the node \
         itself."
    );
    println!("{OFFLINE_HINT}");
    if issuer.is_none() {
        println!(
            "note: anyone can anchor a batch. Check that the issuer above is the party you \
             expect, or pass --issuer <address>."
        );
    }
    Ok(())
}

fn cmd_batch_build(args: &[String]) -> Result<()> {
    let mut out: Option<String> = None;
    let mut hash_name = "sha3-384".to_string();
    let mut files: Vec<PathBuf> = Vec::new();
    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                out = Some(flag_value(args, i, "--out")?.to_string());
                i += 2;
            }
            "--hash" => {
                hash_name = flag_value(args, i, "--hash")?.to_string();
                i += 2;
            }
            flag if flag.starts_with("--") => bail!("unknown flag: {flag}\n{BATCH_USAGE}"),
            file => {
                files.push(PathBuf::from(file));
                i += 1;
            }
        }
    }
    let out = PathBuf::from(out.context(BATCH_USAGE)?);
    let alg = parse_fingerprint_alg(&hash_name)?;
    let root = build_batch(&out, &files, alg)?;
    println!("documents: {}", files.len());
    println!("batch root ({TREE_HASH}): {}", hex::encode(root));
    println!("schema_id: {}", hex::encode(batch_schema_id()));
    println!("written: {}", out.join(BATCH_FILE).display());
    println!("proofs: {}", out.join(PROOFS_DIR).display());
    println!(
        "next: pqcd wallet attest-lt <keystore> --node <url> --batch {}",
        out.join(BATCH_FILE).display()
    );
    Ok(())
}

fn cmd_batch_stamp(args: &[String]) -> Result<()> {
    let dir = args.get(3).context(BATCH_USAGE)?;
    let mut attestation: Option<[u8; 32]> = None;
    let mut chain: Option<String> = None;
    let mut i = 4;
    while i < args.len() {
        let flag = args[i].as_str();
        let value = flag_value(args, i, flag)?;
        match flag {
            "--attestation" => attestation = Some(super::long_term::parse_hex32(value, flag)?),
            "--chain" => chain = Some(value.to_string()),
            _ => bail!("unknown flag: {flag}\n{BATCH_USAGE}"),
        }
        i += 2;
    }
    let written = stamp_batch(
        Path::new(dir),
        &chain.context("--chain <chain-id> is required")?,
        &attestation.context("--attestation <id> is required")?,
    )?;
    println!("stamped: {written} proofs");
    Ok(())
}

/// `pqcd batch <build|stamp|verify>`.
pub async fn cmd_batch(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("build") => cmd_batch_build(args),
        Some("stamp") => cmd_batch_stamp(args),
        Some("verify") => cmd_batch_verify(args).await,
        _ => bail!("{BATCH_USAGE}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pqcd-batch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write_docs(dir: &Path, n: usize) -> Vec<PathBuf> {
        (0..n)
            .map(|i| {
                let path = dir.join(format!("doc {i}.txt"));
                std::fs::write(&path, format!("document number {i}")).expect("write");
                path
            })
            .collect()
    }

    fn proofs(out: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(out.join(PROOFS_DIR))
            .expect("proofs dir")
            .map(|e| e.expect("entry").path())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn every_document_verifies_against_its_own_proof_and_no_other() {
        let dir = temp_dir("roundtrip");
        let docs = write_docs(&dir, 5);
        let out = dir.join("batch");
        let root = build_batch(&out, &docs, FingerprintAlg::Sha3_384).expect("build");
        assert_eq!(load_batch(&out.join(BATCH_FILE)).expect("load").root, root);

        let proof_files = proofs(&out);
        assert_eq!(proof_files.len(), 5);
        for (i, doc) in docs.iter().enumerate() {
            let fp = fingerprint_file(doc, FingerprintAlg::Sha3_384).expect("fp");
            for (j, proof_path) in proof_files.iter().enumerate() {
                let proof: ProofFile = read_json(proof_path).expect("proof");
                let result = check_proof(&proof, FingerprintAlg::Sha3_384, &fp);
                assert_eq!(result.is_ok(), i == j, "doc {i} against proof {j}");
                if let Ok(checked) = result {
                    assert_eq!(checked.root, root);
                    assert!(checked.anchor.is_none());
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_document_is_not_in_the_batch() {
        let dir = temp_dir("changed");
        let docs = write_docs(&dir, 3);
        let out = dir.join("batch");
        build_batch(&out, &docs, FingerprintAlg::Sha3_384).expect("build");
        std::fs::write(&docs[1], "document number 1.").expect("rewrite");
        let fp = fingerprint_file(&docs[1], FingerprintAlg::Sha3_384).expect("fp");
        let proof: ProofFile = read_json(&proofs(&out)[1]).expect("proof");
        let err = check_proof(&proof, FingerprintAlg::Sha3_384, &fp).unwrap_err();
        assert!(err.to_string().contains("NOT IN THE BATCH"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_refuses_a_directory_in_use_and_duplicate_content() {
        let dir = temp_dir("refuse");
        let docs = write_docs(&dir, 2);
        let out = dir.join("batch");
        build_batch(&out, &docs, FingerprintAlg::Sha3_384).expect("build");
        let err = build_batch(&out, &docs, FingerprintAlg::Sha3_384).unwrap_err();
        assert!(err.to_string().contains("not empty"), "{err}");

        let copy = dir.join("copy.txt");
        std::fs::copy(&docs[0], &copy).expect("copy");
        let err = build_batch(
            &dir.join("batch2"),
            &[docs[0].clone(), copy],
            FingerprintAlg::Sha3_384,
        )
        .unwrap_err();
        assert!(err.to_string().contains("same content"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_batch_file_edited_by_hand_is_refused() {
        let dir = temp_dir("edited");
        let docs = write_docs(&dir, 4);
        let out = dir.join("batch");
        build_batch(&out, &docs, FingerprintAlg::Sha3_384).expect("build");
        let path = out.join(BATCH_FILE);
        let mut batch: BatchFile = read_json(&path).expect("batch");
        batch.documents[2].fingerprint = hex::encode([1u8; 48]);
        write_json(&path, &batch).expect("write");
        let err = load_batch(&path).err().expect("must refuse");
        assert!(err.to_string().contains("do not give the root"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stamping_names_the_attestation_in_every_proof_once() {
        let dir = temp_dir("stamp");
        let docs = write_docs(&dir, 3);
        let out = dir.join("batch");
        build_batch(&out, &docs, FingerprintAlg::Sha3_384).expect("build");
        assert_eq!(
            stamp_batch(&out, "viper-test", &[7u8; 32]).expect("stamp"),
            3
        );
        for proof_path in proofs(&out) {
            let proof: ProofFile = read_json(&proof_path).expect("proof");
            let anchor = proof.anchor.expect("anchor");
            assert_eq!(anchor.chain_id, "viper-test");
            assert_eq!(anchor.attestation_id, hex::encode([7u8; 32]));
        }
        // Same anchor again is a no-op; a different one is refused.
        assert_eq!(
            stamp_batch(&out, "viper-test", &[7u8; 32]).expect("again"),
            3
        );
        let err = stamp_batch(&out, "viper-test", &[8u8; 32]).unwrap_err();
        assert!(err.to_string().contains("not overwriting"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn attestation_json(root: &BatchNode) -> serde_json::Value {
        serde_json::json!({
            "issuer": "aa".repeat(32),
            "schema_id": hex::encode(batch_schema_id()),
            "issued_at_height": 42,
            "revoked_at_height": null,
            "long_term": { "fingerprint_alg": "sha3-384", "fingerprint": hex::encode(root) },
        })
    }

    #[test]
    fn the_chain_check_wants_this_root_this_schema_and_no_revocation() {
        let root = [3u8; 48];
        let good = attestation_json(&root);
        check_attestation(&good, &root, None).expect("good");
        check_attestation(&good, &root, Some(&"AA".repeat(32))).expect("issuer matches");

        type Mutation = Box<dyn Fn(&mut serde_json::Value)>;
        let cases: [(&str, Mutation); 5] = [
            (
                "different fingerprint",
                Box::new(|v| v["long_term"]["fingerprint"] = hex::encode([4u8; 48]).into()),
            ),
            (
                "batch schema",
                Box::new(|v| v["schema_id"] = "00".repeat(32).into()),
            ),
            ("REVOKED", Box::new(|v| v["revoked_at_height"] = 50.into())),
            (
                "not a long-lived",
                Box::new(|v| v["long_term"] = serde_json::Value::Null),
            ),
            (
                "is not sha3-384",
                Box::new(|v| v["long_term"]["fingerprint_alg"] = "sha-384".into()),
            ),
        ];
        for (expected, mutate) in cases {
            let mut bad = good.clone();
            mutate(&mut bad);
            let err = check_attestation(&bad, &root, None).unwrap_err();
            assert!(err.to_string().contains(expected), "{expected}: {err}");
        }
        let err = check_attestation(&good, &root, Some(&"bb".repeat(32))).unwrap_err();
        assert!(err.to_string().contains("was issued by"), "{err}");
    }
}
