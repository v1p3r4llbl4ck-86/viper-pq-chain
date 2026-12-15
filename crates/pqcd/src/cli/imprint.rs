// SPDX-License-Identifier: BUSL-1.1
//! `pqcd imprint`: the imprint of a file or a folder, and proofs of a part
//! of it (`specs/imprint.md`). Nothing here talks to a node.
//!
//! - `pqcd imprint make <path>` prints the imprint.
//! - `pqcd imprint prove <path> [--part <a/b>] [--chunk <n>] --out <proof.json>`
//!   writes the proof that the object holds a part: an entry, however deep,
//!   or one chunk of a file.
//! - `pqcd imprint verify <proof.json> [--file <part or chunk>]` follows a
//!   proof to its root. Whether a chain anchors that root is the business of
//!   `pqcd evidence`.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use pqc_types::imprint::{follow_proof, Proved, CHUNK_SIZE};
use viper_evidence::object::{
    imprint_of_path, parse_object_proof, prove_part, read_chunk, with_anchor,
};
use viper_evidence::ObjectProofFile;

pub const IMPRINT_USAGE: &str = "Usage:
  pqcd imprint make <path> [--json]
  pqcd imprint prove <path> [--part <a/b/c>] [--chunk <n> [--chunk-out <file>]] \
[--attestation <id> --chain <chain_id>] --out <proof.json>
  pqcd imprint verify <proof.json> [--file <part or chunk>]

make     prints the imprint of a file (a blob) or of a folder (a tree): 48 bytes
         that change when any byte or any name inside changes. Anchor it with
         `pqcd wallet attest <keystore> --node <url> --object <path>`.
prove    writes the proof that the object at <path> holds a part.
         --part    the entry the proof is about, names joined with '/'.
                   Left out: the object itself.
         --chunk   end the proof at chunk <n> of that file (chunks are 1 048 576
                   bytes, counted from 0); --chunk-out writes the chunk itself.
         --attestation, --chain  name the attestation that anchors the object.
verify   follows a proof to the imprint of its root, with no chain: --file is
         the part (a file or a folder), or the chunk when the proof ends at one.
         To tie the part to a chain put the proof in an evidence file:
         `pqcd evidence fetch --node <url> --object-proof <proof.json> --out <file>`.";

fn flag_value<'a>(args: &'a [String], i: usize, flag: &str) -> Result<&'a str> {
    args.get(i + 1)
        .map(String::as_str)
        .with_context(|| format!("{flag} needs a value\n{IMPRINT_USAGE}"))
}

pub(crate) fn read_object_proof(path: &Path) -> Result<ObjectProofFile> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("{} is not an object proof file", path.display()))
}

fn cmd_make(args: &[String]) -> Result<()> {
    let path = PathBuf::from(args.get(3).context(IMPRINT_USAGE)?);
    let json = match args.get(4).map(String::as_str) {
        None => false,
        Some("--json") => true,
        Some(other) => bail!("unknown flag: {other}\n{IMPRINT_USAGE}"),
    };
    let (kind, imprint) = imprint_of_path(&path).map_err(|e| anyhow!(e))?;
    if json {
        println!(
            "{}",
            serde_json::json!({
                "kind": kind.name(),
                "imprint": hex::encode(imprint),
                "schema_id": hex::encode(kind.schema_id()),
            })
        );
    } else {
        println!("kind: {}", kind.name());
        println!("imprint: {}", hex::encode(imprint));
        println!("schema_id: {}", hex::encode(kind.schema_id()));
        println!(
            "Anchor it:\n  pqcd wallet attest <keystore> --node <url> --object {}",
            path.display()
        );
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ProveArgs {
    path: PathBuf,
    part: String,
    chunk: Option<u64>,
    chunk_out: Option<PathBuf>,
    attestation: Option<String>,
    chain: Option<String>,
    out: PathBuf,
}

fn parse_prove_args(args: &[String]) -> Result<ProveArgs> {
    let mut parsed = ProveArgs {
        path: PathBuf::from(args.get(3).context(IMPRINT_USAGE)?),
        ..ProveArgs::default()
    };
    let mut out = None;
    let mut i = 4;
    while i < args.len() {
        let flag = args.get(i).map(String::as_str).unwrap_or_default();
        let value = flag_value(args, i, flag)?;
        match flag {
            "--part" => parsed.part = value.to_string(),
            "--chunk" => {
                parsed.chunk = Some(value.parse().context("--chunk must be a number")?);
            }
            "--chunk-out" => parsed.chunk_out = Some(PathBuf::from(value)),
            "--attestation" => {
                let bytes = hex::decode(value.trim_start_matches("0x"))
                    .context("--attestation must be hex")?;
                if bytes.len() != 32 {
                    bail!("--attestation is 32 bytes of hex, got {}", bytes.len());
                }
                parsed.attestation = Some(hex::encode(bytes));
            }
            "--chain" => parsed.chain = Some(value.to_string()),
            "--out" => out = Some(PathBuf::from(value)),
            _ => bail!("unknown flag: {flag}\n{IMPRINT_USAGE}"),
        }
        i += 2;
    }
    parsed.out = out.with_context(|| format!("--out is required\n{IMPRINT_USAGE}"))?;
    if parsed.attestation.is_some() != parsed.chain.is_some() {
        bail!("--attestation and --chain go together\n{IMPRINT_USAGE}");
    }
    if parsed.chunk_out.is_some() && parsed.chunk.is_none() {
        bail!("--chunk-out needs --chunk\n{IMPRINT_USAGE}");
    }
    Ok(parsed)
}

fn cmd_prove(args: &[String]) -> Result<()> {
    let parsed = parse_prove_args(args)?;
    let mut proof = prove_part(&parsed.path, &parsed.part, parsed.chunk).map_err(|e| anyhow!(e))?;
    if let (Some(attestation), Some(chain)) = (&parsed.attestation, &parsed.chain) {
        proof = with_anchor(proof, chain, attestation);
    }
    let mut text = serde_json::to_string_pretty(&proof).context("failed to encode the proof")?;
    text.push('\n');
    std::fs::write(&parsed.out, text)
        .with_context(|| format!("failed to write {}", parsed.out.display()))?;
    println!("object: {} {}", proof.root.kind, proof.root.imprint);
    let part = parsed
        .part
        .split('/')
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    println!(
        "part: {}",
        if part.is_empty() {
            "(the object)".to_string()
        } else {
            part.join("/")
        }
    );
    if let Some(index) = parsed.chunk {
        println!("chunk: {index}");
        if let Some(chunk_out) = &parsed.chunk_out {
            let mut file = parsed.path.clone();
            file.extend(&part);
            let chunk = read_chunk(&file, index).map_err(|e| anyhow!(e))?;
            std::fs::write(chunk_out, &chunk)
                .with_context(|| format!("failed to write {}", chunk_out.display()))?;
            println!(
                "chunk written to {} ({} bytes)",
                chunk_out.display(),
                chunk.len()
            );
        }
    }
    println!("proof written to {}", parsed.out.display());
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<()> {
    let proof_path = PathBuf::from(args.get(3).context(IMPRINT_USAGE)?);
    let file = match (args.get(4).map(String::as_str), args.get(5)) {
        (None, _) => None,
        (Some("--file"), Some(path)) => Some(PathBuf::from(path)),
        _ => bail!("{IMPRINT_USAGE}"),
    };
    let proof = read_object_proof(&proof_path)?;
    let parsed = parse_object_proof(&proof).map_err(|e| anyhow!(e))?;
    let chunk = if parsed.ends_at_chunk() {
        let path = file
            .as_ref()
            .context("the proof ends at a chunk: give the chunk with --file")?;
        let meta = std::fs::metadata(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if !meta.is_file() || meta.len() > CHUNK_SIZE as u64 {
            bail!(
                "the proof ends at a chunk: --file must be that chunk, at most {CHUNK_SIZE} bytes"
            );
        }
        Some(std::fs::read(path).with_context(|| format!("failed to read {}", path.display()))?)
    } else {
        None
    };
    let proved = follow_proof(
        parsed.root_kind,
        &parsed.root,
        &parsed.steps,
        chunk.as_deref(),
    )
    .map_err(|e| anyhow!("the proof does not hold: {e}"))?;
    println!(
        "object: {} {}",
        parsed.root_kind.name(),
        hex::encode(parsed.root)
    );
    let part = parsed.part();
    let shown = if part.is_empty() {
        "(the object)"
    } else {
        &part
    };
    match proved {
        Proved::Chunk { index } => {
            println!("part: {shown}, chunk {index}");
            println!("in the object: yes");
        }
        Proved::Object { kind, imprint } => {
            println!("part: {shown}, {} {}", kind.name(), hex::encode(imprint));
            match &file {
                Some(path) => {
                    let (given_kind, given) = imprint_of_path(path).map_err(|e| anyhow!(e))?;
                    if (given_kind, given) != (kind, imprint) {
                        bail!(
                            "{} is a {} with imprint {}: not the part the proof is about",
                            path.display(),
                            given_kind.name(),
                            hex::encode(given)
                        );
                    }
                    println!("in the object: yes");
                }
                None => println!(
                    "in the object: an entry with that imprint is; no --file was given to compare"
                ),
            }
        }
    }
    match &proof.anchor {
        Some(anchor) => println!(
            "anchored by: attestation {} on {} (as the proof says; not checked here)",
            anchor.attestation_id, anchor.chain_id
        ),
        None => println!("anchored by: the proof names no attestation"),
    }
    println!(
        "Whether a chain anchors this object is not checked here:\n  pqcd evidence fetch --node <url> --object-proof {} --out <evidence.json>",
        proof_path.display()
    );
    Ok(())
}

pub fn cmd_imprint(args: &[String]) -> Result<()> {
    match args.get(2).map(String::as_str) {
        Some("make") => cmd_make(args),
        Some("prove") => cmd_prove(args),
        Some("verify") => cmd_verify(args),
        _ => bail!("{IMPRINT_USAGE}"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn args(rest: &[&str]) -> Vec<String> {
        ["pqcd", "imprint"]
            .iter()
            .chain(rest)
            .map(|s| (*s).to_string())
            .collect()
    }

    fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pqcd-imprint-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("obj/sub")).unwrap();
        std::fs::write(dir.join("obj/a.txt"), b"alpha").unwrap();
        let big: Vec<u8> = (0..(CHUNK_SIZE + 5)).map(|i| (i % 199) as u8).collect();
        std::fs::write(dir.join("obj/sub/big.bin"), big).unwrap();
        dir
    }

    #[test]
    fn prove_then_verify_a_file_a_folder_and_a_chunk() {
        let dir = folder("cycle");
        let obj = dir.join("obj");
        let s = |p: &Path| p.to_str().unwrap().to_string();
        let proof = dir.join("proof.json");

        cmd_imprint(&args(&["make", &s(&obj)])).unwrap();
        cmd_imprint(&args(&[
            "prove",
            &s(&obj),
            "--part",
            "sub/big.bin",
            "--out",
            &s(&proof),
        ]))
        .unwrap();
        cmd_imprint(&args(&[
            "verify",
            &s(&proof),
            "--file",
            &s(&obj.join("sub/big.bin")),
        ]))
        .unwrap();
        cmd_imprint(&args(&["verify", &s(&proof)])).unwrap();
        assert!(cmd_imprint(&args(&[
            "verify",
            &s(&proof),
            "--file",
            &s(&obj.join("a.txt"))
        ]))
        .is_err());

        cmd_imprint(&args(&[
            "prove",
            &s(&obj),
            "--part",
            "sub",
            "--out",
            &s(&proof),
        ]))
        .unwrap();
        cmd_imprint(&args(&[
            "verify",
            &s(&proof),
            "--file",
            &s(&obj.join("sub")),
        ]))
        .unwrap();

        let chunk = dir.join("chunk");
        cmd_imprint(&args(&[
            "prove",
            &s(&obj),
            "--part",
            "sub/big.bin",
            "--chunk",
            "1",
            "--chunk-out",
            &s(&chunk),
            "--attestation",
            &"ab".repeat(32),
            "--chain",
            "viper-testnet-7",
            "--out",
            &s(&proof),
        ]))
        .unwrap();
        assert_eq!(std::fs::read(&chunk).unwrap().len(), 5);
        cmd_imprint(&args(&["verify", &s(&proof), "--file", &s(&chunk)])).unwrap();
        assert!(cmd_imprint(&args(&["verify", &s(&proof)])).is_err());
        assert!(cmd_imprint(&args(&[
            "verify",
            &s(&proof),
            "--file",
            &s(&obj.join("a.txt"))
        ]))
        .is_err());
        let written = read_object_proof(&proof).unwrap();
        assert_eq!(written.anchor.unwrap().chain_id, "viper-testnet-7");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bad_command_lines_are_refused() {
        assert!(cmd_imprint(&args(&[])).is_err());
        assert!(cmd_imprint(&args(&["make"])).is_err());
        assert!(parse_prove_args(&args(&["prove", "x"])).is_err());
        assert!(parse_prove_args(&args(&["prove", "x", "--out", "p", "--chain", "c"])).is_err());
        assert!(
            parse_prove_args(&args(&["prove", "x", "--out", "p", "--chunk-out", "c"])).is_err()
        );
        assert!(parse_prove_args(&args(&[
            "prove",
            "x",
            "--out",
            "p",
            "--attestation",
            "ab",
            "--chain",
            "c"
        ]))
        .is_err());
        assert!(parse_prove_args(&args(&["prove", "x", "--out", "p", "--chunk", "2"])).is_ok());
    }
}
