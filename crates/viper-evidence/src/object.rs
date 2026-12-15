// SPDX-License-Identifier: Apache-2.0
//! Imprints of files and folders, and `viper-object-proof-v1` files
//! (`specs/imprint.md`, part 1).
//!
//! The hashes are those of `pqc_types::imprint`. Here they meet the file
//! system (a file is a blob, a folder is a tree) and the JSON proof file.

use std::io::Read;
use std::path::Path;

use pqc_types::imprint::{
    Blob, BlobHasher, Entry, Imprint, ObjectKind, ProofStep, Tree, CHUNK_SIZE, MAX_PROOF_STEPS,
    MAX_STEP_SIBLINGS,
};

use crate::types::{
    BatchAnchor, ObjectProofFile, ObjectProofStep, ObjectRoot, OBJECT_PROOF_FORMAT,
};

/// The blob made of everything `reader` yields.
pub fn blob_of_reader(mut reader: impl Read) -> std::io::Result<Blob> {
    let mut hasher = BlobHasher::new();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(hasher.finish());
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
    }
}

fn blob_of_file(path: &Path) -> Result<Blob, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    blob_of_reader(file).map_err(|err| format!("failed to read {}: {err}", path.display()))
}

/// The entries of the folder `path`, each with its imprint. Sub-folders are
/// walked. A symbolic link or a special file is refused, not followed.
fn tree_of_folder(path: &Path) -> Result<Tree, String> {
    let listing = std::fs::read_dir(path)
        .map_err(|err| format!("failed to list {}: {err}", path.display()))?;
    let mut entries = Vec::new();
    for item in listing {
        let item = item.map_err(|err| format!("failed to list {}: {err}", path.display()))?;
        let name = item.file_name().into_string().map_err(|name| {
            format!(
                "{} holds a name that is not UTF-8: {}",
                path.display(),
                name.to_string_lossy()
            )
        })?;
        let (kind, imprint) = imprint_of_path(&item.path())?;
        entries.push(Entry {
            name,
            kind,
            imprint,
        });
    }
    Tree::new(entries).map_err(|err| format!("{}: {err}", path.display()))
}

/// Kind and imprint of what is at `path`: a file is a blob, a folder a tree.
pub fn imprint_of_path(path: &Path) -> Result<(ObjectKind, Imprint), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let file_type = meta.file_type();
    if file_type.is_file() {
        Ok((ObjectKind::Blob, blob_of_file(path)?.imprint()))
    } else if file_type.is_dir() {
        Ok((ObjectKind::Tree, tree_of_folder(path)?.imprint()))
    } else {
        Err(format!(
            "{} is neither a file nor a folder (a symbolic link or a special file): it has no \
             imprint",
            path.display()
        ))
    }
}

/// Kind and imprint of what is at `path`, with the steps that prove the part
/// `names` of it (and, at the end of the names, `chunk` of that file). Every
/// file is read once.
fn walk_part(
    path: &Path,
    names: &[&str],
    chunk: Option<u64>,
) -> Result<(ObjectKind, Imprint, Vec<ProofStep>), String> {
    let Some((name, rest)) = names.split_first() else {
        let Some(index) = chunk else {
            let (kind, imprint) = imprint_of_path(path)?;
            return Ok((kind, imprint, Vec::new()));
        };
        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
        if meta.is_dir() {
            return Err(format!("{} is a folder: it has no chunks", path.display()));
        }
        if !meta.is_file() {
            // The same refusal as for any object that is not a file or a folder.
            return imprint_of_path(path).map(|(kind, imprint)| (kind, imprint, Vec::new()));
        }
        let blob = blob_of_file(path)?;
        let siblings = blob.chunk_proof(index).ok_or_else(|| {
            format!(
                "{} has {} chunks, there is no chunk {index}",
                path.display(),
                blob.chunks()
            )
        })?;
        let step = ProofStep::Chunk {
            size: blob.size(),
            index,
            siblings,
        };
        return Ok((ObjectKind::Blob, blob.imprint(), vec![step]));
    };
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    if meta.is_file() {
        return Err(format!(
            "{} is a file: it has no part {name:?}",
            path.display()
        ));
    }
    let listing = std::fs::read_dir(path)
        .map_err(|err| format!("failed to list {}: {err}", path.display()))?;
    let mut entries = Vec::new();
    let mut below = None;
    for item in listing {
        let item = item.map_err(|err| format!("failed to list {}: {err}", path.display()))?;
        let entry_name = item.file_name().into_string().map_err(|bad| {
            format!(
                "{} holds a name that is not UTF-8: {}",
                path.display(),
                bad.to_string_lossy()
            )
        })?;
        let (kind, imprint) = if entry_name == *name {
            let (kind, imprint, steps) = walk_part(&item.path(), rest, chunk)?;
            below = Some(steps);
            (kind, imprint)
        } else {
            imprint_of_path(&item.path())?
        };
        entries.push(Entry {
            name: entry_name,
            kind,
            imprint,
        });
    }
    let below = below.ok_or_else(|| format!("{} has no entry {name:?}", path.display()))?;
    let tree = Tree::new(entries).map_err(|err| format!("{}: {err}", path.display()))?;
    let step = tree
        .entry_step(name)
        .ok_or_else(|| format!("{} has no entry {name:?}", path.display()))?;
    let mut steps = vec![step];
    steps.extend(below);
    Ok((ObjectKind::Tree, tree.imprint(), steps))
}

/// Proof that the object at `root` holds the part `part`, a path relative to
/// `root` with `/` between names (empty: the root itself). With `chunk` the
/// part must be a file and the proof ends at that chunk of it.
pub fn prove_part(root: &Path, part: &str, chunk: Option<u64>) -> Result<ObjectProofFile, String> {
    let names: Vec<&str> = part.split('/').filter(|name| !name.is_empty()).collect();
    let (root_kind, root_imprint, steps) = walk_part(root, &names, chunk)?;
    if steps.len() > MAX_PROOF_STEPS {
        return Err(format!(
            "the part sits {} levels down, a proof has at most {MAX_PROOF_STEPS} steps",
            steps.len()
        ));
    }
    Ok(ObjectProofFile {
        format: OBJECT_PROOF_FORMAT.to_string(),
        root: ObjectRoot {
            kind: root_kind.name().to_string(),
            imprint: hex::encode(root_imprint),
        },
        anchor: None,
        steps: steps.iter().map(step_to_file).collect(),
    })
}

/// Bytes of chunk `index` of the file at `path`.
pub fn read_chunk(path: &Path, index: u64) -> Result<Vec<u8>, String> {
    use std::io::{Seek, SeekFrom};
    let mut file = std::fs::File::open(path)
        .map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    let offset = index
        .checked_mul(CHUNK_SIZE as u64)
        .ok_or_else(|| format!("chunk {index} is out of range"))?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    let mut chunk = Vec::new();
    file.take(CHUNK_SIZE as u64)
        .read_to_end(&mut chunk)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Ok(chunk)
}

fn step_to_file(step: &ProofStep) -> ObjectProofStep {
    let hexes = |siblings: &[Imprint]| siblings.iter().map(hex::encode).collect();
    match step {
        ProofStep::Tree {
            count,
            index,
            name,
            kind,
            imprint,
            siblings,
        } => ObjectProofStep::Tree {
            count: *count,
            index: *index,
            name: name.clone(),
            kind: kind.name().to_string(),
            imprint: hex::encode(imprint),
            siblings: hexes(siblings),
        },
        ProofStep::Chunk {
            size,
            index,
            siblings,
        } => ObjectProofStep::Chunk {
            size: *size,
            index: *index,
            siblings: hexes(siblings),
        },
    }
}

fn imprint_from_hex(text: &str, what: &str) -> Result<Imprint, String> {
    hex::decode(text)
        .ok()
        .and_then(|bytes| Imprint::try_from(bytes.as_slice()).ok())
        .ok_or_else(|| format!("{what} must be 48 bytes of hex"))
}

fn kind_from_name(name: &str) -> Result<ObjectKind, String> {
    ObjectKind::from_name(name).ok_or_else(|| format!("unknown kind {name:?}: blob or tree"))
}

/// A proof file read into the types the hashes work on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedObjectProof {
    pub root_kind: ObjectKind,
    pub root: Imprint,
    pub steps: Vec<ProofStep>,
}

impl ParsedObjectProof {
    /// The proof ends at a chunk: the verifier needs those bytes.
    pub fn ends_at_chunk(&self) -> bool {
        matches!(self.steps.last(), Some(ProofStep::Chunk { .. }))
    }

    /// Names from the root down to the part, joined with `/`.
    pub fn part(&self) -> String {
        self.steps
            .iter()
            .filter_map(|step| match step {
                ProofStep::Tree { name, .. } => Some(name.as_str()),
                ProofStep::Chunk { .. } => None,
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// Reads the hex and the names of a proof file. Does not hash anything.
pub fn parse_object_proof(proof: &ObjectProofFile) -> Result<ParsedObjectProof, String> {
    if proof.format != OBJECT_PROOF_FORMAT {
        return Err(format!(
            "the proof is a {:?} file, this version reads {OBJECT_PROOF_FORMAT}",
            proof.format
        ));
    }
    if proof.steps.len() > MAX_PROOF_STEPS {
        return Err(format!(
            "a proof has at most {MAX_PROOF_STEPS} steps, got {}",
            proof.steps.len()
        ));
    }
    let siblings_of = |list: &[String]| -> Result<Vec<Imprint>, String> {
        if list.len() > MAX_STEP_SIBLINGS {
            return Err(format!(
                "a step has at most {MAX_STEP_SIBLINGS} siblings, got {}",
                list.len()
            ));
        }
        list.iter()
            .map(|text| imprint_from_hex(text, "a sibling"))
            .collect()
    };
    let steps = proof
        .steps
        .iter()
        .map(|step| match step {
            ObjectProofStep::Tree {
                count,
                index,
                name,
                kind,
                imprint,
                siblings,
            } => Ok(ProofStep::Tree {
                count: *count,
                index: *index,
                name: name.clone(),
                kind: kind_from_name(kind)?,
                imprint: imprint_from_hex(imprint, "the imprint of an entry")?,
                siblings: siblings_of(siblings)?,
            }),
            ObjectProofStep::Chunk {
                size,
                index,
                siblings,
            } => Ok(ProofStep::Chunk {
                size: *size,
                index: *index,
                siblings: siblings_of(siblings)?,
            }),
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(ParsedObjectProof {
        root_kind: kind_from_name(&proof.root.kind)?,
        root: imprint_from_hex(&proof.root.imprint, "the imprint of the root")?,
        steps,
    })
}

/// The proof with the attestation that anchors its root written in.
pub fn with_anchor(
    mut proof: ObjectProofFile,
    chain_id: &str,
    attestation_id: &str,
) -> ObjectProofFile {
    proof.anchor = Some(BatchAnchor {
        chain_id: chain_id.to_string(),
        attestation_id: attestation_id.to_string(),
    });
    proof
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use pqc_types::imprint::{follow_proof, Proved};

    fn folder(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("viper-object-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("model/data")).unwrap();
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        std::fs::write(dir.join("README.md"), b"hello").unwrap();
        let big: Vec<u8> = (0..(2 * CHUNK_SIZE + 99))
            .map(|i| (i % 253) as u8)
            .collect();
        std::fs::write(dir.join("model/weights.bin"), big).unwrap();
        std::fs::write(dir.join("model/data/set.csv"), b"a,b\n1,2\n").unwrap();
        dir
    }

    #[test]
    fn a_folder_has_an_imprint_and_every_part_is_proved_from_it() {
        let dir = folder("parts");
        let (kind, root) = imprint_of_path(&dir).unwrap();
        assert_eq!(kind, ObjectKind::Tree);

        // A file two folders down.
        let proof = prove_part(&dir, "model/data/set.csv", None).unwrap();
        let parsed = parse_object_proof(&proof).unwrap();
        assert_eq!(parsed.root, root);
        assert_eq!(parsed.part(), "model/data/set.csv");
        let (_, file) = imprint_of_path(&dir.join("model/data/set.csv")).unwrap();
        assert_eq!(
            follow_proof(parsed.root_kind, &parsed.root, &parsed.steps, None),
            Ok(Proved::Object {
                kind: ObjectKind::Blob,
                imprint: file
            })
        );

        // A sub-folder: its imprint is the one it has alone.
        let proof = prove_part(&dir, "model", None).unwrap();
        let parsed = parse_object_proof(&proof).unwrap();
        let (_, alone) = imprint_of_path(&dir.join("model")).unwrap();
        assert_eq!(
            follow_proof(parsed.root_kind, &parsed.root, &parsed.steps, None),
            Ok(Proved::Object {
                kind: ObjectKind::Tree,
                imprint: alone
            })
        );

        // The last chunk of the large file.
        let proof = prove_part(&dir, "model/weights.bin", Some(2)).unwrap();
        let parsed = parse_object_proof(&proof).unwrap();
        assert!(parsed.ends_at_chunk());
        let chunk = read_chunk(&dir.join("model/weights.bin"), 2).unwrap();
        assert_eq!(chunk.len(), 99);
        assert_eq!(
            follow_proof(parsed.root_kind, &parsed.root, &parsed.steps, Some(&chunk)),
            Ok(Proved::Chunk { index: 2 })
        );
        // The JSON round-trips.
        let text = serde_json::to_string(&proof).unwrap();
        assert!(
            text.contains(r#""steps":[{"tree":{"count":3,"index":2,"name":"model""#),
            "{text}"
        );
        assert!(
            text.contains(r#"{"chunk":{"size":2097251,"index":2"#),
            "{text}"
        );
        assert_eq!(
            serde_json::from_str::<ObjectProofFile>(&text).unwrap(),
            proof
        );

        // Parts that are not there.
        assert!(prove_part(&dir, "model/nothing", None).is_err());
        assert!(prove_part(&dir, "README.md/x", None).is_err());
        assert!(prove_part(&dir, "model", Some(0)).is_err());
        assert!(prove_part(&dir, "README.md", Some(1)).is_err());

        // Changing any file changes the root.
        std::fs::write(dir.join("model/data/set.csv"), b"a,b\n1,3\n").unwrap();
        assert_ne!(imprint_of_path(&dir).unwrap().1, root);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_alone_is_a_blob_and_its_chunks_are_proved() {
        let dir = folder("blob");
        let path = dir.join("model/weights.bin");
        let proof = prove_part(&path, "", Some(0)).unwrap();
        let parsed = parse_object_proof(&proof).unwrap();
        assert_eq!(parsed.root_kind, ObjectKind::Blob);
        let chunk = read_chunk(&path, 0).unwrap();
        assert_eq!(
            follow_proof(parsed.root_kind, &parsed.root, &parsed.steps, Some(&chunk)),
            Ok(Proved::Chunk { index: 0 })
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused() {
        let dir = folder("link");
        std::os::unix::fs::symlink(dir.join("README.md"), dir.join("link")).unwrap();
        let err = imprint_of_path(&dir).unwrap_err();
        assert!(err.contains("neither a file nor a folder"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_proof_file_with_bad_fields_is_refused_before_hashing() {
        let dir = folder("bad");
        let good = prove_part(&dir, "README.md", None).unwrap();
        let mut other = good.clone();
        other.format = "viper-batch-proof-v1".into();
        assert!(parse_object_proof(&other).is_err());
        let mut other = good.clone();
        other.root.kind = "file".into();
        assert!(parse_object_proof(&other).is_err());
        let mut other = good.clone();
        other.root.imprint.pop();
        assert!(parse_object_proof(&other).is_err());
        let mut other = good;
        other.steps = vec![other.steps[0].clone(); MAX_PROOF_STEPS + 1];
        assert!(parse_object_proof(&other).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
