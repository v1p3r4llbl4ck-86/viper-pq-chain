// SPDX-License-Identifier: BUSL-1.1
//! The reference a printed QR carries (`specs/print-qr.md`, "The reference").
//!
//! ```text
//! <base>/v/<attestation id, 64 hex>?d=<digest>[&a=<alg>][&p=<path>]
//! ```
//!
//! `d` is the fingerprint of the document, base64url without padding. `a`
//! names its hash function when it is not SHA3-384. `p` is there when the
//! attestation anchors a batch: the inclusion path of the document, 49 bytes
//! a step (side, sibling), base64url without padding.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use pqc_types::batch::{
    batch_leaf, batch_root_from_proof, batch_schema_id, BatchNode, BatchProofStep, SiblingSide,
    MAX_BATCH_PROOF_DEPTH,
};
use viper_evidence::{
    BatchAnchor, BatchDocument, BatchPathStep, BatchProofFile, Evidence, FingerprintAlgName,
    BATCH_PROOF_FORMAT, BATCH_TREE_HASH,
};

/// Path segment in front of the attestation id.
pub const PATH_SEGMENT: &str = "/v/";

/// Longest reference the parser reads. The longest one the encoder writes
/// (a 64-byte digest and a path of 20 steps) is under 1 600 characters.
pub const MAX_REFERENCE_LEN: usize = 2048;

/// Bytes of one step of the path: one side byte and a 48-byte sibling.
pub const PATH_STEP_LEN: usize = 49;

/// The public address of the verification page of each network this build
/// knows: `(chain_id, base URL)`. A host belongs to one network, so a
/// reference cannot be read against the wrong chain. A network may have more
/// than one host: new references carry the first, every one is recognised. The
/// first of `viper-testnet-7` is printed on paper and never leaves this list.
pub const KNOWN_BASE_URLS: &[(&str, &str)] = &[
    ("viper-testnet-7", "https://pqchain.agwswebconsulting.it"),
    ("viper-testnet-7", "https://pqchain.albertogalassi.it"),
];

/// Base URL of the verification page of a network, when this build knows it.
pub fn known_base_url(chain_id: &str) -> Option<&'static str> {
    KNOWN_BASE_URLS
        .iter()
        .find(|(chain, _)| *chain == chain_id)
        .map(|(_, base)| *base)
}

/// The network whose verification page lives at `base_url`, when this build
/// knows it.
pub fn network_of_base_url(base_url: &str) -> Option<&'static str> {
    KNOWN_BASE_URLS
        .iter()
        .find(|(_, base)| base.eq_ignore_ascii_case(base_url))
        .map(|(chain, _)| *chain)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReferenceError {
    #[error("the reference is longer than {MAX_REFERENCE_LEN} characters")]
    TooLong,
    #[error("the reference has a character that is not printable ASCII")]
    NotAscii,
    #[error("the reference must start with https:// or http://")]
    Scheme,
    #[error("the reference has no host")]
    Host,
    #[error("the reference does not end in /v/<attestation id>")]
    Path,
    #[error("the attestation id must be 64 hex characters")]
    AttestationId,
    #[error("the reference has no document digest (d=)")]
    MissingDigest,
    #[error("the parameter {0}= appears twice")]
    Duplicate(&'static str),
    #[error("{0}= is not base64url without padding")]
    Encoding(&'static str),
    #[error("unknown hash function {0:?} (a=): sha3-384, sha-384, sha3-512 or sha-512")]
    Algorithm(String),
    #[error("a {alg} digest is {expected} bytes, d= holds {got}")]
    DigestLength {
        alg: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("p= must hold whole steps of {PATH_STEP_LEN} bytes, it holds {0} bytes")]
    PathLength(usize),
    #[error("p= holds {0} steps, a batch proof has at most {MAX_BATCH_PROOF_DEPTH}")]
    PathTooLong(usize),
    #[error("step {0} of p= has side byte {1:#04x}: 0x00 (left) or 0x01 (right)")]
    PathSide(usize, u8),
    #[error("the base URL must be https://host or http://host, with no query and no fragment")]
    BaseUrl,
    #[error("{0}")]
    Evidence(String),
}

/// What a printed QR says: where to verify, which attestation, which
/// document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrintReference {
    /// Scheme, host and any path in front of `/v/`, without a trailing
    /// slash: `https://pqchain.agwswebconsulting.it`.
    pub base_url: String,
    pub attestation_id: [u8; 32],
    /// Hash function of the document fingerprint.
    pub alg: FingerprintAlgName,
    /// The document fingerprint.
    pub digest: Vec<u8>,
    /// `Some` when the attestation anchors a batch: the path from the leaf
    /// of the document to the root. Empty for a batch of one document.
    pub path: Option<Vec<BatchProofStep>>,
}

/// A base URL as the references carry it: scheme and host checked, trailing
/// slashes removed.
pub fn normalize_base_url(base_url: &str) -> Result<String, ReferenceError> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or(ReferenceError::BaseUrl)?;
    let host = rest.split('/').next().unwrap_or("");
    let printable = trimmed.bytes().all(|b| b.is_ascii_graphic());
    if host.is_empty() || !printable || trimmed.contains(['?', '#']) {
        return Err(ReferenceError::BaseUrl);
    }
    Ok(trimmed.to_string())
}

fn decode_b64(name: &'static str, value: &str) -> Result<Vec<u8>, ReferenceError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ReferenceError::Encoding(name))
}

fn decode_path(bytes: &[u8]) -> Result<Vec<BatchProofStep>, ReferenceError> {
    if !bytes.len().is_multiple_of(PATH_STEP_LEN) {
        return Err(ReferenceError::PathLength(bytes.len()));
    }
    let count = bytes.len() / PATH_STEP_LEN;
    if count > MAX_BATCH_PROOF_DEPTH {
        return Err(ReferenceError::PathTooLong(count));
    }
    bytes
        .chunks_exact(PATH_STEP_LEN)
        .enumerate()
        .map(|(index, chunk)| {
            let (side, sibling) = chunk.split_first().ok_or(ReferenceError::PathLength(0))?;
            let side = match side {
                0 => SiblingSide::Left,
                1 => SiblingSide::Right,
                other => return Err(ReferenceError::PathSide(index, *other)),
            };
            let sibling = BatchNode::try_from(sibling)
                .map_err(|_| ReferenceError::PathLength(bytes.len()))?;
            Ok(BatchProofStep { side, sibling })
        })
        .collect()
}

fn encode_path(path: &[BatchProofStep]) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len() * PATH_STEP_LEN);
    for step in path {
        out.push(match step.side {
            SiblingSide::Left => 0,
            SiblingSide::Right => 1,
        });
        out.extend_from_slice(&step.sibling);
    }
    out
}

impl PrintReference {
    /// The reference as the QR carries it.
    pub fn to_url(&self) -> String {
        let mut url = format!(
            "{}{PATH_SEGMENT}{}?d={}",
            self.base_url,
            hex::encode(self.attestation_id),
            URL_SAFE_NO_PAD.encode(&self.digest)
        );
        if self.alg != FingerprintAlgName::Sha3_384 {
            url.push_str("&a=");
            url.push_str(self.alg.name());
        }
        if let Some(path) = &self.path {
            url.push_str("&p=");
            url.push_str(&URL_SAFE_NO_PAD.encode(encode_path(path)));
        }
        url
    }

    /// Read a reference. Strict: anything this does not understand in the
    /// parts it reads is an error, never a guess. Parameters other than
    /// `d`, `a` and `p` are ignored, and so is a fragment.
    pub fn parse(text: &str) -> Result<Self, ReferenceError> {
        let text = text.trim();
        if text.len() > MAX_REFERENCE_LEN {
            return Err(ReferenceError::TooLong);
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(ReferenceError::NotAscii);
        }
        let without_fragment = text.split('#').next().unwrap_or("");
        let (location, query) = match without_fragment.split_once('?') {
            Some((location, query)) => (location, query),
            None => (without_fragment, ""),
        };
        if !location.starts_with("https://") && !location.starts_with("http://") {
            return Err(ReferenceError::Scheme);
        }
        let (base_url, id_hex) = location
            .rsplit_once(PATH_SEGMENT)
            .ok_or(ReferenceError::Path)?;
        if id_hex.contains('/') {
            return Err(ReferenceError::Path);
        }
        let host = base_url
            .strip_prefix("https://")
            .or_else(|| base_url.strip_prefix("http://"))
            .and_then(|rest| rest.split('/').next())
            .unwrap_or("");
        if host.is_empty() {
            return Err(ReferenceError::Host);
        }
        if id_hex.len() != 64 {
            return Err(ReferenceError::AttestationId);
        }
        let attestation_id: [u8; 32] = hex::decode(id_hex)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(ReferenceError::AttestationId)?;

        let mut digest = None;
        let mut alg = None;
        let mut path = None;
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                "d" => {
                    if digest.replace(decode_b64("d", value)?).is_some() {
                        return Err(ReferenceError::Duplicate("d"));
                    }
                }
                "a" => {
                    let named = FingerprintAlgName::from_name(value)
                        .ok_or_else(|| ReferenceError::Algorithm(value.to_string()))?;
                    if alg.replace(named).is_some() {
                        return Err(ReferenceError::Duplicate("a"));
                    }
                }
                "p" => {
                    let steps = decode_path(&decode_b64("p", value)?)?;
                    if path.replace(steps).is_some() {
                        return Err(ReferenceError::Duplicate("p"));
                    }
                }
                _ => {}
            }
        }
        let alg = alg.unwrap_or(FingerprintAlgName::Sha3_384);
        let digest = digest.ok_or(ReferenceError::MissingDigest)?;
        if digest.len() != alg.digest_len() {
            return Err(ReferenceError::DigestLength {
                alg: alg.name(),
                expected: alg.digest_len(),
                got: digest.len(),
            });
        }
        Ok(Self {
            base_url: base_url.to_string(),
            attestation_id,
            alg,
            digest,
            path,
        })
    }

    /// The reference of the document an evidence file is about: the document
    /// of its batch proof, or the one document a long-lived attestation
    /// fingerprints.
    ///
    /// The evidence is read as written: verify it first.
    pub fn from_evidence(evidence: &Evidence, base_url: &str) -> Result<Self, ReferenceError> {
        let base_url = normalize_base_url(base_url)?;
        let attestation_id: [u8; 32] = evidence
            .attestation_id
            .to_array()
            .ok_or(ReferenceError::AttestationId)?;
        let record = &evidence.state.attestation.record;
        let is_batch = record.schema_id.as_slice() == batch_schema_id().as_slice();
        let fail = |message: &str| Err(ReferenceError::Evidence(message.to_string()));
        match &evidence.batch_proof {
            Some(proof) => {
                let Some(alg) = FingerprintAlgName::from_name(&proof.document.fingerprint_alg)
                else {
                    return fail("the batch proof names an unknown hash function");
                };
                let Ok(digest) = hex::decode(&proof.document.fingerprint) else {
                    return fail("the document fingerprint in the batch proof is not hex");
                };
                if digest.len() != alg.digest_len() {
                    return fail(
                        "the document fingerprint in the batch proof has the wrong length",
                    );
                }
                let mut path = Vec::with_capacity(proof.path.len());
                for step in &proof.path {
                    let side = SiblingSide::from_name(&step.side);
                    let sibling = hex::decode(&step.hash)
                        .ok()
                        .and_then(|bytes| BatchNode::try_from(bytes.as_slice()).ok());
                    let (Some(side), Some(sibling)) = (side, sibling) else {
                        return fail("a step of the batch proof is not a side and a 48-byte hash");
                    };
                    path.push(BatchProofStep { side, sibling });
                }
                if path.len() > MAX_BATCH_PROOF_DEPTH {
                    return Err(ReferenceError::PathTooLong(path.len()));
                }
                Ok(Self {
                    base_url,
                    attestation_id,
                    alg,
                    digest,
                    path: Some(path),
                })
            }
            None if is_batch => fail(
                "this attestation anchors a batch and the evidence file carries no batch proof: \
                 it does not say which document. Fetch it again with the proof of the document \
                 (pqcd evidence fetch --batch-proof <proof.json>)",
            ),
            None => match &record.long_term {
                Some(long_term) => Ok(Self {
                    base_url,
                    attestation_id,
                    alg: long_term.fingerprint_alg,
                    digest: long_term.fingerprint.as_slice().to_vec(),
                    path: None,
                }),
                None => fail(
                    "this attestation carries a 32-byte content hash without naming a hash \
                     function: a reader could not compare a file with it. A printed reference \
                     needs a long-lived attestation (pqcd wallet attest-lt) or a batch",
                ),
            },
        }
    }

    /// The batch root the path leads to from the document, when the
    /// reference has a path.
    pub fn batch_root(&self) -> Option<Result<BatchNode, String>> {
        let path = self.path.as_ref()?;
        Some(
            batch_leaf(self.alg.into(), &self.digest)
                .and_then(|leaf| batch_root_from_proof(leaf, path))
                .map_err(|err| err.to_string()),
        )
    }

    /// The path of the reference as a batch proof file, to hand to the
    /// evidence verifier. `None` when the reference has no path.
    ///
    /// `count`, `index` and `name` are informative in a proof file and a QR
    /// does not carry them: they are written as zero and empty.
    pub fn to_batch_proof(&self, chain_id: &str) -> Option<Result<BatchProofFile, String>> {
        let path = self.path.as_ref()?;
        let root = match self.batch_root()? {
            Ok(root) => root,
            Err(err) => return Some(Err(err)),
        };
        Some(Ok(BatchProofFile {
            format: BATCH_PROOF_FORMAT.to_string(),
            tree_hash: BATCH_TREE_HASH.to_string(),
            root: hex::encode(root),
            schema_id: hex::encode(batch_schema_id()),
            anchor: Some(BatchAnchor {
                chain_id: chain_id.to_string(),
                attestation_id: hex::encode(self.attestation_id),
            }),
            count: 0,
            document: BatchDocument {
                index: 0,
                name: String::new(),
                fingerprint_alg: self.alg.name().to_string(),
                fingerprint: hex::encode(&self.digest),
            },
            path: path
                .iter()
                .map(|step| BatchPathStep {
                    side: step.side.name().to_string(),
                    hash: hex::encode(step.sibling),
                })
                .collect(),
        }))
    }

    /// Host and path as a person reads them on the sheet, with the
    /// attestation id shortened: `host/v/8cd2a563...c98014e3`.
    pub fn short_form(&self) -> (String, String) {
        let host = self
            .base_url
            .strip_prefix("https://")
            .or_else(|| self.base_url.strip_prefix("http://"))
            .unwrap_or(&self.base_url)
            .to_string();
        let id = hex::encode(self.attestation_id);
        let head = id.get(..8).unwrap_or(&id);
        let tail = id.get(id.len().saturating_sub(8)..).unwrap_or("");
        (host, format!("{PATH_SEGMENT}{head}...{tail}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(path: Option<Vec<BatchProofStep>>, alg: FingerprintAlgName) -> PrintReference {
        PrintReference {
            base_url: "https://pqchain.agwswebconsulting.it".to_string(),
            attestation_id: [0x8c; 32],
            alg,
            digest: (0..alg.digest_len() as u8).collect(),
            path,
        }
    }

    fn steps(n: usize) -> Vec<BatchProofStep> {
        (0..n)
            .map(|i| BatchProofStep {
                side: if i % 2 == 0 {
                    SiblingSide::Right
                } else {
                    SiblingSide::Left
                },
                sibling: [i as u8 + 1; 48],
            })
            .collect()
    }

    #[test]
    fn a_reference_survives_the_round_trip() {
        for alg in [
            FingerprintAlgName::Sha3_384,
            FingerprintAlgName::Sha384,
            FingerprintAlgName::Sha3_512,
            FingerprintAlgName::Sha512,
        ] {
            for path in [None, Some(steps(0)), Some(steps(1)), Some(steps(20))] {
                let reference = sample(path, alg);
                let url = reference.to_url();
                assert!(url.len() < 1600, "{}", url.len());
                assert_eq!(PrintReference::parse(&url).unwrap(), reference, "{url}");
            }
        }
    }

    #[test]
    fn the_plain_reference_has_the_documented_shape_and_length() {
        let url = sample(None, FingerprintAlgName::Sha3_384).to_url();
        assert_eq!(
            url,
            format!(
                "https://pqchain.agwswebconsulting.it/v/{}?d=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v",
                "8c".repeat(32)
            )
        );
        assert_eq!(url.len(), 170);
    }

    #[test]
    fn parameters_in_another_order_unknown_ones_and_a_fragment_are_read() {
        let reference = sample(Some(steps(2)), FingerprintAlgName::Sha512);
        let url = reference.to_url();
        let (location, query) = url.split_once('?').unwrap();
        let mut pairs: Vec<&str> = query.split('&').collect();
        pairs.reverse();
        pairs.push("utm=1");
        let shuffled = format!("{location}?{}#top", pairs.join("&"));
        assert_eq!(PrintReference::parse(&shuffled).unwrap(), reference);
        // The id is read in either case; a base may carry a path and a port.
        let upper = url.replace(&"8c".repeat(32), &"8C".repeat(32));
        assert_eq!(PrintReference::parse(&upper).unwrap(), reference);
        let local = url.replace(
            "https://pqchain.agwswebconsulting.it",
            "http://localhost:8545/testnet",
        );
        assert_eq!(
            PrintReference::parse(&local).unwrap().base_url,
            "http://localhost:8545/testnet"
        );
    }

    #[test]
    fn malformed_references_are_refused() {
        let good = sample(Some(steps(1)), FingerprintAlgName::Sha3_384).to_url();
        let id = "8c".repeat(32);
        let digest = good.split("?d=").nth(1).unwrap().split('&').next().unwrap();
        let cases: Vec<(String, ReferenceError)> = vec![
            (good.replace("https://", "ftp://"), ReferenceError::Scheme),
            (good.replace("https://", ""), ReferenceError::Scheme),
            (good.replace("/v/", "/x/"), ReferenceError::Path),
            (format!("https:///v/{id}?d={digest}"), ReferenceError::Host),
            (
                format!("https://host/v/{}?d={digest}", &id[..62]),
                ReferenceError::AttestationId,
            ),
            (
                format!("https://host/v/{}zz?d={digest}", &id[..62]),
                ReferenceError::AttestationId,
            ),
            (
                format!("https://host/v/{id}/more?d={digest}"),
                ReferenceError::Path,
            ),
            (
                format!("https://host/v/{id}"),
                ReferenceError::MissingDigest,
            ),
            (
                format!("https://host/v/{id}?a=sha-384"),
                ReferenceError::MissingDigest,
            ),
            (
                format!("https://host/v/{id}?d={digest}&d={digest}"),
                ReferenceError::Duplicate("d"),
            ),
            (
                format!("https://host/v/{id}?d={digest}=="),
                ReferenceError::Encoding("d"),
            ),
            (
                format!("https://host/v/{id}?d={}", digest.replace('A', "+")),
                ReferenceError::Encoding("d"),
            ),
            (
                format!("https://host/v/{id}?d={}", &digest[..60]),
                ReferenceError::DigestLength {
                    alg: "sha3-384",
                    expected: 48,
                    got: 45,
                },
            ),
            (
                format!("https://host/v/{id}?d={digest}&a=sha3-512"),
                ReferenceError::DigestLength {
                    alg: "sha3-512",
                    expected: 64,
                    got: 48,
                },
            ),
            (
                format!("https://host/v/{id}?d={digest}&a=md5"),
                ReferenceError::Algorithm("md5".into()),
            ),
            (
                format!(
                    "https://host/v/{id}?d={digest}&p={}",
                    URL_SAFE_NO_PAD.encode([1u8; 50])
                ),
                ReferenceError::PathLength(50),
            ),
            (
                format!(
                    "https://host/v/{id}?d={digest}&p={}",
                    URL_SAFE_NO_PAD.encode([2u8; 49])
                ),
                ReferenceError::PathSide(0, 2),
            ),
            (
                format!(
                    "https://host/v/{id}?d={digest}&p={}",
                    URL_SAFE_NO_PAD.encode(vec![1u8; 49 * 21])
                ),
                ReferenceError::PathTooLong(21),
            ),
            (
                format!("https://host/v/{id}?d={digest}&x=caff\u{e8}"),
                ReferenceError::NotAscii,
            ),
            (
                format!("https://host/v/{id}?d={digest} x"),
                ReferenceError::NotAscii,
            ),
            ("x".repeat(MAX_REFERENCE_LEN + 1), ReferenceError::TooLong),
        ];
        for (text, expected) in cases {
            assert_eq!(PrintReference::parse(&text), Err(expected), "{text}");
        }
    }

    #[test]
    fn the_path_folds_to_the_root_of_the_spec_vector() {
        // specs/document-batch.md, "Test vector": documents `a`, `b`, `c`.
        let fingerprint = |doc: &[u8]| pqc_crypto::hash::sha3_384(&[doc]);
        let leaves: Vec<BatchNode> = [b"a", b"b", b"c"]
            .iter()
            .map(|doc| {
                batch_leaf(
                    pqc_types::attestation::FingerprintAlg::Sha3_384,
                    &fingerprint(*doc),
                )
                .unwrap()
            })
            .collect();
        let tree = pqc_types::batch::BatchTree::build(leaves).unwrap();
        let reference = PrintReference {
            base_url: "https://pqchain.agwswebconsulting.it".to_string(),
            attestation_id: [7; 32],
            alg: FingerprintAlgName::Sha3_384,
            digest: fingerprint(b"b").to_vec(),
            path: tree.proof(1),
        };
        let parsed = PrintReference::parse(&reference.to_url()).unwrap();
        assert_eq!(
            hex::encode(parsed.batch_root().unwrap().unwrap()),
            "11dc8b8119eb8008a844dcb7ae8af6a7848c4acf7e47f4379c7cbb90895399b99dfe2492678d155f7920adf2196891ca"
        );
        let proof = parsed.to_batch_proof("viper-testnet-7").unwrap().unwrap();
        assert_eq!(proof.path.len(), 2);
        assert_eq!(proof.document.fingerprint, hex::encode(fingerprint(b"b")));
    }

    #[test]
    fn base_urls_are_normalized_and_known_networks_have_one() {
        assert_eq!(
            normalize_base_url("https://example.org/").unwrap(),
            "https://example.org"
        );
        assert_eq!(
            normalize_base_url("http://localhost:8545/x//").unwrap(),
            "http://localhost:8545/x"
        );
        for bad in [
            "example.org",
            "https://",
            "https://a/?x=1",
            "https://a/#f",
            "ftp://a",
        ] {
            assert_eq!(
                normalize_base_url(bad),
                Err(ReferenceError::BaseUrl),
                "{bad}"
            );
        }
        let base = known_base_url("viper-testnet-7").unwrap();
        assert_eq!(network_of_base_url(base), Some("viper-testnet-7"));
        // The second host is recognised; the first stays the one on new QRs.
        assert_eq!(base, "https://pqchain.agwswebconsulting.it");
        assert_eq!(
            network_of_base_url("https://pqchain.albertogalassi.it"),
            Some("viper-testnet-7")
        );
        assert_eq!(known_base_url("viper-mainnet"), None);
        assert_eq!(network_of_base_url("https://example.org"), None);
    }
}
