// SPDX-License-Identifier: BUSL-1.1
//! The release a validator runs and says it runs (ADR-098).
//!
//! - [`local_binary_imprint`]: the imprint of this node's own executable,
//!   taken once (`specs/imprint.md`, a blob).
//! - [`signing_verdict`]: from rules version 11 an honest node signs only
//!   when its validator holds a valid release declaration naming that
//!   imprint (ADR-098 §5).
//! - [`declaration_from_proof`] and [`build_signed_declare_tx`]: what
//!   `pqcd release declare` and the node's own declaration at start send
//!   (ADR-098 §6), from the object proof of the release's `pqcd`.

use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Context, Result};
use pqc_crypto::{ml_dsa_sign_with_seed_hedged, AlgId};
use pqc_tx::codec::encode_tx;
use pqc_types::{
    account::Address,
    attestation::AttestationId,
    imprint::{follow_proof, BlobHasher, Imprint, ObjectKind, ProofStep, Proved},
    transaction::{MsgType, Transaction},
    DeclareReleasePayload, ForkDigest, ReleaseDeclaration, RELEASE_BINARY_NAME,
};

/// Gas limit of a `ValidatorDeclareRelease` (the schedule charges 20).
pub const DECLARE_GAS_LIMIT: u64 = 200;

/// The imprint of the file at `path` as a blob, read piece by piece.
pub fn imprint_of_file(path: &Path) -> std::io::Result<Imprint> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = BlobHasher::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finish().imprint())
}

static LOCAL_IMPRINT: OnceLock<Option<Imprint>> = OnceLock::new();

/// The imprint of the running executable, computed on the first call and
/// kept for the life of the process (`None` when the file cannot be
/// read). Blocking: tens of megabytes of SHA3-384 the first time.
pub fn local_binary_imprint() -> Option<Imprint> {
    *LOCAL_IMPRINT.get_or_init(|| {
        let computed = std::env::current_exe()
            .and_then(|path| imprint_of_file(&path).map(|imprint| (path, imprint)));
        match computed {
            Ok((path, imprint)) => {
                tracing::info!(
                    target: "pqcd::release",
                    binary = %path.display(),
                    imprint = %hex::encode(imprint),
                    "imprint of this binary"
                );
                Some(imprint)
            }
            Err(e) => {
                tracing::warn!(
                    target: "pqcd::release",
                    error = %e,
                    "cannot read this binary to take its imprint: from rules version 11 \
                     this node does not sign"
                );
                None
            }
        }
    })
}

/// [`local_binary_imprint`] off the async runtime.
pub async fn local_binary_imprint_async() -> Option<Imprint> {
    if let Some(known) = LOCAL_IMPRINT.get() {
        return *known;
    }
    tokio::task::spawn_blocking(local_binary_imprint)
        .await
        .ok()
        .flatten()
}

/// Where the proofs of the releases are published (`release-proofs/<tag>/`
/// of the public repository, ADR-097 §3).
pub const PROOFS_BASE_URL: &str =
    "https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/release-proofs";

/// A proof is an evidence file of a few hundred kilobytes; refuse to read
/// more than this from the network.
const MAX_PROOF_BYTES: usize = 16 * 1024 * 1024;

/// The URL of the published proof of `binary_name` for `tag`.
pub fn proof_url(tag: &str, binary_name: &str) -> String {
    format!("{PROOFS_BASE_URL}/{tag}/{binary_name}.proof.json")
}

/// The published proof. A 404 means no proof was published for that tag.
/// GitHub is transport only: what the proof says is checked, here and by
/// the chain.
pub async fn download_proof(url: &str) -> Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .context("failed to build the HTTP client")?;
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("failed to reach {url}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("no proof is published at {url}: not a registered release, or give --proof <file>");
    }
    if !status.is_success() {
        bail!("{url} answered HTTP {status}");
    }
    let body = resp
        .bytes()
        .await
        .with_context(|| format!("{url} did not answer in full"))?;
    if body.len() > MAX_PROOF_BYTES {
        bail!("{url} is larger than a proof can be");
    }
    Ok(body.to_vec())
}

/// Why a validator does not sign at a height of rules version 11.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CannotSign {
    /// The imprint of this binary is not known (the file could not be read).
    LocalImprintUnknown,
    /// The validator never declared a release.
    NoDeclaration,
    /// The declared release no longer counts: revoked or expired more than
    /// the grace ago, or its attester is no longer a release publisher.
    DeclarationNotValid { attestation_id: AttestationId },
    /// The validator declared another binary than the one running.
    OtherBinary { declared: Imprint, local: Imprint },
}

impl std::fmt::Display for CannotSign {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalImprintUnknown => write!(f, "the imprint of this binary is not known"),
            Self::NoDeclaration => write!(f, "this validator has declared no release"),
            Self::DeclarationNotValid { attestation_id } => write!(
                f,
                "the release this validator declared (attestation {}) no longer counts: \
                 revoked or expired, or its publisher was removed",
                attestation_id.to_hex()
            ),
            Self::OtherBinary { declared, local } => write!(
                f,
                "this validator declared the binary {} and runs {}",
                hex::encode(declared),
                hex::encode(local)
            ),
        }
    }
}

/// May this node sign under `rules_version` (ADR-098 §5)?
///
/// `declaration` is the validator's declaration in the state with whether
/// it is valid at the height to sign (`pqc_state::declaration_valid_at`);
/// `local` the imprint of the running executable. Up to rules version 10
/// the answer is always yes.
pub fn signing_verdict(
    rules_version: u16,
    declaration: Option<(&ReleaseDeclaration, bool)>,
    local: Option<&Imprint>,
) -> Result<(), CannotSign> {
    if !pqc_types::declared_quorum(rules_version) {
        return Ok(());
    }
    let Some((declaration, valid)) = declaration else {
        return Err(CannotSign::NoDeclaration);
    };
    if !valid {
        return Err(CannotSign::DeclarationNotValid {
            attestation_id: declaration.attestation_id,
        });
    }
    let Some(local) = local else {
        return Err(CannotSign::LocalImprintUnknown);
    };
    if declaration.binary_imprint != *local {
        return Err(CannotSign::OtherBinary {
            declared: declaration.binary_imprint,
            local: *local,
        });
    }
    Ok(())
}

/// What a release proof gives a declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationProof {
    /// The attestation of the release folder.
    pub attestation_id: AttestationId,
    /// Network of the proof, as the evidence file names it.
    pub chain_id: String,
    /// Tree steps from the folder down to the binary.
    pub steps: Vec<ProofStep>,
    /// The imprint of the binary the steps end at.
    pub binary_imprint: Imprint,
    /// Names from the folder down to the binary, joined with `/`.
    pub part: String,
}

impl DeclarationProof {
    /// The payload of the `ValidatorDeclareRelease` transaction.
    pub fn payload(&self) -> DeclareReleasePayload {
        DeclareReleasePayload {
            attestation_id: self.attestation_id,
            steps: self.steps.clone(),
        }
    }
}

/// Read a release proof (`release-proofs/<tag>/pqcd.proof.json`, an
/// evidence file or a bundle with an object proof inside) into what a
/// declaration carries. Checks only what makes it the proof of a `pqcd`
/// binary: an object proof from a folder, tree steps only, the last named
/// `pqcd`, each step consistent with the one before. The chain checks the
/// rest (the attestation, its publisher, its status, the root).
pub fn declaration_from_proof(proof_json: &[u8]) -> Result<DeclarationProof> {
    let evidence = if viper_evidence::is_bundle(proof_json) {
        viper_evidence::parse_bundle(proof_json).map(|b| b.evidence)
    } else {
        viper_evidence::parse_evidence(proof_json)
    }
    .map_err(|e| anyhow!("the proof is not an evidence file: {e}"))?;
    let object_proof = evidence.object_proof.as_ref().context(
        "the proof carries no object proof: it does not name a part of a release folder",
    )?;
    let parsed = viper_evidence::object::parse_object_proof(object_proof)
        .map_err(|e| anyhow!("the object proof is unreadable: {e}"))?;
    if parsed.root_kind != ObjectKind::Tree {
        bail!("the object proof starts at a file, not at a release folder");
    }
    if parsed.steps.is_empty()
        || parsed
            .steps
            .iter()
            .any(|step| !matches!(step, ProofStep::Tree { .. }))
    {
        bail!("the object proof does not lead from the folder to a whole binary");
    }
    let Some(ProofStep::Tree { name, .. }) = parsed.steps.last() else {
        bail!("the object proof names no part of the release folder");
    };
    if name != RELEASE_BINARY_NAME {
        bail!("the object proof is about {name:?}, not about {RELEASE_BINARY_NAME:?}");
    }
    let binary_imprint = match follow_proof(parsed.root_kind, &parsed.root, &parsed.steps, None)
        .map_err(|e| anyhow!("the object proof does not hold: {e}"))?
    {
        Proved::Object {
            kind: ObjectKind::Blob,
            imprint,
        } => imprint,
        _ => bail!("the object proof does not end at a file"),
    };
    let attestation_id: [u8; 32] = evidence
        .attestation_id
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("the attestation id of the proof is not 32 bytes"))?;
    Ok(DeclarationProof {
        attestation_id: AttestationId(attestation_id),
        chain_id: evidence.network.chain_id.clone(),
        part: parsed.part(),
        steps: parsed.steps,
        binary_imprint,
    })
}

/// An unsigned `ValidatorDeclareRelease` from the validator `operator`,
/// signed by its account key `alg_id`/`key_version`.
#[allow(clippy::too_many_arguments)]
pub fn declare_tx(
    chain_id: &[u8],
    operator: Address,
    alg_id: AlgId,
    key_version: u32,
    payload: &DeclareReleasePayload,
    nonce: u64,
    fee: u64,
    gas_limit: u64,
) -> Result<Transaction> {
    let payload = payload
        .encode()
        .context("the declaration does not encode (a step that is not a tree step?)")?;
    Ok(Transaction {
        tx_version: 1,
        chain_id: chain_id.to_vec(),
        msg_type: MsgType::ValidatorDeclareRelease,
        sender: operator,
        nonce,
        fee,
        fee_tip: 0,
        gas_limit,
        payload,
        sig_alg_id: alg_id,
        sig_key_version: key_version,
        signature: Vec::new(),
    })
}

/// Sign `tx` with the ML-DSA key of `seed` and encode it. The node keystore
/// holds the consensus seed, which is the operator account's key
/// (`docs/validator-onboarding.md` §4).
pub fn sign_declare_tx(
    mut tx: Transaction,
    fork_digest: &ForkDigest,
    seed: &[u8; 32],
) -> Result<Vec<u8>> {
    let preimage = pqc_tx::preimage::build_preimage(fork_digest, &tx)
        .map_err(|e| anyhow!("build ValidatorDeclareRelease preimage: {e}"))?;
    tx.signature = ml_dsa_sign_with_seed_hedged(tx.sig_alg_id, seed, &preimage)
        .map_err(|e| anyhow!("signing ValidatorDeclareRelease: {e}"))?;
    encode_tx(&tx).map_err(|e| anyhow!("encode ValidatorDeclareRelease: {e}"))
}

/// [`declare_tx`] signed by [`sign_declare_tx`]: what tests and tools send.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_declare_tx(
    chain_id: &[u8],
    fork_digest: &ForkDigest,
    operator: Address,
    seed: &[u8; 32],
    payload: &DeclareReleasePayload,
    nonce: u64,
    fee: u64,
    gas_limit: u64,
) -> Result<Vec<u8>> {
    let tx = declare_tx(
        chain_id,
        operator,
        AlgId::MlDsa65,
        1,
        payload,
        nonce,
        fee,
        gas_limit,
    )?;
    sign_declare_tx(tx, fork_digest, seed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use pqc_types::RULES_VERSION_V10;
    use pqc_types::RULES_VERSION_V11;

    fn declaration(imprint: u8) -> ReleaseDeclaration {
        ReleaseDeclaration {
            validator: [0x71; 32],
            attestation_id: AttestationId([0x51; 32]),
            binary_imprint: [imprint; 48],
            declared_at_height: 10,
        }
    }

    #[test]
    fn before_version_11_a_validator_always_signs() {
        assert_eq!(signing_verdict(RULES_VERSION_V10, None, None), Ok(()));
        let other = declaration(0x02);
        assert_eq!(
            signing_verdict(RULES_VERSION_V10, Some((&other, false)), Some(&[0x01; 48])),
            Ok(())
        );
    }

    #[test]
    fn from_version_11_it_signs_only_the_binary_it_declared() {
        let local = [0x01; 48];
        let mine = declaration(0x01);
        assert_eq!(
            signing_verdict(RULES_VERSION_V11, Some((&mine, true)), Some(&local)),
            Ok(())
        );
        assert_eq!(
            signing_verdict(RULES_VERSION_V11, None, Some(&local)),
            Err(CannotSign::NoDeclaration)
        );
        assert_eq!(
            signing_verdict(RULES_VERSION_V11, Some((&mine, false)), Some(&local)),
            Err(CannotSign::DeclarationNotValid {
                attestation_id: AttestationId([0x51; 32])
            })
        );
        let other = declaration(0x02);
        assert_eq!(
            signing_verdict(RULES_VERSION_V11, Some((&other, true)), Some(&local)),
            Err(CannotSign::OtherBinary {
                declared: [0x02; 48],
                local
            })
        );
        assert_eq!(
            signing_verdict(RULES_VERSION_V11, Some((&mine, true)), None),
            Err(CannotSign::LocalImprintUnknown)
        );
        assert!(CannotSign::NoDeclaration.to_string().contains("no release"));
    }

    #[test]
    fn the_imprint_of_a_file_is_its_blob_imprint() {
        let dir =
            std::env::temp_dir().join(format!("pqcd-release-identity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("binary");
        // Two chunks of 1 MiB and a bit: the streaming hasher must cut
        // where the one-shot one does.
        let bytes: Vec<u8> = (0..(2 * pqc_types::imprint::CHUNK_SIZE + 1_234))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            imprint_of_file(&path).unwrap(),
            pqc_types::imprint::Blob::of(&bytes).imprint()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_proof_that_is_not_an_evidence_file_is_refused() {
        let err = declaration_from_proof(b"{}").unwrap_err().to_string();
        assert!(err.contains("not an evidence file"), "{err}");
    }
}
