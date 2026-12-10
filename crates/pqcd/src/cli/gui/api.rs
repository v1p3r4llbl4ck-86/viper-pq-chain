// SPDX-License-Identifier: BUSL-1.1
//! What the page of `pqcd gui` asks, and the commands that answer.
//!
//! Every handler reads a small request, calls the function a command calls,
//! and turns the result (or the error) into JSON. See the table in `mod.rs`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use http_body_util::BodyExt as _;
use pqc_types::attestation::FingerprintAlg;
use pqcd::print::{
    page::Lang, pdf::StampOptions, qr::Ecc, reference::known_base_url, PrintReference,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use viper_evidence::report::unix_seconds_utc;
use viper_evidence::{parse_evidence, Check, GenesisFile, Report, VerifyError};
use zeroize::Zeroizing;

use super::guard;
use super::plain::{explain, ApiError};
use super::{SealDocument, SealJob, SealOutcome, SentSeal, SharedGui, Upload};
use crate::cli::evidence::{
    anchor_unverified, check_fetched, evidence_text, fetch_evidence, read_batch_proof, run_verify,
    VerifyArgs, VerifyFailure,
};
use crate::cli::print::{check_reference, run_qr, run_stamp, QrArgs, StampArgs};
use crate::cli::renew::{
    anchor_package, manifest_counts, scan_package, signature_summaries, AnchorArgs, ScanRequest,
};
use crate::cli::wallet::batch::{
    build_batch, proof_file_name, stamp_batch, BATCH_FILE, PROOFS_DIR,
};
use crate::cli::wallet::faucet_request;
use crate::cli::wallet::long_term::{
    attest_lt_prepare, fingerprint_file, lt_key_add_submit, AttestLtRequest, CosignKey,
    KeyAddOutcome, KeyAddRequest, Node,
};

/// A request that is not a file is small: a few names and a passphrase.
const JSON_LIMIT: usize = 64 * 1024;
/// The most documents one seal covers (a batch of this size needs a QR of
/// version 23: `KNOWN-ISSUES.md` R-24 (f)).
const MAX_DOCUMENTS: usize = 1024;
/// How long the status line waits for the node before saying it is away.
const STATUS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// The most evidence files looked through to find the one of a document.
const KEPT_SCAN_LIMIT: usize = 5_000;

type ApiResult = Result<Json<Value>, ApiError>;

pub(crate) fn router(gui: SharedGui) -> Router {
    Router::new()
        .route("/", get(handle_page))
        .route("/api/status", get(handle_status))
        .route("/api/upload", post(handle_upload))
        .route("/api/seal/prepare", post(handle_seal_prepare))
        .route("/api/seal/confirm", post(handle_seal_confirm))
        .route("/api/seal/result", post(handle_seal_result))
        .route("/api/seal/{job}/{index}/{what}", get(handle_seal_download))
        .route("/api/verify", post(handle_verify))
        .route("/api/wallet/faucet", post(handle_wallet_faucet))
        .route("/api/wallet/prepare", post(handle_wallet_prepare))
        .route("/api/renew/scan", post(handle_renew_scan))
        .route("/api/renew/anchor", post(handle_renew_anchor))
        // Bodies are read here, with the limits of this program: the upload
        // in pieces up to `--max-upload-mib`, everything else up to 64 KiB.
        .layer(DefaultBodyLimit::disable())
        .layer(middleware::from_fn_with_state(gui.clone(), guard::guard))
        .with_state(gui)
}

// ── Reading requests ────────────────────────────────────────────────────────

/// A passphrase as it arrives: wiped when dropped, never printed.
struct Secret(Zeroizing<String>);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<passphrase>")
    }
}

/// The body of a request that is not a file, read whole up to `JSON_LIMIT`
/// into memory that is wiped when dropped (it may hold the passphrase).
async fn read_small(body: Body) -> Result<Zeroizing<Vec<u8>>, ApiError> {
    let mut body = body;
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| {
            ApiError::bad_request(
                "La richiesta si è interrotta.",
                "The request was cut short.",
            )
        })?;
        if let Ok(data) = frame.into_data() {
            if bytes.len() + data.len() > JSON_LIMIT {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "too_large",
                    "La richiesta è troppo grande.",
                    "The request is too large.",
                ));
            }
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes)
}

/// The JSON of a request. A body that does not parse is answered with a
/// fixed sentence: the parser's own message may quote the body.
async fn read_json<T: for<'de> Deserialize<'de>>(body: Body) -> Result<T, ApiError> {
    let bytes = read_small(body).await?;
    serde_json::from_slice(&bytes).map_err(|_| {
        ApiError::bad_request(
            "La pagina ha inviato una richiesta che questo programma non capisce.",
            "The page sent a request this program does not understand.",
        )
    })
}

/// Run a function of a command that reads files, off the threads that
/// answer requests.
async fn blocking<T, F>(work: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| explain(&anyhow::anyhow!("the operation was interrupted")))?
        .map_err(|e| explain(&e))
}

fn internal(error: impl std::fmt::Display) -> ApiError {
    explain(&anyhow::anyhow!("{error}"))
}

/// The name of a file as the page gives it, made safe to be one file name
/// under a directory of this program: no directory, no control character.
pub(crate) fn safe_name(given: &str) -> String {
    let base = given.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base.chars().filter(|c| !c.is_control()).take(120).collect();
    let cleaned = cleaned.trim().to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "document".to_string()
    } else {
        cleaned
    }
}

/// A name for a `Content-Disposition` header: ASCII letters, digits, `.`,
/// `-` and `_`.
fn header_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    if safe.is_empty() {
        "file".to_string()
    } else {
        safe
    }
}

fn path_text(path: &Path) -> Result<String, ApiError> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| internal("a path of this program is not valid UTF-8"))
}

// ── The page ────────────────────────────────────────────────────────────────

async fn handle_page(headers: HeaderMap) -> Response {
    let lang = Lang::from_accept_language(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok()),
    );
    guard::page_response(lang)
}

// ── Status line ─────────────────────────────────────────────────────────────

fn keystore_of(gui: &SharedGui) -> Result<(&PathBuf, pqcd::wallet::Keystore), ApiError> {
    let path = gui.keystore.as_ref().ok_or_else(ApiError::no_wallet)?;
    let ks = pqcd::wallet::Keystore::load(path).map_err(|e| explain(&e))?;
    Ok((path, ks))
}

/// GET /api/status — network, node, wallet, balance, faucet.
async fn handle_status(State(gui): State<SharedGui>) -> ApiResult {
    let mut wallet = Value::Null;
    let mut address: Option<[u8; 32]> = None;
    let mut network: Option<String> = None;
    if gui.keystore.is_some() {
        let (_, ks) = keystore_of(&gui)?;
        let bytes = ks.address().map_err(|e| explain(&e))?;
        let chain =
            String::from_utf8_lossy(&ks.chain_id_bytes().map_err(|e| explain(&e))?).into_owned();
        wallet = json!({
            "address": ks.address,
            "address_bech32": pqc_crypto::address_to_bech32m(&bytes, "vpt").ok(),
            "network": chain,
            "on_chain": Value::Null,
        });
        address = Some(bytes);
        network = Some(chain);
    }

    let mut node = Value::Null;
    if let Some(url) = &gui.node {
        let client = Node::new(url);
        let asked = tokio::time::timeout(STATUS_TIMEOUT, async {
            let (chain_id, height, _) = client.status().await?;
            let account = match &address {
                Some(address) => Some(client.account_summary(address, height).await?),
                None => None,
            };
            anyhow::Ok((chain_id, height, account))
        })
        .await;
        match asked {
            Ok(Ok((chain_id, height, account))) => {
                let chain = String::from_utf8_lossy(&chain_id).into_owned();
                node = json!({
                    "url": url,
                    "reachable": true,
                    "network": chain,
                    "height": height,
                    "same_network": network.as_deref().is_none_or(|n| n == chain),
                });
                network.get_or_insert(chain);
                if let Some(account) = account {
                    wallet["on_chain"] = match account {
                        None => json!(false),
                        Some(summary) => {
                            let (cosign, from) = match summary.cosign {
                                CosignKey::Missing => ("missing", None),
                                CosignKey::Pending { valid_from_height } => {
                                    ("pending", Some(valid_from_height))
                                }
                                CosignKey::Active => ("active", None),
                            };
                            wallet["balance"] = json!(summary.balance);
                            wallet["second_signature"] = json!(cosign);
                            wallet["second_signature_from_height"] = json!(from);
                            json!(true)
                        }
                    };
                }
            }
            Ok(Err(_)) | Err(_) => {
                node = json!({ "url": url, "reachable": false });
            }
        }
    }
    let page_known =
        gui.base_url.is_some() || network.as_deref().and_then(known_base_url).is_some();
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "network": network,
        "node": node,
        "wallet": wallet,
        "faucet": gui.faucet,
        "max_upload_bytes": gui.max_upload,
        "wait_secs": gui.wait_secs,
        "qr_available": page_known,
        "evidence_dir": gui.evidence_dir.display().to_string(),
    })))
}

// ── Upload ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct UploadQuery {
    #[serde(default)]
    name: String,
}

/// POST /api/upload?name=<file name> — the body is the file. It is written
/// to disk as it arrives, never held whole in memory, and stopped at the
/// limit. Answers with an id and the SHA3-384 of what was written.
async fn handle_upload(
    State(gui): State<SharedGui>,
    Query(query): Query<UploadQuery>,
    request: Request,
) -> ApiResult {
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > gui.max_upload) {
        return Err(ApiError::too_large(gui.max_upload));
    }
    let name = safe_name(&query.name);
    let (id, dir) = gui.new_dir("up").map_err(|e| explain(&e))?;
    let path = dir.join(&name);
    let written = write_body(request.into_body(), &path, gui.max_upload).await;
    let size = match written {
        Ok(size) if size > 0 => size,
        Ok(_) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(ApiError::bad_request(
                "Il file è vuoto.",
                "The file is empty.",
            ));
        }
        Err(error) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(error);
        }
    };
    let hashed = path.clone();
    let digest = blocking(move || fingerprint_file(&hashed, FingerprintAlg::Sha3_384)).await?;
    let digest = hex::encode(digest);
    gui.inner.lock().await.uploads.insert(
        id.clone(),
        Upload {
            path,
            name: name.clone(),
        },
    );
    Ok(Json(json!({
        "id": id,
        "name": name,
        "size": size,
        "digest": digest,
        "digest_alg": FingerprintAlg::Sha3_384.name(),
    })))
}

/// Write a request body to `path` piece by piece. Stops, and says so, past
/// `limit` bytes.
async fn write_body(body: Body, path: &Path, limit: u64) -> Result<u64, ApiError> {
    let mut body = body;
    let mut file = std::fs::File::create(path).map_err(internal)?;
    let mut total = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| {
            ApiError::bad_request(
                "L'invio del file si è interrotto.",
                "The upload was cut short.",
            )
        })?;
        if let Ok(data) = frame.into_data() {
            total = total.saturating_add(data.len() as u64);
            if total > limit {
                return Err(ApiError::too_large(limit));
            }
            file.write_all(&data).map_err(internal)?;
        }
    }
    file.flush().map_err(internal)?;
    Ok(total)
}

async fn upload_of(gui: &SharedGui, id: &str) -> Result<(PathBuf, String, String), ApiError> {
    let inner = gui.inner.lock().await;
    let upload = inner.uploads.get(id).ok_or_else(|| {
        ApiError::not_found(
            "Il file non è più disponibile: sceglilo di nuovo.",
            "The file is no longer available: choose it again.",
        )
    })?;
    Ok((upload.path.clone(), upload.name.clone(), id.to_string()))
}

// ── Seal ────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct PrepareBody {
    files: Vec<String>,
}

/// POST /api/seal/prepare — build the attestation of the files and price
/// it. Nothing is signed and nothing is sent: the page shows the cost and
/// asks.
async fn handle_seal_prepare(State(gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: PrepareBody = read_json(request.into_body()).await?;
    let keystore = path_text(gui.keystore.as_ref().ok_or_else(ApiError::no_wallet)?)?;
    let node = gui.node.clone().ok_or_else(ApiError::no_node)?;
    if body.files.is_empty() || body.files.len() > MAX_DOCUMENTS {
        return Err(ApiError::bad_request(
            "Scegli da 1 a 1024 file.",
            "Choose 1 to 1024 files.",
        ));
    }
    let mut chosen = Vec::with_capacity(body.files.len());
    for id in &body.files {
        chosen.push(upload_of(&gui, id).await?);
    }
    let (job_id, dir) = gui.new_dir("seal").map_err(|e| explain(&e))?;

    let mut req = AttestLtRequest::new(&keystore);
    req.node_url = Some(node);
    let paths: Vec<PathBuf> = chosen.iter().map(|(path, _, _)| path.clone()).collect();
    let batch_dir = dir.join("batch");
    let mut batch_root = None;
    if let [single] = paths.as_slice() {
        req.file = Some(path_text(single)?);
    } else {
        // Several files: one batch, as `pqcd batch build` makes it.
        let (out, files) = (batch_dir.clone(), paths.clone());
        let root = blocking(move || build_batch(&out, &files, FingerprintAlg::Sha3_384)).await?;
        batch_root = Some(hex::encode(root));
        req.batch_path = Some(path_text(&batch_dir.join(BATCH_FILE))?);
    }
    let prepared = attest_lt_prepare(req).await.map_err(|e| explain(&e))?;

    let width = paths.len().saturating_sub(1).to_string().len();
    let mut documents = Vec::with_capacity(paths.len());
    for (index, (path, name, _)) in chosen.into_iter().enumerate() {
        let hashed = path.clone();
        let digest = blocking(move || fingerprint_file(&hashed, FingerprintAlg::Sha3_384)).await?;
        let proof = batch_root.as_ref().map(|_| {
            batch_dir
                .join(PROOFS_DIR)
                .join(proof_file_name(index, width, &name))
        });
        documents.push(SealDocument {
            name,
            path,
            digest: hex::encode(digest),
            proof,
            evidence: None,
        });
    }
    let fee = prepared.fee();
    let balance = prepared.balance().to_string();
    let answer = json!({
        "job": job_id,
        "network": prepared.chain_name(),
        "fee": fee.to_string(),
        "balance": balance,
        "enough": balance.parse::<u128>().is_ok_and(|have| have >= u128::from(fee)),
        "fingerprint": hex::encode(prepared.fingerprint()),
        "fingerprint_alg": prepared.fingerprint_alg().name(),
        "batch_root": batch_root,
        "documents": documents_json(&documents),
    });
    gui.inner.lock().await.seals.insert(
        job_id,
        Arc::new(Mutex::new(SealJob {
            dir,
            documents,
            prepared: Some(prepared),
            sent: None,
            outcome: None,
        })),
    );
    Ok(Json(answer))
}

fn documents_json(documents: &[SealDocument]) -> Vec<Value> {
    documents
        .iter()
        .enumerate()
        .map(|(index, doc)| {
            json!({
                "index": index,
                "name": doc.name,
                "digest": doc.digest,
                "pdf": doc.name.to_ascii_lowercase().ends_with(".pdf"),
                "evidence_ready": doc.evidence.is_some(),
            })
        })
        .collect()
}

async fn seal_of(gui: &SharedGui, id: &str) -> Result<Arc<Mutex<SealJob>>, ApiError> {
    gui.inner
        .lock()
        .await
        .seals
        .get(id)
        .cloned()
        .ok_or_else(|| {
            ApiError::not_found(
                "Questo sigillo non è più in memoria: il programma è stato riavviato?",
                "This seal is no longer in memory: was the program started again?",
            )
        })
}

#[derive(Deserialize)]
struct ConfirmBody {
    job: String,
    passphrase: Secret,
}

/// POST /api/seal/confirm — the person agreed to the cost and typed the
/// passphrase: sign twice and submit. The passphrase is used here and wiped.
async fn handle_seal_confirm(State(gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: ConfirmBody = read_json(request.into_body()).await?;
    let job = seal_of(&gui, &body.job).await?;
    let mut job = job.lock().await;
    let Some(prepared) = job.prepared.as_ref() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "already_sent",
            "Questo sigillo è già stato inviato.",
            "This seal was already sent.",
        ));
    };
    let submitted = prepared
        .sign_and_submit(&body.passphrase.0)
        .await
        .map_err(|e| explain(&e))?;
    drop(body);
    let attestation_id = hex::encode(submitted.tx_hash);
    job.prepared = None;
    job.sent = Some(SentSeal {
        node: submitted.node,
        tx_hash: submitted.tx_hash,
        chain_name: submitted.chain_name,
    });
    Ok(Json(json!({ "attestation_id": attestation_id })))
}

#[derive(Deserialize)]
struct JobBody {
    job: String,
}

fn evidence_file_name(index: usize, name: &str) -> String {
    format!("{index:04}-{}.evidence.json", header_name(name))
}

/// POST /api/seal/result — where a sent seal stands. `waiting`: not in a
/// block yet. `proof_pending`: in a block, the node cannot give its evidence
/// yet (it needs the next block). `done`: the evidence of every document was
/// fetched, checked offline against the document, and kept.
async fn handle_seal_result(State(gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: JobBody = read_json(request.into_body()).await?;
    let job = seal_of(&gui, &body.job).await?;
    let mut job = job.lock().await;
    let Some(sent) = job.sent.as_ref() else {
        return Err(ApiError::bad_request(
            "Questo sigillo non è ancora stato inviato.",
            "This seal was not sent yet.",
        ));
    };
    let (tx_hash, chain_name) = (sent.tx_hash, sent.chain_name.clone());
    let attestation_id = hex::encode(tx_hash);
    if job.outcome.is_none() {
        if !sent
            .node
            .wait_for(&tx_hash, 0)
            .await
            .map_err(|e| explain(&e))?
        {
            return Ok(Json(
                json!({ "state": "waiting", "attestation_id": attestation_id }),
            ));
        }
        let node_url = gui.node.clone().ok_or_else(ApiError::no_node)?;
        // The evidence of the attestation is one for all its documents; a
        // node needs the block after the attestation's to build it.
        let fetched = match fetch_evidence(&node_url, &tx_hash).await {
            Ok(evidence) => evidence,
            Err(error) => {
                return Ok(Json(json!({
                    "state": "proof_pending",
                    "attestation_id": attestation_id,
                    "detail": format!("{error:#}"),
                })))
            }
        };
        if job.documents.len() > 1 {
            let dir = job.dir.join("batch");
            let chain = chain_name.clone();
            blocking(move || stamp_batch(&dir, &chain, &tx_hash)).await?;
        }
        let evidence_dir = job.dir.join("evidence");
        std::fs::create_dir_all(&evidence_dir).map_err(internal)?;
        let _ = super::private_dir(&gui.evidence_dir);
        let mut first: Option<Report> = None;
        for index in 0..job.documents.len() {
            let Some(doc) = job.documents.get(index) else {
                continue;
            };
            let proof = match &doc.proof {
                Some(path) => Some(read_batch_proof(path).map_err(|e| explain(&e))?),
                None => None,
            };
            // The node is not trusted: what it sent is verified before it is
            // kept, and then once more the way a reader will, against the
            // document itself.
            let (evidence, _) = check_fetched(fetched.clone(), proof).map_err(|e| explain(&e))?;
            let file_name = evidence_file_name(index, &doc.name);
            let target = evidence_dir.join(&file_name);
            std::fs::write(&target, evidence_text(&evidence).map_err(|e| explain(&e))?)
                .map_err(internal)?;
            let args = VerifyArgs {
                evidence: target.clone(),
                file: Some(doc.path.clone()),
                genesis: gui.genesis.clone(),
                ..VerifyArgs::default()
            };
            let report = match blocking_verify(args).await? {
                Ok(report) => report,
                Err(failure) => {
                    let _ = std::fs::remove_file(&target);
                    return Err(internal(format!(
                        "the evidence the node sent does not cover the document: {failure}"
                    )));
                }
            };
            // A copy outside the files of this run, which are removed.
            let kept = gui.evidence_dir.join(format!(
                "{}-{file_name}",
                attestation_id.get(..16).unwrap_or(&attestation_id)
            ));
            let _ = std::fs::copy(&target, kept);
            first.get_or_insert(report);
            if let Some(doc) = job.documents.get_mut(index) {
                doc.evidence = Some(target);
            }
        }
        let report = first.ok_or_else(|| internal("the seal has no document"))?;
        job.outcome = Some(SealOutcome {
            height: report.block.height,
            time_utc: unix_seconds_utc(report.block.timestamp_unix_seconds),
            anchor_unverified: anchor_unverified(&report),
        });
    }
    let outcome = job
        .outcome
        .clone()
        .ok_or_else(|| internal("the seal has no outcome"))?;
    Ok(Json(json!({
        "state": "done",
        "attestation_id": attestation_id,
        "network": chain_name,
        "height": outcome.height,
        "time_utc": outcome.time_utc,
        "anchor_unverified": outcome.anchor_unverified,
        "documents": documents_json(&job.documents),
        "kept_in": gui.evidence_dir.display().to_string(),
    })))
}

/// `run_verify` off the request threads. The outer error is this program's,
/// the inner one is the verdict of the verifier.
async fn blocking_verify(args: VerifyArgs) -> Result<Result<Report, VerifyError>, ApiError> {
    let outcome = tokio::task::spawn_blocking(move || run_verify(&args))
        .await
        .map_err(|_| internal("the verification was interrupted"))?;
    Ok(match outcome {
        Ok(report) => Ok(report),
        Err(VerifyFailure::Usage(error)) => return Err(explain(&error)),
        Err(VerifyFailure::Check(error)) => Err(error),
    })
}

fn attachment(content_type: &'static str, name: &str, bytes: Vec<u8>) -> Response {
    let disposition = format!("attachment; filename=\"{}\"", header_name(name));
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_str(&disposition)
                    .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
            ),
        ],
        bytes,
    )
        .into_response()
}

/// GET /api/seal/{job}/{index}/{what} — what a finished seal offers for one
/// document: `evidence` (the evidence file), `stamped.pdf` (the PDF with the
/// QR, `pqcd print stamp`), `qr.svg` and `qr.png` (`pqcd print qr`).
async fn handle_seal_download(
    State(gui): State<SharedGui>,
    AxumPath((job_id, index, what)): AxumPath<(String, usize, String)>,
) -> Result<Response, ApiError> {
    let job = seal_of(&gui, &job_id).await?;
    let job = job.lock().await;
    let doc = job
        .documents
        .get(index)
        .ok_or_else(|| ApiError::not_found("Documento non trovato.", "No such document."))?;
    let evidence = doc.evidence.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "not_ready",
            "La prova di questo documento non è ancora pronta.",
            "The evidence of this document is not ready yet.",
        )
    })?;
    let stem = doc
        .name
        .rsplit_once('.')
        .map_or(doc.name.as_str(), |(stem, _)| stem)
        .to_string();
    let out_dir = job.dir.join("out");
    std::fs::create_dir_all(&out_dir).map_err(internal)?;
    let original = doc.path.clone();
    let base_url = gui.base_url.clone();
    match what.as_str() {
        "evidence" => {
            let bytes = std::fs::read(&evidence).map_err(internal)?;
            Ok(attachment(
                "application/json",
                &format!("{}.evidence.json", doc.name),
                bytes,
            ))
        }
        "stamped.pdf" => {
            let out = out_dir.join(format!("{index:04}-stamped.pdf"));
            let _ = std::fs::remove_file(&out);
            let args = StampArgs {
                original,
                evidence,
                out: out.clone(),
                options: StampOptions::default(),
                ecc: Ecc::default(),
                base_url,
                text: true,
            };
            blocking(move || run_stamp(&args)).await?;
            let bytes = std::fs::read(&out).map_err(internal)?;
            Ok(attachment(
                "application/pdf",
                &format!("{stem}-qr.pdf"),
                bytes,
            ))
        }
        "qr.svg" | "qr.png" => {
            let png = what == "qr.png";
            let extension = if png { "png" } else { "svg" };
            let out = out_dir.join(format!("{index:04}-qr.{extension}"));
            let args = QrArgs {
                evidence,
                document: None,
                file: Some(original),
                out: out.clone(),
                size_mm: StampOptions::default().size_mm,
                ecc: Ecc::default(),
                base_url,
            };
            blocking(move || run_qr(&args)).await?;
            let bytes = std::fs::read(&out).map_err(internal)?;
            Ok(attachment(
                if png { "image/png" } else { "image/svg+xml" },
                &format!("{stem}-qr.{extension}"),
                bytes,
            ))
        }
        _ => Err(ApiError::not_found("Non trovato.", "Not found.")),
    }
}

// ── Verify ──────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct VerifyBody {
    file: String,
    #[serde(default)]
    evidence: Option<String>,
    /// The identifier of a seal (64 hex characters), or the address a QR
    /// carries.
    #[serde(default)]
    reference: Option<String>,
}

fn verdict_ok(source: &str, document: &Value, report: &Report) -> Value {
    let report_json: Value = serde_json::from_str(&report.to_json()).unwrap_or(Value::Null);
    json!({
        "verdict": "ok",
        "source": source,
        "document": document,
        "anchor_unverified": anchor_unverified(report),
        "report": report_json,
    })
}

fn verdict_fail(source: &str, document: &Value, kind: &str, detail: &str) -> Value {
    json!({
        "verdict": "fail",
        "source": source,
        "document": document,
        "failure": { "kind": kind, "detail": detail },
    })
}

/// `document`: the file is not the one the seal covers. `evidence`: the
/// evidence itself does not hold.
fn failure_kind(error: &VerifyError) -> &'static str {
    if error.check == Check::DocumentFingerprint {
        "document"
    } else {
        "evidence"
    }
}

fn verdict_of_failure(source: &str, document: &Value, error: &VerifyError) -> Value {
    let mut answer = verdict_fail(source, document, failure_kind(error), &error.to_string());
    answer["failure"]["check"] = json!(error.check.name());
    answer
}

/// Evidence files kept by earlier seals that name `digest`.
fn kept_evidence_naming(dir: &Path, digest: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.filter_map(Result::ok).take(KEPT_SCAN_LIMIT) {
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        if std::fs::read_to_string(&path).is_ok_and(|text| text.contains(digest)) {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// POST /api/verify — is this file the one a seal covers?
///
/// With an evidence file: `pqcd evidence verify <evidence> --file <file>`,
/// offline. With the identifier of a seal: its evidence is asked of the node
/// and verified the same way. With the address of a QR: `pqcd print check`.
/// With the file alone: the evidence files this program kept are looked
/// through for one that names the file.
async fn handle_verify(State(gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: VerifyBody = read_json(request.into_body()).await?;
    let (file, name, _) = upload_of(&gui, &body.file).await?;
    let hashed = file.clone();
    let digest =
        hex::encode(blocking(move || fingerprint_file(&hashed, FingerprintAlg::Sha3_384)).await?);
    let document = json!({ "name": name, "digest": digest, "digest_alg": "sha3-384" });
    let reference = body
        .reference
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty());

    // 1. An evidence file was given: everything is checked offline.
    if let Some(id) = &body.evidence {
        let (evidence, _, _) = upload_of(&gui, id).await?;
        return verify_with_file(&gui, "evidence_file", &document, evidence, file).await;
    }

    // 2. The identifier of a seal, or the address of a QR.
    if let Some(reference) = reference {
        let is_id = reference.len() == 64 && reference.chars().all(|c| c.is_ascii_hexdigit());
        if is_id {
            let node = gui.node.clone().ok_or_else(ApiError::no_node)?;
            let mut id = [0u8; 32];
            hex::decode_to_slice(reference, &mut id).map_err(internal)?;
            let evidence = fetch_evidence(&node, &id).await.map_err(|e| explain(&e))?;
            let (_, dir) = gui.new_dir("verify").map_err(|e| explain(&e))?;
            let path = dir.join("fetched.evidence.json");
            std::fs::write(&path, evidence_text(&evidence).map_err(|e| explain(&e))?)
                .map_err(internal)?;
            return verify_with_file(&gui, "node", &document, path, file).await;
        }
        let parsed = PrintReference::parse(reference).map_err(|_| {
            ApiError::bad_request(
                "Quello che hai incollato non è né l'identificativo di un sigillo (64 caratteri) \
                 né l'indirizzo di un QR.",
                "What you pasted is neither the identifier of a seal (64 characters) nor the \
                 address of a QR.",
            )
        })?;
        // Ask the node this program was started with when there is one;
        // else the node of the address, as `pqcd print check` does.
        let api = gui.node.clone().unwrap_or_else(|| parsed.base_url.clone());
        let evidence = fetch_evidence(&api, &parsed.attestation_id)
            .await
            .map_err(|e| explain(&e))?;
        let genesis = match &gui.genesis {
            Some(path) => Some(GenesisFile::from_path(path).map_err(internal)?),
            None => None,
        };
        let outcome = blocking(move || {
            Ok(check_reference(
                &parsed,
                evidence,
                &api,
                Some(&file),
                genesis,
            ))
        })
        .await?;
        return Ok(Json(match &outcome.failure {
            None => json!({
                "verdict": "ok",
                "source": "qr",
                "document": document,
                "lines": outcome.lines,
            }),
            Some(reason) => {
                let kind = if reason.contains("is not the attested document") {
                    "document"
                } else {
                    "evidence"
                };
                let mut answer = verdict_fail("qr", &document, kind, reason);
                answer["lines"] = json!(outcome.lines);
                answer
            }
        }));
    }

    // 3. The file alone: an evidence file kept by an earlier seal names it.
    let dir = gui.evidence_dir.clone();
    let wanted = digest.clone();
    let kept = blocking(move || Ok(kept_evidence_naming(&dir, &wanted))).await?;
    let mut last_failure = None;
    for evidence in kept {
        let args = VerifyArgs {
            evidence,
            file: Some(file.clone()),
            genesis: gui.genesis.clone(),
            ..VerifyArgs::default()
        };
        match blocking_verify(args).await? {
            Ok(report) => {
                return Ok(Json(
                    with_live_status(&gui, verdict_ok("kept_evidence", &document, &report)).await,
                ))
            }
            Err(error) => last_failure = Some(error),
        }
    }
    Ok(Json(match last_failure {
        Some(error) => verdict_of_failure("kept_evidence", &document, &error),
        None => json!({ "verdict": "unknown", "document": document }),
    }))
}

async fn verify_with_file(
    gui: &SharedGui,
    source: &str,
    document: &Value,
    evidence: PathBuf,
    file: PathBuf,
) -> ApiResult {
    // Not an evidence file at all: say that, not "the file changed".
    let readable = std::fs::read(&evidence)
        .ok()
        .is_some_and(|bytes| parse_evidence(&bytes).is_ok());
    if !readable {
        return Ok(Json(verdict_fail(
            source,
            document,
            "not_evidence",
            "the second file is not an evidence file (viper-evidence-v1)",
        )));
    }
    let args = VerifyArgs {
        evidence,
        file: Some(file),
        genesis: gui.genesis.clone(),
        ..VerifyArgs::default()
    };
    Ok(Json(match blocking_verify(args).await? {
        Ok(report) => with_live_status(gui, verdict_ok(source, document, &report)).await,
        Err(error) => verdict_of_failure(source, document, &error),
    }))
}

/// An evidence file says what the chain held at one block. When a node is
/// at hand, add what it holds now (a seal may have been revoked since).
async fn with_live_status(gui: &SharedGui, mut answer: Value) -> Value {
    let (Some(node), Some(id)) = (
        gui.node.as_deref(),
        answer["report"]["attestation"]["attestation_id"]
            .as_str()
            .map(str::to_string),
    ) else {
        return answer;
    };
    let asked = tokio::time::timeout(
        STATUS_TIMEOUT,
        Node::new(node).get_json(&format!("/v1/attestations/{id}")),
    )
    .await;
    answer["now"] = match asked {
        Ok(Ok(Some(record))) => {
            let record = record.get("data").unwrap_or(&record);
            json!({ "found": true, "status": record["status"].as_str() })
        }
        Ok(Ok(None)) => json!({ "found": false }),
        _ => Value::Null,
    };
    answer
}

// ── Wallet ──────────────────────────────────────────────────────────────────

/// POST /api/wallet/faucet — ask the faucet for test coins
/// (`pqcd wallet faucet`). Only the public key leaves the machine.
async fn handle_wallet_faucet(State(gui): State<SharedGui>) -> ApiResult {
    let (_, ks) = keystore_of(&gui)?;
    let url = gui.faucet.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "no_faucet",
            "Questo programma non conosce il distributore di monete di prova di questa rete. Va \
             avviato con «--faucet <indirizzo>».",
            "This program does not know the faucet of test coins of this network. Start it \
             with \"--faucet <address>\".",
        )
    })?;
    let answer = faucet_request(&ks, &url).await.map_err(|e| explain(&e))?;
    Ok(Json(json!({
        "received": answer["amount_venom"].as_str(),
        "balance": answer["balance_venom"].as_str(),
    })))
}

#[derive(Deserialize)]
struct PassphraseBody {
    passphrase: Secret,
}

/// POST /api/wallet/prepare — give the account its second signature
/// (`pqcd wallet lt-key-add`), once.
async fn handle_wallet_prepare(State(gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: PassphraseBody = read_json(request.into_body()).await?;
    let keystore = path_text(gui.keystore.as_ref().ok_or_else(ApiError::no_wallet)?)?;
    let node_url = gui.node.clone().ok_or_else(ApiError::no_node)?;
    let outcome = lt_key_add_submit(KeyAddRequest {
        hybrid: false,
        keystore,
        node_url,
        activate_in_blocks: None,
        fee_override: None,
        passphrase: Some(body.passphrase.0),
    })
    .await
    .map_err(|e| explain(&e))?;
    Ok(Json(match outcome {
        KeyAddOutcome::Existing {
            status,
            valid_from_height,
            ..
        } => json!({
            "state": "existing",
            "status": status,
            "valid_from_height": valid_from_height,
        }),
        KeyAddOutcome::Submitted {
            valid_from_height,
            height,
            fee,
            tx_hash,
            ..
        } => json!({
            "state": "submitted",
            "valid_from_height": valid_from_height,
            "height": height,
            "fee": fee.to_string(),
            "tx_hash": hex::encode(tx_hash),
        }),
    }))
}

// ── Renew ───────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct ScanBody {
    folder: String,
    #[serde(default)]
    out: Option<String>,
    #[serde(default)]
    eu_trust: bool,
}

/// A folder on this computer, as the person typed it.
fn typed_folder(text: &str) -> Result<PathBuf, ApiError> {
    let path = PathBuf::from(text.trim());
    if !path.is_absolute() {
        return Err(ApiError::bad_request(
            "Scrivi il percorso completo della cartella (per esempio /home/nome/Documenti/atti).",
            "Write the full path of the folder (for example /home/name/Documents/deeds).",
        ));
    }
    Ok(path)
}

/// POST /api/renew/scan — `pqcd renew scan <folder> --out <package>`, with
/// `--eu-trust` when asked. Reads the folder, writes the package, describes
/// every signature found.
async fn handle_renew_scan(State(_gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: ScanBody = read_json(request.into_body()).await?;
    let folder = typed_folder(&body.folder)?;
    if !folder.is_dir() {
        return Err(ApiError::not_found(
            "Questa cartella non esiste su questo computer.",
            "This folder does not exist on this computer.",
        ));
    }
    let out = match body.out.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        Some(text) => typed_folder(text)?,
        None => {
            // Beside the folder, never inside it.
            let name = folder
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "archive".to_string());
            folder.with_file_name(format!("{name}-viper-renewal"))
        }
    };
    let mut req = ScanRequest::new(vec![folder.clone()], out.clone());
    req.eu_trust = body.eu_trust;
    let manifest = scan_package(req).await.map_err(|e| explain(&e))?;
    let (objects, documents) = manifest_counts(&manifest);
    let signatures: Vec<Value> = signature_summaries(&manifest)
        .into_iter()
        .map(|s| {
            json!({
                "path": s.path,
                "algorithm": s.algorithm,
                "family": s.family,
                "quantum_vulnerable": s.quantum_vulnerable,
                "signer": s.signer,
                "check": s.check,
                "trust_class": s.trust_class,
                "trust_detail": s.trust_detail,
                "trust_line": s.trust_line,
            })
        })
        .collect();
    Ok(Json(json!({
        "package": out.display().to_string(),
        "folder": folder.display().to_string(),
        "generation": manifest.generation,
        "objects": objects,
        "documents": documents,
        "batch_root": manifest.batch_root,
        "eu_trust": manifest.trust.as_ref().map(|record| json!({
            "mode": record.mode,
            "checked_at": record.checked_at,
        })),
        "signatures": signatures,
    })))
}

#[derive(Deserialize)]
struct AnchorBody {
    package: String,
    passphrase: Secret,
}

/// POST /api/renew/anchor — `pqcd renew anchor <package> --wallet <keystore>
/// --node <url>`: one long-lived attestation over the whole package, and one
/// checked evidence file per document written into it.
async fn handle_renew_anchor(State(gui): State<SharedGui>, request: Request) -> ApiResult {
    let body: AnchorBody = read_json(request.into_body()).await?;
    let keystore = path_text(gui.keystore.as_ref().ok_or_else(ApiError::no_wallet)?)?;
    let node_url = gui.node.clone().ok_or_else(ApiError::no_node)?;
    let args = AnchorArgs {
        package: typed_folder(&body.package)?,
        node_url,
        wallet: Some(keystore),
        root: None,
        wait_secs: gui.wait_secs,
        fee: None,
        resubmit: false,
        refresh: false,
        passphrase: Some(body.passphrase.0),
    };
    let outcome = anchor_package(&args).await.map_err(|e| explain(&e))?;
    Ok(Json(json!({
        "network": outcome.chain_id,
        "attestation_id": outcome.attestation_id,
        "height": outcome.report.block.height,
        "time_utc": unix_seconds_utc(outcome.report.block.timestamp_unix_seconds),
        "anchor_unverified": anchor_unverified(&outcome.report),
        "evidence_written": outcome.written,
        "evidence_kept": outcome.kept,
        "evidence_dir": outcome.evidence_dir.display().to_string(),
        "package": outcome.package_dir.display().to_string(),
    })))
}
