// SPDX-License-Identifier: BUSL-1.1
//! `pqcd scitt serve`: the SCRAPI endpoints and the checkpoints.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use ciborium::value::Value;
use serde::Deserialize;
use viper_evidence::{DocumentCheck, GenesisFile, VerifyOptions};
use viper_export::{cose, receipt, Signer};
use zeroize::Zeroizing;

use super::log::{Checkpoint, Log};
use super::{admit, checkpoint_fingerprint, receipt_for, unix_now, Policy, Refusal};
use crate::cli::evidence::fetch_evidence;
use crate::cli::export::WalletSigner;
use crate::cli::wallet::long_term::{attest_lt_submit, read_passphrase, AttestLtRequest};

/// The largest request body read: an exported statement carries its
/// evidence file (a few hundred kB).
const MAX_BODY: usize = 4 * 1024 * 1024;

/// RFC 9290 concise problem details, as SCRAPI asks.
const PROBLEM_MEDIA_TYPE: &str = "application/concise-problem-details+cbor";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    listen: String,
    issuer: String,
    data_dir: PathBuf,
    wallet: String,
    node: String,
    #[serde(default)]
    trusted_issuers: Vec<String>,
    #[serde(default = "default_checkpoint_every")]
    checkpoint_every_secs: u64,
    #[serde(default)]
    genesis: Option<PathBuf>,
}

fn default_checkpoint_every() -> u64 {
    300
}

struct Service {
    log: Mutex<Log>,
    signer: WalletSigner,
    issuer: String,
    policy: Policy,
}

type Shared = Arc<Service>;

fn verify_options(genesis: Option<&Path>) -> Result<VerifyOptions> {
    Ok(VerifyOptions {
        genesis: match genesis {
            Some(path) => Some(
                GenesisFile::from_path(path)
                    .map_err(|e| anyhow!("genesis {}: {e}", path.display()))?,
            ),
            None => None,
        },
        ..VerifyOptions::default()
    })
}

pub(super) async fn cmd_serve(args: &[String]) -> Result<()> {
    let path = args.get(3).context(super::SCITT_USAGE)?;
    let config: Config =
        serde_json::from_slice(&std::fs::read(path).with_context(|| format!("reading {path}"))?)
            .with_context(|| format!("{path}: not a service configuration"))?;
    if config.checkpoint_every_secs < 30 {
        bail!("checkpoint_every_secs below 30: each checkpoint is a transaction");
    }
    let mut trusted_issuers = Vec::new();
    for k in &config.trusted_issuers {
        trusted_issuers
            .push(hex::decode(k).with_context(|| format!("trusted issuer {k}: not hex"))?);
    }
    let passphrase = Zeroizing::new(read_passphrase()?);
    let signer = WalletSigner::open_with(&config.wallet, &passphrase)?;
    let options = verify_options(config.genesis.as_deref())?;
    let log = Log::open(&config.data_dir)?;
    tracing::info!(
        target: "pqcd::scitt",
        entries = log.size(),
        checkpoints = log.checkpoints().len(),
        issuer = %config.issuer,
        "transparency service: log opened"
    );
    let service = Arc::new(Service {
        log: Mutex::new(log),
        signer,
        issuer: config.issuer.clone(),
        policy: Policy {
            trusted_issuers,
            options: options.clone(),
        },
    });

    let checkpoints = tokio::spawn(checkpoint_loop(
        service.clone(),
        config.wallet.clone(),
        config.node.clone(),
        passphrase,
        options,
        Duration::from_secs(config.checkpoint_every_secs),
    ));

    let app = Router::new()
        .route("/.well-known/scitt-keys", get(keys))
        .route("/entries", post(register))
        .route("/entries/{id}", get(entry))
        .route("/checkpoints", get(checkpoints_list))
        .route("/checkpoints/{size}/evidence", get(checkpoint_evidence))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(service);
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .with_context(|| format!("listening on {}", config.listen))?;
    println!(
        "SCITT transparency service on {} (issuer {})",
        config.listen, config.issuer
    );
    let served = axum::serve(listener, app).await;
    checkpoints.abort();
    served.context("the HTTP server stopped")
}

fn problem(status: StatusCode, title: &str, detail: &str) -> Response {
    let mut body = Vec::new();
    let _ = ciborium::ser::into_writer(
        &Value::Map(vec![
            (Value::Integer((-1).into()), Value::Text(title.to_string())),
            (Value::Integer((-2).into()), Value::Text(detail.to_string())),
        ]),
        &mut body,
    );
    (status, [(header::CONTENT_TYPE, PROBLEM_MEDIA_TYPE)], body).into_response()
}

fn cose_response(status: StatusCode, location: Option<String>, body: Vec<u8>) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        receipt::MEDIA_TYPE
            .parse()
            .unwrap_or(header::HeaderValue::from_static("application/cose")),
    );
    if let Some(l) = location.and_then(|l| l.parse().ok()) {
        headers.insert(header::LOCATION, l);
    }
    (status, headers, body).into_response()
}

fn internal(e: &anyhow::Error) -> Response {
    tracing::warn!(target: "pqcd::scitt", error = %format!("{e:#}"), "request failed");
    problem(
        StatusCode::INTERNAL_SERVER_ERROR,
        "Internal error",
        "the service could not answer",
    )
}

/// `GET /.well-known/scitt-keys`: the COSE Key Set of the service.
async fn keys(State(s): State<Shared>) -> Response {
    let Some(alg) = cose::cose_alg(s.signer.alg_id()) else {
        return internal(&anyhow!("the service key is not ML-DSA"));
    };
    let pk = s.signer.public_key();
    let key = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(7.into())),
        (
            Value::Integer(2.into()),
            Value::Bytes(cose::cose_key_thumbprint(alg, pk).to_vec()),
        ),
        (Value::Integer(3.into()), Value::Integer(alg.into())),
        (Value::Integer((-1).into()), Value::Bytes(pk.to_vec())),
    ]);
    let mut body = Vec::new();
    let _ = ciborium::ser::into_writer(&Value::Array(vec![key]), &mut body);
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/cbor")],
        body,
    )
        .into_response()
}

/// `POST /entries`: register a signed statement, answer its receipt.
async fn register(State(s): State<Shared>, headers: HeaderMap, body: Bytes) -> Response {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.starts_with("application/cose") {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Unsupported media type",
            "send the signed statement as application/cose",
        );
    }
    let statement = body.to_vec();
    let service = s.clone();
    // Checking an exported statement verifies its evidence: off the async
    // threads.
    let admitted = tokio::task::spawn_blocking(move || {
        admit(&statement, &service.policy).map(|e| (e, statement))
    })
    .await;
    let (entry, statement) = match admitted {
        Ok(Ok(x)) => x,
        Ok(Err(Refusal { title, detail })) => {
            return problem(StatusCode::BAD_REQUEST, title, &detail)
        }
        Err(e) => return internal(&anyhow!("registration task: {e}")),
    };
    let answer = (|| -> Result<(u64, bool, Vec<u8>)> {
        let mut log = s.log.lock().map_err(|_| anyhow!("log lock poisoned"))?;
        let (index, new) = log.append(&entry, &statement)?;
        let r = receipt_for(&log, index, &s.signer, &s.issuer, unix_now())?;
        Ok((index, new, r))
    })();
    match answer {
        Ok((index, new, r)) => {
            let leaf = viper_export::merkle::leaf_hash(&entry);
            tracing::info!(target: "pqcd::scitt", index, new, entry = %hex::encode(leaf), "statement registered");
            cose_response(
                StatusCode::CREATED,
                Some(format!(
                    "{}/entries/{}",
                    s.issuer.trim_end_matches('/'),
                    hex::encode(leaf)
                )),
                r,
            )
        }
        Err(e) => internal(&e),
    }
}

fn parse_entry_id(id: &str) -> Option<[u8; 32]> {
    hex::decode(id).ok()?.try_into().ok()
}

/// `GET /entries/{id}`: the receipt of an entry, at the newest checkpoint
/// that holds it.
async fn entry(State(s): State<Shared>, UrlPath(id): UrlPath<String>) -> Response {
    let Some(leaf) = parse_entry_id(&id) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "Bad entry id",
            "an entry id is 64 hex characters",
        );
    };
    let answer = (|| -> Result<Option<Vec<u8>>> {
        let log = s.log.lock().map_err(|_| anyhow!("log lock poisoned"))?;
        let Some(index) = log.index_of(&leaf) else {
            return Ok(None);
        };
        Ok(Some(receipt_for(
            &log,
            index,
            &s.signer,
            &s.issuer,
            unix_now(),
        )?))
    })();
    match answer {
        Ok(Some(r)) => cose_response(StatusCode::OK, None, r),
        Ok(None) => problem(
            StatusCode::NOT_FOUND,
            "Not found",
            "no such entry in this log",
        ),
        Err(e) => internal(&e),
    }
}

/// `GET /checkpoints`: the roots attested on the chain, as JSON.
async fn checkpoints_list(State(s): State<Shared>) -> Response {
    let list = match s.log.lock() {
        Ok(log) => log.checkpoints().to_vec(),
        Err(_) => return internal(&anyhow!("log lock poisoned")),
    };
    (
        StatusCode::OK,
        axum::Json(serde_json::json!({
            "issuer": s.issuer,
            "format": super::CHECKPOINT_FORMAT,
            "checkpoints": list,
        })),
    )
        .into_response()
}

/// `GET /checkpoints/{size}/evidence`: the evidence file of a checkpoint.
async fn checkpoint_evidence(State(s): State<Shared>, UrlPath(size): UrlPath<u64>) -> Response {
    let path = match s.log.lock() {
        Ok(log) => log.evidence_path(size),
        Err(_) => return internal(&anyhow!("log lock poisoned")),
    };
    match tokio::fs::read(&path).await {
        Ok(b) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            b,
        )
            .into_response(),
        Err(_) => problem(
            StatusCode::NOT_FOUND,
            "Not found",
            "no checkpoint of that size",
        ),
    }
}

async fn checkpoint_loop(
    s: Shared,
    wallet: String,
    node: String,
    passphrase: Zeroizing<String>,
    options: VerifyOptions,
    every: Duration,
) {
    loop {
        tokio::time::sleep(every).await;
        if let Err(e) = checkpoint_once(&s, &wallet, &node, &passphrase, &options).await {
            tracing::warn!(target: "pqcd::scitt", error = %format!("{e:#}"), "checkpoint not made; retrying at the next round");
        }
    }
}

async fn checkpoint_once(
    s: &Shared,
    wallet: &str,
    node: &str,
    passphrase: &Zeroizing<String>,
    options: &VerifyOptions,
) -> Result<()> {
    let (size, root) = {
        let log = s.log.lock().map_err(|_| anyhow!("log lock poisoned"))?;
        let size = log.size();
        let last = log.checkpoints().last().map_or(0, |c| c.tree_size);
        if size == 0 || size <= last {
            return Ok(());
        }
        (size, log.root_at(size).context("root")?)
    };
    let fingerprint = checkpoint_fingerprint(&s.issuer, size, &root);
    let mut request = AttestLtRequest::new(wallet);
    request.node_url = Some(node.to_string());
    request.fingerprint_hex = Some(hex::encode(fingerprint));
    request.passphrase = Some(passphrase.clone());
    let submitted = attest_lt_submit(request).await?;
    let id = submitted.tx_hash;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let evidence = loop {
        match fetch_evidence(node, &id).await {
            Ok(e) => break e,
            Err(e) if tokio::time::Instant::now() < deadline => {
                tracing::debug!(target: "pqcd::scitt", error = %e, "evidence not ready yet");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(e) => return Err(e.context("the checkpoint was submitted but no evidence came")),
        }
    };
    let bytes = serde_json::to_vec_pretty(&evidence)?;
    let mut options = options.clone();
    options.document = Some(DocumentCheck::Fingerprint(fingerprint.to_vec()));
    let opened = viper_export::open_evidence(&bytes, None, &options)
        .map_err(|e| anyhow!("the evidence of the checkpoint does not verify: {e}"))?;
    if opened.facts.key.public_key != s.signer.public_key() {
        bail!("the checkpoint was attested by a key that is not the service key");
    }
    let checkpoint = Checkpoint {
        tree_size: size,
        root: hex::encode(root),
        attestation_id: hex::encode(id),
        attested_at: unix_now(),
    };
    s.log
        .lock()
        .map_err(|_| anyhow!("log lock poisoned"))?
        .add_checkpoint(checkpoint, &bytes)?;
    tracing::info!(target: "pqcd::scitt", tree_size = size, attestation = %hex::encode(id), "checkpoint attested on the chain");
    Ok(())
}
