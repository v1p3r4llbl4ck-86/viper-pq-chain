// SPDX-License-Identifier: BUSL-1.1
//! `pqcd gui` without a node: who may talk to it, how much it accepts, what
//! it says of a good file and of a changed one, and that a passphrase never
//! comes back. The seal against a running node is `tests/gui_e2e.rs`.

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use pqc_types::transaction::MsgType;
use serde_json::{json, Value};
use tower::ServiceExt as _;
use viper_evidence::testing::{self, Scenario, TxSpec};

use super::guard::{check_source, has_secret, same_secret, Refusal};
use super::plain::explain;
use super::*;

const PORT: u16 = 45_678;

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pqcd-gui-test-{tag}-{}-{}",
            std::process::id(),
            random_hex().expect("random")
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn gui_with(dir: &Dir, change: impl FnOnce(&mut GuiConfig)) -> SharedGui {
    let mut config = GuiConfig {
        evidence_dir: Some(dir.0.join("kept")),
        ..GuiConfig::default()
    };
    change(&mut config);
    Arc::new(Gui::new(config, PORT).expect("gui"))
}

fn host() -> String {
    format!("127.0.0.1:{PORT}")
}

/// A request as the page sends it: right host, right origin, the token.
fn request(gui: &SharedGui, method: Method, uri: &str, body: Body) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, host())
        .header(header::ORIGIN, format!("http://{}", host()))
        .header(header::AUTHORIZATION, format!("Bearer {}", gui.token))
        .body(body)
        .expect("request")
}

async fn send(gui: &SharedGui, request: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = api::router(gui.clone())
        .oneshot(request)
        .await
        .expect("response");
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.expect("body").to_bytes().to_vec();
    (parts.status, parts.headers, bytes)
}

async fn send_json(gui: &SharedGui, request: Request<Body>) -> (StatusCode, Value) {
    let (status, _, bytes) = send(gui, request).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn upload(gui: &SharedGui, name: &str, bytes: &[u8]) -> Value {
    let (status, json) = send_json(
        gui,
        request(
            gui,
            Method::POST,
            &format!("/api/upload?name={name}"),
            Body::from(bytes.to_vec()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    json
}

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            header::HeaderName::from_bytes(name.as_bytes()).expect("name"),
            HeaderValue::from_str(value).expect("value"),
        );
    }
    map
}

// ── Command line ────────────────────────────────────────────────────────────

fn args(rest: &[&str]) -> Vec<String> {
    ["pqcd", "gui"]
        .iter()
        .chain(rest)
        .map(|s| (*s).to_string())
        .collect()
}

#[test]
fn the_command_line_is_read() {
    let config = parse_args(&args(&[])).expect("defaults");
    assert_eq!(config, GuiConfig::default());
    assert_eq!(config.port, 0);
    assert!(config.open);
    assert_eq!(config.max_upload, 512 * 1024 * 1024);

    let config = parse_args(&args(&[
        "wallet.json",
        "--node",
        "http://127.0.0.1:26657/",
        "--port",
        "8123",
        "--no-open",
        "--max-upload-mib",
        "2",
        "--base-url",
        "https://verify.example.org",
    ]))
    .expect("flags");
    assert_eq!(config.keystore, Some(PathBuf::from("wallet.json")));
    assert_eq!(config.node.as_deref(), Some("http://127.0.0.1:26657"));
    assert_eq!(config.port, 8123);
    assert!(!config.open);
    assert_eq!(config.max_upload, 2 * 1024 * 1024);

    assert!(parse_args(&args(&["--port", "seventy"])).is_err());
    assert!(parse_args(&args(&["--max-upload-mib", "0"])).is_err());
    assert!(parse_args(&args(&["--listen", "0.0.0.0"])).is_err());
    assert!(parse_args(&args(&["a.json", "b.json"])).is_err());
}

// ── Who may talk to it ──────────────────────────────────────────────────────

#[test]
fn secrets_are_compared_whole() {
    assert!(same_secret("abc", "abc"));
    assert!(!same_secret("abc", "abd"));
    assert!(!same_secret("abc", "abcd"));
    assert!(!same_secret("", "abc"));
}

#[test]
fn only_this_address_and_this_origin() {
    let ours = host();
    assert_eq!(check_source(&headers(&[("host", &ours)]), PORT), Ok(()));
    assert_eq!(
        check_source(&headers(&[("host", &format!("localhost:{PORT}"))]), PORT),
        Ok(())
    );
    // No Host, another name (DNS rebinding), another port, two of them.
    assert_eq!(check_source(&headers(&[]), PORT), Err(Refusal::Host));
    for other in [
        "evil.example",
        "evil.example:45678",
        "127.0.0.1",
        "127.0.0.1:1",
        "127.0.0.1.evil.example:45678",
    ] {
        assert_eq!(
            check_source(&headers(&[("host", other)]), PORT),
            Err(Refusal::Host),
            "{other}"
        );
    }
    assert_eq!(
        check_source(&headers(&[("host", &ours), ("host", &ours)]), PORT),
        Err(Refusal::Host)
    );
    // Another site asking (CSRF): by its Origin, or by what the browser says.
    let same = format!("http://{ours}");
    assert_eq!(
        check_source(&headers(&[("host", &ours), ("origin", &same)]), PORT),
        Ok(())
    );
    for origin in [
        "https://evil.example",
        "http://127.0.0.1:1",
        "null",
        &format!("https://{ours}"),
    ] {
        assert_eq!(
            check_source(&headers(&[("host", &ours), ("origin", origin)]), PORT),
            Err(Refusal::Origin),
            "{origin}"
        );
    }
    for site in ["cross-site", "same-site"] {
        assert_eq!(
            check_source(&headers(&[("host", &ours), ("sec-fetch-site", site)]), PORT),
            Err(Refusal::Origin)
        );
    }
    assert_eq!(
        check_source(
            &headers(&[("host", &ours), ("sec-fetch-site", "same-origin")]),
            PORT
        ),
        Ok(())
    );
}

#[test]
fn the_token_as_a_bearer_and_nothing_else() {
    assert!(has_secret(
        &headers(&[("authorization", "Bearer token")]),
        "token"
    ));
    assert!(!has_secret(
        &headers(&[("authorization", "Bearer token2")]),
        "token"
    ));
    assert!(!has_secret(
        &headers(&[("authorization", "Basic token")]),
        "token"
    ));
    // A cookie is not a key: any program on 127.0.0.1 would receive it.
    assert!(!has_secret(
        &headers(&[("cookie", "viper_gui_45678=token; t=token")]),
        "token"
    ));
    assert!(!has_secret(&headers(&[]), "token"));
}

#[tokio::test]
async fn nothing_but_the_page_answers_without_the_token() {
    let dir = Dir::new("token");
    let gui = gui_with(&dir, |_| {});
    let plain = |method: Method, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, host())
            .body(Body::empty())
            .expect("request")
    };

    // The address the program prints carries the token where no request
    // carries it.
    assert_eq!(
        gui.url(),
        format!("http://127.0.0.1:{PORT}/#t={}", gui.token)
    );
    assert_eq!(gui.token.len(), 64);

    // Every route of the program: refused without the token, with a wrong
    // one, with the token in the address, with the token as a cookie.
    for (method, uri) in [
        (Method::GET, "/api/status"),
        (Method::POST, "/api/upload?name=a.txt"),
        (Method::POST, "/api/seal/prepare"),
        (Method::POST, "/api/seal/confirm"),
        (Method::POST, "/api/seal/result"),
        (Method::GET, "/api/seal/00/0/evidence"),
        (Method::POST, "/api/verify"),
        (Method::POST, "/api/wallet/faucet"),
        (Method::POST, "/api/wallet/prepare"),
        (Method::POST, "/api/renew/scan"),
        (Method::POST, "/api/renew/anchor"),
        (Method::POST, "/"),
        (Method::GET, "/anything"),
    ] {
        let (status, _, _) = send(&gui, plain(method.clone(), uri)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        let mut wrong = plain(method.clone(), uri);
        wrong.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer 0000"),
        );
        let (status, _, _) = send(&gui, wrong).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        let mut cookie = plain(method.clone(), uri);
        cookie.headers_mut().insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("t={}", gui.token)).expect("cookie"),
        );
        let (status, _, _) = send(&gui, cookie).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
    let in_query = plain(Method::GET, &format!("/api/status?t={}", gui.token));
    let (status, _, _) = send(&gui, in_query).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // The page is the same for everyone: no secret in it, no cookie with it,
    // and a policy that names its script.
    let (status, headers, body) = send(&gui, plain(Method::GET, "/")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::SET_COOKIE).is_none());
    let page = String::from_utf8(body).expect("utf-8");
    assert!(page.contains("id=\"tab-seal\"") && page.contains("id=\"tab-verify\""));
    assert!(!page.contains(&gui.token));
    let csp = headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("csp");
    assert_eq!(csp, page::content_security_policy());
    assert!(csp.starts_with("default-src 'none'; script-src 'sha256-"));
    assert!(csp.contains("connect-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("unsafe"));
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    // No inline handler, nothing loaded from another address.
    assert!(!page.contains(" onclick=") && !page.contains("src=\"http"));

    // With the token as a bearer, as the page and a script send it.
    let mut scripted = plain(Method::GET, "/api/status");
    scripted.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", gui.token)).expect("bearer"),
    );
    let (status, json) = send_json(&gui, scripted).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["wallet"], Value::Null);
    assert_eq!(json["max_upload_bytes"], 512 * 1024 * 1024);
}

#[tokio::test]
async fn another_host_or_another_origin_is_refused_even_with_the_token() {
    let dir = Dir::new("origin");
    let gui = gui_with(&dir, |_| {});

    let mut rebound = request(&gui, Method::GET, "/api/status", Body::empty());
    rebound
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("evil.example:45678"));
    let (status, _, _) = send(&gui, rebound).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut forged = request(&gui, Method::POST, "/api/wallet/faucet", Body::from("{}"));
    forged.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    let (status, _, _) = send(&gui, forged).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A link on another site does not even get the page.
    let cross = Request::builder()
        .uri("/")
        .header(header::HOST, host())
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .expect("request");
    let (status, _, _) = send(&gui, cross).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

// ── Uploads ─────────────────────────────────────────────────────────────────

#[test]
fn a_file_name_stays_one_file_name() {
    assert_eq!(api::safe_name("atto.pdf"), "atto.pdf");
    assert_eq!(api::safe_name("../../etc/passwd"), "passwd");
    assert_eq!(api::safe_name("C:\\Users\\a\\atto più.pdf"), "atto più.pdf");
    assert_eq!(api::safe_name(".."), "document");
    assert_eq!(api::safe_name("a/"), "document");
    assert_eq!(api::safe_name("a\u{0}b\n.txt"), "ab.txt");
    assert_eq!(api::safe_name(&"x".repeat(500)).len(), 120);
}

#[tokio::test]
async fn an_upload_is_hashed_and_stopped_at_the_limit() {
    use sha3::Digest as _;
    let dir = Dir::new("upload");
    let gui = gui_with(&dir, |config| config.max_upload = 4096);

    let content = vec![7u8; 4096];
    let json = upload(&gui, "exact.bin", &content).await;
    assert_eq!(json["size"], 4096);
    assert_eq!(
        json["digest"],
        hex::encode(sha3::Sha3_384::digest(&content))
    );
    assert_eq!(json["digest_alg"], "sha3-384");
    let id = json["id"].as_str().expect("id").to_string();
    let stored = gui.inner.lock().await.uploads[&id].path.clone();
    assert!(stored.starts_with(&gui.work));
    assert_eq!(std::fs::read(&stored).expect("stored"), content);

    // One byte more, with and without a declared length.
    let over = vec![7u8; 4097];
    let (status, json) = send_json(
        &gui,
        request(
            &gui,
            Method::POST,
            "/api/upload?name=a",
            Body::from(over.clone()),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json["error"]["code"], "too_large");
    let mut declared = request(&gui, Method::POST, "/api/upload?name=a", Body::empty());
    declared.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_static("999999999999"),
    );
    let (status, _) = send_json(&gui, declared).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // What was refused is not left on disk.
    let kept = std::fs::read_dir(gui.work.join("up")).expect("dir").count();
    assert_eq!(kept, 1);

    // An empty file is not a document.
    let (status, _) = send_json(
        &gui,
        request(&gui, Method::POST, "/api/upload?name=a", Body::empty()),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A request that is not a file is small.
    let (status, json) = send_json(
        &gui,
        request(
            &gui,
            Method::POST,
            "/api/verify",
            Body::from(vec![b' '; 70 * 1024]),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{json}");
    let _ = std::fs::remove_dir_all(&gui.work);
}

// ── Verify ──────────────────────────────────────────────────────────────────

/// Evidence of a long-lived attestation of the document with these bytes.
fn evidence_json(document: &[u8]) -> Vec<u8> {
    use sha3::Digest as _;
    let evidence = testing::build(&Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
            object: None,
            relations: false,
            fingerprint: Some(sha3::Sha3_384::digest(document).to_vec()),
        },
        ..Scenario::default()
    });
    serde_json::to_vec(&evidence).expect("evidence")
}

async fn verify(gui: &SharedGui, body: Value) -> (StatusCode, Value) {
    send_json(
        gui,
        request(
            gui,
            Method::POST,
            "/api/verify",
            Body::from(body.to_string()),
        ),
    )
    .await
}

#[tokio::test]
async fn a_good_file_verifies_and_a_changed_one_does_not() {
    let dir = Dir::new("verify");
    let gui = gui_with(&dir, |_| {});
    let document = b"I leave the house to my daughter.\n".to_vec();
    let evidence = upload(&gui, "deed.evidence.json", &evidence_json(&document)).await;
    let good = upload(&gui, "deed.txt", &document).await;

    let (status, json) = verify(
        &gui,
        json!({ "file": good["id"], "evidence": evidence["id"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["verdict"], "ok", "{json}");
    assert_eq!(json["source"], "evidence_file");
    assert_eq!(json["report"]["document_matched"], true);
    assert_eq!(json["report"]["attestation"]["status"], "active");
    assert_eq!(json["report"]["keys"].as_array().map(Vec::len), Some(2));
    // The limits the command prints travel with the verdict; and this
    // network is one the build does not know, which is said.
    assert!(!json["report"]["trust_limits"]
        .as_array()
        .expect("limits")
        .is_empty());
    assert_eq!(json["anchor_unverified"], true);

    // One byte changed.
    let mut changed = document.clone();
    changed[3] ^= 0x01;
    let tampered = upload(&gui, "deed.txt", &changed).await;
    let (status, json) = verify(
        &gui,
        json!({ "file": tampered["id"], "evidence": evidence["id"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["verdict"], "fail", "{json}");
    assert_eq!(json["failure"]["kind"], "document");
    assert_eq!(json["failure"]["check"], "document.fingerprint");
    assert!(json.get("report").is_none());

    // The evidence changed instead: it does not hold, whatever the file.
    let mut broken: Value = serde_json::from_slice(&evidence_json(&document)).expect("json");
    let id = broken["attestation_id"].as_str().expect("id").to_string();
    broken["attestation_id"] =
        json!(id.replace(&id[..2], if &id[..2] == "00" { "11" } else { "00" }));
    let broken = upload(&gui, "broken.evidence.json", broken.to_string().as_bytes()).await;
    let (_, json) = verify(
        &gui,
        json!({ "file": good["id"], "evidence": broken["id"] }),
    )
    .await;
    assert_eq!(json["verdict"], "fail", "{json}");
    assert_eq!(json["failure"]["kind"], "evidence");

    // Something that is not an evidence file.
    let (_, json) = verify(&gui, json!({ "file": good["id"], "evidence": good["id"] })).await;
    assert_eq!(json["failure"]["kind"], "not_evidence", "{json}");

    // The file alone, with nothing kept about it: no verdict either way.
    let (_, json) = verify(&gui, json!({ "file": good["id"] })).await;
    assert_eq!(json["verdict"], "unknown", "{json}");

    // Kept evidence that names the file is found by the file alone; the
    // changed file still has no evidence.
    std::fs::create_dir_all(&gui.evidence_dir).expect("kept");
    std::fs::write(
        gui.evidence_dir.join("x.evidence.json"),
        evidence_json(&document),
    )
    .expect("kept");
    let (_, json) = verify(&gui, json!({ "file": good["id"] })).await;
    assert_eq!(json["verdict"], "ok", "{json}");
    assert_eq!(json["source"], "kept_evidence");
    let (_, json) = verify(&gui, json!({ "file": tampered["id"] })).await;
    assert_eq!(json["verdict"], "unknown", "{json}");

    // An identifier needs a node, and this run has none.
    let (status, json) = verify(
        &gui,
        json!({ "file": good["id"], "reference": "ab".repeat(32) }),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(json["error"]["code"], "no_node");
    let (status, _) = verify(&gui, json!({ "file": good["id"], "reference": "hello" })).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let _ = std::fs::remove_dir_all(&gui.work);
}

// ── The passphrase ──────────────────────────────────────────────────────────

const PASSPHRASE: &str = "correct horse battery staple 7391";

#[tokio::test]
async fn a_passphrase_never_comes_back() {
    let dir = Dir::new("secret");
    let (keystore, _) =
        pqcd::wallet::Keystore::create(b"viper-gui-test", pqc_crypto::AlgId::MlDsa65, PASSPHRASE)
            .expect("keystore");
    let path = dir.0.join("wallet.json");
    keystore.save(&path).expect("save");
    // A node that is not there: every call fails after the keystore is read.
    let gui = gui_with(&dir, |config| {
        config.keystore = Some(path.clone());
        config.node = Some("http://127.0.0.1:9".to_string());
    });

    let cases = [
        ("/api/wallet/prepare", json!({ "passphrase": PASSPHRASE })),
        (
            "/api/seal/confirm",
            json!({ "job": "none", "passphrase": PASSPHRASE }),
        ),
        (
            "/api/renew/anchor",
            json!({ "package": "/nonexistent/package", "passphrase": PASSPHRASE }),
        ),
        // Bodies that do not parse: the answer must not quote them.
        ("/api/wallet/prepare", json!({ "passphrase": [PASSPHRASE] })),
        ("/api/seal/confirm", json!({ "passphrase": PASSPHRASE })),
        ("/api/renew/anchor", json!([PASSPHRASE])),
    ];
    for (uri, body) in cases {
        let (status, _, bytes) = send(
            &gui,
            request(&gui, Method::POST, uri, Body::from(body.to_string())),
        )
        .await;
        let text = String::from_utf8_lossy(&bytes);
        assert!(!status.is_success(), "{uri}: {text}");
        assert!(!text.contains(PASSPHRASE), "{uri}: {text}");
        assert!(!text.contains("horse"), "{uri}: {text}");
        let json: Value = serde_json::from_slice(&bytes).expect("an error in JSON");
        assert!(json["error"]["it"].is_string() && json["error"]["en"].is_string());
    }
    let _ = std::fs::remove_dir_all(&gui.work);
}

// ── Plain words ─────────────────────────────────────────────────────────────

#[test]
fn errors_of_the_commands_are_said_in_plain_words() {
    let cases = [
        (
            "invalid passphrase (decryption authentication failed)",
            "wrong_passphrase",
        ),
        (
            "the account has no SLH-DSA-SHAKE-192s key: run `pqcd wallet lt-key-add` first",
            "needs_key",
        ),
        (
            "the co-signing key becomes active at height 12 (now 10): wait and retry",
            "key_pending",
        ),
        (
            "this account does not exist on the node yet: fund it first (faucet)",
            "no_account",
        ),
        (
            "failed to reach node at http://127.0.0.1:9/v1/status",
            "node_unreachable",
        ),
        (
            "a.pdf and b.pdf have the same content: a batch lists a document once",
            "duplicate_document",
        ),
        ("something nobody foresaw", "failed"),
    ];
    for (text, code) in cases {
        let error = explain(&anyhow::anyhow!("{text}"));
        assert_eq!(error.code, code, "{text}");
        assert!(!error.it.is_empty() && !error.en.is_empty());
        // The sentence is for a person: no command, no backtrace.
        assert!(!error.en.contains("pqcd wallet lt-key-add") && !error.en.contains("stack"));
        assert_eq!(error.detail.as_deref(), Some(text));
    }
    // The chain of an error is kept in the detail, on one line.
    let chained = anyhow::anyhow!("connection refused").context("failed to reach node at X");
    let error = explain(&chained);
    assert_eq!(error.code, "node_unreachable");
    assert_eq!(
        error.detail.as_deref(),
        Some("failed to reach node at X: connection refused")
    );
}

// ── The page ────────────────────────────────────────────────────────────────

#[test]
fn the_page_is_one_document_in_two_languages() {
    use pqcd::print::page::Lang;
    let it = page::render(Lang::It);
    let en = page::render(Lang::En);
    assert!(it.contains("<html lang=\"it\">") && en.contains("<html lang=\"en\">"));
    for page in [&it, &en] {
        assert!(!page.contains("{{"), "a placeholder was left in the page");
        // Nothing loaded from anywhere: no link, no script or image address.
        for needle in ["<link", "<script src", "<iframe", "@import", "url("] {
            assert!(!page.contains(needle), "{needle}");
        }
        // Both languages are in it, and what a seal does not prove is said.
        assert!(page.contains("Che cosa non prova") && page.contains("What it does not prove"));
        assert!(page.contains(page::SCRIPT));
    }
    // Icons are drawn, not typed: no emoji in the page.
    let emoji = it
        .chars()
        .any(|c| matches!(u32::from(c), 0x1F000..=0x1FAFF | 0x2600..=0x27BF | 0xFE0F));
    assert!(!emoji);
}

#[test]
fn folders_left_by_a_killed_run_are_swept_and_the_others_kept() {
    use super::{process_mark, sweep_left_behind, OWNER_FILE};
    let temp = std::env::temp_dir().join(format!("pqcd-gui-sweep-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).expect("temp");
    let dir = |name: &str| {
        let path = temp.join(name);
        std::fs::create_dir_all(path.join("up")).expect("dir");
        std::fs::write(path.join("up").join("file"), b"x").expect("file");
        path
    };
    let mine = dir("pqcd-gui-mine");
    // A run that is alive: this process.
    let alive = dir("pqcd-gui-alive");
    // A run whose process is gone, and one whose PID now belongs to a
    // process that started at another time.
    let dead = dir("pqcd-gui-dead");
    std::fs::write(dead.join(OWNER_FILE), "4194000 1").expect("owner");
    let reused = dir("pqcd-gui-reused");
    std::fs::write(reused.join(OWNER_FILE), format!("{} 1", std::process::id())).expect("owner");
    // v0.16.0 wrote no owner file: kept while recent, removed when old.
    let recent = dir("pqcd-gui-recent");
    let old = dir("pqcd-gui-old");
    let two_days_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 86_400);
    std::fs::File::open(&old)
        .and_then(|f| f.set_modified(two_days_ago))
        .expect("mtime");
    // Not runs: another name, a file, a link with the prefix.
    let other = dir("something-else");
    std::fs::write(temp.join("pqcd-gui-file"), b"x").expect("file");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&other, temp.join("pqcd-gui-link")).expect("link");

    let Some(mark) = process_mark(std::process::id()) else {
        // A system that cannot tell whether a process runs removes only
        // what is old.
        assert_eq!(sweep_left_behind(&temp, &mine), 1);
        let _ = std::fs::remove_dir_all(&temp);
        return;
    };
    std::fs::write(alive.join(OWNER_FILE), mark).expect("owner");

    assert_eq!(sweep_left_behind(&temp, &mine), 3);
    for kept in [&mine, &alive, &recent, &other] {
        assert!(kept.join("up").join("file").exists(), "{}", kept.display());
    }
    for gone in [&dead, &reused, &old] {
        assert!(!gone.exists(), "{}", gone.display());
    }
    assert!(temp.join("pqcd-gui-file").exists());
    assert!(other.exists());
    // Nothing left to remove the second time.
    assert_eq!(sweep_left_behind(&temp, &mine), 0);
    let _ = std::fs::remove_dir_all(&temp);
}
