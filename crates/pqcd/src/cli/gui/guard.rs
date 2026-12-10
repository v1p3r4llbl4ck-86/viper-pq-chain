// SPDX-License-Identifier: BUSL-1.1
//! Who may talk to `pqcd gui`.
//!
//! The page is served on the loopback address, which every program and every
//! web page open on this computer can reach. Three checks, on every request,
//! before anything else runs:
//!
//! 1. `Host` is this loopback address and port. A page of another site that
//!    makes its name resolve to 127.0.0.1 (DNS rebinding) sends its own name.
//! 2. `Origin`, when the browser sends one, is this origin, and
//!    `Sec-Fetch-Site`, when it sends one, is not `cross-site`. A page of
//!    another site cannot make this one act (CSRF).
//! 3. Every route but the page itself needs the token of this run as
//!    `Authorization: Bearer`. The token is in the fragment of the address
//!    printed at start (`/#t=<token>`): a fragment is never sent in a
//!    request, so the token is in no request line and no `Referer`. The page
//!    reads it, keeps it in `sessionStorage` (kept apart by origin, port
//!    included) and takes it out of the address bar.
//!
//! There is no cookie: cookies are not kept apart by port, so a browser
//! would hand one to any other program listening on 127.0.0.1 (ADR-087).
//! The page itself is the same for everyone and holds no secret.
//!
//! The token is compared in constant time.

use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};

use super::{page, SharedGui};

/// Why a request is turned away before it reaches a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// `Host` is missing or is not this loopback address and port.
    Host,
    /// `Origin` or `Sec-Fetch-Site` says another site sent the request.
    Origin,
    /// No token, or a wrong one.
    Secret,
}

/// Equal or not, in a time that does not depend on where they differ: both
/// are hashed, and every byte of the two digests is compared.
pub(crate) fn same_secret(given: &str, expected: &str) -> bool {
    let given = Sha256::digest(given.as_bytes());
    let expected = Sha256::digest(expected.as_bytes());
    given
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn header_text<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// The two names of this origin a browser may use.
fn local_hosts(port: u16) -> [String; 2] {
    [format!("127.0.0.1:{port}"), format!("localhost:{port}")]
}

/// Checks 1 and 2: the request was sent to this address, by this origin.
pub(crate) fn check_source(headers: &HeaderMap, port: u16) -> Result<(), Refusal> {
    let hosts = local_hosts(port);
    // Exactly one Host, and it is ours.
    let mut host_values = headers.get_all(header::HOST).iter();
    let host = host_values
        .next()
        .and_then(|value| value.to_str().ok())
        .ok_or(Refusal::Host)?;
    if host_values.next().is_some() || !hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
        return Err(Refusal::Host);
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = origin.to_str().map_err(|_| Refusal::Origin)?;
        let ours = hosts
            .iter()
            .any(|h| origin.eq_ignore_ascii_case(&format!("http://{h}")));
        if !ours {
            return Err(Refusal::Origin);
        }
    }
    if let Some(site) = header_text(headers, &HeaderName::from_static("sec-fetch-site")) {
        // `none`: the person typed the address or followed a bookmark.
        if !matches!(site, "same-origin" | "none") {
            return Err(Refusal::Origin);
        }
    }
    Ok(())
}

/// Check 3: the token of this run, as a bearer.
pub(crate) fn has_secret(headers: &HeaderMap, token: &str) -> bool {
    header_text(headers, &header::AUTHORIZATION)
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|bearer| same_secret(bearer.trim(), token))
}

/// Headers every answer carries: nothing is cached, nothing is framed,
/// nothing is sniffed, no address leaks in a referrer.
fn harden(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        // Anything that is not the page runs nothing and loads nothing.
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
}

fn refuse(refusal: Refusal, wants_page: bool) -> Response {
    let (status, text) = match refusal {
        Refusal::Host => (
            StatusCode::FORBIDDEN,
            "This address is not the one this program answers to.",
        ),
        Refusal::Origin => (
            StatusCode::FORBIDDEN,
            "This request comes from another site and was refused.",
        ),
        Refusal::Secret => (
            StatusCode::UNAUTHORIZED,
            "Open the address that `pqcd gui` printed when it started: it carries the key of \
             this session. / Apri l'indirizzo che `pqcd gui` ha scritto all'avvio: contiene la \
             chiave di questa sessione.",
        ),
    };
    let mut response = if wants_page {
        (
            status,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            text,
        )
            .into_response()
    } else {
        (
            status,
            axum::Json(serde_json::json!({
                "error": { "code": "refused", "en": text, "it": text }
            })),
        )
            .into_response()
    };
    harden(&mut response);
    response
}

/// The gate in front of every route.
pub(crate) async fn guard(State(gui): State<SharedGui>, request: Request, next: Next) -> Response {
    let headers = request.headers();
    let is_root = request.uri().path() == "/";
    if let Err(refusal) = check_source(headers, gui.port) {
        return refuse(refusal, is_root);
    }
    // The page holds no secret and can do nothing without the token, which
    // it reads from the fragment of its own address.
    let is_page = is_root && request.method() == Method::GET;
    if !is_page && !has_secret(headers, &gui.token) {
        return refuse(Refusal::Secret, false);
    }
    let mut response = next.run(request).await;
    harden(&mut response);
    response
}

/// The page itself, with its own content security policy.
pub(crate) fn page_response(lang: pqcd::print::page::Lang) -> Response {
    let csp = HeaderValue::from_str(page::content_security_policy())
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"));
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_SECURITY_POLICY, csp),
            (
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
            ),
            (header::VARY, HeaderValue::from_static("Accept-Language")),
        ],
        page::render(lang),
    )
        .into_response()
}
