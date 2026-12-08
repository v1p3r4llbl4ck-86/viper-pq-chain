// SPDX-License-Identifier: BUSL-1.1
//! `GET /v/{attestation_id}` — the page a printed QR opens
//! (`specs/print-qr.md`, ADR-084).
//!
//! The handler decides three things only: whether the id is an id, whether
//! the state has that attestation, and the language. The page does the rest
//! in the browser, from `GET /v1/evidence/{attestation_id}` on this origin.

use axum::{
    extract::{Path as AxumPath, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use pqc_types::attestation::AttestationId;

use super::SharedLiveNodeState;
use crate::print::page::{content_security_policy, render, Lang, View};

/// The page with the headers every answer of this route carries.
fn page(status: StatusCode, view: View, lang: Lang) -> Response {
    let csp = HeaderValue::from_str(content_security_policy())
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"));
    (
        status,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_SECURITY_POLICY, csp),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static("camera=(), geolocation=(), microphone=()"),
            ),
            // The answer depends on the state (404 or 200) and on the
            // language asked for: nothing in between keeps a copy.
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::VARY, HeaderValue::from_static("Accept-Language")),
        ],
        render(view, lang),
    )
        .into_response()
}

/// GET /v/:attestation_id — the verification page of a printed document.
///
/// - 200: the attestation is in the state; the page compares the digest of
///   its address with the evidence of the attestation, in the browser.
/// - 400: the id is not 64 hex characters (a page that says so).
/// - 404: no such attestation in the state (a page that says so).
///
/// It reads one record of the state and builds no evidence, so it is not
/// under the per-IP limit of `GET /v1/evidence/{attestation_id}`.
pub(super) async fn handle_verify_page(
    AxumPath(id_hex): AxumPath<String>,
    State(state): State<SharedLiveNodeState>,
    headers: HeaderMap,
) -> Response {
    let lang = Lang::from_accept_language(
        headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|value| value.to_str().ok()),
    );
    let id: Option<[u8; 32]> = (id_hex.len() == 64)
        .then(|| hex::decode(&id_hex).ok())
        .flatten()
        .and_then(|bytes| bytes.try_into().ok());
    let Some(id) = id else {
        return page(StatusCode::BAD_REQUEST, View::BadId, lang);
    };
    let known = state
        .lock()
        .await
        .state
        .get_attestation(&AttestationId(id))
        .is_some();
    if known {
        page(StatusCode::OK, View::Attestation, lang)
    } else {
        page(StatusCode::NOT_FOUND, View::NotFound, lang)
    }
}
