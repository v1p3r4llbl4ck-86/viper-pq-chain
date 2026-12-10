// SPDX-License-Identifier: BUSL-1.1
//! The page of `pqcd gui`: one self-contained HTML document, like the
//! verification page of a node (`pqcd::print::page`, ADR-084). Its style and
//! its script are inside it and it loads nothing from anywhere else. The
//! content security policy names the script and the style by their SHA-256
//! hash, so nothing else runs, not even an inline handler; requests go to
//! this origin only.

use std::sync::LazyLock;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use pqcd::print::page::Lang;
use sha2::{Digest, Sha256};

const TEMPLATE: &str = include_str!("page/gui.html");
const STYLE: &str = include_str!("page/gui.css");
pub(crate) const SCRIPT: &str = include_str!("page/gui.js");

fn sha256_source(content: &str) -> String {
    format!(
        "'sha256-{}'",
        STANDARD.encode(Sha256::digest(content.as_bytes()))
    )
}

static CSP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "default-src 'none'; script-src {}; style-src {}; connect-src 'self'; img-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        sha256_source(SCRIPT),
        sha256_source(STYLE)
    )
});

/// The `Content-Security-Policy` of the page.
pub(crate) fn content_security_policy() -> &'static str {
    &CSP
}

/// The page, in one piece.
pub(crate) fn render(lang: Lang) -> String {
    // The style and the script go in last and whole: the policy is the hash
    // of exactly these bytes.
    TEMPLATE
        .replace("{{LANG}}", lang.code())
        .replace("{{STYLE}}", STYLE)
        .replace("{{SCRIPT}}", SCRIPT)
}
