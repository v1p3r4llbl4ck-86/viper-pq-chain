// SPDX-License-Identifier: BUSL-1.1
//! `GET /explorer` — the block explorer a node serves (ADR-102).
//!
//! One self-contained HTML document, like the verification page of
//! `GET /v/{attestation_id}`: its style and its script are inside it, it
//! loads nothing from anywhere else and sets no cookie. The content security
//! policy names the script and the style by their SHA-256 hash, so nothing
//! else runs. The page reads the public API of the node that serves it
//! (`/v1/*`, same origin) and builds everything with DOM nodes and
//! `textContent`: no data from the chain is ever parsed as HTML.

use std::sync::LazyLock;

use axum::{
    http::{header, HeaderName, HeaderValue},
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};

const TEMPLATE: &str = include_str!("explorer/explorer.html");
const STYLE: &str = include_str!("explorer/explorer.css");
/// The typefaces, then the page: one script, one hash.
const SCRIPT: &str = concat!(
    include_str!("../page_fonts/fonts.js"),
    include_str!("explorer/explorer.js")
);

/// The only addresses of another origin the page names: the site of the
/// project and the description of the API. Links the reader may follow,
/// never something the page loads.
#[cfg(test)]
const OUTBOUND_LINKS: [&str; 3] = [
    "https://albertogalassi.it/progetti/viper-pq-chain/",
    "https://albertogalassi.it/en/projects/viper-pq-chain/",
    "https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/blob/main/docs/openapi.yaml",
];

fn sha256_source(content: &str) -> String {
    format!(
        "'sha256-{}'",
        STANDARD.encode(Sha256::digest(content.as_bytes()))
    )
}

static CSP: LazyLock<String> = LazyLock::new(|| {
    format!(
        "default-src 'none'; script-src {}; style-src {}; connect-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        sha256_source(SCRIPT),
        sha256_source(STYLE)
    )
});

/// The page, in one piece. Style and script go in last and whole: the policy
/// is the hash of exactly these bytes.
static PAGE: LazyLock<String> = LazyLock::new(|| {
    TEMPLATE
        .replace("{{STYLE}}", STYLE)
        .replace("{{SCRIPT}}", SCRIPT)
});

/// GET /explorer — the same bytes for everybody; the page picks Italian or
/// English from the browser and asks the node for the data.
pub(super) async fn handle_explorer_page() -> Response {
    let csp = HeaderValue::from_str(&CSP)
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"));
    (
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
            // The page does not change between two releases of the node.
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            ),
        ],
        PAGE.as_str(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn between<'a>(page: &'a str, open: &str, close: &str) -> &'a str {
        let start = page.find(open).unwrap() + open.len();
        let end = start + page[start..].find(close).unwrap();
        &page[start..end]
    }

    #[test]
    fn the_policy_names_exactly_the_script_and_the_style_of_the_page() {
        let page = PAGE.as_str();
        let script = between(page, "<script>", "</script>");
        let style = between(page, "<style>", "</style>");
        assert!(CSP.contains(&format!("script-src {};", sha256_source(script))));
        assert!(CSP.contains(&format!("style-src {};", sha256_source(style))));
        assert_eq!(page.matches("<script").count(), 1);
        assert_eq!(page.matches("<style").count(), 1);
        assert!(!page.contains(" style=\""), "inline style attribute");
        for handler in [" onclick=", " onload=", " onerror=", "javascript:"] {
            assert!(!page.contains(handler), "{handler}");
        }
        assert!(!page.contains("{{"), "a placeholder was left in the page");
        assert!(CSP.starts_with("default-src 'none';"));
        assert!(!CSP.contains("unsafe-inline") && !CSP.contains("unsafe-eval"));
        assert!(CSP.contains("connect-src 'self'"));
    }

    #[test]
    fn the_script_never_writes_html() {
        // Every value from the chain goes in with textContent or a text node.
        for sink in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ] {
            assert!(!SCRIPT.contains(sink), "{sink}");
        }
        // It talks only to the node that served it.
        assert!(!SCRIPT.contains("http://") && !SCRIPT.contains("https://"));
    }

    #[test]
    fn the_page_loads_nothing_from_elsewhere() {
        for link in OUTBOUND_LINKS {
            assert!(TEMPLATE.contains(&format!("href=\"{link}\"")), "{link}");
        }
        let page = OUTBOUND_LINKS
            .iter()
            .fold(PAGE.clone(), |text, link| text.replace(link, ""));
        for needle in [
            "http://", "https://", "<link", "<img", "<iframe", "@import", "url(",
        ] {
            assert!(!page.contains(needle), "{needle}");
        }
        // The typefaces need no permission of their own.
        assert!(!CSP.contains("font-src") && !CSP.contains("data:"));
        assert!(PAGE.len() < 128 * 1024, "{} bytes", PAGE.len());
    }

    #[test]
    fn the_page_says_it_is_a_test_network_with_one_operator() {
        for needle in [
            "un solo gestore",
            "a single operator",
            "Rete di prova",
            "Test network",
        ] {
            assert!(TEMPLATE.contains(needle), "{needle}");
        }
        let emoji = |c: char| (c as u32) >= 0x1F000 || (0x2600..0x27C0).contains(&(c as u32));
        assert!(!PAGE.chars().any(emoji), "an emoji in the page");
    }
}
