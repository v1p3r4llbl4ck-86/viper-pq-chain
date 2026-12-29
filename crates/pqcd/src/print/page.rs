// SPDX-License-Identifier: BUSL-1.1
//! The verification page a node serves at `GET /v/{attestation_id}`
//! (`specs/print-qr.md`, "The page").
//!
//! One self-contained HTML document: its style and its script are inside
//! it, it loads nothing from anywhere else, it sets no cookie. The content
//! security policy names the script and the style by their SHA-256 hash, so
//! nothing else runs, not even an inline handler.

use std::sync::LazyLock;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use sha2::{Digest, Sha256};

const TEMPLATE: &str = include_str!("page/verify.html");
const STYLE: &str = include_str!("page/verify.css");
/// The script of the page. Its first half is pure functions that
/// `tools/print-qr/test-verify-js.mjs` runs under Node.
/// The typefaces come first: one script, one hash.
pub const SCRIPT: &str = concat!(
    include_str!("../page_fonts/fonts.js"),
    include_str!("page/verify.js")
);

/// The only addresses of another origin the page names: the pages that
/// verify a seal in the browser. They are links the reader may follow, never
/// something the page loads (the policy forbids every load but `'self'`).
pub const OUTBOUND_LINKS: [&str; 2] = [
    "https://albertogalassi.it/progetti/viper-pq-chain/verifica/",
    "https://albertogalassi.it/en/projects/viper-pq-chain/verify/",
];

/// The page with its [`OUTBOUND_LINKS`] taken out, for the checks that no
/// other absolute address is left in it.
pub fn without_outbound_links(page: &str) -> String {
    OUTBOUND_LINKS
        .iter()
        .fold(page.to_owned(), |text, link| text.replace(link, ""))
}
const BODY_OK: &str = include_str!("page/body-ok.html");
const BODY_NOT_FOUND: &str = include_str!("page/body-notfound.html");
const BODY_BAD_ID: &str = include_str!("page/body-badid.html");

/// Language of the page as served. A button on the page switches it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    #[default]
    It,
    En,
}

impl Lang {
    pub const fn code(self) -> &'static str {
        match self {
            Self::It => "it",
            Self::En => "en",
        }
    }

    /// The language a browser asks for: the first of Italian and English in
    /// its `Accept-Language`, by quality then by position. Italian when it
    /// names neither.
    pub fn from_accept_language(header: Option<&str>) -> Self {
        let mut best: Option<(f32, Self)> = None;
        for item in header.unwrap_or("").split(',') {
            let mut parts = item.trim().split(';');
            let tag = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            let lang = match tag.split('-').next() {
                Some("it") => Self::It,
                Some("en") => Self::En,
                _ => continue,
            };
            let quality = parts
                .find_map(|part| part.trim().strip_prefix("q="))
                .and_then(|q| q.trim().parse::<f32>().ok())
                .unwrap_or(1.0);
            if quality > 0.0 && best.is_none_or(|(q, _)| quality > q) {
                best = Some((quality, lang));
            }
        }
        best.map(|(_, lang)| lang).unwrap_or_default()
    }
}

/// What the page is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// The attestation is in the state of the node: the page loads its
    /// evidence and compares.
    Attestation,
    /// A well-formed id the node has no attestation for.
    NotFound,
    /// Not an attestation id.
    BadId,
}

impl View {
    const fn name(self) -> &'static str {
        match self {
            Self::Attestation => "ok",
            Self::NotFound => "notfound",
            Self::BadId => "badid",
        }
    }
}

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

/// The `Content-Security-Policy` of the page: nothing but its own script
/// and style, named by hash, and requests to the node that served it.
pub fn content_security_policy() -> &'static str {
    &CSP
}

/// The page, in one piece.
pub fn render(view: View, lang: Lang) -> String {
    let body = match view {
        View::Attestation => BODY_OK,
        View::NotFound => BODY_NOT_FOUND,
        View::BadId => BODY_BAD_ID,
    };
    // The style and the script go in last and whole: the policy is the hash
    // of exactly these bytes.
    TEMPLATE
        .replace("{{LANG}}", lang.code())
        .replace("{{VIEW}}", view.name())
        .replace("{{BODY}}", body)
        .replace("{{STYLE}}", STYLE)
        .replace("{{SCRIPT}}", SCRIPT)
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
        for view in [View::Attestation, View::NotFound, View::BadId] {
            let page = render(view, Lang::It);
            let script = between(&page, "<script>", "</script>");
            let style = between(&page, "<style>", "</style>");
            let csp = content_security_policy();
            assert!(csp.contains(&format!("script-src {};", sha256_source(script))));
            assert!(csp.contains(&format!("style-src {};", sha256_source(style))));
            // One script, one style, and nothing a strict policy would stop.
            assert_eq!(page.matches("<script").count(), 1);
            assert_eq!(page.matches("<style").count(), 1);
            assert!(!page.contains(" style=\""), "inline style attribute");
            for handler in [" onclick=", " onload=", " onerror=", "javascript:"] {
                assert!(!page.contains(handler), "{handler}");
            }
            assert!(!page.contains("{{"), "a placeholder was left in the page");
        }
        let csp = content_security_policy();
        assert!(csp.starts_with("default-src 'none';"));
        assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
        assert!(csp.contains("connect-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn the_page_loads_nothing_from_elsewhere() {
        let page = render(View::Attestation, Lang::It);
        // Each outbound link is named once, in the script, and is only ever
        // the target of a link the reader follows.
        for link in OUTBOUND_LINKS {
            assert_eq!(SCRIPT.matches(link).count(), 1, "{link}");
        }
        assert!(!SCRIPT.contains("fetch(\"http") && !SCRIPT.contains("fetch('http"));
        let page = without_outbound_links(&page);
        // No other address of another origin anywhere: the SVG icons are
        // inline HTML and need no XML namespace.
        for needle in [
            "http://", "https://", "//cdn", "<link", "<img", "<iframe", "@import", "url(",
        ] {
            assert!(!page.contains(needle), "{needle}");
        }
        assert!(!SCRIPT.contains("</script"));
        assert!(!SCRIPT.contains("document.cookie") && !SCRIPT.contains("localStorage"));
        // The script never builds markup from data.
        assert!(!SCRIPT.contains("innerHTML") && !SCRIPT.contains("eval("));
    }

    #[test]
    fn the_page_says_its_limits_in_both_languages() {
        let page = render(View::Attestation, Lang::En);
        assert!(page.contains("<html lang=\"en\" data-view=\"ok\">"));
        for needle in [
            "non sia una fotocopia",
            "is not a photocopy",
            "carta che non è mai stata digitale",
            "paper that was never digital",
            "Il file non viene caricato",
            "The file is not uploaded",
            "Non controlla:",
            "It does not check:",
            "pqcd evidence verify",
            "pqcd print check",
        ] {
            assert!(page.contains(needle), "{needle}");
        }
        assert!(render(View::NotFound, Lang::It).contains("data-view=\"notfound\""));
        assert!(render(View::BadId, Lang::It).contains("64 caratteri esadecimali"));
    }

    #[test]
    fn icons_are_svg_and_there_is_no_emoji() {
        for view in [View::Attestation, View::NotFound, View::BadId] {
            let page = render(view, Lang::It);
            assert!(page.contains("<svg"));
            assert!(
                !page
                    .chars()
                    .any(|c| (c as u32) >= 0x1F000 || (0x2600..0x27C0).contains(&(c as u32))),
                "an emoji in the page"
            );
        }
    }

    #[test]
    fn the_language_follows_the_browser_and_defaults_to_italian() {
        let lang = Lang::from_accept_language;
        assert_eq!(lang(None), Lang::It);
        assert_eq!(lang(Some("")), Lang::It);
        assert_eq!(lang(Some("it-IT,it;q=0.9,en;q=0.8")), Lang::It);
        assert_eq!(lang(Some("en-US,en;q=0.9")), Lang::En);
        assert_eq!(lang(Some("de-DE,de;q=0.9,en;q=0.5")), Lang::En);
        assert_eq!(lang(Some("de,fr;q=0.8")), Lang::It);
        assert_eq!(lang(Some("it;q=0.3, en;q=0.7")), Lang::En);
        assert_eq!(lang(Some("en;q=0, it;q=0.1")), Lang::It);
        assert_eq!(lang(Some("*")), Lang::It);
    }
}
