// SPDX-License-Identifier: Apache-2.0
//! Exclusive XML Canonicalization 1.0 without comments
//! (`http://www.w3.org/2001/10/xml-exc-c14n#`), for the subtree of one
//! element, optionally with one descendant element left out (the
//! enveloped-signature transform).
//!
//! That is the only canonical form the EU trusted lists use, and the only
//! one implemented. An `InclusiveNamespaces` prefix list is not supported:
//! the caller refuses a signature that names one.
//!
//! The tree comes from `roxmltree`, which resolves entities and normalises
//! attribute values and line ends as XML 1.0 says, and refuses a DTD. It does
//! not keep the prefix a name was written with, and two prefixes can be bound
//! to one namespace (the lists do that), so the prefixes are read back from
//! the source text at the position of each name.

use roxmltree::{Document, Node};

/// What a canonicalisation can fail on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C14nError(pub String);

impl std::fmt::Display for C14nError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "canonicalisation: {}", self.0)
    }
}

impl std::error::Error for C14nError {}

/// The deepest nesting of elements canonicalised. `write_element` recurses
/// once per level and the parser sets no limit of its own, so a list of
/// nothing but nested start tags would otherwise end the process on a stack
/// overflow. The EU trusted lists nest fewer than twenty levels.
pub const MAX_DEPTH: usize = 256;

/// White space as XML 1.0 defines it (production `S`). Not
/// `char::is_whitespace`: U+1680 is white space to Unicode and a name
/// character to XML, and a name cut there would give a renamed element the
/// canonical form, and so the signature, of the original.
fn is_xml_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// The qualified name of an element as written: `(prefix, local)`.
fn element_qname<'i>(
    doc: &Document<'i>,
    node: Node<'_, 'i>,
) -> Result<(&'i str, &'i str), C14nError> {
    let text = doc.input_text();
    let start = node.range().start;
    let rest = text
        .get(start + 1..)
        .filter(|_| text.as_bytes().get(start) == Some(&b'<'))
        .ok_or_else(|| C14nError("element position out of the document".to_string()))?;
    let end = rest
        .find(|c: char| is_xml_space(c) || c == '>' || c == '/')
        .ok_or_else(|| C14nError("unterminated start tag".to_string()))?;
    rest.get(..end)
        .map(split_qname)
        .ok_or_else(|| C14nError("unterminated start tag".to_string()))
}

fn split_qname(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((prefix, local)) => (prefix, local),
        None => ("", qname),
    }
}

fn escape_text(text: &str, out: &mut Vec<u8>) {
    for byte in text.bytes() {
        match byte {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'>' => out.extend_from_slice(b"&gt;"),
            b'\r' => out.extend_from_slice(b"&#xD;"),
            other => out.push(other),
        }
    }
}

fn escape_attribute(value: &str, out: &mut Vec<u8>) {
    for byte in value.bytes() {
        match byte {
            b'&' => out.extend_from_slice(b"&amp;"),
            b'<' => out.extend_from_slice(b"&lt;"),
            b'"' => out.extend_from_slice(b"&quot;"),
            b'\t' => out.extend_from_slice(b"&#x9;"),
            b'\n' => out.extend_from_slice(b"&#xA;"),
            b'\r' => out.extend_from_slice(b"&#xD;"),
            other => out.push(other),
        }
    }
}

/// Namespace declarations already written by the output ancestors of the
/// element being written: prefix → URI (`""` for no namespace).
type Rendered<'a> = Vec<(&'a str, &'a str)>;

fn rendered_uri<'a>(rendered: &Rendered<'a>, prefix: &str) -> Option<&'a str> {
    rendered
        .iter()
        .rev()
        .find(|(p, _)| *p == prefix)
        .map(|(_, uri)| *uri)
}

fn write_element<'a, 'i: 'a>(
    doc: &'a Document<'i>,
    node: Node<'a, 'i>,
    omit: Option<Node<'a, 'i>>,
    depth: usize,
    rendered: &mut Rendered<'a>,
    out: &mut Vec<u8>,
) -> Result<(), C14nError> {
    if depth >= MAX_DEPTH {
        return Err(C14nError(format!(
            "elements nested more than {MAX_DEPTH} deep"
        )));
    }
    let (prefix, local) = element_qname(doc, node)?;
    let text = doc.input_text();

    // Attributes with the prefix they were written with.
    let mut attributes: Vec<(&str, &str, &str, &str)> = Vec::new(); // (ns uri, local, prefix, value)
    for attribute in node.attributes() {
        let qname = text
            .get(attribute.range_qname())
            .ok_or_else(|| C14nError("attribute position out of the document".to_string()))?;
        let (attr_prefix, attr_local) = split_qname(qname);
        attributes.push((
            attribute.namespace().unwrap_or(""),
            attr_local,
            attr_prefix,
            attribute.value(),
        ));
    }
    attributes.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));

    // Visibly utilised prefixes: the element's own, and those of its
    // attributes (an unprefixed attribute uses none; `xml` is never declared).
    let mut used: Vec<&str> = vec![prefix];
    for (_, _, attr_prefix, _) in &attributes {
        if !attr_prefix.is_empty() && *attr_prefix != "xml" && !used.contains(attr_prefix) {
            used.push(attr_prefix);
        }
    }
    used.sort_unstable();

    let mark = rendered.len();
    out.push(b'<');
    if !prefix.is_empty() {
        out.extend_from_slice(prefix.as_bytes());
        out.push(b':');
    }
    out.extend_from_slice(local.as_bytes());
    for used_prefix in used {
        if used_prefix == "xml" {
            continue;
        }
        let lookup = (!used_prefix.is_empty()).then_some(used_prefix);
        let uri = match node.lookup_namespace_uri(lookup) {
            Some(uri) => uri,
            None if used_prefix.is_empty() => "",
            None => return Err(C14nError(format!("prefix {used_prefix:?} is not bound"))),
        };
        let already = rendered_uri(rendered, used_prefix);
        // `xmlns=""` is written only to undo a default namespace an output
        // ancestor declared.
        let needed = match already {
            Some(previous) => previous != uri,
            None => !(used_prefix.is_empty() && uri.is_empty()),
        };
        if needed {
            out.extend_from_slice(b" xmlns");
            if !used_prefix.is_empty() {
                out.push(b':');
                out.extend_from_slice(used_prefix.as_bytes());
            }
            out.extend_from_slice(b"=\"");
            escape_attribute(uri, out);
            out.push(b'"');
            rendered.push((used_prefix, uri));
        }
    }
    for (_, attr_local, attr_prefix, value) in &attributes {
        out.push(b' ');
        if !attr_prefix.is_empty() {
            out.extend_from_slice(attr_prefix.as_bytes());
            out.push(b':');
        }
        out.extend_from_slice(attr_local.as_bytes());
        out.extend_from_slice(b"=\"");
        escape_attribute(value, out);
        out.push(b'"');
    }
    out.push(b'>');

    for child in node.children() {
        if child.is_element() {
            if omit == Some(child) {
                continue;
            }
            write_element(doc, child, omit, depth + 1, rendered, out)?;
        } else if child.is_text() {
            escape_text(child.text().unwrap_or(""), out);
        } else if let Some(pi) = child.pi() {
            // XML reserves the target `xml` in any case. The parser refuses
            // it only when a space follows, and takes `<?xml`, a tab or a
            // line end, and a value as a processing instruction; written
            // back with the one space of the canonical form it would be an
            // XML declaration inside an element, which is not XML.
            if pi.target.eq_ignore_ascii_case("xml") {
                return Err(C14nError(
                    "processing instruction with the reserved target xml".to_string(),
                ));
            }
            out.extend_from_slice(b"<?");
            out.extend_from_slice(pi.target.as_bytes());
            if let Some(value) = pi.value.filter(|v| !v.is_empty()) {
                out.push(b' ');
                out.extend_from_slice(value.as_bytes());
            }
            out.extend_from_slice(b"?>");
        }
        // Comments are left out ("without comments").
    }

    out.extend_from_slice(b"</");
    if !prefix.is_empty() {
        out.extend_from_slice(prefix.as_bytes());
        out.push(b':');
    }
    out.extend_from_slice(local.as_bytes());
    out.push(b'>');
    rendered.truncate(mark);
    Ok(())
}

/// Exclusive canonical form of the subtree of `element`, without the
/// subtree of `omit` when one is given.
pub fn exclusive<'a, 'i: 'a>(
    doc: &'a Document<'i>,
    element: Node<'a, 'i>,
    omit: Option<Node<'a, 'i>>,
) -> Result<Vec<u8>, C14nError> {
    if !element.is_element() {
        return Err(C14nError("not an element".to_string()));
    }
    let mut out = Vec::with_capacity(element.range().len());
    let mut rendered = Vec::new();
    write_element(doc, element, omit, 0, &mut rendered, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn canon(xml: &str, pick: &str) -> String {
        let doc = Document::parse(xml).expect("xml");
        let node = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == pick)
            .expect("element");
        String::from_utf8(exclusive(&doc, node, None).expect("c14n")).expect("utf8")
    }

    #[test]
    fn empty_elements_get_an_end_tag_and_attributes_are_sorted() {
        let xml = r#"<?xml version="1.0"?><a  z="1"   b = '2'><e/><!-- gone --><f></f></a>"#;
        assert_eq!(canon(xml, "a"), r#"<a b="2" z="1"><e></e><f></f></a>"#);
    }

    #[test]
    fn only_namespaces_in_use_are_declared_where_first_used() {
        // The example of the Exclusive XML Canonicalization recommendation,
        // section 2.2: the unused n0 is not carried into the subtree.
        let xml = r#"<n0:pdu xmlns:n0="http://a.example" xmlns:n1="http://b.example"><n1:elem1><content>x</content></n1:elem1></n0:pdu>"#;
        assert_eq!(
            canon(xml, "elem1"),
            r#"<n1:elem1 xmlns:n1="http://b.example"><content>x</content></n1:elem1>"#
        );
        // A prefix already declared by an output ancestor is not repeated;
        // one used again deeper, after an element that does not use it, is.
        let xml = r#"<r xmlns:p="urn:p" xmlns:q="urn:q"><p:a><b><p:c q:k="v"/></b></p:a></r>"#;
        assert_eq!(
            canon(xml, "a"),
            r#"<p:a xmlns:p="urn:p"><b><p:c xmlns:q="urn:q" q:k="v"></p:c></b></p:a>"#
        );
    }

    #[test]
    fn the_default_namespace_is_declared_and_undone() {
        let xml = r#"<r xmlns="urn:d"><a><b xmlns=""><c/></b><d/></a></r>"#;
        assert_eq!(
            canon(xml, "a"),
            r#"<a xmlns="urn:d"><b xmlns=""><c></c></b><d></d></a>"#
        );
        // Taken alone, an element in no namespace declares nothing.
        assert_eq!(canon(xml, "b"), r#"<b><c></c></b>"#);
    }

    #[test]
    fn two_prefixes_of_one_namespace_keep_their_spelling() {
        let xml =
            r#"<r xmlns:ns2="urn:s" xmlns:ds="urn:s"><ds:a><ns2:b/><ds:c ns2:at="1"/></ds:a></r>"#;
        assert_eq!(
            canon(xml, "a"),
            r#"<ds:a xmlns:ds="urn:s"><ns2:b xmlns:ns2="urn:s"></ns2:b><ds:c xmlns:ns2="urn:s" ns2:at="1"></ds:c></ds:a>"#
        );
    }

    #[test]
    fn attributes_sort_by_namespace_then_name_and_xml_lang_is_kept() {
        let xml = r#"<r xmlns:b="urn:a" xmlns:a="urn:b"><e a:x="1" b:y="2" xml:lang="en" plain="0"/></r>"#;
        assert_eq!(
            canon(xml, "e"),
            r#"<e xmlns:a="urn:b" xmlns:b="urn:a" plain="0" xml:lang="en" b:y="2" a:x="1"></e>"#
        );
    }

    #[test]
    fn text_and_attribute_values_are_escaped() {
        let xml = "<a t=\"x&amp;&lt;&quot;&#9;&#10;&#13;y\">1 &lt; 2 &amp; 3 &gt; 2 <![CDATA[<&>]]>\r\nend&#13;</a>";
        assert_eq!(
            canon(xml, "a"),
            "<a t=\"x&amp;&lt;&quot;&#x9;&#xA;&#xD;y\">1 &lt; 2 &amp; 3 &gt; 2 &lt;&amp;&gt;\nend&#xD;</a>"
        );
    }

    #[test]
    fn an_element_can_be_left_out() {
        let xml = r#"<a><b>1</b><sig><x/></sig><c>2</c></a>"#;
        let doc = Document::parse(xml).expect("xml");
        let root = doc.root_element();
        let sig = root
            .children()
            .find(|n| n.tag_name().name() == "sig")
            .expect("sig");
        assert_eq!(
            exclusive(&doc, root, Some(sig)).expect("c14n"),
            b"<a><b>1</b><c>2</c></a>"
        );
    }

    #[test]
    fn a_processing_instruction_named_xml_is_refused() {
        // Found by the fuzzer (fuzz_trustlist_c14n, 2026-12-10): the parser
        // takes these as processing instructions, and the canonical form
        // `<?xml version="1.0"?>` inside an element does not parse again.
        for xml in [
            "<a><?xml\tversion=\"1.0\"?></a>",
            "<a><?xml\nversion=\"1.0\"?></a>",
            "<a><b><?XML x?></b></a>",
            "<a><?xml?></a>",
        ] {
            let Ok(doc) = Document::parse(xml) else {
                continue; // a parser that refuses it is as good
            };
            assert!(
                exclusive(&doc, doc.root_element(), None).is_err(),
                "{xml:?}"
            );
        }
        // Any other target is written with one space before its value.
        assert_eq!(
            canon("<a><?xml-stylesheet\thref=\"s.css\"?><?p?></a>", "a"),
            "<a><?xml-stylesheet href=\"s.css\"?><?p?></a>"
        );
    }

    #[test]
    fn a_name_ends_at_xml_white_space_only() {
        // U+1680 is a name character in XML and white space in Unicode.
        let xml = "<a><b\u{1680}c k=\"v\">1</b\u{1680}c></a>";
        assert_eq!(canon(xml, "a"), "<a><b\u{1680}c k=\"v\">1</b\u{1680}c></a>");
        // Every white space of XML ends a name.
        for space in [" ", "\t", "\n", "\r\n"] {
            let xml = format!("<a><b{space}k=\"v\"/></a>");
            assert_eq!(canon(&xml, "a"), "<a><b k=\"v\"></b></a>", "{space:?}");
        }
    }

    #[test]
    fn nesting_has_a_limit() {
        let nested = |levels: usize| {
            let mut xml = String::new();
            for _ in 0..levels {
                xml.push_str("<a>");
            }
            for _ in 0..levels {
                xml.push_str("</a>");
            }
            xml
        };
        let xml = nested(MAX_DEPTH);
        let doc = Document::parse(&xml).expect("xml");
        assert!(exclusive(&doc, doc.root_element(), None).is_ok());
        let xml = nested(MAX_DEPTH + 1);
        let doc = Document::parse(&xml).expect("xml");
        assert!(exclusive(&doc, doc.root_element(), None).is_err());
        // Far past the limit: an error, not a stack overflow.
        let xml = nested(200_000);
        let doc = Document::parse(&xml).expect("xml");
        assert!(exclusive(&doc, doc.root_element(), None).is_err());
    }

    #[test]
    fn a_dtd_is_refused_by_the_parser() {
        let xml = r#"<!DOCTYPE a [<!ENTITY e "x">]><a>&e;</a>"#;
        assert!(Document::parse(xml).is_err());
    }
}
