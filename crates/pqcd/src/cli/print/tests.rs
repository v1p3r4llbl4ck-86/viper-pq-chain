// SPDX-License-Identifier: BUSL-1.1
//! `pqcd print`, on synthetic evidence with real signatures
//! (`viper_evidence::testing`) and PDFs made here.

use lopdf::{dictionary, Document, Object, Stream};
use pqc_types::transaction::MsgType;
use viper_evidence::testing::{self, Scenario, TxSpec};
use viper_evidence::FingerprintAlgName;

use super::*;

const TEST_BASE: &str = "https://verify.example.org";

fn args(rest: &[&str]) -> Vec<String> {
    ["pqcd", "print"]
        .iter()
        .chain(rest)
        .map(|s| (*s).to_string())
        .collect()
}

struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "pqcd-print-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("dir");
        }
        std::fs::write(&path, contents).expect("write");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A one-page PDF that says `text`.
fn sample_pdf(text: &str) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Courier",
    });
    let content = format!("BT /F1 18 Tf 72 720 Td ({text}) Tj ET");
    let content_id = doc.add_object(Stream::new(dictionary! {}, content.into_bytes()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages", "Count" => 1, "Kids" => vec![page_id.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).expect("save");
    out
}

fn sha3_384(bytes: &[u8]) -> Vec<u8> {
    fingerprint_reader(FingerprintAlgName::Sha3_384, bytes).expect("hash")
}

/// Evidence of a long-lived attestation of the one document with this
/// fingerprint, on the test network.
fn evidence_of(fingerprint: Vec<u8>) -> Evidence {
    testing::build(&Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
            object: None,
            relations: false,
            fingerprint: Some(fingerprint),
        },
        ..Scenario::default()
    })
}

fn genesis_of(evidence: &Evidence) -> GenesisFile {
    GenesisFile {
        sha256: [0; 32],
        chain_id: evidence.network.chain_id.clone(),
        fork_version: evidence.network.fork_version,
        genesis_validators: testing::genesis_validators(),
    }
}

fn evidence_json(evidence: &Evidence) -> Vec<u8> {
    serde_json::to_vec_pretty(evidence).expect("json")
}

/// The text of the QR symbol the form of the last page of a stamped PDF
/// draws, read by an independent decoder.
fn qr_of_stamped(pdf_bytes: &[u8]) -> String {
    let doc = Document::load_mem(pdf_bytes).expect("stamped PDF parses");
    let page_id = *doc.get_pages().values().last().expect("a page");
    let resources = doc
        .get_dictionary(page_id)
        .and_then(|page| page.get(b"Resources"))
        .and_then(Object::as_dict)
        .expect("resources");
    let form_id = resources
        .get(b"XObject")
        .and_then(Object::as_dict)
        .and_then(|x| x.get(pdf::XOBJECT_NAME.as_bytes()))
        .and_then(Object::as_reference)
        .expect("the form of the stamp");
    let stream = doc
        .get_object(form_id)
        .and_then(Object::as_stream)
        .expect("stream");
    let content = String::from_utf8(stream.decompressed_content().expect("inflate")).expect("text");
    let rects: Vec<Vec<usize>> = content
        .lines()
        .skip_while(|line| !line.ends_with(" cm"))
        .filter(|line| line.ends_with(" 1 re"))
        .map(|line| {
            line.split(' ')
                .take(3)
                .map(|v| v.parse().expect("number"))
                .collect()
        })
        .collect();
    let total = rects.iter().map(|r| r[0] + r[2]).max().expect("modules") + 4;
    let mut grid = vec![false; total * total];
    for rect in &rects {
        for dx in 0..rect[2] {
            grid[(total - 1 - rect[1]) * total + rect[0] + dx] = true;
        }
    }
    let scale = 4;
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(total * scale, total * scale, |x, y| {
            if grid[(y / scale) * total + x / scale] {
                0u8
            } else {
                255u8
            }
        });
    let grids = image.detect_grids();
    assert_eq!(grids.len(), 1);
    grids[0].decode().expect("the QR decodes").1
}

fn stamp_args(dir: &Dir, original: &Path, evidence: &Path, out: &str) -> StampArgs {
    StampArgs {
        original: original.to_path_buf(),
        evidence: evidence.to_path_buf(),
        out: dir.0.join(out),
        options: StampOptions::default(),
        ecc: Ecc::M,
        base_url: Some(TEST_BASE.to_string()),
        text: true,
    }
}

#[test]
fn arguments_are_parsed() {
    let parsed = parse_stamp_args(&args(&[
        "stamp",
        "in.pdf",
        "--evidence",
        "e.json",
        "--out",
        "out.pdf",
        "--page",
        "2",
        "--page",
        "5",
        "--corner",
        "top-left",
        "--margin-mm",
        "7.5",
        "--size-mm",
        "30",
        "--ecc",
        "q",
        "--base-url",
        "https://x.example",
        "--no-text",
    ]))
    .expect("parses");
    assert_eq!(parsed.original, PathBuf::from("in.pdf"));
    assert_eq!(parsed.options.pages, PageSelection::Pages(vec![2, 5]));
    assert_eq!(parsed.options.corner, Corner::TopLeft);
    assert_eq!(
        (parsed.options.margin_mm, parsed.options.size_mm),
        (7.5, 30.0)
    );
    assert_eq!((parsed.ecc, parsed.text), (Ecc::Q, false));
    assert_eq!(parsed.base_url.as_deref(), Some("https://x.example"));

    let defaults = parse_stamp_args(&args(&[
        "stamp",
        "--evidence",
        "e.json",
        "in.pdf",
        "--out",
        "o.pdf",
    ]))
    .expect("parses");
    assert_eq!(defaults.options, StampOptions::default());
    assert_eq!(defaults.options.pages, PageSelection::Last);
    assert!(defaults.text && defaults.base_url.is_none());
    let all = parse_stamp_args(&args(&[
        "stamp",
        "in.pdf",
        "--all-pages",
        "--evidence",
        "e.json",
        "--out",
        "o.pdf",
    ]))
    .expect("parses");
    assert_eq!(all.options.pages, PageSelection::All);

    for bad in [
        vec!["stamp", "--evidence", "e.json", "--out", "o.pdf"],
        vec!["stamp", "in.pdf", "--out", "o.pdf"],
        vec!["stamp", "in.pdf", "--evidence", "e.json"],
        vec![
            "stamp",
            "a.pdf",
            "b.pdf",
            "--evidence",
            "e.json",
            "--out",
            "o.pdf",
        ],
        vec![
            "stamp",
            "a.pdf",
            "--evidence",
            "e.json",
            "--out",
            "o.pdf",
            "--page",
            "0",
        ],
        vec![
            "stamp",
            "a.pdf",
            "--evidence",
            "e.json",
            "--out",
            "o.pdf",
            "--all-pages",
            "--page",
            "1",
        ],
        vec![
            "stamp",
            "a.pdf",
            "--evidence",
            "e.json",
            "--out",
            "o.pdf",
            "--corner",
            "middle",
        ],
        vec![
            "stamp",
            "a.pdf",
            "--evidence",
            "e.json",
            "--out",
            "o.pdf",
            "--ecc",
            "h",
        ],
        vec![
            "stamp",
            "a.pdf",
            "--evidence",
            "e.json",
            "--out",
            "o.pdf",
            "--wat",
        ],
        vec!["stamp", "a.pdf", "--evidence", "e.json", "--out"],
    ] {
        assert!(parse_stamp_args(&args(&bad)).is_err(), "{bad:?}");
    }

    let qr = parse_qr_args(&args(&[
        "qr",
        "--evidence",
        "pkg",
        "--document",
        "3",
        "--file",
        "d.txt",
        "--out",
        "q.svg",
    ]))
    .expect("parses");
    assert_eq!(qr.document.as_deref(), Some("3"));
    assert_eq!((qr.size_mm, qr.ecc), (25.0, Ecc::M));
    assert!(parse_qr_args(&args(&["qr", "--out", "q.svg"])).is_err());
    assert!(parse_qr_args(&args(&[
        "qr",
        "--evidence",
        "e",
        "--out",
        "q.svg",
        "--size-mm",
        "5"
    ]))
    .is_err());

    let check = parse_check_args(&args(&[
        "check",
        "https://h/v/x",
        "--file",
        "c.pdf",
        "--api",
        "http://localhost:1",
    ]))
    .expect("parses");
    assert_eq!(check.url, "https://h/v/x");
    assert_eq!(check.api.as_deref(), Some("http://localhost:1"));
    assert!(parse_check_args(&args(&["check"])).is_err());
    assert!(parse_check_args(&args(&["check", "u", "v"])).is_err());
    assert!(parse_check_args(&args(&["check", "u", "--api", "a", "--evidence", "e"])).is_err());

    assert_eq!(
        parse_document_selector("12").expect("index"),
        DocumentSelector::Index(12)
    );
    assert_eq!(
        parse_document_selector(&"ab".repeat(48)).expect("digest"),
        DocumentSelector::Digest(vec![0xab; 48])
    );
    assert!(parse_document_selector("xyz").is_err());
    assert!(parse_document_selector(&"ab".repeat(20)).is_err());
}

#[test]
fn a_pdf_the_evidence_does_not_cover_is_refused_and_nothing_is_written() {
    let dir = Dir::new("refuse");
    let original = sample_pdf("The contract");
    let evidence = evidence_of(sha3_384(&original));
    let evidence_path = dir.file("doc.evidence.json", &evidence_json(&evidence));

    // One byte of the text differs.
    let other = sample_pdf("The contracT");
    assert_eq!(other.len(), original.len());
    let other_path = dir.file("other.pdf", &other);
    let stamp = stamp_args(&dir, &other_path, &evidence_path, "out.pdf");
    let err = run_stamp(&stamp).expect_err("refused").to_string();
    assert!(err.starts_with("REFUSED: "), "{err}");
    assert!(err.contains("is not the document"), "{err}");
    assert!(err.contains(&hex::encode(sha3_384(&other))), "{err}");
    assert!(err.contains("Nothing was written"), "{err}");
    assert!(!stamp.out.exists());

    // The original is never written over.
    let original_path = dir.file("original.pdf", &original);
    let mut in_place = stamp_args(&dir, &original_path, &evidence_path, "original.pdf");
    in_place.out = original_path.clone();
    let err = run_stamp(&in_place).expect_err("refused").to_string();
    assert!(err.contains("never written over"), "{err}");
    assert_eq!(std::fs::read(&original_path).expect("read"), original);

    // An evidence file that does not verify stamps nothing either.
    let mut broken = evidence.clone();
    testing::flip(&mut broken.inclusion.tx_bytes);
    let broken_path = dir.file("broken.evidence.json", &evidence_json(&broken));
    let err = run_stamp(&stamp_args(&dir, &original_path, &broken_path, "out2.pdf"))
        .expect_err("refused")
        .to_string();
    assert!(err.contains("does not verify"), "{err}");
    assert!(!dir.0.join("out2.pdf").exists());

    // A network this build does not know needs --base-url.
    let mut no_base = stamp_args(&dir, &original_path, &evidence_path, "out3.pdf");
    no_base.base_url = None;
    let err = run_stamp(&no_base).expect_err("refused").to_string();
    assert!(err.contains("give --base-url"), "{err}");
}

#[test]
fn a_stamped_pdf_starts_with_the_original_and_its_qr_checks_out() {
    let dir = Dir::new("stamp");
    let original = sample_pdf("The contract");
    let digest = sha3_384(&original);
    let evidence = evidence_of(digest.clone());
    let evidence_path = dir.file("doc.evidence.json", &evidence_json(&evidence));
    let original_path = dir.file("original.pdf", &original);

    let stamp = stamp_args(&dir, &original_path, &evidence_path, "printable.pdf");
    let report = run_stamp(&stamp).expect("stamped").join("\n");
    let stamped = std::fs::read(&stamp.out).expect("read");
    assert_eq!(&stamped[..original.len()], original.as_slice());
    // The attested fingerprint is the hash of that prefix of the output.
    assert_eq!(sha3_384(&stamped[..original.len()]), digest);
    assert!(
        report.contains("QR: version 9 (53 x 53 modules), error correction M"),
        "{report}"
    );
    assert!(report.contains("on page 1 of 1, vector only"), "{report}");
    assert!(
        report.contains(&format!("the first {} bytes", original.len())),
        "{report}"
    );
    assert!(
        report.contains("WARNING: THE NETWORK ANCHOR IS UNVERIFIED"),
        "{report}"
    );

    // What a phone reads from the sheet.
    let url = qr_of_stamped(&stamped);
    assert!(report.contains(&format!("reference: {url}")), "{report}");
    assert_eq!(url.len(), TEST_BASE.len() + 3 + 64 + 3 + 64);
    let reference = PrintReference::parse(&url).expect("the QR is a reference");
    assert_eq!(reference.base_url, TEST_BASE);
    assert_eq!(
        reference.attestation_id.as_slice(),
        evidence.attestation_id.as_slice()
    );
    assert_eq!(
        (reference.alg, reference.digest.clone()),
        (FingerprintAlgName::Sha3_384, digest)
    );
    assert!(reference.path.is_none());

    // The check a reader runs: the original passes, a changed copy does not.
    let genesis = genesis_of(&evidence);
    let ok = check_reference(
        &reference,
        evidence.clone(),
        "the node",
        Some(&original_path),
        Some(genesis.clone()),
    );
    assert_eq!(ok.failure, None, "{:#?}", ok.lines);
    let text = ok.lines.join("\n");
    assert!(text.contains("[ok] evidence of the attestation from the node, verified offline"));
    assert!(
        text.contains("[ok] the document of the QR is the document the attestation fingerprints")
    );
    assert!(text.contains("has the digest of the QR: it is the attested document"));
    assert!(
        text.contains("VERDICT: OK - the document sha3-384"),
        "{text}"
    );
    assert!(text.contains("no external anchor yet"));

    let mut changed = original.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let changed_path = dir.file("changed.pdf", &changed);
    let bad = check_reference(
        &reference,
        evidence.clone(),
        "the node",
        Some(&changed_path),
        Some(genesis.clone()),
    );
    let reason = bad.failure.expect("a changed copy fails");
    assert!(reason.contains("is not the attested document"), "{reason}");
    assert!(bad
        .lines
        .last()
        .expect("verdict")
        .starts_with("VERDICT: FAIL - "));
    // The stamped file is not the original either: its prefix is.
    let stamped_as_copy = check_reference(
        &reference,
        evidence.clone(),
        "the node",
        Some(&stamp.out),
        Some(genesis.clone()),
    );
    assert!(stamped_as_copy.failure.is_some());

    // Without a copy the document is not compared, and the verdict says so.
    let no_file = check_reference(
        &reference,
        evidence.clone(),
        "the node",
        None,
        Some(genesis),
    );
    assert_eq!(no_file.failure, None);
    assert!(no_file.lines.join("\n").contains("[--] no --file given"));

    // An unknown network with no genesis proves nothing.
    let unanchored = check_reference(&reference, evidence.clone(), "the node", None, None);
    assert!(unanchored.failure.expect("fails").contains("--genesis"));

    // The evidence of another attestation.
    let other = testing::good();
    let wrong = check_reference(&reference, other, "the node", None, None);
    assert!(wrong
        .failure
        .expect("fails")
        .contains("another attestation"));
}

#[test]
fn the_qr_of_a_batch_document_carries_its_path_and_is_checked_without_the_proof_file() {
    let dir = Dir::new("batch");
    // The default evidence: a batch of the documents `a`, `b`, `c`, with
    // the proof of `b`.
    let evidence = testing::good();
    let genesis = genesis_of(&evidence);
    let evidence_path = dir.file("b.evidence.json", &evidence_json(&evidence));
    let document = dir.file("b.txt", b"b");
    let qr_args = |out: &str, document_arg: Option<&str>, file: Option<&Path>| QrArgs {
        evidence: evidence_path.clone(),
        document: document_arg.map(str::to_string),
        file: file.map(Path::to_path_buf),
        out: dir.0.join(out),
        size_mm: 25.0,
        ecc: Ecc::M,
        base_url: Some(TEST_BASE.to_string()),
    };

    let report = run_qr(&qr_args("b.svg", Some("1"), Some(&document)))
        .expect("qr")
        .join("\n");
    let svg = std::fs::read_to_string(dir.0.join("b.svg")).expect("svg");
    assert!(svg.starts_with("<?xml") && svg.contains("<path fill=\"#000\""));
    let url = report
        .lines()
        .find_map(|line| line.strip_prefix("reference: "))
        .expect("the reference is printed")
        .to_string();
    assert!(svg.contains(&format!("<title>{}</title>", url.replace('&', "&amp;"))));
    let reference = PrintReference::parse(&url).expect("reference");
    assert_eq!(reference.path.as_ref().map(Vec::len), Some(2));
    assert_eq!(reference.digest, sha3_384(b"b"));
    assert!(
        report.contains("QR: version 13 (69 x 69 modules)"),
        "{report}"
    );

    // PNG too; and the selectors.
    run_qr(&qr_args("b.png", Some(&hex::encode(sha3_384(b"b"))), None)).expect("png");
    assert_eq!(
        &std::fs::read(dir.0.join("b.png")).expect("png")[1..4],
        b"PNG"
    );
    assert!(run_qr(&qr_args("b.gif", None, None)).is_err());
    let err = run_qr(&qr_args("x.svg", Some("0"), None))
        .expect_err("another document")
        .to_string();
    assert!(
        err.contains("is not about the document --document names"),
        "{err}"
    );
    let other = dir.file("x.txt", b"x");
    let err = run_qr(&qr_args("x.svg", None, Some(&other)))
        .expect_err("refused")
        .to_string();
    assert!(err.starts_with("REFUSED: "), "{err}");
    assert!(!dir.0.join("x.svg").exists());

    // A node serves the evidence without any batch proof: the path of the
    // QR is what shows the document is in the batch.
    let mut from_node = evidence.clone();
    from_node.batch_proof = None;
    let ok = check_reference(
        &reference,
        from_node.clone(),
        "the node",
        Some(&document),
        Some(genesis.clone()),
    );
    assert_eq!(ok.failure, None, "{:#?}", ok.lines);
    let text = ok.lines.join("\n");
    assert!(text.contains("  batch path:  2 step(s)"), "{text}");
    assert!(
        text.contains("is in the batch the attestation anchors (path of 2 step(s)"),
        "{text}"
    );

    // Another document with the same path is not in the batch.
    let mut forged = reference.clone();
    forged.digest = sha3_384(b"x");
    let bad = check_reference(
        &forged,
        from_node.clone(),
        "the node",
        None,
        Some(genesis.clone()),
    );
    assert!(bad
        .failure
        .expect("fails")
        .contains("is not in the attestation"));
    // The right document, a wrong file.
    let bad = check_reference(
        &reference,
        from_node.clone(),
        "the node",
        Some(&other),
        Some(genesis.clone()),
    );
    assert!(bad
        .failure
        .expect("fails")
        .contains("is not the attested document"));
    // No path: the batch root says nothing about one document.
    let mut pathless = reference.clone();
    pathless.path = None;
    let bad = check_reference(
        &pathless,
        from_node.clone(),
        "the node",
        None,
        Some(genesis.clone()),
    );
    assert!(bad.failure.is_some(), "{:#?}", bad.lines);
    // ... unless the evidence file at hand carries the proof itself.
    let with_file_proof = check_reference(
        &pathless,
        evidence.clone(),
        "b.evidence.json",
        None,
        Some(genesis.clone()),
    );
    assert_eq!(
        with_file_proof.failure, None,
        "{:#?}",
        with_file_proof.lines
    );
    assert!(with_file_proof
        .lines
        .join("\n")
        .contains("by the batch proof inside the evidence file"));

    // The page of a known network serves that network only.
    let mut elsewhere = reference.clone();
    elsewhere.base_url = known_base_url("viper-testnet-7")
        .expect("known")
        .to_string();
    let bad = check_reference(
        &elsewhere,
        from_node.clone(),
        "the node",
        None,
        Some(genesis.clone()),
    );
    assert!(bad
        .failure
        .expect("fails")
        .contains("points at the page of viper-testnet-7"));

    // A batch whose evidence names no document cannot be printed.
    let pathless_path = dir.file("root.evidence.json", &evidence_json(&from_node));
    let mut root_args = qr_args("root.svg", None, None);
    root_args.evidence = pathless_path;
    let err = run_qr(&root_args).expect_err("refused").to_string();
    assert!(err.contains("carries no batch proof"), "{err}");
}

#[test]
fn a_package_is_searched_for_the_document_asked_for() {
    let dir = Dir::new("package");
    let base = testing::good();
    let id: [u8; 32] = base.attestation_id.to_array().expect("id");
    for (index, name) in ["a", "b", "c"].iter().enumerate() {
        let mut evidence = base.clone();
        evidence.batch_proof = Some(testing::batch_proof_of(id, "viper-evidence-test", index));
        dir.file(
            &format!("pkg/evidence/{index}-{name}.evidence.json"),
            &evidence_json(&evidence),
        );
    }
    dir.file("pkg/manifest.json", b"{}");
    let package = dir.0.join("pkg");

    let (path, evidence) = select_evidence(&package, Some("2")).expect("by index");
    assert!(path.ends_with("2-c.evidence.json"));
    assert_eq!(document_of(&evidence), (Some(2), Some(sha3_384(b"c"))));
    let (path, _) =
        select_evidence(&package, Some(&hex::encode(sha3_384(b"a")))).expect("by digest");
    assert!(path.ends_with("0-a.evidence.json"));
    let err = select_evidence(&package, None)
        .expect_err("ambiguous")
        .to_string();
    assert!(err.contains("holds 3 evidence files"), "{err}");
    assert!(select_evidence(&package, Some("7")).is_err());
    assert!(select_evidence(&dir.0, None).is_err());

    let out = dir.0.join("c.svg");
    let report = run_qr(&QrArgs {
        evidence: package,
        document: Some("2".into()),
        file: Some(dir.file("c.txt", b"c")),
        out: out.clone(),
        size_mm: 25.0,
        ecc: Ecc::Q,
        base_url: Some(TEST_BASE.into()),
    })
    .expect("qr")
    .join("\n");
    assert!(out.is_file());
    assert!(report.contains("error correction Q"), "{report}");
    assert!(report.contains("(matches "), "{report}");
}

#[test]
fn what_cannot_be_compared_or_is_revoked_does_not_pass() {
    let dir = Dir::new("limits");
    // A plain attestation names no hash function: nothing to print.
    let plain = testing::build(&Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreate as u16,
            with_batch: false,
            object: None,
            relations: false,
            fingerprint: None,
        },
        ..Scenario::default()
    });
    let plain_path = dir.file("plain.evidence.json", &evidence_json(&plain));
    let err = run_qr(&QrArgs {
        evidence: plain_path,
        document: None,
        file: None,
        out: dir.0.join("plain.svg"),
        size_mm: 25.0,
        ecc: Ecc::M,
        base_url: Some(TEST_BASE.into()),
    })
    .expect_err("refused")
    .to_string();
    assert!(err.contains("without naming a hash function"), "{err}");

    // A revoked attestation fails the check, whatever the digests say.
    let revoked = testing::build(&Scenario {
        attestation_revoked: true,
        ..Scenario::default()
    });
    let reference = PrintReference::from_evidence(&revoked, TEST_BASE).expect("reference");
    let outcome = check_reference(
        &reference,
        revoked.clone(),
        "the node",
        None,
        Some(genesis_of(&revoked)),
    );
    let reason = outcome.failure.expect("revoked fails");
    assert!(reason.contains("the attestation is revoked"), "{reason}");

    // The same digest under another hash function is another document.
    let single = testing::build(&Scenario {
        tx: TxSpec {
            chain_id: "viper-evidence-test".into(),
            msg_type: MsgType::AttestationCreateLt as u16,
            with_batch: false,
            object: None,
            relations: false,
            fingerprint: None,
        },
        ..Scenario::default()
    });
    let mut reference = PrintReference::from_evidence(&single, TEST_BASE).expect("reference");
    assert!(reference.path.is_none());
    reference.alg = FingerprintAlgName::Sha384;
    let outcome = check_reference(
        &reference,
        single.clone(),
        "the node",
        None,
        Some(genesis_of(&single)),
    );
    assert!(outcome
        .failure
        .expect("fails")
        .contains("the QR names a sha-384 digest"));
}
