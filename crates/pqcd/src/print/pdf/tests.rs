// SPDX-License-Identifier: BUSL-1.1
//! The stamp, on PDFs made here: plain and with cross-reference streams,
//! rotated, with a media box that does not start at the origin, with
//! inherited attributes.

use lopdf::{dictionary, Document, Object, SaveOptions, Stream};

use super::*;
use crate::print::qr::{testing::decode, Ecc, QrMatrix, QUIET_ZONE};

const URL: &str = "https://pqchain.agwswebconsulting.it/v/8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3?d=NiBrlnec7w7u6pZ-K7-4xGr04QIH7lyfMCRwcx--Rtx5tKLZis94_F8xW-aAK8n8";

#[derive(Clone)]
struct Sample {
    pages: usize,
    rotate: Option<i64>,
    media: [f64; 4],
    crop: Option<[f64; 4]>,
    /// The media box and the resources sit on the page tree node, and the
    /// resources and each `/Contents` are behind a reference to an object.
    inherit: bool,
    xref_streams: bool,
    user_unit: Option<f64>,
}

impl Default for Sample {
    fn default() -> Self {
        Self {
            pages: 2,
            rotate: None,
            media: [0.0, 0.0, 595.0, 842.0],
            crop: None,
            inherit: false,
            xref_streams: false,
            user_unit: None,
        }
    }
}

fn boxed(values: [f64; 4]) -> Object {
    Object::Array(values.iter().map(|v| Object::Real(*v)).collect())
}

fn sample_pdf(sample: &Sample) -> Vec<u8> {
    let mut doc = Document::with_version("1.5");
    if !sample.xref_streams {
        doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
    }
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Courier",
    });
    let resources = dictionary! { "Font" => dictionary! { "F1" => font_id } };
    let resources_id = doc.add_object(resources.clone());
    let mut kids = Vec::new();
    for index in 0..sample.pages {
        let text = format!("BT /F1 24 Tf 100 600 Td (Page {}) Tj ET", index + 1);
        let content_id = doc.add_object(Stream::new(dictionary! {}, text.into_bytes()));
        let mut page = dictionary! { "Type" => "Page", "Parent" => pages_id };
        if sample.inherit {
            let array_id = doc.add_object(Object::Array(vec![content_id.into()]));
            page.set("Contents", array_id);
        } else {
            page.set("Contents", content_id);
            page.set("MediaBox", boxed(sample.media));
            page.set("Resources", resources.clone());
        }
        if let Some(rotate) = sample.rotate {
            page.set("Rotate", rotate);
        }
        if let Some(crop) = sample.crop {
            page.set("CropBox", boxed(crop));
        }
        if let Some(unit) = sample.user_unit {
            page.set("UserUnit", Object::Real(unit));
        }
        kids.push(Object::Reference(doc.add_object(page)));
    }
    let mut pages = dictionary! {
        "Type" => "Pages", "Count" => sample.pages as i64, "Kids" => kids,
    };
    if sample.inherit {
        pages.set("MediaBox", boxed(sample.media));
        pages.set("Resources", resources_id);
    }
    doc.objects.insert(pages_id, Object::Dictionary(pages));
    let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    if sample.xref_streams {
        let options = SaveOptions::builder()
            .use_xref_streams(true)
            .use_object_streams(true)
            .build();
        doc.save_with_options(&mut out, options).unwrap();
    } else {
        doc.save_to(&mut out).unwrap();
    }
    out
}

fn lines() -> Vec<String> {
    vec![
        "Verifica / Verify".to_string(),
        "pqchain.agwswebconsulting.it".to_string(),
        "/v/8cd2a563...c98014e3".to_string(),
    ]
}

fn qr() -> QrMatrix {
    QrMatrix::encode(URL, Ecc::M).unwrap()
}

/// The content of the form a page names, as text.
fn form_content(pdf: &[u8], page_number: u32, name: &str) -> String {
    let doc = Document::load_mem(pdf).unwrap();
    let page_id = doc.get_pages()[&page_number];
    let resources = doc
        .get_dictionary(page_id)
        .unwrap()
        .get(b"Resources")
        .unwrap()
        .as_dict()
        .unwrap();
    let xobjects = resources.get(b"XObject").unwrap().as_dict().unwrap();
    let form_id = xobjects
        .get(name.as_bytes())
        .unwrap()
        .as_reference()
        .unwrap();
    let stream = doc.get_object(form_id).unwrap().as_stream().unwrap();
    assert_eq!(
        stream.dict.get(b"Subtype").unwrap().as_name().unwrap(),
        b"Form"
    );
    String::from_utf8(stream.decompressed_content().unwrap()).unwrap()
}

/// The QR symbol a form draws, read by an independent decoder from its
/// rectangles.
fn decode_form(content: &str, total: usize) -> String {
    let rects: Vec<Vec<usize>> = content
        .lines()
        .skip_while(|line| !line.ends_with(" cm"))
        .filter(|line| line.ends_with(" 1 re"))
        .map(|line| {
            line.split(' ')
                .take(3)
                .map(|v| v.parse().unwrap())
                .collect()
        })
        .collect();
    let mut grid = vec![false; total * total];
    for rect in &rects {
        for dx in 0..rect[2] {
            // PDF rows count from the bottom.
            grid[(total - 1 - rect[1]) * total + rect[0] + dx] = true;
        }
    }
    let scale = 4;
    decode(total * scale, total * scale, |x, y| {
        grid[(y / scale) * total + x / scale]
    })
}

#[test]
fn the_original_is_a_byte_prefix_and_the_last_page_carries_the_symbol() {
    for xref_streams in [false, true] {
        let original = sample_pdf(&Sample {
            xref_streams,
            ..Sample::default()
        });
        let stamped = stamp(&original, &qr(), &lines(), &StampOptions::default()).unwrap();
        assert!(stamped.pdf.len() > original.len());
        assert_eq!(&stamped.pdf[..original.len()], original.as_slice());
        assert_eq!((stamped.pages.clone(), stamped.page_count), (vec![2], 2));
        assert_eq!(stamped.side_mm, 25.0);
        assert!(!stamped.original_is_signed);

        let found = stamps_of(&stamped.pdf).unwrap();
        assert_eq!(found.len(), 1, "xref streams: {xref_streams}");
        assert_eq!((found[0].0, found[0].1.as_str()), (2, "ViperQR"));

        // The update has no second header, and the file still has two pages
        // whose own content is untouched.
        let update = &stamped.pdf[original.len()..];
        assert!(find(update, b"%PDF-").is_none());
        let doc = Document::load_mem(&stamped.pdf).unwrap();
        assert_eq!(doc.get_pages().len(), 2);
        let first = String::from_utf8(doc.get_page_content(doc.get_pages()[&1])).unwrap();
        assert_eq!(first.trim_end(), "BT /F1 24 Tf 100 600 Td (Page 1) Tj ET");
        let last = String::from_utf8(doc.get_page_content(doc.get_pages()[&2])).unwrap();
        assert!(last.starts_with("q\n"), "{last}");
        // (lopdf joins the streams of a page with line breaks of its own.)
        let words: Vec<&str> = last.split_whitespace().collect();
        assert_eq!(
            words[..12],
            ["q", "BT", "/F1", "24", "Tf", "100", "600", "Td", "(Page", "2)", "Tj", "ET"]
        );
        assert_eq!(words[12..14], ["Q", "q"]);
        assert_eq!(words[words.len() - 4..], ["cm", "/ViperQR", "Do", "Q"]);
        assert_eq!(words.len(), 12 + 2 + 6 + 4);
        // The font the page drew with is still among its resources.
        let resources = doc
            .get_dictionary(doc.get_pages()[&2])
            .unwrap()
            .get(b"Resources")
            .unwrap()
            .as_dict()
            .unwrap();
        assert!(resources
            .get(b"Font")
            .unwrap()
            .as_dict()
            .unwrap()
            .has(b"F1"));

        let content = form_content(&stamped.pdf, 2, "ViperQR");
        assert_eq!(decode_form(&content, qr().size() + 2 * QUIET_ZONE), URL);
        assert!(content.contains("(pqchain.agwswebconsulting.it) Tj"));
        assert!(content.contains("(/v/8cd2a563...c98014e3) Tj"));
        // Vector only: no image, inline or not.
        assert!(!content.contains("BI") && !content.contains("/Image"));
    }
}

#[test]
fn all_pages_or_chosen_pages_are_stamped_with_one_shared_form() {
    let original = sample_pdf(&Sample {
        pages: 3,
        inherit: true,
        ..Sample::default()
    });
    let all = stamp(
        &original,
        &qr(),
        &lines(),
        &StampOptions {
            pages: PageSelection::All,
            ..StampOptions::default()
        },
    )
    .unwrap();
    assert_eq!(&all.pdf[..original.len()], original.as_slice());
    assert_eq!(all.pages, vec![1, 2, 3]);
    let found = stamps_of(&all.pdf).unwrap();
    assert_eq!(found.iter().map(|f| f.0).collect::<Vec<_>>(), vec![1, 2, 3]);
    let doc = Document::load_mem(&all.pdf).unwrap();
    let forms = doc
        .objects
        .values()
        .filter(|object| {
            object
                .as_stream()
                .ok()
                .and_then(|s| s.dict.get(b"Subtype").ok())
                .and_then(|s| s.as_name().ok())
                == Some(b"Form".as_slice())
        })
        .count();
    assert_eq!(forms, 1);
    // Inherited resources were copied to the page, not lost.
    for page_id in doc.get_pages().values() {
        let resources = doc
            .get_dictionary(*page_id)
            .unwrap()
            .get(b"Resources")
            .unwrap()
            .as_dict()
            .unwrap();
        assert!(resources.has(b"Font") && resources.has(b"XObject"));
    }

    let some = stamp(
        &original,
        &qr(),
        &lines(),
        &StampOptions {
            pages: PageSelection::Pages(vec![3, 1, 3]),
            ..StampOptions::default()
        },
    )
    .unwrap();
    assert_eq!(some.pages, vec![1, 3]);
    assert_eq!(stamps_of(&some.pdf).unwrap().len(), 2);

    let err = stamp(
        &original,
        &qr(),
        &lines(),
        &StampOptions {
            pages: PageSelection::Pages(vec![4]),
            ..StampOptions::default()
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("there is no page 4"), "{err}");
}

/// Where a point of user space lands on the page as displayed, by the
/// definition of `/Rotate` (clockwise, in steps of 90 degrees).
fn displayed(point: (f64, f64), visible: [f64; 4], rotate: i64, unit: f64) -> (f64, f64) {
    let [left, bottom, right, top] = visible;
    let (x, y) = point;
    let (dx, dy) = match rotate.rem_euclid(360) {
        90 => (y - bottom, right - x),
        180 => (right - x, top - y),
        270 => (top - y, x - left),
        _ => (x - left, y - bottom),
    };
    (dx * unit, dy * unit)
}

fn apply(matrix: &[f64; 6], x: f64, y: f64) -> (f64, f64) {
    (
        matrix[0] * x + matrix[2] * y + matrix[4],
        matrix[1] * x + matrix[3] * y + matrix[5],
    )
}

#[test]
fn the_stamp_lands_in_the_corner_the_reader_sees() {
    let media = [-40.0, 25.0, 555.0, 867.0];
    let crop = [0.0, 50.0, 500.0, 800.0];
    let margin = 10.0 * PT_PER_MM;
    for rotate in [0, 90, 180, 270, -90, 450] {
        for (cropped, unit) in [(false, 1.0), (true, 1.0), (true, 2.0)] {
            for corner in [
                Corner::BottomRight,
                Corner::BottomLeft,
                Corner::TopRight,
                Corner::TopLeft,
            ] {
                let original = sample_pdf(&Sample {
                    rotate: Some(rotate),
                    media,
                    crop: cropped.then_some(crop),
                    user_unit: (unit != 1.0).then_some(unit),
                    ..Sample::default()
                });
                let stamped = stamp(
                    &original,
                    &qr(),
                    &lines(),
                    &StampOptions {
                        corner,
                        ..StampOptions::default()
                    },
                )
                .unwrap();
                let matrix = stamps_of(&stamped.pdf).unwrap()[0].2;
                let visible = if cropped { crop } else { media };
                let (w, h) = (stamped.width_mm * PT_PER_MM, stamped.height_mm * PT_PER_MM);
                let (pw, ph) = {
                    let (a, b) = (
                        (visible[2] - visible[0]) * unit,
                        (visible[3] - visible[1]) * unit,
                    );
                    if rotate.rem_euclid(180) == 0 {
                        (a, b)
                    } else {
                        (b, a)
                    }
                };
                let x0 = match corner {
                    Corner::BottomLeft | Corner::TopLeft => margin,
                    _ => pw - margin - w,
                };
                let y0 = match corner {
                    Corner::BottomLeft | Corner::BottomRight => margin,
                    _ => ph - margin - h,
                };
                // The corners of the form, as displayed: upright, at the
                // margin, never mirrored.
                for ((fx, fy), (ex, ey)) in [
                    ((0.0, 0.0), (x0, y0)),
                    ((w, 0.0), (x0 + w, y0)),
                    ((0.0, h), (x0, y0 + h)),
                    ((w, h), (x0 + w, y0 + h)),
                ] {
                    let (dx, dy) = displayed(apply(&matrix, fx, fy), visible, rotate, unit);
                    assert!(
                        (dx - ex).abs() < 0.01 && (dy - ey).abs() < 0.01,
                        "rotate {rotate} crop {cropped} unit {unit} {corner:?}: \
                         form ({fx},{fy}) shows at ({dx},{dy}), expected ({ex},{ey})"
                    );
                }
            }
        }
    }
}

#[test]
fn a_second_stamp_keeps_the_first_and_both_prefixes() {
    let original = sample_pdf(&Sample::default());
    let once = stamp(&original, &qr(), &lines(), &StampOptions::default()).unwrap();
    let twice = stamp(
        &once.pdf,
        &qr(),
        &[],
        &StampOptions {
            corner: Corner::TopLeft,
            ..StampOptions::default()
        },
    )
    .unwrap();
    assert_eq!(&twice.pdf[..once.pdf.len()], once.pdf.as_slice());
    assert_eq!(&twice.pdf[..original.len()], original.as_slice());
    let mut names: Vec<String> = stamps_of(&twice.pdf)
        .unwrap()
        .into_iter()
        .map(|(_, name, _)| name)
        .collect();
    names.sort();
    assert_eq!(names, ["ViperQR", "ViperQR1"]);
    // Without lines the stamp is the symbol alone.
    assert!((twice.width_mm - twice.side_mm).abs() < 1e-9);
    assert!(!form_content(&twice.pdf, 2, "ViperQR1").contains("BT"));
}

#[test]
fn a_symbol_with_small_modules_is_printed_larger() {
    // A path of 20 steps: the largest reference there is.
    let long = format!("{URL}&p={}", "A".repeat(1307));
    let big = QrMatrix::encode(&long, Ecc::M).unwrap();
    assert!(big.version() > 25, "{}", big.version());
    let original = sample_pdf(&Sample::default());
    let stamped = stamp(&original, &big, &lines(), &StampOptions::default()).unwrap();
    assert!(stamped.side_mm > 25.0);
    let module = stamped.side_mm / big.size_with_quiet_zone() as f64;
    assert!((module - 0.30).abs() < 1e-9, "{module}");
    let content = form_content(&stamped.pdf, 2, "ViperQR");
    assert_eq!(decode_form(&content, big.size_with_quiet_zone()), long);
}

#[test]
fn what_cannot_be_stamped_is_refused_with_its_reason() {
    let err = stamp(
        b"not a pdf at all",
        &qr(),
        &lines(),
        &StampOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("not a PDF this tool can read"),
        "{err}"
    );

    // A page too small for the stamp.
    let small = sample_pdf(&Sample {
        media: [0.0, 0.0, 150.0, 100.0],
        ..Sample::default()
    });
    let err = stamp(&small, &qr(), &lines(), &StampOptions::default()).unwrap_err();
    assert!(err.to_string().contains("does not fit"), "{err}");

    for (size_mm, margin_mm) in [(5.0, 10.0), (150.0, 10.0), (25.0, -1.0)] {
        let options = StampOptions {
            size_mm,
            margin_mm,
            ..StampOptions::default()
        };
        assert!(stamp(&sample_pdf(&Sample::default()), &qr(), &lines(), &options).is_err());
    }
}

#[test]
fn an_encrypted_pdf_is_refused() {
    use lopdf::{EncryptionState, EncryptionVersion, Permissions};
    let plain = sample_pdf(&Sample::default());
    let mut doc = Document::load_mem(&plain).unwrap();
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal("0123456789abcdef"),
            Object::string_literal("0123456789abcdef"),
        ]),
    );
    let state = EncryptionState::try_from(EncryptionVersion::V1 {
        document: &doc,
        owner_password: "owner",
        user_password: "",
        permissions: Permissions::PRINTABLE,
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    let mut encrypted = Vec::new();
    doc.save_to(&mut encrypted).unwrap();
    let err = stamp(&encrypted, &qr(), &lines(), &StampOptions::default()).unwrap_err();
    assert!(err.to_string().contains("the PDF is encrypted"), "{err}");
}

#[test]
fn text_that_is_not_ascii_or_holds_delimiters_is_drawn_safely() {
    assert_eq!(printable("caff\u{e8} (x)"), "caff? (x)");
    assert_eq!(pdf_string("a(b)c\\"), "(a\\(b\\)c\\\\)");
    // 28 characters of Helvetica at 6 points: about 78 points.
    let width = text_width("pqchain.agwswebconsulting.it");
    assert!((70.0..90.0).contains(&width), "{width}");
}

/// A file with no cross-reference table at all (readers find its objects by
/// scanning) still gets a stamp a reader opens without repairing: the update
/// carries a table of every object, old and new.
#[test]
fn an_original_without_a_cross_reference_table_gets_a_complete_one() {
    let whole = sample_pdf(&Sample {
        pages: 2,
        ..Sample::default()
    });
    // Cut the table and the pointer to it; keep a bare trailer.
    let table_at = whole.windows(5).rposition(|w| w == b"\nxref").unwrap() + 1;
    let mut original = whole[..table_at].to_vec();
    let root = Document::load_mem(&whole)
        .unwrap()
        .trailer
        .get(b"Root")
        .unwrap()
        .as_reference()
        .unwrap();
    original.extend_from_slice(
        format!("trailer\n<< /Root {} {} R >>\n%%EOF\n", root.0, root.1).as_bytes(),
    );

    let qr = QrMatrix::encode(URL, Ecc::M).unwrap();
    let stamped = stamp(&original, &qr, &lines(), &StampOptions::default()).unwrap();
    assert!(stamped.original_table_rebuilt);
    assert!(stamped.pdf.starts_with(&original));
    // Read strictly: no scanning, the table of the update must be enough.
    let doc = Document::load_mem_with_options(
        &stamped.pdf,
        lopdf::LoadOptions {
            strict: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(doc.xref_recovery, None);
    assert_eq!(doc.get_pages().len(), 2);
    assert_eq!(stamps_of(&stamped.pdf).unwrap().len(), 1);
    assert!(find(&stamped.pdf[original.len()..], b"/Prev").is_none());
    // A well-formed original is chained to, not re-indexed.
    let stamped = stamp(&whole, &qr, &lines(), &StampOptions::default()).unwrap();
    assert!(!stamped.original_table_rebuilt);
    assert!(find(&stamped.pdf[whole.len()..], b"/Prev").is_some());
}
