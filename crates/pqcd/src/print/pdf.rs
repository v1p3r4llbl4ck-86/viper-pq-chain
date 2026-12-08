// SPDX-License-Identifier: BUSL-1.1
//! The stamp on the pages of a PDF (`specs/print-qr.md`, "The stamp").
//!
//! The output is the original file, byte for byte, followed by an
//! incremental update (ISO 32000-1, 7.5.6): the hash of the first
//! `len(original)` bytes of the stamped file is the attested fingerprint,
//! and a signature inside the original still covers the bytes it covered.
//!
//! The update adds, and changes nothing that exists:
//!
//! - one form XObject that draws the stamp (a white box, the QR as filled
//!   rectangles, a few lines of text in Helvetica);
//! - for each stamped page, a new version of the page object whose content
//!   is `q`, the original content streams untouched, then `Q q <matrix> cm
//!   /ViperQR Do Q`, and whose resources are the ones the page had plus the
//!   form.

use anyhow::{anyhow, bail, Context, Result};
use lopdf::{dictionary, Dictionary, Document, IncrementalDocument, Object, ObjectId, Stream};

use super::qr::{format_number, QrMatrix};

/// Points in a millimetre.
const PT_PER_MM: f64 = 72.0 / 25.4;
/// Size of the text of the stamp, in points.
const FONT_SIZE: f64 = 6.0;
/// Distance between two lines of text, in points.
const LEADING: f64 = 7.5;
/// Space between the symbol and the text, and after the text, in points.
const TEXT_GAP: f64 = 4.0;
/// Name of the form among the XObject resources of a page. A page that has
/// one already gets `ViperQR1`, `ViperQR2`, ...
pub const XOBJECT_NAME: &str = "ViperQR";

/// Which corner of the page, as a reader sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Corner {
    #[default]
    BottomRight,
    BottomLeft,
    TopRight,
    TopLeft,
}

impl Corner {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "bottom-right" => Some(Self::BottomRight),
            "bottom-left" => Some(Self::BottomLeft),
            "top-right" => Some(Self::TopRight),
            "top-left" => Some(Self::TopLeft),
            _ => None,
        }
    }
}

/// Which pages get the stamp. Pages count from 1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PageSelection {
    #[default]
    Last,
    All,
    Pages(Vec<u32>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct StampOptions {
    pub pages: PageSelection,
    pub corner: Corner,
    /// Distance of the stamp from the two edges of its corner.
    pub margin_mm: f64,
    /// Side of the QR symbol, quiet zone included. Made larger when a
    /// module would be too small to print ([`QrMatrix::printed_side_mm`]).
    pub size_mm: f64,
}

impl Default for StampOptions {
    fn default() -> Self {
        Self {
            pages: PageSelection::Last,
            corner: Corner::BottomRight,
            margin_mm: 10.0,
            size_mm: 25.0,
        }
    }
}

/// A stamped PDF and what was done to it.
#[derive(Debug, Clone, PartialEq)]
pub struct Stamped {
    /// The original bytes followed by the update.
    pub pdf: Vec<u8>,
    /// The pages stamped, from 1.
    pub pages: Vec<u32>,
    pub page_count: u32,
    /// Side of the QR symbol as printed, quiet zone included.
    pub side_mm: f64,
    /// Width and height of the whole stamp.
    pub width_mm: f64,
    pub height_mm: f64,
    /// The original carries a PDF signature (a `/ByteRange`).
    pub original_is_signed: bool,
    /// Whether the original had no readable cross-reference data, so that
    /// the update carries a table of every object instead of chaining to
    /// one.
    pub original_table_rebuilt: bool,
}

/// Widths of the printable ASCII characters of Helvetica, in thousandths of
/// the font size (Adobe font metrics of the standard 14 fonts), from the
/// space (32) to the tilde (126).
const HELVETICA_WIDTHS: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556,
    556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667,
    611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667,
    667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500,
    222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

/// A line of the stamp as it is drawn: printable ASCII, anything else a `?`.
fn printable(line: &str) -> String {
    line.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Width of a line in points.
fn text_width(line: &str) -> f64 {
    let units: u32 = line
        .bytes()
        .map(|b| {
            let index = usize::from(b.saturating_sub(32));
            u32::from(HELVETICA_WIDTHS.get(index).copied().unwrap_or(556))
        })
        .sum();
    f64::from(units) * FONT_SIZE / 1000.0
}

fn pdf_string(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 2);
    out.push('(');
    for c in line.chars() {
        if matches!(c, '(' | ')' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push(')');
    out
}

/// The stamp: its size in points and the content of its form.
struct StampForm {
    width: f64,
    height: f64,
    content: Vec<u8>,
}

fn build_form(qr: &QrMatrix, lines: &[String], side_mm: f64) -> StampForm {
    let side = side_mm * PT_PER_MM;
    let lines: Vec<String> = lines.iter().map(|line| printable(line)).collect();
    let text = lines
        .iter()
        .map(|line| text_width(line))
        .fold(0.0, f64::max);
    let width = if lines.is_empty() {
        side
    } else {
        side + TEXT_GAP + text + TEXT_GAP
    };
    let height = side;
    let module = side / qr.size_with_quiet_zone() as f64;

    let mut content = String::new();
    // White under the whole stamp, then the symbol in module units.
    content.push_str("q\n1 g\n");
    content.push_str(&format!(
        "0 0 {} {} re\nf\n0 g\n",
        format_number(width),
        format_number(height)
    ));
    content.push_str(&format!(
        "q\n{m} 0 0 {m} 0 0 cm\n",
        m = format_number(module)
    ));
    content.push_str(&qr.to_pdf_path());
    content.push_str("Q\n");
    if !lines.is_empty() {
        // The block of lines, centred on the height of the symbol.
        let block = LEADING * (lines.len() as f64 - 1.0) + FONT_SIZE;
        let first_baseline = (height + block) / 2.0 - FONT_SIZE * 0.8;
        content.push_str(&format!(
            "BT\n/F1 {} Tf\n{} TL\n1 0 0 1 {} {} Tm\n",
            format_number(FONT_SIZE),
            format_number(LEADING),
            format_number(side + TEXT_GAP),
            format_number(first_baseline)
        ));
        for (index, line) in lines.iter().enumerate() {
            if index > 0 {
                content.push_str("T*\n");
            }
            content.push_str(&pdf_string(line));
            content.push_str(" Tj\n");
        }
        content.push_str("ET\n");
    }
    content.push_str("Q\n");
    StampForm {
        width,
        height,
        content: content.into_bytes(),
    }
}

/// A number of the file, direct or behind a reference.
fn number(doc: &Document, object: &Object) -> Option<f64> {
    match doc.dereference(object).ok()?.1 {
        Object::Integer(value) => Some(*value as f64),
        Object::Real(value) => Some(*value),
        _ => None,
    }
}

/// An attribute of a page, its own or inherited from the page tree
/// (ISO 32000-1, inheritance of page attributes), with a reference followed.
fn inherited<'a>(doc: &'a Document, page_id: ObjectId, key: &[u8]) -> Option<&'a Object> {
    let mut id = page_id;
    // A page tree deeper than this is a loop.
    for _ in 0..64 {
        let node = doc.get_dictionary(id).ok()?;
        if let Ok(value) = node.get(key) {
            return doc.dereference(value).ok().map(|(_, object)| object);
        }
        id = node.get(b"Parent").ok()?.as_reference().ok()?;
    }
    None
}

/// A rectangle of the file as `(left, bottom, right, top)`.
fn rectangle(doc: &Document, object: &Object) -> Option<(f64, f64, f64, f64)> {
    let values: Vec<f64> = object
        .as_array()
        .ok()?
        .iter()
        .filter_map(|value| number(doc, value))
        .collect();
    match values.as_slice() {
        [x0, y0, x1, y1] => Some((x0.min(*x1), y0.min(*y1), x0.max(*x1), y0.max(*y1))),
        _ => None,
    }
}

/// What of a page decides where the stamp goes.
#[derive(Debug, Clone, Copy, PartialEq)]
struct PageGeometry {
    /// The visible box in user space: the crop box, inside the media box.
    left: f64,
    bottom: f64,
    right: f64,
    top: f64,
    /// Clockwise rotation when displayed: 0, 90, 180 or 270.
    rotate: u16,
    /// Points in a unit of user space (`/UserUnit`).
    user_unit: f64,
}

impl PageGeometry {
    fn read(doc: &Document, page_id: ObjectId, page_number: u32) -> Result<Self> {
        let media = inherited(doc, page_id, b"MediaBox")
            .and_then(|object| rectangle(doc, object))
            .ok_or_else(|| anyhow!("page {page_number} has no usable /MediaBox"))?;
        let crop = inherited(doc, page_id, b"CropBox")
            .and_then(|object| rectangle(doc, object))
            .unwrap_or(media);
        let (left, bottom) = (crop.0.max(media.0), crop.1.max(media.1));
        let (right, top) = (crop.2.min(media.2), crop.3.min(media.3));
        if right - left <= 0.0 || top - bottom <= 0.0 {
            bail!("page {page_number} has an empty visible area");
        }
        let rotate = inherited(doc, page_id, b"Rotate")
            .and_then(|object| number(doc, object))
            .map(|degrees| (degrees.rem_euclid(360.0)).round() as u16)
            .filter(|degrees| degrees % 90 == 0)
            .unwrap_or(0)
            % 360;
        let user_unit = doc
            .get_dictionary(page_id)
            .ok()
            .and_then(|page| page.get(b"UserUnit").ok())
            .and_then(|object| number(doc, object))
            .filter(|unit| *unit > 0.0)
            .unwrap_or(1.0);
        Ok(Self {
            left,
            bottom,
            right,
            top,
            rotate,
            user_unit,
        })
    }

    /// Width and height of the page as displayed, in points.
    fn displayed_size(&self) -> (f64, f64) {
        let width = (self.right - self.left) * self.user_unit;
        let height = (self.top - self.bottom) * self.user_unit;
        if self.rotate.is_multiple_of(180) {
            (width, height)
        } else {
            (height, width)
        }
    }

    /// The matrix that takes the stamp, whose bottom left corner sits at
    /// `(x, y)` points from the bottom left corner of the page as
    /// displayed, to user space: the six operands of `cm`.
    fn placement(&self, x: f64, y: f64) -> [f64; 6] {
        let scale = 1.0 / self.user_unit;
        let (width, height) = (self.right - self.left, self.top - self.bottom);
        // Displayed frame to user space: the inverse of the rotation a
        // viewer applies. `(a, b, c, d)` turns the axes, `(e, f)` is where
        // the bottom left corner of the displayed page lies in user space.
        let (a, b, c, d, e, f) = match self.rotate {
            90 => (0.0, 1.0, -1.0, 0.0, self.left + width, self.bottom),
            180 => (
                -1.0,
                0.0,
                0.0,
                -1.0,
                self.left + width,
                self.bottom + height,
            ),
            270 => (0.0, -1.0, 1.0, 0.0, self.left, self.bottom + height),
            _ => (1.0, 0.0, 0.0, 1.0, self.left, self.bottom),
        };
        let (x, y) = (x * scale, y * scale);
        [
            a * scale,
            b * scale,
            c * scale,
            d * scale,
            a * x + c * y + e,
            b * x + d * y + f,
        ]
    }
}

/// The content streams of a page, as the references its `/Contents` holds.
fn content_references(doc: &Document, page: &Dictionary) -> Vec<Object> {
    let Ok(contents) = page.get(b"Contents") else {
        return Vec::new();
    };
    match contents {
        Object::Reference(id) => match doc.get_object(*id) {
            // A reference to an array of streams.
            Ok(Object::Array(items)) => items.clone(),
            _ => vec![Object::Reference(*id)],
        },
        Object::Array(items) => items.clone(),
        _ => Vec::new(),
    }
}

/// The resources a page draws with (its own or inherited), as a dictionary
/// of its own that also names the form.
fn resources_with_form(
    doc: &Document,
    page_id: ObjectId,
    form_id: ObjectId,
) -> (Dictionary, String) {
    let mut resources = match inherited(doc, page_id, b"Resources") {
        Some(Object::Dictionary(dictionary)) => dictionary.clone(),
        _ => Dictionary::new(),
    };
    let mut xobjects = match resources
        .get(b"XObject")
        .ok()
        .and_then(|object| doc.dereference(object).ok())
    {
        Some((_, Object::Dictionary(dictionary))) => dictionary.clone(),
        _ => Dictionary::new(),
    };
    let mut name = XOBJECT_NAME.to_string();
    let mut suffix = 0u32;
    while xobjects.has(name.as_bytes()) {
        suffix += 1;
        name = format!("{XOBJECT_NAME}{suffix}");
    }
    xobjects.set(name.as_bytes(), Object::Reference(form_id));
    resources.set("XObject", Object::Dictionary(xobjects));
    (resources, name)
}

/// Stamp `original` with the symbol `qr` and the `lines` of text beside it.
pub fn stamp(
    original: &[u8],
    qr: &QrMatrix,
    lines: &[String],
    options: &StampOptions,
) -> Result<Stamped> {
    if !(10.0..=100.0).contains(&options.size_mm) {
        bail!("the side of the QR must be between 10 and 100 mm");
    }
    if !(0.0..=100.0).contains(&options.margin_mm) {
        bail!("the margin must be between 0 and 100 mm");
    }
    let previous = Document::load_mem(original)
        .map_err(|err| anyhow!("the file is not a PDF this tool can read: {err}"))?;
    if previous.is_encrypted() || previous.was_encrypted() {
        bail!(
            "the PDF is encrypted: a stamp would have to be encrypted with it. Stamp the \
             document before protecting it, or use `pqcd print qr` and place the image yourself"
        );
    }
    // A file whose cross-reference data could not be read as written (lopdf
    // found its objects by scanning, as every reader does on such a file)
    // gives an update nothing to chain to: the update then carries a
    // complete table instead of a `/Prev`.
    let rebuilt_table = match previous.xref_recovery {
        Some(lopdf::xref::XrefRecovery::Reconstructed) => Some(previous.reference_table.clone()),
        _ => None,
    };
    let all_pages = previous.get_pages();
    let page_count = u32::try_from(all_pages.len()).context("too many pages")?;
    if page_count == 0 {
        bail!("the PDF has no page");
    }
    let mut selected: Vec<u32> = match &options.pages {
        PageSelection::Last => vec![page_count],
        PageSelection::All => (1..=page_count).collect(),
        PageSelection::Pages(pages) => pages.clone(),
    };
    selected.sort_unstable();
    selected.dedup();
    if let Some(bad) = selected
        .iter()
        .find(|page| **page == 0 || **page > page_count)
    {
        bail!("there is no page {bad}: the PDF has {page_count} page(s), counted from 1");
    }

    let side_mm = qr.printed_side_mm(options.size_mm);
    let form = build_form(qr, lines, side_mm);
    let margin = options.margin_mm * PT_PER_MM;

    // Everything is computed on the previous revision before anything is
    // added to the update.
    struct Placement {
        page_number: u32,
        page_id: ObjectId,
        matrix: [f64; 6],
    }
    let mut placements = Vec::with_capacity(selected.len());
    for page_number in &selected {
        let page_id = *all_pages
            .get(page_number)
            .ok_or_else(|| anyhow!("page {page_number} is not in the page tree"))?;
        let geometry = PageGeometry::read(&previous, page_id, *page_number)?;
        let (page_width, page_height) = geometry.displayed_size();
        if form.width + 2.0 * margin > page_width || form.height + 2.0 * margin > page_height {
            bail!(
                "page {page_number} is {:.0} x {:.0} mm: a stamp of {:.0} x {:.0} mm with a \
                 margin of {:.0} mm does not fit",
                page_width / PT_PER_MM,
                page_height / PT_PER_MM,
                form.width / PT_PER_MM,
                form.height / PT_PER_MM,
                options.margin_mm
            );
        }
        let x = match options.corner {
            Corner::BottomLeft | Corner::TopLeft => margin,
            Corner::BottomRight | Corner::TopRight => page_width - margin - form.width,
        };
        let y = match options.corner {
            Corner::BottomLeft | Corner::BottomRight => margin,
            Corner::TopLeft | Corner::TopRight => page_height - margin - form.height,
        };
        placements.push(Placement {
            page_number: *page_number,
            page_id,
            matrix: geometry.placement(x, y),
        });
    }

    let mut update = IncrementalDocument::create_from(original.to_vec(), previous);
    let font_id = update.new_document.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let mut form_stream = Stream::new(
        dictionary! {
            "Type" => "XObject",
            "Subtype" => "Form",
            "FormType" => 1,
            "BBox" => vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Real(form.width),
                Object::Real(form.height),
            ],
            "Resources" => dictionary! {
                "Font" => dictionary! { "F1" => Object::Reference(font_id) },
            },
        },
        form.content,
    );
    form_stream
        .compress()
        .map_err(|err| anyhow!("failed to compress the stamp: {err}"))?;
    let form_id = update.new_document.add_object(form_stream);
    // Saves the graphics state before the content of the page, so that
    // whatever that content leaves behind (a matrix, a clip, a colour) is
    // gone when the stamp is drawn.
    let save_id = update
        .new_document
        .add_object(Stream::new(Dictionary::new(), b"q\n".to_vec()));

    for placement in &placements {
        let previous = update.get_prev_documents();
        let mut page = previous
            .get_dictionary(placement.page_id)
            .map_err(|err| anyhow!("page {} cannot be read: {err}", placement.page_number))?
            .clone();
        let (resources, name) = resources_with_form(previous, placement.page_id, form_id);
        let mut contents = vec![Object::Reference(save_id)];
        contents.extend(content_references(previous, &page));
        let matrix: Vec<String> = placement.matrix.iter().map(|v| format_number(*v)).collect();
        let draw = format!("\nQ\nq\n{} cm\n/{name} Do\nQ\n", matrix.join(" "));
        let draw_id = update
            .new_document
            .add_object(Stream::new(Dictionary::new(), draw.into_bytes()));
        contents.push(Object::Reference(draw_id));
        page.set("Contents", Object::Array(contents));
        page.set("Resources", Object::Dictionary(resources));
        update
            .new_document
            .set_object(placement.page_id, Object::Dictionary(page));
    }

    let mut pdf = Vec::with_capacity(original.len() + 32 * 1024);
    update
        .save_to(&mut pdf)
        .map_err(|err| anyhow!("failed to write the stamped PDF: {err}"))?;
    if let Some(table) = &rebuilt_table {
        pdf = with_complete_table(pdf, original.len(), table)?;
    }
    if !pdf.starts_with(original) {
        bail!("internal error: the stamped PDF does not start with the original bytes");
    }
    Ok(Stamped {
        pdf,
        pages: selected,
        page_count,
        side_mm,
        width_mm: form.width / PT_PER_MM,
        height_mm: form.height / PT_PER_MM,
        original_is_signed: find(original, b"/ByteRange").is_some(),
        original_table_rebuilt: rebuilt_table.is_some(),
    })
}

/// The update lopdf wrote for an original with no readable cross-reference
/// data, with its last section replaced by a table of **every** object: the
/// ones of the original at the offsets the scan found, the ones of the
/// update at theirs. Without it a reader that trusts the table of the
/// update finds five objects and no catalog. Nothing before the table moves.
fn with_complete_table(
    mut pdf: Vec<u8>,
    original_len: usize,
    scanned: &lopdf::xref::Xref,
) -> Result<Vec<u8>> {
    use lopdf::xref::XrefEntry;
    let broken = || {
        anyhow!(
            "the PDF has no readable cross-reference table and the update could not be given \
             a complete one. Use `pqcd print qr` and place the image yourself"
        )
    };
    let tail_at = rfind(&pdf, b"startxref").ok_or_else(broken)?;
    let table_at: usize = std::str::from_utf8(&pdf[tail_at + b"startxref".len()..])
        .ok()
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .ok_or_else(broken)?;
    if table_at < original_len || !pdf[table_at..].starts_with(b"xref") {
        return Err(broken());
    }
    let trailer_at = table_at + find(&pdf[table_at..tail_at], b"trailer").ok_or_else(broken)?;
    let trailer = pdf[trailer_at..tail_at].to_vec();

    // Offsets: the scan of the original, then the section lopdf wrote.
    let mut offsets: std::collections::BTreeMap<u32, (usize, u16)> = Default::default();
    for (id, entry) in &scanned.entries {
        match entry {
            XrefEntry::Normal { offset, generation } => {
                offsets.insert(*id, (*offset as usize, *generation));
            }
            XrefEntry::Compressed { .. } => bail!(
                "the PDF has no readable cross-reference table and keeps objects in object \
                 streams: an update cannot index them. Use `pqcd print qr` and place the \
                 image yourself"
            ),
            XrefEntry::Free | XrefEntry::UnusableFree => {}
        }
    }
    let section = std::str::from_utf8(&pdf[table_at..trailer_at]).map_err(|_| broken())?;
    let mut lines = section.lines().skip(1);
    while let Some(head) = lines.next() {
        let mut head = head.split_whitespace();
        let (Some(first), Some(count)) = (
            head.next().and_then(|n| n.parse::<u32>().ok()),
            head.next().and_then(|n| n.parse::<u32>().ok()),
        ) else {
            return Err(broken());
        };
        for id in first..first.checked_add(count).ok_or_else(broken)? {
            let mut entry = lines.next().ok_or_else(broken)?.split_whitespace();
            let offset: usize = entry
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or_else(broken)?;
            let generation: u16 = entry
                .next()
                .and_then(|n| n.parse().ok())
                .ok_or_else(broken)?;
            if entry.next() == Some("n") {
                offsets.insert(id, (offset, generation));
            }
        }
    }
    offsets.remove(&0);

    pdf.truncate(table_at);
    let size = offsets.keys().next_back().map_or(1, |id| id + 1);
    pdf.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for id in 1..size {
        match offsets.get(&id) {
            Some((offset, generation)) => {
                pdf.extend_from_slice(format!("{offset:010} {generation:05} n \n").as_bytes())
            }
            None => pdf.extend_from_slice(b"0000000000 65535 f \n"),
        }
    }
    pdf.extend_from_slice(&trailer);
    pdf.extend_from_slice(format!("startxref\n{table_at}\n%%EOF").as_bytes());
    Ok(pdf)
}

fn rfind(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// For each stamped page of `pdf`: `(page number, name of the form among
/// its XObject resources, placement matrix)`. Reads the file back the way
/// any PDF reader would.
pub fn stamps_of(pdf: &[u8]) -> Result<Vec<(u32, String, [f64; 6])>> {
    let doc = Document::load_mem(pdf).map_err(|err| anyhow!("not a readable PDF: {err}"))?;
    let mut found = Vec::new();
    for (page_number, page_id) in doc.get_pages() {
        let Some(Object::Dictionary(resources)) = inherited(&doc, page_id, b"Resources") else {
            continue;
        };
        let Some((_, Object::Dictionary(xobjects))) = resources
            .get(b"XObject")
            .ok()
            .and_then(|object| doc.dereference(object).ok())
        else {
            continue;
        };
        let content = String::from_utf8_lossy(&doc.get_page_content(page_id)).to_string();
        for (name, _) in xobjects.iter() {
            let name = String::from_utf8_lossy(name).to_string();
            if !name.starts_with(XOBJECT_NAME) {
                continue;
            }
            let draw = format!(" cm\n/{name} Do\n");
            let Some(at) = content.find(&draw) else {
                continue;
            };
            let before = content.get(..at).unwrap_or("");
            let operands: Vec<f64> = before
                .rsplit('\n')
                .next()
                .unwrap_or("")
                .split(' ')
                .filter_map(|value| value.parse().ok())
                .collect();
            if let Ok(matrix) = <[f64; 6]>::try_from(operands.as_slice()) {
                found.push((page_number, name, matrix));
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
