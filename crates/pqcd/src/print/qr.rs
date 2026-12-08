// SPDX-License-Identifier: BUSL-1.1
//! The QR symbol of a reference, and its drawings.
//!
//! The symbol is always drawn from its modules, as rectangles: an SVG path,
//! the path operators of a PDF, or the pixels of a PNG. Nothing here
//! rasterizes into a PDF.

use std::fmt::Write as _;

use anyhow::{anyhow, Result};
use qrcodegen::{QrCode, QrCodeEcc};

/// Modules of light margin a QR symbol needs on every side (ISO/IEC 18004).
pub const QUIET_ZONE: usize = 4;

/// Smallest module printed, in millimetres. Under this a symbol read from
/// paper with a phone camera starts to fail; a larger symbol is printed
/// larger instead.
pub const MIN_MODULE_MM: f64 = 0.30;

/// Error correction of the symbol: `M` restores about 15% of the codewords,
/// `Q` about 25%.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ecc {
    #[default]
    M,
    Q,
}

impl Ecc {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "m" | "M" => Some(Self::M),
            "q" | "Q" => Some(Self::Q),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::M => "M",
            Self::Q => "Q",
        }
    }
}

/// A QR symbol: `size` × `size` modules, without the quiet zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    size: usize,
    dark: Vec<bool>,
    version: u8,
    ecc: Ecc,
}

impl QrMatrix {
    /// The symbol of `text`, in byte mode, at the smallest version that
    /// holds it.
    pub fn encode(text: &str, ecc: Ecc) -> Result<Self> {
        let level = match ecc {
            Ecc::M => QrCodeEcc::Medium,
            Ecc::Q => QrCodeEcc::Quartile,
        };
        // `encode_binary` and not `encode_text`: one byte segment, and the
        // error correction level asked for, not a higher one that happens
        // to fit.
        let segments = [qrcodegen::QrSegment::make_bytes(text.as_bytes())];
        let code = QrCode::encode_segments_advanced(
            &segments,
            level,
            qrcodegen::Version::MIN,
            qrcodegen::Version::MAX,
            None,
            false,
        )
        .map_err(|_| {
            anyhow!(
                "{} bytes do not fit in a QR symbol at error correction {}",
                text.len(),
                ecc.name()
            )
        })?;
        let size = usize::try_from(code.size()).map_err(|_| anyhow!("QR size out of range"))?;
        let mut dark = Vec::with_capacity(size * size);
        for y in 0..code.size() {
            for x in 0..code.size() {
                dark.push(code.get_module(x, y));
            }
        }
        Ok(Self {
            size,
            dark,
            version: code.version().value(),
            ecc,
        })
    }

    /// Modules on a side, without the quiet zone: `17 + 4 × version`.
    pub fn size(&self) -> usize {
        self.size
    }

    /// Modules on a side with the quiet zone on both sides.
    pub fn size_with_quiet_zone(&self) -> usize {
        self.size + 2 * QUIET_ZONE
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn ecc(&self) -> Ecc {
        self.ecc
    }

    /// The side the symbol is printed at, quiet zone included: the side
    /// asked for, made larger when a module would be under
    /// [`MIN_MODULE_MM`].
    pub fn printed_side_mm(&self, requested_mm: f64) -> f64 {
        requested_mm.max(self.size_with_quiet_zone() as f64 * MIN_MODULE_MM)
    }

    /// Whether the module at column `x`, row `y` (from the top) is dark.
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.dark.get(y * self.size + x).copied().unwrap_or(false)
    }

    /// The dark modules as horizontal runs: `(x, y, length)`, rows from the
    /// top.
    pub fn runs(&self) -> Vec<(usize, usize, usize)> {
        let mut runs = Vec::new();
        for y in 0..self.size {
            let mut x = 0;
            while x < self.size {
                if !self.is_dark(x, y) {
                    x += 1;
                    continue;
                }
                let start = x;
                while x < self.size && self.is_dark(x, y) {
                    x += 1;
                }
                runs.push((start, y, x - start));
            }
        }
        runs
    }

    /// The symbol as an SVG image: a white square with the quiet zone, and
    /// one black path of rectangles. `side_mm` is the printed side, quiet
    /// zone included.
    pub fn to_svg(&self, side_mm: f64, title: &str) -> String {
        let total = self.size_with_quiet_zone();
        let mut path = String::new();
        for (x, y, len) in self.runs() {
            let _ = write!(
                path,
                "M{},{}h{}v1h-{}z",
                x + QUIET_ZONE,
                y + QUIET_ZONE,
                len,
                len
            );
        }
        let title = title
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{side}mm\" height=\"{side}mm\" \
             viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\">\n\
             <title>{title}</title>\n\
             <rect width=\"{total}\" height=\"{total}\" fill=\"#fff\"/>\n\
             <path fill=\"#000\" d=\"{path}\"/>\n\
             </svg>\n",
            side = format_number(side_mm),
        )
    }

    /// The symbol as a PNG image, one bit a pixel, `scale` pixels a module,
    /// quiet zone included.
    pub fn to_png(&self, scale: usize) -> Vec<u8> {
        let scale = scale.max(1);
        let total = self.size_with_quiet_zone();
        let side = total * scale;
        let row_bytes = side.div_ceil(8);
        // Scanlines: a filter byte (0, none) and the pixels, 1 = white.
        let mut raw = Vec::with_capacity((row_bytes + 1) * side);
        for py in 0..side {
            raw.push(0);
            let mut row = vec![0u8; row_bytes];
            for px in 0..side {
                let (mx, my) = (px / scale, py / scale);
                let dark = mx >= QUIET_ZONE
                    && my >= QUIET_ZONE
                    && self.is_dark(mx - QUIET_ZONE, my - QUIET_ZONE);
                if !dark {
                    if let Some(byte) = row.get_mut(px / 8) {
                        *byte |= 0x80 >> (px % 8);
                    }
                }
            }
            raw.extend_from_slice(&row);
        }
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        let mut header = Vec::with_capacity(13);
        header.extend_from_slice(&(side as u32).to_be_bytes());
        header.extend_from_slice(&(side as u32).to_be_bytes());
        // Bit depth 1, colour type 0 (greyscale), deflate, no filter set, no interlace.
        header.extend_from_slice(&[1, 0, 0, 0, 0]);
        png_chunk(&mut png, b"IHDR", &header);
        png_chunk(&mut png, b"IDAT", &zlib_stored(&raw));
        png_chunk(&mut png, b"IEND", &[]);
        png
    }

    /// The dark modules as the path of a PDF content stream, in module
    /// units with the origin at the bottom left of the quiet zone: every run
    /// a rectangle, all of them one path, filled once. One path and not one
    /// fill a rectangle, so that a renderer does not leave a seam between
    /// two rows.
    pub fn to_pdf_path(&self) -> String {
        let total = self.size_with_quiet_zone();
        let mut ops = String::new();
        for (x, y, len) in self.runs() {
            let bottom = total - QUIET_ZONE - y - 1;
            let _ = writeln!(ops, "{} {} {} 1 re", x + QUIET_ZONE, bottom, len);
        }
        ops.push_str("f\n");
        ops
    }
}

/// A number as PDF and SVG write it: at most four decimals, no exponent, no
/// trailing zeros.
pub fn format_number(value: f64) -> String {
    let text = format!("{value:.4}");
    let text = text.trim_end_matches('0').trim_end_matches('.');
    match text {
        "" | "-0" => "0".to_string(),
        other => other.to_string(),
    }
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(out.get(start..).unwrap_or(&[]));
    out.extend_from_slice(&crc.to_be_bytes());
}

/// CRC-32 of PNG (ISO 3309), bit by bit: the images are a few kilobytes.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A zlib stream (RFC 1950) of stored blocks (RFC 1951): no compression,
/// and no compressor to depend on.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut blocks = data.chunks(0xffff).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
        let len = block.len() as u16;
        out.push(u8::from(blocks.peek().is_none()));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for byte in data {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

/// Test support: read a QR symbol back from a greyscale picture with an
/// independent decoder.
#[cfg(test)]
pub(crate) mod testing {
    /// Decode the one QR symbol of a `width` × `height` picture whose pixel
    /// at `(x, y)` is dark when `dark(x, y)`.
    pub(crate) fn decode(
        width: usize,
        height: usize,
        dark: impl Fn(usize, usize) -> bool,
    ) -> String {
        let mut image = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            if dark(x, y) {
                0u8
            } else {
                255u8
            }
        });
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1, "one QR symbol expected in the picture");
        let (_meta, content) = grids[0].decode().expect("the QR symbol decodes");
        content
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "https://pqchain.agwswebconsulting.it/v/8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3?d=NiBrlnec7w7u6pZ-K7-4xGr04QIH7lyfMCRwcx--Rtx5tKLZis94_F8xW-aAK8n8";

    #[test]
    fn a_plain_reference_is_a_version_9_symbol_at_level_m() {
        assert_eq!(URL.len(), 170);
        let qr = QrMatrix::encode(URL, Ecc::M).unwrap();
        assert_eq!((qr.version(), qr.size(), qr.ecc()), (9, 53, Ecc::M));
        let qr = QrMatrix::encode(URL, Ecc::Q).unwrap();
        assert_eq!((qr.version(), qr.size()), (11, 61));
        assert!(QrMatrix::encode(&"x".repeat(3000), Ecc::M).is_err());
    }

    /// The table of specs/print-qr.md, "The symbol": a batch path adds
    /// `&p=` and 49 bytes a step in base64url.
    #[test]
    fn the_symbols_of_the_specification_have_the_stated_size() {
        let table: [(usize, usize, u8, usize, f64); 7] = [
            (0, 170, 9, 53, 25.0),
            (1, 239, 11, 61, 25.0),
            (2, 304, 13, 69, 25.0),
            (3, 369, 15, 77, 25.5),
            (5, 500, 17, 85, 27.9),
            (10, 827, 23, 109, 35.1),
            (20, 1480, 32, 145, 45.9),
        ];
        for (steps, length, version, modules, side) in table {
            let text = if steps == 0 {
                URL.to_string()
            } else {
                format!("{URL}&p={}", "A".repeat((steps * 49 * 4).div_ceil(3)))
            };
            assert_eq!(text.len(), length, "{steps} steps");
            let qr = QrMatrix::encode(&text, Ecc::M).unwrap();
            assert_eq!(
                (qr.version(), qr.size()),
                (version, modules),
                "{steps} steps"
            );
            assert!(
                (qr.printed_side_mm(25.0) - side).abs() < 0.05,
                "{steps} steps"
            );
        }
    }

    #[test]
    fn the_matrix_decodes_with_an_independent_reader() {
        for ecc in [Ecc::M, Ecc::Q] {
            let qr = QrMatrix::encode(URL, ecc).unwrap();
            let scale = 4;
            let side = qr.size_with_quiet_zone() * scale;
            let decoded = testing::decode(side, side, |x, y| {
                let (mx, my) = (x / scale, y / scale);
                mx >= QUIET_ZONE && my >= QUIET_ZONE && qr.is_dark(mx - QUIET_ZONE, my - QUIET_ZONE)
            });
            assert_eq!(decoded, URL);
        }
    }

    #[test]
    fn the_runs_cover_exactly_the_dark_modules() {
        let qr = QrMatrix::encode(URL, Ecc::M).unwrap();
        let mut seen = vec![false; qr.size() * qr.size()];
        for (x, y, len) in qr.runs() {
            for dx in 0..len {
                let cell = &mut seen[y * qr.size() + x + dx];
                assert!(!*cell, "a module is in two runs");
                *cell = true;
            }
        }
        for y in 0..qr.size() {
            for x in 0..qr.size() {
                assert_eq!(seen[y * qr.size() + x], qr.is_dark(x, y));
            }
        }
    }

    /// The rectangles of an SVG path or of a PDF path, painted on a grid of
    /// modules and read back.
    fn decode_rectangles(total: usize, rects: &[(usize, usize, usize)]) -> String {
        let mut grid = vec![false; total * total];
        for (x, top, len) in rects {
            for dx in 0..*len {
                grid[top * total + x + dx] = true;
            }
        }
        let scale = 4;
        testing::decode(total * scale, total * scale, |x, y| {
            grid[(y / scale) * total + x / scale]
        })
    }

    #[test]
    fn the_svg_path_draws_the_symbol() {
        let qr = QrMatrix::encode(URL, Ecc::M).unwrap();
        let svg = qr.to_svg(25.0, "a <title> & more");
        assert!(svg.contains("width=\"25mm\""));
        assert!(svg.contains("viewBox=\"0 0 61 61\""));
        assert!(svg.contains("<title>a &lt;title&gt; &amp; more</title>"));
        assert!(!svg.contains("<image"));
        let path = svg
            .split(" d=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let rects: Vec<(usize, usize, usize)> = path
            .split('z')
            .filter(|part| !part.is_empty())
            .map(|part| {
                let (xy, rest) = part.trim_start_matches('M').split_once('h').unwrap();
                let (x, y) = xy.split_once(',').unwrap();
                let len = rest.split('v').next().unwrap();
                (x.parse().unwrap(), y.parse().unwrap(), len.parse().unwrap())
            })
            .collect();
        assert_eq!(decode_rectangles(61, &rects), URL);
    }

    #[test]
    fn the_pdf_path_draws_the_symbol() {
        let qr = QrMatrix::encode(URL, Ecc::M).unwrap();
        let ops = qr.to_pdf_path();
        assert!(ops.ends_with("f\n"));
        let total = qr.size_with_quiet_zone();
        let rects: Vec<(usize, usize, usize)> = ops
            .lines()
            .filter(|line| line.ends_with(" re"))
            .map(|line| {
                let n: Vec<usize> = line
                    .split(' ')
                    .take(3)
                    .map(|v| v.parse().unwrap())
                    .collect();
                // PDF rows count from the bottom.
                (n[0], total - 1 - n[1], n[2])
            })
            .collect();
        assert_eq!(decode_rectangles(total, &rects), URL);
    }

    #[test]
    fn the_png_is_well_formed_and_decodes() {
        let qr = QrMatrix::encode(URL, Ecc::M).unwrap();
        let png = qr.to_png(3);
        assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        let side = qr.size_with_quiet_zone() * 3;
        assert_eq!(&png[16..20], &(side as u32).to_be_bytes());
        // Walk the chunks, check each CRC, collect the image data.
        let mut at = 8;
        let mut idat = Vec::new();
        let mut kinds = Vec::new();
        while at < png.len() {
            let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let kind = &png[at + 4..at + 8];
            let data = &png[at + 8..at + 8 + len];
            let crc = u32::from_be_bytes(png[at + 8 + len..at + 12 + len].try_into().unwrap());
            assert_eq!(crc, crc32(&png[at + 4..at + 8 + len]));
            if kind == b"IDAT" {
                idat.extend_from_slice(data);
            }
            kinds.push(String::from_utf8_lossy(kind).to_string());
            at += 12 + len;
        }
        assert_eq!(kinds, ["IHDR", "IDAT", "IEND"]);
        // Undo the stored blocks.
        let mut raw = Vec::new();
        let mut at = 2;
        loop {
            let last = idat[at] == 1;
            let len = u16::from_le_bytes([idat[at + 1], idat[at + 2]]) as usize;
            assert_eq!(
                !(len as u16),
                u16::from_le_bytes([idat[at + 3], idat[at + 4]])
            );
            raw.extend_from_slice(&idat[at + 5..at + 5 + len]);
            at += 5 + len;
            if last {
                break;
            }
        }
        assert_eq!(at + 4, idat.len());
        let row = side.div_ceil(8) + 1;
        assert_eq!(raw.len(), row * side);
        let decoded = testing::decode(side, side, |x, y| {
            raw[y * row + 1 + x / 8] & (0x80 >> (x % 8)) == 0
        });
        assert_eq!(decoded, URL);
        // The check values of the PNG and zlib specifications.
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(
            &zlib_stored(b"Wikipedia")[16..],
            &0x11e6_0398u32.to_be_bytes()
        );
    }

    #[test]
    fn numbers_are_written_without_noise() {
        assert_eq!(format_number(25.0), "25");
        assert_eq!(format_number(70.866_141_7), "70.8661");
        assert_eq!(format_number(-0.000_01), "0");
        assert_eq!(format_number(0.5), "0.5");
    }
}
