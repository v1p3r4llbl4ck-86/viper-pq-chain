// SPDX-License-Identifier: Apache-2.0
//! A reader of DER elements, just enough for a time-stamp token.
//!
//! It walks tag-length-value triples and hands back slices of the input, so
//! the bytes a signature covers are the bytes that were received, never a
//! re-encoding. Definite lengths only by default: a token in BER with
//! indefinite lengths is refused, not guessed at. A reader made with
//! [`Reader::new_ber`] also walks indefinite lengths, for the one caller that
//! describes files it did not ask for (`cms`): signed files written by
//! streaming tools are BER.

/// Universal tags used by a token.
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;
/// `[0]` and `[1]`, constructed, context class.
pub(crate) const TAG_CONTEXT_0: u8 = 0xa0;
pub(crate) const TAG_CONTEXT_1: u8 = 0xa1;
/// `[0]`, primitive, context class.
pub(crate) const TAG_CONTEXT_0_PRIMITIVE: u8 = 0x80;

/// One element: its tag, its content, and the whole of it (tag and length
/// included).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
    /// The reader this element came from accepts indefinite lengths, and so
    /// do the readers made from it.
    ber: bool,
}

impl<'a> Tlv<'a> {
    /// A reader over the elements inside this one.
    pub fn reader(&self) -> Reader<'a> {
        Reader {
            rest: self.content,
            ber: self.ber,
            depth: 0,
        }
    }

    /// The element was written with an indefinite length: `raw` ends with
    /// the end-of-contents marker and is not DER.
    pub fn is_indefinite(&self) -> bool {
        self.raw.get(1) == Some(&0x80)
    }
}

/// Deepest nesting of indefinite lengths a BER reader follows.
const MAX_INDEFINITE_DEPTH: u8 = 32;

/// Reads elements one after the other from a byte slice.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
    ber: bool,
    /// Nesting of indefinite lengths being walked to find their end.
    depth: u8,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            rest: data,
            ber: false,
            depth: 0,
        }
    }

    /// A reader that also accepts indefinite lengths (BER).
    pub fn new_ber(data: &'a [u8]) -> Self {
        Self {
            rest: data,
            ber: true,
            depth: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// The tag of the next element, if there is one.
    pub fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next element, whatever its tag.
    pub fn any(&mut self) -> Result<Tlv<'a>, String> {
        let all = self.rest;
        let (&tag, after_tag) = all
            .split_first()
            .ok_or_else(|| "the data ends where an element was expected".to_string())?;
        if tag & 0x1f == 0x1f {
            return Err(format!("tag {tag:#04x}: multi-byte tags are not supported"));
        }
        let (&first, after_first) = after_tag
            .split_first()
            .ok_or_else(|| "the data ends inside a length".to_string())?;
        let (len, body) = if first < 0x80 {
            (usize::from(first), after_first)
        } else if first == 0x80 {
            if !self.ber {
                return Err("indefinite length (BER) is not supported; DER is required".to_string());
            }
            if tag & 0x20 == 0 {
                return Err(format!(
                    "tag {tag:#04x}: an indefinite length on a primitive element"
                ));
            }
            if self.depth >= MAX_INDEFINITE_DEPTH {
                return Err("indefinite lengths nested too deep".to_string());
            }
            // The content runs to the end-of-contents marker (two zero
            // bytes) at this level: walk the elements inside to find it.
            let mut inner = Reader {
                rest: after_first,
                ber: true,
                depth: self.depth + 1,
            };
            while !inner.rest.starts_with(&[0, 0]) {
                inner.any()?;
            }
            let content_len = after_first.len() - inner.rest.len();
            let content = after_first.get(..content_len).unwrap_or(after_first);
            let rest = inner.rest.get(2..).unwrap_or(&[]);
            let consumed = all.len() - rest.len();
            let raw = all.get(..consumed).unwrap_or(all);
            self.rest = rest;
            return Ok(Tlv {
                tag,
                content,
                raw,
                ber: true,
            });
        } else {
            let count = usize::from(first & 0x7f);
            if count > 4 {
                return Err(format!("a length written on {count} bytes is too long"));
            }
            let (len_bytes, body) = after_first
                .split_at_checked(count)
                .ok_or_else(|| "the data ends inside a length".to_string())?;
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
            (len, body)
        };
        let (content, rest) = body.split_at_checked(len).ok_or_else(|| {
            format!(
                "an element of tag {tag:#04x} says {len} bytes, {} are left",
                body.len()
            )
        })?;
        let consumed = all.len() - rest.len();
        let raw = all.get(..consumed).unwrap_or(all);
        self.rest = rest;
        Ok(Tlv {
            tag,
            content,
            raw,
            ber: self.ber,
        })
    }

    /// The next element, which must have this tag.
    pub fn expect(&mut self, tag: u8, what: &str) -> Result<Tlv<'a>, String> {
        let tlv = self.any().map_err(|e| format!("{what}: {e}"))?;
        if tlv.tag != tag {
            return Err(format!(
                "{what}: expected tag {tag:#04x}, found {:#04x}",
                tlv.tag
            ));
        }
        Ok(tlv)
    }

    /// The next element if it has this tag; nothing is consumed otherwise.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, String> {
        if self.peek_tag() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Nothing may be left.
    pub fn finish(&self, what: &str) -> Result<(), String> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(format!("{what}: {} bytes after the end", self.rest.len()))
        }
    }
}

/// An `AlgorithmIdentifier`: the content bytes of its object identifier and
/// whether it carries parameters other than NULL.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AlgorithmId<'a> {
    pub oid: &'a [u8],
    /// The parameters element when it is there and is not NULL.
    pub parameters: Option<Tlv<'a>>,
}

pub(crate) fn algorithm_id<'a>(tlv: &Tlv<'a>, what: &str) -> Result<AlgorithmId<'a>, String> {
    let mut r = tlv.reader();
    let oid = r.expect(TAG_OID, what)?.content;
    let parameters = if r.is_empty() {
        None
    } else {
        let p = r.any().map_err(|e| format!("{what}: {e}"))?;
        (p.tag != 0x05).then_some(p)
    };
    r.finish(what)?;
    Ok(AlgorithmId { oid, parameters })
}

/// The magnitude of an INTEGER: its content without leading zero bytes.
pub(crate) fn integer_magnitude(content: &[u8]) -> &[u8] {
    let zeros = content.iter().take_while(|&&b| b == 0).count();
    content.get(zeros..).unwrap_or(&[])
}

/// A small non-negative INTEGER as a number.
pub(crate) fn integer_u64(content: &[u8]) -> Option<u64> {
    if content.is_empty() || content.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    let magnitude = integer_magnitude(content);
    if magnitude.len() > 8 {
        return None;
    }
    Some(
        magnitude
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b)),
    )
}

/// An object identifier in the usual dotted notation, for display.
pub(crate) fn oid_to_string(content: &[u8]) -> String {
    let mut arcs: Vec<u128> = Vec::new();
    let mut value: u128 = 0;
    let mut first = true;
    for &byte in content {
        value = (value << 7) | u128::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if first {
                let (a, b) = match value {
                    0..=39 => (0, value),
                    40..=79 => (1, value - 40),
                    _ => (2, value - 80),
                };
                arcs.push(a);
                arcs.push(b);
                first = false;
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter()
        .map(u128::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Seconds since 1970-01-01T00:00:00Z of a civil date and time (proleptic
/// Gregorian calendar).
pub(crate) fn unix_seconds(
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
) -> Option<u64> {
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm), years counted from March.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// A `GeneralizedTime` in the form RFC 3161 asks for
/// (`YYYYMMDDhhmmss[.s...]Z`): Unix seconds, and the text as written.
pub(crate) fn generalized_time(content: &[u8]) -> Result<(u64, String), String> {
    let text = std::str::from_utf8(content)
        .map_err(|_| "the time is not text".to_string())?
        .to_string();
    let bad = || format!("the time {text:?} is not YYYYMMDDhhmmss[.s]Z");
    let body = text.strip_suffix('Z').ok_or_else(bad)?;
    let (whole, fraction) = match body.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (body, None),
    };
    if whole.len() != 14 || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    if fraction.is_some_and(|f| f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit())) {
        return Err(bad());
    }
    let field = |range: std::ops::Range<usize>| -> Option<u64> { whole.get(range)?.parse().ok() };
    let seconds = (|| {
        unix_seconds(
            field(0..4)?,
            field(4..6)?,
            field(6..8)?,
            field(8..10)?,
            field(10..12)?,
            field(12..14)?,
        )
    })()
    .ok_or_else(bad)?;
    Ok((seconds, text))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        let mut long = vec![0x04, 0x82, 0x01, 0x00];
        long.extend(std::iter::repeat_n(7u8, 256));
        long.extend_from_slice(&[0x02, 0x01, 0x05]);
        let mut r = Reader::new(&long);
        let first = r.expect(TAG_OCTET_STRING, "octets").unwrap();
        assert_eq!(first.content.len(), 256);
        assert_eq!(first.raw.len(), 260);
        let second = r.expect(TAG_INTEGER, "int").unwrap();
        assert_eq!(integer_u64(second.content), Some(5));
        r.finish("end").unwrap();
    }

    #[test]
    fn refuses_indefinite_truncated_and_wrong_tag() {
        assert!(Reader::new(&[0x30, 0x80, 0x00, 0x00])
            .any()
            .unwrap_err()
            .contains("indefinite"));
        assert!(Reader::new(&[0x30, 0x05, 0x00]).any().is_err());
        assert!(Reader::new(&[0x30]).any().is_err());
        assert!(Reader::new(&[0x02, 0x01, 0x00])
            .expect(TAG_SEQUENCE, "seq")
            .unwrap_err()
            .contains("expected tag 0x30"));
    }

    #[test]
    fn times() {
        assert_eq!(unix_seconds(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(unix_seconds(2000, 2, 29, 0, 0, 0), Some(951_782_400));
        assert_eq!(
            generalized_time(b"20261208074239Z").unwrap().0,
            1_796_715_759
        );
        assert_eq!(
            generalized_time(b"20261208074239.123Z").unwrap().0,
            1_796_715_759
        );
        assert!(generalized_time(b"20261208074239").is_err());
        assert!(generalized_time(b"2026120807423Z").is_err());
        assert!(generalized_time(b"20261308074239Z").is_err());
    }

    #[test]
    fn oid_text() {
        // sha-256, from its DER content bytes.
        let text = oid_to_string(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
        assert_eq!(text.split('.').count(), 9);
        assert!(text.starts_with("2.16.840"));
    }
}
