// SPDX-License-Identifier: Apache-2.0
//! A reader of DER tag-length-value triples, enough to walk an OCSP
//! response, a CRL envelope and a certificate extension. Definite lengths
//! only; a tag number above 30 is refused.

/// One element: its tag byte, its content, and the whole encoding.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_OID: u8 = 0x06;
pub const TAG_ENUMERATED: u8 = 0x0a;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;

/// Reads the elements of a byte string one after the other.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.data.first().copied()
    }

    /// The next element, whatever it is.
    pub fn any(&mut self) -> Result<Tlv<'a>, String> {
        let data = self.data;
        let (&tag, rest) = data.split_first().ok_or("unexpected end of data")?;
        if tag & 0x1f == 0x1f {
            return Err("multi-byte tag".to_string());
        }
        let (&first, rest) = rest.split_first().ok_or("truncated length")?;
        let (length, header) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return Err("unsupported length encoding".to_string());
            }
            let bytes = rest.get(..count).ok_or("truncated length")?;
            let length = bytes
                .iter()
                .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
            (length, 2 + count)
        };
        let end = header.checked_add(length).ok_or("length overflow")?;
        let raw = data.get(..end).ok_or("element longer than its container")?;
        let content = raw
            .get(header..)
            .ok_or("element longer than its container")?;
        self.data = data.get(end..).unwrap_or(&[]);
        Ok(Tlv { tag, content, raw })
    }

    /// The next element, which must carry `tag`.
    pub fn expect(&mut self, tag: u8, what: &str) -> Result<Tlv<'a>, String> {
        let tlv = self.any().map_err(|e| format!("{what}: {e}"))?;
        if tlv.tag != tag {
            return Err(format!(
                "{what}: expected tag 0x{tag:02x}, found 0x{:02x}",
                tlv.tag
            ));
        }
        Ok(tlv)
    }

    /// The next element if it carries `tag`.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Tlv<'a>>, String> {
        if self.peek_tag() == Some(tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }
}

impl<'a> Tlv<'a> {
    pub fn reader(&self) -> Reader<'a> {
        Reader::new(self.content)
    }

    /// The bytes of a BIT STRING that has no unused bits.
    pub fn bit_string_bytes(&self) -> Result<&'a [u8], String> {
        match self.content.split_first() {
            Some((0, bytes)) if self.tag == TAG_BIT_STRING => Ok(bytes),
            _ => Err("not a BIT STRING of whole bytes".to_string()),
        }
    }
}

/// Dotted form of the content of an OBJECT IDENTIFIER.
pub fn oid_to_string(content: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for (index, byte) in content.iter().enumerate() {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if arcs.is_empty() && index < content.len() {
                let first = if value < 80 { value / 40 } else { 2 };
                arcs.push(first);
                arcs.push(value - first * 40);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Content of a non-negative INTEGER without its leading zero bytes.
pub fn integer_magnitude(content: &[u8]) -> &[u8] {
    let zeros = content.iter().take_while(|b| **b == 0).count();
    content
        .get(zeros.min(content.len().saturating_sub(1))..)
        .unwrap_or(content)
}

/// DER encoding of one element.
pub fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let bytes = length.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let significant = bytes.get(skip..).unwrap_or(&[]);
        out.push(0x80 | significant.len() as u8);
        out.extend_from_slice(significant);
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn reads_what_it_writes() {
        let long = vec![0xAB; 300];
        let inner = [encode(TAG_INTEGER, &[5]), encode(TAG_OCTET_STRING, &long)].concat();
        let outer = encode(TAG_SEQUENCE, &inner);
        let mut reader = Reader::new(&outer);
        let seq = reader.expect(TAG_SEQUENCE, "outer").expect("sequence");
        assert!(reader.is_empty());
        assert_eq!(seq.raw, outer.as_slice());
        let mut fields = seq.reader();
        assert_eq!(fields.expect(TAG_INTEGER, "n").expect("int").content, [5]);
        assert_eq!(
            fields
                .optional(TAG_BIT_STRING)
                .expect("none")
                .map(|t| t.tag),
            None
        );
        assert_eq!(
            fields
                .expect(TAG_OCTET_STRING, "o")
                .expect("octets")
                .content,
            long
        );
        assert!(fields.any().is_err());
    }

    #[test]
    fn truncated_and_odd_encodings_are_errors() {
        for bad in [
            &[0x30][..],
            &[0x30, 0x05, 0x01],
            &[0x30, 0x80, 0, 0],
            &[0x1f, 0x01, 0x00],
            &[0x30, 0x85, 1, 1, 1, 1, 1],
        ] {
            assert!(Reader::new(bad).any().is_err(), "{bad:02x?}");
        }
    }

    #[test]
    fn object_identifiers() {
        assert_eq!(
            oid_to_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
            "1.2.840.113549.1.1.11"
        );
        assert_eq!(
            oid_to_string(&[0x04, 0x00, 0x8e, 0x46, 0x01, 0x01]),
            "0.4.0.1862.1.1"
        );
        assert_eq!(oid_to_string(&[0x55, 0x1d, 0x1f]), "2.5.29.31"); // OID
        assert_eq!(integer_magnitude(&[0, 0x80]), [0x80]);
        assert_eq!(integer_magnitude(&[0]), [0]);
    }
}
