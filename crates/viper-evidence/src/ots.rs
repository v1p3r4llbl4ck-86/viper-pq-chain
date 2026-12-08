// SPDX-License-Identifier: Apache-2.0
//! OpenTimestamps proofs: the binary format, read and written, and the
//! replay of a proof down to a Bitcoin block header. No network.
//!
//! An OpenTimestamps proof says: "apply these operations to your digest and
//! you get a value that is in Bitcoin block N". This module implements the
//! part of the format a calendar proof uses; the reference is the
//! `python-opentimestamps` library (`opentimestamps/core/`).
//!
//! # Format
//!
//! A **timestamp** is a tree. Each node holds a message (a byte string); the
//! root holds the digest that was stamped. A node has attestations (claims
//! about its message) and operations, each leading to a child whose message
//! is the operation applied to this node's message. Serialized, depth first:
//!
//! ```text
//! timestamp := item*  last-item            every item but the last is
//! item      := 0xff  entry                 prefixed by 0xff
//! last-item := entry
//! entry     := 0x00 attestation            a claim about this message
//!            | op  timestamp               an operation, then the child
//! op        := 0x08                        SHA-256
//!            | 0x03                        RIPEMD-160
//!            | 0xf0 varbytes               append these bytes
//!            | 0xf1 varbytes               prepend these bytes
//! attestation := tag[8]  varbytes(payload)
//!   tag 05 88 96 0d 73 d7 19 01   Bitcoin: payload = varuint(block height);
//!                                 the message is the Merkle root of the
//!                                 transactions of that block, in the byte
//!                                 order of the block header
//!   tag 83 df e3 0d 2e f9 0c 8e   pending: payload = varbytes(calendar URL);
//!                                 the calendar promises a Bitcoin
//!                                 attestation for this message, later, at
//!                                 GET <url>/timestamp/<hex(message)>
//! varuint   := little-endian base 128, high bit set on all bytes but the last
//! varbytes  := varuint(length) bytes
//! ```
//!
//! A **detached proof** (an `.ots` file, what `ots verify` reads) is a
//! header, the hash that was applied to the file, the digest, and the
//! timestamp of that digest:
//!
//! ```text
//! file := magic[31]  varuint(1)  0x08  digest[32]  timestamp
//! magic = 00 "OpenTimestamps" 00 00 "Proof" 00 bf 89 e2 e8 84 e8 92 94
//! ```
//!
//! A calendar answers `POST /digest` (body: the digest) and
//! `GET /timestamp/<hex>` with a bare timestamp, no header.
//!
//! # What is left out
//!
//! The operations SHA-1 (`0x02`), Keccak-256 (`0x67`), reverse (`0xf2`) and
//! hexlify (`0xf3`) exist in the format and are refused here by name: the
//! path from a digest to a Bitcoin block is SHA-256, append and prepend
//! (and RIPEMD-160 in the earliest proofs, where the digest rode in a
//! Bitcoin address). Attestations of other chains are kept as opaque and
//! prove nothing here.

use sha2::{Digest, Sha256};

/// Header of a detached proof file.
pub const HEADER_MAGIC: &[u8] =
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
/// Version of the detached file format.
pub const FILE_VERSION: u64 = 1;

const TAG_ATTESTATION: u8 = 0x00;
const TAG_FORK: u8 = 0xff;
const OP_SHA256: u8 = 0x08;
const OP_RIPEMD160: u8 = 0x03;
const OP_APPEND: u8 = 0xf0;
const OP_PREPEND: u8 = 0xf1;

const BITCOIN_TAG: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
const PENDING_TAG: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

/// Longest message, and longest argument of an operation (as upstream).
pub const MAX_MSG_LEN: usize = 4096;
/// Longest payload of an attestation (as upstream).
const MAX_ATTESTATION_PAYLOAD: usize = 8192;
/// Longest calendar URL in a pending attestation (as upstream).
const MAX_URI_LEN: usize = 1000;
/// Deepest tree read (as upstream).
const MAX_DEPTH: usize = 256;
/// Largest proof read.
pub const MAX_PROOF_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OtsError {
    #[error("the proof ends early ({0})")]
    Truncated(&'static str),
    #[error("{0} bytes after the end of the proof")]
    Trailing(usize),
    #[error("not an OpenTimestamps proof file (wrong header)")]
    BadMagic,
    #[error("proof file version {0}, this reads version 1")]
    BadVersion(u64),
    #[error("the proof is over a file hash other than SHA-256 (tag {0:#04x})")]
    BadFileHash(u8),
    #[error("operation {0} is not supported (SHA-256, RIPEMD-160, append and prepend are)")]
    UnsupportedOp(String),
    #[error("{0}")]
    Invalid(String),
    #[error("the proof is {0} bytes, more than the {MAX_PROOF_BYTES} read")]
    TooLarge(usize),
}

/// One step of a proof.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Op {
    Sha256,
    Ripemd160,
    Append(Vec<u8>),
    Prepend(Vec<u8>),
}

impl Op {
    /// The operation applied to a message.
    pub fn apply(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(msg).to_vec(),
            Self::Ripemd160 => ripemd::Ripemd160::digest(msg).to_vec(),
            Self::Append(suffix) => [msg, suffix].concat(),
            Self::Prepend(prefix) => [prefix.as_slice(), msg].concat(),
        }
    }
}

/// A claim about a message.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Attestation {
    /// The message is the Merkle root of the Bitcoin block at `height`.
    Bitcoin { height: u64 },
    /// The calendar at `uri` will attest this message later.
    Pending { uri: String },
    /// Something this module does not interpret.
    Unknown { tag: [u8; 8], payload: Vec<u8> },
}

/// A node of a proof: a message, what is claimed about it, and what follows
/// from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timestamp {
    pub msg: Vec<u8>,
    pub attestations: Vec<Attestation>,
    pub ops: Vec<(Op, Timestamp)>,
}

struct Input<'a> {
    rest: &'a [u8],
}

impl<'a> Input<'a> {
    fn bytes(&mut self, n: usize, what: &'static str) -> Result<&'a [u8], OtsError> {
        let (head, tail) = self
            .rest
            .split_at_checked(n)
            .ok_or(OtsError::Truncated(what))?;
        self.rest = tail;
        Ok(head)
    }

    fn byte(&mut self, what: &'static str) -> Result<u8, OtsError> {
        Ok(self.bytes(1, what)?.first().copied().unwrap_or_default())
    }

    fn varuint(&mut self, what: &'static str) -> Result<u64, OtsError> {
        let mut value: u64 = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.byte(what)?;
            let bits = u64::from(byte & 0x7f);
            if shift == 63 && bits > 1 {
                break;
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(OtsError::Invalid(format!("{what}: a number above 64 bits")))
    }

    fn varbytes(&mut self, max: usize, what: &'static str) -> Result<&'a [u8], OtsError> {
        let len = self.varuint(what)?;
        let len = usize::try_from(len)
            .ok()
            .filter(|&len| len <= max)
            .ok_or_else(|| OtsError::Invalid(format!("{what}: {len} bytes, at most {max}")))?;
        self.bytes(len, what)
    }
}

fn write_varuint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn write_varbytes(bytes: &[u8], out: &mut Vec<u8>) {
    write_varuint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn uri_is_plain(uri: &[u8]) -> bool {
    uri.iter()
        .all(|b| b.is_ascii_alphanumeric() || b"-._/:".contains(b))
}

impl Attestation {
    fn read(input: &mut Input<'_>) -> Result<Self, OtsError> {
        let tag: [u8; 8] = input
            .bytes(8, "attestation tag")?
            .try_into()
            .map_err(|_| OtsError::Truncated("attestation tag"))?;
        let payload = input.varbytes(MAX_ATTESTATION_PAYLOAD, "attestation payload")?;
        let mut inner = Input { rest: payload };
        let attestation = match tag {
            BITCOIN_TAG => Self::Bitcoin {
                height: inner.varuint("Bitcoin block height")?,
            },
            PENDING_TAG => {
                let uri = inner.varbytes(MAX_URI_LEN, "calendar URL")?;
                if !uri_is_plain(uri) {
                    return Err(OtsError::Invalid(
                        "the calendar URL of a pending attestation has characters outside \
                         letters, digits and -._/:"
                            .to_string(),
                    ));
                }
                Self::Pending {
                    uri: String::from_utf8_lossy(uri).into_owned(),
                }
            }
            _ => {
                return Ok(Self::Unknown {
                    tag,
                    payload: payload.to_vec(),
                })
            }
        };
        if !inner.rest.is_empty() {
            return Err(OtsError::Invalid(
                "an attestation has bytes after its content".to_string(),
            ));
        }
        Ok(attestation)
    }

    fn write(&self, out: &mut Vec<u8>) {
        let (tag, payload) = match self {
            Self::Bitcoin { height } => {
                let mut payload = Vec::new();
                write_varuint(*height, &mut payload);
                (BITCOIN_TAG, payload)
            }
            Self::Pending { uri } => {
                let mut payload = Vec::new();
                write_varbytes(uri.as_bytes(), &mut payload);
                (PENDING_TAG, payload)
            }
            Self::Unknown { tag, payload } => (*tag, payload.clone()),
        };
        out.extend_from_slice(&tag);
        write_varbytes(&payload, out);
    }
}

impl Op {
    fn read(tag: u8, input: &mut Input<'_>) -> Result<Self, OtsError> {
        let unsupported = |name: &str| Err(OtsError::UnsupportedOp(name.to_string()));
        match tag {
            OP_SHA256 => Ok(Self::Sha256),
            OP_RIPEMD160 => Ok(Self::Ripemd160),
            OP_APPEND | OP_PREPEND => {
                let arg = input.varbytes(MAX_MSG_LEN, "operation argument")?;
                if arg.is_empty() {
                    return Err(OtsError::Invalid(
                        "append or prepend of nothing".to_string(),
                    ));
                }
                Ok(if tag == OP_APPEND {
                    Self::Append(arg.to_vec())
                } else {
                    Self::Prepend(arg.to_vec())
                })
            }
            0x02 => unsupported("SHA-1"),
            0x67 => unsupported("Keccak-256"),
            0xf2 => unsupported("reverse"),
            0xf3 => unsupported("hexlify"),
            other => Err(OtsError::Invalid(format!(
                "unknown operation tag {other:#04x}"
            ))),
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Sha256 => out.push(OP_SHA256),
            Self::Ripemd160 => out.push(OP_RIPEMD160),
            Self::Append(arg) => {
                out.push(OP_APPEND);
                write_varbytes(arg, out);
            }
            Self::Prepend(arg) => {
                out.push(OP_PREPEND);
                write_varbytes(arg, out);
            }
        }
    }
}

impl Timestamp {
    /// An empty node for `msg`: nothing claimed, nothing following.
    pub fn new(msg: Vec<u8>) -> Self {
        Self {
            msg,
            attestations: Vec::new(),
            ops: Vec::new(),
        }
    }

    fn read(msg: Vec<u8>, input: &mut Input<'_>, depth: usize) -> Result<Self, OtsError> {
        if depth > MAX_DEPTH {
            return Err(OtsError::Invalid(format!(
                "the proof is more than {MAX_DEPTH} operations deep"
            )));
        }
        if msg.len() > MAX_MSG_LEN {
            return Err(OtsError::Invalid(format!(
                "a message of {} bytes, at most {MAX_MSG_LEN}",
                msg.len()
            )));
        }
        let mut node = Self::new(msg);
        loop {
            let mut tag = input.byte("timestamp")?;
            let more = tag == TAG_FORK;
            if more {
                tag = input.byte("timestamp")?;
            }
            if tag == TAG_ATTESTATION {
                let attestation = Attestation::read(input)?;
                if !node.attestations.contains(&attestation) {
                    node.attestations.push(attestation);
                }
            } else {
                let op = Op::read(tag, input)?;
                let child = Self::read(op.apply(&node.msg), input, depth + 1)?;
                match node.ops.iter_mut().find(|(existing, _)| *existing == op) {
                    Some((_, existing)) => existing.merge(child)?,
                    None => node.ops.push((op, child)),
                }
            }
            if !more {
                return Ok(node);
            }
        }
    }

    /// Read the timestamp of `msg` from a calendar answer: the whole of
    /// `bytes`, nothing after it.
    pub fn parse(msg: &[u8], bytes: &[u8]) -> Result<Self, OtsError> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(OtsError::TooLarge(bytes.len()));
        }
        let mut input = Input { rest: bytes };
        let timestamp = Self::read(msg.to_vec(), &mut input, 0)?;
        if !input.rest.is_empty() {
            return Err(OtsError::Trailing(input.rest.len()));
        }
        Ok(timestamp)
    }

    fn write(&self, out: &mut Vec<u8>) {
        let mut attestations: Vec<&Attestation> = self.attestations.iter().collect();
        attestations.sort();
        let mut ops: Vec<&(Op, Timestamp)> = self.ops.iter().collect();
        ops.sort_by(|a, b| a.0.cmp(&b.0));
        let items = attestations.len() + ops.len();
        let mut written = 0;
        let mut prefix = |out: &mut Vec<u8>| {
            written += 1;
            if written < items {
                out.push(TAG_FORK);
            }
        };
        for attestation in attestations {
            prefix(out);
            out.push(TAG_ATTESTATION);
            attestation.write(out);
        }
        for (op, child) in ops {
            prefix(out);
            op.write(out);
            child.write(out);
        }
    }

    /// The bare serialization (what a calendar sends). A node with nothing
    /// claimed and nothing following cannot be written: `None`.
    pub fn serialize(&self) -> Option<Vec<u8>> {
        if !self.is_well_formed() {
            return None;
        }
        let mut out = Vec::new();
        self.write(&mut out);
        Some(out)
    }

    fn is_well_formed(&self) -> bool {
        (!self.attestations.is_empty() || !self.ops.is_empty())
            && self.ops.iter().all(|(_, child)| child.is_well_formed())
    }

    /// Add what `other` knows about the same message.
    pub fn merge(&mut self, other: Timestamp) -> Result<(), OtsError> {
        if self.msg != other.msg {
            return Err(OtsError::Invalid(
                "two timestamps of different messages cannot be merged".to_string(),
            ));
        }
        for attestation in other.attestations {
            if !self.attestations.contains(&attestation) {
                self.attestations.push(attestation);
            }
        }
        for (op, child) in other.ops {
            match self.ops.iter_mut().find(|(existing, _)| *existing == op) {
                Some((_, existing)) => existing.merge(child)?,
                None => self.ops.push((op, child)),
            }
        }
        Ok(())
    }

    /// Every attestation of the tree with the message it is about.
    pub fn all_attestations(&self) -> Vec<(&[u8], &Attestation)> {
        let mut out: Vec<(&[u8], &Attestation)> = self
            .attestations
            .iter()
            .map(|a| (self.msg.as_slice(), a))
            .collect();
        for (_, child) in &self.ops {
            out.extend(child.all_attestations());
        }
        out
    }

    /// The node whose message is `msg`, if the tree has one.
    pub fn find_mut(&mut self, msg: &[u8]) -> Option<&mut Timestamp> {
        if self.msg == msg {
            return Some(self);
        }
        self.ops
            .iter_mut()
            .find_map(|(_, child)| child.find_mut(msg))
    }

    /// At least one Bitcoin attestation in the tree.
    pub fn is_complete(&self) -> bool {
        self.all_attestations()
            .iter()
            .any(|(_, a)| matches!(a, Attestation::Bitcoin { .. }))
    }

    /// (message, calendar URL) of every pending attestation.
    pub fn pending(&self) -> Vec<(Vec<u8>, String)> {
        self.all_attestations()
            .into_iter()
            .filter_map(|(msg, a)| match a {
                Attestation::Pending { uri } => Some((msg.to_vec(), uri.clone())),
                _ => None,
            })
            .collect()
    }
}

/// A detached proof: a SHA-256 digest and its timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachedProof {
    pub digest: [u8; 32],
    pub timestamp: Timestamp,
}

impl DetachedProof {
    /// A proof made of what a calendar answered to `POST /digest`.
    pub fn from_calendar_response(digest: &[u8; 32], response: &[u8]) -> Result<Self, OtsError> {
        Ok(Self {
            digest: *digest,
            timestamp: Timestamp::parse(digest, response)?,
        })
    }

    /// Read a detached proof file.
    pub fn parse(bytes: &[u8]) -> Result<Self, OtsError> {
        if bytes.len() > MAX_PROOF_BYTES {
            return Err(OtsError::TooLarge(bytes.len()));
        }
        let mut input = Input { rest: bytes };
        if input.bytes(HEADER_MAGIC.len(), "file header").ok() != Some(HEADER_MAGIC) {
            return Err(OtsError::BadMagic);
        }
        let version = input.varuint("file version")?;
        if version != FILE_VERSION {
            return Err(OtsError::BadVersion(version));
        }
        let file_hash = input.byte("file hash")?;
        if file_hash != OP_SHA256 {
            return Err(OtsError::BadFileHash(file_hash));
        }
        let digest: [u8; 32] = input
            .bytes(32, "digest")?
            .try_into()
            .map_err(|_| OtsError::Truncated("digest"))?;
        let timestamp = Timestamp::parse(&digest, input.rest)?;
        Ok(Self { digest, timestamp })
    }

    /// The detached proof file: what `ots verify` and `ots info` read.
    pub fn serialize(&self) -> Option<Vec<u8>> {
        let mut out = HEADER_MAGIC.to_vec();
        write_varuint(FILE_VERSION, &mut out);
        out.push(OP_SHA256);
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.timestamp.serialize()?);
        Some(out)
    }
}

fn sha256d(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

/// A hash the way Bitcoin software shows it: byte-reversed hex.
pub fn bitcoin_hex(internal: &[u8]) -> String {
    hex::encode(internal.iter().rev().copied().collect::<Vec<u8>>())
}

/// The easiest target Bitcoin has ever accepted (compact form `1d00ffff`),
/// as a 256-bit big-endian number.
const POW_LIMIT: [u8; 32] = {
    let mut limit = [0u8; 32];
    limit[4] = 0xff;
    limit[5] = 0xff;
    limit
};

/// An 80-byte Bitcoin block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitcoinHeader(pub [u8; 80]);

impl BitcoinHeader {
    /// From hex (160 characters), as block explorers and
    /// `bitcoin-cli getblockheader <hash> false` give it.
    pub fn from_hex(text: &str) -> Result<Self, String> {
        let bytes = hex::decode(text.trim())
            .map_err(|e| format!("a Bitcoin block header must be hex: {e}"))?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        <[u8; 80]>::try_from(bytes)
            .map(Self)
            .map_err(|_| format!("a Bitcoin block header is 80 bytes, got {}", bytes.len()))
    }

    fn field<const N: usize>(&self, at: usize) -> [u8; N] {
        self.0
            .get(at..at + N)
            .and_then(|s| s.try_into().ok())
            .unwrap_or([0u8; N])
    }

    /// The Merkle root of the transactions, in header byte order: what a
    /// Bitcoin attestation's message must equal.
    pub fn merkle_root(&self) -> [u8; 32] {
        self.field(36)
    }

    /// The time the miner wrote, Unix seconds.
    pub fn time(&self) -> u64 {
        u64::from(u32::from_le_bytes(self.field(68)))
    }

    /// The block hash, in internal byte order (see [`bitcoin_hex`]).
    pub fn block_hash(&self) -> [u8; 32] {
        sha256d(&self.0)
    }

    /// The header carries the work it claims: its hash is at or below the
    /// target its `bits` field states, and that target is no easier than
    /// the easiest Bitcoin has ever accepted. This makes a header costly to
    /// invent; it does **not** show that the block is in the Bitcoin chain:
    /// only a Bitcoin node (or several independent explorers) can.
    pub fn check_proof_of_work(&self) -> Result<(), String> {
        let bits = u32::from_le_bytes(self.field(72));
        let exponent = (bits >> 24) as usize;
        let mantissa = bits & 0x007f_ffff;
        if bits & 0x0080_0000 != 0 || mantissa == 0 || !(3..=32).contains(&exponent) {
            return Err(format!(
                "the header states an invalid target ({bits:#010x})"
            ));
        }
        // target = mantissa * 256^(exponent - 3), big-endian on 32 bytes.
        let mut target = [0u8; 32];
        let mantissa_bytes = mantissa.to_be_bytes();
        for (i, byte) in mantissa_bytes.iter().skip(1).enumerate() {
            // The three mantissa bytes sit `exponent` bytes from the end.
            if let Some(slot) = (32 + i)
                .checked_sub(exponent)
                .and_then(|at| target.get_mut(at))
            {
                *slot = *byte;
            } else if *byte != 0 {
                return Err(format!(
                    "the header states an invalid target ({bits:#010x})"
                ));
            }
        }
        if target > POW_LIMIT {
            return Err(
                "the header states a target easier than Bitcoin has ever accepted".to_string(),
            );
        }
        let mut hash = self.block_hash();
        hash.reverse();
        if hash > target {
            return Err("the hash of the header is above the target it states".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    // Real proofs published with the reference client, from
    // https://github.com/opentimestamps/opentimestamps-client (examples/):
    // a complete proof (Bitcoin block 358391), a pending one, and one that
    // forks to two calendars.
    const HELLO_WORLD: &[u8] = include_bytes!("../tests/fixtures/hello-world.txt.ots");
    const INCOMPLETE: &[u8] = include_bytes!("../tests/fixtures/incomplete.txt.ots");
    const TWO_CALENDARS: &[u8] = include_bytes!("../tests/fixtures/two-calendars.txt.ots");
    // What two public calendars answered on 2026-12-08 to `POST /digest`
    // with the anchor digest of the test window of `specs/evidence.md`.
    const VECTOR_ALICE: &[u8] =
        include_bytes!("../tests/fixtures/vector-alice.calendar-response.bin");
    const VECTOR_FINNEY: &[u8] =
        include_bytes!("../tests/fixtures/vector-finney.calendar-response.bin");
    const VECTOR_DIGEST: &str = "5426113672155072cea667cb9177c10dc54e6d7ab185543408762a899fad2851";
    /// Header of Bitcoin block 358391
    /// (000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319),
    /// as any Bitcoin node or block explorer gives it.
    const HEADER_358391: &str = "02000000b96394585a281b7e5f438fd1c9ed492645a1fd61cb3802040000000000000000007ee445d23ad061af4a36b809501fab1ac4f2d7e7a739817dd0cbb7ec661b8a1e376755f58616186272def6";

    #[test]
    fn varuint_round_trip() {
        for value in [
            0u64,
            1,
            127,
            128,
            300,
            358_391,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut bytes = Vec::new();
            write_varuint(value, &mut bytes);
            let mut input = Input { rest: &bytes };
            assert_eq!(input.varuint("n").unwrap(), value);
            assert!(input.rest.is_empty());
        }
        // Eleven continuation bytes: more than 64 bits.
        let mut input = Input { rest: &[0xff; 11] };
        assert!(input.varuint("n").is_err());
    }

    #[test]
    fn hello_world_replays_to_block_358391() {
        let proof = DetachedProof::parse(HELLO_WORLD).unwrap();
        // SHA-256 of the file "Hello World!\n".
        assert_eq!(
            hex::encode(proof.digest),
            "03ba204e50d126e4674c005e04d82e84c21366780af1f43bd54a37816b6ab340"
        );
        assert!(proof.timestamp.is_complete());
        assert!(proof.timestamp.pending().is_empty());
        let attestations = proof.timestamp.all_attestations();
        assert_eq!(attestations.len(), 1);
        let (merkle_root, attestation) = attestations[0];
        assert_eq!(attestation, &Attestation::Bitcoin { height: 358_391 });
        // The Merkle root explorers show for that block.
        assert_eq!(
            bitcoin_hex(merkle_root),
            "8a1b66ecb7cbd07d8139a7e7d7f2c41aab1f5009b8364aaf61d03ad245e47e00"
        );
        let header = BitcoinHeader::from_hex(HEADER_358391).unwrap();
        assert_eq!(header.merkle_root().as_slice(), merkle_root);
        header.check_proof_of_work().unwrap();
        assert_eq!(header.time(), 1_432_827_678);
        assert_eq!(
            bitcoin_hex(&header.block_hash()),
            "000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319"
        );
        // Written again, the file is the same bytes.
        assert_eq!(proof.serialize().unwrap(), HELLO_WORLD);
    }

    #[test]
    fn a_changed_header_has_no_work_and_another_root() {
        let mut bytes = hex::decode(HEADER_358391).unwrap();
        bytes[40] ^= 1;
        let header = BitcoinHeader::from_bytes(&bytes).unwrap();
        assert!(header.check_proof_of_work().is_err());
        assert!(BitcoinHeader::from_hex("00").is_err());
        // A header that states a trivially easy target is refused whatever
        // its hash.
        let mut easy = hex::decode(HEADER_358391).unwrap();
        easy[72..76].copy_from_slice(&0x207f_ffffu32.to_le_bytes());
        assert!(BitcoinHeader::from_bytes(&easy)
            .unwrap()
            .check_proof_of_work()
            .unwrap_err()
            .contains("easier"));
    }

    #[test]
    fn pending_and_forked_proofs() {
        let incomplete = DetachedProof::parse(INCOMPLETE).unwrap();
        assert!(!incomplete.timestamp.is_complete());
        let pending = incomplete.timestamp.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(
            pending[0].1,
            "https://alice.btc.calendar.opentimestamps.org"
        );
        // The commitment a calendar is asked about later: a hash, with the
        // calendar's time before it and its nonce after.
        assert_eq!(pending[0].0.len(), 4 + 32 + 8);
        assert_eq!(incomplete.serialize().unwrap(), INCOMPLETE);

        let two = DetachedProof::parse(TWO_CALENDARS).unwrap();
        let uris: Vec<String> = two.timestamp.pending().into_iter().map(|p| p.1).collect();
        assert_eq!(
            uris,
            vec![
                "https://alice.btc.calendar.opentimestamps.org",
                "https://bob.btc.calendar.opentimestamps.org"
            ]
        );
        assert_eq!(two.serialize().unwrap(), TWO_CALENDARS);
    }

    #[test]
    fn calendar_answers_for_the_test_window() {
        let digest: [u8; 32] = hex::decode(VECTOR_DIGEST).unwrap().try_into().unwrap();
        let alice = DetachedProof::from_calendar_response(&digest, VECTOR_ALICE).unwrap();
        assert_eq!(
            alice.timestamp.pending()[0].1,
            "https://alice.btc.calendar.opentimestamps.org"
        );
        let finney = DetachedProof::from_calendar_response(&digest, VECTOR_FINNEY).unwrap();
        assert_eq!(
            finney.timestamp.pending()[0].1,
            "https://finney.calendar.eternitywall.com"
        );
        // As a detached file it reads back, and both merge into one proof.
        let file = alice.serialize().unwrap();
        assert_eq!(DetachedProof::parse(&file).unwrap(), alice);
        let mut both = alice.clone();
        both.timestamp.merge(finney.timestamp.clone()).unwrap();
        assert_eq!(both.timestamp.pending().len(), 2);
        let merged = DetachedProof::parse(&both.serialize().unwrap()).unwrap();
        assert_eq!(merged.timestamp.pending().len(), 2);
        // The same answer for another digest is a proof of something else:
        // it parses, and commits to another message.
        let mut other = digest;
        other[0] ^= 1;
        let elsewhere = DetachedProof::from_calendar_response(&other, VECTOR_ALICE).unwrap();
        assert_ne!(
            elsewhere.timestamp.pending()[0].0,
            alice.timestamp.pending()[0].0
        );
    }

    #[test]
    fn upgrade_is_a_merge_at_the_pending_message() {
        // Take the complete proof, cut it where a calendar would have left
        // it pending, then graft the rest back: the way an upgrade works.
        let complete = DetachedProof::parse(HELLO_WORLD).unwrap();
        // Walk three operations down: that node plays the calendar commitment.
        let mut node = &complete.timestamp;
        for _ in 0..3 {
            node = &node.ops[0].1;
        }
        let commitment = node.msg.clone();
        let rest = node.serialize().unwrap();

        let mut pending = complete.clone();
        let cut = pending.timestamp.find_mut(&commitment).unwrap();
        cut.ops.clear();
        cut.attestations.push(Attestation::Pending {
            uri: "https://calendar.example".to_string(),
        });
        assert!(!pending.timestamp.is_complete());
        let pending = DetachedProof::parse(&pending.serialize().unwrap()).unwrap();

        let mut upgraded = pending.clone();
        let (msg, _) = upgraded.timestamp.pending()[0].clone();
        assert_eq!(msg, commitment);
        let fetched = Timestamp::parse(&msg, &rest).unwrap();
        upgraded
            .timestamp
            .find_mut(&msg)
            .unwrap()
            .merge(fetched)
            .unwrap();
        assert!(upgraded.timestamp.is_complete());
        let bitcoin: Vec<_> = upgraded
            .timestamp
            .all_attestations()
            .into_iter()
            .filter(|(_, a)| matches!(a, Attestation::Bitcoin { .. }))
            .collect();
        assert_eq!(bitcoin[0].0, complete.timestamp.all_attestations()[0].0);
    }

    #[test]
    fn malformed_proofs_are_refused_with_the_reason() {
        // Wrong header.
        let mut bad = HELLO_WORLD.to_vec();
        bad[3] ^= 1;
        assert_eq!(DetachedProof::parse(&bad), Err(OtsError::BadMagic));
        // Version 2.
        let mut bad = HELLO_WORLD.to_vec();
        bad[HEADER_MAGIC.len()] = 2;
        assert_eq!(DetachedProof::parse(&bad), Err(OtsError::BadVersion(2)));
        // A file hashed with SHA-1.
        let mut bad = HELLO_WORLD.to_vec();
        bad[HEADER_MAGIC.len() + 1] = 0x02;
        assert_eq!(DetachedProof::parse(&bad), Err(OtsError::BadFileHash(0x02)));
        // Cut short, and with something after the end.
        assert!(matches!(
            DetachedProof::parse(&HELLO_WORLD[..HELLO_WORLD.len() - 1]),
            Err(OtsError::Truncated(_))
        ));
        let mut long = HELLO_WORLD.to_vec();
        long.push(0);
        assert_eq!(DetachedProof::parse(&long), Err(OtsError::Trailing(1)));
        // An operation outside the supported set, by name.
        let digest = [0u8; 32];
        assert_eq!(
            Timestamp::parse(&digest, &[0x02, 0x00]),
            Err(OtsError::UnsupportedOp("SHA-1".to_string()))
        );
        assert!(matches!(
            Timestamp::parse(&digest, &[0x55]),
            Err(OtsError::Invalid(_))
        ));
        // A calendar URL with characters a URL of a calendar never has.
        let mut evil = Vec::new();
        Attestation::Pending {
            uri: "https://x/?a=b".to_string(),
        }
        .write(&mut evil);
        let mut bytes = vec![0x00];
        bytes.extend_from_slice(&evil);
        assert!(matches!(
            Timestamp::parse(&digest, &bytes),
            Err(OtsError::Invalid(_))
        ));
        // Too deep.
        let mut deep = vec![OP_SHA256; MAX_DEPTH + 2];
        deep.push(0x00);
        Attestation::Bitcoin { height: 1 }.write(&mut deep);
        assert!(matches!(
            Timestamp::parse(&digest, &deep),
            Err(OtsError::Invalid(_))
        ));
    }

    #[test]
    fn one_byte_changed_in_an_operation_changes_the_root() {
        let original = DetachedProof::parse(HELLO_WORLD).unwrap();
        let root = original.timestamp.all_attestations()[0].0.to_vec();
        // Inside the argument of the first prepend (the Bitcoin transaction).
        let mut bad = HELLO_WORLD.to_vec();
        bad[HEADER_MAGIC.len() + 2 + 32 + 10] ^= 1;
        let changed = DetachedProof::parse(&bad).unwrap();
        assert_ne!(changed.timestamp.all_attestations()[0].0, root.as_slice());
        let header = BitcoinHeader::from_hex(HEADER_358391).unwrap();
        assert_ne!(
            header.merkle_root().as_slice(),
            changed.timestamp.all_attestations()[0].0
        );
    }
}
