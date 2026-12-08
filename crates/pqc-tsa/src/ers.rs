// SPDX-License-Identifier: Apache-2.0
//! RFC 4998 Evidence Record Syntax (ERS): the DER of an `EvidenceRecord`,
//! the hash tree of an `ArchiveTimeStamp`, and its offline verification.
//!
//! ```text
//! EvidenceRecord ::= SEQUENCE {
//!     version                   INTEGER { v1(1) },
//!     digestAlgorithms          SEQUENCE OF AlgorithmIdentifier,
//!     cryptoInfos               [0] CryptoInfos OPTIONAL,
//!     encryptionInfo            [1] EncryptionInfo OPTIONAL,
//!     archiveTimeStampSequence  ArchiveTimeStampSequence }
//! ArchiveTimeStampSequence ::= SEQUENCE OF ArchiveTimeStampChain
//! ArchiveTimeStampChain    ::= SEQUENCE OF ArchiveTimeStamp
//! ArchiveTimeStamp ::= SEQUENCE {
//!     digestAlgorithm  [0] AlgorithmIdentifier OPTIONAL,
//!     attributes       [1] Attributes OPTIONAL,
//!     reducedHashtree  [2] SEQUENCE OF PartialHashtree OPTIONAL,
//!     timeStamp        ContentInfo }
//! PartialHashtree ::= SEQUENCE OF OCTET STRING
//! ```
//!
//! The module of the RFC has `IMPLICIT TAGS`: `[0]` and `[2]` replace the
//! `SEQUENCE` tag of what they wrap.
//!
//! # What is implemented
//!
//! * [`EvidenceRecord::encode`] and [`EvidenceRecord::decode`]. The decoder
//!   is strict: the bytes must be exactly what the encoder writes for what
//!   was read, so a length written on more bytes than needed, an element out
//!   of place or bytes after the end are refused. `cryptoInfos`,
//!   `encryptionInfo` and `attributes` are refused by name: this code neither
//!   writes them nor knows what they would change.
//! * [`build_tree`]: the hash tree of section 4.2 over groups of data
//!   objects, reduced for each group.
//! * [`root_of`]: section 4.3, from the hashes of the data objects through
//!   the reduced hash tree to the value that was time-stamped.
//! * [`verify_record`]: a record with one `ArchiveTimeStamp` — the hash tree
//!   and the RFC 3161 token ([`crate::token::verify_timestamp`]).
//!
//! # What is not
//!
//! A record that was renewed (more than one `ArchiveTimeStamp`, section 5)
//! decodes and encodes, and [`verify_record`] refuses it by name: time-stamp
//! renewal and hash-tree renewal are not checked here.
//!
//! # One ambiguity of the RFC, avoided
//!
//! Section 4.3 says to hash the concatenation of the values of a list. For a
//! first list of one value that reads as `H(h)`; the example of section 4.2
//! (`pht2 = SEQ(h3)`, joined by the value computed below it) and the
//! implementations read a lone value as itself. [`build_tree`] never writes
//! a first list of one value and [`root_of`] refuses one.

use crate::der::{
    algorithm_id, integer_u64, Reader, Tlv, TAG_CONTEXT_0, TAG_CONTEXT_1, TAG_INTEGER,
    TAG_OCTET_STRING, TAG_SEQUENCE,
};
use crate::token::{self, TokenError, VerifiedToken};
use crate::{
    der_integer_u64, der_null, der_object_identifier, der_octet_string, der_sequence, der_tag,
    ImprintAlg,
};

/// `[2]`, constructed, context class.
const TAG_CONTEXT_2: u8 = 0xa2;

/// A record larger than this is not read.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// The most lists a reduced hash tree may have (a tree of 2^64 leaves needs
/// that many).
pub const MAX_LISTS: usize = 64;
/// The most hash values in one list.
pub const MAX_LIST_VALUES: usize = 1024;

/// Why a record was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErsError {
    /// The bytes are not the DER of an `EvidenceRecord`.
    Malformed(String),
    /// Something of RFC 4998 this code does not check.
    Unsupported(String),
    /// The hash of a data object is not in the first list of the record.
    NotCovered(String),
    /// The first list holds hashes of something else than the data objects
    /// given.
    GroupMismatch(String),
    /// The time-stamp of the record does not stand.
    Token(TokenError),
}

impl core::fmt::Display for ErsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "not an RFC 4998 evidence record: {why}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::NotCovered(why) => write!(f, "not covered by the record: {why}"),
            Self::GroupMismatch(why) => write!(f, "data object group: {why}"),
            Self::Token(e) => write!(f, "time-stamp of the record: {e}"),
        }
    }
}

impl std::error::Error for ErsError {}

fn malformed(why: impl Into<String>) -> ErsError {
    ErsError::Malformed(why.into())
}

/// A digest `AlgorithmIdentifier` as it is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestAlgorithm {
    pub alg: ImprintAlg,
    /// The parameters are written as NULL (the older form) instead of left
    /// out (RFC 5754). Both mean the same.
    pub null_parameters: bool,
}

impl DigestAlgorithm {
    /// The form RFC 5754 prefers: no parameters.
    pub const fn new(alg: ImprintAlg) -> Self {
        Self {
            alg,
            null_parameters: false,
        }
    }

    fn encode(self, tag: u8, out: &mut Vec<u8>) {
        let mut body = Vec::new();
        der_object_identifier(self.alg.oid(), &mut body);
        if self.null_parameters {
            der_null(&mut body);
        }
        der_tag(tag, &body, out);
    }

    fn decode(tlv: &Tlv<'_>, what: &str) -> Result<Self, ErsError> {
        let id = algorithm_id(tlv, what).map_err(malformed)?;
        if id.parameters.is_some() {
            return Err(malformed(format!("{what}: parameters other than NULL")));
        }
        let alg = token::digest_alg(id.oid).ok_or_else(|| {
            ErsError::Unsupported(format!(
                "{what}: digest algorithm {} (SHA-256, SHA-384 and SHA-512 are read)",
                crate::der::oid_to_string(id.oid)
            ))
        })?;
        // `algorithm_id` drops a NULL: the length says whether one was there.
        let null_parameters = tlv.content.len() > id.oid.len() + 2;
        Ok(Self {
            alg,
            null_parameters,
        })
    }
}

/// One `ArchiveTimeStamp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimeStamp {
    /// `digestAlgorithm`. Absent: the algorithm of the time-stamp.
    pub digest_algorithm: Option<DigestAlgorithm>,
    /// `reducedHashtree`: lists of hash values, the first one nearest the
    /// data objects. Empty: the field is absent and the time-stamp is over
    /// the hash of the one data object.
    pub reduced_hashtree: Vec<Vec<Vec<u8>>>,
    /// `timeStamp`: the DER of an RFC 3161 `TimeStampToken` (a CMS
    /// `ContentInfo`), as received.
    pub time_stamp: Vec<u8>,
}

/// An `EvidenceRecord`, version 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    /// `digestAlgorithms`.
    pub digest_algorithms: Vec<DigestAlgorithm>,
    /// `archiveTimeStampSequence`: chains, each a list of time-stamps.
    pub sequence: Vec<Vec<ArchiveTimeStamp>>,
}

impl EvidenceRecord {
    /// A record with one `ArchiveTimeStamp`: `token` (an RFC 3161 answer or
    /// bare token) over the root of `reduced_hashtree`.
    pub fn single(
        alg: ImprintAlg,
        reduced_hashtree: Vec<Vec<Vec<u8>>>,
        token: &[u8],
    ) -> Result<Self, ErsError> {
        let time_stamp = token::token_from_response(token)
            .map_err(ErsError::Token)?
            .to_vec();
        Ok(Self {
            digest_algorithms: vec![DigestAlgorithm::new(alg)],
            sequence: vec![vec![ArchiveTimeStamp {
                digest_algorithm: None,
                reduced_hashtree,
                time_stamp,
            }]],
        })
    }

    /// The DER of the record.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        der_integer_u64(1, &mut body);
        let mut algorithms = Vec::new();
        for algorithm in &self.digest_algorithms {
            algorithm.encode(TAG_SEQUENCE, &mut algorithms);
        }
        der_sequence(&algorithms, &mut body);
        let mut sequence = Vec::new();
        for chain in &self.sequence {
            let mut chain_body = Vec::new();
            for ats in chain {
                let mut ats_body = Vec::new();
                if let Some(algorithm) = ats.digest_algorithm {
                    algorithm.encode(TAG_CONTEXT_0, &mut ats_body);
                }
                if !ats.reduced_hashtree.is_empty() {
                    let mut lists = Vec::new();
                    for list in &ats.reduced_hashtree {
                        let mut values = Vec::new();
                        for value in list {
                            der_octet_string(value, &mut values);
                        }
                        der_sequence(&values, &mut lists);
                    }
                    der_tag(TAG_CONTEXT_2, &lists, &mut ats_body);
                }
                ats_body.extend_from_slice(&ats.time_stamp);
                der_sequence(&ats_body, &mut chain_body);
            }
            der_sequence(&chain_body, &mut sequence);
        }
        der_sequence(&sequence, &mut body);
        let mut out = Vec::new();
        der_sequence(&body, &mut out);
        out
    }

    /// Read the DER of a record. Strict: see the module documentation.
    pub fn decode(der: &[u8]) -> Result<Self, ErsError> {
        if der.len() > MAX_RECORD_BYTES {
            return Err(malformed(format!(
                "{} bytes, more than the {MAX_RECORD_BYTES} accepted",
                der.len()
            )));
        }
        let mut outer = Reader::new(der);
        let top = outer
            .expect(TAG_SEQUENCE, "EvidenceRecord")
            .map_err(malformed)?;
        outer.finish("EvidenceRecord").map_err(malformed)?;
        let mut r = top.reader();
        let version = integer_u64(r.expect(TAG_INTEGER, "version").map_err(malformed)?.content);
        if version != Some(1) {
            return Err(ErsError::Unsupported(format!(
                "EvidenceRecord version {} (this reads version 1)",
                version.map_or_else(|| "?".to_string(), |v| v.to_string())
            )));
        }
        let algorithms = r
            .expect(TAG_SEQUENCE, "digestAlgorithms")
            .map_err(malformed)?;
        let mut digest_algorithms = Vec::new();
        let mut a = algorithms.reader();
        while !a.is_empty() {
            let one = a
                .expect(TAG_SEQUENCE, "digestAlgorithms entry")
                .map_err(malformed)?;
            digest_algorithms.push(DigestAlgorithm::decode(&one, "digestAlgorithms entry")?);
        }
        match r.peek_tag() {
            Some(TAG_CONTEXT_0) => {
                return Err(ErsError::Unsupported(
                    "the record carries cryptoInfos".to_string(),
                ))
            }
            Some(TAG_CONTEXT_1) => {
                return Err(ErsError::Unsupported(
                    "the record carries encryptionInfo: its data objects are encrypted".to_string(),
                ))
            }
            _ => {}
        }
        let sequence_tlv = r
            .expect(TAG_SEQUENCE, "archiveTimeStampSequence")
            .map_err(malformed)?;
        r.finish("EvidenceRecord").map_err(malformed)?;
        let mut sequence = Vec::new();
        let mut s = sequence_tlv.reader();
        while !s.is_empty() {
            let chain_tlv = s
                .expect(TAG_SEQUENCE, "ArchiveTimeStampChain")
                .map_err(malformed)?;
            let mut chain = Vec::new();
            let mut c = chain_tlv.reader();
            while !c.is_empty() {
                let ats = c
                    .expect(TAG_SEQUENCE, "ArchiveTimeStamp")
                    .map_err(malformed)?;
                chain.push(decode_archive_time_stamp(&ats)?);
            }
            if chain.is_empty() {
                return Err(malformed("an ArchiveTimeStampChain without a time-stamp"));
            }
            sequence.push(chain);
        }
        if sequence.is_empty() {
            return Err(malformed("an archiveTimeStampSequence without a chain"));
        }
        let record = Self {
            digest_algorithms,
            sequence,
        };
        if record.encode() != der {
            return Err(malformed(
                "the bytes are not the distinguished encoding (DER) of what they say",
            ));
        }
        Ok(record)
    }
}

fn decode_archive_time_stamp(ats: &Tlv<'_>) -> Result<ArchiveTimeStamp, ErsError> {
    let mut r = ats.reader();
    let digest_algorithm = match r.optional(TAG_CONTEXT_0).map_err(malformed)? {
        Some(tlv) => Some(DigestAlgorithm::decode(&tlv, "digestAlgorithm")?),
        None => None,
    };
    if r.peek_tag() == Some(TAG_CONTEXT_1) {
        return Err(ErsError::Unsupported(
            "an ArchiveTimeStamp with attributes".to_string(),
        ));
    }
    let mut reduced_hashtree = Vec::new();
    if let Some(lists) = r.optional(TAG_CONTEXT_2).map_err(malformed)? {
        let mut l = lists.reader();
        while !l.is_empty() {
            let list = l
                .expect(TAG_SEQUENCE, "PartialHashtree")
                .map_err(malformed)?;
            let mut values = Vec::new();
            let mut v = list.reader();
            while !v.is_empty() {
                values.push(
                    v.expect(TAG_OCTET_STRING, "hash value")
                        .map_err(malformed)?
                        .content
                        .to_vec(),
                );
            }
            if values.is_empty() {
                return Err(malformed("a PartialHashtree without a hash value"));
            }
            if values.len() > MAX_LIST_VALUES {
                return Err(malformed(format!(
                    "a PartialHashtree of {} hash values, more than the {MAX_LIST_VALUES} accepted",
                    values.len()
                )));
            }
            reduced_hashtree.push(values);
        }
        if reduced_hashtree.is_empty() {
            return Err(malformed("a reducedHashtree without a list"));
        }
        if reduced_hashtree.len() > MAX_LISTS {
            return Err(malformed(format!(
                "a reducedHashtree of {} lists, more than the {MAX_LISTS} accepted",
                reduced_hashtree.len()
            )));
        }
    }
    let time_stamp = r.expect(TAG_SEQUENCE, "timeStamp").map_err(malformed)?;
    r.finish("ArchiveTimeStamp").map_err(malformed)?;
    Ok(ArchiveTimeStamp {
        digest_algorithm,
        reduced_hashtree,
        time_stamp: time_stamp.raw.to_vec(),
    })
}

// ── Hash tree (RFC 4998 §4.2 and §4.3) ──────────────────────────────────────

/// The digest of `data` under `alg`.
pub fn digest(alg: ImprintAlg, data: &[u8]) -> Vec<u8> {
    token::hash(alg, data)
}

/// The hash of a list: its values in binary ascending order, concatenated,
/// hashed. A value met twice is hashed twice.
pub fn list_hash(alg: ImprintAlg, values: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    digest(alg, &sorted.concat())
}

fn sorted(mut values: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    values.sort_unstable();
    values
}

/// A hash tree over groups of data objects and what each group needs to be
/// tied to its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashTree {
    pub alg: ImprintAlg,
    /// The value to time-stamp.
    pub root: Vec<u8>,
    /// `reduced[i]` is the `reducedHashtree` of group `i`. Empty for the one
    /// group of one object of a tree with nothing else: the time-stamp is
    /// then over the hash of that object.
    pub reduced: Vec<Vec<Vec<Vec<u8>>>>,
}

/// Build the tree of RFC 4998 §4.2.
///
/// `groups[i]` holds the hashes, under `alg`, of the data objects of group
/// `i` (a document and what goes with it). The leaf of a group of several
/// objects is the hash of its list; the leaf of a group of one object is the
/// hash of that object. Leaves are paired from the left, level by level; a
/// leaf without a partner goes up unchanged. A parent is the hash of the
/// list of its two children.
///
/// Refused: no group, an empty group, a hash of the wrong length, the same
/// hash twice in a group, two groups with the same leaf.
pub fn build_tree(alg: ImprintAlg, groups: &[Vec<Vec<u8>>]) -> Result<HashTree, ErsError> {
    if groups.is_empty() {
        return Err(malformed("a hash tree needs at least one data object"));
    }
    let mut leaves = Vec::with_capacity(groups.len());
    let mut reduced: Vec<Vec<Vec<Vec<u8>>>> = Vec::with_capacity(groups.len());
    for (index, group) in groups.iter().enumerate() {
        if group.is_empty() {
            return Err(malformed(format!("group {index} has no data object")));
        }
        if group.iter().any(|h| h.len() != alg.digest_len()) {
            return Err(malformed(format!(
                "group {index}: a hash is not {} bytes long",
                alg.digest_len()
            )));
        }
        let list = sorted(group.clone());
        if list.windows(2).any(|pair| pair.first() == pair.get(1)) {
            return Err(malformed(format!(
                "group {index} holds the same hash twice"
            )));
        }
        if let [only] = list.as_slice() {
            leaves.push(only.clone());
        } else {
            leaves.push(list_hash(alg, &list));
        }
        reduced.push(vec![list]);
    }
    {
        let mut seen = sorted(leaves.clone());
        seen.dedup();
        if seen.len() != leaves.len() {
            return Err(malformed("two groups have the same hash"));
        }
    }

    // `members[k]`: the groups below node `k` of the level being folded.
    let mut level = leaves;
    let mut members: Vec<Vec<usize>> = (0..groups.len()).map(|i| vec![i]).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut next_members = Vec::with_capacity(next.capacity());
        let mut nodes = level.chunks(2).zip(members.chunks(2));
        for (pair, below) in &mut nodes {
            let ([left, right], [left_groups, right_groups]) = (pair, below) else {
                // No partner: the node goes up unchanged.
                next.extend(pair.iter().cloned());
                next_members.extend(below.iter().cloned());
                continue;
            };
            for (own, sibling) in [(left_groups, right), (right_groups, left)] {
                for &group in own {
                    let Some(lists) = reduced.get_mut(group) else {
                        continue;
                    };
                    // A group of one object has nothing below its leaf: its
                    // first list is the leaf and the first sibling it meets,
                    // together.
                    match lists.as_mut_slice() {
                        [first] if first.len() == 1 => {
                            first.push(sibling.clone());
                            first.sort_unstable();
                        }
                        _ => lists.push(vec![sibling.clone()]),
                    }
                }
            }
            next.push(list_hash(alg, &[left.clone(), right.clone()]));
            next_members.push([left_groups.as_slice(), right_groups.as_slice()].concat());
        }
        level = next;
        members = next_members;
    }
    let root = level.into_iter().next().unwrap_or_default();
    // One group of one object and nothing else: no list at all.
    if let ([group], [lists]) = (groups, reduced.as_mut_slice()) {
        if group.len() == 1 {
            lists.clear();
        }
    }
    Ok(HashTree { alg, root, reduced })
}

/// What [`root_of`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeRoot {
    /// The value the time-stamp must be over.
    pub root: Vec<u8>,
    /// Hash values of the first list that are not those of the data objects
    /// given: none when the objects are a whole data object group.
    pub others_in_first_list: usize,
}

/// RFC 4998 §4.3, steps 2 and 3: from the hashes of data objects, through a
/// reduced hash tree, to the value that was time-stamped.
///
/// Every hash of `objects` must be in the first list. Then the hash of each
/// list becomes a member of the next one, up to the root. Without lists the
/// one object given is its own root.
pub fn root_of(
    alg: ImprintAlg,
    reduced_hashtree: &[Vec<Vec<u8>>],
    objects: &[Vec<u8>],
) -> Result<TreeRoot, ErsError> {
    if objects.is_empty() {
        return Err(malformed("no data object to look for"));
    }
    if let Some(bad) = objects.iter().find(|h| h.len() != alg.digest_len()) {
        return Err(malformed(format!(
            "a data object hash of {} bytes, the tree is of {}-byte hashes",
            bad.len(),
            alg.digest_len()
        )));
    }
    let Some((first, rest)) = reduced_hashtree.split_first() else {
        let [only] = objects else {
            return Err(ErsError::GroupMismatch(format!(
                "the record has no hash tree and so covers one data object, {} were given",
                objects.len()
            )));
        };
        return Ok(TreeRoot {
            root: only.clone(),
            others_in_first_list: 0,
        });
    };
    for list in reduced_hashtree {
        if list.iter().any(|h| h.len() != alg.digest_len()) {
            return Err(malformed(format!(
                "a hash value of the tree is not {} bytes long",
                alg.digest_len()
            )));
        }
    }
    for (index, object) in objects.iter().enumerate() {
        if !first.contains(object) {
            return Err(ErsError::NotCovered(format!(
                "the hash of data object {} is not in the first list of the hash tree",
                index + 1
            )));
        }
    }
    if first.len() < 2 {
        return Err(ErsError::Unsupported(
            "a first list of one hash value: RFC 4998 does not say unambiguously whether it is \
             hashed again"
                .to_string(),
        ));
    }
    let mut distinct = sorted(objects.to_vec());
    distinct.dedup();
    let others_in_first_list = first.len().saturating_sub(distinct.len());
    let mut running = list_hash(alg, first);
    for list in rest {
        let mut values = list.clone();
        values.push(running);
        running = list_hash(alg, &values);
    }
    Ok(TreeRoot {
        root: running,
        others_in_first_list,
    })
}

/// A record whose hash tree and time-stamp were verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRecord {
    /// The hash algorithm of the tree and of the time-stamp.
    pub alg: ImprintAlg,
    /// The value the time-stamp is over.
    pub root: Vec<u8>,
    /// Lists of the reduced hash tree.
    pub lists: usize,
    /// See [`TreeRoot::others_in_first_list`].
    pub others_in_first_list: usize,
    pub token: VerifiedToken,
}

/// Verify a record against the hashes of the data objects it is said to
/// cover.
///
/// `objects` are digests under the algorithm of the record
/// ([`record_algorithm`]). `whole_group`: the objects given are a whole data
/// object group, so the first list must hold their hashes and no other
/// (the last paragraph of RFC 4998 §4.3). `trusted`: as for
/// [`token::verify_timestamp`].
pub fn verify_record(
    record: &EvidenceRecord,
    objects: &[Vec<u8>],
    whole_group: bool,
    trusted: &[Vec<u8>],
) -> Result<VerifiedRecord, ErsError> {
    let (alg, ats) = single_time_stamp(record)?;
    let tree = root_of(alg, &ats.reduced_hashtree, objects)?;
    if whole_group && tree.others_in_first_list != 0 {
        return Err(ErsError::GroupMismatch(format!(
            "the first list of the hash tree holds {} hash value(s) besides those of the data \
             objects given",
            tree.others_in_first_list
        )));
    }
    let token = token::verify_timestamp(&ats.time_stamp, alg, &tree.root, trusted)
        .map_err(ErsError::Token)?;
    Ok(VerifiedRecord {
        alg,
        root: tree.root,
        lists: ats.reduced_hashtree.len(),
        others_in_first_list: tree.others_in_first_list,
        token,
    })
}

/// The hash algorithm of a record with one `ArchiveTimeStamp`: the one to
/// hash the data objects with before [`verify_record`].
pub fn record_algorithm(record: &EvidenceRecord) -> Result<ImprintAlg, ErsError> {
    single_time_stamp(record).map(|(alg, _)| alg)
}

fn single_time_stamp(record: &EvidenceRecord) -> Result<(ImprintAlg, &ArchiveTimeStamp), ErsError> {
    let [chain] = record.sequence.as_slice() else {
        return Err(ErsError::Unsupported(format!(
            "a record with {} time-stamp chains: hash-tree renewal (RFC 4998 section 5) is not \
             checked",
            record.sequence.len()
        )));
    };
    let [ats] = chain.as_slice() else {
        return Err(ErsError::Unsupported(format!(
            "a chain of {} time-stamps: time-stamp renewal (RFC 4998 section 5) is not checked",
            chain.len()
        )));
    };
    let alg = match (ats.digest_algorithm, record.digest_algorithms.as_slice()) {
        (Some(algorithm), _) => algorithm.alg,
        // Absent: the algorithm of the time-stamp, which the verification of
        // the token then holds to this one.
        (None, [only]) => only.alg,
        (None, listed) => {
            return Err(ErsError::Unsupported(format!(
                "the ArchiveTimeStamp names no digest algorithm and the record lists {}",
                listed.len()
            )))
        }
    };
    if !record.digest_algorithms.iter().any(|a| a.alg == alg) {
        return Err(malformed(
            "digestAlgorithms does not list the algorithm of the hash tree",
        ));
    }
    Ok((alg, ats))
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;
    use crate::testing::TestTsa;

    const GEN_TIME: u64 = 1_796_688_630;

    fn tsa() -> TestTsa {
        TestTsa::new(&[0x21; 32], "Viper test TSA").unwrap()
    }

    fn h(text: &str) -> Vec<u8> {
        digest(ImprintAlg::Sha256, text.as_bytes())
    }

    fn stamp(root: &[u8]) -> Vec<u8> {
        tsa().stamp(root.try_into().unwrap(), GEN_TIME)
    }

    fn record_for(tree: &HashTree, group: usize) -> EvidenceRecord {
        EvidenceRecord::single(tree.alg, tree.reduced[group].clone(), &stamp(&tree.root)).unwrap()
    }

    /// Groups of two objects (a document and its companion), as the export
    /// writes them.
    fn pairs(n: usize) -> Vec<Vec<Vec<u8>>> {
        (0..n)
            .map(|i| vec![h(&format!("document {i}")), h(&format!("companion {i}"))])
            .collect()
    }

    #[test]
    fn the_tree_of_the_rfc_example() {
        // RFC 4998 §4.2, figure 1: three groups, the second of three
        // documents. h12 = H(sorted(h1, h2abc)), h123 = H(sorted(h12, h3)).
        let (h1, h3) = (h("d1"), h("d3"));
        let group2 = vec![h("d2a"), h("d2b"), h("d2c")];
        let tree = build_tree(
            ImprintAlg::Sha256,
            &[vec![h1.clone()], group2.clone(), vec![h3.clone()]],
        )
        .unwrap();
        let h2abc = list_hash(ImprintAlg::Sha256, &group2);
        let h12 = list_hash(ImprintAlg::Sha256, &[h1.clone(), h2abc.clone()]);
        let h123 = list_hash(ImprintAlg::Sha256, &[h12.clone(), h3.clone()]);
        assert_eq!(tree.root, h123);
        // Figure 2: rht1 = SEQ( SEQ(h2abc, h1) sorted, SEQ(h3) ).
        assert_eq!(
            tree.reduced[0],
            vec![sorted(vec![h2abc, h1.clone()]), vec![h3.clone()]]
        );
        // Figure 3: rht2 = SEQ( the group sorted, SEQ(h1), SEQ(h3) ).
        assert_eq!(
            tree.reduced[1],
            vec![sorted(group2.clone()), vec![h1], vec![h3.clone()]]
        );
        // d3 has no partner at the first level: its first list is itself
        // and h12 — never a list of one value.
        assert_eq!(tree.reduced[2], vec![sorted(vec![h3.clone(), h12])]);
        for (index, objects) in [vec![h("d1")], group2, vec![h3]].iter().enumerate() {
            let found = root_of(ImprintAlg::Sha256, &tree.reduced[index], objects).unwrap();
            assert_eq!(found.root, tree.root, "group {index}");
        }
    }

    #[test]
    fn every_group_reaches_the_root_whatever_the_size_of_the_tree() {
        for n in 1..=9 {
            let groups = pairs(n);
            let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
            for (index, group) in groups.iter().enumerate() {
                let found = root_of(ImprintAlg::Sha256, &tree.reduced[index], group).unwrap();
                assert_eq!(found.root, tree.root, "{n} groups, group {index}");
                assert_eq!(found.others_in_first_list, 0);
                assert_eq!(tree.reduced[index][0].len(), 2);
            }
        }
    }

    #[test]
    fn one_object_alone_needs_no_tree() {
        let only = h("alone");
        let tree = build_tree(ImprintAlg::Sha256, &[vec![only.clone()]]).unwrap();
        assert_eq!(tree.root, only);
        assert!(tree.reduced[0].is_empty());
        let record = record_for(&tree, 0);
        let der = record.encode();
        assert_eq!(EvidenceRecord::decode(&der).unwrap(), record);
        let verified = verify_record(&record, &[only], true, &[]).unwrap();
        assert_eq!(verified.lists, 0);
        // Two objects cannot both be the one object of a record without tree.
        assert!(matches!(
            verify_record(&record, &[h("alone"), h("other")], false, &[]),
            Err(ErsError::GroupMismatch(_))
        ));
    }

    #[test]
    fn a_record_round_trips_and_verifies() {
        let groups = pairs(5);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        for (index, group) in groups.iter().enumerate() {
            let record = record_for(&tree, index);
            let der = record.encode();
            assert_eq!(der[0], 0x30);
            let read = EvidenceRecord::decode(&der).unwrap();
            assert_eq!(read, record);
            assert_eq!(read.encode(), der);
            assert_eq!(record_algorithm(&read).unwrap(), ImprintAlg::Sha256);
            let verified =
                verify_record(&read, group, true, &[tsa().certificate_der().to_vec()]).unwrap();
            assert_eq!(verified.root, tree.root);
            assert_eq!(verified.token.gen_time_unix, GEN_TIME);
            assert_eq!(verified.token.signer_subject, "CN=Viper test TSA");
            // One object of the group is covered too, but is not the group.
            let one = verify_record(&read, &group[..1], false, &[]).unwrap();
            assert_eq!(one.others_in_first_list, 1);
            assert!(matches!(
                verify_record(&read, &group[..1], true, &[]),
                Err(ErsError::GroupMismatch(_))
            ));
        }
    }

    #[test]
    fn another_document_is_not_covered() {
        let groups = pairs(3);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        let record = record_for(&tree, 1);
        let err = verify_record(&record, &groups[0], true, &[]).unwrap_err();
        assert!(matches!(err, ErsError::NotCovered(_)), "{err}");
        let err = verify_record(&record, &[h("document 1"), h("forged")], true, &[]).unwrap_err();
        assert!(
            err.to_string()
                .contains("data object 2 is not in the first list"),
            "{err}"
        );
    }

    #[test]
    fn a_changed_hash_value_no_longer_leads_to_the_time_stamp() {
        let groups = pairs(4);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        let mut record = record_for(&tree, 2);
        // A sibling higher in the tree: the objects are still in the first
        // list, the root is another one.
        record.sequence[0][0].reduced_hashtree[1][0][7] ^= 0x01;
        let err = verify_record(&record, &groups[2], true, &[]).unwrap_err();
        assert!(
            matches!(err, ErsError::Token(TokenError::ImprintMismatch(_))),
            "{err}"
        );
    }

    #[test]
    fn a_flipped_byte_is_refused_wherever_the_record_or_the_signature_covers_it() {
        let groups = pairs(2);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        let record = record_for(&tree, 0);
        let der = record.encode();
        let token_at = der.len() - record.sequence[0][0].time_stamp.len();
        let good = verify_record(&record, &groups[0], true, &[]).unwrap();
        for position in 0..der.len() {
            let mut bad = der.clone();
            bad[position] ^= 0x01;
            let outcome = EvidenceRecord::decode(&bad)
                .and_then(|record| verify_record(&record, &groups[0], true, &[]));
            match outcome {
                Err(_) => {}
                // CMS leaves a few fields of a token outside its signature
                // (the version and the digest algorithm list of SignedData,
                // parameters of algorithm identifiers). A change there
                // changes nothing of what is established.
                Ok(verified) => {
                    assert!(position >= token_at, "byte {position} flipped was accepted");
                    assert_eq!(verified, good, "byte {position}");
                }
            }
        }
    }

    #[test]
    fn the_decoder_is_strict() {
        let groups = pairs(2);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        let der = record_for(&tree, 0).encode();

        // Bytes after the end.
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(matches!(
            EvidenceRecord::decode(&trailing),
            Err(ErsError::Malformed(_))
        ));

        // The outer length written on one byte more than needed (BER, not
        // DER): 30 82 LL LL becomes 30 83 00 LL LL.
        assert_eq!(der[1], 0x82);
        let mut long_form = vec![0x30, 0x83, 0x00, der[2], der[3]];
        long_form.extend_from_slice(&der[4..]);
        let err = EvidenceRecord::decode(&long_form).unwrap_err();
        assert!(err.to_string().contains("distinguished encoding"), "{err}");

        // Version 2.
        let mut v2 = der.clone();
        let version_at = v2.windows(3).position(|w| w == [0x02, 0x01, 0x01]).unwrap();
        v2[version_at + 2] = 2;
        assert!(matches!(
            EvidenceRecord::decode(&v2),
            Err(ErsError::Unsupported(_))
        ));

        // Not a record at all.
        assert!(EvidenceRecord::decode(b"{}").is_err());
        assert!(EvidenceRecord::decode(&[]).is_err());
    }

    #[test]
    fn both_forms_of_the_algorithm_identifier_are_read_and_kept() {
        let groups = pairs(2);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        let mut record = record_for(&tree, 0);
        record.digest_algorithms[0].null_parameters = true;
        record.sequence[0][0].digest_algorithm = Some(DigestAlgorithm {
            alg: ImprintAlg::Sha256,
            null_parameters: true,
        });
        let der = record.encode();
        let read = EvidenceRecord::decode(&der).unwrap();
        assert_eq!(read, record);
        verify_record(&read, &groups[0], true, &[]).unwrap();

        // The tree says SHA-384, the time-stamp is over a SHA-256 digest.
        record.digest_algorithms = vec![DigestAlgorithm::new(ImprintAlg::Sha384)];
        record.sequence[0][0].digest_algorithm = None;
        assert!(verify_record(&record, &groups[0], true, &[]).is_err());
        // The algorithm of the tree must be listed.
        record.sequence[0][0].digest_algorithm = Some(DigestAlgorithm::new(ImprintAlg::Sha256));
        let err = verify_record(&record, &groups[0], true, &[]).unwrap_err();
        assert!(err.to_string().contains("does not list"), "{err}");
    }

    #[test]
    fn renewed_records_and_optional_fields_are_refused_by_name() {
        let groups = pairs(2);
        let tree = build_tree(ImprintAlg::Sha256, &groups).unwrap();
        let mut record = record_for(&tree, 0);
        let ats = record.sequence[0][0].clone();
        record.sequence[0].push(ats.clone());
        let read = EvidenceRecord::decode(&record.encode()).unwrap();
        let err = verify_record(&read, &groups[0], true, &[]).unwrap_err();
        assert!(err.to_string().contains("time-stamp renewal"), "{err}");
        record.sequence = vec![vec![ats.clone()], vec![ats]];
        let err = verify_record(&record, &groups[0], true, &[]).unwrap_err();
        assert!(err.to_string().contains("hash-tree renewal"), "{err}");

        // cryptoInfos [0] after digestAlgorithms.
        let der = record_for(&tree, 0).encode();
        let algorithms_end = 4 + 3 + 2 + 13;
        let mut with_infos = der[4..algorithms_end].to_vec();
        with_infos.extend_from_slice(&[0xa0, 0x00]);
        with_infos.extend_from_slice(&der[algorithms_end..]);
        let mut outer = Vec::new();
        der_sequence(&with_infos, &mut outer);
        let err = EvidenceRecord::decode(&outer).unwrap_err();
        assert!(err.to_string().contains("cryptoInfos"), "{err}");
    }

    #[test]
    fn trees_that_cannot_be_built() {
        let alg = ImprintAlg::Sha256;
        assert!(build_tree(alg, &[]).is_err());
        assert!(build_tree(alg, &[vec![]]).is_err());
        assert!(build_tree(alg, &[vec![vec![0; 31]]]).is_err());
        assert!(build_tree(alg, &[vec![h("a"), h("a")]]).is_err());
        assert!(build_tree(alg, &[vec![h("a")], vec![h("a")]]).is_err());
        // A first list of one value is refused, not guessed at.
        let err = root_of(alg, &[vec![h("a")]], &[h("a")]).unwrap_err();
        assert!(matches!(err, ErsError::Unsupported(_)), "{err}");
    }
}
