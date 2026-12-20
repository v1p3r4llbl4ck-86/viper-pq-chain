// SPDX-License-Identifier: Apache-2.0
//! COSE Receipts (RFC 9942) over the RFC 9162 tree of a SCITT transparency
//! service (RFC 9943), signed with ML-DSA (RFC 9964).
//!
//! ```text
//! Receipt = #6.18([
//!   protected: bstr .cbor { 1: alg, 4: kid, 15: { 1: iss, 2: sub, 6: iat },
//!                           395: 1 (RFC9162_SHA256),
//!                           -70010: [tree_size, leaf_index] },
//!   unprotected: { 396: { -1: [ bstr .cbor [tree_size, leaf_index, [* bstr]] ] } },
//!   payload: nil,                    ; the root, recomputed by the verifier
//!   signature: bstr ])
//! ```
//!
//! **The entry.** RFC 9942 leaves the bytes of an entry to the service. Here
//! the entry of a signed statement is the statement with an **empty
//! unprotected header**: the bytes the issuer signed are all there, and
//! what may be added or removed without touching the signature (receipts,
//! the evidence file of [`crate::scitt`]) does not change the leaf. The
//! leaf hash is the one of RFC 9162: `SHA-256(0x00 || entry)`.
//!
//! **The position.** In RFC 9942 the tree size and the leaf index travel in
//! the unprotected header and are not signed; only the root is. A receipt
//! here also signs them, in a private-use protected parameter (-70010,
//! allowed by section 4.4 of RFC 9942), and the verifier requires the
//! proof to agree with it. A verifier that does not know the parameter
//! still checks the receipt as RFC 9942 says.

use ciborium::value::Value;

use crate::cbor;
use crate::cose::{self, Sign1};
use crate::merkle::{self, Hash};
use crate::{fail, ExportError, Signer};

/// Header parameters of RFC 9942.
pub const HDR_VDS: i64 = 395;
pub const HDR_VDP: i64 = 396;
/// The verifiable data structure `RFC9162_SHA256`.
pub const VDS_RFC9162_SHA256: i64 = 1;
/// Inclusion proofs in the `vdp` map.
pub const VDP_INCLUSION: i64 = -1;
/// `iat` (RFC 8392).
pub const CWT_IAT: i64 = 6;
/// Private-use protected parameter: `[tree_size, leaf_index]`, signed.
pub const HDR_POSITION: i64 = -70010;
/// Private-use protected parameter: the attestation, on the chain, of the
/// checkpoint whose root this receipt signs (ADR-099 §5), 32 bytes.
pub const HDR_CHECKPOINT: i64 = -70011;
/// Media type of a receipt (SCRAPI).
pub const MEDIA_TYPE: &str = "application/cose";

/// Where a leaf is in a tree, and the path to its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inclusion {
    pub tree_size: u64,
    pub leaf_index: u64,
    pub path: Vec<Hash>,
}

/// What a receipt that verifies says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub issuer: String,
    pub subject: String,
    pub issued_at: u64,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub root: Hash,
    /// The attestation of the checkpoint the receipt names, if any.
    pub checkpoint: Option<[u8; 32]>,
}

/// The entry of a signed statement: the statement with an empty
/// unprotected header (deterministic CBOR, payload inside).
pub fn statement_entry(statement: &[u8]) -> Result<Vec<u8>, ExportError> {
    let s = cose::parse_sign1(statement)?;
    Ok(encode_sign1(&s, Vec::new()))
}

/// The leaf hash of a signed statement in the tree.
pub fn statement_leaf(statement: &[u8]) -> Result<Hash, ExportError> {
    Ok(merkle::leaf_hash(&statement_entry(statement)?))
}

fn encode_sign1(s: &Sign1, unprotected: Vec<(Value, Value)>) -> Vec<u8> {
    cbor::encode(&Value::Tag(
        cose::TAG_SIGN1,
        Box::new(Value::Array(vec![
            cbor::bytes(&s.protected_bytes),
            cbor::map(unprotected),
            cbor::bytes(&s.payload),
            cbor::bytes(&s.signature),
        ])),
    ))
}

fn uint(n: u64) -> Value {
    Value::Integer(n.into())
}

/// Sign a receipt: `root` is the root of the tree of `inclusion.tree_size`
/// leaves, `subject` names the entry, `checkpoint` the attestation of that
/// root on the chain when there is one.
pub fn issue(
    signer: &dyn Signer,
    issuer: &str,
    subject: &str,
    issued_at: u64,
    root: &Hash,
    inclusion: &Inclusion,
    checkpoint: Option<&[u8; 32]>,
) -> Result<Vec<u8>, ExportError> {
    let Some(alg) = cose::cose_alg(signer.alg_id()) else {
        return fail("receipt.key", "the service key is not ML-DSA");
    };
    let leaf_reaches_root = merkle::root_from_inclusion_proof(
        inclusion.leaf_index,
        inclusion.tree_size,
        // Checked by the caller's tree; here only the shape of the proof.
        &[0; 32],
        &inclusion.path,
    );
    if leaf_reaches_root.is_none() {
        return fail(
            "receipt.proof",
            "the path does not fit the tree size and index",
        );
    }
    let kid = cose::cose_key_thumbprint(alg, signer.public_key());
    let mut entries = vec![
        (cbor::int(cose::HDR_ALG), cbor::int(alg)),
        (cbor::int(cose::HDR_KID), cbor::bytes(&kid)),
        (
            cbor::int(cose::HDR_CWT_CLAIMS),
            cbor::map(vec![
                (cbor::int(cose::CWT_ISS), cbor::text(issuer)),
                (cbor::int(cose::CWT_SUB), cbor::text(subject)),
                (cbor::int(CWT_IAT), uint(issued_at)),
            ]),
        ),
        (cbor::int(HDR_VDS), cbor::int(VDS_RFC9162_SHA256)),
        (
            cbor::int(HDR_POSITION),
            Value::Array(vec![uint(inclusion.tree_size), uint(inclusion.leaf_index)]),
        ),
    ];
    if let Some(id) = checkpoint {
        entries.push((cbor::int(HDR_CHECKPOINT), cbor::bytes(id)));
    }
    let protected = cbor::map(entries);
    let proof = cbor::encode(&Value::Array(vec![
        uint(inclusion.tree_size),
        uint(inclusion.leaf_index),
        Value::Array(inclusion.path.iter().map(|h| cbor::bytes(h)).collect()),
    ]));
    let unprotected = vec![(
        cbor::int(HDR_VDP),
        cbor::map(vec![(
            cbor::int(VDP_INCLUSION),
            Value::Array(vec![cbor::bytes(&proof)]),
        )]),
    )];
    cose::sign1_detached(signer, &protected, unprotected, root)
}

fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Integer(i) => u64::try_from(*i).ok(),
        _ => None,
    }
}

/// Check `receipt` for `entry` (the bytes of the entry, see
/// [`statement_entry`]) under the service key `service_key`.
pub fn verify(receipt: &[u8], entry: &[u8], service_key: &[u8]) -> Result<Verified, ExportError> {
    const HEADER: &str = "receipt.header";
    const PROOF: &str = "receipt.proof";
    let r = cose::parse_sign1_detached(receipt)?;
    r.only_protected(&[
        cose::HDR_ALG,
        cose::HDR_KID,
        cose::HDR_CWT_CLAIMS,
        HDR_VDS,
        HDR_POSITION,
        HDR_CHECKPOINT,
    ])?;
    if cbor::get(&r.protected, HDR_VDS).and_then(cbor::as_i64) != Some(VDS_RFC9162_SHA256) {
        return fail(HEADER, "vds (395) is not RFC9162_SHA256 (1)");
    }
    let claims = match cbor::get(&r.protected, cose::HDR_CWT_CLAIMS) {
        Some(Value::Map(c)) => c,
        _ => return fail(HEADER, "no CWT claims (15) in the protected header"),
    };
    let text = |k| {
        cbor::get(claims, k)
            .and_then(|v| v.as_text())
            .map(str::to_string)
    };
    let (Some(issuer), Some(subject)) = (text(cose::CWT_ISS), text(cose::CWT_SUB)) else {
        return fail(HEADER, "the CWT claims have no iss (1) or no sub (2)");
    };
    let issued_at = cbor::get(claims, CWT_IAT).and_then(as_u64).unwrap_or(0);
    let position = match cbor::get(&r.protected, HDR_POSITION) {
        Some(Value::Array(p)) => match p.as_slice() {
            [size, index] => (as_u64(size), as_u64(index)),
            _ => {
                return fail(
                    HEADER,
                    "the signed position (-70010) is not [tree_size, leaf_index]",
                )
            }
        },
        _ => {
            return fail(
                HEADER,
                "no signed position (-70010) in the protected header",
            )
        }
    };
    let proofs = match cbor::get(&r.unprotected, HDR_VDP) {
        Some(Value::Map(vdp)) => match cbor::get(vdp, VDP_INCLUSION) {
            Some(Value::Array(p)) => p,
            _ => return fail(PROOF, "no inclusion proof (-1) in vdp (396)"),
        },
        _ => return fail(PROOF, "no vdp (396) in the unprotected header"),
    };
    let [Value::Bytes(proof)] = proofs.as_slice() else {
        return fail(PROOF, "a receipt here holds exactly one inclusion proof");
    };
    let proof = cbor::decode(proof, "inclusion proof").map_err(|e| ExportError::new(PROOF, e))?;
    let Value::Array(parts) = proof else {
        return fail(
            PROOF,
            "the inclusion proof is not [tree_size, leaf_index, path]",
        );
    };
    let [size, index, Value::Array(path)] = parts.as_slice() else {
        return fail(
            PROOF,
            "the inclusion proof is not [tree_size, leaf_index, path]",
        );
    };
    let (Some(tree_size), Some(leaf_index)) = (as_u64(size), as_u64(index)) else {
        return fail(PROOF, "tree_size or leaf_index is not an unsigned integer");
    };
    if position != (Some(tree_size), Some(leaf_index)) {
        return fail(
            PROOF,
            "the tree size and leaf index of the proof are not the ones the receipt signs",
        );
    }
    let mut hashes = Vec::with_capacity(path.len());
    for h in path {
        match h {
            Value::Bytes(b) if b.len() == 32 => {
                let mut x = [0u8; 32];
                x.copy_from_slice(b);
                hashes.push(x);
            }
            _ => return fail(PROOF, "a path element is not a 32-byte string"),
        }
    }
    let leaf = merkle::leaf_hash(entry);
    let Some(root) = merkle::root_from_inclusion_proof(leaf_index, tree_size, &leaf, &hashes)
    else {
        return fail(PROOF, "the path does not fit the tree size and leaf index");
    };
    let checkpoint = match cbor::get(&r.protected, HDR_CHECKPOINT) {
        None => None,
        Some(Value::Bytes(b)) => Some(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| {
            ExportError::new(
                HEADER,
                "the checkpoint attestation (-70011) is not 32 bytes",
            )
        })?),
        Some(_) => {
            return fail(
                HEADER,
                "the checkpoint attestation (-70011) is not a byte string",
            )
        }
    };
    r.verify_with_payload(service_key, &root)?;
    Ok(Verified {
        checkpoint,
        issuer,
        subject,
        issued_at,
        tree_size,
        leaf_index,
        root,
    })
}

/// The statement with `receipt` added to its receipts (394): a Transparent
/// Statement (RFC 9943 section 7). Other unprotected parameters stay.
pub fn attach(statement: &[u8], receipt: &[u8]) -> Result<Vec<u8>, ExportError> {
    let s = cose::parse_sign1(statement)?;
    let mut receipts = receipts_of_parsed(&s)?;
    receipts.push(receipt.to_vec());
    let mut unprotected: Vec<(Value, Value)> = s
        .unprotected
        .iter()
        .filter(|(k, _)| cbor::as_i64(k) != Some(cose::HDR_RECEIPTS))
        .cloned()
        .collect();
    unprotected.push((
        cbor::int(cose::HDR_RECEIPTS),
        Value::Array(receipts.iter().map(|r| cbor::bytes(r)).collect()),
    ));
    Ok(encode_sign1(&s, unprotected))
}

/// The receipts a statement carries (394), in order.
pub fn receipts_of(statement: &[u8]) -> Result<Vec<Vec<u8>>, ExportError> {
    receipts_of_parsed(&cose::parse_sign1(statement)?)
}

fn receipts_of_parsed(s: &Sign1) -> Result<Vec<Vec<u8>>, ExportError> {
    match cbor::get(&s.unprotected, cose::HDR_RECEIPTS) {
        None => Ok(Vec::new()),
        Some(Value::Array(list)) => list
            .iter()
            .map(|r| match r {
                Value::Bytes(b) => Ok(b.clone()),
                _ => fail("receipt.encoding", "a receipt in 394 is not a byte string"),
            })
            .collect(),
        Some(_) => fail("receipt.encoding", "receipts (394) is not an array"),
    }
}

#[cfg(test)]
mod tests;
