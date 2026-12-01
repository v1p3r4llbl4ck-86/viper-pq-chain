# Document batches

Status: implemented in `pqc_types::batch` and `pqcd batch`. Not a consensus
rule: no node checks anything described here.

## Why

A long-lived attestation (`attestation_create_lt`, ADR-074) carries an ML-DSA
signature and an SLH-DSA co-signature: about 20 kB per document, kept by every
node forever. An attester with many documents can anchor them together. The
chain stores one attestation; each document's owner keeps a small proof file.

| Documents | One attestation each | One batch |
|---|---|---|
| 1 | ~20 kB on chain | ~20 kB on chain |
| 1 000 | ~20 MB on chain | ~20 kB on chain, 1 000 proofs of ~1.5 kB off chain |
| 1 000 000 | ~20 GB on chain | ~20 kB on chain, proofs of ~2.5 kB off chain |

## What is anchored

One `attestation_create_lt` with:

- `fingerprint_alg` = `sha3-384`;
- `fingerprint` = the 48-byte root of the tree below;
- `schema_id` = `SHAKE-256("VIPER-BATCH-ROOT-SHA3-384-V1")` truncated to 32
  bytes = `ba4727529c8f59ed433fdf9326ab3499f510bb0a16837d9f9c59e0ba9a3cdcd3`.

The `schema_id` is what tells a reader that the fingerprint is a batch root
and not the fingerprint of a single document.

## Tree

All hashes are SHA3-384 (FIPS 202). `||` is concatenation.

- **Leaf** of a document: `SHA3-384("VIPER-BATCH-LEAF-V1" || alg || fingerprint)`.
  `fingerprint` is the document's digest, `alg` the one-byte id of the digest
  algorithm: `0x01` SHA3-384, `0x02` SHA-384, `0x03` SHA3-512, `0x04` SHA-512.
- **Internal node**: `SHA3-384("VIPER-BATCH-BRANCH-V1" || left || right)`.
- Leaves keep the order the attester gave them. Each level pairs nodes from the
  left; a level with an odd count carries its last node up unchanged.
- A batch of one document has that document's leaf as root.
- The same document may not appear twice in a batch.

The leaf and internal domains differ, so a leaf can never be presented as an
internal node or the reverse.

Limits of this implementation: at most 2^20 documents, proofs of at most 20
steps.

## Proof

The siblings met going from the leaf to the root, each with the side it sits
on. To check a document:

1. compute its fingerprint and its leaf;
2. for each step, replace the running value `n` with
   `branch(sibling, n)` when the sibling is on the `left`, `branch(n, sibling)`
   when it is on the `right`;
3. the result must equal the root.

Then, on a node of the chain, fetch the attestation and check that it is a
long-lived one, that its fingerprint is that root under `sha3-384`, that its
`schema_id` is the batch one, and that it is not revoked. **Who issued it is
for the verifier to judge**: anyone can anchor a batch.

Proof file (`viper-batch-proof-v1`):

```json
{
  "format": "viper-batch-proof-v1",
  "tree_hash": "sha3-384",
  "root": "<96 hex>",
  "schema_id": "<64 hex>",
  "anchor": { "chain_id": "viper-testnet-7", "attestation_id": "<64 hex>" },
  "count": 3,
  "document": { "index": 0, "name": "a.pdf", "fingerprint_alg": "sha3-384", "fingerprint": "<96 hex>" },
  "path": [ { "side": "right", "hash": "<96 hex>" } ]
}
```

`anchor` is absent until the attestation is in a block. `count`, `index`,
`name` and `document.fingerprint` are informative: a verifier recomputes the
fingerprint from the document and never trusts the one in the file. A proof
reveals nothing about the other documents except the hashes on its path.

## Test vector

Three documents whose contents are the ASCII bytes `a`, `b` and `c`,
fingerprinted with SHA3-384:

```
root = 11dc8b8119eb8008a844dcb7ae8af6a7848c4acf7e47f4379c7cbb90895399b99dfe2492678d155f7920adf2196891ca
```

(`root = branch(branch(leaf_a, leaf_b), leaf_c)`.)

## What a batch does not give

- **One revocation for all.** Revoking the attestation revokes every document
  in the batch. A document that must be revocable alone needs its own
  attestation.
- **The proof must be kept.** The chain cannot rebuild it. A document whose
  proof is lost can no longer be shown to be in the batch, unless the attester
  kept the batch file.
- **One anchoring time for all**: the height of the one attestation.

## Commands

```bash
pqcd batch build --out ./batch-2026-12 contracts/*.pdf
pqcd wallet attest-lt wallet.json --node <url> --batch ./batch-2026-12/batch.json
pqcd batch verify --proof ./batch-2026-12/proofs/000-a.pdf.proof.json --file a.pdf --node <url> --issuer <address>
```
