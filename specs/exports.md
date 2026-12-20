# Exports to standard formats

Status: implemented in `crates/viper-export` (formats and offline verification), `crates/pqc-tsa`
(`ers` module: RFC 4998) and `pqcd export`. Not a consensus rule: no node checks anything described
here. Decisions and what was left out: ADR-083.

## Why

An evidence file (`viper-evidence-v1`, [evidence.md](evidence.md)) proves an attestation to anyone
who has the verifier. Archives, notaries and auditors have systems that already read other things:
evidence records, verifiable credentials, signed statements. An export writes what the evidence
file establishes in one of those formats.

Two rules hold for all three:

1. **An export never replaces the evidence file.** It carries it or covers it, and its
   verification here ends with the verification of that file ([evidence.md](evidence.md), checks
   1 to 45). Whatever an export states about the chain is recomputed from the evidence, never
   read from the export.
2. **An export claims only the conformance its bytes have.** Where a format has a part this chain
   cannot produce, the part is left out and the file says so; nothing is put where a standard
   reader would take it for something else.

| Export | File | Conforms to | Not standard |
|---|---|---|---|
| `ers` | DER, `EvidenceRecord` | RFC 4998 (one `ArchiveTimeStamp`), RFC 3161 | nothing; the chain evidence is a data object the record covers, not a part of it |
| `vc` | CBOR, `COSE_Sign1`, `application/vc+cose` | W3C VC Data Model 2.0; W3C *Securing Verifiable Credentials using JOSE and COSE*; RFC 9052; RFC 9964 | the vocabulary of the subject (ours, inline context) |
| `scitt` | CBOR, `COSE_Sign1`, `application/scitt-statement+cose` | RFC 9943 Signed Statement; RFC 9995; RFC 9052; RFC 9964 | Receipt (RFC 9942) from a transparency service (`pqcd scitt`); two private-use header parameters |

## Notation

`H` is SHA-256 unless said otherwise. `hex` is lowercase hexadecimal. `b64` is base64 with padding
(RFC 4648 section 4), `b64url` base64url without padding (section 5). CBOR is RFC 8949 in the
deterministic encoding of its section 4.2.1: integers and lengths on the fewest bytes, definite
lengths, map keys in the bytewise order of their encodings, no key twice. A reader refuses CBOR
that is not in that encoding. COSE labels are written `name (number)`.

## What an export is made from

- the bytes of an evidence file, exactly as stored (`evidence`);
- the document (`document`): the file whose fingerprint the chain holds.

Before anything is written the evidence file is verified against the document
([evidence.md](evidence.md), with `--file`): the document has the fingerprint attested, or the
fingerprint of the batch proof inside the evidence. Then:

- the attestation must be long-lived (`attestation_create_lt`): only those carry a document
  fingerprint. A batch attestation needs its batch proof in the evidence;
- the attestation must be `active` at the state block of the evidence;
- for `vc` and `scitt`, the key that signed the attestation (**the attester's key**, below) must
  be `active` at the state block.

**The facts.** These values are read from the verified evidence and are what the exports state:

| Name | Source |
|---|---|
| `chain_id`, `fork_digest` | `network.chain_id`; the fork digest of check 2, 4 bytes |
| `attestation_id`, `attester` | the attestation record: its id and the address of the account that attested |
| `status`, `state_height`, `state_time` | `active`; height and time of the state block |
| `block_height`, `block_hash`, `block_time` | the block that contains the transaction; time in Unix seconds |
| `fingerprint_alg`, `fingerprint` | of the document: those of the batch proof when there is one, else `long_term.fingerprint_alg` and `long_term.fingerprint` |
| `batch` | with a batch proof: `root`, `index` (of the document), `count` |
| `name` | `batch_proof.document.name` when there is a batch proof, else the file name of the document. Informative |
| `sha256` | `H(document)`, computed by the exporter |

**The attester's key** is the account key that signed the transaction: the entry of
`state.account.record.keys` whose `key_version` and `alg_id` are those of the envelope signature
of `inclusion.tx_bytes` (the key check 23 of [evidence.md](evidence.md) verifies that signature
with). It is an ML-DSA key: registry id 1 ML-DSA-44, 2 ML-DSA-65, 3 ML-DSA-87.

## Keys and signatures in COSE

Used by `vc` and `scitt`.

- **Algorithm.** RFC 9964 (*ML-DSA for JOSE and COSE*): `alg (1)` is -48 for ML-DSA-44, -49 for
  ML-DSA-65, -50 for ML-DSA-87. The signature is ML-DSA.Sign of FIPS 204 over the message, with
  the empty context string and no pre-hash; the wallet uses the hedged variant (fresh randomness),
  so two exports of the same document differ in their signature and both verify.
- **Message.** RFC 9052 section 4.4: the encoding of
  `["Signature1", protected, h'', payload]`, where `protected` is the byte string of the protected
  header as it is in the file.
- **File.** `18([protected, unprotected, payload, signature])`: the tagged `COSE_Sign1` with the
  payload inside (never detached).
- **`kid (4)`** is the COSE Key Thumbprint (RFC 9679) with SHA-256 of the public key as an
  Algorithm Key Pair key (RFC 9964 section 6): `H` of the deterministic encoding of
  `{1: 7, 3: alg, -1: public_key}`. 32 bytes.
- **Issuer.** The JWK Thumbprint URI (RFC 9278) of the same key:
  `urn:ietf:params:oauth:jwk-thumbprint:sha-256:` followed by
  `b64url(H({"alg":"<JOSE name>","kty":"AKP","pub":"<b64url(public_key)>"}))`, the JSON written
  exactly so, without spaces (RFC 7638; JOSE names `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
- **Subject of a document.** The Named Information URI (RFC 6920) of its SHA-256:
  `ni:///sha-256;` followed by `b64url(sha256)`.

Test vector (RFC 9964 appendix A): the ML-DSA-65 key of the seed of 32 zero bytes has the JWK
thumbprint `Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM`; the `COSE_Sign1` of figure 7 of that
appendix verifies under it. `crates/viper-export/tests/fixtures/` holds that message.

No key is distributed and none is resolved. The verifier takes the public key from the evidence
file, where the chain proves it is the attester's, and requires `kid` and the issuer to be its
thumbprints. Who is behind an account is outside this format, as it is outside the evidence file.

**Why the same key may sign both.** A wallet signs transactions and exports with one ML-DSA key
and the same signing operation. The messages cannot be confused: a transaction preimage starts
with the 4 bytes of the fork digest followed by the ASCII tag `PQC-TX-V1`; a `Sig_structure`
starts with the bytes `84 6a` followed by the ASCII text `Signature1`.

## Evidence record (`ers`)

### The record

RFC 4998, module with `IMPLICIT TAGS`:

```
EvidenceRecord ::= SEQUENCE {
    version                   INTEGER { v1(1) },
    digestAlgorithms          SEQUENCE OF AlgorithmIdentifier,
    cryptoInfos               [0] CryptoInfos OPTIONAL,          -- never written
    encryptionInfo            [1] EncryptionInfo OPTIONAL,       -- never written
    archiveTimeStampSequence  SEQUENCE OF ArchiveTimeStampChain }
ArchiveTimeStampChain ::= SEQUENCE OF ArchiveTimeStamp
ArchiveTimeStamp ::= SEQUENCE {
    digestAlgorithm  [0] AlgorithmIdentifier OPTIONAL,           -- never written
    attributes       [1] Attributes OPTIONAL,                    -- never written
    reducedHashtree  [2] SEQUENCE OF PartialHashtree OPTIONAL,
    timeStamp        ContentInfo }
PartialHashtree ::= SEQUENCE OF OCTET STRING
```

What `pqcd export ers` writes, in DER:

- `version` 1;
- `digestAlgorithms`: one `AlgorithmIdentifier`, SHA-256 (the object identifier
  `60 86 48 01 65 03 04 02 01` in content bytes), parameters absent (RFC 5754);
- one chain with one `ArchiveTimeStamp`: `reducedHashtree` (below) and `timeStamp`, the
  `TimeStampToken` of RFC 3161 (a CMS `ContentInfo`) as the authority sent it, without the
  `TimeStampResp` around it.

### Data objects and hash tree

Each document is a **data object group** of two data objects: the document and its evidence
file. Their hashes are `H(document)` and `H(evidence)`, the evidence file byte for byte.

The tree is the one of RFC 4998 section 4.2. For a list of hash values,
`list_hash(values) = H(the values sorted in bytewise ascending order, concatenated)`.

- the **leaf** of a document is `list_hash([H(document), H(evidence)])`;
- the leaves, in the order of the documents, are paired from the left: `parent =
  list_hash([left, right])`; a leaf or node without a partner goes up unchanged; repeat until one
  value is left, the **root**. One document alone: the root is its leaf.

The reduced hash tree of a document is the list of lists:

1. `[H(document), H(evidence)]`, sorted;
2. then, for each level where its node has a partner, `[partner]`.

One document: one list. Four documents: three lists. The root is sent to the authority as the
`messageImprint` of an RFC 3161 request (SHA-256, `certReq` true, no nonce, no policy); the
answer must be `granted` and verify ([evidence.md](evidence.md), "Time-stamp (RFC 3161)", steps
1 to 8, against the root) or nothing is written. A package is exported with **one** request: every
record of the package holds the same token.

What leaves the machine is the root: 32 bytes. Neither a document nor an evidence file is sent.

### Why not the time-stamps the evidence already has

The evidence file may hold RFC 3161 time-stamps over a window of blocks (ADR-081). An evidence
record cannot be made from them. RFC 4998 section 4.3 knows one way from a data object to a
time-stamp: hash the object with the one algorithm `H` of the record, find the hash in the first
list, and replace each list by the hash of its values, sorted and concatenated, joined to the
next list. From a document to a window time-stamp there are instead, in this order:

| Step | Hash | Input, beyond hash values |
|---|---|---|
| document fingerprint | SHA3-384 (or SHA-384, SHA3-512, SHA-512) | — |
| batch leaf | SHA3-384 | ASCII tag, one byte for the algorithm |
| batch nodes | SHA3-384 | ASCII tag; left and right in position, not sorted |
| transaction | SHAKE-256 | the root is one field of a CBOR transaction |
| transaction root | SHAKE-256 | the transaction hashes of the block, in block order |
| block hash | SHAKE-256 | the header fields |
| window leaf | SHA-256 | ASCII tag, the height |
| window nodes | SHA-256 | ASCII tag; left and right in position |
| window digest | SHA-256 | ASCII tag, fork digest, the bounds of the window |

Three hash functions where the record has one, tags and other fields where it has only hash
values, positions where it sorts. No sequence of `PartialHashtree` lists evaluates to that, so a
record built on those time-stamps would not verify under RFC 4998. The record is therefore made
with a new time-stamp, and it covers the evidence file, which holds the old ones.

### Verification

Inputs: the record, the document, the evidence file.

1. The record is DER and exactly what the encoder above writes for its content: decoding and
   encoding again gives the same bytes. `version` is 1. `cryptoInfos`, `encryptionInfo` and
   `attributes` are refused by name. More than one chain, or more than one `ArchiveTimeStamp` in
   the chain (a renewed record, RFC 4998 section 5), is refused by name: renewal is not checked.
   At most 64 lists of at most 1024 values; at most 1 MiB.
2. The hash algorithm is `digestAlgorithm` of the `ArchiveTimeStamp`, else the one entry of
   `digestAlgorithms`; it must be listed in `digestAlgorithms` and be SHA-256.
3. `H(document)` and `H(evidence)` are in the first list, and the first list holds nothing else
   (the data object group check of section 4.3). A first list of one value is refused: the RFC
   does not say unambiguously whether a lone value is hashed again.
4. `x = list_hash(first list)`; for each further list `L`: `x = list_hash(L ∪ {x})`. Every value
   is 32 bytes.
5. `timeStamp` verifies as an RFC 3161 token over `x` under SHA-256 (the eight steps of
   [evidence.md](evidence.md)). With certificates given for it (`--ers-tsa-cert`), the signer must
   chain to one.
6. The evidence file verifies against the document ([evidence.md](evidence.md)).
7. `genTime` is not before the time of the block of the attestation. (A record cannot be older
   than an evidence file it covers; the comparison of clocks is to the second.)

The verifier `pqc_tsa::ers` also reads records it did not write, with these limits: SHA-256,
SHA-384 or SHA-512; one `ArchiveTimeStamp`; with a data object that is not in a group, the first
list holds its hash and its partner's; with no `reducedHashtree` at all, the time-stamp is over
the hash of the one data object. `pqcd export verify` accepts only the group of two.

### What an evidence record establishes

That the document and the evidence file existed, as these bytes, when the authority signed. Any
RFC 4998 verifier checks that with the two files and no knowledge of the chain.

- **The time is the time of the export**, not of the attestation. The earlier time is in the
  evidence file.
- **The signature is classical** (the authority signs with RSA or ECDSA). The record is for
  systems that read evidence records; the post-quantum proof is the evidence file it covers.
- The record covers the evidence file **as it was at export**. An evidence file fetched again
  later (more anchors, a later state block) is another file: export again, or keep both.

## Verifiable credential (`vc`)

### The credential

A JSON object following the Verifiable Credentials Data Model v2.0 (W3C Recommendation,
15 May 2025). Member order and white space are free: the bytes signed are the payload as it is
in the file.

```
{ "@context": [ "https://www.w3.org/ns/credentials/v2",
                { "@vocab": "https://pqchain.agwswebconsulting.it/ns/export/v1#" } ],
  "type": [ "VerifiableCredential", "ViperAttestationCredential" ],
  "issuer": <issuer: the JWK Thumbprint URI of the attester's key>,
  "validFrom": <block_time>,
  "credentialSubject": {
    "id": <ni: URI of sha256>,
    "type": "AttestedDocument",
    "name"?: <name>,
    "digest": { "sha-256": hex(sha256), <fingerprint_alg>: hex(fingerprint) },
    "attestation": {
      "attestationId": hex(attestation_id), "network": chain_id, "forkDigest": hex(fork_digest),
      "attester": hex(attester),
      "blockHeight": block_height, "blockHash": hex(block_hash), "blockTime": <block_time>,
      "status": "active", "statusAsOfHeight": state_height, "statusAsOfTime": <state_time>,
      "batch"?: { "root": hex, "index": u, "count": u } },
    "externalAnchors"?: {
      "windowFirstHeight": u, "windowLastHeight": u, "windowDigest": hex,
      "timestamps":     [ { "genTime": <time>, "authority": <subject of the signer certificate>,
                            "certificateSha256": hex } ],
      "opentimestamps": [ { "calendar": text, "status": "pending" | "complete",
                            "bitcoinHeights": [ u ] } ] } },
  "evidence": [ { "type": [ "ViperEvidence" ], "format": "viper-evidence-v1",
                  "mediaType": "application/json",
                  "digestSRI": "sha384-" b64(SHA-384(evidence)),
                  "encoding": "base64", "content": b64(evidence) } ] }
```

Times are `YYYY-MM-DDThh:mm:ssZ`. `<fingerprint_alg>` is `sha3-384`, `sha-384`, `sha3-512` or
`sha-512`. `externalAnchors` is present exactly when the evidence has an `anchors` section; it
lists every time-stamp and proof of the section, in order, as the evidence verifier reports them
with no trusted certificate and no Bitcoin header given. It is a summary: the tokens and proofs
are in the evidence.

The first context is the one of the data model. The terms it does not define
(`ViperAttestationCredential`, `AttestedDocument`, `digest`, `attestation`, ...) expand under the
vocabulary of the second, inline context. That IRI is a name; this document defines the terms and
nothing is served at that address. A JSON-LD processor needs no other context than the W3C one.

The attestation is named by `attestationId`, not by `id`: under the W3C context `id` is `@id`,
whose value must be an IRI, and a bare hex string is none. Credentials written up to v0.20.0 used
`id` there; a JSON-LD processor in safe mode refuses them, and `pqcd export verify` still accepts
them (step 7 rebuilds the older shape when the file has it).

There is no `credentialStatus`: see "What a credential establishes".

### Securing

*Securing Verifiable Credentials using JOSE and COSE* (W3C Recommendation), section on COSE. A
`COSE_Sign1` signed by the attester's key:

| Protected header | Value |
|---|---|
| `alg (1)` | -49 (the algorithm of the attester's key) |
| `content type (3)` | `"application/vc"` |
| `kid (4)` | COSE Key Thumbprint of the attester's key |
| `typ (16)` | `"application/vc+cose"` |

Unprotected header: empty. Payload: the credential, UTF-8 JSON.

No Data Integrity proof is written. See ADR-083.

### Verification

1. The file is a `COSE_Sign1` in deterministic encoding, at most 16 MiB; the protected header
   holds exactly the four parameters above, `typ` and the content type with those values; the
   unprotected header is empty.
2. The payload is JSON; `@context[0]` is the W3C context; `type` has `VerifiableCredential` and
   `ViperAttestationCredential`.
3. `evidence[0]` has `format` `viper-evidence-v1` and `encoding` `base64`; `content` decodes;
   `digestSRI` is the SHA-384 of the decoded bytes.
4. The evidence verifies ([evidence.md](evidence.md)), against the document when one is given.
5. The attester's key is `active` at the state block; `alg` is the COSE algorithm of that key;
   `kid` is its COSE Key Thumbprint.
6. The signature verifies under that key.
7. **Claims.** Build the credential again from the facts of the evidence, taking from the file
   only `credentialSubject.digest.sha-256` (64 lowercase hex characters) and
   `credentialSubject.name`. The two JSON values must be equal: every member, no more and no
   less. The failure names the first path that differs.
8. With a document: its SHA-256 is the one stated.

### What a credential establishes

That the holder of the attester's key states, about the document with that SHA-256: this chain
holds this attestation of it, in this block. Steps 4 and 7 make the statement about the chain
checkable by anyone, without trusting the issuer. What remains the issuer's word:

- **that the SHA-256 and the on-chain fingerprint are of the same bytes**, when the verifier has
  no document. With the document, step 8 and the evidence check settle it;
- **`name`.**

And what a credential cannot do:

- **Revocation after export is not in it.** `status` is as of `statusAsOfHeight`. A credential
  embeds the evidence of that day; verify a fresh evidence file to learn of a later revocation.
  There is no `credentialStatus` because no status list exists that a standard verifier could
  query.
- **The issuer is a key, not a name.** `issuer` identifies the key that signed the attestation.
  Binding it to a person or an organisation needs something outside (a registry, a certificate,
  a published thumbprint).
- A verifier that does not implement RFC 9964 cannot check the signature.

## SCITT signed statement (`scitt`)

### The statement

A Signed Statement of RFC 9943 section 6, whose payload is a hash as RFC 9995 (*COSE Hash
Envelope*) defines. A `COSE_Sign1` signed by the attester's key:

| Protected header | Value |
|---|---|
| `alg (1)` | -49 (the algorithm of the attester's key) |
| `kid (4)` | COSE Key Thumbprint of the attester's key |
| `CWT Claims (15)` | `{ iss (1): <issuer>, sub (2): <ni: URI of sha256> }` |
| `typ (16)` | `"application/scitt-statement+cose"` |
| `payload_hash_alg (258)` | -16 (SHA-256) |
| `-70001` (private use) | `{ "format": "viper-attestation-v1", "chain_id": tstr, "fork_digest": bstr, "attestation_id": bstr, "fingerprint_alg": tstr, "fingerprint": bstr }` |

Payload: `sha256`, 32 bytes. No `content type (3)` (RFC 9995 forbids it), no
`payload_preimage_content_type (259)`, no `payload_location (260)`.

| Unprotected header | Value |
|---|---|
| `-70002` (private use) | the evidence file, as a byte string |

Both private labels are integers below -65536, the range RFC 9052 section 1.5 leaves to private
use. `-70001` is signed: it ties the statement to one attestation of one network, and states the
fingerprint the chain holds for the document whose SHA-256 is the payload. `-70002` is not
signed: the evidence proves itself, and can be removed (RFC 9943 wants an empty unprotected
header before a statement is registered) or replaced by a later evidence file of the same
attestation without touching the signature.

### There is no Receipt

The file is **not** a Transparent Statement and has no `receipts (394)` parameter. A Receipt
(RFC 9943 section 7, RFC 9942) is a `COSE_Sign1` signed by a transparency service over the root
of a verifiable data structure named in the IANA registry, with an inclusion proof for that
structure. Three things are missing here, each enough:

- **no key speaks for the chain.** A block is final by the signatures of a quorum of validators
  over a commit message that is not a COSE structure. Nothing on the chain is a `COSE_Sign1`;
- **the data structure is not the registered one.** The registry has one entry,
  `RFC9162_SHA256` (1). A document reaches a block through a batch tree in SHA3-384 with tagged
  nodes, a transaction, a flat hash of the transactions of the block, and state witnesses: not
  an RFC 9162 inclusion proof;
- **the registry has no private-use range**, so there is no honest number to call ours.

The evidence file does the work a receipt does (it shows the chain holds the attestation, to
anyone, offline), in its own format. A statement exported here can be registered with a SCITT
transparency service that accepts ML-DSA: the receipts it returns go into `394` beside the
evidence.

`pqcd scitt serve` is such a service (ADR-099). Its receipts are `COSE_Sign1` with a detached
payload (the root): protected `{1: alg, 4: kid, 15: {1: iss, 2: sub, 6: iat}, 395: 1,
-70010: [tree_size, leaf_index], -70011: checkpoint attestation (optional)}`, unprotected
`{396: {-1: [bstr .cbor [tree_size, leaf_index, [* bstr]]]}}`. The entry of a statement in the
log is the statement with an empty unprotected header; its leaf is `SHA-256(0x00 || entry)`
(RFC 9162). A checkpoint is the attestation, by the service's wallet, of
`SHA3-384(CBOR ["viper-scitt-checkpoint-v1", iss, tree_size, root])`.

### Verification

1. The file is a `COSE_Sign1` in deterministic encoding, at most 16 MiB; the protected header
   holds exactly the six parameters above; `typ` has that value; `payload_hash_alg` is -16; the
   payload is 32 bytes.
2. The unprotected header holds nothing but `-70002`. A `receipts (394)` parameter is refused by
   name: it would not have been checked.
3. The evidence is the file given beside the statement, else the content of `-70002`; one of the
   two must be there. It verifies ([evidence.md](evidence.md)), against the document when one is
   given.
4. The attester's key is `active` at the state block; `alg` is its COSE algorithm; `kid` its
   COSE Key Thumbprint; the signature verifies under it.
5. **Claims.** The protected header built again from the facts of the evidence and the payload is
   byte for byte the one in the file: issuer, subject, network, attestation and fingerprint.
6. With a document: its SHA-256 is the payload.

### What a statement establishes

As for a credential: the holder of the attester's key states that the document with this SHA-256
is the one this attestation is about; the evidence shows the attestation to anyone. That the two
digests are of the same bytes is the issuer's word until a verifier has the document.

## Package exports and the index

Given a renewal package ([renewal.md](renewal.md)) instead of an evidence file, each export
writes one file per object that holds a leaf of the batch (an object with `duplicate_of` has no
evidence file and is skipped), into a directory:

```
<out>/
  ers.index.json | vc.index.json | scitt.index.json
  <n>-<name>.ers | <n>-<name>.vc.cose | <n>-<name>.scitt.cose
```

`<n>-<name>` is the name of the evidence file of the object without `.evidence.json`. The
document of each object is read as `renew verify` reads it (`--root`, `objects/`, `root_hint`),
and each evidence file is verified against it before anything is written. For `ers` the tree is
over all the objects, in manifest order.

```json
{ "format": "viper-export-index-v1", "export": "ers", "created_by": "pqcd <version>",
  "records": [ { "index": 0, "path": "contracts/a.pdf",
                 "evidence": "evidence/0-a.pdf.evidence.json",
                 "file": "0-a.pdf.ers", "sha256": "<64 hex, of the export>" } ] }
```

The index is an index: it says which export belongs to which object. `export verify <out>
--package <package>` requires it to list exactly the leaf-holding objects of the package, with
their `path` and `evidence`, and then verifies each export against the document and (for a
record) the evidence file of the package. `sha256` is informative.

## Commands

```bash
pqcd export ers   <evidence.json> --file <document> --out <file.ers> [--tsa <url>]
pqcd export vc    <evidence.json> --file <document> --wallet <keystore> --out <file.vc.cose>
pqcd export scitt <evidence.json> --file <document> --wallet <keystore> --out <file.scitt.cose>
pqcd export <ers|vc|scitt> <package> --out <dir> [--root <dir>] [--wallet <keystore>] [--tsa <url>]
pqcd export verify <file> [--file <document>] [--evidence <evidence.json>] [--genesis <genesis.json>]
                   [--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--ers-tsa-cert <file>]... [--json]
pqcd export verify <dir> --package <package> [--root <dir>] [...]
```

- `--tsa`: the authority of the record. Default `http://timestamp.digicert.com`.
- `--batch-proof <proof.json>`: put a batch proof into an evidence file fetched without it; the
  evidence with the proof is written to `<out>.evidence.json`, and for `ers` that is the file the
  record covers.
- `--wallet`: the keystore of the attester; the passphrase is asked, or read from
  `VIPER_PASSPHRASE`. Another wallet is refused before anything is signed.
- `--tsa-cert` and `--bitcoin-header` bear on the anchors **inside the evidence**, as for
  `pqcd evidence verify`; `--ers-tsa-cert` on the time-stamp **of the record**.
- `verify` tells the three formats apart by their bytes: DER starts with `30`, a `COSE_Sign1`
  with `d2` and names itself in `typ`. It prints a report (`viper-export-report-v1` with
  `--json`, the report of the evidence inside it) or exits non-zero with the check that failed:
  `export.kind`, `cose.encoding`, `cose.header`, `cose.key`, `cose.payload`, `cose.signature`, `export.key`,
  `export.document`, `export.attestation`, `vc.model`, `vc.evidence`, `vc.claims`,
  `scitt.evidence`, `scitt.receipt`, `scitt.claims`, `ers.encoding`, `ers.unsupported`,
  `ers.tree`, `ers.time_stamp`, or `evidence.<check>` with a check of
  [evidence.md](evidence.md).

## Tests

- `crates/pqc-tsa/src/ers.rs`: the tree and the reduced trees of the example of RFC 4998
  section 4.2 (figures 1 to 3); trees of 1 to 9 groups; round trip; strict decoding (a length on
  one byte too many, bytes after the end, another version, `cryptoInfos`); every byte of a record
  flipped; renewed records refused by name.
- `crates/viper-export/src/tests.rs`: the ML-DSA-65 example of RFC 9964 (thumbprint and
  `COSE_Sign1`); deterministic CBOR; the shape of a credential and of a statement field by
  field; one byte changed in each part of each export, with the check that names it; an export
  signed by another key; claims the evidence does not show; the evidence of another attestation
  by the same key; a revoked key, a revoked attestation, a batch without proof.
- `crates/pqcd/tests/renew_e2e.rs`: with the binary and a node, a package exported in the three
  formats (the records with a local time-stamping authority), verified, tampered with, and
  refused to another wallet.
- Interoperability of a credential: `tools/vc-interop/run.sh` checks an exported file with
  software of other people only. `veraison/go-cose` v1.3.0 parses the `COSE_Sign1` and the Go
  standard library (`crypto/mldsa`, Go 1.27) verifies the ML-DSA-65 signature under algorithm
  -49; `@digitalbazaar/vc` 7.3.0 applies the rules of the data model and `jsonld` 9.0.0 expands
  and canonicalises the payload in safe mode. Run on 2026-12-13 against a credential of
  `viper-testnet-7`: signature accepted, one changed byte refused, `kid` equal to the COSE Key
  Thumbprint and `issuer` to the JWK Thumbprint computed independently. No single program of
  other people verifies `application/vc+cose` with ML-DSA end to end today: the check is these
  two halves.
- Interoperability: an exported record is validated with Bouncy Castle (`ERSEvidenceRecord`):
  see ADR-083 for what was run.
