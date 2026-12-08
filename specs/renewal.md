# Renewal packages (`viper-renewal-v1`)

Post-quantum renewal of an existing archive: one command on a folder of documents signed and
time-stamped with classical cryptography, and a package that proves, with signatures a quantum
computer is not known to break, that those exact bytes existed at a given time. From v0.13.0.
The reasons for the choices are in ADR-082; this file is the format and the algorithms, written
to be implemented again without reading the code.

## Why

An archive holds PDFs signed with PAdES, `.p7m` and `.p7s` files (CAdES), XML signed with XAdES,
RFC 3161 time-stamp tokens, OpenTimestamps proofs. Almost all of it rests on RSA or ECDSA. The
day those fall to a quantum computer, or simply the day a certificate chain expires or an
algorithm is withdrawn, a signature proves nothing by itself: anyone could have made it
yesterday.

It keeps proving something if, *before* that day, the signed object was tied to a time by
something that still holds. A signature that verifiably existed in 2026, when forging it was
infeasible, is as good in 2046 as it was in 2026. This is what RFC 4998 (Evidence Record Syntax)
calls renewal and what ETSI preservation services do with a fresh time-stamp. A renewal package
does it with the chain: one long-lived attestation (ML-DSA on the envelope, SLH-DSA as
co-signature) of the bytes of every file, an evidence file per document that verifies offline
against the network genesis (`specs/evidence.md`), and the external anchors of the chain when the
node has them.

What is renewed is **bytes**. The package does not say a signature was valid: it says the
signature was already there. Whether it was valid then is a question for the certificates and
revocation data of the time, which belong in the archive too (see "What a renewal does not
give").

## Notation

- `SHA3-384(x)`, `SHA-256(x)`: the hashes of FIPS 202 and FIPS 180-4.
- Hex is lowercase, without prefix. Times are UTC, `YYYY-MM-DDThh:mm:ssZ`.
- Paths inside the package use `/`, are relative, and have no empty, `.` or `..` component and
  no `\`. A manifest with any other path MUST be refused.
- Batch, leaf, proof, root: as in `specs/document-batch.md`. Evidence file, report, checks: as in
  `specs/evidence.md`.

## The package

A directory:

```
<package>/
  manifest.json                         viper-renewal-v1 (this file)
  batch.json                            viper-batch-v1: the leaves, the root, the anchor
  proofs/<n>-<name>.proof.json          viper-batch-proof-v1, one per leaf
  evidence/<n>-<name>.evidence.json     viper-evidence-v1 with that proof inside (after anchoring)
  anchor-state.json                     only while a submission waits for its block
  objects/<path>                        copies of the documents (only with --copy)
  previous/gen-<g>/...                  the files of the packages this one renews
```

`<n>` is the index of the leaf in the batch, zero-padded to the width of the largest index;
`<name>` is the file name (not the path) of the object with every character other than ASCII
letters, digits, `.`, `-` and `_` replaced by `_`, cut at 80 characters. The manifest states both
paths for every object, so a reader need not rebuild them.

### Objects

An **object** is one file whose bytes are renewed. Its leaf is the leaf of
`specs/document-batch.md` over `SHA3-384(bytes of the file, exactly as stored)`:

```
leaf = SHA3-384("VIPER-BATCH-LEAF-V1" || 0x01 || fingerprint)      (0x01: the fingerprint is SHA3-384)
```

Hashing the file as stored is the point: a signature embedded in a PDF, the certificates inside
a `.p7m`, the time-stamp inside a CAdES-T signature are bytes of the file and are covered with
it. Nothing is extracted, normalised or re-encoded.

A detached signature, a time-stamp token or an OpenTimestamps proof kept beside a document is a
file of its own, hence an object of its own with its own leaf. The manifest links it to the
object it is about (`protects`).

Two objects with the same bytes share one leaf: the batch lists a document once. The second
carries `duplicate_of` and the proof and evidence paths of the first.

A batch holds at most 2^20 leaves (`specs/document-batch.md`): a larger archive is renewed as
several packages, for example one per year or per directory.

### `manifest.json`

```json
{
  "format": "viper-renewal-v1",
  "generation": 1,
  "created_by": "pqcd 0.13.0",
  "scanned_at": "2026-12-08T14:00:00Z",
  "root_hint": "/srv/archive",
  "tree_hash": "sha3-384",
  "batch_root": "<96 hex>",
  "objects": [ <object>, ... ],
  "previous": [ <previous renewal>, ... ]
}
```

| Field | Meaning |
|---|---|
| `generation` | 1 for a first renewal; one more than the package it renews otherwise. |
| `created_by` | Program and version that scanned. Informative. |
| `scanned_at` | When the scan ran, by the clock of the machine. Informative: proves nothing. |
| `root_hint` | Absolute path of the directory the `root` objects were read from, on the machine that scanned. A default for `verify`; `--root` replaces it. |
| `tree_hash` | `sha3-384`. The only value of this version. |
| `batch_root` | Root of the batch in `batch.json`. MUST equal it. |
| `objects` | In order; `objects[i].index == i`. |
| `previous` | The packages this one renews, oldest first. Absent for generation 1. |

An object:

```json
{
  "index": 0,
  "path": "contracts/a.pdf",
  "location": "root",
  "role": "document",
  "size": 48213,
  "sha3_384": "<96 hex>",
  "sha256": "<64 hex>",
  "batch_index": 0,
  "proof": "proofs/0-a.pdf.proof.json",
  "evidence": "evidence/0-a.pdf.evidence.json",
  "protects": [],
  "protections": [ <protection>, ... ]
}
```

| Field | Meaning |
|---|---|
| `path` | Path of the file: relative to the root of the archive when `location` is `root`, to the package when it is `package`. |
| `location` | `root`: a document of the archive, read from `--root`, else from `<package>/objects/<path>` if that file exists, else from `root_hint`. `package`: a file inside the package (the files of an earlier renewal). |
| `role` | `document`, `detached-signature`, `timestamp`, `ots-proof`, `renewal-manifest`, `renewal-batch`, `renewal-evidence`. What the scan took the file for. |
| `sha3_384` | The fingerprint of the leaf. |
| `sha256` | Recorded because classical time-stamps and OpenTimestamps proofs name files by it. |
| `batch_index` | Index of the leaf in `batch.json`. Absent when `duplicate_of` is present. |
| `duplicate_of` | Index of an earlier object with the same `sha3_384`, which has a `batch_index`. |
| `proof`, `evidence` | Paths, relative to the package, of the proof and evidence file of the leaf. |
| `protects` | Indexes of the objects this file protects from outside. Absent when empty. |
| `not_inspected` | Present with the reason when the content was not looked into (a file larger than 256 MiB). The file is renewed all the same. |
| `protections` | What the scan found in the bytes (section "Detection"). Absent when empty. |

A protection:

```json
{
  "kind": "pdf-signature",
  "container": "PDF signature dictionary 1 of 1 (/SubFilter ETSI.CAdES.detached)",
  "covers": "bytes 0..812 and 4910..5021 of this file",
  "signatures": [ <signature>, ... ],
  "timestamp": <time-stamp>,
  "opentimestamps": <proof>,
  "notes": [ "..." ]
}
```

`kind` is one of `cms`, `pdf-signature`, `pdf-document-timestamp`, `rfc3161`, `opentimestamps`,
`xml-signature`. `covers` says in words what the protection is over: `the content inside the
file`, a byte range, the path of another object, or `not found among the files scanned`.

A signature:

```json
{
  "algorithm": "RSA PKCS#1 v1.5 with SHA-256",
  "family": "RSA",
  "quantum_vulnerable": true,
  "digest_algorithm": "SHA-256",
  "claimed_signing_time": "2024-03-01T09:30:00Z",
  "signer": {
    "subject": "CN=...", "issuer": "CN=...", "serial": "<hex>",
    "not_before": "...", "not_after": "...",
    "public_key_algorithm": "RSA 2048",
    "signature_algorithm": "RSA PKCS#1 v1.5 with SHA-256",
    "sha256": "<64 hex, of the certificate in DER>"
  },
  "check": "verified",
  "check_detail": "...",
  "signature_timestamps": [ <time-stamp>, ... ]
}
```

| Field | Meaning |
|---|---|
| `family` | `RSA`, `ECDSA`, `EdDSA`, `DSA`, `ML-DSA`, `SLH-DSA`, `unknown`. |
| `quantum_vulnerable` | `true` for RSA, ECDSA, EdDSA and DSA (Shor's algorithm breaks factoring and discrete logarithms); `false` for ML-DSA and SLH-DSA; absent when the algorithm is not known. |
| `claimed_signing_time` | The `signingTime` attribute (CMS) or `SigningTime` element (XAdES): the signer's own clock. Not a time-stamp. |
| `signer` | The certificate of the signer, when the file carries it. Read, not validated. |
| `check` | `verified`, `failed` or `not-checked` (below). |
| `signature_timestamps` | Time-stamp tokens carried with the signature (CAdES-T, PAdES-T, XAdES-T). |

A time-stamp:

```json
{
  "gen_time": "2024-03-01T09:30:05Z",
  "imprint_algorithm": "SHA-256",
  "imprint": "<hex>",
  "serial": "<hex>",
  "policy": "<dotted object identifier>",
  "covers": "deeds/deed.txt",
  "signature": <signature of the authority on the token>
}
```

An OpenTimestamps proof:

```json
{
  "digest_algorithm": "SHA-256",
  "digest": "<64 hex>",
  "status": "complete",
  "bitcoin_heights": [358391],
  "pending_calendars": []
}
```

A previous renewal:

```json
{
  "generation": 1,
  "path": "previous/gen-1",
  "manifest_sha3_384": "<96 hex>",
  "batch_root": "<96 hex>",
  "chain_id": "viper-testnet-7",
  "attestation_id": "<64 hex>"
}
```

### The manifest is an index, not a proof

The manifest is not in the batch it describes (it states the root). Nothing a verifier states
may be read from it:

- fingerprints are recomputed from the files;
- that a fingerprint is on the chain is established by the evidence file, which carries the batch
  proof and is checked against the network genesis;
- the classical protections are detected again, at verification, in the bytes that were just
  proven.

A manifest becomes proven when its package is renewed: it is then an object of the next
generation.

## Detection

Detection reads a file and describes it. It trusts nothing it reads and never fails: a file that
looks like a known format and does not parse is described with a note; any other file is a
`document` with no protection. Order of the tests on the bytes of a file:

1. **OpenTimestamps proof**: the file starts with the 31-byte magic of a detached proof
   (`specs/evidence.md`, "OpenTimestamps proof"). Parsed as there. `status` is `complete` when
   the proof has at least one Bitcoin attestation, else `pending`. The object it protects is the
   one whose `sha256` equals the digest of the proof. Role `ots-proof`.
2. **CMS / RFC 3161**: the file starts with byte `0x30`; or it is text holding a PEM block whose
   label contains `PKCS7` or `CMS`; or its name ends in `.p7m`, `.p7s`, `.p7c`, `.tsr` or `.tst`
   and it is base64 of something that starts with `0x30`.
   - If the outer structure is an RFC 3161 `TimeStampResp`, its `timeStampToken` is taken; a
     response whose status is not `granted` (0) or `grantedWithMods` (1) is recorded as
     `rfc3161` with a note and no time-stamp.
   - The structure must be a `ContentInfo` of type `signedData` (RFC 5652); otherwise the test
     does not match. DER and BER with indefinite lengths are both read; a constructed OCTET
     STRING is the concatenation of its parts. Bytes after the structure are ignored.
   - `eContentType` `id-ct-TSTInfo`: kind `rfc3161`, role `timestamp`. The object it protects is
     the one whose `sha256` equals the imprint (SHA-256 imprints), else the file named like the
     token without its last extension if its digest under the imprint algorithm equals the
     imprint.
   - Otherwise kind `cms`. With `eContent` present the signature covers `the content inside the
     file` and the role stays `document`; the content is then run through detection again (up
     to three levels), and what is found is listed with the container prefixed by `inside the
     signed content: `. Without `eContent` the signature is detached, role `detached-signature`:
     the object it protects is the one whose `sha256` equals the `messageDigest` signed
     attribute of a signer whose digest algorithm is SHA-256, else the file named like the
     signature without its last extension.
3. **PDF**: `%PDF-` occurs in the first 1024 bytes. Every occurrence of `/ByteRange` followed by
   optional white space, `[`, four non-negative decimal integers `a b c d` separated by white
   space, and `]` is a candidate, kept when `a+b <= c`, `c+d <=` the file length and the same
   four numbers were not seen before. The bytes `a+b .. c` (the hole) must hold `<`, hexadecimal
   digits (white space ignored) and `>`: that hex string is `/Contents`. The `/SubFilter` name
   is searched between `/ByteRange` and the hole, then in the 2048 bytes after the hole, then in
   the 2048 bytes before `/ByteRange` (last occurrence). The signed bytes are `a .. a+b`
   followed by `c .. c+d`.
   - `/SubFilter /ETSI.RFC3161`: kind `pdf-document-timestamp`; the hex string is a time-stamp
     token, whose imprint is compared with the digest of the signed bytes.
   - Otherwise kind `pdf-signature`; the hex string is a CMS `SignedData`, detached, over the
     signed bytes. If the CMS carries its own content (`adbe.pkcs7.sha1`), a signature that
     verifies over that content is recorded as `not-checked`, because its link to the PDF bytes
     was not checked.
   - A hex string that is not a CMS structure (`adbe.x509.rsa_sha1`) gives a protection with a
     note and no signature.
   - When `a != 0` or `c+d` is not the file length, a note says the file was extended after
     that signature.
   There is no PDF parser: a `/ByteRange` inside a compressed object stream or an encrypted file
   is not seen.
4. **XML signature**: the first byte that is not white space (after an optional UTF-8 byte order
   mark) is `<`, and the text contains both the XMLDSig namespace
   (`http://www.w3.org/2000/09/xmldsig#`) and `SignatureValue`. The text is scanned for opening
   tags (comments, processing instructions and closing tags skipped); an element is named by
   the part of its name after the last `:`. Each `Signature` element not inside another one is
   one protection, running to its closing tag. Inside it: `SignatureMethod/@Algorithm` (required;
   the family is read from the last segment of the URI: `rsa-`, `ecdsa-`, `dsa-`, `eddsa`), the
   `DigestMethod/@Algorithm` values, the text of `SigningTime`, the first `X509Certificate`
   (base64 DER), every `EncapsulatedTimeStamp` (base64 token). It is called XAdES when it holds a
   `QualifyingProperties` element or the namespace `http://uri.etsi.org/01903`. The check is
   always `not-checked`: verifying needs XML canonicalisation, which is not implemented.

A file larger than 256 MiB is not inspected. ASiC containers, S/MIME messages and signatures
inside office documents are not recognised: they are renewed as plain documents, bytes and all.

### The check

`check` compares a signature with the certificate **carried in the same file** and nothing else:

- `verified`: with signed attributes, the `messageDigest` attribute equals the digest of the
  content and the signature verifies over the DER of the attributes re-tagged as `SET OF`
  (RFC 5652 section 5.4); without them, the signature verifies over the content. Implemented for
  RSA PKCS#1 v1.5 (keys of 2048 bits or more) and ECDSA P-256 and P-384, with SHA-256, SHA-384
  or SHA-512.
- `failed`: the same check was made and did not hold. `check_detail` says which part.
- `not-checked`: anything else, with the reason in `check_detail`: no certificate of the signer
  in the file, the content of a detached signature not found, SHA-1 or MD5 digests, RSASSA-PSS,
  EdDSA, DSA, other curves, RSA keys under 2048 bits, signed attributes that are not DER, XML
  signatures.

A program MUST NOT report `verified` for a signature it did not verify, and MUST NOT turn
`not-checked` into either of the others. `verified` says nothing about the certificate: not who
issued it, not whether it was valid or revoked when it signed. No trust list is consulted.

For an RFC 3161 token the same check applies to the signature of the authority over the
`TSTInfo`. A token that does not also pass the stricter verifier of `specs/evidence.md`
("Time-stamp (RFC 3161)": a time-stamping certificate valid at `genTime`, a `signingCertificate`
attribute) gets a note saying why.

## Scan

`pqcd renew scan <dir|file>... --out <package> [--copy]`. No network.

1. The inputs are made absolute and symbolic links in them resolved. With a single directory the
   root is that directory; otherwise the root is the deepest directory that contains the parent
   of every input. Directories are walked; symbolic links inside them are not followed and are
   not in the package (their number is printed). Files are sorted by absolute path and
   duplicates of the same path dropped. `<package>` itself is skipped if it lies inside.
2. Every file is read once, computing `sha3_384`, `sha256` and `size`.
3. Objects are numbered in that order. An object whose `sha3_384` was already seen gets
   `duplicate_of`; the others get `batch_index` 0, 1, 2, ... in order.
4. Every file of at most 256 MiB is run through detection, with the set of all files at hand to
   resolve what a detached signature, token or proof is about.
5. The batch is built over the leaves (`specs/document-batch.md`) and written with its proofs.
   `<package>` must not exist or must be empty.
6. With `--copy` every `root` object is copied to `<package>/objects/<path>`.
7. `manifest.json` is written.

The same files give the same `batch_root` and the same `objects`; only `scanned_at` and
`root_hint` differ between two scans.

## Anchor

`pqcd renew anchor <package> --node <url> [--wallet <keystore>] [--wait-secs <n>] [--fee <n>]
[--resubmit] [--refresh] [--root <dir>]`.

1. `batch.json` is read and its root recomputed from the leaves it lists; it must equal
   `batch_root`.
2. If `batch.json` has no `anchor`:
   - if `anchor-state.json` exists (and `--resubmit` was not given), the attestation it names is
     the one waited for;
   - otherwise every object is fingerprinted again and compared with the manifest (a wallet does
     not sign a root over files that changed since the scan), then one `attestation_create_lt`
     is built exactly as `pqcd wallet attest-lt --batch` builds it: fingerprint = the batch
     root, `fingerprint_alg` = SHA3-384, `schema_id` = the batch schema, ML-DSA envelope and
     SLH-DSA-SHAKE-192s co-signature. As soon as the node accepts it,
     `anchor-state.json` (`{chain_id, attestation_id, submitted_at}`) is written;
   - the command polls `GET /v1/attestations/<id>` for `--wait-secs` (default 90). When the
     attestation is there, `batch.json` and every proof are stamped with `{chain_id,
     attestation_id}` and `anchor-state.json` is removed. If it is not, the command fails and
     says to run it again.
3. `GET /v1/evidence/<id>` is requested once (retried for `--wait-secs`: a node builds evidence
   from the block after the attestation's). For every leaf, the proof file is put in the
   `batch_proof` field of a copy, the copy is verified offline with the object's fingerprint
   (`specs/evidence.md`, "Verification"; the node is not trusted), and written to the object's
   `evidence` path if no file is there, if `--refresh` was given, or if the new file carries
   more external anchors than the one on disk. Files are replaced by rename.

Run again, the command goes on from where it stopped. On an anchored package it needs no wallet
and makes one request: this is how a package picks up the external anchors of its block
(`specs/evidence.md`, "External anchors"), which a node has only after its window closes and
Bitcoin confirms.

`--resubmit` sends a new attestation when one was sent and never landed. If the first lands
after all, two attestations hold the same root: both are true, and the package names the second.

## Verify

`pqcd renew verify <package> [--root <dir>] [--file <path>]... [--genesis <genesis.json>]
[--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--json]`. No node, no network.

For every object (with `--file`, for those objects only; all files are fingerprinted either
way, to tell what a detached signature is about):

1. The file is located (`location`) and read. Absent: `MISSING`.
2. `SHA3-384` is computed. If it differs from `sha3_384`: `CHANGED`, with both values. (This
   comparison is a convenience for a precise message; the next step would fail too.)
3. The evidence file of the leaf (of `duplicate_of` when present) is read. Absent: `NOT
   ANCHORED`. It must carry a `batch_proof`. It is verified as `specs/evidence.md` prescribes,
   with the fingerprint just computed as the document, and with the genesis file, Bitcoin
   headers and trusted time-stamping certificates given on the command line. Failure: `NOT
   VERIFIED`, with the name of the check that failed.
4. For every previous generation whose manifest lists an object with the same `path` and
   `location`, that generation's evidence file for it (under `previous/gen-<g>/`) is verified
   the same way, with the same fingerprint, against the genesis the build knows for its network.
   Success adds an earlier anchoring; failure adds a note and is not an error, because the
   bytes of that evidence file are covered by the current generation.
5. Detection is run again on the bytes (objects of location `package` are not inspected).
6. The statement is built (below).

The command exits non-zero if any object failed, after printing all of them, and names the
objects that failed.

### The statement

For a verified object the verifier prints one sentence:

> the bytes of this file, including its *family* signature by *subject* dated *time* by the
> signer's own clock, existed no later than *block time* (block *H* of *chain*), proven with
> *envelope algorithm* + *co-signature algorithm*, independent of *families*.

- *block time* is the timestamp of the block that holds the attestation, as the verifier of
  `specs/evidence.md` reports it. When earlier generations verified, the earliest block among
  all generations is used, and the sentence says `generation g of n renewals`.
- The algorithms are those of the attestation of that generation, read from the evidence report
  (`ML-DSA-65 + SLH-DSA-SHAKE-192s` today).
- `independent of` lists the families of every signature found in the file whose
  `quantum_vulnerable` is `true`. It is left out when there is none.
- A signature without a claimed time is `time-stamped <genTime>` when it carries a signature
  time-stamp, `undated` otherwise. A signature whose check is `failed` is said to have failed.
- For a `detached-signature` the sentence reads `the bytes of this file, the <signature> over
  <covers>`; for a `timestamp`, `the <family> time-stamp by <authority> dated <genTime> over
  <covers>`; for an `ots-proof`, `a <status> OpenTimestamps proof over <covers>`; for a file
  with no protection, `the bytes of this file existed no later than ...`.

External anchors of the evidence file are reported on a line of their own, with the time they
bound and its source, exactly as `specs/evidence.md` ("What the anchors establish") computes
them. They are not folded into the sentence: the block time is the chain's own statement, an
external anchor is someone else's.

`--json` prints `{"format": "viper-renewal-report-v1", "verified", "generation", "batch_root",
"network_anchor_verified", "files": [{"path", "role", "verified", "failure", "anchored",
"earlier_renewals", "notes", "protections", "protected_by", "statement"}]}`, where `anchored`
and each of `earlier_renewals` is `{"generation", "chain_id", "attestation_id", "block",
"block_time", "block_time_unix", "proven_with", "attestation_status",
"external_existed_before", "external_source", "external_timestamps",
"external_opentimestamps"}`.

## Renewing a package (the chain of renewals)

Algorithms age. ML-DSA and SLH-DSA will one day be where RSA is now, and before that day a
package must be renewed under whatever is strong then. `pqcd renew scan <package> --out <new>`
does it. The earlier package must be the only input.

1. The earlier package must be anchored and must verify in full (section "Verify") on the day
   of the scan; otherwise the scan refuses and names the file. This is what makes the chain
   sound: the next generation records that the earlier evidence existed, and it is worth
   recording only if it was good then.
2. The objects of the new package are, in order:
   - every object of the earlier manifest, with the same `path` and `location` (documents are
     read from where the earlier package finds them, and run through detection again; the files
     of older generations under `previous/` keep their role);
   - `previous/gen-<g>/manifest.json` (role `renewal-manifest`), `previous/gen-<g>/batch.json`
     (`renewal-batch`) and `previous/gen-<g>/evidence/<file>` for every leaf of the earlier
     package, sorted by name (`renewal-evidence`), where `<g>` is the earlier generation. All
     have location `package`. Proof files are not carried: every evidence file holds its own.
3. Those files are copied into the new package at those paths, together with the `previous/`
   tree the earlier package already had.
4. `generation` is the earlier one plus one. `previous` is the earlier list plus one entry for
   the earlier package, with the SHA3-384 of its `manifest.json`, its root and its anchor.
5. The batch is built and the manifest written as in a first scan. The new package is then
   anchored and verified like any other.

After that the new package stands alone: the earlier package directory can be lost. What the
chain of generations establishes, for a document that is in all of them:

- generation `n` proves, under the algorithms of its day, that the document **and the evidence
  files of generation `n-1`** existed at time `t_n`;
- the evidence of generation `n-1`, verified with the algorithms of *its* day, proves the
  document existed at `t_(n-1)`; that verification is only meaningful because generation `n`
  shows the evidence existed while those algorithms were still unbroken;
- and so on down to generation 1, whose time is the one the statement gives.

A verifier of the future needs code for the algorithms of every generation it wants to follow
back. The formats that make that possible are frozen: `viper-evidence-v1`,
`viper-batch-proof-v1`, this one. If a build can no longer verify an old generation, it says so
in a note and states the time of the oldest generation it can verify.

When to renew: before the algorithms of the current generation are deprecated, and not later
than the horizon a preservation policy sets (ETSI TS 119 511 and BSI TR-03125 speak of renewal
when the algorithm catalogue changes). The chain does not remind anyone.

## What a renewal does not give

1. **Validity of the classical signature.** The package shows a signature was there at a time.
   To show it was *valid* at that time one needs the certificate chain, the revocation data
   (CRLs, OCSP answers) and the trust lists of that time. Put them in the archive before
   scanning (a PAdES-LT or CAdES-LT file already embeds them): they are then renewed with
   everything else.
2. **A check of the certificate.** `check` is against the certificate inside the file. A
   self-made certificate passes it.
3. **A time earlier than the anchoring.** A document signed in 2019 and renewed in 2026 is
   proven to exist in 2026. If it carries a qualified time-stamp of 2019 that is still
   verifiable in 2026, the renewal preserves that time-stamp, and with it the 2019 date, for as
   long as someone can show the time-stamp was valid when renewed.
4. **Per-document revocation, or a rebuilt proof.** The limits of batches apply
   (`specs/document-batch.md`): one attestation for all, and a lost package cannot be rebuilt
   from the chain. Keep the package with the archive.
5. **Confidentiality of nothing but the content.** The chain sees one root. The package itself
   holds file names, certificate subjects and signing times: treat it like the archive.
6. **More than the chain gives.** Everything in "Trust limits" of `specs/evidence.md` applies:
   the network anchor, the long-range limit and what the external anchors bound.

## Where it comes from

| Piece | Code |
|---|---|
| Commands, package, statement | `crates/pqcd/src/cli/renew/mod.rs` |
| Manifest types | `crates/pqcd/src/cli/renew/manifest.rs` |
| Detection (CMS, PDF, RFC 3161, OpenTimestamps, XML) | `crates/pqcd/src/cli/renew/detect.rs` |
| CMS `SignedData` read and checked | `crates/pqc-tsa/src/cms.rs` |
| Batch, proofs | `crates/pqcd/src/cli/wallet/batch.rs`, `crates/pqc-types/src/batch.rs` |
| Attestation | `crates/pqcd/src/cli/wallet/long_term.rs` |
| Evidence verification | `crates/viper-evidence` |

## Tests

- `crates/pqc-tsa/src/cms.rs`: an RSA envelope made with OpenSSL (DER and BER), a SHA-1 detached
  signature that must come out `not-checked`, ECDSA attached and detached, one byte changed.
- `crates/pqcd/src/cli/renew/tests.rs`: an archive with one of everything (signed PDF, RSA
  envelope, detached signature, time-stamp, OpenTimestamps proof, XAdES, duplicates), manifest
  round trip, paths that point outside, a changed and a missing file, the statement.
- `crates/pqcd/tests/renew_e2e.rs`: the three commands against a node, then one byte changed in
  the signed PDF, an evidence file swapped, the package renewed twice.
