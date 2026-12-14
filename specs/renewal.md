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
  trust/eu-lotl.xml                     the EU list of the lists (only with --eu-trust)
  trust/tsl-<CC>.xml                    the trusted lists a signer was found in
  trust/revocation/<sha256>.ocsp|.crl   one revocation answer per signer certificate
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
| `role` | `document`, `detached-signature`, `timestamp`, `ots-proof`, `renewal-manifest`, `renewal-batch`, `renewal-evidence` (and `trust-list`, `revocation-answer`, `dss-report` for files of the package, below). What the scan took the file for. |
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
     token, whose imprint is compared with the digest of the signed bytes. The hex string is
     reserved larger than the token and padded with zeros: the token checked is the DER element
     at its start.
   - Otherwise kind `pdf-signature`; the hex string is a CMS `SignedData`, detached, over the
     signed bytes. If the CMS carries its own content (`adbe.pkcs7.sha1`), a signature that
     verifies over that content is recorded as `not-checked`, because its link to the PDF bytes
     was not checked.
   - A hex string that is not a CMS structure (`adbe.x509.rsa_sha1`) gives a protection with a
     note and no signature.
   - When `a != 0` or `c+d` is not the file length, a note says the file was extended after
     that signature.
   There is no PDF parser: a `/ByteRange` inside a compressed object stream or an encrypted file
   is not seen, and a `/ByteRange` with its `/Contents` is reported even in a file a PDF reader
   does not take as signed (no cross-reference table, no signature field; R-22 (c)).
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

## EU trusted lists

From v0.16.0, ADR-086. Optional: `pqcd renew scan --eu-trust`. Without the flag nothing in this
section happens and the manifest has no `trust` member.

`check` says a signature matches the certificate beside it. This step asks the next question
about every signature whose `check` is `verified`: **who is that certificate, according to the
trusted lists the EU member states publish under Regulation (EU) 910/2014** (ETSI TS 119 612)?

### What is fetched

1. The **list of the lists** (LOTL) from `https://ec.europa.eu/tools/lotl/eu-lotl.xml`
   (`--lotl-url` for another place).
2. The **trusted list of a member state**, from the address the LOTL gives for it: first the
   lists of the countries named in the issuer and in the subject of the signer certificate
   (`C=`; `GR` is the territory `EL`, `GB` is `UK`); if no path ends there, every other list.
3. For a certificate whose path ends at a listed service that was approved: **an OCSP answer**
   from each responder the certificate names (`authorityInfoAccess`), by `POST`; if none is
   accepted, **the CRL** from each address in `cRLDistributionPoints`. Only `http` and `https`
   addresses, and only for certificates a listed service issued: an arbitrary file cannot make
   the scan call an arbitrary address.

Lists are cached (`--trust-cache`, default `$XDG_CACHE_HOME/viper/eu-trust` or
`~/.cache/viper/eu-trust`) and a cached copy younger than six hours is used without asking
again. `--trust-mirror <url prefix>=<replacement>` asks a mirror; what comes back is checked the
same way. Limits: 64 MiB a list, 1 MiB an OCSP answer, 16 MiB a CRL (a larger CRL is not
fetched: the certificate is then `revocation-unchecked`), 30 seconds a request.

With `--offline` there is no network: the lists come from the cache of an earlier run and no
responder is asked.

### What is checked

**The signature of every list** (XAdES enveloped signature, ETSI TS 119 612 section 5.7), with
this crate's own canonicaliser (`crates/viper-trustlist`):

- one `ds:Signature`, a child of the document element; `CanonicalizationMethod` exclusive C14N
  without comments (`http://www.w3.org/2001/10/xml-exc-c14n#`); RSA PKCS#1 v1.5 or RSASSA-PSS
  (MGF1 over the same hash, salt as long as the hash; keys of 2048 bits or more) or ECDSA
  P-256/P-384, with SHA-256, SHA-384 or SHA-512;
- every `ds:Reference` recomputed: `URI=""` (the whole document less the signature) or
  `URI="#id"`; transforms enveloped-signature and exclusive C14N only; at least one reference
  covers the whole document;
- the signer certificate, carried in `ds:KeyInfo`, is **byte for byte** one of the expected
  ones: for the LOTL, the certificates built into the program or given with `--lotl-cert`; for
  a member state list, the certificates the LOTL names for that territory. The list must also
  state the territory it was asked as.

A list signed any other way (another canonicalisation, SHA-1, a DTD in the document) is not
used and is named in `lists_not_loaded` with the reason. It is never used unverified.

**The signer of the LOTL.** The program carries the certificates the LOTL announced for its own
signature when it was fetched over HTTPS on 2026-12-09 (sequence number 399; the certificate
that signed it is one of them): `crates/viper-trustlist/pins/eu-lotl-signers.pem`. That is
trust on first use. The authoritative anchor is the notice in the Official Journal of the
European Union (C 276 of 16.8.2019) and the lists that followed it; an operator who wants that
anchor gives the certificates with `--lotl-cert`, and then only those are accepted. When a new
LOTL is signed with a certificate that is not expected, it is accepted only if the last LOTL in
the cache (itself verified against the expected certificates) announced that certificate; the
record says so (`lotl_signer`).

**The path** from the signer certificate to a service of a list, at the *reference time*:

- the issuer of each certificate is looked for among the certificates of the listed services
  (same subject name, and the signature verifies with the listed key), then among the
  certificates carried by the same CMS structure (same subject name, a CA, the signature
  verifies). The first listed service reached ends the path. At most 8 certificates;
- every certificate of the path was within its validity at the reference time;
- the status of the service at the reference time, read from `ServiceStatus`,
  `StatusStartingTime` and the `ServiceHistory` of the list. Approved: `granted`, and before
  eIDAS `undersupervision`, `supervisionincessation`, `accredited`.

**The reference time** is, in this order: the `genTime` of a time-stamp whose imprint is the
digest of the signature value (`signature-timestamp`); the signing time the signer wrote
(`claimed-signing-time`); the time of the scan (`validation-time`). The first is the word of a
time-stamping authority whose own certificate is **not** looked up in the lists; the second is
the word of the signer. The manifest says which was used.

**Revocation.** An OCSP answer counts when it is a basic response, signed by the issuer of the
certificate or by a certificate the issuer issued for OCSP signing (`id-kp-OCSPSigning`) that is
carried in the answer and was valid when it was produced, and it speaks of this certificate
(`CertID` with SHA-1 or SHA-256). A CRL counts when the issuer signed it. At the scan the answer
must not be dated in the future nor past its `nextUpdate` (five minutes of tolerance).

### The class

Each signature of a protection (not the signatures of time-stamping authorities) gets a `trust`
member:

| `class` | Meaning |
|---|---|
| `eu-trusted-qualified` | The path ends at a service of type `CA/QC` that was approved at the reference time, the certificate states it is qualified (`QcCompliance`), every certificate was within validity, and a verified answer says the certificate is not revoked. |
| `eu-trusted` | The same, without one of: a `CA/QC` service (the service is of another type, or `recognisedatnationallevel`), or the qualified statement in the certificate. |
| `revocation-unchecked` | Would be one of the two above, but there is no verified answer about revocation: offline, no address in the certificate, the responder did not answer or its answer was not accepted, or it does not know the certificate. `detail` says which and which of the two it would be. |
| `revoked` | A verified answer says the certificate was revoked, at any time. `detail` gives the revocation time and the reference time: whether the signature came before is for the reader to judge, because the reference time is rarely proven. |
| `service-not-approved` | The path ends at a listed service that at the reference time was withdrawn, ceased, or not listed yet. |
| `certificate-not-valid-at-time` | The path is right and the service was approved, but a certificate of the path was outside its validity at the reference time. |
| `chain-not-trusted` | No path to a service of any list that could be read. A self-made certificate ends here. |
| `signature-invalid` | `check` is `failed`: the certificate was not looked up. |
| `not-checked` | `check` is `not-checked`, the signer certificate is not in the file, or a certificate of the path is signed with an algorithm that is not implemented. |

A program MUST NOT give `eu-trusted-qualified` or `eu-trusted` without a verified revocation
answer, and MUST NOT take a class from a list whose signature it did not verify.

```json
"trust": {
  "class": "eu-trusted-qualified",
  "detail": "qualified certificate issued under the service \"...\" (IT, granted)",
  "reference_time": "2025-03-14T09:12:44Z",
  "reference_time_source": "claimed-signing-time",
  "qualified_certificate_claimed": true,
  "service": {
    "territory": "IT", "list_sequence_number": 226,
    "provider": "...", "name": "...",
    "service_type": "http://uri.etsi.org/TrstSvc/Svctype/CA/QC",
    "status_at_time": "granted", "status_since": "2016-06-30T22:00:00Z",
    "certificate_sha256": "<hex>"
  },
  "path": ["<sha256 of the signer certificate>", "<sha256 of each issuer found in the file>"],
  "revocation": {
    "source": "ocsp", "status": "good",
    "produced_at": "2026-12-09T10:00:03Z", "this_update": "2026-12-09T10:00:03Z",
    "next_update": "2026-12-10T10:00:03Z",
    "signed_by": "<subject of the certificate that signed the answer>",
    "path": "trust/revocation/<sha256>.ocsp"
  }
}
```

### The record

The manifest gets a `trust` member that says what the scan relied on:

```json
"trust": {
  "checked_at": "2026-12-09T10:00:05Z",
  "mode": "online",
  "lotl_url": "https://ec.europa.eu/tools/lotl/eu-lotl.xml",
  "lotl_signer": "expected: built into this version (as of 2026-12-09)",
  "lotl": {
    "territory": "EU", "sequence_number": 399, "issued": "2026-12-01T15:50:51Z",
    "next_update": "2027-05-26T12:10:51Z", "sha256": "<hex>", "signer_sha256": "<hex>",
    "signature_algorithm": "RSA PKCS#1 v1.5 with SHA-512", "path": "trust/eu-lotl.xml"
  },
  "lists": [ { "territory": "IT", "sequence_number": 226, "...": "...", "path": "trust/tsl-IT.xml" } ],
  "lists_not_loaded": [ { "territory": "XX", "reason": "..." } ],
  "revocation_files": [ { "certificate_sha256": "<hex>", "path": "trust/revocation/<hex>.ocsp" } ],
  "revocation_not_checked": [ { "certificate_sha256": "<hex>", "reason": "..." } ]
}
```

`lists` names every member state list that was read and verified, with its sequence number,
issue date and SHA-256. Only the lists a path ended in have a `path`: they, the LOTL and the
revocation answers are copied into `<package>/trust/` and are **objects of the package**
(`location` `package`, role `trust-list` or `revocation-answer`), so they are leaves of the batch
and are anchored with the documents. An OCSP answer anchored this way is evidence that the
certificate was good at a time the chain bounds, for as long as the package is renewed.

### At verification

`pqcd renew verify` uses no network. When the manifest has a `trust` member it reads the lists
and answers **from the package**, verifies the signature of each list again (the LOTL against
the built-in certificates or `--lotl-cert`, the others against the LOTL in the package), builds
every path again and judges the stored answers again. The classes it prints are computed in that
run; from the record it takes only where the files are and `checked_at`. If the lists in the
package do not verify, it says `NOT REPRODUCED` with the reason and every signature is
`not-checked`. The files under `trust/` are checked against the batch and their evidence like
any other object.

A renewal of the package (`scan <package>`) does not ask again: the record is in the earlier
manifest and the files are objects it carries forward. `--eu-trust` is refused there.

### What this is not

- **Not a validation under eIDAS**, and not the algorithm of ETSI EN 319 102-1. It is a lookup:
  is this certificate under a listed service, what was the status of the service, is the
  certificate revoked.
- **The qualifiers of the list are not read.** `Sie` extensions (`QCWithSSCD`, `QCForESig`,
  `QCForESeal`, `NotQualified`, ...) can make a certificate under a `CA/QC` service more or less
  than the class says. Whether the key was in a qualified signature creation device, and whether
  the certificate is for a signature or a seal, is **not** decided.
- **No name constraints, policy constraints, key usage or path length.**
- **The reference time is usually not proven.** A signer can write any signing time. The
  time-stamp of a CAdES-T signature is used when it covers the signature value, and its
  authority is not looked up in the lists (services of type `TSA/QTST` are not consulted).
- **Revocation is asked at the scan, not at the reference time.** A certificate revoked after
  it signed is `revoked` all the same; one that expired long ago is often `revocation-unchecked`
  because responders forget expired certificates.
- **Only CMS signatures.** XML signatures inside documents are `not-checked` as before (the
  canonicaliser is used for the lists only), and so are document signatures made with SHA-1,
  RSASSA-PSS or EdDSA. On the path from the signer certificate to the list, and on OCSP
  answers and CRLs, RSASSA-PSS (with SHA-256, SHA-384 or SHA-512) is verified; SHA-1 and EdDSA
  are not, and a path that needs one of them is `chain-not-trusted` with that reason.
- **Only the EU lists.** Lists of third countries that the LOTL does not point to are not read.
- **The LOTL anchor is trust on first use** unless `--lotl-cert` is given (above). A package
  whose LOTL was signed with a certificate a later version of the program no longer carries
  needs `--lotl-cert` at verification; the record names its SHA-256.
- **Network metadata.** The scan tells the Commission, a member state and a CA which lists and
  which certificate serial numbers it asks about, from its address.

## DSS validation reports

From ADR-091. Optional: `pqcd renew scan --dss <url> [--dss-insecure-http]
[--dss-timeout <seconds>]`. Without the flag nothing in this section happens, nothing leaves the
machine, and the manifest has no `dss` member. There is no default address.

The validation of a signature under eIDAS (ETSI EN 319 102-1, the AdES formats, the
qualification of the signature) is not done here. With `--dss` the scan asks a **DSS** (the
Digital Signature Service of the European Commission, `esig/dss`) chosen by the user, keeps its
answer in the package and anchors it with the documents. The answer is the DSS's: what that
instance concluded on that day, under its validation policy and its trusted lists.

**The files are sent, in full, to that instance.** Name one you trust with them: your own
container, or your provider's. The Commission's public demonstration instance is a
demonstration without guarantees, not a place for real documents. A report is as trustworthy as
the instance that wrote it, and it is the report of a qualified validation service only if that
instance is one, offered by a qualified trust service provider.

### What is sent

1. **The address.** `--dss` takes the base address of the DSS web application (the service is
   at `<base>/services/rest/validation/validateSignature`) or the full address of the service
   (it ends in `/validateSignature`). `https` is accepted. `http` is accepted to a literal
   loopback address (`127.0.0.1`, any `127.x.y.z`, `[::1]`) and to any other address only with
   `--dss-insecure-http`; a host name is never taken for loopback. An address with a user, a
   password, a query or a fragment is refused. The address is checked, and `<package>` must be
   absent or empty, before any file is read.
2. **The files.** After detection (step 4 of "Scan"), every file of location `root` in which at
   least one signature was described (a signature of a document, of a detached signature, or
   of the authority of a time-stamp token) is a candidate, except:
   - a PDF (`%PDF-` in its first 1 024 bytes) with `/Encrypt` followed by a delimiter anywhere
     in it: `not-sent`, whatever was found in it;
   - a file over 256 MiB (not inspected), or one whose size with the files it covers is over
     256 MiB: `not-sent`;
   - an RFC 3161 time-stamp response in which the authority granted nothing (status other than
     `granted` or `grantedWithMods`, detection step 2): there is no token to send, `not-sent`
     with the status and its text.
   Files with the same `sha256` are sent once and share the entry.
3. **The request**, one per candidate, `POST` with `Content-Type: application/json`:

   ```json
   {
     "signedDocument": { "bytes": "<base64>", "digestAlgorithm": null, "name": "<file name>" },
     "originalDocuments": [ { "bytes": "<base64>", "digestAlgorithm": null, "name": "<file name>" } ],
     "policy": null,
     "tokenExtractionStrategy": "NONE",
     "signatureId": null
   }
   ```

   `name` is the last component of the path (the DSS resolves the references of a detached XML
   signature by name). `originalDocuments` holds the files a detached signature or a token is
   about (the `protects` of the object), and is empty otherwise. `policy` null: the DSS applies
   its default policy, and its name is recorded.

   `signedDocument.bytes` is the file as it is, with one exception: for an RFC 3161 time-stamp
   **response** (a `TimeStampResp`, as detection reads it in step 2 of "Detection": DER, PEM, or
   base64 alone under one of the extensions listed there) it is the `TimeStampToken` taken out
   of the response, DER, and the entry records `"sent": "time-stamp-token"`. A DSS validates a
   token and refuses the response around it (DSS 6.3 and 6.5.1 answer HTTP 500 "A CMS file is
   expected : Not a valid CAdES file"). The token is the response's own bytes, not re-encoded;
   the stored report stays the answer byte for byte; `name` stays the file name. A bare token
   (`.tst`), armoured or not, is sent as it is.
4. **Limits.** 10 seconds to connect; `--dss-timeout` seconds (default 120) for the whole
   exchange of one file; 64 MiB of answer. Redirections are not followed.

### What is kept

An answer is kept when the status is 2xx and its body is a JSON object with a simple report
(`SimpleReport`, as the DSS web application writes it, or `simpleReport`) whose signatures and
time-stamps each carry an `Indication`. The body is written **as received, byte for byte**, to
`<package>/dss/<sha256 of the file>.json`, which is an object of the package (`location`
`package`, role `dss-report`): a leaf of the batch, anchored with the documents.

From the simple report the scan reads, without judging them: `ValidationPolicy.PolicyName`,
`ValidationTime` and, for each member of the list of tokens (`signatureOrTimestampOrEvidenceRecord`
in DSS 6, `signatureOrTimestamp` in DSS 5; each element names its kind), for a `Signature`:
`Id`, `Indication`, `SubIndication`, `SignatureLevel.value`, `SignatureFormat`, `SignedBy`,
`SigningTime`, and each `Timestamps.Timestamp` on it; for a `Timestamp`: `Id`, `Indication`,
`SubIndication`, `TimestampLevel.value`, `ProducedBy`, `ProductionTime`. Times are copied as the
DSS writes them (a number is taken for milliseconds since 1970). Other members (evidence
records, attestations, the detailed report, the diagnostic data, the ETSI validation report in
`validationReportDataHandler`) stay in the stored file and are not read.

Anything else is `no-report` for that file, with the reason: the DSS could not be reached; no
answer within the time; `HTTP <status>` with the first 300 characters of the message; a
redirection; an answer over the limit; an answer that is not JSON, not an object, has no simple
report, or has a token without an indication. The scan goes on.

### The record

```json
"dss": {
  "url": "http://127.0.0.1:8080",
  "endpoint": "http://127.0.0.1:8080/services/rest/validation/validateSignature",
  "transport": "http-loopback",
  "server": "ESIG-DSS",
  "asked_at": "2026-12-12T10:24:20Z",
  "reports": 2, "no_report": 1, "not_sent": 1
}
```

`transport` is `https`, `http-loopback` or `http-allowed` (`--dss-insecure-http`). `server` is
the `Server` header of the first answer, when there is one: the REST interface of the DSS states
no version of its own. `asked_at` is the clock of the machine that scanned.

Each object asked about gets a `dss` member:

```json
"dss": {
  "status": "report",
  "asked_at": "2026-12-12T10:24:34Z",
  "sent_as": "delibera.txt.p7m",
  "report": "dss/<sha256>.json",
  "report_sha3_384": "<hex>",
  "report_size": 46887,
  "policy": "QES AdESQC TL based",
  "validation_time": "2026-12-12T10:24:35Z",
  "signatures": [ {
    "id": "S-B782...", "indication": "INDETERMINATE", "sub_indication": "NO_CERTIFICATE_CHAIN_FOUND",
    "level": "N/A", "format": "CMS-NOT-ETSI", "signed_by": "Firmatario di Prova (RSA)",
    "time": "2026-12-08T13:37:13Z"
  } ],
  "timestamps": [ { "id": "T-...", "parent": "S-...", "indication": "PASSED", "...": "..." } ]
}
```

and a time-stamp response, of which the token was sent with the file it stamps:

```json
"dss": {
  "status": "report",
  "asked_at": "2026-12-12T11:40:02Z",
  "sent_as": "doc.txt.tsr",
  "sent": "time-stamp-token",
  "originals": [ "doc.txt" ],
  "report": "dss/<sha256>.json",
  "...": "...",
  "timestamps": [ {
    "id": "T-EAD3...", "indication": "INDETERMINATE", "sub_indication": "NO_CERTIFICATE_CHAIN_FOUND",
    "level": "N/A", "signed_by": "Throwaway tsa", "time": "2026-12-12T11:02:12Z"
  } ]
}
```

| Field | Meaning |
|---|---|
| `status` | `report` (an answer is in the package), `no-report` (asked, no usable answer), `not-sent`. None of them says anything about the validity of a signature. |
| `reason` | Why, when the status is not `report`. |
| `asked_at` | When the file was sent (absent for `not-sent`). |
| `sent_as`, `originals` | The name the file was sent under; the paths of the files sent with it. |
| `sent` | What was sent when it was not the file as it is: `time-stamp-token`, the `TimeStampToken` taken out of an RFC 3161 response. Absent: the file as it is (manifests written before it read as such). |
| `report`, `report_sha3_384`, `report_size` | The stored answer: its path in the package, and the same SHA3-384 and size as its object. |
| `policy`, `validation_time` | From the simple report: the policy applied and the clock of the DSS. |
| `signatures`, `timestamps` | From the simple report, in its order; `parent` is the signature a time-stamp is on. |

A file without a signature has no `dss` member; neither have the files of the package itself.

`pqcd renew scan` prints, per file, what the DSS said or why there is no report (with
`[sent: the time-stamp token taken out of the response]` after the path when `sent` says so;
`verify` says the same), and a note that these are the DSS's conclusions. Its exit status is **0** when every candidate has a
report, **3** when the package was written but at least one candidate is `no-report` or
`not-sent`, and **1** with no package on any other error. An indication `TOTAL_FAILED` or
`INDETERMINATE` does not change it.

### At verification

The files under `dss/` are checked against the batch and their evidence like any other object:
a report changed by one byte is `CHANGED`. For every verified object with a `dss` member of
status `report`, `verify` reads the report again from the package, requires that its SHA3-384
be the `sha3_384` of the object at that path (and `report_sha3_384`), reads the simple report
again and shows what it says, with the address and the time of the call, as what that DSS
answered on that day; if the manifest does not repeat the report, it says so and shows the
report. If the report cannot be read or is not the anchored one, it says `NOT REPRODUCED` with
the reason and shows no indication. `--json` gives the same per file under `dss` and the record
under `dss` at the top. `verify` does not validate the signatures again and uses no network.

A renewal of the package does not ask again: the reports and the record are in the earlier
package. `--dss` is refused there.

### What this is not

- **Not this program's validation.** The indications are the DSS's. This program checks that it
  stored what it received and that it is still the anchored file; it does not check the DSS's
  reasoning, its policy or its trusted lists.
- **Not a qualified validation service** unless the instance is one, offered by a QTSP. The
  Commission's demonstration instance is not.
- **As of the day of the call.** The DSS validates against its trusted lists and revocation
  data of that day. Anchoring the report proves it existed then; it does not freeze the
  validation material, which stays the DSS's (it is in the diagnostic data of the stored file
  only as far as the DSS put it there).
- **Not every file.** Encrypted PDFs, files over 256 MiB and files in which detection found no
  signature (a signature in a PDF object stream, R-22 (c)) are not sent.
- **Not every format a DSS takes.** A DSS answers for what it can read. DSS 6.3 and 6.5.1 refuse
  an RFC 3161 time-stamp *response* with HTTP 500 "A CMS file is expected", which is why the
  token is sent in its place; they validate the token and report it as a `Timestamp` token of
  the simple report, with sub-indication `SIGNED_DATA_NOT_FOUND` when the stamped file is not
  sent with it (it is, when detection found it among the files scanned). A DSS may also find no
  signature where detection found one, or the reverse (R-22 (c)). Both are shown.
- **Disclosure.** The DSS learns the content and the names of the files sent, and the address
  of the machine that scanned.

## Scan

`pqcd renew scan <dir|file>... --out <package> [--copy]`. No network, unless `--eu-trust` is
given (above): then the signer certificates are looked up between steps 4 and 5, the files
relied on are added as objects after the documents, and each signature gets its `trust` member.
With `--dss` (above) the signed files are sent after that, and the reports kept are added as
objects after those.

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
[--bitcoin-header <hex|file>]... [--tsa-cert <file>]... [--lotl-cert <file>]... [--json]`. No
node, no network.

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
6. When the manifest has a `trust` member, every signature is judged again from the lists and
   answers in the package ("EU trusted lists", "At verification"). A class that is not
   `eu-trusted-qualified` is not a failure of the object: the renewal is about the bytes.
7. When the object has a `dss` member, the DSS report is read again ("DSS validation reports",
   "At verification"). An indication that is not `TOTAL_PASSED`, or a report not reproduced,
   is not a failure of the object; a report file that changed is a failure of that file.
8. The statement is built (below).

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
"network_anchor_verified", "eu_trust", "dss", "files": [{"path", "role", "verified", "failure", "anchored",
"earlier_renewals", "notes", "protections", "protected_by", "statement", "dss"}]}`, where `anchored`
and each of `earlier_renewals` is `{"generation", "chain_id", "attestation_id", "block",
"block_time", "block_time_unix", "proven_with", "attestation_status",
"external_existed_before", "external_source", "external_timestamps",
"external_opentimestamps"}`. `eu_trust` is `null`, or `{"reproduced", "failure", "record"}`:
whether the lists in the package verified again in this run, why not, and the `trust` member of
the manifest; the classes computed in this run are in `protections[].signatures[].trust`.
The top-level `dss` is the `dss` member of the manifest (`null` without `--dss`); the `dss` of a
file is `{"dss_url", "asked_at", "status", "reason", "report", "reproduced", "failure", "policy",
"validation_time", "signatures", "timestamps"}`, read again from the stored report in this run.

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
when the algorithm catalogue changes). The chain does not remind anyone; `renew watch` (below)
asks the network at every round.

## A folder that renews itself (`renew watch`)

```
pqcd renew watch <folder> --archive <dir> --node <url> --wallet <keystore>
                 [--once] [--every <span>] [--settle <span>] [--renew-every <span>]
                 [--genesis <genesis.json>] [--no-copy] [--wait-secs <n>] [--fee <venom>]
```

The three commands above, run without a hand. The passphrase of the wallet is read from
`VIPER_PASSPHRASE`. At every round (every `--every`, default 5 minutes; `--once` runs one and
exits, non-zero when something failed):

1. **Unfinished work.** A package that an earlier round scanned and could not anchor (the node
   was away) is anchored now: `anchor` goes on from where it stopped.
2. **Arrivals.** The files of `<folder>` that are new, or whose bytes changed, and that nobody
   wrote to for `--settle` (default 30 seconds), are sealed together: one package `bNNNN-g1` in
   the archive, one attestation, and a copy of the files inside the package. A file is known by its path and SHA-256; one that was only
   touched is not sealed again; a changed one is sealed as it is now, and the package of its
   earlier content stays. Hidden files, symbolic links and the names programs use while they
   write (`.tmp`, `.part`, `.crdownload`, `~$…`) are left alone.
3. **Renewals.** The newest package of a batch is renewed (`bNNNN-g2`, then `-g3`, as in the
   section above) when:
   - the algorithm registry of the node (`GET /v1/algorithms`, ADR-043) lists an algorithm its
     attestation was signed with in a state other than `active` (`discouraged`, `deprecated`,
     `banned`); or
   - `--renew-every` has passed since it was anchored.
   A package renewed for the first reason whose new attestation is again signed with an
   algorithm that is not `active` is **not** renewed at every round: the wallet needs another
   key, and the round says so and fails.
4. **Check.** Every package the round anchored is verified offline, as `renew verify` does
   (against `--genesis` when given), before it is counted.

The archive holds the packages, `watch.json` (format `viper-watch-v1`: the batches, their files
and their generations; written beside and renamed, so that a round that dies leaves the earlier
state) and `report.json` (`viper-watch-report-v1`): for every batch its files, the package to
hand out, when it was anchored, the algorithms it rests on with the state the network gives
them, the date of the next renewal by calendar when there is one, and what failed. One archive
serves one folder; the archive may be inside the folder and is then not watched.

What it does not do:

- It gives **no date** until which a document is provable. The registry holds a state, not a
  calendar: the report says what each proof rests on and what the network says of it today.
- It does not put the history of a document in **one** evidence record (RFC 4998 section 5):
  every renewal is a package that holds the one before, and `verify` walks them. An Evidence
  Record that was itself renewed is still refused at verification (`KNOWN-ISSUES.md` R-23 b).
- The archive holds a copy of every document it sealed, so that a document corrected or moved
  afterwards does not stop the renewal of what was sealed: the archive grows as the folder
  does. With `--no-copy` the documents stay only where they are, and one that is moved or
  changed stops the renewal of its batch (the round names it) until it is put back.
- It trusts the node it is given for the registry. A node that lies about a state can delay a
  renewal or cause one; it cannot forge a package, which is checked offline.
- Two `watch` on one archive at the same time are not guarded against.

## What a renewal does not give

1. **Validity of the classical signature.** The package shows a signature was there at a time.
   To show it was *valid* at that time one needs the certificate chain, the revocation data
   (CRLs, OCSP answers) and the trust lists of that time. Put them in the archive before
   scanning (a PAdES-LT or CAdES-LT file already embeds them): they are then renewed with
   everything else. `--eu-trust` adds the trusted lists and one revocation answer per signer
   as they are on the day of the scan, and says where the certificate stands in them; it is a
   lookup, not a validation ("EU trusted lists", "What this is not"). `--dss` adds the report of
   a DSS the user chose; the validation is that instance's, as of the day of the call ("DSS
   validation reports").
2. **A check of the certificate, without `--eu-trust`.** `check` is against the certificate
   inside the file. A self-made certificate passes it (and is `chain-not-trusted` with
   `--eu-trust`).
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
| EU trusted lists: fetching, cache, record, classes | `crates/pqcd/src/cli/renew/trust.rs` |
| DSS validation reports: request, limits, reading, re-reading | `crates/pqcd/src/cli/renew/dss.rs` |
| Canonicalisation, XML signature of a list, list reader, path, OCSP and CRL | `crates/viper-trustlist` |
| Batch, proofs | `crates/pqcd/src/cli/wallet/batch.rs`, `crates/pqc-types/src/batch.rs` |
| Attestation | `crates/pqcd/src/cli/wallet/long_term.rs` |
| Evidence verification | `crates/viper-evidence` |

## Tests

- `crates/pqc-tsa/src/cms.rs`: an RSA envelope made with OpenSSL (DER and BER), a SHA-1 detached
  signature that must come out `not-checked`, ECDSA attached and detached, one byte changed.
- `crates/pqcd/src/cli/renew/tests.rs`: an archive with one of everything (signed PDF, RSA
  envelope, detached signature, time-stamp, OpenTimestamps proof, XAdES, duplicates), manifest
  round trip, paths that point outside, a changed and a missing file, the statement.
- `crates/viper-trustlist`: the canonicaliser against the examples of the recommendation and
  against `xmllint --exc-c14n` (the fixtures are signed over its output, not over this crate's);
  a toy LOTL and a toy list with RSA and ECDSA signatures, changed, re-signed by a stranger,
  signed for another territory; paths through an intermediate certificate, by name only, to a
  withdrawn service, at times before and after a status change; OCSP answers from the issuer,
  from an authorised responder, forged, truncated; a CRL and a forged one. One ignored test
  verifies a local copy of the real LOTL and of a real member state list.
- `crates/pqcd/src/cli/renew/trust_tests.rs`: a scan against a local server (every class, the
  files in the package, the same classes again from the package alone, a changed list, a
  swapped answer), offline from the cache, an expired OCSP answer, a new LOTL signer announced
  and not announced.
- `crates/pqcd/src/cli/renew/dss_tests.rs`: a scan against a local server answering as DSS 6.3
  (one and several signatures, time-stamps, `INDETERMINATE`, `TOTAL_FAILED`, a detached
  signature, HTTP 500, an answer that is not JSON, an answer over the limit, an encrypted PDF),
  a timeout, an unreachable address, plain HTTP refused, a changed report found by `verify`, and
  two real answers of DSS 6.3 (`crates/pqcd/tests/fixtures/dss/`).
- `crates/pqcd/tests/renew_e2e.rs`: the three commands against a node, then one byte changed in
  the signed PDF, an evidence file swapped, the package renewed twice.
