# QR on printed documents

Status: implemented in `crates/pqcd/src/print` (the reference, the QR symbol, the stamp on a
PDF, the verification page), `pqcd print` and the route `GET /v/{attestation_id}` of the node.
Not a consensus rule: no node checks anything described here, and nothing here changes a block, a
hash or a signature. Decision record: ADR-084.

## Why

A chain proves bytes, not paper. Scan a printed sheet and you get another file, with another
hash: the attestation of the original says nothing about it. For paper that was **born
digital** (a contract, a certificate, a medical report printed from a PDF) there is an honest
bridge: the printed sheet carries a QR that points at the attestation of the digital original.
Whoever holds the sheet scans the QR, sees when the original was attested (block, time,
validators, external anchors), and can check a digital copy they hold against it.

The QR is a **reference**, not a proof. A post-quantum signature does not fit in a QR symbol:
one ML-DSA-65 signature is 3 309 bytes, the largest QR symbol holds 2 953. The proof stays the
evidence file (`viper-evidence-v1`, [evidence.md](evidence.md)), which the page behind the QR
hands out and `pqcd` verifies offline.

What this establishes, and what it does not:

- it shows that a **text corresponds to a digital original** anchored on the chain at a time;
- it does **not** show that a given sheet is not a photocopy: a copy of the sheet carries the
  same QR;
- it does **not** show that the text printed on the sheet is the text of the original: only a
  digital copy can be compared, byte for byte;
- it says **nothing about paper that was never digital**.

## Notation

- `||` is concatenation; `hex(x)` is lowercase hexadecimal.
- `b64url(x)` is base64 with the URL-safe alphabet of RFC 4648 section 5 (`A-Z a-z 0-9 - _`),
  **without padding**. A reader refuses padding, any other character, and an encoding whose
  unused trailing bits are not zero: one text for one value.
- `SHA3-384` is FIPS 202.

## The reference

The text a QR carries is one URL:

```
<base>/v/<attestation_id>?d=<digest>[&a=<alg>][&p=<path>]
```

| Part | Value |
|---|---|
| `<base>` | Where the verification page of the network lives: `https://` (or `http://`), a host, optionally a port and a path, no trailing slash. One per network (below). |
| `<attestation_id>` | The attestation id, 32 bytes, as 64 hex characters. Written lowercase; read in either case. |
| `d` | `b64url` of the **fingerprint of the document**: the digest of its bytes under the hash function `a`. 48 bytes (64 characters) or 64 bytes (86 characters). |
| `a` | The hash function of `d`: `sha3-384`, `sha-384`, `sha3-512` or `sha-512`. Absent means `sha3-384`; the encoder writes it only when it is another. |
| `p` | Present exactly when the attestation anchors a **batch** ([document-batch.md](document-batch.md)): `b64url` of the inclusion path of the document. |

The fingerprint is the one the chain already uses: the `fingerprint` of a long-lived attestation
(`attestation_create_lt`, ADR-074), or the `document.fingerprint` of a batch proof. No new hash
is introduced.

**The path.** `p` decodes to `k` steps of 49 bytes each, `0 <= k <= 20`, from the leaf of the
document up to the root:

```
step = side || sibling        side: 0x00 the sibling is on the left, 0x01 on the right
                              sibling: 48 bytes
```

A length that is not a multiple of 49, more than 20 steps, or another side byte is refused. A
batch of one document has an empty path: `p=` with nothing after it. With the path a reader
recomputes the root (`document-batch.md`, "Proof") and compares it with the fingerprint the
attestation carries: no proof file is needed, and the node, which does not store batch proofs,
does not have to know the document.

**Reading.** A reader:

1. refuses a text longer than 2 048 characters, or with a character outside printable ASCII
   (`0x21` to `0x7e`);
2. drops a fragment (`#` and what follows) and splits at the first `?`;
3. requires `https://` or `http://`, a non-empty host, and a path that ends in
   `/v/<64 hex characters>`; `<base>` is everything before that last `/v/`;
4. splits the query at `&` and each pair at its first `=`. `d`, `a` and `p` may come in any
   order; each at most once; **other parameters are ignored**; nothing is percent-decoded (no
   value needs it);
5. requires `d`, of the length of the hash function named.

Anything else is an error, never a guess.

**Network.** A host belongs to one network, so that a reference cannot be read against the wrong chain.
This build knows:

| `chain_id` | `<base>` |
|---|---|
| `viper-testnet-7` | `https://pqchain.agwswebconsulting.it` (written in new QRs) |
| `viper-testnet-7` | `https://pqchain.albertogalassi.it` (recognised) |

A mainnet will have its own host; no parameter names the network. A checker that knows the host
requires the evidence to be of that network; in every case the evidence states its `chain_id`
and is verified against the genesis of that network (`evidence.md`, checks 1 to 4), so a page
that served the evidence of another chain is found out. For a network the build does not know,
`--base-url` gives the base when the QR is made, and `--genesis` the genesis when it is checked.

**Example** (a document of a batch of four, `viper-testnet-7`):

```
https://pqchain.agwswebconsulting.it/v/8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3?d=NiBrlnec7w7u6pZ-K7-4xGr04QIH7lyfMCRwcx--Rtx5tKLZis94_F8xW-aAK8n8&p=AY-fDIQybC5-SAvck7rCITUEJFfniorHlupc8N7adtN23Y20Hxa57HH7Ro4i2iIKHgHhysHVSbpnxdQvenFl9DIMJijDj6RgGtxLUA52XFva-EWdzUclheWCOJxdEHo8g7w
```

`d` is the SHA3-384 of the PDF, `36206b96...802bc9fc`; `p` is two steps, both with the sibling
on the right.

## The symbol

- QR Code Model 2 (ISO/IEC 18004), **one segment in byte mode**, the smallest version that holds
  the text, error correction level **M** by default (`--ecc q` for level Q).
- Printed with a quiet zone of 4 modules on every side. The side asked for (default **25 mm**)
  includes the quiet zone. When a module would come out under **0.30 mm** the symbol is printed
  larger instead, at 0.30 mm a module.

| Reference | Characters | Version (level M) | Modules | Printed side | Module |
|---|---|---|---|---|---|
| one document | 170 | 9 | 53 | 25 mm | 0.41 mm |
| batch, path of 1 step (2 documents) | 239 | 11 | 61 | 25 mm | 0.36 mm |
| batch, 2 steps (up to 4) | 304 | 13 | 69 | 25 mm | 0.32 mm |
| batch, 3 steps (up to 8) | 369 | 15 | 77 | 25.5 mm | 0.30 mm |
| batch, 5 steps (up to 32) | 500 | 17 | 85 | 27.9 mm | 0.30 mm |
| batch, 10 steps (up to 1 024) | 827 | 23 | 109 | 35.1 mm | 0.30 mm |
| batch, 20 steps (up to 2^20) | 1 480 | 32 | 145 | 45.9 mm | 0.30 mm |

(Lengths with the host of `viper-testnet-7` and a 48-byte digest.) A document that must carry a
small symbol is attested alone, or in a small batch.

## The stamp on a PDF

`pqcd print stamp` first hashes the PDF with the hash function of the evidence and **refuses**
when the digest is not the one the evidence covers; the evidence itself is verified in full
(`evidence.md`) before anything is written. Then it writes the original followed by an
**incremental update** (ISO 32000-1, 7.5.6).

**Byte-prefix property.** The first `len(original)` bytes of the stamped file are the original,
byte for byte. So:

- the attested fingerprint is the digest of that prefix of the stamped file: the stamped file
  contains its own attested original, and anyone can cut it out (the last `%%EOF` before the
  update ends it; the length is printed by the command);
- a signature inside the original (PAdES, `adbe.pkcs7.detached`) still covers the bytes it
  covered. A PDF reader reports the stamp as a change made after signing, which it is;
- the stamped file as a whole is **another file**, with another digest: it is not what was
  attested.

**An original with no readable cross-reference data.** Some files have none (readers find the
objects by scanning). An update cannot chain to a table that is not there, so its own table
then lists **every** object, the ones of the original at the offsets the scan found, and its
trailer has no `/Prev`. The prefix property holds all the same. Such an original that keeps
objects in object streams is refused.

**What the update holds.** Nothing existing is rewritten except the page objects of the stamped
pages, and of those only two entries:

1. One font object: `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding
   /WinAnsiEncoding >>` (a standard font, not embedded).
2. One **form XObject** (`/Subtype /Form`, `/BBox [0 0 W H]`, its own `/Resources` naming the
   font as `/F1`), shared by all stamped pages. Its content, in points:
   - `1 g`, a rectangle `0 0 W H`, `f`: white under the whole stamp;
   - `0 g`, then `q m 0 0 m 0 0 cm` with `m` the size of a module: from here one unit is one
     module, the origin is the bottom left corner of the quiet zone;
   - for every horizontal run of dark modules one `x y length 1 re`, and **one** `f` after the
     last: the symbol is one path of rectangles, filled once. No image, inline or not;
   - `Q`, then the lines of text in `BT ... ET`: Helvetica 6 pt, leading 7.5 pt, to the right
     of the symbol, the block centred on its height. Only printable ASCII is drawn.
   `H` is the side of the symbol; `W` is that side plus the widest line and 4 pt on each side
   of the text (`W = H` with `--no-text`).
3. One content stream `q`, shared.
4. For each stamped page, one content stream `Q q a b c d e f cm /ViperQR Do Q`, and the page
   object again with:
   - `/Contents [ <the q stream> <the original content streams, the same objects, in order>
     <the stream above> ]`: what the page drew is drawn as before, inside a saved graphics
     state, so that nothing it leaves behind (a matrix, a clipping path, a colour) reaches the
     stamp;
   - `/Resources`: the resources the page had, its own or inherited from the page tree, copied
     into the page with one more `/XObject` entry, `/ViperQR` (`/ViperQR1`, ... if the name is
     taken, as on a page stamped twice).

**Where it goes.** The corner is the corner **as the reader sees the page**. With `(l, b, r,
t)` the visible box in user space (the `/CropBox`, default the `/MediaBox`, clipped to the
`/MediaBox`; both may be inherited and neither needs to start at the origin), `R` the `/Rotate`
of the page (inherited, a multiple of 90, clockwise), `u` its `/UserUnit` (default 1), and
`(x, y)` the bottom left corner of the stamp in points from the bottom left corner of the page
as displayed, the operands of `cm` are, with `s = 1/u`:

| `R` | `a b c d` | `e` | `f` |
|---|---|---|---|
| 0 | `s 0 0 s` | `l + s·x` | `b + s·y` |
| 90 | `0 s -s 0` | `r - s·y` | `b + s·x` |
| 180 | `-s 0 0 -s` | `r - s·x` | `t - s·y` |
| 270 | `0 -s s 0` | `l + s·y` | `t - s·x` |

The displayed page is `(r - l)·u` wide and `(t - b)·u` high, the two swapped for `R` of 90 or
270. `x` and `y` put the stamp at `--margin-mm` (default 10 mm) from the two edges of its
corner (default bottom right). A page the stamp does not fit on is refused.

**The lines** (default; `--no-text` leaves the symbol alone):

```
Verifica / Verify:
pqchain.agwswebconsulting.it
/v/8cd2a563...c98014e3
sha3-384 36206b96779cef0e...
viper-testnet-7
```

the host of the base, `/v/` and the first and last 8 hex characters of the attestation id, the
hash function and the first 16 hex characters of the digest, the `chain_id`. They tell a person
what the symbol is; nobody is expected to type them.

**Refused, with the reason:** a file that is not the attested document; an evidence file that
does not verify; an attestation with a 32-byte `content_hash` and no named hash function
(`attestation_create`: nothing a reader could compare a file with); a batch whose evidence
carries no batch proof; an encrypted PDF; a page that does not exist or is too small; an output
path that is the original.

**Not preserved:** PDF/A conformance of the stamped file (the font is not embedded, and the
update is not part of the archived original: keep the original). The stamp is opaque: it covers
whatever is in its corner, so choose a free corner.

## The image

`pqcd print qr` writes the same symbol for a document that is not a PDF:

- **SVG**: a white square of `n + 8` units a side (`n` the modules of the symbol), one black
  `<path>` of the same horizontal runs (`M x,y h length v 1 h -length z`), `width` and `height`
  in millimetres, the reference as `<title>`;
- **PNG**: one bit a pixel, greyscale, the pixels for 600 dots an inch at the printed side (at
  least 4 a module).

`--evidence` is an evidence file, or a renewal package ([renewal.md](renewal.md)): its
`evidence/*.evidence.json` are searched for the document `--document` names, by index in the
batch or by digest. With `--file` the document is hashed and compared first, as for a stamp.

## The check

`pqcd print check <reference>`:

1. reads the reference (above);
2. gets the evidence of the attestation: `GET <base>/v1/evidence/<attestation_id>`, or the same
   on `--api <url>`, or a file with `--evidence <file>`. Nothing the node says is trusted;
3. when the reference has a path, builds the batch proof from `d`, `a` and `p` and puts it in
   the evidence, in place of any proof the evidence had;
4. **verifies the evidence offline** ([evidence.md](evidence.md), every check) with the digest
   `d` as the document: for a batch the path must lead to the root the attestation anchors under
   the batch `schema_id`; otherwise `d` must be the fingerprint of the attestation and `a` its
   hash function;
5. requires: the network of a known `<base>` to be the network of the evidence; a network the
   build knows, or `--genesis`; an attestation that is `active` and not expired at the state
   block; a batch attestation to come with a path (in the reference, or in the evidence file
   given);
6. with `--file`, hashes the file with `a` and requires the digest to be `d`.

It prints one line per step, `[ok]` or `[FAIL]`, then `VERDICT: OK - ...` or
`VERDICT: FAIL - <reason>`, and exits non-zero unless everything held. The external anchors of
the evidence are reported as `pqcd evidence verify` reports them.

## The page

`GET /v/{attestation_id}` on the public API of a node:

| Status | When | Body |
|---|---|---|
| 200 | the attestation is in the state of the node | the page |
| 400 | the id is not 64 hex characters | a page that says so |
| 404 | no such attestation | a page that says so |

Every answer carries:

```
Content-Type: text/html; charset=utf-8
Content-Security-Policy: default-src 'none'; script-src 'sha256-...'; style-src 'sha256-...';
    connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
X-Frame-Options: DENY
Permissions-Policy: camera=(), geolocation=(), microphone=()
Cache-Control: no-store
Vary: Accept-Language
```

and no `Set-Cookie`. The two hashes are the SHA-256 of the one `<script>` and the one `<style>`
of the page: no `unsafe-inline`, no other script can run, no request can leave for another
origin. The page is **one self-contained document**: no external script, font, image or style
sheet; icons are inline SVG. It stores nothing in the browser.

The route reads one record of the state and builds no evidence: it is not under the per-IP
limit of `GET /v1/evidence/{attestation_id}`, which the page then calls once.

**Language.** Italian by default; English when the `Accept-Language` of the request prefers it
(the first of `it*` and `en*` by quality, then by position). A button switches without a
request. Both languages are in the document.

**What the page does**, in the browser, from `location`:

1. reads `d`, `a`, `p` by the rules above (a malformed parameter is shown as such);
2. fetches `/v1/evidence/<attestation_id>` from the same origin;
3. decides whether the document of the reference belongs to the attestation, by hashes only:
   for a batch (`schema_id` = the batch schema id) it folds the path from the leaf
   `SHA3-384("VIPER-BATCH-LEAF-V1" || alg || d)` with
   `SHA3-384("VIPER-BATCH-BRANCH-V1" || left || right)` and compares the root with the
   `long_term.fingerprint` of the attestation record; otherwise it compares `d` and `a` with
   `long_term.fingerprint` and `long_term.fingerprint_alg`;
4. shows, **as the node states them**: the `chain_id`, the attestation id, the digest, the
   height and time of the block of the transaction, the attester, the status (and a warning
   when revoked) with the height and time of the state block, the number of commit signatures
   on the block, and the external anchors: the window, each OpenTimestamps proof with the
   Bitcoin block height of its attestation or "waiting for confirmation", each RFC 3161
   time-stamp with its time;
5. offers the evidence file for download (`/v1/evidence/<attestation_id>`) and prints the
   commands that verify it: `pqcd print check '<this address>' --evidence <id>.evidence.json
   --file <document>` and `pqcd evidence verify <id>.evidence.json`;
6. lets the reader choose or drop a file, computes its digest **in the browser** with the hash
   function of the reference, and compares it with `d`. The file is never uploaded: the page
   makes no request but the one of step 2, and its policy allows none to another origin.

**What the page does not do, and says so on the page:** it does not verify the ML-DSA and
SLH-DSA signatures, the state witnesses, or the external anchors. Everything of step 4 is the
word of the node that serves the page. The Bitcoin height and the time-stamp time are read from
the proofs by their tags, for display. A reader who does not trust the node downloads the
evidence and runs `pqcd`.

**Hashes in the browser.** SHA3-384 and SHA3-512 are computed by the page's own Keccak-f[1600]
(64-bit lanes as two 32-bit words), fed in pieces of 4 MiB so that a large file is never held
whole; SHA-384 and SHA-512 by the Web Crypto API of the browser. Without JavaScript the page
says what it cannot do and where the evidence file is.

## Trust

| What | Who must be trusted |
|---|---|
| `pqcd print check` says OK | the genesis of the network (compiled in, or `--genesis`), ML-DSA, SLH-DSA, the hash functions. Not the node, not the page. The trust limits of [evidence.md](evidence.md) apply. |
| the page shows a green result | the node that serves the page and the connection to it (TLS, DNS, the certificate authorities), on top of the above. A page controlled by someone else can show anything. |
| a file "matches" on the page | the same, plus the browser. The comparison is local, but the script that makes it comes from that server. |
| the attester is who the sheet says | nothing here: anyone can attest a document. Compare the attester address with the one the issuer publishes. |
| the sheet is the original print | nothing here: a photocopy carries the same QR. |
| the QR on the sheet is the right one | nothing here: a QR printed over another, or on another text, still leads to a valid attestation of *some* document. Compare a digital copy. |

## Commands

```bash
pqcd print stamp <original.pdf> --evidence <file.evidence.json> --out <printable.pdf>
                 [--all-pages | --page <n>]... [--corner <corner>] [--margin-mm <n>]
                 [--size-mm <n>] [--ecc <m|q>] [--base-url <url>] [--no-text]
pqcd print qr --evidence <file.evidence.json | package> [--document <digest|index>]
              [--file <document>] --out <file.svg | file.png>
              [--size-mm <n>] [--ecc <m|q>] [--base-url <url>]
pqcd print check <reference> [--file <digital copy>] [--api <url>] [--evidence <file>]
                 [--genesis <genesis.json>]
pqcd print page --out <file.html> [--lang <it|en>] [--view <ok|notfound|badid>]
```

`print page` writes the page a node serves and prints its policy: for whoever works on the page
(`tools/print-qr/dev-server.mjs` serves it in front of the API of a node).

## Tests

- `crates/pqcd/src/print/reference.rs`: round trip of every hash function with paths of 0, 1
  and 20 steps; the documented shape and length; parameters in another order, unknown ones, a
  fragment; twenty-one malformed references, each with its error; the test vector of
  `document-batch.md` through a reference.
- `crates/pqcd/src/print/qr.rs`: version and size of the references of the table above; the
  matrix, the SVG path, the PDF path and the PNG each read back by an independent decoder
  (`rqrr`).
- `crates/pqcd/src/print/pdf/tests.rs`: the original is a byte prefix, with a classic
  cross-reference table and with cross-reference streams; the stamped file parses, the page
  content is untouched, the form is on the pages asked for and its rectangles decode to the
  reference; every rotation, an offset media box, a crop box, a user unit, each corner, checked
  against the definition of `/Rotate`; inherited resources; a second stamp; an original with no
  cross-reference table, read back strictly; an encrypted PDF, a page too small, a page that
  does not exist.
- `crates/pqcd/src/print/page.rs`: the policy names the hashes of exactly the script and the
  style of the page; nothing inline a strict policy would stop; no address of another origin;
  no emoji; both languages; the limits are on the page.
- `crates/pqcd/src/cli/print/tests.rs`: on evidence with real signatures, a PDF that is not the
  attested one is refused and nothing is written; a stamped PDF starts with the original, its
  symbol decodes to the reference, and the check passes with the original and fails with one
  byte changed; a batch document checked from its path alone; another document with the same
  path; a revoked attestation; another network; a package searched by index and by digest.
- `tools/print-qr/test-verify-js.mjs` (Node, no dependency), run by
  `crates/pqcd/tests/print_page.rs` when `node` is installed: the SHA-3 of the page against the
  values of FIPS 202 (empty string, `abc`, the 896-bit message, one million `a` fed in uneven
  pieces) and against Node's own SHA-3 for every length from 0 to 320 bytes and some longer;
  base64url; the reference; the batch path; the anchors as displayed.
- `crates/pqcd/tests/evidence_api.rs`: a node serves `/v/{id}` with the headers above, 400 and
  404 as pages, the language by `Accept-Language`, no cookie; the summary the script makes of
  the evidence the node serves equals what the offline verifier reports.
