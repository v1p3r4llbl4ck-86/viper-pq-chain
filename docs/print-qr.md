# A QR on a printed document

From v0.15.0. Format and rules: [specs/print-qr.md](../specs/print-qr.md). Decision: ADR-084.

## What it is for

A chain proves bytes, not paper. If you scan a printed sheet you get a new file with a new
hash, and the attestation of the original says nothing about it.

But most paper that matters is **printed from a file**: a contract, a certificate, a medical
report. For that paper there is an honest bridge. The printed sheet carries a QR that points at
the attestation of its digital original. Whoever holds the sheet scans it with a phone and
sees when the original was attested, by whom, in which block, with which external anchors, and
can check a digital copy against it.

The QR is a pointer, not a proof. A post-quantum signature does not fit in a QR symbol (one
ML-DSA-65 signature is 3 309 bytes, a QR holds at most 2 953). The proof stays the evidence
file, which the page hands out and `pqcd` verifies offline.

## What it does not prove

Read this before you put a QR on anything.

- **Not that the sheet is not a photocopy.** A copy of the sheet carries the same QR.
- **Not that the text on the sheet is the text of the original.** A QR can be printed on
  another text. Only a digital copy can be compared, byte for byte, with what was attested.
- **Nothing about paper that was never digital.** A handwritten page, or a scan, has no
  attested original to point at.
- **Not who the attester is.** Anyone can attest a document. The page shows the attester's
  address; whether it is the hospital, the notary or the university is for the reader to check
  against an address the issuer publishes.

What it does prove, once the evidence is verified: that a file with this exact digest was
attested on the chain at the time of its block.

## The three steps

You need the document, and the evidence file of its attestation
([wallet quickstart](wallet-quickstart.md): `pqcd wallet attest-lt`, then `pqcd evidence
fetch`; for many documents, `pqcd batch` or `pqcd renew`).

### 1. Stamp the PDF

```bash
pqcd print stamp contract.pdf --evidence contract.pdf.evidence.json --out contract.print.pdf
```

The command hashes `contract.pdf` and **refuses** if it is not the document the evidence
covers. Then it draws the QR and a few lines of text in the bottom right corner of the last
page.

```
stamped PDF written to contract.print.pdf
reference: https://pqchain.agwswebconsulting.it/v/8cd2a563...?d=NiBrlnec...&p=AY-fDIQy...
QR: version 13 (69 x 69 modules), error correction M, 25.0 mm a side with the quiet zone, 0.32 mm a module
stamp: 57 x 25 mm on page 1 of 1, vector only
original kept: the first 8739 bytes of contract.print.pdf are contract.pdf, byte for byte
```

The stamp is added by an *incremental update*: `contract.print.pdf` **starts with**
`contract.pdf`, byte for byte, and the stamp comes after. Three things follow:

- the printable file contains its own attested original;
- if the original carries a PDF signature, the signature still covers what it covered (a PDF
  reader will say the document was changed after signing: the stamp is that change);
- the printable file as a whole is another file. **Keep the original**: it is what was
  attested, and what a reader compares.

Options:

| Option | Meaning |
|---|---|
| `--all-pages` | every page instead of the last |
| `--page <n>` | this page (from 1); may be repeated |
| `--corner <c>` | `bottom-right` (default), `bottom-left`, `top-right`, `top-left`, as the reader sees the page, rotated pages included |
| `--margin-mm <n>` | distance from the edges, default 10 |
| `--size-mm <n>` | side of the QR with its white margin, default 25; made larger when a module would be under 0.30 mm |
| `--ecc <m\|q>` | error correction; `q` survives more damage and makes a denser symbol |
| `--no-text` | the QR alone |
| `--base-url <url>` | the address of the verification page, for a network your build does not know |

The stamp is opaque and covers what is in its corner: pick a free one. An encrypted PDF is
refused; stamp before you protect.

### 2. Or make the QR as an image

For a document that is not a PDF (or to place the symbol yourself):

```bash
pqcd print qr --evidence report.docx.evidence.json --file report.docx --out report.qr.svg
pqcd print qr --evidence ./renewal-2026 --document 3 --out doc3.qr.png
```

SVG is vector and prints sharp at any size; PNG is there for tools that cannot place an SVG.
`--evidence` may be a renewal package: `--document` then picks the document by its index in the
batch or by its digest. Print the symbol at the size the command states, with its white margin.

### 3. Check what a QR says

Scan the QR with a phone: the address opens the verification page (below). Or, without
trusting any page:

```bash
pqcd print check 'https://pqchain.agwswebconsulting.it/v/8cd2a563...?d=NiBrlnec...' --file contract.pdf
```

```
reference
  page:        https://pqchain.agwswebconsulting.it (the page of viper-testnet-7)
  attestation: 8cd2a5631032bd74199926bb66d431a77bc8e05ad35ee36281261889c98014e3
  document:    sha3-384 36206b96779cef0eeeea967e2bbfb8c46af4e10207ee5c9f...
  batch path:  2 step(s)
[ok] evidence of the attestation from https://pqchain.agwswebconsulting.it, verified offline against the genesis of the network (40 checks passed)
     network viper-testnet-7 (known to this build)
     block 10517 of 2026-12-08T13:42:12Z, signed by 3 of 4 validators
[ok] the document of the QR is in the batch the attestation anchors (path of 2 step(s) to the attested root)
[ok] contract.pdf has the digest of the QR: it is the attested document
VERDICT: OK - the document sha3-384 36206b96779c...802bc9fc was attested on viper-testnet-7 in block 10517 (2026-12-08T13:42:12Z), and the file given is that document
```

The command fetches the evidence of the attestation, verifies it offline (signatures of the
validators, state proof, the attester's ML-DSA and SLH-DSA signatures, external anchors),
checks that the digest in the QR belongs to the attestation, and compares your file. A copy
with one byte changed ends in `VERDICT: FAIL` and a non-zero exit code.

- `--api <url>`: ask another node than the one in the address.
- `--evidence <file>`: use an evidence file you already have; nothing is fetched.
- `--genesis <genesis.json>`: for a network your build does not know.

## The page behind the QR

Every node serves it at `/v/<attestation id>`; on the public testnet,
`https://pqchain.agwswebconsulting.it/v/...`. It is one self-contained page: no external
script, font or image, no cookie, no tracking, a content security policy that lets nothing but
its own script run. Italian by default, English when the browser asks for it or with the button.

It shows:

- whether the digest in the QR belongs to the attestation (or to a document of its batch);
- the network, the block and its time, the attester, the status (revoked is shown in red), the
  number of validator signatures on the block, and the external anchors: the Bitcoin block of
  each OpenTimestamps proof and the time of each RFC 3161 time-stamp;
- a file picker: choose or drop a digital copy and the page says whether it is the attested
  original. **The file is not uploaded.** Its digest is computed in the browser and compared
  there;
- a link to download the evidence file, and the commands that verify it.

Be clear about what the page is. It **compares hashes in your browser**. It does **not** verify
the post-quantum signatures: the block, the time, the attester, the signatures and the anchors
are shown as the node that serves the page states them. That is enough to notice a wrong
document; it is not a proof against a dishonest server. For that, download the evidence and run
`pqcd print check` or `pqcd evidence verify`: they trust the genesis of the network and
nothing else.

Check the address bar too: the QR must lead to the host of the network
(`pqchain.agwswebconsulting.it` for `viper-testnet-7`). A QR that points elsewhere leads to
somebody else's page.

## For operators

The page is a route of the public API of the node, `GET /v/{attestation_id}`: no configuration,
no extra service. If the API is published through a reverse proxy or an ingress that routes by
path, **route the prefix `/v/` to the node as `/v1/` is** (same service, same port). The page
calls `GET /v1/evidence/{attestation_id}` on its own origin, so both prefixes must reach the
same node, or nodes of the same network. Do not add a `Content-Security-Policy` of your own in
front of it and do not rewrite the body: the policy the node sends names the SHA-256 of the
script and of the style inside the page.

`pqcd print page --out page.html` writes the page and prints its policy;
`tools/print-qr/dev-server.mjs` serves it in front of the API of any node, for whoever works on
it. `node tools/print-qr/test-verify-js.mjs` runs the tests of its script.

## Limits

[KNOWN-ISSUES.md](../KNOWN-ISSUES.md) R-24, and `specs/print-qr.md`, "Trust".
