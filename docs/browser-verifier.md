# Verifying in a browser: the WebAssembly verifier

From v0.19.0. Decision: ADR-092. Crate: `crates/viper-evidence-wasm` (Apache-2.0).

Whoever receives a sealed document should not have to install a node's program to check it.
The offline verifier of evidence files (`crates/viper-evidence`, the code behind
`pqcd evidence verify`) also builds as a WebAssembly module, and a web page can run it.

Public page for `viper-testnet-7`:
<https://albertogalassi.it/en/projects/viper-pq-chain/verify/> (Italian:
<https://albertogalassi.it/progetti/viper-pq-chain/verifica/>). The page of a printed QR
(`GET /v/<attestation id>` on a node, [print-qr.md](print-qr.md)) links to it.

## What it checks

Exactly what `pqcd evidence verify` checks, because it is the same code: the signatures of the
validators on every block of the file (ML-DSA, and the composite ML-DSA + ECDSA P-384 from
rules version 6), the chain of validator-set changes back to the genesis, the transaction in
its block, the state witnesses, the signatures of the attester, the batch proof or the object proof. The genesis of the networks the build knows is compiled in: a file cannot claim to be
from `viper-testnet-7` with other validators. The result is the report of
`pqcd evidence verify --json`.

With a document, the page fingerprints it in the browser and the verifier compares it with the
attested fingerprint. The document is read in pieces of 1 MiB and never held whole.

When the evidence anchors an object (a large file or a folder, `specs/imprint.md`) and
carries the proof of one of its parts, the document to give is that part: one file of the
folder, or one piece of 1 MiB of a large file. The verifier checks that the part belongs to
the anchored object (checks `object.proof` and `object.anchored`). A whole folder is checked
with `pqcd evidence verify --file <folder>`: a page is given one file at a time.

## What leaves the browser

Nothing, when the person has the evidence file. The module has **no imports**: it is given no
function of the page or of the browser, so it cannot open a connection, read a clock or reach a
file; `WebAssembly.Module.imports()` of the published file is an empty list, and anyone can
check that. The signature crates it links name a source of randomness; the module gives them
one that always fails (`src/no_random.rs`), since verifying draws none.

When the person has only the identifier of the attestation, the page asks the public node for
the evidence file (`GET /v1/evidence/<id>`): the identifier goes to the node, the document does
not. The evidence is then verified in the browser like a file: the node is not trusted for it.

## Building it, and checking the published one

```bash
scripts/build-verifier-wasm.sh [output directory]   # needs the wasm32-unknown-unknown target
```

prints the SHA-256 of the module. The page shows the SHA-256 of the module it loaded. The
build is not yet reproducible bit for bit across toolchains: the published module was built
with the Rust toolchain of the release, and the same source with another compiler gives
another digest. Until it is, the digest tells that the page loaded the file the site
publishes, not that the file comes from this source.

## The interface

Five functions, no generated glue (`crates/viper-evidence-wasm/src/lib.rs`):

| function | |
|---|---|
| `ve_alloc(len) -> ptr` | memory for the caller to write into |
| `ve_free(ptr, len)` | give it back |
| `ve_doc_new() -> doc` | start fingerprinting a document |
| `ve_doc_update(doc, ptr, len)` | one more piece of it |
| `ve_verify(ev_ptr, ev_len, doc) -> ptr` | `doc` = 0: no document. Result: 4 bytes of length (little endian), then that many bytes of JSON |

The JSON is `{"ok":true,"report":…}` or
`{"ok":false,"check":…,"describes":…,"detail":…}` with the first check that failed.

A bundle (`viper-evidence-bundle-v1`, made by `pqcd evidence fetch --follow`)
is given the same way. The JSON is then `{"ok":true,"report":…,"bundle":…}`:
`report` is the report of the first evidence, verified only when every file
of the bundle is; `bundle` has `verified`, `linked` (the reports of the
others), `pointers` (each with `followed`) and `pointers_not_followed`. The
document is compared with the first evidence.

## Limits

- A web page is code the site sends at every visit: the person trusts the site not to send
  another page tomorrow. The module having no imports limits what a changed *module* could do;
  it does not limit a changed *page*. Whoever needs more runs `pqcd evidence verify`.
- A genesis file for a network the build does not know is not offered by the page.
- Tested with real evidence of `viper-testnet-7` in Chromium (Playwright) and under Node; not
  yet by real users, nor on Safari and Firefox by hand.
