# Wallet quickstart — `viper-testnet-7`

Create a wallet, get test coins from the faucet, send a transaction and watch it land in a
block. Ten minutes, one binary, no account anywhere.

> **`viper-testnet-7` is a test network.** Its coins are test coins: they have no value, cannot be
> bought or sold and are given out for free by the faucet. Nothing here is an offer of a
> crypto-asset or an investment. A release does not reset the network: rules change at a block
> height ([UPGRADES.md](../UPGRADES.md)). No guarantees beyond that: one
> operator runs all four validators.

You need the `pqcd` binary of the latest release (the wallet commands exist from v0.4.0; the
sections below say from which version each of the others does)
([releases](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/releases), Linux x86_64 and, from v0.21.0, Windows x86_64 and macOS arm64; verify it
as the release notes say) or the container image `ghcr.io/v1p3r4llbl4ck-86/pqcd`. You do **not**
need to run a node: the wallet talks to the public API.

Unpack the binary and put it on your `PATH`, or the shell answers `pqcd: command not found` (the
release binary needs glibc 2.31 or later: Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9; elsewhere use the image):

```bash
tar -xzf pqcd-v*-linux-x86_64.tar.gz
mkdir -p ~/.local/bin && install -m 0755 pqcd ~/.local/bin/pqcd
export PATH="$HOME/.local/bin:$PATH"                      # if it is not there already
export VIPER_AUDIT_LOG_DIR="$HOME/.local/state/pqcd-audit"  # the default, /var/log/pqchain/audit, needs root
pqcd version
```

```bash
NODE=https://pqchain.agwswebconsulting.it
```

Set `NODE` again in every new terminal: when it is empty the commands below fail with
`relative URL without a base`.

## 1. Create a wallet

```bash
pqcd wallet create --network viper-testnet-7 --output alice.json
```

It asks for a passphrase (or reads `VIPER_PASSPHRASE`), prints the recovery words once and
writes the encrypted keystore. The key is ML-DSA-65 (FIPS 204).

An address is bound to the chain it was created for — it is
`SHAKE-256("VIPER-ADDR-V1" ‖ chain id ‖ algorithm ‖ public key)` — so `--network` matters: the
same key on another chain is another address.

```bash
pqcd wallet address alice.json      # hex and bech32m (vpt1…)
pqcd wallet public-key alice.json
```

## 2. Get test coins

```bash
pqcd wallet faucet alice.json --url $NODE/faucet
```

The faucet opens the account on chain (a `vault_create` transaction that registers your public
key) and sends it 10,000,000 venom (a `token_transfer`). It answers when both are in a block,
which takes two or three blocks. One request per address and per client address every 24 hours;
an IPv6 client counts as its whole /64 network.

The same without the binary:

```bash
curl -s -X POST $NODE/faucet -H 'content-type: application/json' \
  -d "{\"public_key_hex\": \"$(pqcd wallet public-key alice.json | awk '/Public key/{print $4}')\"}"
curl -s $NODE/faucet          # faucet address, balance, amount, cooldown
```

Check the result:

```bash
pqcd wallet balance alice.json --node $NODE
```

## 3. Send a transaction

```bash
pqcd wallet create --network viper-testnet-7 --output bob.json
pqcd wallet send alice.json --to "$(pqcd wallet address bob.json | awk '/hex/{print $NF}')" \
  --amount 1000000 --node $NODE
```

`send` fetches the account nonce, builds the transfer, signs it with ML-DSA-65 and posts it to
`POST /v1/txs`. It prints the transaction hash:

```bash
curl -s $NODE/v1/txs/<tx_hash>            # block height, fee paid, status
pqcd wallet balance bob.json --node $NODE
```

The fee is what the transaction costs in bytes and signature verification at the current base
fee (`GET /v1/fee-market`); what the transaction declared above that is refunded.

## 4. Keyless accounts

Bob's address was not on chain: the transfer created it **keyless** — it holds the coins and
can receive more, but nothing can sign for it yet (`Keys: none` in `wallet balance`). The
holder of the key opens it with a `vault_create` carrying the public key the address is derived
from; the balance stays (ADR-073). Any funded account can pay for that transaction:

```bash
pqcd wallet vault-create alice.json --for bob.json --node $NODE
```

It prints `Vault creation submitted` with the new address and the `tx_hash`: the vault exists
once that transaction is in a block (`GET /v1/txs/<hash>` answers 200).

or Bob asks the faucet, which does the same and adds its coins. After that Bob signs his own
transactions.

## 5. Watch it happen

Every public node serves the read API. To see the path of your transaction in a node's log —
validation, mempool admission, the state transition, the block — run your own full node
([scripts/join-testnet.sh](../scripts/join-testnet.sh)) with

```bash
RUST_LOG=info,pqc_tx=debug,pqc_mempool=debug,pqc_state=debug
```

and send the transaction to it (`--node http://127.0.0.1:26657`): it validates it, gossips it
to the validator and applies it when the block arrives.

```text
DEBUG pqc_tx::validate: transaction validated tx_hash=… sender=… msg_type=TokenTransfer fee=7500
DEBUG pqc_mempool::admission: tx admitted tx_hash=… sender=… pool_depth=1
DEBUG pqc_state::apply::transfer: token_transfer applied sender=… recipient=… amount=1000000
 INFO pqcd::devnet::consensus_loops: block produced and committed height=… included=1 skipped=0
```

## 6. A long-lived attestation (two signatures)

An ordinary transaction carries one ML-DSA signature. For a record meant to be checked decades
from now — a notarized document, a provenance record — there is a second profile
(`attestation_create_lt`): a 384-bit fingerprint of the file, signed twice by your account, with
ML-DSA and with SLH-DSA, a hash-based scheme that rests on different mathematics. It is valid
only if both signatures verify.

Your wallet already holds both keys: the second one is derived from the same seed, so the
mnemonic you wrote down in step 1 backs up both. The account on chain does not know the second
key yet. Add it once:

```bash
pqcd wallet lt-key-add wallet.json --node https://pqchain.agwswebconsulting.it
```

```text
co-signing key: SLH-DSA-SHAKE-192s, 9a52…
key_version: 2
active from height: 1234 (now 1224)
```

A new key becomes active a few blocks later (about a minute). Then:

```bash
pqcd wallet attest wallet.json --node https://pqchain.agwswebconsulting.it --file contract.pdf
```

(`pqcd wallet attest-lt` is the same command under its older name.)

```text
fingerprint (sha3-384): ec01…
signatures: 0x0002 (envelope, key version 1) + SLH-DSA-SHAKE-192s (co-signature, key version 2)
fee: 91000
attestation_id: 5f3c…
included in a block
```

`GET /v1/attestations/<attestation_id>` returns the record. The file never leaves your machine:
only its fingerprint is sent. `--hash` picks SHA-384, SHA3-512 or SHA-512 instead of SHA3-384;
`--fingerprint <hex>` takes a fingerprint you computed yourself.

**The long-lived profile is the default, everywhere.** `pqcd wallet attest`, `pqcd batch`,
`pqcd renew` and the encoders of the SDKs write a fingerprint of 384 bits or more with two
signatures. The chain also has a short attestation (`attestation_create`: a 256-bit hash and the
ML-DSA signature alone, smaller and cheaper); it is written only when asked for by name:

```bash
pqcd wallet attest wallet.json --node <url> --file note.txt --short-hash
```

The command prints a warning, and with reason: for evidence that must hold for more than twenty
years ETSI TS 119 312 asks for 384 bits or more, and one signature rests on one algorithm. A
short attestation cannot be printed as a QR (`pqcd print`), because it names no hash function a
reader could repeat. In the SDKs the short encoder refuses to run without
`accept_256_bit_hash=True` (Python) or `accept256BitHash: true` (TypeScript).

This costs about thirty times an ordinary transaction, by design: the SLH-DSA signature is 16 KB
and its verification is the expensive kind. Test coins are free; the price is there so the
profile is used for records that deserve it.

What the chain attests is that this fingerprint was anchored at this height by this account,
with these two keys. It does not attest that the document is true, and this is a test network run
by one operator, who runs all four validators: not evidence to rely on yet.

### Many documents under one attestation

Anchoring a thousand documents one by one stores those two signatures a thousand times. A batch
anchors them together: one attestation on chain, one small proof file per document off chain.

```bash
pqcd batch build --out ./batch-01 contracts/*.pdf
pqcd wallet attest-lt wallet.json --node https://pqchain.agwswebconsulting.it --batch ./batch-01/batch.json
```

`batch build` touches no network: it fingerprints the files and writes `batch.json` and
`proofs/<n>-<name>.proof.json`. `attest-lt --batch` recomputes the root from `batch.json`, anchors
it, and writes the attestation id into every proof. Give each document's owner the document and
its proof; they check it with:

```bash
pqcd batch verify --proof 000-a.pdf.proof.json --file a.pdf \
  --node https://pqchain.agwswebconsulting.it --issuer <your address>
```

Without `--node` the check only says the document belongs to a batch with that root, not that
anyone anchored it. Three things a batch does not give: documents cannot be revoked one by one
(revoking the attestation revokes them all), a lost proof cannot be rebuilt from the chain (keep
`batch.json`), and all documents share one anchoring time. Format and test vector:
[specs/document-batch.md](../specs/document-batch.md).

With `--node` the answer is that node's word. To keep a proof that needs no node, fetch the
evidence file once and check it offline (from v0.11.0):

```bash
pqcd evidence fetch --node https://pqchain.agwswebconsulting.it \
  --batch-proof 000-a.pdf.proof.json --out a.pdf.evidence.json
pqcd evidence verify a.pdf.evidence.json --file a.pdf
```

The file carries the transaction, its block, the validators' signatures and every change of the
validator set since genesis. What it proves and what it does not:
[specs/evidence.md](../specs/evidence.md).

### A folder, a large file, anything: the imprint

A batch is for many separate documents. For **one object made of parts** (a folder, a release, a
model with its weights, a data set, a single very large file) anchor its imprint: 48 bytes that
change when any byte or any name inside changes.

```
pqcd imprint make ./model-v1                      # prints the imprint, touches no network
pqcd wallet attest wallet.json --node https://pqchain.agwswebconsulting.it --object ./model-v1
```

Later, one part is proved alone, without the rest of the object:

```
pqcd imprint prove ./model-v1 --part weights/layer0.bin --out layer0.proof.json
pqcd evidence fetch --node https://pqchain.agwswebconsulting.it --attestation <id> \
  --object-proof layer0.proof.json --out layer0.evidence.json
pqcd evidence verify layer0.evidence.json --file layer0.bin          # anywhere, no node
```

`--chunk <n> --chunk-out <file>` ends the proof at one megabyte of a file: whoever holds that
megabyte and the evidence file can check it belongs to the anchored object, without the other
gigabytes. `pqcd evidence verify <evidence> --file ./model-v1` compares a whole folder. Only names
and content count: no dates, owners or permissions; symbolic links are refused. Format and test
vectors: [specs/imprint.md](../specs/imprint.md).

### Renewing an archive of signed documents

An archive of PDFs signed with PAdES, `.p7m` and `.p7s` files, XAdES invoices and time-stamp
tokens rests on RSA and ECDSA. Before those are broken (or simply expire), tie the exact bytes,
signatures included, to a time with something that will still hold. One package per folder
(from v0.13.0):

```bash
pqcd renew scan ./archive --out ./renewal-2026
pqcd renew anchor ./renewal-2026 --wallet wallet.json --node https://pqchain.agwswebconsulting.it
pqcd renew verify ./renewal-2026
```

`scan` touches no network. It fingerprints every file, builds a batch over the bytes as stored
and writes `manifest.json` with what it found in them: for each signature the algorithm, whether
a quantum computer breaks it, the signer certificate, the claimed signing time, and whether the
signature matches the certificate inside the file (`verified`, `failed` or `not-checked` with the
reason). `anchor` makes one long-lived attestation for the whole folder (the wallet needs its
SLH-DSA key, see above) and saves one evidence file per document; if it is interrupted, run it
again. `verify` needs no node: it recomputes every fingerprint, checks every evidence file
against the network genesis and prints, per file, a sentence such as

```
=> the bytes of this file, including its RSA signature by CN=Mario Rossi dated
   2024-03-01T09:30:00Z by the signer's own clock, existed no later than 2026-12-08T14:02:11Z
   (block 81234 of viper-testnet-7), proven with ML-DSA-65 + SLH-DSA-SHAKE-192s, independent of RSA.
```

**Who signed, according to the EU trusted lists** (from v0.16.0). By default the manifest says
only that a signature matches the certificate inside the file. With `--eu-trust`, `scan` also
answers whether that certificate comes from a trust service a Member State lists:

```bash
pqcd renew scan ./archive --out ./renewal-2026 --eu-trust
```

It downloads the EU list of the lists and the national lists it needs, verifies their XML
signatures, builds the path from each signer certificate to a listed service, reads the status
of that service at the time of the signature, and asks the issuer whether the certificate was
revoked (OCSP, then CRL). Each signature gets a class: `eu-trusted-qualified`, `eu-trusted`,
`revocation-unchecked`, `revoked`, `service-not-approved`, `certificate-not-valid-at-time`,
`chain-not-trusted`, `signature-invalid` or `not-checked`, with the reason beside it. The lists
and the revocation answers that were used go into the package (`trust/`) and into the batch, so
`pqcd renew verify` works the class out again with no network, years later, and says if it is
no longer the one the manifest records. `--offline` uses only the lists already in the cache
(`--trust-cache <dir>`) and checks no revocation: the class then stops at
`revocation-unchecked`. The signer of the list of the lists is pinned in the binary;
`--lotl-cert <pem>` replaces the pin. This is a technical check against the lists, not the
validation report of a qualified validation service: see `specs/renewal.md`, "EU trusted lists".

**A validation report from a DSS you choose.** The validation of a signature under eIDAS
(AdES formats, qualification) is not done by `pqcd`. If you run the European Commission's
Digital Signature Service (DSS), or your provider runs one for you, `scan` can ask it and keep
its answer in the package:

```bash
pqcd renew scan ./archive --out ./renewal-2026 --dss http://127.0.0.1:8080
```

Every file in which a signature was found is **sent, whole, to that DSS**. Name an instance you
trust with your documents; the Commission's public demo is a demonstration without guarantees,
not a place for real documents. The answer is stored as received under `dss/` in the package and
anchored with the documents; `scan` and `verify` show, per signature, the indication
(`TOTAL_PASSED`, `INDETERMINATE`, `TOTAL_FAILED`), the sub-indication and the level **as that DSS
stated them on that day**: they are its conclusions, not `pqcd`'s, and they are a qualified
validation only if the instance belongs to a qualified trust service provider. `https` is
required, except to `127.0.0.1` or `[::1]` (`--dss-insecure-http` allows plain http elsewhere).
For an RFC 3161 time-stamp response (`.tsr`) the token inside it is sent, with the file it
stamps: a DSS refuses the response itself (DSS 6.3 and 6.5.1 answer HTTP 500), and the manifest
records `"sent": "time-stamp-token"`. Encrypted PDFs are not sent. A file the DSS did not answer about (unreachable, timeout, error)
is listed with the reason, the package is written all the same, and `scan` exits with status 3.

Change one byte of a file and `verify` fails naming it. Useful flags: `--copy` on `scan` puts
the documents inside the package; `--root <dir>` on `verify` says where the archive is now;
`--file <path>` checks one document; `--json` for a machine.

In some years, when today's post-quantum algorithms age in their turn, renew the package itself:

```bash
pqcd renew scan ./renewal-2026 --out ./renewal-2041
pqcd renew anchor ./renewal-2041 --wallet wallet.json --node <a node of that day>
```

The new package holds the documents again plus the manifest and the evidence files of the old
one, and `verify` follows the generations back to the first block.

To leave all of this to a service (from v0.21.0): `pqcd renew watch` seals what arrives in a
folder and renews each package when the network no longer lists its algorithms as active, or by
calendar:

```bash
export VIPER_PASSPHRASE=...   # the passphrase of the wallet
pqcd renew watch ./archive --archive ./proofs --wallet wallet.json \
  --node https://pqchain.agwswebconsulting.it --renew-every 365d
```

`./proofs/report.json` says, batch by batch, which package proves which files and what its
signatures rest on. `--once` runs one round and exits (for cron or a systemd timer).

What it does not do: it does not say the classical signature was *valid* (no trust lists, no
revocation check: keep certificates and revocation data in the archive, they are renewed with
it), and it proves existence from the day of the anchoring, not from the day of signing. Format,
detection rules and limits: [specs/renewal.md](../specs/renewal.md).

### Exporting to standard formats

An evidence file is checked with `pqcd`. Systems that do not know this chain read other things;
`pqcd export` writes what the evidence establishes in three of them (from v0.14.0):

```bash
# RFC 4998 evidence record: no wallet, one RFC 3161 time-stamp from a public authority
pqcd export ers contract.pdf.evidence.json --file contract.pdf --out contract.pdf.ers

# W3C verifiable credential (application/vc+cose) and IETF SCITT signed statement,
# signed with the ML-DSA key of the wallet that made the attestation
pqcd export vc    contract.pdf.evidence.json --file contract.pdf --wallet wallet.json --out contract.pdf.vc.cose
pqcd export scitt contract.pdf.evidence.json --file contract.pdf --wallet wallet.json --out contract.pdf.scitt.cose

# a whole renewal package: one export per document, in a directory
pqcd export ers ./renewal-2026 --out ./exports
pqcd export verify ./exports --package ./renewal-2026

# one file, offline
pqcd export verify contract.pdf.ers --file contract.pdf --evidence contract.pdf.evidence.json
pqcd export verify contract.pdf.vc.cose --file contract.pdf
```

What each one is, without embellishment:

- **`ers`** is a conforming evidence record that any RFC 4998 software can check with two files,
  the document and the evidence file. Its time is the time of the export and its signature is
  the authority's classical one; it is a second witness beside the chain, and the post-quantum
  proof stays in the evidence file it covers. Only the 32-byte root of the hash tree is sent to
  the authority (`--tsa <url>` to choose it).
- **`vc`** is a verifiable credential issued by your key about the document, with the evidence
  embedded, so a verifier does not have to believe what it says about the chain. The issuer is
  identified by the thumbprint of the key, not by a name.
- **`scitt`** is a signed statement, **not** a transparent statement: there is no receipt,
  because the chain is not a SCITT transparency service. The evidence file is attached and does
  that job in its own format.

`export verify` checks the signature or the time-stamp, that the key is the one that signed the
attestation, every claim against the evidence, and the evidence itself. An export is a snapshot:
it does not learn of a later revocation. Formats and limits:
[specs/exports.md](../specs/exports.md), ADR-083.

### A QR on the printed copy

From v0.15.0 a printed copy can carry a QR that leads to the attestation of its digital
original:

```bash
pqcd print stamp contract.pdf --evidence contract.pdf.evidence.json --out contract.print.pdf
pqcd print check '<the address the QR carries>' --file contract.pdf
```

`stamp` refuses a PDF that is not the attested one and appends the stamp, so the printable file
starts with the original byte for byte. `check` verifies the evidence offline and compares a
copy. The QR is a pointer to a proof about the digital original: it does not show that a sheet
is not a photocopy. Guide: [print-qr.md](print-qr.md).

## Limits worth knowing

- One pending transaction per account: the nonce must match the one on chain, so wait for a
  transaction to be included before sending the next from the same account.
- The public API accepts about 100 submitted transactions a minute in total and 50 a minute
  per sender; the faucet serves one request at a time.
- What to try next: key rotation and revocation, attestations, registering a validator with a
  bond ([validator-onboarding.md](validator-onboarding.md)), and the fee market under load.

## Running your own faucet

A test network of your own gets a faucet account at genesis and the same service:

```bash
pqcd wallet create --network my-testnet --output faucet.json
pqcd ceremony --chain-id my-testnet … \
  --service-account faucet:$(pqcd wallet public-key faucet.json | awk '/Public key/{print $4}'):1000000000000000
VIPER_PASSPHRASE=… pqcd faucet-serve faucet.json --node http://127.0.0.1:26657 \
  --listen 0.0.0.0:8090 --drip 10000000 --cooldown-secs 86400
```

Behind a reverse proxy pass the header that carries the client address
(`--client-ip-header x-forwarded-for`), or every request counts as the proxy's.
