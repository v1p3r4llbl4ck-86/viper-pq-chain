# @v1p3r4llbl4ck/sdk

TypeScript client for the REST API of [Viper PQ Chain](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain) nodes.

> **Status**: 0.5.0 signs transactions (ADR-105). It follows the API of `pqcd` from v0.4.0 on and is tested against the public
> test network `viper-testnet-7`. On npm since 2026-12-01; 0.3.0 and earlier target a retired
> network and do not work against it.
>
> `viper-testnet-7` is a test network: its coins (smallest unit: venom) have no value. A release does
> not reset the network: rules change at a block height (`UPGRADES.md` in the repository).

Requires **Node.js 20.19+** (native `fetch`, and `require` of the ES-module libraries below).
Runtime dependencies: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
`@noble/hashes`, `@noble/ciphers` (MIT, pure JavaScript, no native code).

## Installation

```bash
npm install @v1p3r4llbl4ck/sdk
```

## Quick start

```ts
import { ViperClient, TESTNET_API_URL } from "@v1p3r4llbl4ck/sdk";

const client = new ViperClient({ baseUrl: TESTNET_API_URL }); // https://pqchain.agwswebconsulting.it

const status = await client.getStatus();
console.log(status.chainId, status.height, status.forkDigest);

const block = await client.getLatestBlock();
for (const hash of block.txHashes) {
  const tx = await client.getTransaction(hash);
  console.log(tx.opType, tx.sender, tx.fee);
}

const account = await client.getAccount("b3664357ede709aa181406a2aa70c9e9d6ad6aafe98f219b504cbfea206ade48");
console.log(account.balance, account.keyList);
```

## Signing

The SDK signs as `pqcd wallet` signs (ADR-105): the same canonical CBOR, the same 32-byte
preimage under the chain's `fork_digest`, the same signature envelope. The key is ML-DSA-65
(FIPS 204), from a `pqcd` keystore or a 32-byte seed; signatures are hedged (two signatures of
the same transaction differ, both verify) and checked before they are returned. The bytes are
tested against vectors the node code writes (`sdk/test-vectors/signing.json`).

### A transfer

```ts
import { Signer, ViperClient, TESTNET_API_URL, signTransaction, suggestedFee, transferTx }
  from "@v1p3r4llbl4ck/sdk";
import { readFileSync } from "fs";

const client = new ViperClient({ baseUrl: TESTNET_API_URL });
const signer = Signer.fromKeystore(readFileSync("wallet.json", "utf8"), process.env.VIPER_PASSPHRASE!);
const status = await client.getStatus();
const account = await client.getAccount(signer.addressHex);

const draft = { chainId: status.chainId, sender: signer.address, recipient, amount: 1000n,
                nonce: account.nonce, fee: 0n };
const fee = suggestedFee(await client.getFeeCalculator(), transferTx(draft));
const { txBytes, txHash } = signTransaction(signer, status.forkDigest, transferTx({ ...draft, fee }));
await client.submitTx(txBytes);   // answers with txHash
signer.destroy();
```

`Signer.fromKeystore` refuses a wrong passphrase and a keystore whose address does not match
its seed; `signTransaction` refuses a transaction of another sender or chain.

### An attestation

The default is the long-lived profile (`attestation_create_lt`, ADR-074): a fingerprint of 384
bits or more and a second signature, SLH-DSA-SHAKE-192s (FIPS 205), by a key derived from the
same seed. Register that key on the account once, then attest:

```ts
import { coSigningKeyAddTx, fingerprint, longTermAttestationTx } from "@v1p3r4llbl4ck/sdk";

// Once: key version 2, allowed to co-sign attestations only, active a few blocks from now.
const keyAdd = coSigningKeyAddTx(signer, { chainId: status.chainId, nonce, fee,
  keyVersion: 2, validFromHeight: status.height + 5 });
await client.submitTx(signTransaction(signer, status.forkDigest, keyAdd).txBytes);

// Each attestation (the co-signature takes about a second).
const fields = { subject: signer.address, attestationType: 1, fingerprint: await fingerprint(bytes),
                 schemaId: new Uint8Array(32), cosigKeyVersion: 2 };
const tx = longTermAttestationTx(signer, { chainId: status.chainId, forkDigest: status.forkDigest,
                                           nonce, fee, fields });
await client.submitTx(signTransaction(signer, status.forkDigest, tx).txBytes);
```

The fee of `attestation_create_lt` includes the co-signature: `suggestedFee(calc, tx, { cosigned: true })`.
The short attestation (`attestation_create`, one 32-byte hash) is `shortAttestationTx`; it needs
`accept256BitHash: true` (below).

### An offline file (`viper-unsigned-tx/1`)

`pqcd wallet prepare` writes, on a machine that reaches a node, a file with the decoded fields,
the unsigned bytes, the preimage and their SHA3-256 (ADR-104, `specs/offline-signing.md`). The
SDK reads it, checks it as `pqcd wallet sign-offline` does — the transaction is rebuilt from the
fields and the file is refused if the bytes, the digest or the preimage differ — signs it and
writes the `viper-signed-tx/1` file byte for byte as `pqcd` writes it. No network is used.

```ts
import { parseUnsignedTxFile, signUnsignedTxFile, signedTxFileJson, unsignedTxSummary,
         checkUnsignedTxFile, parseSignedTxFile, signedTxFileBytes } from "@v1p3r4llbl4ck/sdk";

const file = parseUnsignedTxFile(readFileSync("unsigned.json", "utf8"));
checkUnsignedTxFile(file, { expectedChainId: "viper-testnet-7" });
console.log(unsignedTxSummary(file));          // show it, ask before signing
const signed = signUnsignedTxFile(file, signer, { expectedChainId: "viper-testnet-7" });
writeFileSync("signed.json", signedTxFileJson(signed), { flag: "wx" });

// On the online machine (or `pqcd wallet broadcast signed.json`):
await client.submitTx(signedTxFileBytes(parseSignedTxFile(readFileSync("signed.json", "utf8"))));
```

`prepareUnsignedTxFile` writes the unsigned file, for a key held by `pqcd` or another signer.

### Hardware wallets

There is no Ledger (or other hardware wallet) application for this chain. An external signer
— a hardware device, an HSM, an air-gapped machine — plugs in through the `viper-unsigned-tx/1`
file of ADR-104: it reads the fields and the preimage, signs the 32 bytes with ML-DSA-65 and
returns a `viper-signed-tx/1` file; this SDK and `pqcd` check both sides.

### What it does not do

- It signs with ML-DSA-65 only (not ML-DSA-44/87, not the composite key of ADR-088), and
  co-signs with SLH-DSA-SHAKE-192s only.
- It does not write keystores: create them with `pqcd wallet` (`new`, `import-seed`).
- JavaScript cannot promise that a secret is gone from memory: `destroy()` overwrites the
  buffers the `Signer` holds, not copies the engine may have made.

## Methods

| Method | Endpoint |
|---|---|
| `getStatus()` | `GET /v1/status` |
| `getBlock(height)`, `getLatestBlock()` | `GET /v1/blocks/{height}` |
| `getTransaction(txHash)` | `GET /v1/txs/{hash}` |
| `submitTx(txBytes)` | `POST /v1/txs` |
| `getAccount(address)` | `GET /v1/accounts/{address}` |
| `getAccountAttestations(address)` | `GET /v1/accounts/{address}/attestations` |
| `listTransactions(filter?, page?)` / `iterTransactions(filter?, limit?)` | `GET /v1/txs` (pqcd ≥ 0.16.0; one page / every item, following the cursor) |
| `listAttestations(filter?, page?)` / `iterAttestations(filter?, limit?)` | `GET /v1/attestations` (pqcd ≥ 0.16.0) |
| `getProofAnchor(anchorId)` | `GET /v1/anchors/{anchor_id}` (pqcd ≥ 0.16.0) |
| `getGovernanceParameters()` | `GET /v1/governance/parameters` (pqcd ≥ 0.16.0) |
| `getAttestation(attestationId)` | `GET /v1/attestations/{id}` |
| `getValidators()`, `getValidator(address)` | `GET /v1/validators`, `GET /v1/validators/{address}` |
| `getAlgorithms()`, `getAlgorithm(algId)` | `GET /v1/algorithms`, `GET /v1/algorithms/{alg_id}` |
| `getFeeMarket()`, `getFeeCalculator()` | `GET /v1/fee-market` |
| `getProposals()`, `getProposal(id)`, `getProposalVotes(id)` | `GET /v1/governance/proposals…` |
| `getArchivalRecords()`, `getArchivalRecord(epoch)` | `GET /v1/archival/records…` |

Addresses, hashes and ids are 32-byte hex strings; a `0x` prefix and uppercase are accepted.
Balances and fees are `bigint`, in venom; heights and counters are `number`.

## Long-lived attestations

An attestation created with `pqcd wallet attest-lt` carries two post-quantum signatures
(ML-DSA and SLH-DSA) and a 384- or 512-bit fingerprint:

```ts
const att = await client.getAttestation(attestationId);
if (att.longTerm) {
  console.log(att.longTerm.fingerprintAlg, att.longTerm.fingerprint);
  console.log(att.longTerm.sigAlgId, att.longTerm.cosigAlgId);
}
```

## Building an attestation payload

`fingerprint`, `encodeAttestationPayload` and `attestationCosigPreimage` encode the payload
and the bytes the co-signature covers, byte for byte as the node does (the test vectors are
shared with `crates/pqc-types`); `longTermAttestationTx` above uses them. **The default is the
long-lived profile**: a fingerprint of 384 bits or more (`sha3-384`, `sha-384`, `sha3-512`,
`sha-512`) and a payload that carries an SLH-DSA co-signature.

`encodeAttestationPayload` refuses a 32-byte hash. The short attestation of the chain
(`attestation_create`, a 256-bit hash and one signature) has its own encoder,
`encodeShortAttestationPayload`, which refuses to run without `accept256BitHash: true`: for evidence that must hold for
more than twenty years ETSI TS 119 312 asks for 384 bits or more.

## Fee estimate

```ts
const calc = await client.getFeeCalculator();
calc.estimate(3500);                       // one ML-DSA-65 signature
calc.estimate(20000, { cosigned: true });  // attestation_create_lt
```

`fee = base + byte_fee × size + sigverify + exec_fee_per_gas × gas_limit`. The node is the
authority: it answers `FEE_TOO_LOW` when the fee is short.

## Errors

```ts
import { ViperError } from "@v1p3r4llbl4ck/sdk";

try {
  await client.getAccount("ab".repeat(32));
} catch (e) {
  if (e instanceof ViperError) console.log(e.statusCode, e.code, e.message); // 404: never seen
}
```

Malformed arguments throw before any request is made.

## Tests

```bash
npm test          # offline: jest, the shared vectors included
npm run build
```

## License

Apache-2.0
