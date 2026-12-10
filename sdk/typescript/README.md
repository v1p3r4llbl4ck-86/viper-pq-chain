# @v1p3r4llbl4ck/sdk

TypeScript client for the REST API of [Viper PQ Chain](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain) nodes.

> **Status**: 0.4.0 follows the API of `pqcd` from v0.4.0 on and is tested against the public
> test network `viper-testnet-7`. On npm since 2026-12-01; 0.3.0 and earlier target a retired
> network and do not work against it.
>
> `viper-testnet-7` is a test network: its coins (smallest unit: venom) have no value. A release does
> not reset the network: rules change at a block height (`UPGRADES.md` in the repository).

Requires **Node.js 18+** (native `fetch`) or any environment with `fetch`. No runtime dependencies.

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

## What it does not do: signing

The SDK does not sign. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signing is done by the
`pqcd wallet` commands, which build, sign and send the transaction themselves
(`send`, `lt-key-add`, `attest-lt`, …): see
[docs/wallet-quickstart.md](../../docs/wallet-quickstart.md).

`client.submitTx(txBytes)` forwards a transaction that is **already signed** (its canonical
CBOR bytes) to `POST /v1/txs`.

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

## Building an attestation

The SDK does not sign (it has no post-quantum signer): it computes the fingerprint and encodes
the payload and the bytes the co-signature covers, byte for byte as the node does (the test
vectors are shared with `crates/pqc-types`). **The default is the long-lived profile**: a
fingerprint of 384 bits or more (`sha3-384`, `sha-384`, `sha3-512`, `sha-512`) and a payload
that carries an SLH-DSA co-signature.

```ts
import { attestationCosigPreimage, encodeAttestationPayload, fingerprint } from '@v1p3r4llbl4ck/sdk';

const fp = await fingerprint(bytes);              // SHA3-384 unless told otherwise
const fields = { subject, attestationType: 1, fingerprintAlg: 'sha3-384' as const,
                 fingerprint: fp, schemaId: new Uint8Array(32), cosigKeyVersion: 2 };
const toCosign = attestationCosigPreimage({ forkDigest, sender, nonce, ...fields });
const payload = encodeAttestationPayload({ ...fields, cosignature: slhDsaSign(toCosign) });
```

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
npm test
```

## License

Apache-2.0
