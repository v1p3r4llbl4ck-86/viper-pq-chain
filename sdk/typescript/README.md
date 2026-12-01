# @v1p3r4llbl4ck/sdk

TypeScript client for the REST API of [Viper PQ Chain](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain) nodes.

> **Status**: 0.4.0 follows the API of `pqcd` v0.4.0 and is tested against the public test
> network `viper-testnet-7`. It is in this repository; the last version on npm is 0.3.0, which
> targets a retired network and does not work against `viper-testnet-7`. Build from source
> until 0.4.0 is on npm.
>
> `viper-testnet-7` is a test network: its coins (smallest unit: venom) have no value. A release does
> not reset the network: rules change at a block height (`UPGRADES.md` in the repository).

Requires **Node.js 18+** (native `fetch`) or any environment with `fetch`. No runtime dependencies.

## Installation

```bash
git clone https://github.com/v1p3r4llbl4ck-86/viper-pq-chain
cd viper-pq-chain/sdk/typescript
npm install && npm run build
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

const account = await client.getAccount("91f7f529924ba7bfae3322d20e6b37f16732a08bc8be9e097f68080721070a97");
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
