# viper-pqchain — Python SDK

Python client for the REST API of [Viper PQ Chain](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain) nodes.

> **Status**: 0.4.0 follows the API of `pqcd` v0.4.0 and is tested against the public test
> network `viper-testnet-7`. It is in this repository; the last version on PyPI is 0.3.0, which
> targets a retired network and does not work against `viper-testnet-7`. Install from source
> until 0.4.0 is on PyPI.
>
> `viper-testnet-7` is a test network: its coins (smallest unit: venom) have no value. A release does
> not reset the network: rules change at a block height (`UPGRADES.md` in the repository).

Requires **Python 3.9+**. No dependencies outside the standard library.

## Installation

```bash
git clone https://github.com/v1p3r4llbl4ck-86/viper-pq-chain
pip install ./viper-pq-chain/sdk/python
```

## Quick start

```python
from viper_pqchain import ViperClient, TESTNET_API_URL

client = ViperClient(TESTNET_API_URL)   # https://pqchain.agwswebconsulting.it

status = client.get_status()
print(status.chain_id, status.height, status.fork_digest)

block = client.get_latest_block()
for tx_hash in block.tx_hashes:
    tx = client.get_transaction(tx_hash)
    print(tx.op_type, tx.sender, tx.fee)

account = client.get_account("91f7f529924ba7bfae3322d20e6b37f16732a08bc8be9e097f68080721070a97")
print(account.balance, [(k.alg_id, k.key_version, k.status) for k in account.key_list])
```

## What it does not do: signing

The SDK does not sign. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signing is done by the
`pqcd wallet` commands, which build, sign and send the transaction themselves
(`send`, `lt-key-add`, `attest-lt`, …): see
[docs/wallet-quickstart.md](../../docs/wallet-quickstart.md).

`client.submit_tx(tx_bytes)` forwards a transaction that is **already signed** (its canonical
CBOR bytes) to `POST /v1/txs`.

## Methods

| Method | Endpoint |
|---|---|
| `get_status()` | `GET /v1/status` |
| `get_block(height)`, `get_latest_block()` | `GET /v1/blocks/{height}` |
| `get_transaction(tx_hash)` | `GET /v1/txs/{hash}` |
| `submit_tx(tx_bytes)` | `POST /v1/txs` |
| `get_account(address)` | `GET /v1/accounts/{address}` |
| `get_account_attestations(address)` | `GET /v1/accounts/{address}/attestations` |
| `get_attestation(attestation_id)` | `GET /v1/attestations/{id}` |
| `get_validators()`, `get_validator(address)` | `GET /v1/validators`, `GET /v1/validators/{address}` |
| `get_algorithms()`, `get_algorithm(alg_id)` | `GET /v1/algorithms`, `GET /v1/algorithms/{alg_id}` |
| `get_fee_market()`, `get_fee_calculator()` | `GET /v1/fee-market` |
| `get_proposals()`, `get_proposal(id)`, `get_proposal_votes(id)` | `GET /v1/governance/proposals…` |
| `get_archival_records()`, `get_archival_record(epoch)` | `GET /v1/archival/records…` |

Addresses, hashes and ids are 32-byte hex strings; a `0x` prefix and uppercase are accepted.
Balances and fees are `int`, in venom.

## Long-lived attestations

An attestation created with `pqcd wallet attest-lt` carries two post-quantum signatures
(ML-DSA and SLH-DSA) and a 384- or 512-bit fingerprint:

```python
att = client.get_attestation(attestation_id)
if att.long_term:
    print(att.long_term.fingerprint_alg, att.long_term.fingerprint)
    print(att.long_term.sig_alg_id, att.long_term.cosig_alg_id)
```

## Fee estimate

```python
calc = client.get_fee_calculator()
est = calc.estimate(tx_bytes=3500)                    # one ML-DSA-65 signature
est = calc.estimate(tx_bytes=20000, cosigned=True)    # attestation_create_lt
print(est.total, est.breakdown)
```

`fee = base + byte_fee × size + sigverify + exec_fee_per_gas × gas_limit`. The node is the
authority: it answers `FEE_TOO_LOW` when the fee is short.

## Errors

```python
from viper_pqchain import ViperError

try:
    client.get_account("ab" * 32)
except ViperError as e:
    print(e.status_code, e.code, e)   # 404 for an address the chain has never seen
```

Malformed arguments raise `ValueError` before any request is made.

## Tests

```bash
pip install pytest
pytest sdk/python/tests
```

## License

Apache-2.0
