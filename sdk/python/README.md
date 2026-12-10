# viper-pqchain — Python SDK

Python client for the REST API of [Viper PQ Chain](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain) nodes.

> **Status**: 0.4.0 follows the API of `pqcd` from v0.4.0 on and is tested against the public
> test network `viper-testnet-7`. On PyPI since 2026-12-01; 0.3.0 and earlier target a retired
> network and do not work against it.
>
> `viper-testnet-7` is a test network: its coins (smallest unit: venom) have no value. A release does
> not reset the network: rules change at a block height (`UPGRADES.md` in the repository).

Requires **Python 3.9+**. No dependencies outside the standard library.

## Installation

```bash
pip install viper-pqchain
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

account = client.get_account("b3664357ede709aa181406a2aa70c9e9d6ad6aafe98f219b504cbfea206ade48")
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
| `list_transactions(sender=, height=, msg_type=, limit=, cursor=)` / `iter_transactions(...)` | `GET /v1/txs` (pqcd ≥ 0.16.0; one page / every item, following the cursor) |
| `list_attestations(attester=, subject=, attestation_type=, status=, limit=, cursor=)` / `iter_attestations(...)` | `GET /v1/attestations` (pqcd ≥ 0.16.0) |
| `get_proof_anchor(anchor_id)` | `GET /v1/anchors/{anchor_id}` (pqcd ≥ 0.16.0) |
| `get_governance_parameters()` | `GET /v1/governance/parameters` (pqcd ≥ 0.16.0) |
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

## Building an attestation

The SDK does not sign (it has no post-quantum signer): it computes the fingerprint and encodes
the payload and the bytes the co-signature covers, byte for byte as the node does (the test
vectors are shared with `crates/pqc-types`). **The default is the long-lived profile**: a
fingerprint of 384 bits or more (`sha3-384`, `sha-384`, `sha3-512`, `sha-512`) and a payload
that carries an SLH-DSA co-signature.

```python
from viper_pqchain.attest import (
    attestation_cosig_preimage, encode_attestation_payload, fingerprint_file,
)

with open("contract.pdf", "rb") as f:
    fp = fingerprint_file(f)                      # SHA3-384 unless told otherwise
fields = dict(subject=subject, attestation_type=1, fingerprint_alg="sha3-384",
              fingerprint=fp, schema_id=bytes(32), cosig_key_version=2)
to_cosign = attestation_cosig_preimage(fork_digest=fork, sender=sender, nonce=nonce, **fields)
payload = encode_attestation_payload(cosignature=slh_dsa_sign(to_cosign), **fields)
```

`encode_attestation_payload` refuses a 32-byte hash. The short attestation of the chain
(`attestation_create`, a 256-bit hash and one signature) has its own encoder,
`encode_short_attestation_payload`, which refuses to run without `accept_256_bit_hash=True`: for evidence that must hold for
more than twenty years ETSI TS 119 312 asks for 384 bits or more.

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
