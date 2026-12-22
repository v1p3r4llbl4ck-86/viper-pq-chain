# viper-pqchain — Python SDK

Python client for the REST API of [Viper PQ Chain](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain) nodes.

> **Status**: 0.5.0 signs transactions (ADR-105). It follows the API of `pqcd` from v0.4.0 on and is tested against the public
> test network `viper-testnet-7`. On PyPI since 2026-12-01; 0.3.0 and earlier target a retired
> network and do not work against it.
>
> `viper-testnet-7` is a test network: its coins (smallest unit: venom) have no value. A release does
> not reset the network: rules change at a block height (`UPGRADES.md` in the repository).

Requires **Python 3.9+**. No dependencies outside the standard library; keys and signatures
need the optional extra `sign`.

## Installation

```bash
pip install viper-pqchain            # read client, encoders, file checks
pip install "viper-pqchain[sign]"    # + keys and signatures
```

The `sign` extra installs [`dilithium-py`](https://github.com/GiacomoPope/dilithium-py)
(ML-DSA, MIT), `argon2-cffi` (MIT) and `PyNaCl` (Apache-2.0) to open a `pqcd` keystore, and
[`slh-dsa`](https://pypi.org/project/slh-dsa/) (SLH-DSA, **LGPL-3.0-or-later**) for the
co-signature of long-lived attestations. `slh-dsa` is pure Python: a co-signature takes about
15 seconds, deriving the co-signing key a few. All four are imported only when first used;
without them a call that needs one raises an `ImportError` that says what to install.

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

## Signing

The SDK signs as `pqcd wallet` signs (ADR-105): the same canonical CBOR, the same 32-byte
preimage under the chain's `fork_digest`, the same signature envelope. The key is ML-DSA-65
(FIPS 204), from a `pqcd` keystore or a 32-byte seed; signatures are hedged (two signatures of
the same transaction differ, both verify) and checked before they are returned. The bytes are
tested against vectors the node code writes (`sdk/test-vectors/signing.json`).

### A transfer

```python
import dataclasses, os
from viper_pqchain import Signer, ViperClient, TESTNET_API_URL, sign_transaction, suggested_fee, transfer_tx

client = ViperClient(TESTNET_API_URL)
signer = Signer.from_keystore(open("wallet.json").read(), os.environ["VIPER_PASSPHRASE"])
status = client.get_status()
account = client.get_account(signer.address_hex)

tx = transfer_tx(chain_id=status.chain_id, sender=signer.address, recipient=recipient,
                 amount=1000, nonce=account.nonce, fee=0)
tx = dataclasses.replace(tx, fee=suggested_fee(client.get_fee_calculator(), tx))
signed = sign_transaction(signer, status.fork_digest, tx)
client.submit_tx(signed.tx_bytes)   # answers with signed.tx_hash
signer.destroy()
```

`Signer.from_keystore` refuses a wrong passphrase and a keystore whose address does not match
its seed; `sign_transaction` refuses a transaction of another sender or chain.

### An attestation

The default is the long-lived profile (`attestation_create_lt`, ADR-074): a fingerprint of 384
bits or more and a second signature, SLH-DSA-SHAKE-192s (FIPS 205), by a key derived from the
same seed. Register that key on the account once, then attest:

```python
from viper_pqchain import co_signing_key_add_tx, fingerprint_file, long_term_attestation_tx

# Once: key version 2, allowed to co-sign attestations only, active a few blocks from now.
key_add = co_signing_key_add_tx(signer, chain_id=status.chain_id, nonce=nonce, fee=fee,
                                key_version=2, valid_from_height=status.height + 5)
client.submit_tx(sign_transaction(signer, status.fork_digest, key_add).tx_bytes)

# Each attestation (the co-signature takes about 15 s in pure Python).
with open("contract.pdf", "rb") as f:
    fp = fingerprint_file(f)                      # SHA3-384 unless told otherwise
tx = long_term_attestation_tx(signer, chain_id=status.chain_id, fork_digest=status.fork_digest,
                              nonce=nonce, fee=fee, subject=signer.address, attestation_type=1,
                              fingerprint=fp, schema_id=bytes(32), cosig_key_version=2)
client.submit_tx(sign_transaction(signer, status.fork_digest, tx).tx_bytes)
```

The fee of `attestation_create_lt` includes the co-signature:
`suggested_fee(calc, tx, cosigned=True)`. The short attestation (`attestation_create`, one
32-byte hash) is `short_attestation_tx`; it needs `accept_256_bit_hash=True` (below).

### An offline file (`viper-unsigned-tx/1`)

`pqcd wallet prepare` writes, on a machine that reaches a node, a file with the decoded fields,
the unsigned bytes, the preimage and their SHA3-256 (ADR-104, `specs/offline-signing.md`). The
SDK reads it, checks it as `pqcd wallet sign-offline` does — the transaction is rebuilt from the
fields and the file is refused if the bytes, the digest or the preimage differ — signs it and
writes the `viper-signed-tx/1` file byte for byte as `pqcd` writes it. No network is used.

```python
from viper_pqchain import (check_unsigned_tx_file, sign_unsigned_tx_file, signed_tx_file_bytes,
                           signed_tx_file_json, unsigned_tx_summary)

text = open("unsigned.json").read()
check_unsigned_tx_file(text, expected_chain_id="viper-testnet-7")
print(unsigned_tx_summary(text))              # show it, ask before signing
signed = sign_unsigned_tx_file(text, signer, expected_chain_id="viper-testnet-7")
with open("signed.json", "x") as out:
    out.write(signed_tx_file_json(signed))

# On the online machine (or `pqcd wallet broadcast signed.json`):
client.submit_tx(signed_tx_file_bytes(open("signed.json").read()))
```

The checks need no extra: `check_unsigned_tx_file`, `signed_tx_file_bytes` and
`prepare_unsigned_tx_file` (which writes the unsigned file) use the standard library only.

### Hardware wallets

There is no Ledger (or other hardware wallet) application for this chain. An external signer
— a hardware device, an HSM, an air-gapped machine — plugs in through the `viper-unsigned-tx/1`
file of ADR-104: it reads the fields and the preimage, signs the 32 bytes with ML-DSA-65 and
returns a `viper-signed-tx/1` file; this SDK and `pqcd` check both sides.

### What it does not do

- It signs with ML-DSA-65 only (not ML-DSA-44/87, not the composite key of ADR-088), and
  co-signs with SLH-DSA-SHAKE-192s only.
- It does not write keystores: create them with `pqcd wallet` (`new`, `import-seed`).
- Python cannot overwrite immutable `bytes`: `destroy()` drops the references the `Signer`
  holds; the memory is freed, not wiped.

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

## Building an attestation payload

`fingerprint_file`, `encode_attestation_payload` and `attestation_cosig_preimage` encode the
payload and the bytes the co-signature covers, byte for byte as the node does (the test
vectors are shared with `crates/pqc-types`); `long_term_attestation_tx` above uses them. **The
default is the long-lived profile**: a fingerprint of 384 bits or more (`sha3-384`, `sha-384`,
`sha3-512`, `sha-512`) and a payload that carries an SLH-DSA co-signature.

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
pip install -e "sdk/python[sign,test]"
pytest sdk/python/tests     # offline; without the sign extra the signing tests are skipped
```

## License

Apache-2.0. The optional `slh-dsa` dependency is LGPL-3.0-or-later: it is installed as a
separate package and imported unmodified.
