# Offline Transaction Signing

**Spec ID**: SPEC-OFFLINE-SIGN-001  
**Version**: 0.1  
**Status**: Proposed  
**Date**: 2026-12-22  
**Depends on**: SPEC-TX-001 (envelope, signed preimage), ADR-053 §T1.2 (ForkDigest), ADR-104 (this flow)

Implemented in `crates/pqcd/src/offline_tx.rs` (pure checks and encoding) and
`crates/pqcd/src/cli/wallet/offline.rs` (the three commands); the client SDKs read, check, sign
and write the same files (ADR-105, `sdk/typescript/src/offline.ts`,
`sdk/python/viper_pqchain/offline.py`). Not a consensus rule: a node sees
an ordinary signed transaction and checks nothing described here.

## 1. Why

`pqcd wallet send` and `pqcd wallet attest` read the nonce and the fee from a node and sign in
the same process, so the machine holding the key must reach the network. This flow splits the
work so that the key can stay on a machine that never connects:

| Step | Command | Network | Key |
|------|---------|---------|-----|
| 1 | `pqcd wallet prepare` | yes | no |
| 2 | `pqcd wallet sign-offline` | no | yes |
| 3 | `pqcd wallet broadcast` | yes | no |

Files move between the machines by any means (USB stick, QR, paper). Neither file holds secret
material.

## 2. Commands

```
pqcd wallet prepare transfer --from <address> --to <address> --amount <venom> \
    --node <url> --out <unsigned.json> [--fee <venom>] [--alg <name>] [--key-version <n>]
pqcd wallet prepare attest --from <address> (--fingerprint <sha3-256 hex> | --file <path>) \
    --node <url> --out <unsigned.json> [--type <name|0xNNNN>] [--subject <hex>] \
    [--schema <hex>] [--metadata-hash <hex>] [--expires-at <height>] [--fee <venom>] \
    [--alg <name>] [--key-version <n>]
pqcd wallet sign-offline <unsigned.json> <keystore> --out <signed.json> [--yes]
pqcd wallet broadcast <signed.json> --node <url> [--wait-secs <n>]
```

- `prepare` reads `chain_id` and `fork_digest` from `/v1/status`, the nonce and the account's
  key at version 1 from `/v1/accounts/{address}`, and the fee (with the wallet's usual margin)
  from `/v1/fee-market`, exactly as `send` and `attest --short-hash` do. `--alg` and
  `--key-version` name another key (for example the composite key of ADR-088). `attest` makes
  the short `attestation_create` (`0x0100`, one SHA3-256 hash); the long-lived profile
  (`attestation_create_lt`, ADR-074) needs a second signature over the payload and is out of
  scope of version 1.
- `sign-offline` opens no connection. It checks the file (section 4), prints the summary
  (chain id, fork digest, sender, kind, recipient and amount or content hash, fee, nonce,
  signing key, digest), asks `Sign this transaction? [y/N]` on standard input unless `--yes`
  is given, then asks for the passphrase (`VIPER_PASSPHRASE` or the terminal).
- `broadcast` checks the signed file, refuses a node on another chain, posts
  `POST /v1/txs` and prints the transaction hash; with `--wait-secs` it polls
  `/v1/txs/{hash}` like the other wallet commands.
- Both writers refuse to overwrite an existing `--out` file.

## 3. Files

### 3.1 Unsigned: `viper-unsigned-tx/1`

```json
{
  "format": "viper-unsigned-tx/1",
  "chain_id": "viper-testnet-7",
  "fork_digest": "<4 bytes hex>",
  "fields": {
    "sender": "<32 bytes hex>",
    "nonce": 7, "fee": 12345, "fee_tip": 0, "gas_limit": 200,
    "sig_alg_id": 2, "sig_key_version": 1,
    "body": { "kind": "transfer", "recipient": "<32 bytes hex>", "amount": "1000" }
  },
  "unsigned_tx_cbor": "<hex>",
  "signing_preimage": "<32 bytes hex>",
  "sha3_256": "<32 bytes hex>"
}
```

`body` of kind `attest` carries `subject`, `attestation_type`, `content_hash`, `schema_id` and
the optional `metadata_hash` and `expires_at_height`. The amount is a decimal string (a JSON
number cannot hold every `u128`). Unknown keys are refused.

- `unsigned_tx_cbor`: the unsigned envelope, `pqc_tx::codec::encode_tx` (SPEC-TX-001, canonical
  CBOR, empty signature). The `tx_version` is 1; the `msg_type` follows from `kind`.
- `signing_preimage`: `pqc_tx::preimage::build_preimage(fork_digest, tx)` (SPEC-TX-001 §9,
  ADR-053 §T1.2 and §T2.4): the 32-byte message the key signs.
- `sha3_256`: SHA3-256 of `unsigned_tx_cbor`, a short value to compare by eye between the two
  machines.

### 3.2 Signed: `viper-signed-tx/1`

```json
{
  "format": "viper-signed-tx/1",
  "chain_id": "viper-testnet-7",
  "tx_hash": "<SHAKE-256 of the signed CBOR, hex>",
  "encoding": "cbor-base64",
  "tx_bytes": "<standard base64 of the signed CBOR>"
}
```

`encoding` and `tx_bytes` are the body of `POST /v1/txs` as they are.

## 4. Checks before signing

The signer trusts neither the fields alone nor the bytes alone:

1. `format` is `viper-unsigned-tx/1`.
2. The transaction is rebuilt from `chain_id` and `fields` with the same encoders the online
   commands use (the transfer payload is `offline_tx::encode_transfer_payload`, also used by
   `pqcd wallet send`; the attestation payload is
   `pqc_types::attestation_lt::encode_short_attestation_payload`). The rebuilt CBOR must equal
   `unsigned_tx_cbor`, its SHA3-256 must equal `sha3_256`, and the rebuilt preimage under
   `fork_digest` must equal `signing_preimage`. Any difference refuses the file: an edited
   summary cannot make the key sign other bytes.
3. The keystore address must equal `sender` (an address is bound to the chain id, so a keystore
   of another network is refused as well).
4. After signing, the preimage of the signed transaction (signature removed) must equal
   `signing_preimage`: a keystore that would sign with another key than `sig_alg_id` /
   `sig_key_version` is refused.

A transfer to the sender or of zero is refused at step 2, as `send` refuses it.

## 5. What this does not protect against

- A `prepare` machine that lies about the chain: the summary shows the chain id and the fork
  digest; the signer must compare them with what it expects.
- A stale nonce or fee: if another transaction of the account lands between `prepare` and
  `broadcast`, the node refuses the signed one; prepare again.
