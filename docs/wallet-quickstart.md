# Wallet quickstart — `viper-testnet-6`

Create a wallet, get test coins from the faucet, send a transaction and watch it land in a
block. Ten minutes, one binary, no account anywhere.

> **`viper-testnet-6` is a test network.** Its coins are test coins: they have no value, cannot be
> bought or sold, are given out for free by the faucet and are wiped at every reset. Nothing here
> is an offer of a crypto-asset or an investment. No guarantees: the network can be reset at any
> time.

You need the `pqcd` binary of release v0.4.0 or later
([releases](https://github.com/v1p3r4llbl4ck-86/viper-pq-chain/releases), Linux x86_64; verify it
as the release notes say) or the container image `ghcr.io/v1p3r4llbl4ck-86/pqcd`. You do **not**
need to run a node: the wallet talks to the public API.

```bash
NODE=https://pqchain.agwswebconsulting.it
```

## 1. Create a wallet

```bash
pqcd wallet create --network viper-testnet-6 --output alice.json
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
which takes two or three blocks. One request per address and per client address every 24 hours.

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
pqcd wallet create --network viper-testnet-6 --output bob.json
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
DEBUG pqc_tx::validate: transaction validated tx_hash=… sender=… msg_type=TokenTransfer fee=30000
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
pqcd wallet attest-lt wallet.json --node https://pqchain.agwswebconsulting.it --file contract.pdf
```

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

This costs about thirty times an ordinary transaction, by design: the SLH-DSA signature is 16 KB
and its verification is the expensive kind. Test coins are free; the price is there so the
profile is used for records that deserve it.

What the chain attests is that this fingerprint was anchored at this height by this account,
with these two keys. It does not attest that the document is true, and on a test network that
can be reset it does not attest for long.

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
