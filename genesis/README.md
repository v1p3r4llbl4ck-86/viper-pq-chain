# genesis/

| Network | Chain id | Genesis | SHA-256 | Born |
|---|---|---|---|---|
| **viper-testnet-6** (live, TEST) | `viper-testnet-6` | [`viper-testnet-6/genesis.json`](viper-testnet-6/genesis.json) | `9ec296fa5544e2a337aa4ec8330c372a8b003f5eb03fca68e5d164750d337b8a` | 2026-11-30 |
| viper-testnet-5 (retired 2026-11-30) | `viper-testnet-5` | [`viper-testnet-5/genesis.json`](viper-testnet-5/genesis.json) | `182703d4e61226bfdfd79134f7061d3383b7afdeadd735804666786cb8ad2194` | 2026-11-28 — replaced by viper-testnet-6 with v0.4.0, which is not compatible with v0.3.0 (per-chain fork digest, transaction signatures re-verified on block import) |
| viper-testnet-4 (retired 2026-11-28) | `viper-testnet-4` | [`viper-testnet-4/genesis.json`](viper-testnet-4/genesis.json) | `46ccbb67781040e3fc62202742f99209d1491ac423d6ed1b33e303b47d983baf` | 2026-11-16 — replaced by viper-testnet-5 with v0.3.0, which switched the test coins on |
| viper-testnet-3 (retired 2026-11-16) | `viper-testnet-3` | [`viper-testnet-3.json`](viper-testnet-3.json) | `e28d5d67c7c52b48e017fd5df8a3a4b4242313fee8ac40a3e481aeb796fcd68d` | 2026-11-16 — **reset the same day**: the running chain's state could not be rebuilt from this genesis, so no node outside the operator's cluster could join |
| viper-testnet-2 (retired 2026-09-23) | `viper-testnet-2` | [`viper-testnet-2.json`](viper-testnet-2.json) | `69ccf1bfab72ec8a2009ee2987d9584a3c3a6bb2e626f843ca5d9199b07681e0` | 2026-08-25 |
| viper-testnet-1 | `viper-testnet-1` | [`viper-testnet-1.json`](viper-testnet-1.json) | `0f020abf40f7a589e1d7ea312a8f5607168df7c998cdde119202c93654cf8eaf` | 2026-08-25 — **retired the same day**: replaced by viper-testnet-2, whose genesis funds the operator's service accounts (notary) — nothing could be funded after genesis on a tokenless network |

## Join `viper-testnet-6`

**This is a test network.** It runs on test coins (smallest unit: venom): they have no value, are
not for sale and are not an offer of a crypto-asset; you get them from the faucet. The network may be
reset at any time, and a reset is a new chain id, a new genesis here and every balance gone.

```bash
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh | bash
```

or by hand: [`viper-testnet-6/full.json`](viper-testnet-6/full.json) is a complete `full` node config — set
`node_id`, run `pqcd wallet libp2p-init --node-config full.json` and `pqcd wallet kem-init --node-config full.json`, then `pqcd devnet-serve full.json`.
Details and the container path: [docs/validator-onboarding.md](../docs/validator-onboarding.md).

Public seed (the author's sentry; QUIC first, TCP/TLS 1.3 fallback; both negotiate X25519MLKEM768):

```
/dns4/boot1.pqchain.agwswebconsulting.it/udp/26656/quic-v1/p2p/12D3KooWKj6XR4qABBW1a5gsMowDMrbCkgQ89TxRhFiage1sqsF9
/dns4/boot1.pqchain.agwswebconsulting.it/tcp/26656/p2p/12D3KooWKj6XR4qABBW1a5gsMowDMrbCkgQ89TxRhFiage1sqsF9
```

API: `https://pqchain.agwswebconsulting.it/v1/` (reads are GET; signed transactions go to `POST /v1/txs`).
Faucet: `https://pqchain.agwswebconsulting.it/faucet` — `pqcd wallet faucet <keystore> --url https://pqchain.agwswebconsulting.it/faucet`; see
[docs/wallet-quickstart.md](../docs/wallet-quickstart.md).

| Parameter | Value |
|---|---|
| `chain_id_hex` | `76697065722d746573746e65742d36` |
| block time | 6000 ms |
| validators | 1 (proof of authority, operator-run) |
| signatures | ML-DSA-65 (FIPS 204); long-lived attestations add SLH-DSA (FIPS 205) |
| fork digest | `5b9eed9f` (`GET /v1/status`; `pqcd fork-digest full.json`) |
| faucet account | `91f7f529924ba7bfae3322d20e6b37f16732a08bc8be9e097f68080721070a97` (funded at genesis) |

A node must never be started against a genesis that does not match the published digest;
the join script checks it before anything else.
