# Genesis of a Viper PQ Chain network

How a network is born, from the ceremony to the first external node. Written for
`viper-testnet-7`; every other network follows the same steps with its own names.

## 0. What genesis fixes forever

- the **chain id** and, through it, every address (ADR-053 chain-id-bound derivation);
- the **validator set** at height 0 and its root (`genesis_validators_root`);
- the **fee parameters** and block time;
- the **genesis artefact** `genesis/<chain-id>.json` and its digest.

Policy P-COMPAT-001 (compatibility rules, ADR-052) binds in full from the first non-test network
onward: no reset, migrations only. `viper-testnet-7` is a test network, but it is not replaced
by a new genesis any more (ADR-075): a change of rules is scheduled at a block height and
registered in `UPGRADES.md`. The networks up to `viper-testnet-6` were rehearsal.

## 1. Prerequisites

- A Kubernetes cluster for the author's nodes (k3s is enough) with an ingress controller
  (Traefik ships with k3s) — or Linux hosts with systemd for the Ansible path.
- The release images on `ghcr.io/v1p3r4llbl4ck-86/{pqcd,viper-archival-sidecar}` at the
  tag you are launching (`v0.25.0` at the time of writing), or a local build.
- DNS you control for two names: the read API and the P2P seed.
- The pre-genesis gaps in [KNOWN-ISSUES.md §2](../../KNOWN-ISSUES.md) closed or accepted.

## 2. Ceremony

```sh
pqcd ceremony \
  --chain-id viper-testnet-7 \
  --validators 1 \
  --block-time-ms 6000 \
  --image-repository ghcr.io/v1p3r4llbl4ck-86 --image-tag v0.25.0 \
  --release-name pqchain --namespace pqchain \
  --output values-viper-testnet-7.json --secrets-output secrets-viper-testnet-7.yaml
```

`--service-account <label>:<public-key-hex>[:<balance venom>]` (repeatable) funds an operator
account at genesis. On a network built without `token_economics` (tokenless) do it now or
never: nothing can be funded after height 0 (that is why `viper-testnet-1` was retired on its
first day). On `viper-testnet-7`, which has test coins, accounts can also be opened later
(`pqcd wallet vault-create`, or the faucet; see `pqcd faucet-serve`). Get the key with `pqcd wallet import-seed …`
then `pqcd wallet public-key <keystore>`; the derived address is listed under
`_service_accounts` in the values file.

It produces:

- `values-viper-testnet-7.json` — Helm values: genesis inline, one `node.json` per role
  (validator, sentry ×2, full, rpc, archive, bootnode; the last three disabled), image
  coordinates, `_release_name` / `_namespace` (the chart refuses other names);
- `secrets-viper-testnet-7.yaml` — the validator consensus seed and one identity Secret per
  role (libp2p + ML-KEM salts); **keep it offline, `chmod 600`, back it up before install**.

The number of validators at genesis is the number of consensus seeds generated: with `1`
the network starts with one validator and admits others later (`viper-testnet-7` started so
and has four today) (ADR-069 topology: sentries front
it, everything else dials the sentries).

## 3. Install

```sh
kubectl create namespace pqchain
kubectl apply -n pqchain -f secrets-viper-testnet-7.yaml
helm install pqchain charts/viper-pq-chain -n pqchain -f values-viper-testnet-7.json
kubectl -n pqchain get pods -w          # validator-0, sentry-0/1, full-0
```

Verify before exposing anything:

```sh
kubectl -n pqchain exec pqchain-viper-pq-chain-pqcd-validator-0 -- \
  wget -qO- http://127.0.0.1:26657/v1/status      # height advancing every block_time_ms
kubectl -n pqchain logs pqchain-viper-pq-chain-pqcd-sentry-0 | grep -i 'cold-start\|dial'
kubectl -n pqchain exec pqchain-viper-pq-chain-pqcd-full-0 -- \
  wget -qO- http://127.0.0.1:26657/v1/status      # same height as the validator (±1)
```

A follower stuck at height 0 with `Failed to dial the requested peer` means the bootstrap
multiaddrs do not resolve: check the release name and namespace against the values file
(the chart guard catches a mismatch at render time).

## 4. Publish

1. Copy the genesis from the values file to `genesis/viper-testnet-7/genesis.json`, write its
   digest to `genesis/viper-testnet-7/genesis.sha256`, add a `full.json`, commit, and attach
   them to the GitHub Release of the launch tag.
2. DNS (Cloudflare):
   - `pqchain.<domain>` → the ingress (proxied): read API under `/v1/` (GET, plus `POST /v1/txs` to submit signed transactions; the status page lives on a separate site) and the faucet at `/faucet`;
   - `boot1.pqchain.<domain>` → the node host, **not proxied** (UDP+TCP 26656; the
     Cloudflare proxy does not carry it).
3. Open 26656/udp and 26656/tcp on the host firewall for the bootnode/sentry service only.
4. Announce: the chain id, the genesis digest, the bootstrap multiaddr
   (both `/dns4/boot1.pqchain.<domain>/udp/26656/quic-v1/p2p/<peer-id>` and `/dns4/boot1.pqchain.<domain>/tcp/26656/p2p/<peer-id>`, from `pqcd peer-id <pod-name>`
   with the role salt, or read it from the node's log line `local peer id`), and the
   validator admission path ([validator-onboarding.md](../validator-onboarding.md)).

## 5. First external node

An operator follows [RUNBOOK.md §11](RUNBOOK.md): `genesis/viper-testnet-7/full.json`, chain id and
anchor from the published genesis, `bootstrap_peers` = the announced multiaddr, own salts,
`pqcd devnet-serve`. Sync is reached when `/v1/status` reports the validator's height.

## 6. Retiring the previous deployment

The internal lab that ran on the same cluster is deleted after genesis, never before:
`helm uninstall <old-release> -n <old-namespace>` and the PVCs with it. Its chain id is
different; no data is carried over.
