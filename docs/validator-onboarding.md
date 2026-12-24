# Node and Validator Onboarding — `viper-testnet-7`

**Audience.** Operators who want to run a node of the public chain
`viper-testnet-7`, and operators who want to be admitted as validators.
**Status.** Live. `viper-testnet-7` is a **test network**. Its coins are
test coins: they have no value, cannot be bought or sold, are given out
for free by the faucet. Nothing here is an offer of a crypto-asset or an
investment. A release does not reset the network: rules change at a block
height ([UPGRADES.md](../UPGRADES.md)), and a node left on an old release
stops at the boundary and says so. No guarantees beyond that: it is run by
one operator, who runs all four of its validators.

**Fastest path (a `full` node on Linux x86_64 with glibc ≥ 2.31 — Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9 — with [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) installed — the script verifies the release signature before trusting any checksum):**

```bash
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh | bash
# or, as root, as a systemd service:
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh | sudo bash -s -- --systemd
```

**Tools the script needs.** On a minimal Debian/Ubuntu (e.g. the `ubuntu:24.04` image):

```bash
sudo apt-get update && sudo apt-get install -y curl ca-certificates jq python3
```

`cosign` is not in the Ubuntu archive: take the static binary from the Sigstore releases
and check it against the checksum list of the same release
([other ways to install it](https://docs.sigstore.dev/cosign/system_config/installation/)):

```bash
COSIGN_VERSION=v2.4.1   # or the latest release of github.com/sigstore/cosign
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-amd64"
curl -fsSLO "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign_checksums.txt"
grep ' cosign-linux-amd64$' cosign_checksums.txt | sha256sum -c -
sudo install -m 0755 cosign-linux-amd64 /usr/local/bin/cosign && cosign version
```

**Script options** (after `| bash -s --`): `--version vX.Y.Z` pins the release (default:
the latest one, read from the GitHub API); `--api-port PORT` sets the read API port, i.e.
the `api_listen_addr` field of `node.json` (default `127.0.0.1:26657`); `--p2p-port PORT`
sets the libp2p port, i.e. `libp2p.public_listen` (default `0.0.0.0:26656`, QUIC on udp and
TCP/TLS on tcp); `--dir`, `--systemd`, `--api-public`, `--skip-signature`: see
`join-testnet.sh --help`. The ports are written when `node.json` is created; on a node that
already has one, edit those two fields by hand. Example on a host where 26656/26657 are taken:

```bash
curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/join-testnet.sh \
  | bash -s -- --version v0.37.0 --api-port 27657 --p2p-port 27656
```

The script ends by suggesting to open the P2P port to the internet. That is for a `full`
node. If you then apply to be a **validator**, close it again: a validator dials out only
(`join-validator.sh` says so too).

**Container** (the image's entrypoint is `pqcd`):

```bash
mkdir -p ~/viper/data && cd ~/viper
curl -fsSLO https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/genesis/viper-testnet-7/full.json
# Edit only the node's own fields (a blanket sed on "node_id" would also rename the genesis
# validator and fork the node at block 1): a unique node_id, the per-node secret salts (without
# them the node's libp2p and ML-KEM keys would be derivable from its public node_id) and the API
# on all interfaces inside the container (the host publishes it on 127.0.0.1 only).
python3 - <<'PY'
import json, secrets, socket
c = json.load(open("full.json"))
c["node_id"] = f"full-{socket.gethostname()[:20]}-{secrets.token_hex(3)}"
c["devnet"]["libp2p_seed_salt_hex"] = secrets.token_hex(32)
c["devnet"]["kem_seed_salt_hex"] = secrets.token_hex(32)
c["api_listen_addr"] = "0.0.0.0:26657"
json.dump(c, open("full.json", "w"), indent=2)
PY
chmod 600 full.json
IMG=ghcr.io/v1p3r4llbl4ck-86/pqcd:v0.37.0
# runs as your user, so it can read the 600 config and write ./data
docker run -d --name viper-testnet --restart unless-stopped --user "$(id -u):$(id -g)" \
  -e VIPER_AUDIT_LOG_DIR=/var/lib/pqchain/data/audit \
  -p 26656:26656/udp -p 26656:26656/tcp -p 127.0.0.1:26657:26657 \
  -v "$PWD/full.json:/etc/pqchain/node.json:ro" -v "$PWD/data:/var/lib/pqchain/data" \
  $IMG devnet-serve /etc/pqchain/node.json
curl -s http://127.0.0.1:26657/v1/status
```

The rest of this guide is the manual path and the validator path.

**Companion documents.** `docs/operators/RUNBOOK.md` (day-two
operations), `docs/observability.md` (logs, metrics, audit log),
`configs/README.md` (config field reference), `specs/consensus.md`
(protocol rules), ADR-069 in `DECISIONS.md`
(node roles).

---

## 1. Who can run what

`viper-testnet-7` is a proof-of-authority network with **test coins**
(smallest unit: venom). The `token_economics` feature (the crate default)
is switched on in the public binary, so wallets, transfers, fees, the
fee market, account opening, validator bonds and slashing all work. The
coins have no value and the faucet gives them out for free; the network
is not reset, so balances stay. A build without the feature (`--no-default-features`)
exists for private or research deployments, but it computes a different
state root and cannot follow `viper-testnet-7`.

| Role (`devnet.role`) | Who | What it does |
|---|---|---|
| `full` | anyone | Validates every block, keeps recent history, serves the read API and accepts transactions. |
| `rpc` | anyone | A `full` node dedicated to the public HTTP API; scale it out behind a load balancer. |
| `archive` | anyone | A `full` node that keeps the whole history and feeds the archival sidecar; `snapshot-prune` refuses it. |
| `sentry` | validator operators | Dials the validator, relays gossip for it, never signs. Fronts the validator's private API. |
| `bootnode` | the chain operator (others may run their own) | DNS-stable seed, public P2P only, private API. |
| `validator` | operators admitted to the validator set | Signs votes and proposes blocks. Private API; sentries front it. |
| `single_node` | local development only | One-process chain, no P2P. Never use it on the public network. |

The validator set is **operator-run**: the author runs all four
validators, the sentry and the bootnode. Anyone can run `full`, `rpc`
and `archive` nodes without asking. Validators join by invitation of the
network's operator ([validator-invitation.md](validator-invitation.md));
§7 documents the mechanism. The old role names `producer` and
`follower` are still read as aliases of `validator` and `full` but are
never written; do not use them in new configs.

## 2. Prerequisites

- **Linux** x86-64 (systemd deployment via `deploy/ansible`, or the
  container image via the Helm chart `charts/viper-pq-chain`).
- **Rust 1.92.0** (pinned in `rust-toolchain.toml`) if you build from
  source; otherwise the published container image. The node crates are
  source-available under BUSL-1.1; running a node of a Viper PQ Chain
  network is within the Additional Use Grant (see `LICENSE.md`).
- **Ports**: `26656/udp` P2P over **QUIC** (the primary transport, on
  by default) and `26656/tcp` P2P over TCP/TLS 1.3 (the fallback), plus
  `26657/tcp` HTTP API. Open `26656` udp+tcp to the
  internet on `full`, `rpc`, `archive`, `bootnode`; open `26657` only on
  nodes that are meant to serve the public API (`full`, `rpc`,
  `archive`). A validator binds its API to `127.0.0.1` and its P2P
  listener to a network reachable only by its sentries.
- **Hardware**: 4 vCPU, 8 GB RAM, 100 GB SSD for a `full`/`rpc`/`sentry`
  node; `archive` nodes grow without bound; validators on a dedicated
  machine with a disciplined clock. Prefer authenticated time: `chrony`
  4.0 or later with NTS (RFC 8915) — `server <host> iburst nts` for at
  least three NTS servers, `authselectmode require`, `minsources 2`,
  outbound TCP 4460 open for the key exchange. `chronyc -N authdata`
  shows whether the sources are authenticated.
- The node stores its state in `<data_dir>/rocksdb`; the `chain_id_hex`
  is written into the store on first open and enforced on every later
  open, so a data directory can never be reused for another chain.

Build from source:

```bash
git clone https://github.com/v1p3r4llbl4ck-86/viper-pq-chain.git
cd viper-pq-chain
cargo build --release -p pqcd --features hybrid-kem-tls
install -m 0755 target/release/pqcd /usr/local/bin/pqcd
pqcd version
```

## 3. Join flow (every role)

1. **Pick your starting file.** For `viper-testnet-7` copy
   `genesis/viper-testnet-7/full.json` to `/etc/pqchain/node.json` (genesis
   constants and seeds already filled). For other roles or networks start from
   `configs/roles/<role>.json`. Each role file already carries the right
   `devnet.role`, listen field (`validator_listen`, `vfn_listen` or
   `public_listen`), API binding and `api.public_tx_submission` default
   for that role; the test
   `crates/pqcd/src/node/tests.rs::configs_roles_examples_match_their_role`
   keeps them consistent with the binary.
2. **Fill the chain constants from the published genesis.** The genesis
   publication for `viper-testnet-7` gives you `chain_id_hex`
   (`76697065722d746573746e65742d37`, the hex of the ASCII chain id),
   `anchor_prev_hash_hex`, `fee_params`, `devnet.block_time_ms`,
   `devnet.epoch_duration`, `devnet.unbonding_period` and the
   `devnet.validators[]` list (the genesis validator set: `node_id`,
   `address_hex`, `sig_alg_id`, `public_key_hex` — never a seed). Every
   non-`single_node` role needs `devnet.validators` filled: the node
   refuses to start without a validator set to verify commits against.
3. **Set your identity.** Choose a `node_id` (or export `VIPER_NODE_ID`,
   which overrides the file; the Helm chart sets it from the pod name)
   and generate the libp2p seed salt:

   ```bash
   pqcd wallet libp2p-init --node-config /etc/pqchain/node.json
   pqcd peer-id <node_id> --salt <devnet.libp2p_seed_salt_hex>
   ```

   The PeerId is deterministic from `node_id` and the salt. Without a
   salt it would be recomputable from the public `node_id`, so the salt
   is mandatory on the public network. Optionally run
   `pqcd wallet kem-init --node-config /etc/pqchain/node.json` to pin
   the ML-KEM-768 session seed as well.
4. **Bootstrap.** Put the published seed in `libp2p.bootstrap_peers`:

   ```json
   "bootstrap_peers": [
     "/dns4/boot1.pqchain.agwswebconsulting.it/udp/26656/quic-v1/p2p/QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn",
     "/dns4/boot1.pqchain.agwswebconsulting.it/tcp/26656/p2p/QmVYcGh2ynnpyUAAdzpbVQaCGAXah9CtwpvSfS9fN3o6tn"
   ]
   ```

   QUIC first, TCP second: libp2p tries them in order, so a network that
   drops UDP still gets in over TCP. If your node is reachable from the
   internet, also set `libp2p.external_addrs` to your public multiaddrs
   (e.g. `/ip4/<your IP>/udp/26656/quic-v1`) so peers learn an address
   they can dial back.

   The bootnode's PeerId is part of the genesis publication. Add other
   operators' `rpc`/`full` nodes as you learn them (the P2P layer wants
   8–16 diverse bootstrap peers and re-dials missing ones). Sentries
   dial their validator instead; the validator keeps `bootstrap_peers`
   empty and lets its sentries dial in.
5. **Start.**

   ```bash
   pqcd bootstrap /etc/pqchain/node.json     # one-shot: opens the store, prints BOOTSTRAP_OK + status
   pqcd devnet-serve /etc/pqchain/node.json  # the node runtime (systemd unit in deploy/ansible)
   ```

   `devnet-serve` is the runtime for every role despite its name.

## 4. Keys and keystores

Two different files are involved; do not confuse them.

**Operator wallet keystore** (`pqcd wallet`, crate `pqc-keystore`,
Apache-2.0). Every operator needs one; it holds an ML-DSA key pair and
derives your operator address. The consensus key of a validator is
this key.

```bash
mkdir -p /etc/pqchain && chmod 0750 /etc/pqchain
VIPER_PASSPHRASE='<strong passphrase>' \
  pqcd wallet create --alg ml-dsa-65 \
    --network viper-testnet-7 \
    --output /etc/pqchain/operator-keystore.json
pqcd wallet address    /etc/pqchain/operator-keystore.json   # hex + bech32m (vpt1… on testnets)
pqcd wallet public-key /etc/pqchain/operator-keystore.json
pqcd keystore verify   /etc/pqchain/operator-keystore.json
```

`wallet create` prints a 24-word mnemonic once; write it down offline.
`import-mnemonic` and `import-seed <hex>` recreate the same keystore.
The file is encrypted (Argon2id + XChaCha20-Poly1305) and written with
mode `0600`. Without `--output` it lands in `$HOME/.viper/keystore/`.
ML-DSA-65 is the default and the only algorithm accepted for consensus
signatures; ML-DSA-44 is allowed for transactions only.

**Node signing keystore** (`devnet.keystore_path`, default
`/var/lib/pqchain/keystore.json` in `configs/roles/validator.json`).
Only validators have it. Format (`crates/pqcd/src/keystore.rs`):

```json
{
  "validators": [
    {
      "address_hex": "<your operator address>",
      "sig_alg_id": 2,
      "commit_seed_hex": "<32-byte seed from: pqcd wallet export-seed /etc/pqchain/operator-keystore.json>",
      "archival_sk_hex": "<optional, 128-byte SLH-DSA-SHAKE-256s sk from: pqcd wallet archival-keygen --output-sk <file>>"
    }
  ]
}
```

The node re-reads this file when its mtime changes and cross-checks the
public key derived from `commit_seed_hex` against your on-chain
`consensus_pk`; a mismatch fails startup. The seed *is* the consensus
private key: `chmod 0600`, owned by the service user, never in a
config-management repository. `VIPER_KEYSTORE_PATH` overrides the path
at runtime so systemd `LoadCredentialEncrypted=` can supply it. Staged
key rotation (`pqcd wallet rotate-consensus-key`) adds a second entry
with `key_version: 2`; the PeerId rotates with
`pqcd wallet rotate-peer-id ... --in-place /etc/pqchain/node.json`.

## 5. First sync

On first start a node with libp2p enabled and non-empty
`bootstrap_peers` fetches a snapshot from a peer and tail-syncs from
there (`cold_start_from_libp2p_snapshot`). If that fails it falls back
to a full replay from genesis, which is slow but needs no trust in any
peer. A third path, `devnet.snapshot_source` (`host:port` of a node
serving the HTTP snapshot), is fatal on failure and meant for
controlled deployments.

You can also seed the store by hand from a snapshot you trust:

```bash
pqcd snapshot-export /etc/pqchain/node.json /var/tmp/viper-testnet-7.snap   # on a synced node
pqcd snapshot-import /etc/pqchain/node.json /var/tmp/viper-testnet-7.snap   # on the new node, stopped
```

Importing means trusting the snapshot source. Before recovery the node
runs the ADR-054 integrity audit on its store and refuses to start if
it fails ("recover via snapshot-import"). Expect the height to climb in
the journal (`journalctl -u pqcd -f`, events carry `block_hash=` and
`height=`); block finalisation appears in the audit log
(`/var/log/pqchain/audit/`, see `docs/observability.md`).

## 6. Verify you are in sync

```bash
curl -s http://127.0.0.1:26657/v1/status | jq
```

returns `height`, `chain_id`, `state_root`, `tip_hash`, `node_id`,
`base_fee`, `epoch_number` and `epoch_length_blocks`. Compare `height`
and `tip_hash` with the public read API
(`https://pqchain.agwswebconsulting.it/v1/status`, GET only) or with any other operator's `rpc` node: you are in sync when
your height stays within a block or two of theirs and the `tip_hash`
at a common height matches. Note that the `syncing` field is a
placeholder and is always `false`; use the height comparison, not that
flag. `GET /v1/validators` lists the validator
set with its `status`, and `/v1/metrics` exposes Prometheus counters.
(`/v1/network` exists only under `pqcd api-serve`, not on a running node.)

Run `pqcd status /etc/pqchain/node.json` when the node is stopped to
read the store directly.

**Index warnings at the first start of a node seeded from a snapshot.** Such a node does
not hold the blocks before the snapshot, so its two auxiliary indexes cannot be built by
reading them, and the first lines of the log may carry a warning:

- `evidence index: INCOMPLETE …` — from release 0.27.0 the node then seeds the evidence index
  from the proof that came with the snapshot, and the next line reads
  `evidence index: complete from genesis, seeded from a snapshot proof`. Nothing to do.
  Only if that line is missing (instead: `evidence index: seeding from a snapshot proof
  failed`) does `GET /v1/evidence` keep answering 503 on this node; the rest works.
- `list index: catching up from=1 to=<snapshot height>`, then `list index: INCOMPLETE — the
  list endpoints answer 503` and `list index: not available` with the reason `the chain store
  holds no block up to its tip`. This one does **not** resolve itself: the list index
  (`GET /v1/txs`, `GET /v1/attestations`) is built from the blocks in the store, and a store
  seeded from a snapshot holds none up to the snapshot height. Those two endpoints answer 503
  `LIST_INDEX_UNAVAILABLE` (and an incomplete index records nothing more) until you rebuild
  it: let the node sync some blocks past the snapshot, stop it, run
  `pqcd lists reindex <node.json>`, start it again. The rebuilt index starts at the first block
  from which the store is whole up to the tip, and every list says so in
  `meta.index.first_height`; transactions before it are not listed by this node (ask a node
  that holds them, e.g. the public API). Consensus, sync, `/v1/status` and every other
  endpoint are not affected.

## 7. Becoming a validator

What the code implements today (`crates/pqc-state/src/apply/validator.rs`,
`crates/pqc-state/src/store.rs`):

- The validator set lives in state, seeded at genesis from
  `devnet.validators[]` (status `Active`, `self_bond` 0) and read by
  consensus at every block. Membership changes take effect only at
  **epoch boundaries** (`height % epoch_duration == 0`).
- A `ValidatorRegister` transaction (`pqcd wallet register-validator
  <operator-keystore> --node <url> --node-id <name> --self-bond <n>
  [--peer-id <hex|@file>] [--archival-pk <hex|@file>]`) enters the
  validator with status `Candidate`. At the next activation height —
  a multiple of 60 blocks — candidates are activated in registration
  order, subject to the churn limit (one at a time while the active
  stake is small), and appear as `Active` in `GET /v1/validators`. The
  active set is capped at `VALIDATOR_MAX_ACTIVE_SET_SIZE = 24`. This is
  rules version 4 (ADR-078), in force on `viper-testnet-7` from block
  4 000; before it a registered validator was active at the next block.
- From rules version 4 `--self-bond` must be at least
  **1 000 000 000 000 venom**. The faucet gives 10 000 000 per request:
  the bond of a validator is coins the operator of the network sends to
  the candidate's account on purpose.
- `ValidatorRegister` debits `--self-bond` from the operator account.
  On `viper-testnet-7` a new operator opens its account with the faucet
  (`POST https://pqchain.agwswebconsulting.it/faucet`, see
  [wallet-quickstart.md](wallet-quickstart.md)), receives the bond from
  the network's operator, then registers with
  `pqcd wallet register-validator`. On a network built without
  `token_economics` there is no transfer, so the account must have been
  provisioned at genesis (`pqcd ceremony --genesis-balance`). The bond is
  made of test coins: it has no market value.
- Governance proposals (`specs/governance-module.md`) cannot change the
  validator set; the emergency `Reconfig` transaction described in
  `specs/consensus.md` is not implemented. Jailing and slashing are
  reachable only through equivocation evidence, which needs the
  `token_economics` feature (on in the `viper-testnet-7` build).

In practice, therefore, **admission is the chain operator's decision,
executed by the operator**: you send the operator your `node_id`, your
operator address, your consensus public key (`pqcd wallet public-key`)
and your validator's PeerId; the operator either includes you in the
genesis validator set at a ceremony, or provisions your operator account
and has you submit `register-validator`, and you become `Active` at the
next epoch boundary. No validator outside the operator was to be
admitted before the rules version that closes the weaknesses listed in
[SPEC-ACCOUNTABILITY-001 §8](../specs/validator-accountability.md) was in
force: that is rules version 7, in force on `viper-testnet-7` from block
16 600. **Admission is now open, by invitation**: you ask through the channel in
[validator-invitation.md](validator-invitation.md) (a GitHub issue opened with the
"Validator request" form, with `validator-request.txt` attached), and the network's
operator decides case by case. Run a `full` node first: it is the same binary, and the
operator will want to see it in sync before admitting you.

An operator who has been invited does all of this with
`scripts/join-validator.sh` (request, register, status, leave) on the
directory `scripts/join-testnet.sh` made; the plain-language version is
[validator-invitation.md](validator-invitation.md). That path puts the
validator behind the network's own sentry, dialling out only, without
sentries of its own: enough for a guest on a test network, not the
layout below.

Once admitted:

1. Switch to `configs/roles/validator.json`, keep `bootstrap_peers`
   empty, set `devnet.keystore_path` and `proposer_address_hex` (your
   operator address).
2. Run at least two `sentry` nodes on separate machines and networks;
   the validator's P2P listener must be reachable only by them. `pqcd`
   warns at boot if a validator role binds a public listener or enables
   `api.public_tx_submission`.
3. Confirm your status with `GET /v1/validators/<address>` and check
   that your `block_proposed` events appear in the audit log when you
   are the proposer.

### 7.1 A validator under the two-phase agreement (rules version 3)

On a network that has activated rules version 3 (ADR-077;
`viper-testnet-7` from block 2 500) a validator proposes, prevotes and precommits, and
keeps a record of what it signed. Three things follow for the operator.

- **One validator key per node.** A node that holds the keys of several
  active validators votes with the first and logs an error at every
  height.
- **`bft-signed.json`, `bft-locked-block.bin` and `bft-lock-prevotes.bin`
  in the data directory are part of the validator.** They hold the last
  `(height, round, step, block)` the validator signed, the block it is
  locked on, and the prevotes of the other validators that locked it
  (which it sends again when a height does not close). Do not
  delete them and never put back an older copy: a validator that forgets
  what it signed can sign the opposite, and two signatures at the same
  point of a height are a slashable fault. If the data directory is lost,
  start the validator on an empty one only after the network has moved
  past the height it last voted in.
- **A file that does not parse stops the validator from voting** (the
  node keeps following the chain and says so in the log at every block
  time). Repair or remove it only when you know what the validator last
  signed.

- **Two votes for the same height, round and step cost the bond.** A
  node that sees a validator sign two different votes writes the pair to
  `equivocation-evidence/` in its data directory and logs
  `EQUIVOCATION_DETECTED` with the file's path. Anybody with an account
  puts it on the chain:

  ```sh
  pqcd wallet submit-evidence wallet.json \
    --evidence <data_dir>/equivocation-evidence/<file>.cbor --node <url>
  ```

  The chain checks both signatures, takes 5% of the validator's bond and
  removes the validator for good. The usual cause is not malice: it is
  the same key running on two machines, or a data directory put back
  from a backup.

A network of several validators is generated with one node per
validator — `pqcd ceremony --validators N --validator-nodes-dir DIR
--validator-address HOST[:PORT]` (one address per validator, in order):
each `DIR/validator-N/node.json` holds that validator's signing seed and
no other. Set `data_dir`, keep the file secret, and start it with `pqcd
devnet-serve`.

A validator that is down does not stop the others as long as a quorum
(`2n/3 + 1`) is up: when its turn to propose comes they wait about three
seconds and the next validator proposes.

### 7.2 Hybrid signatures (rules versions 5 and 6, ADR-088)

On a network with rules versions 5 and 6 (`viper-testnet-7`: in force from blocks 13 600 and
15 100) a validator signs, from the second height, with its ML-DSA-65 consensus key **and** an ECDSA P-384 key. The second key is
derived from the seed the validator already has; it must be registered on chain between the
two heights (or at any time after the first, for a validator that joins later, before it can
be activated):

```
pqcd wallet register-classical-key <operator-keystore> --node <url>
pqcd wallet hybrid-status --node <url>          # every validator, ready or not
curl -s <your node>/v1/status | jq .hybrid.local  # can_sign must be true
```

A validator without a registered key at the second height is not penalised, but its node
refuses to sign (`HYBRID CONSENSUS: this validator CANNOT SIGN` in the log,
`hybrid.refusing_to_sign` in `/v1/status`) until the key is registered. The procedure for a
whole network is in [`UPGRADES.md`](../UPGRADES.md), "Hybrid signatures".

### 7.3 Release declarations (rules versions 10 and 11, ADR-098)

From rules version 10 a validator says on the chain which registered release it runs: the
attestation of the release folder by a release publisher (`GET /v1/release-publishers`) and the
object proof of its `pqcd` (`release-proofs/<tag>/pqcd.proof.json`). From rules version 11
only validators with a valid declaration vote: the quorum is still two thirds plus one of all
active validators, but the votes and commit signatures of the others are ignored. A node also
refuses to sign with a binary it did not declare.

**Declaring.** A validator node does it by itself: at start, from rules version 10, when its
validator has no valid declaration of the binary it runs, it downloads the proof of its own
version, checks that it is about the running binary and puts the transaction in its own
mempool, signed with the key of the node keystore (the consensus key is the operator account's
key, §4); its API need not accept transactions. The log says
`release declaration: DECLARE_OK` or, with WARN, why not. By hand, or from another machine:

```
pqcd release declare /etc/pqchain/node.json --dry-run   # what would be declared
pqcd release declare /etc/pqchain/node.json --node <url of a node that accepts transactions>
                                                        # DECLARE_OK <tx hash>
pqcd release declare /etc/pqchain/node.json --proof pqcd.proof.json --node <url>
curl -s <your node>/v1/validators/<address> | jq '.data | {release_attestation_id, release_binary_imprint, release_valid}'
```

The command refuses a proof whose binary is not the running `pqcd` (another version, a build of
your own): a validator declares only what it runs. Debug builds and `VIPER_RELEASE_CHECK=off`
do not declare by themselves; run the command.

**On an upgrade:** install the new release and restart. The node declares the new binary at
start and signs again a block or two later; until then the old declaration names another
imprint and the node logs `CANNOT SIGN: this validator declared the binary … and runs …`. With
four validators and a quorum of three, upgrade one at a time.

**On a revocation:** when the publisher revokes a release, a declaration of it keeps counting
for 1 440 blocks. Install the release that replaces it and restart within that window; after it
the node logs `CANNOT SIGN: the release this validator declared … no longer counts` and the
validator does not vote until it declares a valid release. Nothing is slashed.

A validator without a valid declaration from rules version 11 is not penalised; its node follows
the chain and logs `CANNOT SIGN` once per reason. If more than a third of the active validators
have none, the chain stops until they declare.

## 8. Leaving

- `full`, `rpc`, `archive`, `bootnode`, `sentry`: stop the process. No
  on-chain action is needed. Keep the data directory if you may come
  back; delete it otherwise. A `bootnode` listed in the genesis
  publication should be announced before it goes away.
- `validator`: tell the operator first, because a missing validator
  leaves the network one less to spare until another joins. Then
  `pqcd wallet exit-validator <operator-keystore> --node <url>` (from
  v0.22.0; `scripts/join-validator.sh leave` does the same). The
  transaction is `ValidatorExit` (`MsgType 0x0401`, empty payload). It
  moves you to `Unbonding` in the block that includes it, and an
  unbonding validator is out of the active set at once: the node may be
  stopped. The bond stays locked, and can still be slashed for a double
  vote signed earlier, until the record becomes `Exited`: 201 602 blocks
  after the exit under rules version 7 (120 up to version 6; compile-time
  constants, the `devnet.unbonding_period` field is not consulted). It is
  then credited to the operator account. The transaction is rejected if
  it would empty the active set. Destroy the node keystore only after
  the node has been stopped for good.

## 9. Troubleshooting

| Symptom | Cause / action |
|---|---|
| Node starts as a one-process chain | `devnet.role` missing: it defaults to `single_node`. Set it. |
| `role requires a validator set` at start | `devnet.validators` empty on a non-`single_node` role. Fill it from the genesis publication. |
| `chain_id` mismatch on open | Data directory belongs to another chain. Use a fresh `data_dir`. |
| No peers, height stuck at 0 | `bootstrap_peers` empty or without `/p2p/<PeerId>`; port `26656` closed; `/dns4` name not resolving. |
| `commit_seed_hex does not match public_key_hex` | Wrong seed in the node keystore for that `address_hex`. Re-export from the operator keystore. |
| Registered but still `Candidate` | Wait for the next epoch boundary; if the churn limit is full you activate at the following one. |
| `TokenEconomicsDisabled` in a response | The node was built with `--no-default-features`: transfers and evidence transactions do not exist in that build. Use the default-features build to follow `viper-testnet-7`. |
