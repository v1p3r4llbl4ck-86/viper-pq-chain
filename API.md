# API

## Status

**Implementation status**: 2026-08-24, public-release branch. `pqcd`
serves two HTTP routers on port 26657:

- `pqcd devnet-serve <node.json>` — the node runtime. This is what every
  role (`validator`, `sentry`, `full`, `rpc`, `archive`, `bootnode`,
  `single_node`) runs, and the router in `crates/pqcd/src/devnet.rs` is
  the public API surface of the network.
- `pqcd api-serve <node.json> [addr]` — a read-only server over the
  persisted chain (`crates/pqcd/src/api.rs`), for offline inspection of a
  data directory. It overlaps with the runtime router but is not
  identical.

On the public test network `viper-testnet-7` the API of the author's full node is
served at `https://pqchain.agwswebconsulting.it/v1/` (read routes are GET; `POST /v1/txs`
submits a signed transaction; rate limited to 150 requests per 10 s per IP). Test coins come
from the faucet at `https://pqchain.agwswebconsulting.it/faucet` (`GET` for info, `POST` with
`{"public_key_hex": "<hex>"}` to open the account and receive 10,000,000 venom; one request per
address and per client IP every 24 hours); see [docs/wallet-quickstart.md](docs/wallet-quickstart.md).
You can also run your own node (`scripts/join-testnet.sh`).

Four configuration flags in the `api` section of `node.json` gate parts
of the runtime surface (`crates/pqcd/src/node.rs`, `ApiConfig`):

| Flag | Gates | Default in code | In `configs/roles/*.json` |
|---|---|---|---|
| `public_tx_submission` | `POST /v1/txs` | `true` | `true` for `full`, `rpc`, `sentry`, `archive`; `false` for `validator`, `bootnode` (and `single_node` by role default) |
| `expose_token_state` | `/v1/accounts/{address}`, `/v1/accounts/{address}/attestations`, `/v1/fee-market`; also `GET /v1/evidence/{id}` (403 when off: the file carries the attester's account leaf) and the two fee parameters of `/v1/governance/parameters` | `true` | `true` in the `full`, `rpc`, `sentry` and `archive` role configs; `false` for `validator` and `bootnode` |
| `expose_notary_routes` | `/api/credentials/*`, `/api/proofs/*` | `true` | `false` in every role config (the notary is a separate, private deployment) |
| `expose_peer_addresses` | `GET /v1/peers` | `false` | `false` in every role config; off by default and blocked on the public host |

The startup config lint reports a validator or bootnode that turns
`public_tx_submission` on (ADR-069). `/internal/metrics` and
`/internal/p2p/*` exist for cluster-internal use only and are **not part
of the public surface**; do not expose them.

## Implemented endpoints

Runtime router (`pqcd devnet-serve`), always on:

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/status` | chain id, height, tip hash, state root, base fee |
| GET | `/v1/blocks/{height}` | finalized block by height |
| GET | `/v1/txs/{hash}` | finalized transaction lookup |
| GET | `/v1/txs` | finalized transactions, latest first, paged (from v0.16.0; needs the list index) |
| GET | `/v1/attestations` | attestations, latest first, paged (from v0.16.0; needs the list index) |
| GET | `/v1/anchors/{anchor_id}` | proof anchor; the same answer as `/v1/proofs/{anchor_id}` (from v0.16.0) |
| GET | `/v1/governance/parameters` | what governance can change, at the tip (from v0.16.0) |
| GET | `/v1/attestations/{id}` | finalized attestation record |
| GET | `/v1/evidence/{attestation_id}` | evidence file of an attestation, verifiable offline (node runtime only; 403 on a node with `expose_token_state` off) |
| GET | `/v1/light-client/attestations/latest` | the most recent header signed by a quorum of its sync committee, with the signatures (node runtime only; from v0.20.0) |
| GET | `/v1/light-client/attestations/{height}` | the sync-committee signatures the node holds for the header at `height`, quorum or not (last 128 heights) |
| GET | `/v/{attestation_id}` | HTML: the verification page a printed QR opens ([specs/print-qr.md](specs/print-qr.md)) (node runtime only) |
| GET | `/explorer` | HTML: the block explorer of this node (ADR-102): blocks, transactions, accounts, attestations, validators, proposals, read from `/v1/*` here (node runtime only) |
| GET | `/v1/events` | Server-Sent Events: a `block` event for each committed block, a `tx` event for each of its transactions; filters `types`, `sender`, `tx`; resume with `Last-Event-ID` (ADR-103, from v0.33.0) |
| GET | `/v1/ws` | WebSocket: the same stream as `/v1/events`, one JSON message per event (ADR-103, from v0.33.0) |
| GET | `/v1/proofs/{anchor_id}` | proof anchor (`anchor_id` = tx hash hex) |
| GET | `/v1/validators` | validator set with `peer_id_hex` and the release declaration (`release_*`, TASK-271) |
| GET | `/v1/validators/{address}` | one validator, with its release declaration |
| GET | `/v1/release-publishers` | accounts whose attestation of a release folder registers a release (node runtime only; TASK-271) |
| GET | `/v1/algorithms` | algorithm registry |
| GET | `/v1/algorithms/{alg_id}` | one registry entry |
| GET | `/v1/governance/proposals` | proposals list |
| GET | `/v1/governance/proposals/{proposal_id}` | proposal detail |
| GET | `/v1/governance/proposals/{proposal_id}/votes` | votes on a proposal |
| GET | `/v1/archival/records` | archival overlay records (ADR-045) |
| GET | `/v1/archival/records/{epoch}` | archival record for one epoch |
| GET | `/v1/metrics` | Prometheus text format |
| GET | `/api/health` | health, height, uptime |
| GET | `/openapi.yaml` | OpenAPI 3.0 document |
| GET | `/docs` | Swagger UI (served by the node; not exposed on the public host) |

Runtime router, gated by the flags above:

| Method | Path | Flag |
|---|---|---|
| POST | `/v1/txs` | `public_tx_submission` |
| GET | `/v1/accounts/{address}` | `expose_token_state` |
| GET | `/v1/accounts/{address}/attestations` | `expose_token_state` |
| GET | `/v1/fee-market` | `expose_token_state` |
| POST | `/api/credentials/issue` | `expose_notary_routes` |
| GET | `/api/credentials/{id}` | `expose_notary_routes` |
| POST | `/api/proofs/anchor` | `expose_notary_routes` |
| GET | `/api/proofs/{id}` | `expose_notary_routes` |
| GET | `/v1/peers` | `expose_peer_addresses` |

Read-only router (`pqcd api-serve`):

| Method | Path |
|---|---|
| GET | `/v1/network` |
| GET | `/v1/blocks/latest` |
| GET | `/v1/txs/{hash}` |
| GET | `/v1/accounts/{address}` |
| GET | `/v1/attestations/{id}` |
| GET | `/v1/proofs/{anchor_id}` |
| GET | `/v1/governance/receipts/{proposal_id}` |

Every route specified below has a route in the node runtime since v0.16.0
(`KNOWN-ISSUES.md` D-07, closed). `GET /v1/network` and
`GET /v1/governance/receipts/{proposal_id}` exist only on the read-only router
(`pqcd api-serve`). `GET /v1/blocks/latest` is served by a running node
(`pqcd devnet-serve`) since v0.4.1.

### GET /v1/status

Returns the current node status including chain identity, block position, and AIMD adaptive base fee.

```json
{
  "node_id": "string",
  "chain_id": "hex-string",
  "fork_digest": "8-hex-chars",
  "height": 1,
  "tip_hash": "64-hex-chars",
  "state_root": "64-hex-chars",
  "base_fee": 100
}
```

`base_fee` is the current AIMD adaptive base fee in venom (SPEC-FEE-002). Zero until the first block is committed.

`fork_digest` is the signing-domain prefix of this chain (SPEC-TX-001 §6): four bytes derived from the genesis validator set, different on every network. A client needs it to sign anything the node will accept; `pqcd wallet` reads it from here. Published since v0.4.0, also by `GET /v1/network`.

**Hybrid signatures (since v0.16.0, ADR-088).** `GET /v1/status` carries a `hybrid` object: who can sign once consensus signatures are composite (rules version 6), read from the state at the tip.

```json
"hybrid": {
  "active": false,
  "since_height": null,
  "activation_height": 31000,
  "classical_keys_accepted": true,
  "validators": [
    { "operator": "64-hex-chars", "node_id": "validator-1",
      "classical_key_registered": true, "classical_pk": "194-hex-chars",
      "registered_at_height": 30120, "ready": true }
  ],
  "active_validators": 4,
  "ready_validators": 4,
  "quorum": 3,
  "quorum_ready": true,
  "local": [
    { "operator": "64-hex-chars", "classical_key_registered": true,
      "keystore_holds_classical_key": true, "can_sign": true, "reason": null }
  ],
  "refusing_to_sign": false
}
```

- `active`: the next block is built under rules version 6 or later; `since_height`: its first height on this chain, null before; `activation_height`: the height rules version 6 is scheduled at, null when it is not scheduled.
- `classical_keys_accepted`: rules version 5 is in force, `ValidatorRegisterClassicalKey` is valid.
- `validators`: the active validators, in address order. `ready` is true when the validator has a classical key and an ML-DSA-65 consensus key. `quorum` is the number of signatures a block needs; `quorum_ready` is `ready_validators ≥ quorum`. **A network must not reach `activation_height` with `quorum_ready` false.**
- `local`: the validators this node signs for (empty on a node that is not a validator). `can_sign` is false when the key is not registered or the node's keystore does not hold its seed; `reason` then says which, and what to run.
- `refusing_to_sign`: rules version 6 is in force and at least one local validator cannot sign. The node follows the chain and logs an error at every height.

`pqcd wallet hybrid-status --node <url>` prints this as a table and exits 1 when `quorum_ready` is false or the node is refusing to sign. `GET /v1/validators/{address}` carries `classical_pk_hex` (null without a key); `GET /v1/accounts/{address}` carries `public_key` (hex) in each entry of `key_list`.

### GET /v1/fee-market

Returns the current AIMD adaptive fee market state (SPEC-FEE-002).

```json
{
  "base_fee": 100,
  "block_gas_limit": 10000000,
  "burn_rate_bps": 0,
  "target_utilization_bps": 5000,
  "fee_params": {
    "base_fee": 100,
    "byte_fee": 1,
    "sigverify_fee_v_a": 500,
    "sigverify_fee_v_b": 1000,
    "sigverify_fee_v_c": 58000,
    "exec_fee_per_gas": 10,
    "base_fee_dynamic": 0
  }
}
```

`fee_params` (since v0.4.0, runtime router) is what a client needs to compute a fee before signing: the price per byte of the encoded transaction, per signature class (V-A reduced, V-B ML-DSA, V-C SLH-DSA) and per unit of gas. `required fee = effective base fee + byte_fee × bytes + sigverify(class) + exec_fee_per_gas × gas_limit`; `attestation_create_lt` adds one V-C for its co-signature.

`base_fee` is in venom. `block_gas_limit` is the per-block gas ceiling. `burn_rate_bps` is the fraction of fees burned (0 in Phase 8; activated by governance). `target_utilization_bps` is the 50% AIMD target (fixed).

### GET /v1/network

**Implemented**: yes, on the read-only router (`pqcd api-serve`) only; the runtime router exposes the same fields through `GET /v1/status`.

Returns chain identity and latest committed block position.

```json
{
  "chain_id": "hex-string",
  "height": 1,
  "tip_hash": "64-hex-chars",
  "state_root": "64-hex-chars",
  "recovery_source": "full_replay | trusted_checkpoint"
}
```

### GET /v1/blocks/latest

Returns the most recently committed block header.

```json
{
  "height": 1,
  "hash": "64-hex-chars",
  "prev_hash": "64-hex-chars",
  "state_root": "64-hex-chars",
  "tx_root": "64-hex-chars",
  "timestamp": 1710000000,
  "tx_count": 1
}
```

Returns `404` if no blocks have been committed yet.

### GET /v1/txs/{hash}

Looks up a finalized transaction by its SHAKE-256 hash (hex-encoded, 64 chars).

```json
{
  "hash": "64-hex-chars",
  "block_height": 1,
  "sender": "64-hex-chars",
  "msg_type": "TokenTransfer",
  "nonce": 0,
  "fee": 100,
  "fee_tip": 0,
  "status": "finalized"
}
```

Returns `400` for malformed hash, `404` if not found.

### GET /v1/accounts/{address}

Returns account state by address (hex-encoded 32-byte address, 64 chars).

```json
{
  "address": "64-hex-chars",
  "balance": 49900,
  "nonce": 2,
  "tx_pending": false,
  "keys": 1,
  "key_list": [
    { "alg_id": 2, "key_version": 1, "valid_from_height": 0, "status": "active", "allowed_tx_types": 4294967295 }
  ]
}
```

`keys` is the number of keys on the account; `0` means a keyless account (it can receive
funds but cannot sign, see ADR-073). `key_list` (since v0.4.0) describes each key — algorithm,
version, activation height, status, permission mask — without the key material: a wallet reads
it to pick the next free `key_version` and to find its SLH-DSA co-signing key (ADR-074). `tx_pending`
(since v0.20.0) is `true` while this node holds a transaction of the account that waits for a block
under the account's current nonce: a second transaction signed with the same nonce would take its
place or lose to it, so a wallet waits until it is `false` (`pqcd wallet` does). It says nothing
about which transaction waits. Returns `400` for malformed address, `404` if not found.

### GET /v1/evidence/{attestation_id}

The evidence file of an attestation (`viper-evidence-v1`, [specs/evidence.md](specs/evidence.md)): the transaction, its block and the validators' signatures on it, every change of the validator set since genesis, and the attester's account and the attestation record proven against the state root of the tip. It can be checked with no node: `pqcd evidence verify <file>`. Served by the node runtime (`pqcd devnet-serve`) only; `pqcd api-serve` has no validator-set history and does not have the route.

| Status | Body | When |
|---|---|---|
| 200 | the evidence file | |
| 400 | `{"error": "attestation_id must be 64 hex chars"}` | malformed id |
| 404 | `{"error": "NOT_FOUND", "attestation_id": ...}` | no such attestation (also on a node that cannot build evidence) |
| 403 | `{"error": "TOKEN_STATE_HIDDEN", "message": ...}` | the node has `api.expose_token_state` off (from v0.16.0). An evidence file proves the attester's keys with the whole account leaf, balance and nonce included, and a leaf cannot be cut without breaking the proof: ask a node that exposes token state |
| 429 | `{"error": "RATE_LIMITED", "message": ...}` | per-IP limit, the counter of `POST /v1/txs` (`rate_limit` in `node.json`) |
| 503 | `{"error": "EVIDENCE_UNAVAILABLE", "message": ...}` | the node's validator-set history does not reach back to genesis (run `pqcd evidence reindex <node.json>` with the node stopped, or, on a node that started from a snapshot, `pqcd evidence seed <node.json> --proof <file>`), is a block behind (ask again), or a block it needs was pruned |
| 500 | `{"error": "EVIDENCE_INCONSISTENT", "message": ...}` | state, chain store and index disagree; nothing is served |

The state block of the file is the tip at the time of the request: the status in it is as of that block. `GET /v1/status` carries `evidence: { available, index_contiguous_from_genesis, index_height, validator_set_changes, gap_reason }`.

**External anchors** (optional; switched off on `viper-testnet-7`, whose evidence files carry none). When the node has anchored the window of the attestation's block outside the chain (ADR-081), the file has an `anchors` object: `{ first_height, last_height, path, ots: [{ calendar, proof }], tsa: [{ url, token }] }` — the window, the Merkle path from the block to the window root, OpenTimestamps proofs (standard `.ots` bytes, hex) and RFC 3161 time-stamps (DER, hex). A window is anchored after its last block and an OpenTimestamps proof completes hours later, so the section appears, and improves, over time: ask again. `GET /v1/status` carries `anchors: { enabled, window_blocks, windows, last_window: { first_height, last_height } | null, ots_pending, ots_complete, tsa_tokens, last_run_unix, last_error }`; the three counts are null on a node that does not anchor. These are not the on-chain proof anchors of `/v1/proofs/{anchor_id}`.

### GET /v1/light-client/attestations/latest, /v1/light-client/attestations/{height}

Headers for light clients (SPEC-LIGHT-CLIENT-001, ADR-094; from v0.20.0, node runtime only). After every block each validator signs the block's compact header; the node verifies the signatures that reach it on gossip, keeps them for the last 128 heights and hands them out as one attestation. `latest` is the highest header for which it holds a quorum; `{height}` is whatever it holds for that height, which may still be short of the quorum for the newest block.

```json
{
  "height": 17456,
  "epoch": 174,
  "fork_digest": "49a43db8",
  "header_root": "64-hex-chars",
  "header": { "header_version": 7, "height": 17456, "prev_hash": "…", "state_root": "…", "tx_root": "…", "extension_root": "…", "epoch": 174 },
  "committee": [ { "committee_index": 0, "alg_id": 48, "public_key": "hex" } ],
  "quorum": 3,
  "signatures": 4,
  "has_quorum": true,
  "attestation": "hex of the CBOR attestation (SPEC-LIGHT-CLIENT-001 §4.3)"
}
```

`quorum` is all the committee but the `f` a BFT set of that size tolerates (3 of 4, 11 of 16). The header, the committee and the attestation are checked together with `pqc_light_client::verify_quorum`. **The committee keys are the ones this node reads in its own state**: the check proves that those keys signed that header, so a client compares them with keys it already trusts (KNOWN-ISSUES D-06). The signatures are kept in memory: after a restart the node answers 404 until the next blocks. `404` when nothing is kept for the height, or no header has a quorum yet.

### GET /v1/events, GET /v1/ws

The real-time API (ADR-103; from v0.33.0). Both endpoints carry the same stream: for every block the node commits, in height order and without gaps, a `block` event and then one `tx` event per transaction of the block. `/v1/events` speaks Server-Sent Events (`text/event-stream`); `/v1/ws` speaks WebSocket and sends one JSON text message per event. Served by the node runtime only.

```
event: block
data: {"height":1201,"block_hash":"…","proposer":"…","timestamp":1766400000,"tx_count":1,"tx_hashes":["…"],"rules_version":12}

event: tx
id: 1201
data: {"tx_hash":"…","block_height":1201,"tx_index":0,"sender":"…","msg_type":3,"op_type":"TokenTransfer"}
```

On the WebSocket the same events read `{"event":"block","id":null,"data":{…}}`. The `id` (SSE `id:` line) is the block height and is set on the last event of each block, so a client that resumes from it misses nothing.

| Query parameter | Meaning |
|---|---|
| `types=block,tx` | which events to send; default both |
| `sender=<64 hex>` | only `tx` events of this sender (block events are not filtered by it) |
| `tx=<64 hex>` | only the `tx` event of this transaction, when it is included; the stream then goes on |
| `from_height=<n>` | replay from height `n`, at most 100 blocks behind the tip, then go live |

Header `Last-Event-ID: <height>` (sent by browsers on reconnect) resumes at the next height and wins over `from_height`. Any other parameter, a malformed value or a resume point more than 100 blocks back answers `400` with `INVALID_QUERY`.

Limits: 256 streams per node and 4 per client address (the address is derived as for the rate limit, `rate_limit.client_ip_header`); beyond that `429` with `RATE_LIMITED`. A heartbeat every 15 s: an SSE comment, a WebSocket ping. A client that falls more than 256 blocks behind receives `event: lagged` with `{"missed": <n>}`: on SSE the stream then ends (reconnect with `Last-Event-ID`), on WebSocket it goes on with the next block. A WebSocket client need send nothing; a message larger than 1 KiB closes the connection, anything smaller is ignored.

```bash
curl -N 'https://node.example/v1/events?types=block'
curl -N -H 'Last-Event-ID: 1200' 'https://node.example/v1/events'
curl -N "https://node.example/v1/events?types=tx&tx=$TX_HASH"
websocat 'wss://node.example/v1/ws?types=tx&sender=<64 hex>'
```

A reverse proxy in front of the node must not buffer `/v1/events` (nginx: `proxy_buffering off`) and must pass the WebSocket upgrade for `/v1/ws`.

### GET /v/{attestation_id}

The page a QR on a printed document opens ([specs/print-qr.md](specs/print-qr.md), ADR-084; from v0.15.0). **HTML, not JSON**: one self-contained document, Italian or English by `Accept-Language`. The address a QR carries is `/v/<attestation id>?d=<document digest>[&a=<alg>][&p=<batch path>]`; the query is read by the page in the browser, never by the node. The page fetches `GET /v1/evidence/{attestation_id}` from the same origin, compares the digest with the attestation (hashes only: it verifies no signature and says so), and compares a file the reader chooses, hashed in the browser and never uploaded.

| Status | Body | When |
|---|---|---|
| 200 | the page | the attestation is in the state |
| 400 | a page that says so | the id is not 64 hex characters |
| 404 | a page that says so | no such attestation |

Headers of every answer: `Content-Security-Policy: default-src 'none'; script-src 'sha256-…'; style-src 'sha256-…'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` (the hashes of the one script and the one style inside the page; no `unsafe-inline`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `Vary: Accept-Language`. No cookie. The route reads one record and is not rate limited; the evidence request the page makes is. A reverse proxy that routes by path must send the prefix `/v/` to the node as it does `/v1/`, and must not rewrite the body or add a policy of its own. Served by the node runtime only. Offline counterpart: `pqcd print check <address> [--file <copy>]`.

### GET /v1/attestations/{id}

Returns a finalized attestation record by attestation id (`tx_hash` of the original `attestation_create`).
`pqcd release verify` reads it to tell whether the attestation of a release is still active and has no successor ([ADR-097](DECISIONS.md), [docs/reproducible-builds.md](docs/reproducible-builds.md#registered-on-the-chain)).

```json
{
  "attestation_id": "64-hex-chars",
  "attester": "64-hex-chars",
  "status": "active",
  "attestation_type": 2,
  "attestation_type_name": "document_notarization",
  "subject": "64-hex-chars",
  "content_hash": "64-hex-chars",
  "schema_id": "64-hex-chars",
  "metadata_hash": "64-hex-chars",
  "anchor_height": 1,
  "expires_at_height": 50,
  "revocation": null
}
```

A long-lived attestation (`attestation_create_lt`, SPEC-OPS-001 §6.4) carries one more object; `content_hash` is then an index value derived from the fingerprint, and the evidence is `long_term.fingerprint`:

```json
  "long_term": {
    "fingerprint_alg": "sha3-384",
    "fingerprint": "96-hex-chars",
    "sig_alg_id": 2,
    "sig_key_version": 1,
    "cosig_alg_id": 33,
    "cosig_key_version": 2
  }
```

The two signatures are in the transaction itself (`GET /v1/txs/{attestation_id}`), which the attestation id is the hash of.

Returns `400` for malformed attestation id, `404` if not found.

---

### GET /v1/proofs/{anchor_id}

Returns a finalized proof anchor record by anchor id (`tx_hash` of the `proof_anchor` transaction, 64-hex-char string).

```json
{
  "data": {
    "anchor_id": "64-hex-chars",
    "claimer": "64-hex-chars",
    "claim_type": 1,
    "claim_type_name": "ownership",
    "asset_id_hash": "64-hex-chars",
    "proof_hash": "64-hex-chars",
    "schema_id": null,
    "anchor_height": 3
  }
}
```

`claim_type_name` values: `"ownership"` (0x0001), `"custody"` (0x0002), `"asset_metadata"` (0x0003); `null` for unrecognized values (cannot occur for Phase 1 valid anchors).

Returns `400` with code `INVALID_ANCHOR_ID` for malformed anchor ids. Returns `404` with code `PROOF_ANCHOR_NOT_FOUND` if not found.

---

## Service API Endpoints

These endpoints provide business-friendly access to on-chain data and convenience wrappers for building transactions. They are served alongside the core `/v1/` endpoints on the same API port. `/api/health` is always on; the `/api/credentials/*` and `/api/proofs/*` wrappers are gated by `api.expose_notary_routes`, which every reference role config sets to `false` because the notary service is deployed separately.

### GET /api/health

Returns node health status, chain height, and uptime.

```json
{
  "status": "ok",
  "chain_height": 1234,
  "node_id": "devnet-node-1",
  "uptime_seconds": 86400
}
```

---

### POST /api/credentials/issue

Convenience endpoint that validates credential issuance parameters and returns a structured response describing the `attestation_create` transaction that would be built.

**Request body**:

```json
{
  "issuer_address": "64-hex-chars",
  "subject": "64-hex-chars",
  "credential_type": "diploma",
  "content_hash": "64-hex-chars",
  "schema_id": "edu-diploma-v1"
}
```

**Response**:

```json
{
  "status": "accepted",
  "credential_id": "64-hex-chars",
  "msg_type": "attestation_create",
  "verify_url": "/api/credentials/<id>"
}
```

Returns `400` with code `INVALID_INPUT` for malformed fields.

---

### GET /api/credentials/{id}

Business-friendly wrapper around `/v1/attestations/{id}`. Returns credential-oriented field names.

```json
{
  "credential_id": "64-hex-chars",
  "issuer": "64-hex-chars",
  "subject": "64-hex-chars",
  "credential_type": "document_notarization",
  "issued_at_block": 123,
  "status": "active",
  "content_hash": "64-hex-chars",
  "verify_url": "/api/credentials/<id>"
}
```

Returns `400` for malformed id, `404` if not found.

---

### POST /api/proofs/anchor

Convenience endpoint that validates proof anchoring parameters and returns a structured response describing the `proof_anchor` transaction that would be built.

**Request body**:

```json
{
  "owner_address": "64-hex-chars",
  "claim_type": "ownership",
  "document_hash": "64-hex-chars",
  "proof_hash": "64-hex-chars"
}
```

**Response**:

```json
{
  "status": "accepted",
  "proof_id": "64-hex-chars",
  "msg_type": "proof_anchor",
  "verify_url": "/api/proofs/<id>"
}
```

Returns `400` with code `INVALID_INPUT` for malformed fields.

---

### GET /api/proofs/{id}

Business-friendly wrapper around `/v1/proofs/{anchor_id}`. Returns proof-oriented field names.

```json
{
  "proof_id": "64-hex-chars",
  "owner": "64-hex-chars",
  "claim_type": "ownership",
  "document_hash": "64-hex-chars",
  "proof_hash": "64-hex-chars",
  "anchored_at_block": 456,
  "status": "anchored",
  "verify_url": "/api/proofs/<id>"
}
```

Returns `400` for malformed id, `404` if not found.

---

### GET /openapi.yaml

Serves the OpenAPI 3.0 specification as YAML. Content-type: `text/yaml`.

### GET /docs

Serves the Swagger UI interactive documentation page. Content-type: `text/html`. Not exposed on the public host.

### GET /v1/peers

Connected peers with the IP address of their connection and the transport. Registered only when `api.expose_peer_addresses` is `true` (default `false`); otherwise `404`. It is meant for a seed node whose API is internal, so a status page can draw an approximate map of the network. It is never exposed publicly: the public ingress blocks it and `https://pqchain.agwswebconsulting.it` does not serve it.

```json
{
  "count": 1,
  "peers": [
    { "peer_id": "12D3KooW…", "ip": "203.0.113.7", "transport": "quic" }
  ]
}
```

`ip` may be `null`; `transport` is `quic`, `tcp` or `unknown`.

---

## Interface Families

| Surface | Audience | Purpose | Phase 1 status |
|---------|----------|---------|----------------|
| Public read API | wallets, explorers, integrators | network, block, account, attestation, governance, and validator reads | minimal finalized subset live; broader list/query surfaces still planned |
| Transaction submission API | wallets, SDKs, automation | broadcast signed canonical CBOR transactions | implemented (`POST /v1/txs`, gated by `api.public_tx_submission`) |
| Operator API | validators and node operators | health, metrics, maintenance, snapshots | internal only at first testnet (ADR-014) |
| P2P protocol | nodes only | peer discovery, block propagation, consensus traffic | not specified here |

---

## Design Principles

- signed payloads are canonical CBOR bytes first; the API exposes a derived JSON view, never the reverse
- `tx_bytes` (canonical CBOR) is always the source of truth for submission and hash derivation
- every public interface is versioned from day one (`/v1/`)
- read surfaces return deterministic snapshots of finalized state; pending mempool data is clearly labeled
- the API observes protocol state — it does not define it; all semantics are defined in the spec documents
- pagination is required on all list endpoints; unbounded responses are not permitted
- error responses include enough detail for clients to compute the corrected request

---

## Base URL Convention

```text
Local node:     http://localhost:<port>/v1
Public gateway: https://<network-host>/v1
```

---

## Authentication Model

| Surface | Authentication |
|---------|----------------|
| Public read API | none; rate limiting applied |
| Transaction submission API | none; rate limiting and per-sender anti-abuse controls applied |
| Operator API | strong operator authentication; mechanism TBD; not publicly exposed at first testnet |

---

## Common Response Shape

### Success

The `data`/`meta` envelope below is the specified shape; the implemented routes currently return the bare object shown in each section.

```json
{
  "data": { },
  "meta": {
    "network_id": "viper-testnet-7",
    "api_version": "v1",
    "height": 12345
  }
}
```

### Error

```json
{
  "error": {
    "code": "INSUFFICIENT_FEE",
    "message": "fee 900000 is below required minimum 1250000",
    "details": {
      "required_min_fee": "1250000",
      "declared_fee": "900000"
    }
  }
}
```

### Pagination

The lists served from the list index (`GET /v1/txs`, `GET /v1/attestations`; ADR-085) are
paged with a cursor, latest first.

- `limit`: items in a page; default `50`, **at most `100`** (a larger value is lowered to 100;
  `0` or a non-number is a 400).
- `cursor`: the `next_cursor` of the previous page. Opaque: do not build one.
- `offset` is not supported (400): a position counted from the top moves with every block.
- Any parameter the route does not know is a 400 (`INVALID_QUERY`), so that a mistyped filter is
  never an unfiltered list.

```json
{
  "data": [ ... ],
  "meta": {
    "pagination": { "limit": 50, "next_cursor": "c1-1041", "has_more": true },
    "index": { "first_height": 1, "height": 11710 }
  }
}
```

**A page can be short, or empty, and still have a `next_cursor`.** One request reads a bounded
number of index records (20,000 for transactions, 5,000 for attestations), matching the filter
or not; a filter that matches little is answered over several requests. The list ends where
`next_cursor` is `null` (`has_more` false). Items are never repeated and never skipped across
pages, also while blocks arrive: a cursor is a position in an append-only list.

`meta.index.first_height` is the first block the node's index covers: `1`, or higher on a node
whose chain store does not hold the first blocks (bootstrapped from a snapshot, or pruned); such
a node lists from there. There is no `total`.

| Status | Body | When |
|---|---|---|
| 400 | `{"error": {"code": "INVALID_QUERY", "message": ...}}` | bad `limit`, `cursor` or filter; `offset`; unknown parameter |
| 429 | `{"error": {"code": "RATE_LIMITED", "message": ...}}` | per-IP limit, the counter of `POST /v1/txs` |
| 503 | `{"error": {"code": "LIST_INDEX_UNAVAILABLE", "message": ...}}` | the list index is not built (a node that starts v0.16.0 on existing chain data more than 50,000 blocks long: stop it and run `pqcd lists reindex <node.json>`), has a gap (the message says which), or is a block behind (ask again) |

`GET /v1/status` carries `lists: { available, first_height, index_height, transactions, attestations, gap_reason }`.

The other list routes (`/v1/validators`, `/v1/governance/proposals`, `/v1/archival/records`,
`/v1/accounts/{address}/attestations`) return everything they have in one answer, as before.

---

## Status Enumerations

These status values appear in resource representations across multiple endpoints.

| Resource | Status values |
|----------|--------------|
| Transaction | `pending` \| `finalized` \| `failed` \| `not_found` |
| Attestation | `active` \| `revoked` |
| Algorithm | `active` \| `discouraged` \| `deprecated` \| `banned` |
| Validator | `candidate` \| `active` \| `jailed` \| `unbonding` \| `exited` |
| Governance proposal | `proposed` \| `active` \| `passed` \| `rejected` \| `executed` \| `expired` \| `cancelled` |

---

## Public Read API — full specification

> **Status note**: this section is the **specification** of the Public
> Read API. The subset wired to handlers in `pqcd` is listed above under
> "Implemented endpoints"; since v0.16.0 every endpoint specified here
> has a handler in the node runtime or in the read-only router. Where a
> handler and this section differ, each endpoint says so.

### GET /v1/network

Returns network metadata and public health signal. Serves as the minimal status indicator without exposing operator API surfaces (ADR-014).

**Implemented**: yes, on the read-only router (`pqcd api-serve`) only; on the runtime router the equivalent is `GET /v1/status`.

**Response `data` fields**:

```json
{
  "network_id": "viper-testnet-7",
  "chain_id_hex": "76697065722d72657365617263682d31",
  "status": "live",
  "syncing": false,
  "latest_height": 12345,
  "latest_block_hash": "<hex>",
  "latest_finalized_height": 12344,
  "tx_version": 1,
  "epoch": 123,
  "epoch_length": 200,
  "active_algorithm_ids": [1, 2, 3, 16, 32]
}
```

`status` values: `live` | `syncing` | `halted` (if a `protocol_halt_signal` governance action is active)

---

### GET /v1/algorithms

**Implemented**: yes (`pqcd devnet-serve`, route in `crates/pqcd/src/devnet.rs`).

Returns all Algorithm Registry entries.

Optional filter: `?lifecycle_status=active` (accepts any lifecycle status value).

**Response `data`**: array of algorithm objects.

**Algorithm object**:

```json
{
  "alg_id": 2,
  "name": "ML-DSA-65",
  "spec_ref": "FIPS-204",
  "param_set": "ML-DSA-65",
  "sig_class": "V-B",
  "pk_size": 1952,
  "sig_size": 3309,
  "lifecycle_status": "active",
  "min_fee": "55000",
  "allowed_use_cases_mask": 15
}
```

`allowed_use_cases_mask` is a decimal representation of the 32-bit bitmask (bit 0 = vault, bit 1 = attestation, bit 2 = key management, bit 3 = governance).

---

### GET /v1/algorithms/{alg_id}


**Implemented**: yes (`pqcd devnet-serve`, route in `crates/pqcd/src/devnet.rs`).

Returns a single Algorithm Registry entry by `alg_id` (decimal integer).

**404** if `alg_id` is not in the registry.

---

### GET /v1/accounts/{address}

Returns account state including KeySet summary.

`address` is a 64-character lowercase hex string (32 bytes).

**Response `data`**:

```json
{
  "address": "<hex>",
  "balance": "10000000000",
  "nonce": 42,
  "policy_version": 3,
  "policy_hash": "<hex-32>",
  "keys": [
    {
      "key_version": 1,
      "alg_id": 2,
      "alg_name": "ML-DSA-65",
      "pk_hex": "<hex>",
      "status": "active",
      "valid_from_height": 100,
      "allowed_tx_types_mask": 15
    },
    {
      "key_version": 2,
      "alg_id": 32,
      "alg_name": "SLH-DSA-SHA2-128s",
      "pk_hex": "<hex>",
      "status": "active",
      "valid_from_height": 5000,
      "allowed_tx_types_mask": 4
    }
  ]
}
```

`balance` is returned as a decimal string to preserve u128 precision across JSON parsers.

Revoked keys are included in the response with `"status": "revoked"` for audit purposes; clients SHOULD filter by status if they only need active keys.

---

### GET /v1/accounts/{address}/attestations

**Implemented**: yes, gated by `api.expose_token_state` (off in every `configs/roles/*.json`).

Returns attestations created by this address (attester-indexed lookup).

Optional filters: `?attestation_type=2&status=active`.

**Response `data`**: array of attestation summary objects (see `/v1/attestations/{id}` for full shape).

---

### GET /v1/blocks/latest

**Implemented**: yes, on the read-only router (`pqcd api-serve`) only; on the runtime router use `GET /v1/status` for the tip and `GET /v1/blocks/{height}`.

Returns the latest finalized block header.

---

### GET /v1/blocks/{height}

Returns a finalized block by height.

**Response `data`**:

```json
{
  "height": 12345,
  "hash": "<hex>",
  "prev_hash": "<hex>",
  "proposer": "<address-hex>",
  "finalized_at": "2026-04-09T14:23:01Z",
  "tx_count": 12,
  "tx_hashes": ["<hex>", "..."],
  "commit_validator_count": 17,
  "commit_size_bytes": 56253
}
```

`commit_size_bytes` and `commit_validator_count` are exposed to help monitor PQ commit overhead (see SPEC-VAL-001 §9.4 and TESTING.md benchmark reference).

Since v0.16.0 the runtime router (`pqcd devnet-serve`) also returns `rules_version` (the block's `header_version`) and `commit_signatures`: `[{ "validator": "<address-hex>", "sig_alg_id": 2, "round": 0, "signature_bytes": 3309 }]`. From rules version 6 every entry has `sig_alg_id` 48 (`0x0030`, ML-DSA-65 with ECDSA P-384) and 3 405 bytes (ADR-088).

**404** if height is beyond the current finalized height (pending blocks are not exposed via read API).

---

### GET /v1/txs/{hash}

Returns transaction status and result.

`hash` is a 64-character lowercase hex string.

**Response `data`**:

```json
{
  "tx_hash": "<hex>",
  "status": "finalized",
  "finalized_at_height": 12345,
  "sender": "<address-hex>",
  "msg_type": 256,
  "msg_type_name": "attestation_create",
  "nonce": 42,
  "fee_charged": "1250000",
  "gas_used": 180000,
  "gas_limit": 200000,
  "sig_alg_id": 2,
  "sig_alg_name": "ML-DSA-65",
  "tx_bytes_len": 3812,
  "result": {
    "ok": true,
    "object_id": "<hex>"
  }
}
```

`object_id` in `result` is the primary identifier of the object created or modified by the transaction (e.g. `attestation_id` for `attestation_create`, `anchor_id` for `proof_anchor`). It is absent for operations that do not create a new identifiable object (e.g. `token_transfer`, `vault_policy_update`).

**What the node runtime returns** (`pqcd devnet-serve`, checked on v0.18.1): `tx_hash`, `block_height`, `sender`, `op_type`, `nonce`, `fee_venom`, `fee_tip`, `alg_id`, `signature`, `op_payload`, `status`. `fee_venom` is the fee the transaction offers, the most it can be charged, not the fee a block charged for it (`fee_charged` above is not returned yet). With HTTP 200 `status` is `finalized`: a 2xx always means "in a block". A transaction waiting in the pool of the node asked answers HTTP 404 with the same fields, `status: "pending"`, `block_height: null` and `error: "tx not in a block yet"` (from v0.18.1; before, the body was only `{"error":"tx not found"}`). A pool is per node: another node may answer 404 for the same hash until the transaction is in a block.

**Status semantics**:
- `pending`: in mempool, not yet finalized
- `finalized`: included in a finalized block; state changes applied
- `failed`: included in a finalized block but execution failed (e.g. ran out of gas); fee still charged
- `not_found`: no record in mempool or finalized state

---

### GET /v1/txs

**Implemented**: yes, from v0.16.0 (node runtime; ADR-085). Paged: see [Pagination](#pagination).

Finalized transactions, most recent first (block height descending, then position in the block
descending).

Optional filters: `?sender=<address>&height=<height>&msg_type=<number>&status=finalized`.
`height` selects one block. `finalized` is the only status a list has: a block holds no failed
transaction (one that cannot be applied is never included), and the mempool is not listed.

**Item of `data`** (the rest of a transaction is `GET /v1/txs/{hash}`):

```json
{
  "tx_hash": "<hex>",
  "block_height": 11702,
  "tx_index": 0,
  "sender": "<address-hex>",
  "msg_type": 259,
  "op_type": "AttestationCreateLt",
  "status": "finalized"
}
```

`op_type` is `null` for a message type the node does not know. No fee, nonce or balance is in
the list.

---

### GET /v1/validators

Returns the current validator set summary.

Optional filter: `?status=active` (accepts any validator status value).

**Response `data`**: array of validator summary objects.

**Validator summary object**:

```json
{
  "operator_address": "<address-hex>",
  "status": "active",
  "self_bond": "5000000000",
  "consensus_alg_id": 2,
  "consensus_alg_name": "ML-DSA-65"
}
```

Consensus public keys are NOT exposed via the public read API. Only the algorithm is shown.

**Release declaration** (TASK-271, ADR-098). Every validator object of `GET /v1/validators`
and the `data` of `GET /v1/validators/{address}` carry four more fields:

| Field | Type | Meaning |
|---|---|---|
| `release_attestation_id` | hex string or null | the attestation of the release folder the validator declared (`ValidatorDeclareRelease`, `0x0407`); null without a declaration |
| `release_binary_imprint` | hex string or null | imprint of the `pqcd` binary the validator declared (blob imprint, `specs/imprint.md`) |
| `release_declared_at` | integer or null | height of the block that recorded the declaration |
| `release_valid` | bool | the declaration counts for the next block: its attester is still a release publisher and the release is neither revoked nor expired, or was less than 1 440 blocks ago. From rules version 11 only these validators' votes and commit signatures count |

`pqcd release declare <node.json>` sends the declaration; a validator node sends it by itself at
start from rules version 10 (`docs/validator-onboarding.md` §7.3).

---

### GET /v1/release-publishers

**Implemented**: yes (`pqcd devnet-serve`, TASK-271). ADR-097, ADR-098 §1.

```json
{ "data": { "source": "state", "publishers": ["fbad2aa4…80d3"] } }
```

`source` is `state` from rules version 10 on (the list governance changes with
`ReleasePublisherUpdate`), `compiled` before (the list built into the binary for the network).
An empty list registers no release.

---

### GET /v1/validators/{address}


**Implemented**: yes (`pqcd devnet-serve`, route in `crates/pqcd/src/devnet.rs`).

Returns detail for a single validator by operator address.

**Response `data`** adds:

```json
{
  "operator_address": "<address-hex>",
  "status": "active",
  "self_bond": "5000000000",
  "consensus_alg_id": 2,
  "consensus_alg_name": "ML-DSA-65",
  "joined_at_height": 1,
  "missed_blocks_in_window": 2,
  "liveness_window": 100,
  "jailed_at_height": null,
  "unbonding_start_height": null
}
```

---

### GET /v1/attestations/{id}

Returns a finalized attestation record.

`id` is the `tx_hash` of the `attestation_create` transaction (64-character hex).

**Response `data`**:

```json
{
  "attestation_id": "<hex>",
  "attester": "<address-hex>",
  "status": "active",
  "attestation_type": 2,
  "attestation_type_name": "document_notarization",
  "subject": "<hex-32>",
  "content_hash": "<hex-32>",
  "schema_id": "<hex-32>",
  "metadata_hash": "<hex-32>",
  "anchor_height": 10200,
  "expires_at_height": null,
  "revocation": null
}
```

If `status = "revoked"`:

```json
"revocation": {
  "revoked_at_height": 11500,
  "revoker": "<address-hex>",
  "revocation_reason_hash": "<hex-32>"
}
```

**404** if attestation not found.

---

### GET /v1/attestations

**Implemented**: yes, from v0.16.0 (node runtime; ADR-085). Paged: see [Pagination](#pagination).

Attestation records, ordered by `anchor_height` descending.

Optional filters: `?subject=<hex>&attestation_type=2&attester=<address>&status=active`
(`status` is `active` or `revoked`, **as of the tip**: an attestation revoked later is listed as
revoked).

**Item of `data`**: the summary of `GET /v1/accounts/{address}/attestations`
(`attestation_id`, `attester`, `subject`, `attestation_type`, `content_hash`, `schema_id`,
`metadata_hash`, `anchor_height`, `status`); the long-lived fingerprint and the revocation are in
`GET /v1/attestations/{id}`.

---

### GET /v1/anchors/{anchor_id}

**Implemented**: yes, from v0.16.0: the same handler and the same answer as
`GET /v1/proofs/{anchor_id}` (404 `PROOF_ANCHOR_NOT_FOUND`, 400 `INVALID_ANCHOR_ID`). These are
the on-chain proof anchors, not the external anchors of ADR-081.

Returns a proof anchor record.

`anchor_id` is the `tx_hash` of the `proof_anchor` transaction.

**Response `data`**:

```json
{
  "anchor_id": "<hex>",
  "claimer": "<address-hex>",
  "claim_type": 1,
  "claim_type_name": "ownership",
  "asset_id_hash": "<hex-32>",
  "proof_hash": "<hex-32>",
  "schema_id": "<hex-32>",
  "anchor_height": 10350
}
```

---

### GET /v1/governance/proposals

**Implemented**: yes (`pqcd devnet-serve`, route in `crates/pqcd/src/devnet.rs`).

Returns governance proposals.

Optional filters: `?status=active&proposal_type=1`.

**Response `data`**: array of proposal summary objects.

**Proposal summary object**:

```json
{
  "proposal_id": "<hex>",
  "proposal_type": 1,
  "proposal_type_name": "registry_update",
  "submitter": "<address-hex>",
  "status": "active",
  "voting_start_height": 12000,
  "voting_end_height": 12400,
  "yes_weight": "15000000000",
  "no_weight": "2000000000",
  "abstain_weight": "500000000",
  "total_eligible_weight": "25000000000",
  "rationale_hash": "<hex-32>"
}
```

---

### GET /v1/governance/proposals/{proposal_id}


**Implemented**: yes (`pqcd devnet-serve`, route in `crates/pqcd/src/devnet.rs`).

Returns full detail for a governance proposal including payload summary.

**Response `data`** adds to the summary:

```json
{
  "payload_hash": "<hex-32>",
  "execution_activation_height": 12600,
  "execution_window_end_height": 13200,
  "executed_at_height": null,
  "notice_period_epochs": 2
}
```

---

### GET /v1/governance/proposals/{proposal_id}/votes


**Implemented**: yes (`pqcd devnet-serve`, route in `crates/pqcd/src/devnet.rs`).

Returns all votes cast on a proposal.

**Response `data`**: array of vote objects.

```json
{
  "voter": "<address-hex>",
  "vote": "yes",
  "weight": "5000000000",
  "cast_at_height": 12150
}
```

`vote` values: `yes` | `no` | `abstain`

---

### GET /v1/governance/receipts/{proposal_id}

**Implemented**: yes, on the read-only router (`pqcd api-serve`, `crates/pqcd/src/api.rs`) only.

Returns the finalized execution receipt for the currently implemented governance slice.

```json
{
  "proposal_id": "64-hex-chars",
  "proposal_type": 1,
  "proposal_type_name": "registry_update",
  "proposer": "64-hex-chars",
  "target_alg_id": 2,
  "lifecycle_before": "active",
  "lifecycle_after": "discouraged",
  "min_fee_before": 0,
  "min_fee_after": 500,
  "rationale_hash": "64-hex-chars",
  "executed_at_height": 1
}
```

Returns `400` for malformed proposal id, `404` if not found.

---

### GET /v1/governance/parameters

**Implemented**: yes, from v0.16.0 (node runtime).

What governance can change, as it is at the tip. The proposal types of this chain
(`RegistryUpdate`, `BurnRateUpdate`, `FeeParamUpdate`, `SoftwareUpgrade`, `AddAlgorithm`,
`AddSlashingVerifier`, `AddHash`, `AddAuthTemplate`) change registries, two fee parameters and
the upgrade schedule; the fixed fee prices (`byte_fee`, per-class signature fees) are node
configuration, not governed, and are in `GET /v1/fee-market`.

**Response `data`**:

```json
{
  "height": 11710,
  "rules_version": 4,
  "block_gas_limit": "30000000",
  "burn_rate_bps": 5000,
  "algorithms": [ { "alg_id": 2, "lifecycle": "active", "...": "as in GET /v1/algorithms" } ],
  "hashes": [ { "hash_id": 1, "spec_ref": "...", "output_size_bytes": 32, "lifecycle": "active" } ],
  "slashing_verifiers": [ { "evidence_type": 1, "spec_ref": "...", "slash_fraction_bps": 500, "jail_duration_blocks": 1000, "tombstone": true, "lifecycle": "active" } ],
  "pending_upgrades": [ { "proposal_id": "<hex>", "activate_at_timestamp_ns": "...", "expected_version": 5 } ],
  "last_changed_by": { "algorithm:2": "<proposal_id-hex>" }
}
```

`block_gas_limit` and `burn_rate_bps` are **absent** on a node with `api.expose_token_state`
off. `last_changed_by` maps `algorithm:<alg_id>` to the proposal that last changed that registry
entry; only registry updates leave a receipt on chain, so the other parameters have no entry.
The auth-template registry is not listed.

---

## Transaction Submission API

### POST /v1/txs

**Implemented**: yes, only when `api.public_tx_submission` is on. The reference configs enable it for `full`, `rpc`, `sentry` and `archive` nodes and disable it for `validator` and `bootnode`; submit through an rpc node, never through a validator.

Broadcasts a signed transaction envelope.

The signed canonical CBOR bytes are the authoritative form. The JSON wrapper is transport only.

**Request body**:

```json
{
  "encoding": "cbor-base64",
  "tx_bytes": "<base64url-encoded canonical CBOR transaction envelope>"
}
```

`encoding` MUST be `"cbor-base64"`. Other encodings are not accepted in Phase 1.

**Success response** (transaction admitted to mempool):

```json
{
  "data": {
    "tx_hash": "<hex>",
    "status": "pending",
    "min_fee_used": "1250000"
  }
}
```

**Error response** (transaction rejected):

```json
{
  "error": {
    "code": "INSUFFICIENT_FEE",
    "message": "fee 900000 is below required minimum 1250000",
    "details": {
      "required_min_fee": "1250000",
      "declared_fee": "900000",
      "breakdown": {
        "base_fee": "500000",
        "byte_fee": "381200",
        "sigverify_fee": "368800",
        "exec_fee": "0"
      }
    }
  }
}
```

For `INSUFFICIENT_FEE`, the response MUST include `required_min_fee` and SHOULD include the fee breakdown so clients can construct a corrected transaction without guessing.

**Canonical bytes are authoritative**: the `tx_hash` returned is `SHAKE-256(tx_bytes_decoded, 32)` as defined in SPEC-TX-001 §8. Clients MUST NOT rely on any other hash derivation.

---

## Transaction Validation Reference

Before a transaction is accepted into the mempool, nodes execute the full 15-step validation pipeline defined in SPEC-TX-001 §9. The API surfaces the result as a rejection code and message. The following table maps protocol rejection codes to API error codes:

| Protocol rejection code | API error code | HTTP status |
|------------------------|----------------|-------------|
| `ENCODING_ERROR` | `ENCODING_ERROR` | 400 |
| `ENCODING_NOT_CANONICAL` | `ENCODING_NOT_CANONICAL` | 400 |
| `MISSING_FIELD` / `UNKNOWN_FIELD` | `MALFORMED_ENVELOPE` | 400 |
| `UNSUPPORTED_VERSION` | `UNSUPPORTED_VERSION` | 400 |
| `CHAIN_ID_MISMATCH` | `CHAIN_ID_MISMATCH` | 400 |
| `UNSUPPORTED_MSG_TYPE` | `UNSUPPORTED_MSG_TYPE` | 400 |
| `INVALID_SENDER` | `INVALID_SENDER` | 400 |
| `PAYLOAD_INVALID` / `PAYLOAD_TOO_LARGE` | `INVALID_PAYLOAD` | 400 |
| `KEY_PAYLOAD_INVALID` (a `key_add` / `key_rotate` whose new key execution would refuse: `alg_id` not registered and Active, public key of the wrong size, `valid_from_height` below the current height; the message names the rule) | `INVALID_PAYLOAD` | 400 |
| `UNSUPPORTED_ALGORITHM` | `UNSUPPORTED_ALGORITHM` | 400 |
| `INVALID_SIGNATURE_SIZE` | `INVALID_SIGNATURE` | 400 |
| `KEY_NOT_FOUND` | `KEY_NOT_FOUND` | 400 |
| `KEY_ALG_MISMATCH` | `KEY_ALG_MISMATCH` | 400 |
| `KEY_NOT_YET_ACTIVE` | `KEY_NOT_YET_ACTIVE` | 400 |
| `KEY_REVOKED` | `KEY_REVOKED` | 400 |
| `KEY_PERMISSION_DENIED` | `KEY_PERMISSION_DENIED` | 403 |
| `INVALID_SIGNATURE` | `INVALID_SIGNATURE` | 400 |
| `NONCE_CONFLICT` | `NONCE_CONFLICT` | 409 |
| `INSUFFICIENT_FEE` | `INSUFFICIENT_FEE` | 400 |
| `BALANCE_INSUFFICIENT` | `BALANCE_INSUFFICIENT` | 400 |
| `RATE_LIMITED` | `RATE_LIMITED` | 429 |
| `RATE_LIMITED` | `SENDER_RATE_LIMITED` | 429 |
| `REPLACEMENT_UNDERPRICED` | `REPLACEMENT_UNDERPRICED` | 400 |
| — | `NOT_FOUND` | 404 |
| — | `INTERNAL_ERROR` | 500 |

All 400 errors are client errors that can be corrected and resubmitted. 409 (`NONCE_CONFLICT`) indicates a replay or ordering issue. `RATE_LIMITED` (429) means the per-sender admission budget is exhausted (SPEC-FEE-001 §10.1); `SENDER_RATE_LIMITED` (429) means the per-sender window quota returned by the API-layer check fired before the mempool pipeline (i.e., before signature verification). Both indicate the sender should back off until the window resets. The source IP rate limit also returns 429 with `RATE_LIMITED`.

---

## Canonical vs JSON Representation

The API exposes JSON representations of protocol objects. The following rules MUST be respected by both node implementations and API consumers:

| Object | Canonical form | API form |
|--------|---------------|---------|
| Transaction envelope | deterministic CBOR (SPEC-TX-001) | `tx_bytes` base64url in JSON wrapper |
| Transaction hash | `SHAKE-256(canonical_cbor_bytes, 32)` | lowercase hex string |
| Address | 32-byte binary | 64-character lowercase hex |
| Balance / fee / amount | u128 integer | decimal string (preserves precision) |
| Hash fields (content_hash, policy_hash, etc.) | 32-byte binary | 64-character lowercase hex |
| Block height | u64 integer | JSON number |
| Bitmasks (allowed_tx_types, allowed_use_cases) | u32 integer | decimal integer |

JSON numbers MUST NOT be used for u128 values (balance, fee, self-bond, voting weight) because standard JSON parsers do not preserve integers larger than 2^53. These fields are always returned as decimal strings.

---

## Deliberately Deferred

- GraphQL or advanced indexing APIs
- WebSocket subscriptions and event streams
- Operator API public exposure (internal only at first testnet — ADR-014)
- Bridge or interoperability APIs
- Smart-contract developer APIs
- Token delegation and governance delegation endpoints
- Batch transaction submission
- Historical state queries (queries against non-finalized or pruned state)
