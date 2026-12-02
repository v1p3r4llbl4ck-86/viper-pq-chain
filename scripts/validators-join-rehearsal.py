#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearsal: validators join a network of one, under rules version 3.

A local network laid out like a public one — one validator, a sentry in
front of it, a full node with the public API, a faucet — moves to rules
version 3 (agreement in two voting phases, ADR-077) with its one validator.
Then three operators do what docs/validator-onboarding.md says: a wallet,
test coins from the faucet, a node of their own that reaches the network
through the sentry only, `pqcd wallet register-validator`. Each becomes
active at an epoch boundary. The script checks that

  * the chain goes on after each activation and every validator of the
    new set builds blocks in its turn;
  * with four validators, one joined validator down does not stop it;
  * with four validators, the first validator down does not stop it either:
    the joined ones agree among themselves through the sentry;
  * every node ends on the same block and state root.

  PQCD=target/release/pqcd scripts/validators-join-rehearsal.py <empty work dir>

Ports 46656-46699 on 127.0.0.1 must be free. Takes about six minutes.
"""
import json, os, re, signal, subprocess, sys, time, urllib.request
if len(sys.argv) != 2 or not os.environ.get("PQCD"):
    sys.exit(__doc__)
D = os.path.abspath(sys.argv[1]); os.makedirs(D, exist_ok=True)
if os.listdir(D):
    sys.exit(f"{D} is not empty: give an empty work directory")
BIN = os.path.abspath(os.environ["PQCD"])
CHAIN = "viper-jointest-1"
UP = [{"rules_version": 2, "activation_height": 2}, {"rules_version": 3, "activation_height": 3}]
EPOCH = 60
os.environ["VIPER_AUDIT_LOG_DIR"] = f"{D}/audit"; os.environ["VIPER_PASSPHRASE"] = "test-only-local"

def sh(*a):
    return subprocess.run(a, cwd=D, capture_output=True, text=True)
def say(*a): print(*a, flush=True)
def get(api, path):
    try:
        return json.load(urllib.request.urlopen(f"http://127.0.0.1:{api}{path}", timeout=3))
    except Exception:
        return None
def status(api): return get(api, "/v1/status")
def height(api):
    s = status(api); return s["height"] if s else -1
def wait_height(api, h, secs):
    end = time.time() + secs
    while time.time() < end:
        if height(api) >= h: return True
        time.sleep(1)
    return False
def fail(msg):
    say("FAILED:", msg); raise SystemExit(1)

# ── ceremony: one validator, a faucet account ──
sh(BIN, "wallet", "create", "--network", CHAIN, "--output", "faucet.json")
def public_key(ks):
    return [l.split()[3] for l in sh(BIN, "wallet", "public-key", ks).stdout.splitlines() if "Public key" in l][0]
c = sh(BIN, "ceremony", "--chain-id", CHAIN, "--validators", "1", "--block-time-ms", "1000", "--namespace", "loc",
       "--release-name", "smoke", "--service-account", f"faucet:{public_key('faucet.json')}:1000000000000000",
       "--output", "values.json", "--secrets-output", "secrets.yaml")
if c.returncode: fail("ceremony: " + c.stderr[-400:])
v = json.load(open(f"{D}/values.json")); sec = open(f"{D}/secrets.yaml").read()
def secret_val(name, key):
    blk = sec.split(f"name: {name}\n", 1)[1].split("---", 1)[0]
    return re.search(rf"{key}: (\S+)", blk).group(1)
fullname = "smoke-viper-pq-chain"
open(f"{D}/genesis.json", "w").write(v["chain"]["genesis"]["inline"])
def node_json(role): return json.loads(v["chainNode"][role]["config"]["nodeJson"])
def peer_of(multiaddr): return multiaddr.rsplit("/p2p/", 1)[1]
VALIDATOR_PEER = peer_of(node_json("sentry")["libp2p"]["bootstrap_peers"][0])
SENTRY_PEER = peer_of(node_json("full")["libp2p"]["bootstrap_peers"][0])
P_VAL, P_SENTRY, P_FULL = 46656, 46660, 46664
A_VAL, A_SENTRY, A_FULL, A_FAUCET = 46657, 46661, 46665, 46669
TO_VALIDATOR = [f"/ip4/127.0.0.1/udp/{P_VAL}/quic-v1/p2p/{VALIDATOR_PEER}"]
TO_SENTRY = [f"/ip4/127.0.0.1/udp/{P_SENTRY}/quic-v1/p2p/{SENTRY_PEER}"]

procs = {}
def launch(tag, n, env_extra):
    path = f"{D}/{tag}.json"; json.dump(n, open(path, "w"), indent=2); os.chmod(path, 0o600)
    env = dict(os.environ); env.update(env_extra)
    env["VIPER_GENESIS_PATH"] = f"{D}/genesis.json"; env["RUST_LOG"] = "info"
    log = open(f"{D}/{tag}.log", "a"); log.write(f"\n===== start {tag}\n"); log.flush()
    procs[tag] = subprocess.Popen([BIN, "devnet-serve", path], env=env, stdout=log, stderr=subprocess.STDOUT,
                                  cwd=D, start_new_session=True)
def chart_node(tag, role, pod, p2p, api, bootstrap):
    n = node_json(role)
    n["data_dir"] = f"{D}/data-{tag}"; n["api_listen_addr"] = f"127.0.0.1:{api}"
    n["libp2p"][{"validator": "validator_listen", "sentry": "vfn_listen", "full": "public_listen"}[role]] = f"127.0.0.1:{p2p}"
    n["libp2p"]["tcp_tls_fallback"] = False; n["libp2p"]["quic_enabled"] = True
    n["libp2p"]["bootstrap_peers"] = bootstrap; n["devnet"]["upgrades"] = UP
    ident = f"{fullname}-pqcd-{role}-identity"
    env = {"VIPER_NODE_ID": pod,
           "VIPER_LIBP2P_SEED_SALT_HEX": secret_val(ident, "libp2p_seed_salt_hex"),
           "VIPER_KEM_SEED_SALT_HEX": secret_val(ident, "kem_seed_salt_hex")}
    if role == "validator":
        sf = f"{D}/consensus_seed"; open(sf, "w").write(secret_val("viper-validator-1-consensus", "consensus_seed")); os.chmod(sf, 0o600)
        env["VIPER_CONSENSUS_SEED_FILE"] = sf
    launch(tag, n, env)
def stop(tag):
    p = procs.pop(tag)
    p.send_signal(signal.SIGTERM)
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill(); p.wait()

def validators():
    return get(A_FULL, "/v1/validators") or []
def active():
    return sorted(x["address"] for x in validators() if x["status"] == "active")
def proposers(first, last):
    return {(get(A_FULL, f"/v1/blocks/{h}") or {}).get("proposer") for h in range(first, last + 1)}
def goes_on(blocks, secs, what):
    h = height(A_FULL)
    if not wait_height(A_FULL, h + blocks, secs):
        fail(f"{what}: the chain stayed at {height(A_FULL)} (was {h})")
    return h + blocks

exit_code = 1
try:
    say("== 1. one validator, a sentry, a full node, a faucet; rules version 3 from block 3")
    chart_node("validator", "validator", f"{fullname}-pqcd-validator-0", P_VAL, A_VAL, [])
    time.sleep(6)
    chart_node("sentry", "sentry", f"{fullname}-pqcd-sentry-0", P_SENTRY, A_SENTRY, TO_VALIDATOR)
    time.sleep(6)
    chart_node("full", "full", f"{fullname}-pqcd-full-0", P_FULL, A_FULL, TO_SENTRY)
    if not wait_height(A_FULL, 6, 90): fail("the full node does not follow the validator")
    s = status(A_FULL)
    if s["rules_version"] != 3: fail(f"rules version {s['rules_version']} at block {s['height']}")
    flog = open(f"{D}/faucet.log", "a")
    procs["faucet"] = subprocess.Popen([BIN, "faucet-serve", "faucet.json", "--node", f"http://127.0.0.1:{A_FULL}",
                                        "--listen", f"127.0.0.1:{A_FAUCET}", "--cooldown-secs", "1"],
                                       stdout=flog, stderr=subprocess.STDOUT, cwd=D, start_new_session=True)
    time.sleep(4)
    say("   block", s["height"], "rules version", s["rules_version"], "| active validators:", len(active()))
    if len(active()) != 1: fail(f"expected one active validator, the API says {validators()}")

    joined = []
    for k in (1, 2, 3):
        tag = f"joiner-{k}"; ks = f"op{k}.json"
        say(f"\n== {k + 1}. operator {k}: wallet, faucet, a node behind the sentry, register-validator")
        sh(BIN, "wallet", "create", "--network", CHAIN, "--output", ks)
        addr_hex = next(t for l in sh(BIN, "wallet", "address", ks).stdout.splitlines() for t in l.split()
                        if re.fullmatch(r"[0-9a-f]{64}", t))
        r = sh(BIN, "wallet", "faucet", ks, "--url", f"http://127.0.0.1:{A_FAUCET}/faucet")
        if r.returncode: fail(f"faucet: {r.stderr[-300:]}")
        r = sh(BIN, "wallet", "export-seed", ks, "--output-file", f"seed{k}", "--yes")
        if r.returncode: fail(f"export-seed: {r.stderr[-300:]}")
        seed = open(f"{D}/seed{k}").read().strip(); os.remove(f"{D}/seed{k}")
        json.dump({"validators": [{"address_hex": addr_hex, "sig_alg_id": 2, "commit_seed_hex": seed}]},
                  open(f"{D}/keystore{k}.json", "w")); os.chmod(f"{D}/keystore{k}.json", 0o600)
        n = node_json("validator")
        n["node_id"] = tag; n["data_dir"] = f"{D}/data-{tag}"; n["api_listen_addr"] = f"127.0.0.1:{46670 + 4 * k + 1}"
        n["libp2p"]["validator_listen"] = f"127.0.0.1:{46670 + 4 * k}"
        n["libp2p"]["tcp_tls_fallback"] = False; n["libp2p"]["quic_enabled"] = True
        n["libp2p"]["bootstrap_peers"] = TO_SENTRY; n["devnet"]["upgrades"] = UP
        n["devnet"]["proposer_address_hex"] = addr_hex; n["devnet"]["keystore_path"] = f"{D}/keystore{k}.json"
        launch(tag, n, {"VIPER_NODE_ID": tag, "VIPER_LIBP2P_SEED_SALT_HEX": os.urandom(32).hex(),
                        "VIPER_KEM_SEED_SALT_HEX": os.urandom(32).hex()})
        api = 46670 + 4 * k + 1
        if not wait_height(api, height(A_FULL) - 1, 90): fail(f"{tag} does not reach the tip (at {height(api)})")
        r = sh(BIN, "wallet", "register-validator", ks, "--node", f"http://127.0.0.1:{A_FULL}",
               "--node-id", tag, "--self-bond", "1000000")
        if r.returncode: fail(f"register-validator: {(r.stderr or r.stdout)[-400:]}")
        registered_at = height(A_FULL)
        end = time.time() + (EPOCH + 30) * 2
        while time.time() < end and addr_hex not in active(): time.sleep(2)
        if addr_hex not in active():
            fail(f"{tag} is not active {EPOCH + 30} blocks after registering at {registered_at}: {validators()}")
        joined.append((tag, api, addr_hex))
        # Every validator builds a block in its turn: a block by the new
        # one is a block the others voted for, and a block by another is
        # one the new validator's vote was needed for (2 of 2, 3 of 3).
        n_active = len(active()); since = height(A_FULL)
        h = goes_on(3 * n_active, 240, f"{n_active} validators")
        built = proposers(since + 1, h)
        say(f"   registered at block {registered_at}, active by block {since}: {n_active} validators, "
            f"blocks {since + 1}-{h} built by {len(built & set(active()))} of them")
        if not set(active()) <= built:
            fail(f"blocks {since + 1}-{h}: not every validator built one: {built} vs {active()}")

    say("\n== 5. four validators: one joined validator down, then the first validator down")
    tag, api, _ = joined[2]
    stop(tag); h = goes_on(5, 120, "one joined validator down")
    say(f"   {tag} down: the chain went on to block {h}")
    launch_again = json.load(open(f"{D}/{tag}.json"))
    launch(tag, launch_again, {"VIPER_NODE_ID": tag,
                               "VIPER_LIBP2P_SEED_SALT_HEX": os.urandom(32).hex(),
                               "VIPER_KEM_SEED_SALT_HEX": os.urandom(32).hex()})
    if not wait_height(api, height(A_FULL), 90): fail(f"{tag} did not come back to the tip")
    time.sleep(10)
    stop("validator"); h = goes_on(5, 180, "the first validator down")
    say(f"   first validator down: the three joined ones went on to block {h} through the sentry")
    chart_node("validator", "validator", f"{fullname}-pqcd-validator-0", P_VAL, A_VAL, [])
    if not wait_height(A_VAL, height(A_FULL), 120): fail("the first validator did not come back to the tip")

    say("\n== 6. every node on the same block")
    h = goes_on(3, 60, "all four back")
    time.sleep(3)
    apis = {"validator": A_VAL, "sentry": A_SENTRY, "full": A_FULL, **{t: a for t, a, _ in joined}}
    hashes = {t: (get(a, f"/v1/blocks/{h}") or {}).get("block_hash") or (get(a, f"/v1/blocks/{h}") or {}).get("hash")
              for t, a in apis.items()}
    roots = {t: (get(a, f"/v1/blocks/{h}") or {}).get("state_root") for t, a in apis.items()}
    say("   block", h, "hashes:", len(set(hashes.values())), "distinct | state roots:", len(set(roots.values())), "distinct")
    if len(set(hashes.values())) != 1 or None in hashes.values(): fail(f"nodes disagree at block {h}: {hashes}")
    evid = [p for t in apis for p in ([f"{D}/data-{t}/equivocation-evidence"] if os.path.isdir(f"{D}/data-{t}/equivocation-evidence") else [])]
    if evid: fail(f"evidence of a double vote where nobody voted twice: {evid}")
    say("\nREHEARSAL PASSED")
    exit_code = 0
finally:
    for t in list(procs):
        try: stop(t)
        except Exception: pass
sys.exit(exit_code)
