#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearsal of a consensus key rotation under rules version 7 (validator
accountability, ADR-090) with hybrid consensus signatures in force
(version 6, ADR-088), on a private network on localhost.

    PQCD=<pqcd v0.17.0 or later> python3 scripts/key-rotation-rehearsal.py <empty work directory>

Two validators, both needed for every block: the first of the ceremony and
one that joined with `pqcd wallet register-validator` and signs from a
keystore file. A sentry, a full node with the public API, a faucet.

 1. the network starts with rules versions up to 5; the second validator
    joins; both register their classical key;
 2. versions 6 and 7 are scheduled a few blocks ahead on every node and
    the chain crosses both heights;
 3. the second validator rotates its consensus key with
    `pqcd wallet rotate-consensus-key --in-place`: no restart;
 4. the chain crosses the rotation height: the validator record carries
    the new key, the validator signs with it, its classical key (from the
    seed it had before) still makes the composite signature;
 5. the validator is restarted and signs again; a new node replays the
    chain from an empty disk across the three heights and the rotation;
    every node ends on the same block and state root, and nobody is
    accused of a double vote.

Ports 46656-46699 on 127.0.0.1 must be free. Takes about ten minutes.
"""
import json, os, re, signal, subprocess, sys, time, urllib.request
if len(sys.argv) != 2 or not os.environ.get("PQCD"):
    sys.exit(__doc__)
D = os.path.abspath(sys.argv[1]); os.makedirs(D, exist_ok=True)
if os.listdir(D):
    sys.exit(f"{D} is not empty: give an empty work directory")
BIN = os.path.abspath(os.environ["PQCD"])
CHAIN = "viper-rotationtest-1"
BASE = [{"rules_version": x, "activation_height": x} for x in (2, 3, 4, 5)]
BOND = 1_000_000_000_000
EPOCH = 60
ROTATION_WINDOW = 100
COMPOSITE = 48
# Up to v0.17.0 the default fee of `rotate-consensus-key` did not pay for its
# default gas limit: ROTATE_FLAGS="--fee 30000 --gas-limit 200" for those.
ROTATE_FLAGS = os.environ.get("ROTATE_FLAGS", "").split()
os.environ["VIPER_AUDIT_LOG_DIR"] = f"{D}/audit"
os.environ["VIPER_PASSPHRASE"] = os.environ["VIPER_NEW_PASSPHRASE"] = "test-only-local"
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
def wait_for(what, secs, cond):
    end = time.time() + secs
    while time.time() < end:
        v = cond()
        if v: return v
        time.sleep(1)
    fail(f"timed out after {secs}s waiting for: {what}")
def fail(msg):
    say("FAILED:", msg); raise SystemExit(1)
def ok(r, what):
    if r.returncode: fail(f"{what}: {(r.stderr or r.stdout)[-600:]}")
    return r.stdout
def block(api, h):
    b = get(api, f"/v1/blocks/{h}") or {}
    return b.get("data", b)

# ── ceremony: one validator, a faucet account ──
sh(BIN, "wallet", "create", "--network", CHAIN, "--output", "faucet.json")
def public_key(ks):
    return [l.split()[3] for l in sh(BIN, "wallet", "public-key", ks).stdout.splitlines() if "Public key" in l][0]
def address_of(ks):
    return next(t for l in sh(BIN, "wallet", "address", ks).stdout.splitlines() for t in l.split()
                if re.fullmatch(r"[0-9a-f]{64}", t))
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
P_VAL, P_SENTRY, P_FULL, P_JOIN, P_FRESH = 46656, 46660, 46664, 46674, 46694
A_VAL, A_SENTRY, A_FULL, A_FAUCET, A_JOIN, A_FRESH = 46657, 46661, 46665, 46669, 46675, 46695
TO_VALIDATOR = [f"/ip4/127.0.0.1/udp/{P_VAL}/quic-v1/p2p/{VALIDATOR_PEER}"]
TO_SENTRY = [f"/ip4/127.0.0.1/udp/{P_SENTRY}/quic-v1/p2p/{SENTRY_PEER}"]
GENESIS_VALIDATOR = node_json("validator")["devnet"]["validators"][0]["address_hex"]
FULL = f"http://127.0.0.1:{A_FULL}"

procs, envs = {}, {}
def launch(tag, upgrades=None, env_extra=None):
    """Start (or start again) the node `tag`; `upgrades` replaces the
    schedule in its configuration when given."""
    path = f"{D}/{tag}.json"; n = json.load(open(path))
    if upgrades is not None:
        n["devnet"]["upgrades"] = upgrades; json.dump(n, open(path, "w"), indent=2)
    if env_extra is not None: envs[tag] = env_extra
    env = dict(os.environ); env.update(envs[tag])
    env["VIPER_GENESIS_PATH"] = f"{D}/genesis.json"; env["RUST_LOG"] = "info"
    log = open(f"{D}/{tag}.log", "a")
    log.write(f"\n===== start {tag}, upgrades {n['devnet'].get('upgrades')}\n"); log.flush()
    procs[tag] = subprocess.Popen([BIN, "devnet-serve", path], env=env, stdout=log, stderr=subprocess.STDOUT,
                                  cwd=D, start_new_session=True)
def write_config(tag, n):
    path = f"{D}/{tag}.json"; json.dump(n, open(path, "w"), indent=2); os.chmod(path, 0o600)
def chart_node(tag, role, pod, p2p, api, bootstrap, upgrades):
    n = node_json(role)
    n["data_dir"] = f"{D}/data-{tag}"; n["api_listen_addr"] = f"127.0.0.1:{api}"
    n["libp2p"][{"validator": "validator_listen", "sentry": "vfn_listen", "full": "public_listen"}[role]] = f"127.0.0.1:{p2p}"
    n["libp2p"]["tcp_tls_fallback"] = False; n["libp2p"]["quic_enabled"] = True
    n["libp2p"]["bootstrap_peers"] = bootstrap; n["devnet"]["upgrades"] = upgrades
    ident = f"{fullname}-pqcd-{role}-identity"
    env = {"VIPER_NODE_ID": pod,
           "VIPER_LIBP2P_SEED_SALT_HEX": secret_val(ident, "libp2p_seed_salt_hex"),
           "VIPER_KEM_SEED_SALT_HEX": secret_val(ident, "kem_seed_salt_hex")}
    if role == "validator":
        sf = f"{D}/consensus_seed"; open(sf, "w").write(secret_val("viper-validator-1-consensus", "consensus_seed")); os.chmod(sf, 0o600)
        env["VIPER_CONSENSUS_SEED_FILE"] = sf
    write_config(tag, n); launch(tag, env_extra=env)
def stop(tag):
    p = procs.pop(tag)
    p.send_signal(signal.SIGTERM)
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill(); p.wait()

def validators(): return get(A_FULL, "/v1/validators") or []
def active(): return sorted(x["address"] for x in validators() if x["status"] == "active")
def goes_on(blocks, secs, what):
    h = height(A_FULL)
    if not wait_height(A_FULL, h + blocks, secs):
        fail(f"{what}: the chain stayed at {height(A_FULL)} (was {h})")
    return h + blocks
def commits(h):
    return [(c["validator"], c["sig_alg_id"]) for c in block(A_FULL, h).get("commit_signatures", [])]
def hybrid_status_cli():
    r = sh(BIN, "wallet", "hybrid-status", "--node", FULL)
    for line in (r.stdout + r.stderr).strip().splitlines():
        if "audit_log" not in line: say("      |", line)
    return r.returncode
def consensus_pk(addr):
    r = get(A_FULL, f"/v1/validators/{addr}") or {}
    return r.get("data", r).get("consensus_pk_hex")
def both_sign(first, last, what):
    for h in range(first, last + 1):
        cs = commits(h)
        if sorted(a for a, _ in cs) != sorted([GENESIS_VALIDATOR, JOINER]) or {alg for _, alg in cs} != {COMPOSITE}:
            fail(f"{what}: block {h} is signed by {cs}")

exit_code = 1
try:
    say("== 1. two validators, rules version 5; both register their classical key")
    chart_node("validator", "validator", f"{fullname}-pqcd-validator-0", P_VAL, A_VAL, [], BASE)
    time.sleep(6)
    chart_node("sentry", "sentry", f"{fullname}-pqcd-sentry-0", P_SENTRY, A_SENTRY, TO_VALIDATOR, BASE)
    time.sleep(6)
    chart_node("full", "full", f"{fullname}-pqcd-full-0", P_FULL, A_FULL, TO_SENTRY, BASE)
    if not wait_height(A_FULL, 6, 90): fail("the full node does not follow the validator")
    flog = open(f"{D}/faucet.log", "a")
    procs["faucet"] = subprocess.Popen([BIN, "faucet-serve", "faucet.json", "--node", FULL,
                                        "--listen", f"127.0.0.1:{A_FAUCET}", "--cooldown-secs", "1"],
                                       stdout=flog, stderr=subprocess.STDOUT, cwd=D, start_new_session=True)
    time.sleep(4)
    tag = "joiner"
    sh(BIN, "wallet", "create", "--network", CHAIN, "--output", "op1.json")
    JOINER = address_of("op1.json")
    ok(sh(BIN, "wallet", "faucet", "op1.json", "--url", f"http://127.0.0.1:{A_FAUCET}/faucet"), "faucet")
    ok(sh(BIN, "wallet", "export-seed", "op1.json", "--output-file", "seed1", "--yes"), "export-seed")
    seed = open(f"{D}/seed1").read().strip(); os.remove(f"{D}/seed1")
    KEYSTORE = f"{D}/keystore1.json"
    json.dump({"validators": [{"address_hex": JOINER, "sig_alg_id": 2, "commit_seed_hex": seed}]}, open(KEYSTORE, "w"))
    os.chmod(KEYSTORE, 0o600)
    n = node_json("validator")
    n["node_id"] = tag; n["data_dir"] = f"{D}/data-{tag}"; n["api_listen_addr"] = f"127.0.0.1:{A_JOIN}"
    n["libp2p"]["validator_listen"] = f"127.0.0.1:{P_JOIN}"
    n["libp2p"]["tcp_tls_fallback"] = False; n["libp2p"]["quic_enabled"] = True
    n["libp2p"]["bootstrap_peers"] = TO_SENTRY; n["devnet"]["upgrades"] = BASE
    n["devnet"]["proposer_address_hex"] = JOINER; n["devnet"]["keystore_path"] = KEYSTORE
    write_config(tag, n)
    launch(tag, env_extra={"VIPER_NODE_ID": tag, "VIPER_LIBP2P_SEED_SALT_HEX": os.urandom(32).hex(),
                           "VIPER_KEM_SEED_SALT_HEX": os.urandom(32).hex()})
    if not wait_height(A_JOIN, height(A_FULL) - 1, 90): fail(f"{tag} does not reach the tip (at {height(A_JOIN)})")
    ok(sh(BIN, "wallet", "send", "faucet.json", "--to", JOINER, "--amount", str(BOND), "--node", FULL), "sending the bond")
    wait_for("the bond", 40, lambda: int((get(A_FULL, f"/v1/accounts/{JOINER}") or {}).get("balance", 0)) >= BOND)
    end = time.time() + 40
    while time.time() < end:
        r = sh(BIN, "wallet", "register-validator", "op1.json", "--node", FULL, "--node-id", tag, "--self-bond", str(BOND))
        if r.returncode == 0: break
        time.sleep(3)
    ok(r, "register-validator")
    wait_for(f"{tag} active", (EPOCH + 40) * 2, lambda: JOINER in active())
    goes_on(4, 120, "two validators")
    say(f"   {tag} active at block {height(A_FULL)}: {len(active())} validators")
    seed0 = open(f"{D}/consensus_seed").read().strip()
    ok(sh(BIN, "wallet", "import-seed", seed0, "--network", CHAIN, "--output", "op0.json"), "import-seed")
    if address_of("op0.json") != GENESIS_VALIDATOR: fail("the keystore of the first validator has another address")
    for name, ks in (("validator", "op0.json"), (tag, "op1.json")):
        ok(sh(BIN, "wallet", "register-classical-key", ks, "--node", FULL), f"register-classical-key of {name}")
    wait_for("two ready validators", 60, lambda: (status(A_FULL).get("hybrid") or {}).get("ready_validators") == 2)

    H6 = height(A_FULL) + 40; H7 = H6 + 25
    UP = BASE + [{"rules_version": 6, "activation_height": H6}, {"rules_version": 7, "activation_height": H7}]
    say(f"\n== 2. rules version 6 from block {H6}, version 7 from block {H7}: scheduled on every node, one at a time")
    for t, api in (("full", A_FULL), ("sentry", A_SENTRY), (tag, A_JOIN), ("validator", A_VAL)):
        stop(t); time.sleep(2); launch(t, upgrades=UP)
        wait_for(f"{t} back", 90, lambda: status(api))
        goes_on(2, 120, f"after the restart of {t}")
    if not wait_height(A_FULL, H7 + 6, 240): fail(f"the chain did not cross block {H7} (at {height(A_FULL)})")
    s = status(A_FULL)
    if s["rules_version"] != 7: fail(f"rules version {s['rules_version']} after block {H7}")
    both_sign(H7, H7 + 4, "under version 7")
    say(f"   block {s['height']}, rules version 7; blocks {H7}-{H7 + 4} carry two composite signatures")

    R = height(A_FULL) + ROTATION_WINDOW + 15
    say(f"\n== 3. {tag} rotates its consensus key, in force from block {R}; the node is not restarted")
    before = consensus_pk(JOINER)
    if not before: fail("the validator record does not show its consensus key")
    ok(sh(BIN, "wallet", "create", "--network", CHAIN, "--output", "new1.json"), "wallet create (new key)")
    out = ok(sh(BIN, "wallet", "rotate-consensus-key", "op1.json", "--new-keystore", "new1.json", "--node", FULL,
                "--rotation-start-height", str(R), "--in-place", KEYSTORE, *ROTATE_FLAGS), "rotate-consensus-key")
    say("   ", " | ".join(l.strip()[:110] for l in out.strip().splitlines()[-3:]))
    staged = len(json.load(open(KEYSTORE))["validators"])
    if staged != 2: fail(f"the keystore file holds {staged} entries after --in-place, not 2")
    goes_on(5, 120, "after the rotation was recorded")
    if consensus_pk(JOINER) != before: fail("the key changed before the rotation height")

    say(f"\n== 4. the chain crosses block {R}")
    if not wait_height(A_FULL, R + 8, (R - height(A_FULL) + 8) * 4 + 120):
        fail(f"the chain stopped at {height(A_FULL)}: the rotation height is {R}")
    after = consensus_pk(JOINER)
    if after == before: fail("the validator record still carries the key it had")
    both_sign(R, R + 6, "after the rotation")
    say(f"   consensus key of {tag}: {before[:16]}… -> {after[:16]}…; blocks {R}-{R + 6} carry two composite signatures")
    say("   hybrid-status:")
    if hybrid_status_cli() != 0: fail("hybrid-status must succeed: the classical key comes from the seed staged before")

    say(f"\n== 5. {tag} is restarted; a new node replays the chain from an empty disk")
    stop(tag); time.sleep(2); launch(tag)
    wait_for(f"{tag} back", 90, lambda: status(A_JOIN))
    h = goes_on(6, 240, f"after the restart of {tag}")
    both_sign(h - 2, h, "after the restart")
    chart_node("full-fresh", "full", f"{fullname}-pqcd-full-2", P_FRESH, A_FRESH, TO_SENTRY, UP)
    if not wait_height(A_FRESH, height(A_FULL) - 1, 300): fail(f"the new node stopped at {height(A_FRESH)}")
    apis = {"validator": A_VAL, "sentry": A_SENTRY, "full": A_FULL, tag: A_JOIN, "full-fresh": A_FRESH}
    h = min(height(a) for a in apis.values()) - 2
    hashes = {t: block(a, h).get("block_hash") or block(a, h).get("hash") for t, a in apis.items()}
    roots = {t: block(a, h).get("state_root") for t, a in apis.items()}
    say(f"   block {h} on {len(apis)} nodes: {len(set(hashes.values()))} hash, {len(set(roots.values()))} state root")
    if len(set(hashes.values())) != 1 or None in hashes.values() or len(set(roots.values())) != 1:
        fail(f"nodes disagree at block {h}: {hashes} {roots}")
    evid = [t for t in apis if os.path.isdir(f"{D}/data-{t}/equivocation-evidence") and os.listdir(f"{D}/data-{t}/equivocation-evidence")]
    if evid: fail(f"evidence of a double vote where nobody voted twice: {evid}")
    if [x["status"] for x in validators()].count("active") != 2: fail(f"validators: {validators()}")
    json.dump({"chain": CHAIN, "rules_version_6_from": H6, "rules_version_7_from": H7, "rotation_height": R,
               "validator": JOINER, "consensus_pk_before": before, "consensus_pk_after": after,
               "final_height": h, "block_hash": hashes["full"], "state_root": roots["full"]},
              open(f"{D}/summary.json", "w"), indent=2)
    say("\nREHEARSAL PASSED")
    exit_code = 0
finally:
    for t in list(procs):
        try: stop(t)
        except Exception: pass
sys.exit(exit_code)
