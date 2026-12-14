#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearsal: validators join a network of one, under rules version 3.

A local network laid out like a public one — one validator, a sentry in
front of it, a full node with the public API, a faucet — moves to rules
versions 3 and 4 (agreement in two voting phases, ADR-077; admission of
validators, ADR-078) with its one validator. Then three operators do what
docs/validator-onboarding.md says: a wallet, an account opened by the
faucet, the bond sent by the network's operator, a node of their own that
reaches the network through the sentry only, `pqcd wallet
register-validator`. Each is a candidate until the next activation height
(a multiple of 60 blocks). The script checks that

  * a registration with a bond below the minimum registers nothing;

  * the chain goes on after each activation and every validator of the
    new set builds blocks in its turn;
  * with four validators, one joined validator down does not stop it;
  * with four validators, the first validator down does not stop it either:
    the joined ones agree among themselves through the sentry;
  * the third operator joins and leaves with scripts/join-validator.sh, as
    an invited operator would: after the exit it is out of the set at
    once, its node can be stopped, and the bond is back on its account at
    the end of the unbonding period;
  * every node ends on the same block and state root.

  PQCD=target/release/pqcd scripts/validators-join-rehearsal.py <empty work dir>

Ports 46656-46699 on 127.0.0.1 must be free. Takes about twelve minutes.
"""
import json, os, re, signal, subprocess, sys, time, urllib.request
if len(sys.argv) != 2 or not os.environ.get("PQCD"):
    sys.exit(__doc__)
D = os.path.abspath(sys.argv[1]); os.makedirs(D, exist_ok=True)
if os.listdir(D):
    sys.exit(f"{D} is not empty: give an empty work directory")
BIN = os.path.abspath(os.environ["PQCD"])
CHAIN = "viper-jointest-1"
UP = [{"rules_version": 2, "activation_height": 2}, {"rules_version": 3, "activation_height": 3},
      {"rules_version": 4, "activation_height": 4}]
BOND = 1_000_000_000_000  # VALIDATOR_MIN_SELF_BOND, rules version 4 (ADR-078)
GUEST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "join-validator.sh")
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
    say("== 1. one validator, a sentry, a full node, a faucet; rules versions 3 and 4 from blocks 3 and 4")
    chart_node("validator", "validator", f"{fullname}-pqcd-validator-0", P_VAL, A_VAL, [])
    time.sleep(6)
    chart_node("sentry", "sentry", f"{fullname}-pqcd-sentry-0", P_SENTRY, A_SENTRY, TO_VALIDATOR)
    time.sleep(6)
    chart_node("full", "full", f"{fullname}-pqcd-full-0", P_FULL, A_FULL, TO_SENTRY)
    if not wait_height(A_FULL, 6, 90): fail("the full node does not follow the validator")
    s = status(A_FULL)
    if s["rules_version"] != 4: fail(f"rules version {s['rules_version']} at block {s['height']}")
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
        if k == 3:
            # The third operator does it the way an invited one would: with
            # scripts/join-validator.sh on a directory laid out like the one
            # scripts/join-testnet.sh makes.
            say("\n== 4. operator 3: the same with scripts/join-validator.sh")
            gd = f"{D}/guest"; os.makedirs(f"{gd}/bin"); os.symlink(BIN, f"{gd}/bin/pqcd")
            api = 46670 + 4 * k + 1
            n = node_json("full")
            n["node_id"] = tag; n["data_dir"] = f"{gd}/data"; n["api_listen_addr"] = f"127.0.0.1:{api}"
            n["libp2p"]["public_listen"] = f"127.0.0.1:{46670 + 4 * k}"
            n["libp2p"]["tcp_tls_fallback"] = False; n["libp2p"]["quic_enabled"] = True
            n["libp2p"]["bootstrap_peers"] = TO_SENTRY; n["devnet"]["upgrades"] = UP
            json.dump(n, open(f"{gd}/node.json", "w"), indent=2); os.chmod(f"{gd}/node.json", 0o600)
            guest = [GUEST, "--dir", gd, "--node", f"http://127.0.0.1:{A_FULL}",
                     "--faucet", f"http://127.0.0.1:{A_FAUCET}/faucet"]
            r = sh(GUEST, "register", *guest[1:])
            if r.returncode == 0: fail("join-validator.sh register worked before request")
            r = sh(GUEST, "request", *guest[1:], "--name", "guest-three")
            if r.returncode: fail(f"join-validator.sh request: {(r.stderr or r.stdout)[-400:]}")
            req = dict(l.split(":", 1) for l in open(f"{gd}/validator-request.txt").read().splitlines())
            addr_hex = req["address"].strip()
            c = json.load(open(f"{gd}/node.json"))
            if (c["devnet"]["role"], c["devnet"]["proposer_address_hex"], c["libp2p"]["public_listen"]) != ("validator", addr_hex, None):
                fail(f"request left the config as {c['devnet'].get('role')}, {c['libp2p']}")
            if not re.fullmatch(r"[0-9a-f]{64}", addr_hex) or len(req["public key"].strip()) < 64 or "unknown" in req["peer id"]:
                fail(f"the request is incomplete: {req}")
            if os.stat(f"{gd}/validator-keystore.json").st_mode & 0o077:
                fail("validator-keystore.json is readable by others")
            say("   request:", ", ".join(f"{a} {b.strip()[:16]}" for a, b in req.items()))
            launch(tag, json.load(open(f"{gd}/node.json")),
                   {"VIPER_NODE_ID": tag, "VIPER_LIBP2P_SEED_SALT_HEX": os.urandom(32).hex(),
                    "VIPER_KEM_SEED_SALT_HEX": os.urandom(32).hex()})
            if not wait_height(api, height(A_FULL) - 1, 90): fail(f"{tag} does not reach the tip (at {height(api)})")
            r = sh(GUEST, "register", *guest[1:])
            if r.returncode == 0 or "bond" not in r.stderr: fail(f"register before the bond: {r.returncode} {r.stderr[-300:]}")
            r = sh(BIN, "wallet", "send", "faucet.json", "--to", addr_hex, "--amount", str(BOND + 10_000_000),
                   "--node", f"http://127.0.0.1:{A_FULL}")
            if r.returncode: fail(f"sending the bond: {(r.stderr or r.stdout)[-300:]}")
            end = time.time() + 30
            while time.time() < end and int((get(A_FULL, f"/v1/accounts/{addr_hex}") or {}).get("balance", 0)) < BOND:
                time.sleep(1)
            r = sh(GUEST, "register", *guest[1:])
            if r.returncode:
                tx = (re.search(r"transaction ([0-9a-f]{64})", r.stderr) or [None, ""])[1]
                fail(f"join-validator.sh register: {(r.stderr or r.stdout)[-400:]}\n   account {get(A_FULL, f'/v1/accounts/{addr_hex}')}"
                     f"\n   tx {get(A_FULL, f'/v1/txs/{tx}')}\n   validators {validators()}")
            registered_at = height(A_FULL)
            say("   " + r.stdout.strip().splitlines()[-2])
            end = time.time() + (EPOCH + 30) * 2
            while time.time() < end and addr_hex not in active(): time.sleep(2)
            if addr_hex not in active(): fail(f"the guest is not active {EPOCH + 30} blocks after {registered_at}: {validators()}")
            mine = [x for x in validators() if x["address"] == addr_hex][0]
            if mine["node_id"] != "guest-three": fail(f"the validator list names it {mine['node_id']}")
            joined.append((tag, api, addr_hex))
            h = goes_on(3 * len(active()), 240, "four validators")
            r = sh(GUEST, "status", *guest[1:])
            if r.returncode or "validator: active" not in r.stdout: fail(f"join-validator.sh status: {r.stdout[-300:]} {r.stderr[-200:]}")
            say("   " + " | ".join(r.stdout.strip().splitlines()[2:]))
            continue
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
        # A bond below the floor is refused and nothing is registered.
        r = sh(BIN, "wallet", "register-validator", ks, "--node", f"http://127.0.0.1:{A_FULL}",
               "--node-id", tag, "--self-bond", "1000000")
        time.sleep(4)
        if any(x["address"] == addr_hex for x in validators()):
            fail(f"{tag} registered with a bond below the minimum: {validators()}")
        # The operator of the network sends the bond; then the registration.
        # The refused one still sits in the pools of the nodes that do not
        # build blocks (for 30 blocks): the new one takes its place by
        # paying a higher fee.
        r = sh(BIN, "wallet", "send", "faucet.json", "--to", addr_hex, "--amount", str(BOND),
               "--node", f"http://127.0.0.1:{A_FULL}")
        if r.returncode: fail(f"sending the bond: {(r.stderr or r.stdout)[-300:]}")
        end = time.time() + 30
        while time.time() < end and int((get(A_FULL, f"/v1/accounts/{addr_hex}") or {}).get("balance", 0)) < BOND:
            time.sleep(1)
        end = time.time() + 30
        while time.time() < end:
            r = sh(BIN, "wallet", "register-validator", ks, "--node", f"http://127.0.0.1:{A_FULL}",
                   "--node-id", tag, "--self-bond", str(BOND), "--fee", "40000")
            if r.returncode == 0: break
            time.sleep(3)
        if r.returncode: fail(f"register-validator: {(r.stderr or r.stdout)[-400:]}")
        end = time.time() + 20
        while time.time() < end and not any(x["address"] == addr_hex for x in validators()): time.sleep(1)
        mine = [x for x in validators() if x["address"] == addr_hex]
        registered_at = height(A_FULL)
        if not mine or (mine[0]["status"] != "candidate" and registered_at % EPOCH not in (0, 1, 2)):
            fail(f"{tag} must be a candidate until the next activation height: {mine} at block {registered_at}")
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
        if since < (registered_at // EPOCH + 1) * EPOCH and registered_at % EPOCH not in (0, 1, 2):
            fail(f"{tag} active at block {since}, before the activation height after {registered_at}")
        say(f"   candidate at block {registered_at}, active by block {since}: {n_active} validators, "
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

    say("\n== 7. the guest leaves with scripts/join-validator.sh")
    tag, api, addr_hex = joined[2]
    before = int(get(A_FULL, f"/v1/accounts/{addr_hex}")["balance"])
    r = sh(GUEST, "leave", *guest[1:])
    if r.returncode: fail(f"join-validator.sh leave: {(r.stderr or r.stdout)[-400:]}")
    left_at = height(A_FULL)
    if addr_hex in active() or len(active()) != 3: fail(f"after the exit the active set is {active()}")
    r = sh(GUEST, "leave", *guest[1:])
    if r.returncode == 0: fail("a second exit was accepted")
    stop(tag); h = goes_on(6, 120, "the guest gone and its node off")
    say(f"   out of the set at block {left_at}, node stopped: three validators went on to block {h}")
    if not wait_height(A_FULL, left_at + 125, 400): fail("the chain did not reach the end of the unbonding period")
    mine = [x for x in validators() if x["address"] == addr_hex][0]
    after = int(get(A_FULL, f"/v1/accounts/{addr_hex}")["balance"])
    # The exit paid its fee out of the same account.
    if mine["status"] != "exited" or not BOND - 1_000_000 <= after - before <= BOND:
        fail(f"after the unbonding period: {mine['status']}, balance {before} -> {after}")
    r = sh(GUEST, "status", *guest[1:])
    say(f"   exited by block {height(A_FULL)}, the bond of {BOND} is back | " + r.stdout.strip().splitlines()[-2])
    say("\nREHEARSAL PASSED")
    exit_code = 0
finally:
    for t in list(procs):
        try: stop(t)
        except Exception: pass
sys.exit(exit_code)
