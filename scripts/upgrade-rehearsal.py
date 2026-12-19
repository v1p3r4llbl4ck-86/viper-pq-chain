#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearsal of a rules upgrade with two separate pqcd binaries, on a private
network of one validator and two full nodes on localhost (UPGRADES.md).

    PQCD_OLD=<pqcd without the new rules> PQCD_NEW=<pqcd that knows them> \
        python3 scripts/upgrade-rehearsal.py <empty work directory>

It runs the five steps of a real upgrade and prints what it sees:
1. the network runs on the old binary;
2. the validator is upgraded, with the new rules scheduled a few blocks ahead;
3. the chain crosses the boundary: the node left on the old binary must stop
   one block before it and say why;
4. that node is upgraded in place and catches up;
5. a new node joins from an empty disk and replays the chain across the
   boundary. The three state roots must be equal.

The upgrade rehearsed is rules version 2 by default (block timestamps in
nanoseconds, strictly increasing): PQCD_OLD is a release up to v0.5.x, which
knows version 1 only, and PQCD_NEW a release from v0.6.0.

REHEARSE_RULES_VERSION=3 rehearses rules version 3 (agreement in two voting
phases, ADR-077): PQCD_OLD is a v0.6.x release, PQCD_NEW a build that knows
version 3. The versions below the rehearsed one are in force from the first
blocks on every node, old binary included. For a version with no released
rule yet, PQCD_NEW can be a build with the test-only feature `test-rules-v12`.
From version 7 on, the base holds version 6 (hybrid consensus signatures):
it comes at block 30 and the validator registers its classical key before.
Ports 46656-46677 on 127.0.0.1 must be free.
"""
import json, os, re, signal, subprocess, sys, time, urllib.request
if len(sys.argv) != 2 or not os.environ.get("PQCD_OLD") or not os.environ.get("PQCD_NEW"):
    sys.exit(__doc__)
D = os.path.abspath(sys.argv[1]); os.makedirs(D, exist_ok=True)
if os.listdir(D):
    sys.exit(f"{D} is not empty: give an empty work directory")
V1, V2 = os.path.abspath(os.environ["PQCD_OLD"]), os.path.abspath(os.environ["PQCD_NEW"])
CHAIN = "viper-forktest-1"
NEWV = int(os.environ.get("REHEARSE_RULES_VERSION", "2"))
# Rules versions both binaries know: in force from the first blocks.
BASE = [{"rules_version": x, "activation_height": x} for x in range(2, NEWV)]
# Rules version 6 (hybrid consensus signatures) needs the validator's
# classical key on chain first: when it is part of the base it comes a few
# blocks after version 5, and the validator registers its key in between.
H6 = 30
if NEWV > 6:
    BASE = [u if u["rules_version"] != 6 else {"rules_version": 6, "activation_height": H6} for u in BASE]
os.environ["VIPER_AUDIT_LOG_DIR"] = f"{D}/audit"; os.environ["VIPER_PASSPHRASE"] = "test-only-local"
def sh(*a):
    return subprocess.run(a, cwd=D, capture_output=True, text=True)
def say(*a): print(*a, flush=True)
def status(api):
    try:
        return json.load(urllib.request.urlopen(f"http://127.0.0.1:{api}/v1/status", timeout=3))
    except Exception:
        return None
def block(api, h):
    try:
        return json.load(urllib.request.urlopen(f"http://127.0.0.1:{api}/v1/blocks/{h}", timeout=3))
    except Exception:
        return None
def wait_height(api, h, secs):
    end = time.time() + secs
    while time.time() < end:
        s = status(api)
        if s and s["height"] >= h: return s
        time.sleep(1)
    return status(api)

# ── ceremony ──
sh(V2, "wallet", "create", "--network", CHAIN, "--output", "fa.json")
pk = [l.split()[3] for l in sh(V2, "wallet", "public-key", "fa.json").stdout.splitlines() if "Public key" in l][0]
c = sh(V2, "ceremony", "--chain-id", CHAIN, "--validators", "1", "--block-time-ms", "1000", "--namespace", "loc",
       "--release-name", "smoke", "--service-account", f"faucet:{pk}:1000000000000000",
       "--output", "values.json", "--secrets-output", "secrets.yaml")
say("ceremony exit", c.returncode)
v = json.load(open(f"{D}/values.json")); sec = open(f"{D}/secrets.yaml").read()
def secret_val(name, key):
    blk = sec.split(f"name: {name}\n", 1)[1].split("---", 1)[0]
    return re.search(rf"{key}: (\S+)", blk).group(1)
fullname = "smoke-viper-pq-chain"
open(f"{D}/genesis.json", "w").write(v["chain"]["genesis"]["inline"])

def start(tag, role, binary, ordinal, listen_field, p2p, api, bootstrap, upgrades):
    n = json.loads(v["chainNode"][role]["config"]["nodeJson"])
    n["data_dir"] = f"{D}/data-{tag}"; n["api_listen_addr"] = f"127.0.0.1:{api}"
    n["libp2p"][listen_field] = f"127.0.0.1:{p2p}"; n["libp2p"]["tcp_tls_fallback"] = False
    n["libp2p"]["quic_enabled"] = True; n["libp2p"]["bootstrap_peers"] = bootstrap
    if upgrades: n["devnet"]["upgrades"] = upgrades
    path = f"{D}/{tag}.json"; json.dump(n, open(path, "w"), indent=2)
    env = dict(os.environ); env["VIPER_NODE_ID"] = ordinal
    ident = f"{fullname}-pqcd-{role}-identity"
    env["VIPER_LIBP2P_SEED_SALT_HEX"] = secret_val(ident, "libp2p_seed_salt_hex")
    env["VIPER_KEM_SEED_SALT_HEX"] = secret_val(ident, "kem_seed_salt_hex")
    env["VIPER_GENESIS_PATH"] = f"{D}/genesis.json"; env["RUST_LOG"] = "info"
    if role == "validator":
        sf = f"{D}/consensus_seed"; open(sf, "w").write(secret_val("viper-validator-1-consensus", "consensus_seed")); os.chmod(sf, 0o600)
        env["VIPER_CONSENSUS_SEED_FILE"] = sf
    log = open(f"{D}/{tag}.log", "a")
    log.write(f"\n===== start {tag} with {os.path.basename(binary)} upgrades={upgrades}\n"); log.flush()
    p = subprocess.Popen([binary, "devnet-serve", path], env=env, stdout=log, stderr=subprocess.STDOUT, cwd=D, start_new_session=True)
    open(f"{D}/{tag}.pid", "w").write(str(p.pid))
    return p
def stop(p):
    p.send_signal(signal.SIGTERM)
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill(); p.wait()

VAPI, OAPI, NAPI = 46657, 46667, 46677
procs = {}
exit_code = 1
try:
    say("\n== 1. network on the old binary: validator + full node, no upgrade scheduled")
    procs["val"] = start("validator", "validator", V1, f"{fullname}-pqcd-validator-0", "validator_listen", 46656, VAPI, [], BASE or None)
    time.sleep(8)
    boot = json.loads(v["chainNode"]["sentry"]["config"]["nodeJson"])["libp2p"]["bootstrap_peers"][0]
    BOOT = [f"/ip4/127.0.0.1/udp/46656/quic-v1/p2p/{boot.rsplit('/p2p/', 1)[1]}"]
    procs["old"] = start("full-old", "full", V1, f"{fullname}-pqcd-full-0", "public_listen", 46666, OAPI, BOOT, BASE or None)
    s = wait_height(OAPI, 8, 60); sv = status(VAPI)
    say("validator", sv and (sv["height"], sv.get("rules_version")), "| full", s and (s["height"], s.get("rules_version")))

    if NEWV > 6:
        seed = open(f"{D}/consensus_seed").read().strip()
        r = sh(V1, "wallet", "import-seed", seed, "--network", CHAIN, "--output", "op0.json")
        r = r if r.returncode else sh(V1, "wallet", "register-classical-key", "op0.json", "--node", f"http://127.0.0.1:{OAPI}")
        say("classical key of the validator registered under version 5: exit", r.returncode,
            "|", (r.stdout or r.stderr).strip().splitlines()[-1][:160])
        s = wait_height(VAPI, H6 + 5, 90)
        say("past block", H6, ": validator", s and (s["height"], s.get("rules_version")))
        if r.returncode or not s or s["height"] < H6 + 5 or s.get("rules_version") != 6:
            raise SystemExit("the base network did not reach rules version 6")

    H = status(VAPI)["height"] + 30
    UP = BASE + [{"rules_version": NEWV, "activation_height": H}]
    say(f"\n== 2. the validator is upgraded: new binary, rules version {NEWV} from block {H}. The full node stays old.")
    stop(procs["val"])
    procs["val"] = start("validator", "validator", V2, f"{fullname}-pqcd-validator-0", "validator_listen", 46656, VAPI, [], UP)
    s = wait_height(VAPI, H - 5, 60)
    say("before the boundary: validator", (s["height"], s["rules_version"], s["next_upgrade"]), "| old full", status(OAPI)["height"])

    say(f"\n== 3. the chain crosses block {H}")
    s = wait_height(VAPI, H + 8, 90); time.sleep(5); so = status(OAPI)
    say("validator", (s["height"], s["rules_version"], s["next_upgrade"]))
    say("old full node stopped at", so["height"], "(boundary - 1 =", H - 1, ")")
    why = [l for l in open(f"{D}/full-old.log") if "rules version" in l]
    say("old full node says:", (why[-1].strip()[-260:] if why else "NOTHING IN THE LOG"))

    say("\n== 4. the old full node is upgraded in place (same data directory)")
    stop(procs["old"])
    procs["old"] = start("full-old", "full", V2, f"{fullname}-pqcd-full-0", "public_listen", 46666, OAPI, BOOT, UP)
    target = status(VAPI)["height"]
    s = wait_height(OAPI, target, 90)
    say("upgraded full node at", s and s["height"], "validator at", status(VAPI)["height"])

    say("\n== 5. a new node joins from an empty disk and replays the chain across the boundary")
    procs["new"] = start("full-new", "full", V2, f"{fullname}-pqcd-full-1", "public_listen", 46676, NAPI, BOOT, UP)
    target = status(VAPI)["height"]
    s = wait_height(NAPI, target, 120)
    say("new full node at", s and s["height"])
    time.sleep(3)
    h = min(x["height"] for x in (status(VAPI), status(OAPI), status(NAPI)) if x) - 2
    roots = {name: (block(api, h) or {}).get("state_root") for name, api in (("validator", VAPI), ("upgraded", OAPI), ("new", NAPI))}
    say(f"state root at height {h}:", roots)
    ok = len(set(roots.values())) == 1 and None not in roots.values() and so["height"] == H - 1 and bool(why)
    say("REHEARSAL PASSED" if ok else "REHEARSAL FAILED")
    exit_code = 0 if ok else 1
finally:
    for p in procs.values():
        try: stop(p)
        except Exception: pass
    say("stopped")
sys.exit(exit_code)
