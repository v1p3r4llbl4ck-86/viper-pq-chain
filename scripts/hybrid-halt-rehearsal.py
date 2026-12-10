#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearsal of the way out when a chain stops at the second height of the
hybrid move (rules version 6, ADR-088) for lack of a quorum of validators
with a classical key, on a private network on localhost.

    PQCD_OLD=<pqcd> PQCD_NEW=<pqcd> python3 scripts/hybrid-halt-rehearsal.py <empty dir>

Both variables may name the same binary (0.16.0 or later). Four validators;
version 5 at H1, version 6 at H2. After H1 only two validators register a
classical key, so the chain stops at H2. The "emergency release" is a
restart with version 6 moved to H3 > H2 (on a private network the schedule
is configuration): the validators that signed at H2 must be among the first
three restarted, or all four restarted together (UPGRADES.md, "Rollback").
The chain resumes under version 5, the missing keys are registered, H3 is
crossed with composite signatures, and every node ends on the same block and
state root. A node left on the old schedule stops at H2-1 and says why.

Ports 46656-46699 on 127.0.0.1 must be free. Takes about twenty minutes.
"""
import json, os, re, signal, subprocess, sys, time, urllib.request
if len(sys.argv) != 2 or not os.environ.get("PQCD_OLD") or not os.environ.get("PQCD_NEW"):
    sys.exit(__doc__)
D = os.path.abspath(sys.argv[1]); os.makedirs(D, exist_ok=True)
if os.listdir(D):
    sys.exit(f"{D} is not empty: give an empty work directory")
OLD, NEW = os.path.abspath(os.environ["PQCD_OLD"]), os.path.abspath(os.environ["PQCD_NEW"])
CHAIN = "viper-hybridtest-1"
BASE = [{"rules_version": 2, "activation_height": 2}, {"rules_version": 3, "activation_height": 3},
        {"rules_version": 4, "activation_height": 4}]
BOND = 1_000_000_000_000
EPOCH = 60
ML_DSA_65, COMPOSITE = 2, 48
os.environ["VIPER_AUDIT_LOG_DIR"] = f"{D}/audit"; os.environ["VIPER_PASSPHRASE"] = "test-only-local"
def sh(*a):
    return subprocess.run(a, cwd=D, capture_output=True, text=True)
def say(*a): print(*a, flush=True)
def plain(line): return re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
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
sh(OLD, "wallet", "create", "--network", CHAIN, "--output", "faucet.json")
def public_key(ks):
    return [l.split()[3] for l in sh(OLD, "wallet", "public-key", ks).stdout.splitlines() if "Public key" in l][0]
def address_of(binary, ks):
    return next(t for l in sh(binary, "wallet", "address", ks).stdout.splitlines() for t in l.split()
                if re.fullmatch(r"[0-9a-f]{64}", t))
c = sh(OLD, "ceremony", "--chain-id", CHAIN, "--validators", "1", "--block-time-ms", "1000", "--namespace", "loc",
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
P_VAL, P_SENTRY, P_FULL, P_STALE, P_FRESH = 46656, 46660, 46664, 46690, 46694
A_VAL, A_SENTRY, A_FULL, A_FAUCET, A_STALE, A_FRESH = 46657, 46661, 46665, 46669, 46691, 46695
TO_VALIDATOR = [f"/ip4/127.0.0.1/udp/{P_VAL}/quic-v1/p2p/{VALIDATOR_PEER}"]
TO_SENTRY = [f"/ip4/127.0.0.1/udp/{P_SENTRY}/quic-v1/p2p/{SENTRY_PEER}"]
GENESIS_VALIDATOR = node_json("validator")["devnet"]["validators"][0]["address_hex"]

procs, binaries, envs = {}, {}, {}
def launch(tag, binary, upgrades=None, env_extra=None):
    """Start (or start again) the node `tag` on `binary`; `upgrades`
    replaces the schedule in its configuration when given."""
    path = f"{D}/{tag}.json"; n = json.load(open(path))
    if upgrades is not None:
        n["devnet"]["upgrades"] = upgrades; json.dump(n, open(path, "w"), indent=2)
    if env_extra is not None: envs[tag] = env_extra
    env = dict(os.environ); env.update(envs[tag])
    env["VIPER_GENESIS_PATH"] = f"{D}/genesis.json"; env["RUST_LOG"] = "info"
    log = open(f"{D}/{tag}.log", "a")
    log.write(f"\n===== start {tag} with {os.path.basename(binary)}, upgrades {n['devnet'].get('upgrades')}\n"); log.flush()
    procs[tag] = subprocess.Popen([binary, "devnet-serve", path], env=env, stdout=log, stderr=subprocess.STDOUT,
                                  cwd=D, start_new_session=True)
    binaries[tag] = binary
def write_config(tag, n):
    path = f"{D}/{tag}.json"; json.dump(n, open(path, "w"), indent=2); os.chmod(path, 0o600)
def chart_node(tag, role, pod, p2p, api, bootstrap, binary, upgrades):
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
    write_config(tag, n); launch(tag, binary, env_extra=env)
def stop(tag):
    p = procs.pop(tag)
    p.send_signal(signal.SIGTERM)
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill(); p.wait()

def validators():
    return get(A_FULL, "/v1/validators") or []
def active():
    return sorted(x["address"] for x in validators() if x["status"] == "active")
def goes_on(blocks, secs, what):
    h = height(A_FULL)
    if not wait_height(A_FULL, h + blocks, secs):
        fail(f"{what}: the chain stayed at {height(A_FULL)} (was {h})")
    return h + blocks
def commits(h):
    """(validator, sig_alg_id, signature_bytes) of block h, from a node on
    the new binary."""
    return [(c["validator"], c["sig_alg_id"], c["signature_bytes"]) for c in block(A_FULL, h).get("commit_signatures", [])]
def hybrid(api=None): return (status(api or A_FULL) or {}).get("hybrid") or {}
def hybrid_status_cli():
    r = sh(NEW, "wallet", "hybrid-status", "--node", f"http://127.0.0.1:{A_FULL}")
    for line in (r.stdout + r.stderr).strip().splitlines(): say("      |", line)
    return r.returncode
def signs(addr, first, last):
    return [h for h in range(first, last + 1) if any(val == addr for val, _, _ in commits(h))]

exit_code = 1
T0 = time.time()
def el(): return f"[t+{int(time.time() - T0)}s]"
def grep_logs(tags, pats, since_marker=None):
    out = []
    for t in tags:
        try: lines = open(f"{D}/{t}.log").read().splitlines()
        except FileNotFoundError: continue
        for l in lines:
            p = plain(l)
            if any(re.search(x, p, re.I) for x in pats): out.append(f"{t}: {p[-300:]}")
    return out
VALS = ["validator", "joiner-1", "joiner-2", "joiner-3"]
def evidence_dirs():
    return [t for t in list(procs) + VALS + ["full", "sentry", "full-stale"]
            if os.path.isdir(f"{D}/data-{t}/equivocation-evidence") and os.listdir(f"{D}/data-{t}/equivocation-evidence")]
try:
    say(f"== 1. four validators, rules version 4")
    chart_node("validator", "validator", f"{fullname}-pqcd-validator-0", P_VAL, A_VAL, [], OLD, BASE)
    time.sleep(6)
    chart_node("sentry", "sentry", f"{fullname}-pqcd-sentry-0", P_SENTRY, A_SENTRY, TO_VALIDATOR, OLD, BASE)
    time.sleep(6)
    chart_node("full", "full", f"{fullname}-pqcd-full-0", P_FULL, A_FULL, TO_SENTRY, OLD, BASE)
    if not wait_height(A_FULL, 6, 90): fail("the full node does not follow the validator")
    flog = open(f"{D}/faucet.log", "a")
    def start_faucet(binary):
        procs["faucet"] = subprocess.Popen([binary, "faucet-serve", "faucet.json", "--node", f"http://127.0.0.1:{A_FULL}",
                                            "--listen", f"127.0.0.1:{A_FAUCET}", "--cooldown-secs", "1"],
                                           stdout=flog, stderr=subprocess.STDOUT, cwd=D, start_new_session=True)
    start_faucet(OLD); time.sleep(4)
    joined = []
    for k in (1, 2, 3):
        tag = f"joiner-{k}"; ks = f"op{k}.json"; api = 46670 + 4 * k + 1
        sh(OLD, "wallet", "create", "--network", CHAIN, "--output", ks)
        addr_hex = address_of(OLD, ks)
        ok(sh(OLD, "wallet", "faucet", ks, "--url", f"http://127.0.0.1:{A_FAUCET}/faucet"), "faucet")
        ok(sh(OLD, "wallet", "export-seed", ks, "--output-file", f"seed{k}", "--yes"), "export-seed")
        seed = open(f"{D}/seed{k}").read().strip(); os.remove(f"{D}/seed{k}")
        json.dump({"validators": [{"address_hex": addr_hex, "sig_alg_id": 2, "commit_seed_hex": seed}]},
                  open(f"{D}/keystore{k}.json", "w")); os.chmod(f"{D}/keystore{k}.json", 0o600)
        n = node_json("validator")
        n["node_id"] = tag; n["data_dir"] = f"{D}/data-{tag}"; n["api_listen_addr"] = f"127.0.0.1:{api}"
        n["libp2p"]["validator_listen"] = f"127.0.0.1:{46670 + 4 * k}"
        n["libp2p"]["tcp_tls_fallback"] = False; n["libp2p"]["quic_enabled"] = True
        n["libp2p"]["bootstrap_peers"] = TO_SENTRY; n["devnet"]["upgrades"] = BASE
        n["devnet"]["proposer_address_hex"] = addr_hex; n["devnet"]["keystore_path"] = f"{D}/keystore{k}.json"
        write_config(tag, n)
        launch(tag, OLD, env_extra={"VIPER_NODE_ID": tag, "VIPER_LIBP2P_SEED_SALT_HEX": os.urandom(32).hex(),
                                    "VIPER_KEM_SEED_SALT_HEX": os.urandom(32).hex()})
        if not wait_height(api, height(A_FULL) - 1, 90): fail(f"{tag} does not reach the tip (at {height(api)})")
        ok(sh(OLD, "wallet", "send", "faucet.json", "--to", addr_hex, "--amount", str(BOND),
              "--node", f"http://127.0.0.1:{A_FULL}"), "sending the bond")
        wait_for("the bond", 40, lambda: int((get(A_FULL, f"/v1/accounts/{addr_hex}") or {}).get("balance", 0)) >= BOND)
        end = time.time() + 40
        while time.time() < end:
            r = sh(OLD, "wallet", "register-validator", ks, "--node", f"http://127.0.0.1:{A_FULL}",
                   "--node-id", tag, "--self-bond", str(BOND))
            if r.returncode == 0: break
            time.sleep(3)
        ok(r, "register-validator")
        wait_for(f"{tag} active", (EPOCH + 40) * 2, lambda: addr_hex in active())
        joined.append((tag, api, addr_hex, ks))
        goes_on(2 * len(active()), 240, f"{len(active())} validators")
        say(f"   {tag} active at block {height(A_FULL)}: {len(active())} validators {el()}")
    chart_node("full-stale", "full", f"{fullname}-pqcd-full-1", P_STALE, A_STALE, TO_SENTRY, OLD, BASE)
    if not wait_height(A_STALE, height(A_FULL) - 2, 120): fail("the second full node does not follow")
    APIS = {"validator": A_VAL, "sentry": A_SENTRY, "full": A_FULL, "full-stale": A_STALE, **{t: a for t, a, _, _ in joined}}
    ADDR = {"validator": GENESIS_VALIDATOR, **{t: a for t, _, a, _ in joined}}
    NAME = {a: t for t, a in ADDR.items()}

    H1 = height(A_FULL) + 130; H2 = H1 + 40; H3 = H2 + 90
    UP = BASE + [{"rules_version": 5, "activation_height": H1}, {"rules_version": 6, "activation_height": H2}]
    UP2 = BASE + [{"rules_version": 5, "activation_height": H1}, {"rules_version": 6, "activation_height": H3}]
    say(f"\n== 2. rolling restart with v5 at {H1}, v6 at {H2} {el()}")
    stop("faucet")
    for tag in ["full", "sentry", "full-stale", "joiner-3", "joiner-2", "joiner-1", "validator"]:
        api = APIS[tag]
        stop(tag); time.sleep(2); launch(tag, NEW, upgrades=UP)
        wait_for(f"{tag} back", 90, lambda: status(api))
        if tag == "full": start_faucet(NEW)
        h = goes_on(3, 180, f"after restarting {tag}")
        if height(A_FULL) >= H1 - 5: fail("H1 too close")
    say(f"   all nodes on the schedule at block {height(A_FULL)} {el()}")

    say(f"\n== 3. block {H1}: v5; register classical keys for validator and joiner-1 only")
    if not wait_height(A_FULL, H1 + 2, (H1 - height(A_FULL)) * 3 + 120): fail(f"did not reach {H1}")
    say("   block", H1 - 1, "rules", block(A_FULL, H1 - 1).get("rules_version"), "| block", H1, "rules", block(A_FULL, H1).get("rules_version"))
    seed0 = open(f"{D}/consensus_seed").read().strip()
    ok(sh(NEW, "wallet", "import-seed", seed0, "--network", CHAIN, "--output", "op0.json"), "import-seed")
    KS = {"validator": "op0.json", **{t: k for t, _, _, k in joined}}
    for name in ("validator", "joiner-1"):
        ok(sh(NEW, "wallet", "register-classical-key", KS[name], "--node", f"http://127.0.0.1:{A_FULL}"), f"rck {name}")
    wait_for("two ready validators", 60, lambda: hybrid().get("ready_validators") == 2)
    say("   hybrid-status (2 of 4):"); rc = hybrid_status_cli(); say("   exit", rc)
    if rc == 0: fail("hybrid-status must fail with 2 of 4")
    if height(A_FULL) >= H2 - 3: fail("H2 came too early")

    say(f"\n== 4. block {H2}: v6 with 2 of 4 ready -> the chain must stop {el()}")
    wait_height(A_FULL, H2 - 1, (H2 - height(A_FULL)) * 3 + 60)
    t_stuck = time.time()
    time.sleep(90)
    hs = {t: height(a) for t, a in APIS.items()}
    say(f"   heights after 90 s at the stop: {hs} {el()}")
    if max(hs.values()) >= H2: fail(f"the chain crossed {H2} with 2 of 4 ready")
    say("   hybrid:", {k: hybrid().get(k) for k in ("active", "activation_height", "ready_validators", "quorum", "quorum_ready")})
    for t in VALS: say(f"   {t} local:", (hybrid(APIS[t]).get("local") or [{}])[0], "refusing:", hybrid(APIS[t]).get("refusing_to_sign"))
    stuck_lines = grep_logs(VALS + ["full"], [rf"height[=: ]+{H2}\b", "CANNOT SIGN", "quorum"])
    say(f"   {len(stuck_lines)} log lines about height {H2}; last 25:")
    for l in stuck_lines[-25:]: say("     ", l)
    open(f"{D}/stuck-lines.txt", "w").write("\n".join(stuck_lines))

    say(f"\n== 5. emergency release: v6 moved to {H3} {el()}")
    t_em = time.time()
    for t in VALS + ["full", "sentry"]: stop(t)
    for t in VALS: say(f"   signing record of {t} at the stop:", open(f"{D}/data-{t}/bft-signed.json").read().strip())
    say("   stopped the 4 validators, the full node and the sentry; full-stale (forgotten) left running on the old schedule")
    for tag in ["sentry", "full"]:
        launch(tag, NEW, upgrades=UP2); wait_for(f"{tag} back", 90, lambda: status(APIS[tag]))
    for tag in ["validator", "joiner-1", "joiner-2"]:
        launch(tag, NEW, upgrades=UP2); wait_for(f"{tag} back", 90, lambda: status(APIS[tag]))
    say(f"   sentry, full, validator, joiner-1, joiner-2 back on the new schedule (joiner-3 = forgotten) {el()}")
    if not wait_height(A_FULL, H2, 600): fail(f"the chain did not resume at {H2} with 3 of 4 on the new schedule")
    t_res = time.time()
    b = block(A_FULL, H2)
    say(f"   RESUMED: block {H2} after {int(t_res - t_em)} s from the emergency stop ({int(t_res - t_stuck)} s after the halt) {el()}")
    say(f"   block {H2}: rules_version {b.get('rules_version')}, proposer {NAME.get(b.get('proposer'))}, "
        f"commit {[(NAME.get(c['validator']), c['sig_alg_id'], c['signature_bytes'], c.get('round')) for c in b.get('commit_signatures', [])]}")
    say("   block keys:", sorted(k for k in b if k != "transactions"), "| round fields:", {k: b[k] for k in b if "round" in k})
    for t in ["validator", "joiner-1", "joiner-2"]: say(f"   signing record of {t} after the resume:", open(f"{D}/data-{t}/bft-signed.json").read().strip())
    resume_lines = grep_logs(["validator", "joiner-1", "joiner-2"], ["resuming a height", rf"height[=: ]+{H2}\b.*round", "finaliz"])
    for l in resume_lines[:20]: say("     ", l)
    goes_on(5, 120, "after the resume")

    say(f"\n== 7a. the forgotten validator: joiner-3 started on the OLD schedule (v6 at {H2}) {el()}")
    launch("joiner-3", NEW, upgrades=UP)
    time.sleep(60)
    say(f"   joiner-3 height {height(APIS['joiner-3'])}, chain at {height(A_FULL)}; full-stale (never restarted) at {height(A_STALE)}")
    say("   joiner-3 hybrid:", {k: hybrid(APIS['joiner-3']).get(k) for k in ("activation_height", "active", "refusing_to_sign")})
    for l in grep_logs(["joiner-3"], ["rules version", "reject", "refus", "invalid", "mismatch", "error", "fork", "CANNOT"])[-12:]: say("     ", l)
    say(f"\n== 7b. the forgotten full node restarted on the OLD schedule {el()}")
    stop("full-stale"); launch("full-stale", NEW, upgrades=UP)
    time.sleep(45)
    say(f"   full-stale height {height(A_STALE)}, chain at {height(A_FULL)}")
    with open(f"{D}/full-stale.log") as f: fs_lines = f.read().split("===== start full-stale")[-1].splitlines()
    for l in [plain(x) for x in fs_lines if re.search("rules version|reject|refus|invalid|mismatch|error|fork|warn", x, re.I)][-12:]: say("     ", l[-300:])
    sig1 = signs(ADDR["joiner-3"], H2, height(A_FULL))
    say("   blocks from", H2, "signed by joiner-3 while on the old schedule:", sig1[:10])

    say(f"\n== 6. register the two missing keys under v5, fix the forgotten nodes, cross {H3} {el()}")
    for name in ("joiner-2", "joiner-3"):
        ok(sh(NEW, "wallet", "register-classical-key", KS[name], "--node", f"http://127.0.0.1:{A_FULL}"), f"rck {name}")
    wait_for("four ready validators", 90, lambda: hybrid().get("ready_validators") == 4)
    stop("joiner-3"); launch("joiner-3", NEW, upgrades=UP2)
    stop("full-stale"); launch("full-stale", NEW, upgrades=UP2)
    if not wait_height(APIS["joiner-3"], height(A_FULL) - 1, 180): fail("joiner-3 did not catch up on the new schedule")
    say(f"   joiner-3 back on the new schedule at {height(APIS['joiner-3'])}; full-stale at {height(A_STALE)}")
    say("   hybrid-status (4 of 4):"); rc = hybrid_status_cli(); say("   exit", rc)
    for t in VALS: say(f"   {t} can_sign:", (hybrid(APIS[t]).get("local") or [{}])[0].get("can_sign"))
    if height(A_FULL) >= H3 - 2: say("   WARNING: H3 reached before everything was ready")
    if not wait_height(A_FULL, H3 + 8, (H3 - height(A_FULL)) * 3 + 240): fail(f"did not cross {H3}")
    for h in (H2, H3 - 1, H3, H3 + 1, H3 + 7):
        bb = block(A_FULL, h)
        say(f"   block {h}: rules {bb.get('rules_version')} commit {sorted((NAME.get(c['validator']), c['sig_alg_id'], c['signature_bytes']) for c in bb.get('commit_signatures', []))}")
    for h in range(H2, H3):
        if block(A_FULL, h).get("rules_version") != 5: fail(f"block {h} not v5")
    for h in range(H3, H3 + 8):
        bb = block(A_FULL, h)
        if bb.get("rules_version") != 6 or {c["sig_alg_id"] for c in bb["commit_signatures"]} != {COMPOSITE}: fail(f"block {h}: {bb.get('rules_version')}")
    h = goes_on(3, 60, "end")
    for t, a in APIS.items():
        if not wait_height(a, h, 150): fail(f"{t} did not reach {h} (at {height(a)})")
    hashes = {t: block(a, h).get("block_hash") or block(a, h).get("hash") for t, a in APIS.items()}
    roots = {t: block(a, h).get("state_root") for t, a in APIS.items()}
    say(f"   block {h} on {len(APIS)} nodes: {len(set(hashes.values()))} hash, {len(set(roots.values()))} state root")
    if len(set(hashes.values())) != 1 or len(set(roots.values())) != 1: fail(f"disagree: {hashes} {roots}")
    ev = evidence_dirs()
    say("   equivocation-evidence dirs non-empty:", ev)
    bad = grep_logs(list(APIS), ["equivocat", "double", "refus", "guard", "conflict", r"\bWAL\b", "resuming a height"])
    open(f"{D}/guard-lines.txt", "w").write("\n".join(bad))
    say(f"   {len(bad)} log lines match equivocat|double|refus|guard|conflict|WAL|resuming (guard-lines.txt); first 30:")
    for l in bad[:30]: say("     ", l)
    json.dump({"H1": H1, "H2": H2, "H3": H3, "final": h, "hash": hashes["full"], "root": roots["full"],
               "resume_secs_from_emergency": int(t_res - t_em), "halt_secs": int(t_res - t_stuck), "total_secs": int(time.time() - T0)},
              open(f"{D}/summary.json", "w"), indent=2)
    say(f"\nHALT REHEARSAL PASSED {el()}")
    exit_code = 0
finally:
    for t in list(procs):
        try: stop(t)
        except Exception: pass
sys.exit(exit_code)
