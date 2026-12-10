#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Rehearsal of the move to hybrid signatures (rules versions 5 and 6,
ADR-088) with two real binaries, on a private network on localhost.

    PQCD_OLD=<pqcd v0.15.x> PQCD_NEW=<pqcd that knows versions 5 and 6> \
        python3 scripts/hybrid-rehearsal.py <empty work directory>

The network is laid out like the public one: a first validator, a sentry, a
full node with the public API, a faucet, and three validators that joined
with `pqcd wallet register-validator`. It does what UPGRADES.md ("Hybrid
signatures") asks of a public network, in the same order:

 1. the network of four validators runs on the old binary, rules version 4;
 2. the nodes are moved to the new binary one at a time, with versions 5
    and 6 scheduled ahead: for a while blocks are signed by validators on
    both binaries;
 3. the chain crosses the first height (version 5): a node left on the old
    binary stops one block before it and says why; three validators
    register their classical key (`pqcd wallet register-classical-key`),
    the fourth does not; `pqcd wallet hybrid-status` reports it; an account
    adds a composite key, another is created with a composite key only;
 4. the chain crosses the second height (version 6): blocks before it carry
    ML-DSA-65 commit signatures, blocks from it composite ones; the
    validator without a key signs nothing and its node says so, then it
    registers and signs again;
 5. a transfer and an attestation signed with composite keys; the evidence
    file of the attestation verifies offline;
 6. a validator is restarted after the height and signs again; the node
    left on the old binary is upgraded in place and catches up; a new node
    syncs from an empty disk across both heights; every node ends on the
    same block and state root.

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
try:
    say(f"== 1. four validators on {os.path.basename(OLD)}, rules version 4")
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
        say(f"   {tag} active at block {height(A_FULL)}: {len(active())} validators")
    # A full node that will be left on the old binary, without the new schedule.
    chart_node("full-stale", "full", f"{fullname}-pqcd-full-1", P_STALE, A_STALE, TO_SENTRY, OLD, BASE)
    if not wait_height(A_STALE, height(A_FULL) - 2, 120): fail("the second full node does not follow")
    s = status(A_FULL)
    say("   block", s["height"], "rules version", s["rules_version"], "| active validators:", len(active()))

    H5 = height(A_FULL) + 170; H6 = H5 + 150
    UP = BASE + [{"rules_version": 5, "activation_height": H5}, {"rules_version": 6, "activation_height": H6}]
    say(f"\n== 2. one node at a time to {os.path.basename(NEW)}, rules version 5 from block {H5}, version 6 from block {H6}")
    stop("faucet")
    for tag, api in [("full", A_FULL), ("sentry", A_SENTRY)] + [(t, a) for t, a, _, _ in reversed(joined)] + [("validator", A_VAL)]:
        stop(tag); time.sleep(2); launch(tag, NEW, upgrades=UP)
        if not wait_for(f"{tag} back", 90, lambda: status(api)): fail(f"{tag} did not start")
        if tag == "full":
            start_faucet(NEW)
        h = goes_on(4, 180, f"after moving {tag}")
        if not wait_height(api, h - 1, 120): fail(f"{tag} on the new binary does not reach the tip")
        cs = commits(h)
        names = {GENESIS_VALIDATOR: "validator", **{a: t for t, _, a, _ in joined}}
        who = sorted(f"{names.get(val, val[:8])} ({'new' if binaries[names.get(val, '')] == NEW else 'old'})" for val, _, _ in cs)
        say(f"   {tag} on the new binary; block {h} (rules version {block(A_FULL, h).get('rules_version')}, built by "
            f"{names.get(block(A_FULL, h)['proposer'])}) signed by {', '.join(who)}; algorithms {sorted({a for _, a, _ in cs})}")
        if height(A_FULL) >= H5 - 5: fail("the first height came before every node was moved: raise the margin")
    hy = hybrid()
    say("   every node moved by block", height(A_FULL), "| hybrid:", {k: hy.get(k) for k in
        ("active", "activation_height", "classical_keys_accepted", "ready_validators", "quorum", "quorum_ready")})
    r = sh(NEW, "wallet", "register-classical-key", joined[0][3], "--node", f"http://127.0.0.1:{A_FULL}")
    if r.returncode == 0: fail("a classical key was registered before rules version 5")
    say("   register-classical-key before the height is refused:", (r.stderr or r.stdout).strip().splitlines()[-1][:200])

    say(f"\n== 3. block {H5}: rules version 5")
    if not wait_height(A_FULL, H5 + 2, (H5 - height(A_FULL)) * 3 + 120): fail(f"the chain did not reach block {H5}")
    for h, want in ((H5 - 1, 4), (H5, 5)):
        if block(A_FULL, h).get("rules_version") != want: fail(f"block {h} has rules version {block(A_FULL, h).get('rules_version')}")
    time.sleep(5)
    stale = height(A_STALE)
    why = [l for l in open(f"{D}/full-stale.log") if "rules version" in l]
    say(f"   the node on the old binary stopped at block {stale} (first height - 1 = {H5 - 1})")
    say("   it says:", (plain(why[-1])[-240:] if why else "NOTHING IN THE LOG"))
    if stale != H5 - 1 or not why: fail("the old node must stop one block before the first height and say why")
    say("   hybrid-status before any registration (must exit 1):")
    if hybrid_status_cli() != 1: fail("hybrid-status must fail while no quorum is ready")

    # The first validator's operator account is the address of its consensus
    # key: a wallet keystore made from the consensus seed signs for it.
    seed0 = open(f"{D}/consensus_seed").read().strip()
    ok(sh(NEW, "wallet", "import-seed", seed0, "--network", CHAIN, "--output", "op0.json"), "import-seed")
    if address_of(NEW, "op0.json") != GENESIS_VALIDATOR: fail("the keystore of the first validator has another address")
    late_tag, late_api, late_addr, late_ks = joined[2]
    for name, ks in [("validator", "op0.json")] + [(t, k) for t, _, _, k in joined[:2]]:
        out = ok(sh(NEW, "wallet", "register-classical-key", ks, "--node", f"http://127.0.0.1:{A_FULL}"),
                 f"register-classical-key of {name}")
        say(f"   {name}:", " | ".join(l.strip()[:90] for l in out.strip().splitlines()[1:4]))
    wait_for("three ready validators", 60, lambda: hybrid().get("ready_validators") == 3)
    say("   hybrid-status with three of four registered:")
    if hybrid_status_cli() != 0: fail("three of four is a quorum: hybrid-status must succeed")
    hy = hybrid(late_api)
    say(f"   {late_tag} about itself:", hy.get("local"))
    if hy["local"][0]["can_sign"] or hy.get("refusing_to_sign"): fail(f"{late_tag}: {hy}")

    # Accounts: a composite key added to an ML-DSA account, and an account
    # with a composite key only.
    ok(sh(NEW, "wallet", "create", "--network", CHAIN, "--output", "alice.json"), "wallet create")
    ok(sh(NEW, "wallet", "create", "--network", CHAIN, "--alg", "ml-dsa-65-ecdsa-p384", "--output", "bob.json"),
       "wallet create --alg ml-dsa-65-ecdsa-p384")
    alice, bob = address_of(NEW, "alice.json"), address_of(NEW, "bob.json")
    for ks in ("alice.json", "bob.json"):
        ok(sh(NEW, "wallet", "faucet", ks, "--url", f"http://127.0.0.1:{A_FAUCET}/faucet"), f"faucet {ks}")
        time.sleep(2)
    out = ok(sh(NEW, "wallet", "hybrid-key-add", "alice.json", "--node", f"http://127.0.0.1:{A_FULL}"), "hybrid-key-add")
    say("   alice (ML-DSA-65 account) adds a composite key:", " | ".join(l.strip()[:80] for l in out.strip().splitlines()[-3:]))
    def keys(addr): return [(k["alg_id"], k["key_version"], k["status"]) for k in (get(A_FULL, f"/v1/accounts/{addr}") or {}).get("key_list", [])]
    wait_for("alice's composite key active", 120, lambda: any(a in (COMPOSITE, "MlDsa65EcdsaP384") and s == "active" for a, _, s in keys(alice)))
    say("   alice's keys:", keys(alice), "| bob's keys:", keys(bob))
    open(f"{D}/doc-v5.txt", "w").write("signed with a composite key under rules version 5\n")
    out = ok(sh(NEW, "wallet", "attest", "alice.json", "--node", f"http://127.0.0.1:{A_FULL}", "--file", "doc-v5.txt", "--short-hash"),
             "attest under version 5")
    att5 = re.search(r"attestation_id: ([0-9a-f]{64})", out).group(1)
    tx = get(A_FULL, f"/v1/txs/{att5}") or {}
    say("   attestation under version 5:", att5[:16], "signature algorithm", (tx.get("data", tx)).get("alg_id"))
    if height(A_FULL) >= H6 - 3: fail("the second height came before the checks of version 5 ended: raise the margin")

    say(f"\n== 4. block {H6}: rules version 6, composite consensus signatures")
    if not wait_height(A_FULL, H6 + 8, (H6 - height(A_FULL)) * 3 + 240): fail(f"the chain did not go past block {H6}")
    tip = height(A_FULL)
    before, after = commits(H6 - 1), [c for h in range(H6, tip + 1) for c in commits(h)]
    say(f"   block {H6 - 1} (version {block(A_FULL, H6 - 1)['rules_version']}):", sorted({(a, n) for _, a, n in before}), f"x{len(before)}")
    say(f"   blocks {H6}-{tip} (version {block(A_FULL, H6)['rules_version']}):", sorted({(a, n) for _, a, n in after}),
        f"{len(after)} signatures by {len({val for val, _, _ in after})} validators")
    if {(a, n) for _, a, n in before} != {(ML_DSA_65, 3309)} or len(before) < 3: fail(f"block {H6 - 1}: {before}")
    if {(a, n) for _, a, n in after} != {(COMPOSITE, 3405)}: fail(f"blocks from {H6}: {set(after)}")
    for h in range(H6, tip + 1):
        if len(commits(h)) < 3 or block(A_FULL, h)["rules_version"] != 6: fail(f"block {h}: {block(A_FULL, h)}")
    if late_addr in {val for val, _, _ in after}: fail(f"{late_tag} has no classical key and signed a block")
    if any(block(A_FULL, h)["proposer"] == late_addr for h in range(H6, tip + 1)): fail(f"{late_tag} proposed a block")
    hy = hybrid(late_api)
    loud = [l for l in open(f"{D}/{late_tag}.log") if "CANNOT SIGN" in l]
    say(f"   {late_tag} (no classical key): refusing_to_sign={hy.get('refusing_to_sign')}, {len(loud)} error lines, the last:")
    say("     ", plain(loud[-1])[-420:] if loud else "NOTHING IN THE LOG")
    if not hy.get("refusing_to_sign") or not loud: fail(f"{late_tag} must say it cannot sign: {hy}")
    if height(late_api) < tip - 2: fail(f"{late_tag} must keep following the chain")
    # Through the full node: a validator's own API takes no transactions.
    out = ok(sh(NEW, "wallet", "register-classical-key", late_ks, "--node", f"http://127.0.0.1:{A_FULL}"),
             f"late registration of {late_tag}")
    reg_at = height(A_FULL)
    wait_for(f"{late_tag} signing again", 180, lambda: signs(late_addr, reg_at, height(A_FULL)))
    say(f"   {late_tag} registers under version 6 and signs again, without a restart, from block",
        signs(late_addr, reg_at, height(A_FULL))[0], "| refusing_to_sign:", hybrid(late_api).get("refusing_to_sign"))
    say("   hybrid-status:")
    if hybrid_status_cli() != 0: fail("hybrid-status must succeed with four of four")

    say("\n== 5. transactions signed with composite keys under version 6")
    def balance(addr): return int((get(A_FULL, f"/v1/accounts/{addr}") or {}).get("balance", 0))
    b0 = balance(bob)
    out = ok(sh(NEW, "wallet", "send", "alice.json", "--to", bob, "--amount", "12345", "--node", f"http://127.0.0.1:{A_FULL}"), "send alice -> bob")
    t1 = re.search(r"tx_hash: ([0-9a-f]{64})", out).group(1)
    wait_for("alice's transfer", 60, lambda: balance(bob) == b0 + 12345)
    a0 = balance(alice)
    out = ok(sh(NEW, "wallet", "send", "bob.json", "--to", alice, "--amount", "345", "--node", f"http://127.0.0.1:{A_FULL}"), "send bob -> alice")
    t2 = re.search(r"tx_hash: ([0-9a-f]{64})", out).group(1)
    wait_for("bob's transfer", 60, lambda: balance(alice) == a0 + 345)
    alg = lambda t: ((get(A_FULL, f"/v1/txs/{t}") or {}).get("data") or get(A_FULL, f"/v1/txs/{t}") or {}).get("alg_id")
    say(f"   alice -> bob 12345: {t1[:16]} signed with {alg(t1)} | bob -> alice 345: {t2[:16]} signed with {alg(t2)}")
    if alg(t1) != "MlDsa65EcdsaP384" or alg(t2) != "MlDsa65EcdsaP384": fail("the transfers must be signed with the composite keys")
    open(f"{D}/doc-v6.txt", "w").write("signed with a composite key under rules version 6\n")
    out = ok(sh(NEW, "wallet", "attest", "bob.json", "--node", f"http://127.0.0.1:{A_FULL}", "--file", "doc-v6.txt", "--short-hash"),
             "attest under version 6")
    att6 = re.search(r"attestation_id: ([0-9a-f]{64})", out).group(1)
    say("   attestation by bob (composite key only):", att6[:16], "signed with", alg(att6))
    # An ML-DSA-only account still works under version 6 (ADR-088 point 5).
    ok(sh(NEW, "wallet", "create", "--network", CHAIN, "--output", "carol.json"), "wallet create")
    ok(sh(NEW, "wallet", "faucet", "carol.json", "--url", f"http://127.0.0.1:{A_FAUCET}/faucet"), "faucet carol")
    time.sleep(3)
    out = ok(sh(NEW, "wallet", "send", "carol.json", "--to", bob, "--amount", "7", "--node", f"http://127.0.0.1:{A_FULL}"), "send carol -> bob")
    t3 = re.search(r"tx_hash: ([0-9a-f]{64})", out).group(1)
    wait_for("carol's transfer", 60, lambda: alg(t3))
    say(f"   carol (ML-DSA-65 only) -> bob 7: {t3[:16]} signed with {alg(t3)}: still valid")
    time.sleep(4)
    for name, att, doc in (("version 5", att5, "doc-v5.txt"), ("version 6", att6, "doc-v6.txt")):
        ev = f"evidence-{att[:8]}.json"
        ok(sh(NEW, "evidence", "fetch", "--node", f"http://127.0.0.1:{A_FULL}", "--attestation", att, "--out", ev), "evidence fetch")
        e = json.load(open(f"{D}/{ev}"))
        r = sh(NEW, "evidence", "verify", ev, "--genesis", "genesis.json", "--json")
        rep = json.loads(r.stdout) if r.returncode == 0 else {}
        say(f"   evidence of the attestation of {name}: {len(e['handoffs'])} handoffs, state block {e['state']['block']['header']['height']} "
            f"signed with {sorted({c['sig_alg_id'] for c in e['state']['block']['commit_signatures']})}, "
            f"{len((e['state']['validators'].get('classical_keys') or {}).get('records', []))} classical keys -> verify exit {r.returncode}"
            f" verified={rep.get('verified')}")
        if r.returncode or not rep.get("verified"): fail(f"evidence verify: {(r.stderr or r.stdout)[-600:]}")
    # The same file without the classical keys proves nothing.
    e["state"]["validators"].pop("classical_keys"); json.dump(e, open(f"{D}/evidence-stripped.json", "w"))
    r = sh(NEW, "evidence", "verify", "evidence-stripped.json", "--genesis", "genesis.json")
    say("   the same file without the classical keys: verify exit", r.returncode, "|", (r.stderr or r.stdout).strip().splitlines()[-1][:160])
    if r.returncode == 0: fail("an evidence file without the classical keys verified")

    say("\n== 6. restart, the old node, a new node")
    tag, api, addr, _ = joined[1]
    stop(tag); h = goes_on(5, 180, f"{tag} down")
    launch(tag, NEW)
    wait_for(f"{tag} back", 90, lambda: status(api))
    back = height(A_FULL)
    wait_for(f"{tag} signing after its restart", 180, lambda: signs(addr, back + 1, height(A_FULL)))
    say(f"   {tag} stopped at block {h - 5}, the three others went on; back, it signs again from block",
        signs(addr, back + 1, height(A_FULL))[0], "| can_sign:", hybrid(api)["local"][0]["can_sign"])
    stop("full-stale"); launch("full-stale", NEW, upgrades=UP)
    if not wait_height(A_STALE, height(A_FULL) - 1, 180): fail("the node left on the old binary did not catch up after its upgrade")
    say(f"   the node left on the old binary, upgraded in place (same data directory): at block {height(A_STALE)}")
    chart_node("full-fresh", "full", f"{fullname}-pqcd-full-2", P_FRESH, A_FRESH, TO_SENTRY, NEW, UP)
    if not wait_height(A_FRESH, height(A_FULL) - 1, 240): fail(f"the new node did not sync (at {height(A_FRESH)})")
    say(f"   a new node from an empty disk: at block {height(A_FRESH)}, hybrid since block {hybrid(A_FRESH).get('since_height')}")
    h = goes_on(3, 60, "everybody back")
    apis = {"validator": A_VAL, "sentry": A_SENTRY, "full": A_FULL, "full-stale": A_STALE, "full-fresh": A_FRESH,
            **{t: a for t, a, _, _ in joined}}
    # A node that was just started hangs up on its peers once and dials
    # again after 30 seconds: give every node the time to have block h.
    for t, a in apis.items():
        if not wait_height(a, h, 150): fail(f"{t} did not reach block {h} (at {height(a)})")
    hashes = {t: block(a, h).get("block_hash") or block(a, h).get("hash") for t, a in apis.items()}
    roots = {t: block(a, h).get("state_root") for t, a in apis.items()}
    say(f"   block {h} on {len(apis)} nodes: {len(set(hashes.values()))} hash, {len(set(roots.values()))} state root")
    if len(set(hashes.values())) != 1 or None in hashes.values() or len(set(roots.values())) != 1:
        fail(f"nodes disagree at block {h}: {hashes} {roots}")
    cs = commits(h)
    say(f"   block {h}: {len(cs)} commit signatures, algorithms {sorted({a for _, a, _ in cs})}")
    evid = [t for t in apis if os.path.isdir(f"{D}/data-{t}/equivocation-evidence") and os.listdir(f"{D}/data-{t}/equivocation-evidence")]
    if evid: fail(f"evidence of a double vote where nobody voted twice: {evid}")
    json.dump({"chain": CHAIN, "rules_version_5_from": H5, "rules_version_6_from": H6, "final_height": h,
               "block_hash": hashes["full"], "state_root": roots["full"], "hybrid": hybrid(),
               "accounts": {"alice": alice, "bob": bob}, "attestations": [att5, att6], "transfers": [t1, t2, t3]},
              open(f"{D}/summary.json", "w"), indent=2)
    say("\nREHEARSAL PASSED")
    exit_code = 0
finally:
    for t in list(procs):
        try: stop(t)
        except Exception: pass
sys.exit(exit_code)
