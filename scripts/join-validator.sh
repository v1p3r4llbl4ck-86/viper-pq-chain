#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Turn a node of the public Viper PQ Chain TEST network into a validator,
# for an operator the network has invited. It works on the directory that
# scripts/join-testnet.sh made (the program, the node's config, its data).
#
#   join-validator.sh request  [--name NAME] [--dry-run]
#                                              wallet, node keys, the request file to send
#   join-validator.sh register                 after the network's operator sent the bond
#   join-validator.sh status                   where the validator stands
#   join-validator.sh leave                    leave the set (the bond comes back later)
#
# What each step does, nothing more:
#   request   makes the operator wallet (a passphrase and 24 words to write on paper),
#             opens its account with the faucet, writes the key the node signs with,
#             switches the node's config to the validator role (the old one is kept as
#             node.json.full) and writes validator-request.txt in the node's directory:
#             five fields (network, name, address, public key, PeerId), about 4 KB
#             because the ML-DSA-65 public key is long. Attach that FILE, as it is, to
#             your request (docs/validator-invitation.md says where); do not retype it.
#             Restart the node afterwards. With --dry-run nothing is written or sent:
#             it prints what request would do and the node's current config.
#   register  checks that the node is at the tip and that the bond has arrived, then
#             sends the registration. The validator is a candidate until the next
#             activation height (a multiple of 60 blocks) and active from there.
#   status    the validator record, the next activation height, whether the last
#             blocks carry this validator's signature.
#   leave     sends the exit. The validator is out of the set at once and its node may
#             be stopped; the bond stays locked for the unbonding period of the rules
#             in force and is then credited to the operator's account.
#
# THIS IS A TEST NETWORK. The bond is made of test coins the network's operator sends
# you: no value, not for sale. Being switched off is not an offence: nothing is taken.
# Signing two different blocks at the same height is: never run two nodes with the
# same validator-keystore.json.
#
# Options:
#   --dir DIR        the node's directory (default: ~/.viper-testnet, or
#                    /var/lib/viper-testnet when that one exists)
#   --name NAME      the name shown in the validator list (default: the node_id)
#   --node URL       public API that takes the transactions
#                    (default: https://pqchain.agwswebconsulting.it)
#   --faucet URL     faucet (default: <node>/faucet)
#   --bond N         bond in venom (default: 1000000000000, the minimum)
#   --no-faucet      do not ask the faucet (the account is opened some other way)
#   --dry-run        request only: change nothing, print what would be done
#
# The passphrase is asked once per run; VIPER_PASSPHRASE in the environment answers it.
set -euo pipefail

CMD=${1:-}; [ $# -gt 0 ] && shift
DIR=""; NAME=""; NODE="https://pqchain.agwswebconsulting.it"; FAUCET=""
BOND=1000000000000; USE_FAUCET=1; DRY_RUN=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dir) DIR=$2; shift 2 ;;
    --name) NAME=$2; shift 2 ;;
    --node) NODE=${2%/}; shift 2 ;;
    --faucet) FAUCET=$2; shift 2 ;;
    --bond) BOND=$2; shift 2 ;;
    --no-faucet) USE_FAUCET=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) sed -n '3,48p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
[ -n "$FAUCET" ] || FAUCET="$NODE/faucet"
if [ -z "$DIR" ]; then
  if [ -f /var/lib/viper-testnet/node.json ]; then DIR=/var/lib/viper-testnet; else DIR="$HOME/.viper-testnet"; fi
fi

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

case "$CMD" in
  request|register|status|leave) ;;
  ""|-h|--help) sed -n '3,48p' "$0"; exit 0 ;;
  *) die "unknown command: $CMD (request, register, status, leave)" ;;
esac
for t in curl python3; do command -v "$t" >/dev/null || die "missing tool: $t"; done
PQCD="$DIR/bin/pqcd"; CONF="$DIR/node.json"; WALLET="$DIR/operator.json"
KEYS="$DIR/validator-keystore.json"; REQ="$DIR/validator-request.txt"
[ -x "$PQCD" ] && [ -f "$CONF" ] || die "$DIR has no node: run scripts/join-testnet.sh first (or give --dir)"
[ -r "$CONF" ] && [ -w "$DIR" ] || die "$DIR belongs to another user: run this as that user (with --systemd: as root)"
export VIPER_AUDIT_LOG_DIR="$DIR/audit"
# With --systemd the node runs as `pqchain` and this script as root: whatever
# it writes in the directory (wallet, keys, audit log) must stay the node's.
if [ "$(id -u)" = 0 ] && id pqchain >/dev/null 2>&1 && [ "$(stat -c %U "$DIR")" = pqchain ]; then
  trap 'chown -R pqchain:pqchain "$DIR" 2>/dev/null || true' EXIT
fi

conf() { python3 -c 'import json,sys; c=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$CONF" "$1"; }
api() { curl -fsS --max-time 10 "$1" 2>/dev/null || true; }
field() { python3 -c 'import json,sys
try: v=json.load(sys.stdin)
except Exception: sys.exit(0)
for k in sys.argv[1].split("."):
    v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else v)' "$1"; }
NETWORK=$(conf 'bytes.fromhex(c["chain_id_hex"]).decode()')
LOCAL="http://$(conf 'c["api_listen_addr"].replace("0.0.0.0","127.0.0.1")')"

passphrase() {
  [ -n "${VIPER_PASSPHRASE:-}" ] && return 0
  [ -t 0 ] || die "no terminal to type the passphrase on: give it in VIPER_PASSPHRASE"
  local a b
  if [ "${1:-}" = new ]; then
    while :; do
      read -rsp "Choose a passphrase for the operator wallet (at least 12 characters): " a; echo
      read -rsp "Type it again: " b; echo
      [ "$a" = "$b" ] && [ "${#a}" -ge 12 ] && break
      echo "They differ or it is too short: once more."
    done
  else
    read -rsp "Passphrase of the operator wallet: " a; echo
  fi
  export VIPER_PASSPHRASE="$a"
}
address() { "$PQCD" wallet address "$WALLET" 2>/dev/null | grep -oE '\b[0-9a-f]{64}\b' | head -1; }
# The record of one validator comes inside {"data": ...}.
record() { api "$NODE/v1/validators/$1" | python3 -c 'import json,sys
try: v=json.load(sys.stdin)
except Exception: sys.exit(0)
print(json.dumps(v.get("data", v)))'; }
net_height() { api "$NODE/v1/status" | field height; }

case "$CMD" in
request)
  if [ "$DRY_RUN" = 1 ]; then
    say "dry run: nothing is written, created or sent"
    if [ -f "$WALLET" ]; then
      echo "wallet:   keep $WALLET (address $(address || true))"
    else
      echo "wallet:   would create $WALLET (asks a passphrase, prints 24 words to write on paper)"
    fi
    if [ "$USE_FAUCET" = 1 ]; then
      echo "faucet:   would ask $FAUCET to open the account, if it is not open yet"
    else
      echo "faucet:   skipped (--no-faucet)"
    fi
    if [ -f "$KEYS" ]; then echo "keystore: keep $KEYS"
    else echo "keystore: would write $KEYS (0600) from the wallet seed"; fi
    python3 - "$CONF" <<'PY'
import json, sys
c = json.load(open(sys.argv[1]))
lp = c.get("libp2p", {})
role = c.get("devnet", {}).get("role")
new_vl = lp.get("validator_listen") or lp.get("public_listen") or "0.0.0.0:26656"
print(f"node.json: {sys.argv[1]}")
print(f"  devnet.role              {role!r}" + ("" if role == "validator" else "  -> 'validator' (old file kept as node.json.full)"))
print(f"  libp2p.public_listen     {lp.get('public_listen')!r}  -> None")
print(f"  libp2p.validator_listen  {lp.get('validator_listen')!r}  -> {new_vl!r}")
api = c.get("api_listen_addr", "")
print(f"  api_listen_addr          {api!r}" + (f"  -> '127.0.0.1:{api.rpartition(':')[2]}'" if api.startswith("0.0.0.0:") else ""))
print(f"  api.public_tx_submission {c.get('api', {}).get('public_tx_submission')!r}  -> False")
PY
    echo "request:  would write $REQ (network, name, address, public key, PeerId) to attach to your request"
    exit 0
  fi
  if [ ! -f "$WALLET" ]; then
    say "the operator wallet: $WALLET"
    passphrase new
    VIPER_NEW_PASSPHRASE="$VIPER_PASSPHRASE" "$PQCD" wallet create --network "$NETWORK" --output "$WALLET"
    chmod 0600 "$WALLET"
    echo "Write the 24 words on paper now: they are the only way back to this wallet."
  else
    say "keeping the operator wallet $WALLET"
    passphrase
  fi
  ADDR=$(address); [ -n "$ADDR" ] || die "cannot read the address of $WALLET"

  if [ "$USE_FAUCET" = 1 ] && [ -z "$(api "$NODE/v1/accounts/$ADDR" | field nonce)" ]; then
    say "opening the account with the faucet"
    if ! FAUCET_OUT=$("$PQCD" wallet faucet "$WALLET" --url "$FAUCET" 2>&1); then
      echo "the faucet refused or did not answer; its reply:"
      printf '%s\n' "$FAUCET_OUT" | tail -n 5 | sed 's/^/    /'
      echo "(it gives once per address and per IP every 24 h.) Not blocking: the network's operator can open the account with the bond."
    fi
  fi

  if [ ! -f "$KEYS" ]; then
    say "the key the node signs blocks with: $KEYS"
    SEEDFILE=$(mktemp "$DIR/.seed.XXXXXX")
    "$PQCD" wallet export-seed "$WALLET" --output-file "$SEEDFILE" --yes >/dev/null 2>&1 \
      || { rm -f "$SEEDFILE"; die "cannot read the wallet: wrong passphrase?"; }
    python3 - "$SEEDFILE" "$KEYS" "$ADDR" <<'PY'
import json, os, sys
seed_file, out, addr = sys.argv[1:]
seed = open(seed_file).read().strip()
with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
    json.dump({"validators": [{"address_hex": addr, "sig_alg_id": 2, "commit_seed_hex": seed}]}, f)
PY
    rm -f "$SEEDFILE"
  fi

  if [ "$(conf 'c["devnet"].get("role")')" != validator ]; then
    say "the node's config: validator role (the old one stays in node.json.full)"
    [ -f "$CONF.full" ] || cp -p "$CONF" "$CONF.full"
    python3 - "$CONF" "$KEYS" "$ADDR" <<'PY'
import json, os, sys
p, keys, addr = sys.argv[1:]
c = json.load(open(p))
c["devnet"]["role"] = "validator"
c["devnet"]["keystore_path"] = keys
c["devnet"]["proposer_address_hex"] = addr
lp = c["libp2p"]
listen = lp.get("validator_listen") or lp.get("public_listen") or "0.0.0.0:26656"
lp["public_listen"] = None
lp["validator_listen"] = listen
c.setdefault("api", {})["public_tx_submission"] = False
host, _, port = c["api_listen_addr"].rpartition(":")
if host == "0.0.0.0":
    c["api_listen_addr"] = "127.0.0.1:" + port
tmp = p + ".new"
with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    json.dump(c, f, indent=2)
os.replace(tmp, p)
PY
  fi

  [ -n "$NAME" ] || NAME=$(conf 'c["node_id"]')
  VPORT=$(conf '(c["libp2p"].get("validator_listen") or "0.0.0.0:26656").rpartition(":")[2]')
  PK=$("$PQCD" wallet public-key "$WALLET" 2>/dev/null | awk '/Public key/ {print $4}' | head -1)
  # One line per identity algorithm; the networks from viper-testnet-7 on use ML-DSA-65.
  PEERS=$("$PQCD" peer-id --node-config "$CONF" 2>/dev/null || true)
  PEER=$(printf '%s\n' "$PEERS" | awk '$1 == "ml-dsa-65" {print $2}')
  [ -n "$PEER" ] || PEER=$(printf '%s\n' "$PEERS" | awk 'NF == 2 {print $2; exit}')
  {
    echo "network:    $NETWORK"
    echo "name:       $NAME"
    echo "address:    $ADDR"
    echo "public key: $PK"
    echo "peer id:    ${PEER:-unknown}"
  } > "$REQ"
  say "attach the file $REQ to your request (docs/validator-invitation.md: the GitHub issue form); nothing in it is secret"
  cat "$REQ"
  cat <<EOF

Then restart the node so that it runs with the new config:
    systemd:    sudo systemctl restart viper-testnet
    by hand:    stop it, then  VIPER_AUDIT_LOG_DIR=$DIR/audit $PQCD devnet-serve $CONF
Do not open port ${VPORT} to the internet (close it if join-testnet.sh had you open it): a validator dials out and takes no incoming connections.
When the operator tells you the bond has been sent:  $0 register
Keep safe, and never copy to a second machine: $KEYS
EOF
  ;;

register)
  [ -f "$WALLET" ] && [ -f "$KEYS" ] || die "run '$0 request' first"
  [ -n "$NAME" ] || NAME=$(awk -F': *' '/^name:/ {print $2}' "$REQ" 2>/dev/null || true)
  [ -n "$NAME" ] || NAME=$(conf 'c["node_id"]')
  ADDR=$(address)
  ST=$(record "$ADDR" | field status)
  case "$ST" in
    active|candidate) say "already registered: $ST"; exit 0 ;;
    unbonding) die "this validator is leaving (unbonding): it can register again once it is exited" ;;
  esac
  NET=$(net_height); MINE=$(api "$LOCAL/v1/status" | field height)
  [ -n "$NET" ] || die "the network's API does not answer at $NODE"
  [ -n "$MINE" ] || die "your node does not answer at $LOCAL: start it first"
  [ $((NET - MINE)) -le 3 ] || die "your node is at block $MINE, the network at $NET: wait until it has caught up"
  [ "$(conf 'c["devnet"].get("role")')" = validator ] || die "the node's config is not in the validator role: run '$0 request'"
  BAL=$(api "$NODE/v1/accounts/$ADDR" | field balance)
  python3 -c 'import sys; sys.exit(0 if int(sys.argv[1] or 0) > int(sys.argv[2]) else 1)' "${BAL:-0}" "$BOND" \
    || die "the account holds ${BAL:-0} venom: the bond of $BOND has not arrived yet (plus a little for the fee)"
  passphrase
  say "registering $NAME with a bond of $BOND venom"
  OUT=$("$PQCD" wallet register-validator "$WALLET" --node "$NODE" --node-id "$NAME" --self-bond "$BOND") \
    || die "the registration was not accepted"
  TX=$(printf '%s' "$OUT" | field tx_hash)
  for _ in $(seq 1 40); do
    ST=$(record "$ADDR" | field status); [ -n "$ST" ] && break
    sleep 3
  done
  [ -n "$ST" ] || die "the registration was sent (transaction $TX) but the validator is not on the list yet: look again with '$0 status'"
  H=$(net_height)
  echo "status: $ST at block $H; active from block $(( (H / 60 + 1) * 60 )) if no other candidate is ahead"
  echo "follow it with: $0 status"
  ;;

status)
  [ -f "$WALLET" ] || die "no operator wallet in $DIR: run '$0 request' first"
  ADDR=$(address); H=$(net_height); MINE=$(api "$LOCAL/v1/status" | field height)
  REC=$(record "$ADDR"); ST=$(printf '%s' "$REC" | field status)
  echo "network $NETWORK at block ${H:-?}; your node at block ${MINE:-not answering}"
  echo "address $ADDR"
  if [ -z "$ST" ]; then
    BAL=$(api "$NODE/v1/accounts/$ADDR" | field balance)
    echo "not a validator (balance: ${BAL:-0} venom)"
    exit 0
  fi
  echo "validator: $ST, bond $(printf '%s' "$REC" | field self_bond) venom"
  case "$ST" in
    candidate) [ -n "$H" ] && echo "active from block $(( (H / 60 + 1) * 60 )) if no other candidate is ahead" ;;
    active)
      [ -n "$H" ] && python3 - "$NODE" "$H" "$ADDR" <<'PY'
import json, sys, urllib.request
node, h, addr = sys.argv[1], int(sys.argv[2]), sys.argv[3]
signed = seen = built = 0
for n in range(max(1, h - 9), h + 1):
    try:
        b = json.load(urllib.request.urlopen(f"{node}/v1/blocks/{n}", timeout=10))
    except Exception:
        continue
    seen += 1
    built += b.get("proposer") == addr
    signed += any(addr in json.dumps(s) for s in b.get("commit_signatures") or [])
print(f"last {seen} blocks: signature in {signed}, built {built}"
      " (a block carries the signatures that made its quorum, not always every one)")
PY
      ;;
    unbonding) echo "out of the set: the node may be stopped. The bond is credited when the status becomes exited." ;;
    exited) echo "left. The bond is back on the account: $(api "$NODE/v1/accounts/$ADDR" | field balance) venom."
            echo "To go on as a plain node: cp $CONF.full $CONF, then restart it." ;;
  esac
  ;;

leave)
  [ -f "$WALLET" ] || die "no operator wallet in $DIR"
  USAGE=$("$PQCD" wallet 2>&1 || true)
  case "$USAGE" in *exit-validator*) ;; *) die "this pqcd has no 'wallet exit-validator': update it with scripts/join-testnet.sh" ;; esac
  ADDR=$(address); ST=$(record "$ADDR" | field status)
  [ "$ST" = active ] || [ "$ST" = jailed ] || die "the validator is '${ST:-not registered}': there is nothing to leave"
  passphrase
  say "leaving the validator set"
  "$PQCD" wallet exit-validator "$WALLET" --node "$NODE" >/dev/null || die "the exit was not accepted"
  for _ in $(seq 1 40); do
    ST=$(record "$ADDR" | field status); [ "$ST" = unbonding ] && break
    sleep 3
  done
  [ "$ST" = unbonding ] || die "the exit was sent but the status is still '$ST': look again with '$0 status'"
  echo "status: unbonding. The validator is out of the set and the node may be stopped."
  echo "The bond stays locked for the unbonding period, then it is credited to $ADDR."
  ;;
esac
