#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Check a SCITT signed statement and its COSE Receipt (RFC 9942, RFC9162_SHA256,
# ML-DSA-65) with software written by other people: scitt-cose (PyPI, Python,
# its own COSE code, ML-DSA from `cryptography`). Nothing of Viper PQ Chain is
# linked or called here.
#
#   tools/scitt-interop/run.sh <dir>
#
# <dir> holds statement.cose, receipt.cose, entry.hex (the entry the receipt
# proves: the statement with an empty unprotected header), issuer.pub.hex and
# service.pub.hex (raw ML-DSA-65 public keys). `pqcd scitt verify --write-interop
# <dir>` and the test `receipt::tests::write_interop_files_when_asked`
# (VIPER_SCITT_INTEROP_OUT=<dir>) write them. Runs in a python:3.12-slim
# container; also checks that a changed entry is refused.
set -euo pipefail
dir=$(cd "${1:?directory with the files}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
docker run --rm -v "$dir":/d:ro -v "$here":/t:ro python:3.12-slim sh -ec '
  pip install -q --disable-pip-version-check "scitt-cose==0.7.0" >/dev/null 2>&1
  cd /tmp
  python3 /t/pem.py /d/service.pub.hex > s.pem
  python3 /t/pem.py /d/issuer.pub.hex > i.pem
  scitt-cose --statement /d/statement.cose --statement-pubkey i.pem \
    --receipt /d/receipt.cose --receipt-log-pubkey s.pem \
    --leaf-entry-hex "$(cat /d/entry.hex)" --json > ok.json
  python3 -c "import json; r=json.load(open(\"ok.json\")); assert r[\"statement\"][\"signature_verified\"] and r[\"receipt\"][\"ok\"], r; print(\"OK statement signature and receipt\", r[\"receipt\"][\"tree_size\"], r[\"receipt\"][\"leaf_index\"], r[\"receipt\"][\"root\"])"
  bad=$(cat /d/entry.hex | sed "s/.$/0/;t" ); [ "$bad" = "$(cat /d/entry.hex)" ] && bad=$(cat /d/entry.hex | sed "s/.$/1/")
  if scitt-cose --receipt /d/receipt.cose --receipt-log-pubkey s.pem --leaf-entry-hex "$bad" --json > bad.json 2>&1 && python3 -c "import json,sys; sys.exit(0 if json.load(open(\"bad.json\"))[\"receipt\"][\"ok\"] else 1)"; then
    echo "FAIL a changed entry was accepted"; exit 1
  fi
  echo "OK a changed entry is refused"
'
