#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Check a credential exported by `pqcd export vc` with software written by
# other people. Nothing of Viper PQ Chain is linked or called here.
#
#   tools/vc-interop/run.sh <file.vc.cose> <ML-DSA-65 public key of the attester, hex>
#
# The key is `key_list[].public_key` of the attester in
# `GET /v1/accounts/<address>`, or the one inside the evidence file.
#
# 1. veraison/go-cose parses the COSE_Sign1 and builds what was signed; the Go
#    standard library (crypto/mldsa) checks the ML-DSA-65 signature. Algorithm
#    -49, as RFC 9964 registers it.
# 2. Digital Bazaar's @digitalbazaar/vc applies the rules of the W3C VC Data
#    Model 2.0 to the payload, and jsonld expands and canonicalises it in safe
#    mode: a term no context defines, or an `id` that is no IRI, is an error.
#
# Needs Go >= 1.27 and Node >= 22. GOFIPS140=latest: a Go built against a
# frozen FIPS module (Red Hat's) has no ML-DSA in it.
set -euo pipefail
[ $# -eq 2 ] || { sed -n '3,8p' "$0"; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
( cd "$here" && GOFIPS140=latest go build -o "$work/vcverify" . )
PAYLOAD_OUT="$work/payload.json" "$work/vcverify" "$1" "$2"
( cd "$here" && { [ -d node_modules ] || npm install --silent; } && node check.mjs "$work/payload.json" )
