#!/bin/bash
# Registers the Linux binaries of a release on the chain and writes their
# proofs (TASK-270, ADR-097, docs/reproducible-builds.md "Registered on the
# chain"). For the release operator, with the keystore of a release
# publisher of the network.
#
#   scripts/repro-build.sh --ref v0.27.0 --compare v0.27.0 --out /tmp/r
#   scripts/attest-release.sh v0.27.0 --repro-out /tmp/r \
#       --keystore publisher.json [--previous <attestation id>]
#
# Steps:
#   1. download the two Linux tarballs and SHA256SUMS of the GitHub release;
#   2. refuse unless the output of `scripts/repro-build.sh --ref <tag>
#      --compare <tag>` (--repro-out) holds the same two binaries, byte for
#      byte, built from the commit of the tag (nothing is rebuilt here);
#   3. assemble pqcd-release-<tag>/linux-x86_64/{pqcd,viper-archival-sidecar}
#      and SHA256SUMS, and attest the folder as an object
#      (`pqcd wallet attest <keystore> --node <url> --object <folder>`);
#   4. write release-proofs/<tag>/<binary>.proof.json: the evidence of the
#      attestation with the object proof of the binary inside
#      (`pqcd imprint prove` then `pqcd evidence fetch --object-proof`), the
#      file `pqcd release verify` downloads.
#
# Options:
#   --repro-out <dir>    output of repro-build.sh --compare <tag> (required
#                        unless --folder is given)
#   --keystore <file>    keystore of a release publisher (required to attest)
#   --previous <id>      the attestation of the release this one follows: the
#                        older one is then superseded and no longer verifies:
#                        only for a release that must stop verifying (ADR-097);
#                        an ordinary release is attested without it
#   --attestation <id>   the folder is already attested: skip steps 1-3
#   --folder <dir>       an existing release folder (with --attestation)
#   --work <dir>         where the folder is assembled (default ./release-work)
#   --node <url>         node to attest with and fetch the evidence from
#                        (default https://pqchain.agwswebconsulting.it)
#   --chain <id>         network (default viper-testnet-7)
#   --pqcd <path>        the pqcd to run (default: pqcd on PATH)
#   --repo <owner/name>  GitHub repository of the releases
#                        (default v1p3r4llbl4ck-86/viper-pq-chain)
set -euo pipefail

usage() { sed -n '2,42p' "$0"; }
[ $# -ge 1 ] || { usage >&2; exit 2; }
case "$1" in -h|--help) usage; exit 0 ;; esac
tag=$1; shift
case "$tag" in v[0-9]*) ;; *) echo "the tag must look like v0.27.0, not $tag" >&2; exit 2 ;; esac

repro="" keystore="" previous="" attestation="" folder="" work=./release-work
node=https://pqchain.agwswebconsulting.it chain=viper-testnet-7 pqcd=pqcd
repo=v1p3r4llbl4ck-86/viper-pq-chain
while [ $# -gt 0 ]; do
  case "$1" in
    --repro-out) repro=$2; shift 2 ;;
    --keystore) keystore=$2; shift 2 ;;
    --previous) previous=$2; shift 2 ;;
    --attestation) attestation=$2; shift 2 ;;
    --folder) folder=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --node) node=$2; shift 2 ;;
    --chain) chain=$2; shift 2 ;;
    --pqcd) pqcd=$2; shift 2 ;;
    --repo) repo=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

binaries="pqcd viper-archival-sidecar"
root=$(git rev-parse --show-toplevel)
proofs="$root/release-proofs/$tag"
command -v "$pqcd" >/dev/null || { echo "pqcd not found: $pqcd (use --pqcd)" >&2; exit 1; }

if [ -n "$attestation" ]; then
  # Only the proofs: the folder was attested before.
  [ -n "$folder" ] || { echo "--attestation needs --folder <the folder it attests>" >&2; exit 2; }
  [ -d "$folder" ] || { echo "no folder $folder" >&2; exit 1; }
  [ -z "$previous$keystore" ] || { echo "--attestation attests nothing: drop --keystore/--previous" >&2; exit 2; }
else
  [ -n "$repro" ] || { echo "--repro-out <dir> is required: run scripts/repro-build.sh --ref $tag --compare $tag first" >&2; exit 2; }
  [ -n "$keystore" ] || { echo "--keystore <publisher keystore> is required to attest" >&2; exit 2; }
  [ -z "$folder" ] || { echo "--folder goes with --attestation" >&2; exit 2; }

  # 1. The published assets.
  dl=$(mktemp -d)
  trap 'rm -rf "$dl"' EXIT
  base="https://github.com/$repo/releases/download/$tag"
  curl -sSfL -o "$dl/SHA256SUMS" "$base/SHA256SUMS"
  for b in $binaries; do
    t="$b-$tag-linux-x86_64.tar.gz"
    curl -sSfL -o "$dl/$t" "$base/$t"
    (cd "$dl" && grep -E "  $t\$" SHA256SUMS | sha256sum -c --quiet -) \
      || { echo "$t does not match the SHA256SUMS of the release" >&2; exit 1; }
    mkdir -p "$dl/x"
    tar -xzf "$dl/$t" -C "$dl/x" "$b"
  done

  # 2. The reproducible build must have given the same binaries, from the
  # commit of the tag. Nothing is rebuilt: the hashes are compared.
  [ -d "$repro" ] || { echo "no folder $repro" >&2; exit 1; }
  want=$(git -C "$root" rev-parse --verify "$tag^{commit}")
  got=$(cat "$repro/COMMIT" 2>/dev/null || true)
  [ "$got" = "$want" ] || { echo "$repro was built from ${got:-an unknown commit}, $tag is $want: run scripts/repro-build.sh --ref $tag --compare $tag" >&2; exit 1; }
  for b in $binaries; do
    mine=$(sha256sum "$repro/$b" | cut -c1-64)
    theirs=$(sha256sum "$dl/x/$b" | cut -c1-64)
    if [ "$mine" = "$theirs" ]; then
      echo "SAME     $b $mine"
    else
      echo "DIFFERENT $b built $mine published $theirs: not attested" >&2
      exit 1
    fi
  done

  # 3. The folder, then the attestation.
  folder="$work/pqcd-release-$tag"
  [ ! -e "$folder" ] || { echo "$folder exists: remove it or pass --folder with --attestation" >&2; exit 1; }
  mkdir -p "$folder/linux-x86_64"
  for b in $binaries; do install -m 0555 "$dl/x/$b" "$folder/linux-x86_64/$b"; done
  install -m 0444 "$dl/SHA256SUMS" "$folder/SHA256SUMS"
  chmod 0555 "$folder/linux-x86_64" "$folder"
  args=("$keystore" --node "$node" --object "$folder")
  [ -z "$previous" ] || args+=(--previous "$previous")
  out=$("$pqcd" wallet attest "${args[@]}")
  echo "$out"
  attestation=$(sed -n 's/^attestation_id: *//p' <<<"$out" | head -1)
  [ -n "$attestation" ] || { echo "no attestation_id in the output of pqcd wallet attest" >&2; exit 1; }
fi

# 4. One self-contained proof per binary.
mkdir -p "$proofs"
tmp=$(mktemp -d)
for b in $binaries; do
  [ -f "$folder/linux-x86_64/$b" ] || { echo "$folder has no linux-x86_64/$b" >&2; exit 1; }
  "$pqcd" imprint prove "$folder" --part "linux-x86_64/$b" --attestation "$attestation" \
    --chain "$chain" --out "$tmp/$b.part.json" >/dev/null
  fetched=$("$pqcd" evidence fetch --node "$node" --object-proof "$tmp/$b.part.json" \
    --out "$proofs/$b.proof.json")
  height=$(sed -n 's/^created in block: *//p' <<<"$fetched" | head -1)
  "$pqcd" evidence verify "$proofs/$b.proof.json" --file "$folder/linux-x86_64/$b" >/dev/null \
    || { echo "the proof of $b does not verify against the folder" >&2; exit 1; }
  echo "proof    $b $proofs/$b.proof.json"
done
rm -rf "$tmp"
cat >"$proofs/README.md" <<EOF
# Release $tag: proofs of registration

The Linux binaries of release $tag are registered on \`$chain\`: the release
publisher attested the folder \`pqcd-release-$tag\` (\`linux-x86_64/pqcd\`,
\`linux-x86_64/viper-archival-sidecar\`, \`SHA256SUMS\`) as an object.

- attestation: \`$attestation\`
- block: ${height:-see the proof}

Each \`<binary>.proof.json\` is an evidence file (\`pqcd evidence fetch
--object-proof\`) with the object proof of that binary inside. Check a binary:

    pqcd release verify --binary ./pqcd --tag $tag

or, with no network at all:

    pqcd release verify --binary ./pqcd --proof pqcd.proof.json --offline

These files are transport: the verdict rests on the genesis of the network and
the release publishers compiled into \`pqcd\` (ADR-097,
\`docs/reproducible-builds.md\`, "Registered on the chain").
EOF
echo "written  $proofs/README.md"
