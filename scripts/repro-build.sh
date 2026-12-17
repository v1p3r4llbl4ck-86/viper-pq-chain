#!/bin/bash
# Builds the Linux release binaries of a commit in the pinned environment of
# release/repro/Dockerfile and, with --compare, checks them byte for byte
# against the binaries published for a tag (TASK-269, docs/reproducible-builds.md).
#
#   scripts/repro-build.sh --ref v0.27.0 --compare v0.27.0
#
# Options:
#   --ref <git ref>    commit to build (default HEAD); the tree is taken with
#                      `git archive`, so local changes and untracked files are
#                      never part of the build
#   --out <dir>        where the binaries go (default ./repro-out)
#   --jobs <n>         cargo jobs (default 4; does not change the output)
#   --memory <size>    memory limit of the build container (default 7g)
#   --compare <tag>    download the published Linux tarballs of <tag> and
#                      compare; exit 1 if any binary differs
#   --repo <owner/name> GitHub repository of the releases
#                      (default v1p3r4llbl4ck-86/viper-pq-chain)
#   --image-tag        print the tag of the build image of --ref and exit
#                      (the release workflow builds it with a cache first)
set -euo pipefail

ref=HEAD out=./repro-out jobs=4 memory=7g compare="" repo=v1p3r4llbl4ck-86/viper-pq-chain tag_only=0
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) ref=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --jobs) jobs=$2; shift 2 ;;
    --memory) memory=$2; shift 2 ;;
    --compare) compare=$2; shift 2 ;;
    --repo) repo=$2; shift 2 ;;
    --image-tag) tag_only=1; shift ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

root=$(git rev-parse --show-toplevel)
commit=$(git -C "$root" rev-parse --verify "$ref^{commit}")
features=$(sed -n 's/^ *RELEASE_FEATURES: *//p' "$root/.github/workflows/release.yml" | head -1)
[ -n "$features" ] || { echo "RELEASE_FEATURES not found in release.yml" >&2; exit 1; }

# The recipe of the commit being built, not of the working tree.
recipe=$(mktemp -d)
trap 'rm -rf "$recipe"' EXIT
git -C "$root" archive "$commit" release/repro | tar -x -C "$recipe"
image="viper-repro:$(cat "$recipe"/release/repro/* | sha256sum | cut -c1-16)"
[ "$tag_only" = 0 ] || { echo "$image"; exit 0; }
docker image inspect "$image" >/dev/null 2>&1 || docker build -q -t "$image" "$recipe/release/repro" >/dev/null

mkdir -p "$out"
out=$(cd "$out" && pwd)
rm -f "$out"/pqcd "$out"/viper-archival-sidecar "$out"/SHA256SUMS "$out"/TOOLCHAIN
git -C "$root" archive --format=tar -o "$recipe/src.tar" "$commit"
echo "building $commit in $image (features: $features)"
docker run --rm --network host --memory "$memory" --memory-swap "$memory" \
  --user "$(id -u):$(id -g)" -e HOME=/build \
  -e RELEASE_FEATURES="$features" -e JOBS="$jobs" \
  -v "$recipe/src.tar:/in/src.tar:ro" -v "$out:/out" \
  "$image"
echo "$commit" > "$out/COMMIT"

[ -n "$compare" ] || exit 0
dl="$out/published-$compare"
mkdir -p "$dl"
status=0
for b in pqcd viper-archival-sidecar; do
  t="$b-$compare-linux-x86_64.tar.gz"
  curl -sSfL -o "$dl/$t" "https://github.com/$repo/releases/download/$compare/$t"
  tar -xzf "$dl/$t" -C "$dl" "$b"
  mine=$(sha256sum "$out/$b" | cut -c1-64)
  theirs=$(sha256sum "$dl/$b" | cut -c1-64)
  if [ "$mine" = "$theirs" ]; then
    echo "SAME     $b $mine"
  else
    echo "DIFFERENT $b built $mine published $theirs"
    status=1
  fi
done
exit $status
