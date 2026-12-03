#!/usr/bin/env bash
# Prints `code=false` when every file changed between two commits is a Markdown
# document, `code=true` otherwise. CI skips the jobs that build on `false`.
# Anything doubtful (no base, unknown commit, empty diff) is `code=true`.
# Usage: scripts/ci-code-changed.sh <base> <head>
set -euo pipefail
cd "$(dirname "$0")/.."
base=${1:-} head=${2:-HEAD}
if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  echo "code=true"; exit 0
fi
# --no-renames: a source file renamed to .md still shows its old path.
files=$(git diff --name-only --no-renames "$base" "$head")
[ -n "$files" ] || { echo "code=true"; exit 0; }
while IFS= read -r f; do
  case "$f" in
    # UPGRADES.md is compared with the compiled schedule by a test.
    vendor/* | sdk/* | UPGRADES.md) echo "code=true"; exit 0 ;;
    *.md) ;;
    *) echo "code=true"; exit 0 ;;
  esac
done <<<"$files"
echo "code=false"
