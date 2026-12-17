#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Viper PQ Chain — the graphical interface on a Linux or macOS desktop, with
# an icon. On Windows the same job is done by scripts/install-desktop.ps1.
#
#   curl -fsSL https://raw.githubusercontent.com/v1p3r4llbl4ck-86/viper-pq-chain/main/scripts/install-desktop.sh | bash
#
# For the computer of a person who seals and verifies documents and does not
# use a terminal (docs/gui.md). What it does, for the current user only, no root:
#   1. downloads the pqcd release for this system (linux-x86_64 or
#      macos-arm64), verifies the Sigstore
#      signature of SHA256SUMS (made by this repository's release workflow)
#      with `cosign`, then checks the tarball against it;
#   2. installs the binary in ~/.local/share/viper/bin/pqcd;
#   3. adds "Viper — Sigilla e verifica" to the applications menu (and to the
#      desktop folder when there is one): the icon opens a terminal window
#      running `pqcd gui`, which opens the page in the browser. On macOS the
#      icon is a file on the desktop, "Viper - Sigilla e verifica.command".
# The first time, that window makes the wallet with the person: a passphrase
# and 24 words to write on paper. Closing the window stops the interface.
#
# Options:
#   --version vX.Y.Z   a specific release (default: the latest)
#   --binary <path>    install this pqcd (one you built) instead of downloading
#                      a release
#   --from <url>       take the release files from this address instead of
#                      GitHub (a mirror, or a folder served for a test); it
#                      needs --version
#   --skip-signature   run without cosign: the tarball is then checked only
#                      against a SHA256SUMS file that is itself unverified
#   --uninstall        remove the binary and the icons (wallets and evidence
#                      files under ~/.viper are never touched)
set -euo pipefail

REPO="v1p3r4llbl4ck-86/viper-pq-chain"
VERSION="latest"
SKIP_SIG=0
UNINSTALL=0
BINARY=""
FROM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION=$2; shift 2 ;;
    --binary) BINARY=$2; shift 2 ;;
    --from) FROM=$2; shift 2 ;;
    --skip-signature) SKIP_SIG=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) sed -n '3,32p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

OS=$(uname -s)
MAC_ICON="$HOME/Desktop/Viper - Sigilla e verifica.command"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
DIR="$DATA/viper"
APPS="$DATA/applications"
ENTRY="$APPS/viper-pqcd-gui.desktop"
DESKTOP_DIR=""
if command -v xdg-user-dir >/dev/null 2>&1; then
  DESKTOP_DIR=$(xdg-user-dir DESKTOP 2>/dev/null || true)
fi
if [ -z "$DESKTOP_DIR" ]; then
  for d in "$HOME/Desktop" "$HOME/Scrivania"; do
    if [ -d "$d" ]; then DESKTOP_DIR=$d; break; fi
  done
fi
# xdg-user-dir answers $HOME when there is no desktop folder: not a place for an icon.
if [ -z "$DESKTOP_DIR" ] || [ "$DESKTOP_DIR" = "$HOME" ] || [ ! -d "$DESKTOP_DIR" ]; then
  DESKTOP_DIR=""
fi

if [ "$UNINSTALL" = 1 ]; then
  rm -f "$ENTRY" "$DIR/bin/pqcd" "$DIR/bin/viper-gui" "$DIR/viper.svg" "$MAC_ICON"
  [ -n "$DESKTOP_DIR" ] && rm -f "$DESKTOP_DIR/viper-pqcd-gui.desktop"
  rmdir "$DIR/bin" "$DIR" 2>/dev/null || true
  say "removed. Wallets and evidence files under ~/.viper were not touched."
  exit 0
fi

install_release() {
  case "$OS/$(uname -m)" in
    Linux/x86_64) PLATFORM=linux-x86_64 ;;
    Darwin/arm64) PLATFORM=macos-arm64 ;;
    *) die "the release has no build for $OS on $(uname -m) (it has linux-x86_64, macos-arm64, windows-x86_64)" ;;
  esac
  for t in curl tar; do command -v "$t" >/dev/null || die "missing tool: $t"; done
  if command -v sha256sum >/dev/null; then SHA="sha256sum"
  elif command -v shasum >/dev/null; then SHA="shasum -a 256"
  else die "missing tool: sha256sum or shasum"; fi
  if [ "$SKIP_SIG" = 0 ] && ! command -v cosign >/dev/null; then
    die "cosign not found. Install it (https://docs.sigstore.dev/cosign/system_config/installation/)
         or run again with --skip-signature (the download is then not authenticated)."
  fi

  if [ -n "$FROM" ] && [ "$VERSION" = latest ]; then die "--from needs --version"; fi
  if [ "$VERSION" = latest ]; then
    VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
    [ -n "$VERSION" ] || die "could not read the latest release"
  fi
  case "$VERSION" in v[0-9]*.[0-9]*.[0-9]*) ;; *) die "not a release name: $VERSION" ;; esac
  REL="${FROM:-https://github.com/${REPO}/releases/download/${VERSION}}"
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT

  say "pqcd ${VERSION}: download and verify"
  TARBALL="pqcd-${VERSION}-${PLATFORM}.tar.gz"
  curl -fsSL -o "$TMP/$TARBALL" "$REL/$TARBALL"
  curl -fsSL -o "$TMP/SHA256SUMS" "$REL/SHA256SUMS"
  if [ "$SKIP_SIG" = 0 ]; then
    curl -fsSL -o "$TMP/SHA256SUMS.sigstore.json" "$REL/SHA256SUMS.sigstore.json" \
      || die "release ${VERSION} has no SHA256SUMS signature"
    cosign verify-blob --bundle "$TMP/SHA256SUMS.sigstore.json" \
      --certificate-identity-regexp "^https://github\.com/${REPO//./\\.}/\.github/workflows/release\.yml@refs/tags/v" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      "$TMP/SHA256SUMS" >/dev/null 2>&1 \
      || die "SHA256SUMS signature does not verify — do not run this release"
    echo "SHA256SUMS signed by ${REPO} release workflow (Sigstore)"
  else
    echo "WARNING: signature not checked (--skip-signature)"
  fi
  want=$(awk -v f="$TARBALL" '$2 == f || $2 == "*" f { print $1 }' "$TMP/SHA256SUMS" | head -1)
  have=$($SHA "$TMP/$TARBALL" | awk '{ print $1 }')
  [ -n "$want" ] && [ "$want" = "$have" ] \
    || die "checksum mismatch for $TARBALL — do not run it"
  tar -xzf "$TMP/$TARBALL" -C "$TMP"
  install -m 0755 "$(find "$TMP" -type f -name pqcd | head -1)" "$DIR/bin/pqcd"
}

mkdir -p "$DIR/bin"
[ "$OS" = Darwin ] || mkdir -p "$APPS"
if [ -n "$BINARY" ]; then
  [ -x "$BINARY" ] || die "$BINARY is not a program"
  install -m 0755 "$BINARY" "$DIR/bin/pqcd"
  VERSION="from $BINARY"
else
  install_release
fi
"$DIR/bin/pqcd" version >/dev/null 2>&1 \
  || die "this system cannot run the release binary (on Linux it needs glibc 2.31 or later: Ubuntu 20.04+, Debian 11+, RHEL/Rocky/Alma 9)"

# The window the icon opens. It stays open when pqcd stops on an error, so
# that the person can read why.
cat > "$DIR/bin/viper-gui" <<'LAUNCH'
#!/usr/bin/env bash
here=$(cd "$(dirname "$0")" && pwd)
"$here/pqcd" gui "$@"
status=$?
if [ "$status" != 0 ]; then
  echo
  read -r -p "Premi Invio per chiudere / Press Enter to close. " _
fi
exit "$status"
LAUNCH
chmod 0755 "$DIR/bin/viper-gui"

cat > "$DIR/viper.svg" <<'ICON'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#07130b"/><path d="M32 10 50 17v14c0 11-7.500 19.500-18 23-10.500-3.500-18-12-18-23V17z" fill="none" stroke="#39ff14" stroke-width="3.500" stroke-linejoin="round"/><path d="m23.500 32 6 6 11-12" fill="none" stroke="#39ff14" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>
ICON

if [ "$OS" = Darwin ]; then
  # A .command file opens in Terminal with a double click.
  if [ -d "$HOME/Desktop" ]; then
    printf '#!/bin/bash\nexec "%s/bin/viper-gui"\n' "$DIR" > "$MAC_ICON"
    chmod 0755 "$MAC_ICON"
  fi
else
cat > "$ENTRY" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=Viper — Seal and verify
Name[it]=Viper — Sigilla e verifica
Comment=Seal a document on Viper PQ Chain, verify one, print its QR
Comment[it]=Sigilla un documento su Viper PQ Chain, verificalo, stampa il QR
Exec="$DIR/bin/viper-gui"
Icon=$DIR/viper.svg
Terminal=true
Categories=Office;Utility;
EOF
chmod 0644 "$ENTRY"
if [ -n "$DESKTOP_DIR" ]; then
  install -m 0755 "$ENTRY" "$DESKTOP_DIR/viper-pqcd-gui.desktop"
  # GNOME asks to trust a launcher on the desktop; say so where it can be said.
  command -v gio >/dev/null 2>&1 \
    && gio set "$DESKTOP_DIR/viper-pqcd-gui.desktop" metadata::trusted true 2>/dev/null || true
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" 2>/dev/null || true
fi

say "installed pqcd (${VERSION})"
if [ "$OS" = Darwin ]; then
  echo "Open \"Viper - Sigilla e verifica\" on the desktop (or run $DIR/bin/viper-gui)."
else
  echo "Open \"Viper — Sigilla e verifica\" from the applications menu${DESKTOP_DIR:+ or from the desktop}."
fi
echo "The first time, the window that opens makes the wallet with you: a passphrase and"
echo "24 words to write on paper. Then the page opens in the browser."
echo "To remove it: run this script with --uninstall."
