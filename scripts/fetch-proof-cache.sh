#!/usr/bin/env bash
# Downloads and SHA-256-verifies pre-recorded proof results for Rattle's logic and standard library.
# Using these skips re-proving Rattle's stdlib while still proving //sse and //cli from scratch.
set -euo pipefail

CACHE_ROOT="${RATTLE_CACHE_DIR:-$HOME/.cache/swl-rattle}"
VERSION="v0.1.2"
ARCHIVE="swl-rattle-proof-results-${VERSION}.tar.gz"
EXPECTED_SHA256="5e7eba556b6e8ea40790132df99c77328b25a58ea0beb02f2bbf1f9613d0f785"
URL="https://github.com/Silent-Wolf-Labs/swl-rattle/releases/download/${VERSION}/${ARCHIVE}"

mkdir -p "$CACHE_ROOT"

if [ -d "$CACHE_ROOT/checked" ] && [ -n "$(ls -A "$CACHE_ROOT/checked" 2>/dev/null || true)" ]; then
  echo "Proof cache already present at $CACHE_ROOT/checked"
  exit 0
fi

TMP_ARCHIVE="$(mktemp "$CACHE_ROOT/proof-results.XXXXXX.tar.gz")"
cleanup() {
  rm -f "$TMP_ARCHIVE"
}
trap cleanup EXIT

echo "Downloading $ARCHIVE..."
curl -fsSL --retry 4 -o "$TMP_ARCHIVE" "$URL"
echo "${EXPECTED_SHA256}  ${TMP_ARCHIVE}" | sha256sum --check -
tar -xzf "$TMP_ARCHIVE" -C "$CACHE_ROOT"
echo "Verified and extracted stdlib proof results into $CACHE_ROOT/checked"
