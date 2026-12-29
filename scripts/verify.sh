#!/usr/bin/env bash
# End-to-end verification pipeline for `rattle-sse`.
# Strictly fails on any hygiene, proof, build, test, or mutation failure.
#
# Usage:
#   scripts/verify.sh                     # hygiene + prove + build + demo + tests
#   scripts/verify.sh --mutate            # also run proof-level mutation testing
#   scripts/verify.sh --offline-mutations # run proof-level mutation testing air-gapped (RATTLE_OFFLINE=1)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

RUN_MUTATIONS=0
OFFLINE_MUTATIONS=0
for arg in "$@"; do
  case "$arg" in
    --mutate) RUN_MUTATIONS=1 ;;
    --offline-mutations)
      RUN_MUTATIONS=1
      OFFLINE_MUTATIONS=1
      ;;
    *) echo "usage: $0 [--mutate | --offline-mutations]" >&2; exit 2 ;;
  esac
done

echo "== 1. Static security, proof, workflow, & secret hygiene checks =="
python3 scripts/hygiene.py

echo "== 2. Formal proof & build (//sse and //cli) =="
scripts/rattle-docker.sh build //sse //cli:sse_cli

BIN="$REPO_ROOT/build/bin/cli/sse_cli"
if [ ! -x "$BIN" ]; then
  echo "error: expected compiled binary at $BIN" >&2
  exit 1
fi

echo "== 3. Runnable CLI demo =="
"$BIN" demo

echo "== 4. Differential, chunk-splitting, security-limit, header-safety, fuzz, and round-trip tests =="
python3 tests/compare.py "$BIN"

if [ "$RUN_MUTATIONS" -eq 1 ]; then
  echo "== 5. Proof-level mutation testing =="
  if [ "$OFFLINE_MUTATIONS" -eq 1 ]; then
    RATTLE_OFFLINE=1 bash tests/mutate.sh
  else
    bash tests/mutate.sh
  fi
fi

echo "ALL CHECKS PASSED."
