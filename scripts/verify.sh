#!/usr/bin/env bash
# End-to-end verification pipeline for `rattle-sse`.
# Strictly fails on any proof, build, static-hygiene, test, or mutation failure.
#
# Usage:
#   scripts/verify.sh            # prove + build + demo + differential/property tests
#   scripts/verify.sh --mutate   # also run proof-level mutation testing
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

RUN_MUTATIONS=0
for arg in "$@"; do
  case "$arg" in
    --mutate) RUN_MUTATIONS=1 ;;
    *) echo "usage: $0 [--mutate]" >&2; exit 2 ;;
  esac
done

echo "== 1. Static hygiene checks (no unsafe, no axioms, no unproved, no proof holes) =="
if python3 -c '
import pathlib, re, sys
bad = []
for root in ("sse/src", "cli/src"):
    for p in sorted(pathlib.Path(root).rglob("*.rt")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("//", 1)[0]
            if re.search(r"\bunsafe\b", code):
                bad.append(f"{p}:{i}: {line}")
if bad:
    print("\n".join(bad), file=sys.stderr)
    sys.exit(1)
'; then
  :
else
  echo "error: forbidden 'unsafe' found in source" >&2
  exit 1
fi
if grep -rnE '(proved\s*=\s*False|unproved|axioms\s*=)' sse/BUILD.bazel cli/BUILD.bazel; then
  echo "error: weakened proof configuration found in BUILD.bazel" >&2
  exit 1
fi
if grep -rnE '(^|[^A-Za-z0-9_])\?[A-Za-z0-9_]*' sse/specs/ sse/proofs/ cli/proofs/; then
  echo "error: unresolved AnTT hole found" >&2
  exit 1
fi
if grep -rnE '^\s*axiom\b' sse/specs/ sse/proofs/ cli/proofs/; then
  echo "error: AnTT axiom declaration found" >&2
  exit 1
fi
echo "OK: clean source and proof files."

echo "== 2. Formal proof & build (//sse and //cli) =="
scripts/rattle-docker.sh build //sse //cli:sse_cli

BIN="$REPO_ROOT/build/bin/cli/sse_cli"
if [ ! -x "$BIN" ]; then
  echo "error: expected compiled binary at $BIN" >&2
  exit 1
fi

echo "== 3. Runnable CLI demo =="
"$BIN" demo

echo "== 4. Differential, 1-byte chunking, random chunking, fuzz, and round-trip tests =="
python3 tests/compare.py "$BIN"

if [ "$RUN_MUTATIONS" -eq 1 ]; then
  echo "== 5. Proof-level mutation testing =="
  bash tests/mutate.sh
fi

echo "ALL CHECKS PASSED."
