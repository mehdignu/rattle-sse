#!/usr/bin/env bash
# End-to-end verification pipeline for `rattle-sse`.
# Strictly fails on any proof, build, static-hygiene, test, or mutation failure.
#
# Usage:
#   scripts/verify.sh            # prove + build + demo + differential/property/security tests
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

echo "== 1. Static security & proof hygiene checks =="
python3 - <<'PY'
import pathlib, re, sys

errors = []

# 1a. No unsafe, extern FFI, or inline asm anywhere in Rattle sources.
for root in ("sse/src", "cli/src"):
    for p in sorted(pathlib.Path(root).rglob("*.rt")):
        text = p.read_text(encoding="utf-8")
        for i, line in enumerate(text.splitlines(), 1):
            code = line.split("//", 1)[0]
            for pat, label in (
                (r"\bunsafe\b", "unsafe"),
                (r"\bextern\b", "extern FFI"),
                (r"\basm!\s*\(", "inline asm"),
            ):
                if re.search(pat, code):
                    errors.append(f"{p}:{i}: forbidden {label}: {line.strip()}")

# 1b. Core library (`sse/src`) must remain pure #![total] with no #[unconfined] or #[partial].
for p in sorted(pathlib.Path("sse/src").rglob("*.rt")):
    text = p.read_text(encoding="utf-8")
    for i, line in enumerate(text.splitlines(), 1):
        code = line.split("//", 1)[0]
        for pat, label in (
            (r"#\[unconfined\]", "#[unconfined] in core"),
            (r"#\[partial\]", "#[partial] in core"),
        ):
            if re.search(pat, code):
                errors.append(f"{p}:{i}: forbidden {label}: {line.strip()}")
if not re.search(r"^\s*#!\[total\]\s*$", pathlib.Path("sse/src/lib.rt").read_text(encoding="utf-8"), re.M):
    errors.append("sse/src/lib.rt: missing crate-level #![total]")

# 1c. No weakened Bazel proof configuration.
for p in ("sse/BUILD.bazel", "cli/BUILD.bazel"):
    text = pathlib.Path(p).read_text(encoding="utf-8")
    for i, line in enumerate(text.splitlines(), 1):
        code = line.split("#", 1)[0]
        if re.search(r"(proved\s*=\s*False|unproved|axioms\s*=)", code):
            errors.append(f"{p}:{i}: weakened proof config: {line.strip()}")

# 1d. No AnTT holes or axioms.
for root in ("sse/specs", "sse/proofs", "cli/proofs"):
    for p in sorted(pathlib.Path(root).rglob("*.antt")):
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            code = line.split("--", 1)[0]
            if re.search(r"(^|[^A-Za-z0-9_])\?[A-Za-z0-9_]*", code):
                errors.append(f"{p}:{i}: unresolved AnTT hole: {line.strip()}")
            if re.search(r"^\s*axiom\b", code):
                errors.append(f"{p}:{i}: forbidden AnTT axiom: {line.strip()}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
PY
echo "OK: clean source, core totality, and proof files."

echo "== 2. Formal proof & build (//sse and //cli) =="
scripts/rattle-docker.sh build //sse //cli:sse_cli

BIN="$REPO_ROOT/build/bin/cli/sse_cli"
if [ ! -x "$BIN" ]; then
  echo "error: expected compiled binary at $BIN" >&2
  exit 1
fi

echo "== 3. Runnable CLI demo =="
"$BIN" demo

echo "== 4. Differential, chunk-splitting, security-limit, fuzz, and round-trip tests =="
python3 tests/compare.py "$BIN"

if [ "$RUN_MUTATIONS" -eq 1 ]; then
  echo "== 5. Proof-level mutation testing =="
  bash tests/mutate.sh
fi

echo "ALL CHECKS PASSED."
