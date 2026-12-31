#!/usr/bin/env bash
# Mutation testing: injects deliberate correctness and security bugs into `sse/src/lib.rt`
# and verifies that Rattle's prover rejects EVERY mutation.
#
# Guardrails against false passes:
#   1. Runs a mandatory pre-flight build of unmodified `//sse` (must succeed).
#   2. For every mutation, inspects the build log and requires a real Rattle prover
#      rejection (`Checking the (contracts|proofs|theorem) of //sse:sse failed` with
#      a prover `error:` diagnostic). Docker, network, Bazel, or syntax failures abort
#      the suite as errors rather than counting as "caught".
#   3. Restores `sse/src/lib.rt` unconditionally on exit using private mktemp files.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO_ROOT/sse/src/lib.rt"
BACKUP="$(mktemp)"
LOG_FILE="$(mktemp)"
cp "$SRC" "$BACKUP"

cleanup() {
  cp "$BACKUP" "$SRC"
  rm -f "$BACKUP" "$LOG_FILE"
}
trap cleanup EXIT

echo "== Pre-flight baseline: verifying unmodified //sse builds and passes proofs =="
if ! "$REPO_ROOT/scripts/rattle-docker.sh" build //sse >"$LOG_FILE" 2>&1; then
  echo "FAIL: unmodified baseline //sse failed to build/prove; aborting mutation suite." >&2
  tail -n 40 "$LOG_FILE" >&2
  exit 1
fi
echo "OK: baseline //sse proved cleanly."

run_mutation() {
  local name="$1"
  local old="$2"
  local new="$3"

  cp "$BACKUP" "$SRC"
  python3 - "$SRC" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path, "r", encoding="utf-8").read()
count = text.count(old)
if count != 1:
    print(f"error: mutation pattern expected once, found {count} times: {old!r}", file=sys.stderr)
    sys.exit(2)
open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
PY

  echo "== Mutation: $name =="
  if "$REPO_ROOT/scripts/rattle-docker.sh" build //sse >"$LOG_FILE" 2>&1; then
    echo "FAIL: mutation '$name' unexpectedly PASSED proof check!" >&2
    tail -n 30 "$LOG_FILE" >&2
    exit 1
  fi

  python3 - "$name" "$LOG_FILE" <<'PY'
import re
import sys

name, log_path = sys.argv[1], sys.argv[2]
text = open(log_path, "r", encoding="utf-8", errors="replace").read()

infra_patterns = [
    r"Cannot connect to the Docker daemon",
    r"permission denied while trying to connect to the docker",
    r"Unable to find image",
    r"Error fetching repository",
    r"no such host",
]
for pat in infra_patterns:
    if re.search(pat, text, re.I):
        print(
            f"FAIL: mutation '{name}' aborted due to infrastructure error (NOT a prover rejection): matched {pat!r}",
            file=sys.stderr,
        )
        sys.exit(1)

action_m = re.search(
    r"Checking the (contracts|proofs|theorem) of //sse:sse failed: \(Exit 1\): "
    r"rattle failed: error executing (Rattle(?:Contracts|Proofs|Theorem))\b",
    text,
)
diag_m = re.search(
    r"^error:.*(?:has goals that its tactic doesn't prove|the goal does not follow|"
    r"finds no proof|found no proof|type mismatch|cannot unify|not proved|unsolved)",
    text,
    re.M | re.I,
)
if not diag_m:
    diag_m = re.search(r"^error:\s+.+$", text, re.M)

if not action_m or not diag_m:
    print(
        f"FAIL: mutation '{name}' failed without a verified Rattle prover rejection on //sse:sse!",
        file=sys.stderr,
    )
    tail = "\n".join(text.splitlines()[-40:])
    print(tail, file=sys.stderr)
    sys.exit(1)

phase = action_m.group(2)
diag = diag_m.group(0).strip()
print(f"CAUGHT ({phase}): {name} -> {diag}")
PY
}

# 1. Break UTF-8 BOM stripping (wrong third BOM byte)
run_mutation "bom_third_byte_wrong" \
  "const BOM_2: u8 = 0xBF;" \
  "const BOM_2: u8 = 0xBE;"

# 2. Break CRLF handling (forget to suppress LF after CR)
run_mutation "crlf_double_newline" \
  "if self.saw_cr {" \
  "if false && self.saw_cr {"

# 3. Break single leading space stripping after ':'
run_mutation "skip_space_strip" \
  "let stripped = if !raw.is_empty() && raw[0] == BYTE_SPACE {" \
  "let stripped = if false && !raw.is_empty() && raw[0] == BYTE_SPACE {"

# 4. Break retry overflow guard (off-by-one allows u64 overflow)
run_mutation "retry_overflow_guard" \
  "const U64_MAX_MOD_10: u64 = 5;" \
  "const U64_MAX_MOD_10: u64 = 6;"

# 5. Break formatter injection guard (allow CR in data)
run_mutation "format_allow_cr_in_data" \
  "if contains_byte(event.data.as_slice(), BYTE_CR) {" \
  "if false && contains_byte(event.data.as_slice(), BYTE_CR) {"

# 6. Break DoS line-length limit guard
run_mutation "bypass_max_line_bytes" \
  "if self.line.len() >= self.limits.max_line_bytes {" \
  "if false && self.line.len() >= self.limits.max_line_bytes {"

# 7. Break ID memory-amplification limit guard
run_mutation "bypass_max_id_bytes" \
  "if val.len() > self.limits.max_id_bytes {" \
  "if false && val.len() > self.limits.max_id_bytes {"

# 8. Break fail-closed poisoned state check
run_mutation "bypass_fail_closed_poison" \
  "if self.is_poisoned() {
            return None;
        }" \
  "if false && self.is_poisoned() {
            return None;
        }"

# 9. Reintroduce WHATWG reconnect bug (commit id: immediately instead of buffering until blank line)
run_mutation "commit_id_early_regression" \
  "self.last_event_id_buf = Some(clone_bytes(val));" \
  "self.last_event_id = Some(clone_bytes(val));"

echo "PASS: baseline proved and all 9 correctness/security mutations were rejected by Rattle's prover."
