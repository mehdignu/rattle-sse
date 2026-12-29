#!/usr/bin/env bash
# Mutation testing: injects deliberate correctness and security bugs into `sse/src/lib.rt`
# and verifies that Rattle's prover rejects EVERY mutation. Restores `sse/src/lib.rt`
# unconditionally on exit and uses private mktemp files (no predictable /tmp paths).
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
  else
    echo "CAUGHT (rejected by prover): $name"
  fi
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

echo "PASS: all 8 correctness and security mutations were caught and rejected by the prover."
