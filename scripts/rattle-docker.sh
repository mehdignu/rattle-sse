#!/usr/bin/env bash
# Runs Bazel commands inside the swl-rattle container against this workspace.
#
# Usage:
#   scripts/rattle-docker.sh build //sse
#   scripts/rattle-docker.sh run //sse:sse.dev
#   RATTLE_CHECKED=off scripts/rattle-docker.sh build //...
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${RATTLE_IMAGE:-ghcr.io/silent-wolf-labs/swl-rattle:v0.1.2}"
CACHE_ROOT="${RATTLE_CACHE_DIR:-$HOME/.cache/swl-rattle}"
BAZEL_CACHE="$CACHE_ROOT/bazel"
CHECKED_DIR="$CACHE_ROOT/checked"
CHECKED_MODE="${RATTLE_CHECKED:-take}"

mkdir -p "$BAZEL_CACHE/home" "$BAZEL_CACHE/out"

MOUNTS=(
  -v "$REPO_ROOT:$REPO_ROOT"
  -v "$BAZEL_CACHE:$BAZEL_CACHE"
)

EXTRA_BAZEL_ARGS=()
if [ "$CHECKED_MODE" = "take" ]; then
  if [ -d "$CHECKED_DIR" ] && [ -n "$(ls -A "$CHECKED_DIR" 2>/dev/null || true)" ]; then
    MOUNTS+=(-v "$CHECKED_DIR:/opt/rattle/rattle/build/checked:ro")
    EXTRA_BAZEL_ARGS+=(--define checked=take)
  else
    echo "error: RATTLE_CHECKED=take requested, but $CHECKED_DIR is missing or empty." >&2
    echo "Either download swl-rattle-proof-results-v0.1.2.tar.gz into $CACHE_ROOT or run with RATTLE_CHECKED=off." >&2
    exit 2
  fi
elif [ "$CHECKED_MODE" != "off" ]; then
  echo "error: RATTLE_CHECKED must be 'take' or 'off' (got '$CHECKED_MODE')" >&2
  exit 2
fi

if [ "$#" -lt 1 ]; then
  echo "usage: $0 <bazel-subcommand> [args...]" >&2
  exit 2
fi

SUBCMD="$1"
shift

exec docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME="$BAZEL_CACHE/home" \
  "${MOUNTS[@]}" \
  -w "$REPO_ROOT" \
  "$IMAGE" \
  bazel --output_user_root="$BAZEL_CACHE/out" --host_jvm_args=-Xmx1g \
  "$SUBCMD" --curses=no --color=no "${EXTRA_BAZEL_ARGS[@]}" "$@"
