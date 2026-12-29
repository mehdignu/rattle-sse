# rattle-sse

A zero-dependency, transport-agnostic **Server-Sent Events (SSE)** streaming parser and wire formatter written in [Rattle](https://github.com/anthropics/rattle) with machine-checked proofs in AnTT.

It operates strictly on byte chunks (`&[u8]`) rather than owning sockets, HTTP, or TLS, so it can plug into any transport layer (plain TCP, HTTP clients, FFI streams, mock servers, or local dev servers).

---

## Project Layout

| Path | Purpose |
| :--- | :--- |
| [SPEC.md](SPEC.md) | Four-part formal specification (Properties `P1`–`P8`, Assumptions `A1`–`A5`, Protocol State Machine, Dependency Semantics) |
| [sse/src/lib.rt](sse/src/lib.rt) | Pure `#![total]`, zero-`unsafe` SSE streaming parser & formatter |
| [sse/specs/Lib.antt](sse/specs/Lib.antt) | Executable mathematical specification of the parser state machine and formatter in AnTT |
| [sse/proofs/Invariants.antt](sse/proofs/Invariants.antt) | Loop invariants and termination measures for `sse` |
| [sse/proofs/Lib.antt](sse/proofs/Lib.antt) | Proof lemmas, specification theorems (`P2`, `P8`), and kernel-checked non-vacuity witnesses |
| [cli/src/main.rt](cli/src/main.rt) | Runnable demo & streaming CLI harness (`demo`, `parse`, `parse-framed`, `format`) |
| [tests/compare.py](tests/compare.py) | Independent WHATWG SSE reference oracle, 1-byte/random chunking, fuzzing, and round-trip tests |
| [tests/mutate.sh](tests/mutate.sh) | Proof-level mutation testing (verifies deliberate bugs are rejected at build/proof time) |
| [scripts/verify.sh](scripts/verify.sh) | End-to-end strict verification script (hygiene + formal proofs + demo + tests + optional mutation suite) |

---

## API Overview

```rust
use sse::{Event, FormatError, Parser, format_event, new_parser};

// 1. Streaming parser (push arbitrary byte chunks, pull completed events)
let mut parser: Parser = new_parser();
let events: Vec<Event> = parser.feed(b"data: line 1\r\ndata: line 2\n\n");

// Inspect persistent stream state or buffer budgets
let _last_id = parser.last_event_id();
let _last_retry = parser.last_retry();
let _buffered_line = parser.pending_line_len();
let _buffered_data = parser.pending_data_len();

// Clear all internal state back to Parser::new()
parser.reset();

// 2. Misuse-resistant wire formatter (rejects framing-breaking CR/LF/NUL inputs)
let ev = Event {
    data: b"line 1\nline 2".to_vec(),
    event: b"update".to_vec(),
    id: Some(b"42".to_vec()),
    retry: Some(1500),
};
let wire: Result<Vec<u8>, FormatError> = format_event(&ev);
```

---

## Verification Architecture

Correctness is enforced across multiple independent layers rather than relying on any single check:

1. **Formal Specification (`SPEC.md` & `sse/specs/Lib.antt`):**
   Explicitly enumerates all safety/liveness properties (`P1`–`P8`), environmental assumptions (`A1`–`A5`), byte-level state transitions, and dependency boundaries.
2. **Misuse-Resistant API Design:**
   `format_event` returns `Result<Vec<u8>, FormatError>` and rejects empty event types, CR/LF line-injection characters in `event`/`id`, NUL bytes in `id`, and CR bytes in `data` that cannot survive SSE line-ending normalization.
3. **Direct Machine-Checked Proofs (`//sse`):**
   - `#![total]` on the entire `sse` crate (terminates, never panics, no out-of-bounds access, no integer overflow, zero `unsafe`, zero axioms).
   - Every public function refines its mathematical definition in `sse/specs/Lib.antt` (`P1`).
   - Inductive theorem `thm_chunk_independence` proves chunk-splitting confluence (`P2`) for **all** parser states and **all** byte sequences.
   - Buffer-draining theorems (`thm_cr_drains_line`, `thm_lf_drains_line`, `thm_blank_line_drains_event`) prove line and event buffers drain on terminators and blank lines (`P8`).
   - Kernel-checked non-vacuity witnesses (`witness_*`) prove reachable outputs for simple events, BOM stripping, ignored comments, rejected injections, and custom round-trips.
4. **Independent Differential, Property-Based, and Fuzz Testing (`tests/compare.py`):**
   Cross-checks the compiled Rattle binary against an independent Python reference implementation of the WHATWG EventSource spec across fixed edge-case vectors, 100 randomized streams, whole-buffer vs. 1-byte-at-a-time vs. random-framed (including empty) chunks, and randomized format/parse round-trips.
5. **Proof-Level Mutation Testing (`tests/mutate.sh`):**
   Deliberately injects targeted bugs into `sse/src/lib.rt` (BOM handling, CRLF suppression, space stripping, `u64` retry overflow guard, CR data rejection) and asserts that the Rattle prover rejects every mutation.

---

## What Is Proved vs. What Is Not Covered

| Area | Status | Notes |
| :--- | :--- | :--- |
| Memory safety, termination, panic-freedom, overflow-freedom of `//sse` | **Proved** | `#![total]`, zero `unsafe`, zero axioms (`P3`, `P7`) |
| Exact refinement of `//sse` against `sse/specs/Lib.antt` | **Proved** | Checked on every `bazel build //sse` (`P1`, `P4`, `P6`) |
| Chunk-independence across arbitrary byte partitions | **Proved** | `thm_chunk_independence` in `sse/proofs/Lib.antt` (`P2`) |
| Line & event buffer draining on terminators / blank lines | **Proved** | `thm_*_drains_*` in `sse/proofs/Lib.antt` (`P8`) |
| Specification agreement with WHATWG EventSource | **Tested** | Differential oracle + 1-byte/random chunking + fuzzing in `tests/compare.py` |
| General `parse(format(e)) == [e]` round-trip | **Tested + Witnessed** | Kernel-checked witness + randomized property tests in `tests/compare.py` (`P5`) |
| Memory safety of `//cli` executable | **Proved** | Verified as a `rattle_binary`; stdout/stderr formatting is tested, not functionally proved |
| Stack / heap exhaustion (OOM) | **Not covered (A2)** | Rattle permits abort on stack/heap exhaustion; callers should cap chunk/pending lengths using `pending_line_len()` and `pending_data_len()` |
| HTTP / TLS / socket I/O / reconnection | **Out of scope (A3)** | Transport-agnostic by design |
| Rattle / AnTT / Bazel toolchain soundness | **Trusted base (A5)** | Research-preview toolchain; `--define checked=take` additionally trusts pre-recorded stdlib proof artifacts (use `RATTLE_CHECKED=off` to prove stdlib from scratch) |

---

## Quick Start

Requires x86-64 Linux with AVX2, Docker (using `ghcr.io/silent-wolf-labs/swl-rattle:v0.1.2`), and Python 3.

### 1. Prepare pre-recorded Rattle stdlib proof cache (optional, fast builds)

`//sse` and `//cli` are always proved from scratch; pre-recorded results only avoid re-proving Rattle's own standard library on every machine:

```sh
mkdir -p ~/.cache/swl-rattle
curl -fsSL -o ~/.cache/swl-rattle/swl-rattle-proof-results-v0.1.2.tar.gz \
  https://github.com/Silent-Wolf-Labs/swl-rattle/releases/download/v0.1.2/swl-rattle-proof-results-v0.1.2.tar.gz
echo "5e7eba556b6e8ea40790132df99c77328b25a58ea0beb02f2bbf1f9613d0f785  $HOME/.cache/swl-rattle/swl-rattle-proof-results-v0.1.2.tar.gz" | sha256sum --check -
tar -xzf ~/.cache/swl-rattle/swl-rattle-proof-results-v0.1.2.tar.gz -C ~/.cache/swl-rattle
```

(To prove Rattle's standard library cold without pre-recorded results, run commands with `RATTLE_CHECKED=off`.)

### 2. Prove, build, run the demo, and run all tests

```sh
scripts/verify.sh
```

Include proof-level mutation testing:

```sh
scripts/verify.sh --mutate
```

### 3. Run the compiled binary directly

```sh
build/bin/cli/sse_cli demo
printf 'id: 42\nevent: update\ndata: line 1\ndata: line 2\n\n' | build/bin/cli/sse_cli parse 1
```
