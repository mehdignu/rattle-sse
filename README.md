<p align="center">
  <img src="assets/banner.png" alt="rattle-sse — Formally Verified Server-Sent Events parser and formatter in Rattle + AnTT" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/mehdignu/rattle-sse/actions/workflows/ci.yml"><img src="https://github.com/mehdignu/rattle-sse/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/anthropics/rattle"><img src="https://img.shields.io/badge/language-Rattle%20%2B%20AnTT-0ea5e9?style=flat-square" alt="Language: Rattle + AnTT" /></a>
  <a href="SPEC.md"><img src="https://img.shields.io/badge/proofs-%23!%5Btotal%5D%20%C2%B7%200%20unsafe-10b981?style=flat-square" alt="Proofs: total, 0 unsafe" /></a>
  <a href="SPEC.md"><img src="https://img.shields.io/badge/security-fail--closed%20limits-f59e0b?style=flat-square" alt="Security: fail-closed limits" /></a>
  <a href="sse/src/lib.rt"><img src="https://img.shields.io/badge/dependencies-zero-6366f1?style=flat-square" alt="Zero Dependencies" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="License: MIT" /></a>
</p>

# rattle-sse

A zero-dependency, transport-agnostic, resource-bounded **Server-Sent Events (SSE)** streaming parser and wire formatter written in [Rattle](https://github.com/anthropics/rattle) with machine-checked proofs in AnTT.

It operates strictly on byte chunks (`&[u8]`) rather than owning sockets, HTTP, or TLS, so it can plug into any transport layer (plain TCP, HTTP clients, FFI streams, mock servers, or local dev servers).

---

## Project Layout

| Path | Purpose |
| :--- | :--- |
| [assets/banner.png](assets/banner.png) / [banner.svg](assets/banner.svg) | 1280×640 repository hero banner & GitHub social preview graphic |
| [SPEC.md](SPEC.md) | Four-part formal specification (Properties `P1`–`P12`, Assumptions `A1`–`A5`, State Machine, Dependency Semantics) |
| [sse/src/lib.rt](sse/src/lib.rt) | Pure `#![total]`, zero-`unsafe` SSE streaming parser, `Limits`, formatter, and HTTP header validator |
| [sse/specs/Lib.antt](sse/specs/Lib.antt) | Executable mathematical specification of the parser state machine, limits, and formatter in AnTT |
| [sse/proofs/Invariants.antt](sse/proofs/Invariants.antt) | Loop invariants and termination measures for `sse` |
| [sse/proofs/Lib.antt](sse/proofs/Lib.antt) | Proof lemmas, specification & security theorems (`P2`, `P8`–`P12`), and kernel-checked non-vacuity witnesses |
| [cli/src/main.rt](cli/src/main.rt) | Runnable streaming CLI demo & test harness (`demo`, `parse`, `parse-limits`, `parse-framed`, `format`, `header-safe`) |
| [tests/compare.py](tests/compare.py) | Independent WHATWG SSE reference oracle, 1-byte/random chunking, security-limit, header-safety, fuzz, and round-trip tests |
| [tests/mutate.sh](tests/mutate.sh) | Proof-level mutation testing (8 correctness & security bugs verified rejected at proof time) |
| [scripts/hygiene.py](scripts/hygiene.py) | Static security, proof-integrity, workflow-pinning, container-hardening, and secret hygiene checks |
| [scripts/verify.sh](scripts/verify.sh) | Strict end-to-end verification pipeline (hygiene + formal proofs + demo + tests + optional mutations) |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | Hardened GitHub Actions CI pipeline (static hygiene, ShellCheck, proofs, tests, and air-gapped mutations) |

---

## API Overview

```rust
use sse::{
    Event, FeedOutput, FormatError, Limits, ParseError, Parser,
    format_event, is_http_header_safe, new_parser, new_parser_with_limits,
};

// 1. Streaming parser with safe default resource limits
//    (64 KiB line, 1 MiB data, 4 KiB event type, 4 KiB ID)
let mut parser: Parser = new_parser();
let out: FeedOutput = parser.feed(b"data: line 1\r\ndata: line 2\n\n");
if let Some(err) = out.error {
    // Fail-closed: parser drained all buffers and ignores further input until reset()
    parser.reset();
}

// Custom resource limits
let mut bounded = new_parser_with_limits(Limits {
    max_line_bytes: 8192,
    max_data_bytes: 65536,
    max_event_type_bytes: 256,
    max_id_bytes: 256,
});

// Safe Last-Event-ID check before forwarding into an HTTP reconnect header
if let Some(id) = parser.last_event_id() {
    if is_http_header_safe(id.as_slice()) {
        // Safe to send as HTTP Last-Event-ID header value (RFC 9110 visible ASCII / HTAB)
    }
}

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

## Security & Verification Architecture

Security and correctness are enforced across multiple independent layers:

1. **Formal Specification ([SPEC.md](SPEC.md) & [sse/specs/Lib.antt](sse/specs/Lib.antt)):**
   Explicitly enumerates properties (`P1`–`P12`), assumptions (`A1`–`A5`), and caller responsibilities.
2. **Defense-in-Depth Parser Hardening:**
   - **Private internal state:** All `Parser` fields are private, preventing callers from breaking internal invariants.
   - **Resource limits by default (`Limits`):** Bounds `line`, `data`, `event_type`, and persistent `last_event_id` (defeating unbounded-buffer DoS and persistent-ID memory-amplification attacks).
   - **Fail-closed poisoning (`ParseError`):** Exceeding any limit immediately drops all heap buffers, returns any already-completed events alongside `error = Some(...)`, and rejects all subsequent input until `reset()`—never silently truncating or smuggling fields.
   - **Misuse-resistant formatting (`FormatError`):** Rejects empty `event`, CR/LF in `event` or `id`, NUL in `id`, and CR in `data`.
   - **HTTP header safety helper (`is_http_header_safe`):** Rejects CR, LF, NUL, all other CTLs, and non-ASCII bytes before forwarding `last_event_id` into an HTTP `Last-Event-ID` header.
3. **Direct Machine-Checked Proofs (`//sse`):**
   - `#![total]`, zero `unsafe`, zero `extern`, zero `asm!`, zero axioms (`P3`, `P7`).
   - Exact refinement against `sse/specs/Lib.antt` (`P1`, `P4`, `P6`).
   - `thm_chunk_independence` (`P2`): arbitrary chunk partitions produce identical events and errors.
   - `thm_poisoned_fail_closed` (`P9`): poisoned parsers emit no events and never mutate state.
   - `thm_feed_bytes_preserves_valid` (`P10`): inductive proof across all arbitrary byte streams that every internal buffer respects `Limits`, poisoned states retain zero buffered data, and every emitted `Event` is free of CR/LF/NUL smuggling.
   - `thm_valid_event_formattable` (`P11`): every parsed `Event` is guaranteed accepted by `format_event`.
   - `thm_http_header_safe_no_crlf_nul` (`P12`): `is_http_header_safe` rules out CR, LF, and NUL.
   - 10 kernel-checked non-vacuity and security witnesses (`witness_*`).
4. **Independent Differential, Security, and Fuzz Testing ([tests/compare.py](tests/compare.py)):**
   Cross-checks the compiled binary against an independent Python reference implementation across fixed edge-case vectors, 100 fuzzed streams, 54 tight-limit & fail-closed poisoning streams (each tested whole-buffer, 1-byte-at-a-time, and random-framed with empty chunks), exhaustive 256-byte `is_http_header_safe` checks, and randomized format/parse round-trips.
5. **Proof-Level Mutation Testing ([tests/mutate.sh](tests/mutate.sh)):**
   Injects 8 deliberate correctness and security bugs (BOM, CRLF, space stripping, `u64` retry overflow, CR data rejection, `max_line_bytes` bypass, `max_id_bytes` bypass, fail-closed poison bypass) and verifies that Rattle's prover rejects every one.
6. **Hardened Build & Verification Tooling:**
   [scripts/rattle-docker.sh](scripts/rattle-docker.sh) pins the toolchain container image by immutable SHA-256 digest, drops all Linux capabilities (`--cap-drop=ALL --security-opt=no-new-privileges`), and supports offline execution (`RATTLE_OFFLINE=1`). [scripts/verify.sh](scripts/verify.sh) enforces static hygiene checks (`unsafe`, `extern`, `asm!`, `#[unconfined]`/`#[partial]` in core, `#![total]`, Bazel proof flags, AnTT holes/axioms) before building and testing.

### Caller Security Checklist (External Boundaries)
- **Chunk sizing:** Feed untrusted sockets in bounded chunks (e.g., 4–16 KiB) to bound peak `FeedOutput.events` count per call (`A2`).
- **Reconnect `Last-Event-ID`:** Gate `parser.last_event_id()` through `is_http_header_safe` before writing HTTP headers (`A3`).
- **Reconnect `retry`:** Clamp `retry` milliseconds to a safe `[min_ms, max_ms]` interval with jitter to prevent reconnect storms (`retry: 0`) or client stalls (`retry: u64::MAX`) (`A3`).
- **Text / FFI decoding:** Validate UTF-8 on `Event` byte fields before treating them as strings, and never pass raw `Event.data`/`Event.event` to NUL-terminated C string APIs (`A1`).
- **Multi-event serialization:** When serializing consecutive events over one stream, set `id: Some(Vec::new())` (emits `id: \n`) if you need to clear a previously sent ID; `id: None` omits the field and inherits the prior ID on the client (`A3`).

---

## What Is Proved vs. What Is Not Covered

| Area | Status | Notes |
| :--- | :--- | :--- |
| Memory safety, termination, panic-freedom, overflow-freedom of `//sse` | **Proved** | `#![total]`, zero `unsafe`/`extern`/`asm!`, zero axioms (`P3`, `P7`) |
| Exact refinement of `//sse` against `sse/specs/Lib.antt` | **Proved** | Checked on every `bazel build //sse` (`P1`, `P4`, `P6`) |
| Chunk-independence across arbitrary byte partitions & errors | **Proved** | `thm_chunk_independence` in `sse/proofs/Lib.antt` (`P2`) |
| Buffer limits, fail-closed poisoning, & zero CRLF/NUL smuggling | **Proved** | `thm_feed_bytes_preserves_valid`, `thm_poisoned_fail_closed`, `thm_valid_event_formattable` (`P9`–`P11`) |
| HTTP header safety predicate rules out CR/LF/NUL | **Proved** | `thm_http_header_safe_no_crlf_nul` (`P12`) |
| Specification agreement with WHATWG EventSource | **Tested** | Differential oracle + 1-byte/random chunking + security-limit fuzzing in `tests/compare.py` |
| General `parse(format(e)) == [e]` round-trip | **Tested + Witnessed** | Kernel-checked witness + randomized property tests in `tests/compare.py` (`P5`) |
| Memory safety of `//cli` executable | **Proved** | Verified as a `rattle_binary`; stdout/stderr formatting is tested, not functionally proved |
| Stack / heap exhaustion (OOM) | **Mitigated + Bounded (A2)** | Internal parser buffers are bounded by `Limits`; callers must still feed bounded chunks |
| HTTP / TLS / socket I/O / reconnection | **Out of scope (A3)** | Transport-agnostic by design |
| Rattle / AnTT / Bazel toolchain soundness | **Trusted base (A5)** | Research-preview toolchain; `--define checked=take` trusts SHA-256-verified stdlib proof artifacts (use `RATTLE_CHECKED=off` to prove stdlib from scratch) |

---

## Quick Start

Requires x86-64 Linux with AVX2, Docker, and Python 3.

### 1. Prepare pre-recorded Rattle stdlib proof cache (optional, fast builds)

`//sse` and `//cli` are always proved from scratch; pre-recorded results only avoid re-proving Rattle's own standard library:

```sh
scripts/fetch-proof-cache.sh
```

(To prove Rattle's standard library cold without pre-recorded results, run commands with `RATTLE_CHECKED=off`. After the initial Bazel fetch, set `RATTLE_OFFLINE=1` to build with `--network=none`.)

### 2. Prove, build, run the demo, and run all tests

```sh
scripts/verify.sh
```

Include proof-level mutation testing (8 correctness and security mutations):

```sh
scripts/verify.sh --mutate
```

### 3. Run the compiled binary directly

```sh
build/bin/cli/sse_cli demo
printf 'id: 42\nevent: update\ndata: line 1\ndata: line 2\n\n' | build/bin/cli/sse_cli parse 1
```
