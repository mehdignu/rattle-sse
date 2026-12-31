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

> [!WARNING]
> **Experimental / Not for Production Use & Third-Party Toolchain Notice**
> - **[Rattle](https://github.com/anthropics/rattle)** is an **unaudited research preview from Anthropic** that is not recommended for production use; treat `rattle-sse` as a formal-verification showcase and reference implementation rather than a production dependency.
> - **Toolchain provenance:** Anthropic does not publish official prebuilt Rattle binaries or containers. The default Docker image (`ghcr.io/silent-wolf-labs/swl-rattle`) and optional pre-recorded stdlib proof archive (`swl-rattle-proof-results`) used by `scripts/` come from **[Silent Wolf Labs](https://github.com/Silent-Wolf-Labs/swl-rattle)** (an unofficial third-party distribution, not Anthropic). Both are pinned by immutable SHA-256 digests; you can alternatively build `anthropics/rattle` from source or run with `RATTLE_CHECKED=off` to re-prove Rattle's standard library cold.

---

## Project Layout

| Path | Purpose |
| :--- | :--- |
| [assets/banner.png](assets/banner.png) / [banner.svg](assets/banner.svg) | 1280×640 repository hero banner & GitHub social preview graphic |
| [SPEC.md](SPEC.md) | Four-part formal specification (Properties `P1`–`P13`, Assumptions `A1`–`A5`, State Machine, Dependency Semantics) |
| [sse/src/lib.rt](sse/src/lib.rt) | Pure `#![total]`, zero-`unsafe` SSE streaming parser, `Limits`, formatter, and HTTP header validator |
| [sse/specs/Lib.antt](sse/specs/Lib.antt) | Executable mathematical specification of the parser state machine, limits, and formatter in AnTT |
| [sse/proofs/Invariants.antt](sse/proofs/Invariants.antt) | Loop invariants and termination measures for `sse` |
| [sse/proofs/Lib.antt](sse/proofs/Lib.antt) | Proof lemmas, specification & security theorems (`P2`, `P8`–`P13`), and 13 kernel-checked non-vacuity witnesses |
| [cli/src/main.rt](cli/src/main.rt) | Runnable streaming CLI demo & test harness (`demo`, `parse`, `parse-limits`, `parse-framed`, `format`, `header-safe`) |
| [tests/compare.py](tests/compare.py) | Hardcoded WPT / WHATWG §9.2.6 conformance vectors + whole-stream declarative oracle, chunking, security-limit, header-safety, fuzz, and round-trip tests |
| [tests/mutate.sh](tests/mutate.sh) | Proof-level mutation testing (baseline pre-flight + 9 bugs verified rejected specifically by Rattle's prover) |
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
//    (1 MiB + 64 B line, 1 MiB data, 4 KiB event type, 4 KiB ID)
let mut parser: Parser = new_parser();
let out: FeedOutput = parser.feed(b"data: line 1\r\ndata: line 2\n\n");
for ev in &out.events {
    // Process every valid event completed before any error
}
if let Some(err) = out.error {
    // Fail-closed: parser dropped all uncommitted buffers and ignores further input.
    // 1) Save the last *committed* event ID (preserved across poisoning) for reconnection.
    let resume_id = parser.last_event_id();
    // 2) REQUIRED: Close/drop the offending transport connection before resetting!
    //    NEVER call `parser.reset()` and keep feeding bytes from the same stream, or the
    //    tail of an oversized line would be parsed as fresh SSE fields (field smuggling).
    close_connection();
    parser.reset(); // Safe only when starting a brand-new connection
    reconnect_with(resume_id);
}

// Custom resource limits
let mut bounded = new_parser_with_limits(Limits {
    max_line_bytes: 8192,
    max_data_bytes: 65536,
    max_event_type_bytes: 256,
    max_id_bytes: 256,
});

// Safe Last-Event-ID check before forwarding into an HTTP reconnect header
// (WHATWG §9.2.6: skip when None or empty; validate RFC 9110 visible ASCII / HTAB)
if let Some(id) = parser.last_event_id() {
    if !id.is_empty() && is_http_header_safe(id.as_slice()) {
        // Safe to send as HTTP Last-Event-ID header value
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
   Explicitly enumerates properties (`P1`–`P13`), assumptions (`A1`–`A5`), and caller responsibilities.
2. **Defense-in-Depth Parser Hardening:**
   - **Private internal state:** All `Parser` fields are private, preventing callers from breaking internal invariants.
   - **Coherent resource limits by default (`Limits`):** Bounds `line` (`1 MiB + 64 B`, sized so any single-line `data:` event up to `1 MiB` fits cleanly), `data` (`1 MiB`), `event_type` (`4 KiB`), and `id` (`4 KiB`, defeating persistent-ID memory amplification).
   - **WHATWG §9.2.6 reconnect-safe ID staging (`P13`):** `id:` lines write only to an internal `last_event_id_buf`; `last_event_id()` exposes only the committed ID updated on a blank line (dispatch step 1), preventing dropped mid-event connections from advancing the reconnect cursor and skipping events.
   - **Fail-closed poisoning (`ParseError`):** Exceeding any limit immediately drops all uncommitted heap buffers, preserves the already-committed bounded `last_event_id`, returns any already-completed events alongside `error = Some(...)`, and rejects all subsequent input until `reset()` on a new connection—never silently truncating or smuggling fields.
   - **Misuse-resistant formatting (`FormatError`):** Rejects empty `event`, CR/LF in `event` or `id`, NUL in `id`, and CR in `data`.
   - **HTTP header safety helper (`is_http_header_safe`):** Rejects CR, LF, NUL, all other CTLs, and non-ASCII bytes before forwarding `last_event_id` into an HTTP `Last-Event-ID` header.
3. **Direct Machine-Checked Proofs (`//sse`):**
   - `#![total]`, zero `unsafe`, zero `extern`, zero `asm!`, zero axioms (`P3`, `P7`).
   - Exact refinement against `sse/specs/Lib.antt` (`P1`, `P4`, `P6`).
   - `thm_chunk_independence` (`P2`): arbitrary chunk partitions produce identical events and errors.
   - `thm_poisoned_fail_closed` (`P9`): poisoned parsers emit no events and never mutate state.
   - `thm_feed_bytes_preserves_valid` (`P10`): inductive proof across all arbitrary byte streams that every internal buffer respects `Limits`, poisoned states retain zero uncommitted buffers, and every emitted `Event` is free of CR/LF/NUL smuggling.
   - `thm_valid_event_formattable` (`P11`): every parsed `Event` is guaranteed accepted by `format_event`.
   - `thm_http_header_safe_no_crlf_nul` (`P12`): `is_http_header_safe` rules out CR, LF, and NUL.
   - `thm_apply_field_never_commits_id`, `thm_nonblank_line_never_commits_id`, `thm_blank_line_commits_id`, `thm_poison_preserves_committed_id` (`P13`): non-blank lines never advance `last_event_id`, blank lines commit `last_event_id_buf`, and poisoning preserves the committed cursor.
   - 13 kernel-checked non-vacuity and security witnesses (`witness_*`).
4. **Independent Conformance, Differential, Security, and Fuzz Testing ([tests/compare.py](tests/compare.py)):**
   - **Hardcoded WPT & WHATWG §9.2.6 vectors:** 21 vectors with expected outputs hardcoded directly from the WHATWG HTML Living Standard §9.2.6 and official Web Platform Tests (`format-bom`, `format-bom-2`, `format-newlines`, `format-comments`, `format-leading-space`, `format-field-unknown`, `format-field-data`, `format-field-id-3`, `format-field-id-null`, `format-field-retry`, `format-field-retry-empty`, uncommitted-ID reconnect regressions, poison-preserves-committed-ID, and 70 KB / 1 MiB single-line payloads under default limits).
   - **Structurally independent whole-stream oracle:** `whatwg_oracle` uses regex line splitting (`\r\n|\r|\n`) rather than a byte-by-byte state machine, cross-checked across 30 fixed streams, 100 fuzzed streams, and 57 tight-limit & poisoning streams (each tested whole-buffer, 1-byte-at-a-time, and random-framed with empty chunks), plus exhaustive 256-byte `is_http_header_safe` checks and randomized format/parse round-trips.
5. **Proof-Level Mutation Testing ([tests/mutate.sh](tests/mutate.sh)):**
   Runs a mandatory baseline build of unmodified `//sse`, then injects 9 deliberate correctness and security bugs (BOM, CRLF, space stripping, `u64` retry overflow, CR data rejection, `max_line_bytes` bypass, `max_id_bytes` bypass, fail-closed poison bypass, and early-ID-commit regression) and inspects each build log to verify that **Rattle's prover itself** (`RattleContracts` / `RattleProofs` / `RattleTheorem`) rejected the mutation—failing loudly on Docker, network, Bazel, or syntax errors instead of counting them as "caught".
6. **Hardened Build & Verification Tooling:**
   [scripts/rattle-docker.sh](scripts/rattle-docker.sh) pins the toolchain container image by immutable SHA-256 digest, drops all Linux capabilities (`--cap-drop=ALL --security-opt=no-new-privileges`), and supports offline execution (`RATTLE_OFFLINE=1`). [scripts/hygiene.py](scripts/hygiene.py) and [scripts/verify.sh](scripts/verify.sh) enforce static hygiene checks (`unsafe`, `extern`, `asm!`, `#[unconfined]`/`#[partial]` in core, `#![total]`, Bazel proof flags, AnTT holes/axioms, SHA-pinned workflows) before building and testing.

### Caller Security Checklist (External Boundaries)
- **Drop the connection on `ParseError`:** Never call `parser.reset()` and keep feeding bytes from the same stream after a `ParseError` (`A3`).
- **Chunk sizing:** Feed untrusted sockets in bounded chunks (e.g., 4–16 KiB) to bound peak `FeedOutput.events` count per call (`A2`).
- **Reconnect `Last-Event-ID`:** Omit when `None` or empty (`Some(b"")`), and gate non-empty values through `is_http_header_safe` before writing HTTP headers (`A3`).
- **Reconnect `retry`:** Clamp `retry` milliseconds to a safe `[min_ms, max_ms]` interval with jitter to prevent reconnect storms (`retry: 0`) or client stalls (`retry: u64::MAX`) (`A3`).
- **Text / FFI decoding:** Validate UTF-8 on `Event` byte fields before treating them as strings, and never pass raw `Event.data`/`Event.event` to NUL-terminated C string APIs (`A1`).
- **Multi-event serialization:** When serializing consecutive events over one stream, set `id: Some(Vec::new())` (emits `id: \n`) if you need to clear a previously sent ID; `id: None` omits the field and inherits the prior ID on the client (`A3`).

---

## What Is Proved vs. What Is Not Covered

| Area | Status | Notes |
| :--- | :--- | :--- |
| Memory safety, termination, panic-freedom, overflow-freedom of `//sse` | **Proved** | `#![total]`, zero `unsafe`/`extern`/`asm!`, zero axioms (`P3`, `P7`) |
| Exact refinement of `//sse` against `sse/specs/Lib.antt` | **Proved** | Checked on every `bazel build //sse` (`P1`, `P4`, `P6`). Note: `sse/specs/Lib.antt` is a byte-level state machine written alongside `sse/src/lib.rt`, so refinement alone proves code-to-spec equivalence, not WHATWG conformance |
| Chunk-independence across arbitrary byte partitions & errors | **Proved** | `thm_chunk_independence` in `sse/proofs/Lib.antt` (`P2`) |
| Buffer limits, fail-closed poisoning, & zero CRLF/NUL smuggling | **Proved** | `thm_feed_bytes_preserves_valid`, `thm_poisoned_fail_closed`, `thm_valid_event_formattable` (`P9`–`P11`) |
| Uncommitted ID isolation & blank-line commit semantics | **Proved** | `thm_apply_field_never_commits_id`, `thm_nonblank_line_never_commits_id`, `thm_blank_line_commits_id`, `thm_poison_preserves_committed_id` (`P13`) |
| HTTP header safety predicate rules out CR/LF/NUL | **Proved** | `thm_http_header_safe_no_crlf_nul` (`P12`) |
| Conformance with WHATWG EventSource §9.2.6 | **Tested** | Hardcoded WPT (`eventsource/`) & WHATWG §9.2.6 vectors + structurally independent whole-stream regex oracle in `tests/compare.py` |
| General `parse(format(e)) == [e]` round-trip | **Tested + Witnessed** | Kernel-checked witness + randomized property tests in `tests/compare.py` (`P5`) |
| Memory safety of `//cli` executable | **Proved** | Verified as a `rattle_binary`; stdout/stderr formatting is tested, not functionally proved |
| Stack / heap exhaustion (OOM) | **Mitigated + Bounded (A2)** | Internal parser buffers are bounded by `Limits`; callers must still feed bounded chunks |
| HTTP / TLS / socket I/O / reconnection | **Out of scope (A3)** | Transport-agnostic by design |
| Rattle / AnTT / Bazel / third-party container TCB | **Trusted base (A5)** | Unaudited Anthropic research preview; default container & optional stdlib cache (`swl-rattle`) are third-party Silent Wolf Labs builds (use `RATTLE_CHECKED=off` or build `anthropics/rattle` from source) |

---

## Quick Start

Requires x86-64 Linux with AVX2, Docker, and Python 3.

### 1. Prepare pre-recorded Rattle stdlib proof cache (optional, fast builds)

`//sse` and `//cli` are always proved from scratch; pre-recorded results (third-party `swl-rattle` release artifact, verified by SHA-256) only avoid re-proving Rattle's own standard library:

```sh
scripts/fetch-proof-cache.sh
```

(To prove Rattle's standard library cold without pre-recorded results, run commands with `RATTLE_CHECKED=off`. After the initial Bazel fetch, set `RATTLE_OFFLINE=1` to build with `--network=none`.)

### 2. Prove, build, run the demo, and run all tests

```sh
scripts/verify.sh
```

Include proof-level mutation testing (baseline + 9 prover-verified correctness and security mutations):

```sh
scripts/verify.sh --mutate
```

### 3. Run the compiled binary directly

```sh
build/bin/cli/sse_cli demo
printf 'id: 42\nevent: update\ndata: line 1\ndata: line 2\n\n' | build/bin/cli/sse_cli parse 1
```
