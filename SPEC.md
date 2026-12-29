# `rattle-sse` Formal Specification

This document defines the contract for `rattle-sse`: a zero-dependency, transport-agnostic **Server-Sent Events (SSE)** streaming parser and wire formatter written in Rattle with machine-checked proofs in AnTT.

The specification is structured in four parts: **Properties**, **Assumptions**, **Protocol & State Machine**, and **Dependency Semantics**. Every formal proof in `sse/proofs/` and every automated test in `tests/` traces back to the numbered items below.

---

## 1. Properties

### Safety & Functional Correctness

- **P1 — Exact Reference Refinement:**
  For every public operation in `sse` (`Parser::new`, `Parser::feed`, `Parser::reset`, `Parser::last_event_id`, `Parser::last_retry`, `Parser::pending_line_len`, `Parser::pending_data_len`, `format_event`, `parse_retry`), the implementation produces the exact output and next parser state defined by the formal specification in `sse/specs/Lib.antt`.

- **P2 — Chunk-Independence (Streaming Confluence):**
  For any initial parser state `s` and any two byte chunks `a` and `b`:
  ```text
  let (s1, ev1) = feed_spec(s, a)
  let (s2, ev2) = feed_spec(s1, b)
  feed_spec(s, a ++ b) == (s2, ev1 ++ ev2)
  ```
  By induction, partitioning any byte stream into arbitrary chunks—including empty chunks, 1-byte-at-a-time chunks, split `\r\n` sequences, and a split 3-byte UTF-8 BOM (`0xEF`, `0xBB`, `0xBF`)—yields the exact same event stream and final parser state as feeding the entire input in a single call.

- **P3 — Totality & Memory Safety:**
  Every function in `sse` is `#![total]`: it always terminates, never panics, never reads or writes out of bounds, never overflows integer arithmetic (including arbitrarily long `retry:` digit sequences), and contains zero `unsafe` blocks and zero axioms.

- **P4 — Misuse-Resistant Formatting (No Wire Framing Injection):**
  `format_event(e)` returns `Err(FormatError)` and refuses to serialize any `Event` that would corrupt SSE framing or fail to round-trip:
  - `EmptyEventType` if `e.event` is empty (`[]`).
  - `InvalidEventType` if `e.event` contains CR (`0x0D`) or LF (`0x0A`).
  - `InvalidId` if `e.id` is `Some(id)` and `id` contains CR (`0x0D`), LF (`0x0A`), or NUL (`0x00`).
  - `InvalidData` if `e.data` contains CR (`0x0D`).

- **P5 — Single-Event Round-Trip:**
  For any `Event` `e` accepted by `format_event(e) == Ok(wire)`, feeding `wire` into a fresh `Parser::new()` produces exactly `[e]` with empty pending line and data buffers.

- **P6 — Complete State Reset:**
  For any parser state `s`, calling `s.reset()` produces a state strictly equal to `Parser::new()`—clearing BOM state, pending CR flag, incomplete line buffer, pending `data`, `has_data`, `event_type`, `last_event_id`, `pending_retry`, and `last_retry`.

- **P7 — Decimal Retry Soundness:**
  `parse_retry(bytes)` returns `Some(n)` if and only if `bytes` is non-empty, consists exclusively of ASCII digits `0x30..=0x39`, and represents a base-10 value `n <= u64::MAX`. Non-digit bytes, empty input, negative signs, spaces, and overflowing values return `None` without panicking.

### Liveness & Resource Behavior

- **P8 — Buffer Draining & Progress:**
  - Every line terminator (`\n` when `!saw_cr`, or `\r`) drains `line` to `[]`.
  - Every blank line (`line == []` at a line terminator) drains `data` to `[]`, resets `has_data` to `false`, resets `event_type` to `[]`, and resets `pending_retry` to `None`.
  - Processing a single byte performs bounded work without blocking or I/O.

---

## 2. Assumptions

Every proof and test holds under the following explicit assumptions:

- **A1 — Byte-Stream Framing:**
  Input chunks are arbitrary byte slices `&[u8]`. SSE structural delimiters (`\n`, `\r`, `:`, space, ASCII digits, field names) and the UTF-8 BOM (`0xEF 0xBB 0xBF`) are matched at the byte level. Because ASCII bytes `0x00..=0x7F` never appear inside multi-byte UTF-8 sequences, valid UTF-8 payloads split across arbitrary byte boundaries pass through intact without requiring chunks to align on UTF-8 codepoint boundaries.

- **A2 — Heap & Stack Resource Bounds:**
  Rattle's verification theorem allows a program to abort on stack or heap exhaustion. Untrusted or adversarial peers that stream unbounded bytes without a line terminator or blank line can cause `line` or `data` to grow without bound unless bounded by the caller. Callers reading untrusted network streams are expected to enforce maximum line/event budgets by inspecting `pending_line_len()` and `pending_data_len()` (and capping chunk sizes).

- **A3 — Transport & Reconnection Are External:**
  `sse` performs no socket I/O, HTTP framing, TLS, or automatic reconnection. Callers own transport timeouts, cancellation, and reconnect loops, using `Event.id`, `Parser::last_event_id()`, `Event.retry`, and `Parser::last_retry()` as inputs to their reconnection policy.

- **A4 — Sequential Access:**
  `Parser` is a single-threaded, deterministic state machine requiring `&mut self` for `feed` and `reset`. External synchronization is the caller's responsibility if shared across threads.

- **A5 — Toolchain Trusted Computing Base:**
  Proof verdicts trust the Rattle compiler frontend, AnTT type checker, x86-64/Linux formal model, and Bazel build execution. When built with `--define checked=take`, Rattle's own logic and standard library proofs are taken from pre-checked release artifacts while `sse` and `cli` remain proved from scratch.

---

## 3. Protocol & State Machine

### 3.1 Data Model

| Type / Field | Representation | Default / Initial | Semantics |
| :--- | :--- | :--- | :--- |
| `Event.data` | `Vec<u8>` | `[]` | Event payload; multiple `data:` lines joined with LF (`0x0A`) |
| `Event.event` | `Vec<u8>` | `b"message"` | Event type (defaults to `b"message"` if omitted or empty) |
| `Event.id` | `Option<Vec<u8>>` | `None` | Last event ID snapshot at dispatch (persists across events if omitted) |
| `Event.retry` | `Option<u64>` | `None` | Last valid `retry:` directive within the dispatched event block |
| `BomState` | `Start \| SeenEf \| SeenEfBb \| Done` | `Start` | Tracks a single leading UTF-8 BOM (`0xEF 0xBB 0xBF`) across chunk boundaries |

Additional parser accessors:
- `last_event_id(&self) -> Option<&[u8]>`: current persistent event ID (updated even in data-less blocks).
- `last_retry(&self) -> Option<u64>`: most recent valid reconnection delay seen on the stream (updated even in data-less blocks).
- `pending_line_len(&self) -> usize` and `pending_data_len(&self) -> usize`: current buffered byte counts for caller resource budgeting.

### 3.2 Byte-Step Transition (`step_byte`)

1. **Leading UTF-8 BOM (`0xEF 0xBB 0xBF`):**
   - `Start`: on `0xEF`, transition to `SeenEf` (buffer nothing, emit nothing). Otherwise transition to `Done` and run step 2 on `b`.
   - `SeenEf`: on `0xBB`, transition to `SeenEfBb`. Otherwise transition to `Done`, append `0xEF` to `line`, and run step 2 on `b`.
   - `SeenEfBb`: on `0xBF`, transition to `Done` (BOM stripped, emit nothing). Otherwise transition to `Done`, append `0xEF` and `0xBB` to `line`, and run step 2 on `b`.
   - `Done`: run step 2 directly on `b`.

2. **Line Ending Normalization (`\r\n`, `\n`, `\r`):**
   - On LF (`0x0A`):
     - If `saw_cr == true`: set `saw_cr = false`, emit `None` (consumes the `\n` of `\r\n`).
     - Else: take `line` (leaving `[]`) and run step 3 (`process_line`).
   - On CR (`0x0D`):
     - Set `saw_cr = true`, take `line` (leaving `[]`), and run step 3 (`process_line`).
   - On any other byte `b`:
     - Set `saw_cr = false`, push `b` onto `line`, emit `None`.

3. **Line Processing (`process_line`):**
   - **Blank line (`line == []`):**
     - Always clear `event_type = []` and take `pending_retry` (resetting it to `None`).
     - If `has_data == true`:
       - Take `data` (resetting it to `[]`) and set `has_data = false`.
       - Set `event` to `b"message"` if `event_type` was empty, else `event_type`.
       - Emit `Some(Event { data, event, id: clone(last_event_id), retry })`.
     - Else (`has_data == false`): emit `None`.
   - **Comment line (`line[0] == b':'`):**
     - Ignore and emit `None`.
   - **Field line:**
     - Split on the **first** `:` (`0x3A`):
       - If present at index `k`: `field = line[..k]`, `raw = line[k + 1..]`. If `raw` starts with a single ASCII space (`0x20`), strip that one byte (`val = raw[1..]`); otherwise `val = raw`.
       - If no `:` is present: `field = line`, `val = []`.
     - Dispatch on `field`:
       - `b"data"`: if `has_data`, push `0x0A` (`\n`) to `data`; append `val` to `data`; set `has_data = true`.
       - `b"event"`: replace `event_type` with `val`.
       - `b"id"`: if `val` does **not** contain NUL (`0x00`), set `last_event_id = Some(val)`; otherwise ignore.
       - `b"retry"`: if `parse_retry(val) == Some(ms)`, set both `pending_retry = Some(ms)` and `last_retry = Some(ms)`; otherwise ignore.
       - Any other field name: silently ignore.

4. **EOF Semantics:**
   - An incomplete trailing line or accumulated `data:` lines not terminated by a blank line are **not** dispatched automatically, matching the WHATWG EventSource algorithm.

### 3.3 Wire Formatter (`format_event`)

1. Validate `event` per **P4** (return `Err(FormatError)` on violation).
2. Output buffer `out = []`:
   - If `event.id` is `Some(id)`: append `b"id: "`, `id`, `b"\n"`.
   - If `event.event != b"message"`: append `b"event: "`, `event.event`, `b"\n"`.
   - If `event.retry` is `Some(ms)`: append `b"retry: "`, base-10 ASCII digits of `ms`, `b"\n"`.
   - Append `b"data: "`. For each byte `b` in `event.data`, append `b"\ndata: "` if `b == 0x0A`, else `b`.
   - Append `b"\n\n"`.
3. Return `Ok(out)`.

---

## 4. Dependency Semantics

- **Pure Core (`//sse`):**
  Depends only on Rattle's verified `@rattle//library/std` (`Vec<u8>`, slices, `Option`, `Result`, `core::mem::replace`). Performs no I/O, no system calls, no randomness, no time reads, and no foreign function calls.
- **CLI / Integration Shell (`//cli`):**
  Marked `#[unconfined]` for stdin/stdout/args I/O. Wraps `//sse` to provide a runnable demonstration and an execution harness for differential, chunk-splitting, and round-trip testing. Its proof verdict covers memory safety of the executable, while functional correctness of parsing and formatting resides in `//sse`.
