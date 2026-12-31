# `rattle-sse` Formal Specification

This document defines the contract for `rattle-sse`: a zero-dependency, transport-agnostic, resource-bounded **Server-Sent Events (SSE)** streaming parser and wire formatter written in Rattle with machine-checked proofs in AnTT.

The specification is structured in four parts: **Properties**, **Assumptions**, **Protocol & State Machine**, and **Dependency Semantics**. Every formal proof in `sse/proofs/` and every automated test in `tests/` traces back to the numbered items below.

---

## 1. Properties

### Safety & Functional Correctness

- **P1 — Exact Reference Refinement:**
  For every public operation in `sse` (`Limits::default_limits`, `Parser::new`, `Parser::with_limits`, `Parser::feed`, `Parser::step_byte`, `Parser::reset`, `Parser::limits`, `Parser::error`, `Parser::is_poisoned`, `Parser::last_event_id`, `Parser::last_retry`, `Parser::pending_line_len`, `Parser::pending_data_len`, `format_event`, `parse_retry`, `is_http_header_safe`, `bytes_eq`), the implementation produces the exact output and next parser state defined by `sse/specs/Lib.antt`.

- **P2 — Chunk-Independence (Streaming Confluence):**
  For any initial parser state `s` (including arbitrary `Limits` and error states) and any two byte chunks `a` and `b`:
  ```text
  let (s1, ev1) = feed_bytes(s, a)
  let (s2, ev2) = feed_bytes(s1, b)
  feed_bytes(s, a ++ b) == (s2, ev1 ++ ev2)
  ```
  Partitioning any byte stream into arbitrary chunks—including empty chunks, 1-byte-at-a-time chunks, split `\r\n` sequences, a split 3-byte UTF-8 BOM (`0xEF`, `0xBB`, `0xBF`), and streams that exceed a limit mid-chunk—yields the exact same delivered events, error status, and final parser state as feeding the entire input in one call.

- **P3 — Totality, Encapsulation, & Memory Safety:**
  Every function in `sse` is `#![total]`: it terminates, never panics, never reads or writes out of bounds, never overflows integer arithmetic, and contains zero `unsafe`, `extern`, `asm!`, `#[unconfined]`, `#[partial]`, or axioms. All fields of `Parser` are private so external callers cannot violate internal state invariants.

- **P4 — Misuse-Resistant Formatting (No Wire Framing Injection):**
  `format_event(e)` returns `Err(FormatError)` and refuses to serialize any `Event` that would corrupt SSE framing or fail to round-trip:
  - `EmptyEventType` if `e.event` is empty (`[]`).
  - `InvalidEventType` if `e.event` contains CR (`0x0D`) or LF (`0x0A`).
  - `InvalidId` if `e.id` is `Some(id)` and `id` contains CR (`0x0D`), LF (`0x0A`), or NUL (`0x00`).
  - `InvalidData` if `e.data` contains CR (`0x0D`).

- **P5 — Single-Event Round-Trip:**
  For any `Event` `e` accepted by `format_event(e) == Ok(wire)` within configured `Limits`, feeding `wire` into a fresh `Parser` produces `events == [e]`, `error == None`, and empty pending line and data buffers.

- **P6 — Complete State Reset:**
  For any parser state `s` (normal or poisoned), `s.reset()` produces a state strictly equal to `Parser::with_limits(s.limits())`—clearing the error status, BOM state, pending CR flag, incomplete line buffer, pending `data`, `has_data`, `event_type`, `last_event_id_buf`, `last_event_id`, `pending_retry`, and `last_retry`. After a `ParseError`, callers MUST close/abandon the offending byte stream before reusing a reset parser on a new connection (see **A3**).

- **P7 — Decimal Retry Soundness:**
  `parse_retry(bytes)` returns `Some(n)` if and only if `bytes` is non-empty, consists exclusively of ASCII digits `0x30..=0x39`, and represents a base-10 value `n <= u64::MAX`. Non-digit bytes, empty input, signs, whitespace, and overflowing values return `None` without panicking.

### Liveness, Resource Bounds, & Security

- **P8 — Buffer Draining & Progress:**
  - Every line terminator (`\n` when `!saw_cr`, or `\r`) drains `line` to `[]`.
  - Every blank line (`line == []` at a line terminator) drains `data` to `[]`, resets `has_data` to `false`, resets `event_type` to `[]`, and resets `pending_retry` to `None`.
  - Processing a single byte performs bounded work without blocking or I/O.

- **P9 — Fail-Closed Poisoning:**
  When any resource limit in `Limits` is exceeded (`LineTooLong`, `DataTooLong`, `EventTypeTooLong`, `IdTooLong`), the parser transitions immediately to `error = Some(err)`, drops all uncommitted heap buffers (`line`, `data`, `event_type`, `last_event_id_buf`, `pending_retry`), preserves the already-committed bounded `last_event_id` for caller reconnection diagnostics, and halts processing. All subsequent bytes fed to a poisoned parser are ignored (returning `events = []`, `error = Some(err)`) without mutating state until `reset()` is explicitly called on a **new** connection. Silent truncation is never performed, preventing framing/field smuggling.

- **P10 — Hard Memory Bounds & Sanitization Invariant (`ValidParser` / `ValidEvent`):**
  Starting from `Parser::new()` or `Parser::with_limits(lim)` and feeding any arbitrary byte sequence:
  - `length(line) <= lim.max_line_bytes`
  - `length(data) <= lim.max_data_bytes`
  - `length(event_type) <= lim.max_event_type_bytes`
  - Both `last_event_id_buf` and `last_event_id` satisfy `ValidId`: whenever `Some(id)`, `length(id) <= lim.max_id_bytes` (bounding per-event ID cloning amplification) and `id` contains no CR, LF, or NUL.
  - No buffered `line` or `event_type` contains CR or LF; no buffered `data` contains CR.
  - Every emitted `Event` satisfies `ValidEvent`: non-empty `event` without CR/LF, `data` bounded by `max_data_bytes` without CR, and `id` (if `Some`) satisfying `ValidId`.

- **P11 — Parsed Events Are Always Safely Formattable:**
  Every `Event` satisfying `ValidEvent` (and therefore every `Event` emitted by `Parser`) is guaranteed accepted by `format_event` without error.

- **P12 — HTTP Header Value Safety Predicate:**
  `is_http_header_safe(bytes)` returns `true` iff every byte is HTAB (`0x09`) or visible ASCII / space (`0x20..=0x7E`), which provably guarantees absence of CR, LF, NUL, other control characters, and non-ASCII bytes before forwarding an event ID into an HTTP `Last-Event-ID` header.

- **P13 — Uncommitted ID Isolation & Reconnect Safety (WHATWG §9.2.6):**
  - Processing any non-blank line (including `id:` lines) never mutates the committed `last_event_id` exposed by `Parser::last_event_id()` (`thm_apply_field_never_commits_id`, `thm_nonblank_line_never_commits_id`); `id:` writes only to the private `last_event_id_buf`.
  - A blank line commits `last_event_id = last_event_id_buf` (`thm_blank_line_commits_id`), matching WHATWG HTML §9.2.6 dispatch step 1 (even if the block has no `data:` lines). If a stream drops mid-event after `id: 2` before its terminating blank line, `last_event_id()` still reports the previously committed ID so reconnecting clients do not skip event 2.
  - Fail-closed poisoning preserves the already-committed `last_event_id` while discarding any uncommitted `last_event_id_buf` (`thm_poison_preserves_committed_id`).

---

## 2. Assumptions & Caller Security Responsibilities

Every proof and test holds under the following explicit assumptions:

- **A1 — Byte-Stream Framing & UTF-8 / NUL Handling:**
  Input chunks are arbitrary byte slices `&[u8]`. SSE structural delimiters (`\n`, `\r`, `:`, space, ASCII digits, field names) and the UTF-8 BOM (`0xEF 0xBB 0xBF`) are matched at the byte level, so valid UTF-8 characters split across arbitrary chunk boundaries pass through intact. Callers interpreting `Event.data`, `Event.event`, or `Event.id` as text must validate UTF-8 before use and must never pass raw `Event.data` or `Event.event` bytes to NUL-terminated C string APIs (both may legally contain `0x00`).

- **A2 — Bounded Chunk Sizes & Allocator Limits:**
  While `Limits` strictly bounds all internal parser buffers (`line`, `data`, `event_type`, `last_event_id_buf`, `last_event_id`), a single gigantic input chunk filled with tiny `data:\n\n` events can still produce up to `chunk.len() / 6` `Event` objects in `FeedOutput.events`, and Rattle's verification theorem permits abort on stack/heap exhaustion. Callers reading untrusted sockets must read in bounded chunks (e.g., 4–16 KiB per `feed()` call) and configure `Limits` appropriate to their memory budget.

- **A3 — External Transport, Error Recovery, Reconnection, & Header/Retry Policies:**
  `sse` performs no socket I/O, HTTP framing, TLS, or automatic reconnection. Callers implementing transport and reconnect loops MUST:
  - **Close/abandon the connection on `ParseError`:** Never call `parser.reset()` and continue feeding bytes from the same byte stream after `FeedOutput.error == Some(_)`. Doing so would parse the remainder of an oversized line or aborted block as fresh SSE fields (framing/field smuggling). Instead, read `parser.last_event_id()` if needed, close the connection, and only call `parser.reset()` (or create a fresh `Parser`) for a brand-new connection.
  - **Validate and filter `Last-Event-ID`:** Omit the HTTP `Last-Event-ID` header when `last_event_id()` is `None` or `Some(b"")` (per WHATWG EventSource reconnect rules), and validate non-empty IDs with `is_http_header_safe` before writing the HTTP header (preventing CTL/header injection).
  - **Clamp `retry` values:** Clamp `retry` milliseconds to a safe `[min_ms, max_ms]` range with jitter before scheduling timers (`retry: 0` could otherwise trigger tight reconnect storms; `retry: u64::MAX` could wedge a client indefinitely).
  - **Multi-event wire serialization:** SSE `id:` is sticky on the wire. Re-serializing `e1(id = Some("x"))` followed by `e2(id = None)` causes downstream parsers to inherit `"x"` for `e2` unless the sender explicitly clears the ID with `id = Some(b"")`.

- **A4 — Sequential Access:**
  `Parser` is a single-threaded, deterministic state machine requiring `&mut self` for `feed`, `step_byte`, and `reset`. External synchronization is the caller's responsibility if shared across threads.

- **A5 — Toolchain Trusted Computing Base & Experimental Status:**
  [Rattle](https://github.com/anthropics/rattle) is an **unaudited experimental research preview from Anthropic** that is not recommended for production use. Proof verdicts trust the Rattle compiler frontend, AnTT type checker, x86-64/Linux formal model, and Bazel build execution. Furthermore, the default prebuilt Docker image and optional pre-recorded stdlib proof archive (`swl-rattle`) come from **Silent Wolf Labs** (an unofficial third-party distribution, not Anthropic). Both are pinned by immutable SHA-256 digests and run rootless with `--cap-drop=ALL --security-opt=no-new-privileges`. When built with `--define checked=take`, Rattle's own logic and standard library proofs are taken from that SHA-256-verified archive while `sse` and `cli` remain proved from scratch; set `RATTLE_CHECKED=off` to re-prove Rattle's stdlib from scratch or build `anthropics/rattle` directly from source.

---

## 3. Protocol & State Machine

### 3.1 Data Model & Default Limits

| Type / Field | Representation | Default / Initial | Semantics |
| :--- | :--- | :--- | :--- |
| `Limits.max_line_bytes` | `usize` | `1_048_640` (1 MiB + 64 B) | Max incomplete line bytes before `LineTooLong` (fits any 1 MiB single-line `data:` event) |
| `Limits.max_data_bytes` | `usize` | `1_048_576` (1 MiB) | Max accumulated `data:` bytes per event before `DataTooLong` |
| `Limits.max_event_type_bytes` | `usize` | `4_096` (4 KiB) | Max `event:` field bytes before `EventTypeTooLong` |
| `Limits.max_id_bytes` | `usize` | `4_096` (4 KiB) | Max `id:` field bytes before `IdTooLong` |
| `Event.data` | `Vec<u8>` | `[]` | Event payload (multiple `data:` lines joined with LF `0x0A`) |
| `Event.event` | `Vec<u8>` | `b"message"` | Event type (defaults to `b"message"` if omitted or empty) |
| `Event.id` | `Option<Vec<u8>>` | `None` | Committed last event ID snapshot at dispatch (persists across events if omitted) |
| `Event.retry` | `Option<u64>` | `None` | Last valid `retry:` directive within the dispatched event block |
| `FeedOutput` | `{ events, error }` | — | Completed events in wire order plus `Option<ParseError>` |
| `ParseError` | enum | — | `LineTooLong \| DataTooLong \| EventTypeTooLong \| IdTooLong` |
| `BomState` | enum | `Start` | `Start \| SeenEf \| SeenEfBb \| Done` |

### 3.2 Byte-Step Transition (`step_byte`)

0. **Fail-Closed Check:**
   - If `error == Some(_)`, do nothing and return `None`.

1. **Leading UTF-8 BOM (`0xEF 0xBB 0xBF`):**
   - `Start`: on `0xEF`, transition to `SeenEf`. Otherwise transition to `Done` and run step 2 on `b`.
   - `SeenEf`: on `0xBB`, transition to `SeenEfBb`. Otherwise transition to `Done`, run bounded `push_line_byte(0xEF)` (aborting immediately if poisoned), and run step 2 on `b`.
   - `SeenEfBb`: on `0xBF`, transition to `Done` (BOM stripped). Otherwise transition to `Done`, run bounded `push_line_byte(0xEF)` then `push_line_byte(0xBB)` (aborting if either poisons), and run step 2 on `b`.
   - `Done`: run step 2 directly on `b`.

2. **Line Ending Normalization (`\r\n`, `\n`, `\r`):**
   - On LF (`0x0A`):
     - If `saw_cr == true`: set `saw_cr = false`, emit `None` (consumes the `\n` of `\r\n`).
     - Else: take `line` (leaving `[]`) and run step 3 (`process_line`).
   - On CR (`0x0D`):
     - Set `saw_cr = true`, take `line` (leaving `[]`), and run step 3 (`process_line`).
   - On any other byte `b`:
     - Set `saw_cr = false`, run bounded `push_line_byte(b)` (poisons with `LineTooLong` if `line.len() >= limits.max_line_bytes`), emit `None`.

3. **Line Processing (`process_line`):**
   - **Blank line (`line == []`):**
     - Commit `last_event_id = clone(last_event_id_buf)` (WHATWG §9.2.6 dispatch step 1; `last_event_id_buf` is not cleared so the ID persists across events).
     - Unconditionally clear `data = []`, `event_type = []`, and `pending_retry = None`.
     - If `has_data == true`: set `has_data = false`, default empty `event_type` to `b"message"`, and emit `Some(Event { data, event, id: clone(last_event_id), retry })`.
     - Else: emit `None`.
   - **Comment line (`line[0] == b':'`):**
     - Ignore and emit `None`.
   - **Field line:**
     - Split on the **first** `:` (`0x3A`); if found, strip at most one leading ASCII space (`0x20`) from the value; if absent, `field = line` and `val = []`.
     - Dispatch on `field`:
       - `b"data"`: check overflow-free `data.len() + extra + val.len() <= max_data_bytes`; poison with `DataTooLong` if exceeded, else append `\n` (when `has_data`) + `val` and set `has_data = true`.
       - `b"event"`: poison with `EventTypeTooLong` if `val.len() > max_event_type_bytes`, else replace `event_type` with `val`.
       - `b"id"`: poison with `IdTooLong` if `val.len() > max_id_bytes`; else if `val` does not contain NUL (`0x00`), set `last_event_id_buf = Some(val)` (does **not** commit `last_event_id` until a blank line); otherwise ignore.
       - `b"retry"`: if `parse_retry(val) == Some(ms)`, set both `pending_retry = Some(ms)` and `last_retry = Some(ms)`; otherwise ignore.
       - Any other field name: silently ignore.

4. **EOF Semantics:**
   - An incomplete trailing line, uncommitted `last_event_id_buf`, or accumulated `data:` lines not terminated by a blank line are not dispatched or committed automatically.

### 3.3 Wire Formatter (`format_event`)

1. Validate `event` per **P4** (return `Err(FormatError)` on violation).
2. Serialize `id:` (if `Some`), `event:` (if not `b"message"`), `retry:` (if `Some`), one `data: ` line per `\n`-separated segment of `data`, and a trailing blank line (`\n\n`).

---

## 4. Dependency Semantics

- **Pure Core (`//sse`):**
  Depends only on Rattle's verified `@rattle//library/std` (`Vec<u8>`, slices, `Option`, `Result`, `std::mem::replace`). Performs no I/O, no system calls, no randomness, no time reads, and no foreign function calls.
- **CLI / Integration Shell (`//cli`):**
  Marked `#[unconfined]` for stdin/stdout/args I/O. Streams stdin incrementally in fixed 4 KiB buffers (`parse` / `parse-limits`), caps frame sizes (`parse-framed`), and bounds metadata reads (`format` / `header-safe`). Its proof verdict covers memory safety of the executable, while functional and security properties of parsing/formatting reside in `//sse`.
