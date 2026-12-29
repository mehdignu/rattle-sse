# rattle-sse

A tiny, zero-dependency **Server-Sent Events (SSE)** streaming parser and formatter written purely in Rattle.

It operates strictly on string/byte chunks rather than owning sockets or HTTP/TLS connections, so it can plug into any transport layer (plain TCP, `libcurl` FFI, mock streams, or local dev servers).

---

## Goals

- **Minimal & focused:** Single-module implementation (~80–150 lines).
- **Transport-agnostic:** Push chunks in, get complete events out.
- **Spec-compliant where it matters:** Handles arbitrary chunk boundaries, multi-line `data:`, comments, and standard line endings.
- **Zero security surface:** No TLS or cryptography code.

---

## Non-Goals

- HTTP/1.1 or HTTP/2 client/server implementation
- TLS / HTTPS handling
- Automatic network reconnection (the parser exposes `retry` and `id` so the caller can implement reconnection if desired)

---

## Data Model

An SSE event consists of:

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `data` | `string` | `""` | Event payload (multiple `data:` lines joined with `\n`) |
| `event` | `string` | `"message"` | Optional event type |
| `id` | `string \| null` | `null` | Last event ID (persists across events if omitted) |
| `retry` | `int \| null` | `null` | Reconnection time in milliseconds (digits only) |

---

## Suggested API

### 1. Streaming Parser

```text
parser = sse.new_parser()

# Feed arbitrary chunks as they arrive from a socket or buffer
events = parser.feed(chunk)   # returns a list of completed Event objects

# Optional: reset internal buffers
parser.reset()
```

### 2. Event Formatter

```text
# Serialize an Event back to valid SSE wire format
wire_text = sse.format({
    event: "update",
    id: "42",
    data: "line 1\nline 2"
})
```

Expected output:

```text
id: 42
event: update
data: line 1
data: line 2

```

---

## Parsing Rules & Edge Cases

1. **Chunk boundaries:** Network reads do not align with line breaks. Buffer incomplete lines until a line terminator is seen.
2. **Line endings:** Support `\r\n`, `\n`, and `\r`.
3. **UTF-8 BOM:** Strip a single leading `\uFEFF` if it appears at the very start of the stream.
4. **Comments:** Lines starting with `:` are ignored (often used as keep-alive heartbeats).
5. **Field splitting:** Split on the *first* `:` character. If there is a single leading space after `:`, strip it (`data: hi` -> `"hi"`, `data:  hi` -> `" hi"`).
6. **Lines without a colon:** Treat the whole line as the field name with an empty string value.
7. **Multiple `data:` lines:** Append each value separated by `\n`.
8. **Flushing an event:** Dispatch the event on a blank line (`""`). If no `data:` field was seen before the blank line, do not emit an event.
9. **Unknown fields:** Silently ignore unrecognized field names.
10. **`retry:` validation:** Only update `retry` if the value consists solely of ASCII digits (`0-9`).

---

## Minimal Test Checklist

No sockets or live servers needed—just feed strings into the parser:

- [ ] Single simple event (`data: hello\n\n`)
- [ ] Multi-line `data:` payload
- [ ] Custom `event:`, `id:`, and `retry:` fields
- [ ] Comment/heartbeat lines ignored (`: ping\n\n`)
- [ ] Mixed line endings (`\r\n`, `\n`, `\r`)
- [ ] **1-byte-at-a-time chunking** (feed every character separately and verify identical output)
- [ ] Leading UTF-8 BOM stripped cleanly
- [ ] Invalid `retry:` values (e.g., `retry: abc`) ignored
- [ ] Round-trip test: `parse(format(event)) == event`

---

## Suggested Next Steps

1. Implement the parser and formatter in a single file (`sse.rtl` or Rattle's standard extension).
2. Add the unit tests above.
3. Add one small example showing how to pipe chunks from a local mock server or an existing HTTP/FFI client into `parser.feed()`.