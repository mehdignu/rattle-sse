#!/usr/bin/env python3
"""Differential, property-based, chunk-splitting, round-trip, and fuzz test suite for `rattle-sse`.

Runs the compiled Rattle binary (`sse_cli`) against an independent reference implementation
of the WHATWG EventSource algorithm and SPEC.md. Formal proofs verify that the Rattle code
matches `sse/specs/Lib.antt`; this suite independently validates both the specification and
the compiled executable across edge cases, arbitrary chunk boundaries, and random inputs.
"""

import random
import struct
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

U64_MAX = (1 << 64) - 1


@dataclass(eq=True)
class Event:
    data: bytes
    event: bytes
    id: Optional[bytes]
    retry: Optional[int]


@dataclass(eq=True)
class ParserSummary:
    last_id: Optional[bytes]
    last_retry: Optional[int]
    pending_line: int
    pending_data: int


class ReferenceSSEParser:
    """Independent reference implementation of SPEC.md / WHATWG EventSource parsing."""

    def __init__(self) -> None:
        self.bom_buf = bytearray()
        self.bom_done = False
        self.saw_cr = False
        self.line = bytearray()
        self.data = bytearray()
        self.has_data = False
        self.event_type = bytearray()
        self.last_id: Optional[bytes] = None
        self.pending_retry: Optional[int] = None
        self.last_retry: Optional[int] = None

    def feed(self, chunk: bytes) -> List[Event]:
        events: List[Event] = []
        for b in chunk:
            if not self.bom_done:
                self.bom_buf.append(b)
                if self.bom_buf == b"\xef":
                    continue
                if self.bom_buf == b"\xef\xbb":
                    continue
                self.bom_done = True
                if self.bom_buf == b"\xef\xbb\xbf":
                    self.bom_buf.clear()
                    continue
                pending = bytes(self.bom_buf)
                self.bom_buf.clear()
                for pb in pending:
                    ev = self._step_byte(pb)
                    if ev is not None:
                        events.append(ev)
                continue
            ev = self._step_byte(b)
            if ev is not None:
                events.append(ev)
        return events

    def _step_byte(self, b: int) -> Optional[Event]:
        if b == 0x0A:
            if self.saw_cr:
                self.saw_cr = False
                return None
            line = bytes(self.line)
            self.line.clear()
            return self._process_line(line)
        if b == 0x0D:
            self.saw_cr = True
            line = bytes(self.line)
            self.line.clear()
            return self._process_line(line)
        self.saw_cr = False
        self.line.append(b)
        return None

    def _process_line(self, line: bytes) -> Optional[Event]:
        if not line:
            ev_type = bytes(self.event_type)
            self.event_type.clear()
            retry = self.pending_retry
            self.pending_retry = None
            if not self.has_data:
                return None
            payload = bytes(self.data)
            self.data.clear()
            self.has_data = False
            return Event(
                data=payload,
                event=ev_type if ev_type else b"message",
                id=self.last_id,
                retry=retry,
            )
        if line[0] == ord(":"):
            return None
        colon = line.find(b":")
        if colon != -1:
            field = line[:colon]
            val = line[colon + 1 :]
            if val.startswith(b" "):
                val = val[1:]
        else:
            field = line
            val = b""

        if field == b"data":
            if self.has_data:
                self.data.append(0x0A)
            self.data.extend(val)
            self.has_data = True
        elif field == b"event":
            self.event_type = bytearray(val)
        elif field == b"id":
            if b"\x00" not in val:
                self.last_id = val
        elif field == b"retry":
            if val and all(0x30 <= c <= 0x39 for c in val):
                ms = int(val.decode("ascii"))
                if ms <= U64_MAX:
                    self.pending_retry = ms
                    self.last_retry = ms
        return None

    def summary(self) -> ParserSummary:
        return ParserSummary(
            last_id=self.last_id,
            last_retry=self.last_retry,
            pending_line=len(self.line),
            pending_data=len(self.data),
        )


def reference_format(ev: Event) -> Tuple[Optional[bytes], Optional[str]]:
    if not ev.event:
        return None, "empty_event_type"
    if b"\r" in ev.event or b"\n" in ev.event:
        return None, "invalid_event_type"
    if ev.id is not None and (b"\r" in ev.id or b"\n" in ev.id or b"\x00" in ev.id):
        return None, "invalid_id"
    if b"\r" in ev.data:
        return None, "invalid_data"

    out = bytearray()
    if ev.id is not None:
        out.extend(b"id: " + ev.id + b"\n")
    if ev.event != b"message":
        out.extend(b"event: " + ev.event + b"\n")
    if ev.retry is not None:
        out.extend(f"retry: {ev.retry}\n".encode("ascii"))
    out.extend(b"data: ")
    out.extend(ev.data.replace(b"\n", b"\ndata: "))
    out.extend(b"\n\n")
    return bytes(out), None


def parse_cli_output(stdout: bytes) -> Tuple[List[Event], ParserSummary]:
    lines = stdout.decode("ascii").splitlines()
    if not lines or not lines[-1].startswith("STATE "):
        raise AssertionError(f"missing STATE summary line in output: {stdout!r}")
    events: List[Event] = []
    for line in lines[:-1]:
        if not line.startswith("EVENT "):
            raise AssertionError(f"unexpected output line: {line!r}")
        parts = dict(tok.split("=", 1) for tok in line.split()[1:])
        ev_bytes = bytes.fromhex(parts["event"])
        id_raw = parts["id"]
        id_bytes = None if id_raw == "none" else bytes.fromhex(id_raw.removeprefix("some:"))
        retry_raw = parts["retry"]
        retry_val = None if retry_raw == "none" else int(retry_raw.removeprefix("some:"))
        data_bytes = bytes.fromhex(parts["data"])
        events.append(Event(data=data_bytes, event=ev_bytes, id=id_bytes, retry=retry_val))

    st = dict(tok.split("=", 1) for tok in lines[-1].split()[1:])
    last_id = None if st["last_id"] == "none" else bytes.fromhex(st["last_id"].removeprefix("some:"))
    last_retry = None if st["last_retry"] == "none" else int(st["last_retry"].removeprefix("some:"))
    summary = ParserSummary(
        last_id=last_id,
        last_retry=last_retry,
        pending_line=int(st["pending_line"]),
        pending_data=int(st["pending_data"]),
    )
    return events, summary


def run_cli_parse(binary: str, data: bytes, chunk_size: Optional[int] = None) -> Tuple[List[Event], ParserSummary]:
    cmd = [binary, "parse"] + ([] if chunk_size is None else [str(chunk_size)])
    proc = subprocess.run(cmd, input=data, capture_output=True, timeout=15)
    if proc.returncode != 0:
        raise AssertionError(f"{cmd} exited {proc.returncode}: stderr={proc.stderr!r}")
    return parse_cli_output(proc.stdout)


def run_cli_parse_framed(binary: str, chunks: List[bytes]) -> Tuple[List[Event], ParserSummary]:
    framed = b"".join(struct.pack(">I", len(c)) + c for c in chunks)
    proc = subprocess.run([binary, "parse-framed"], input=framed, capture_output=True, timeout=15)
    if proc.returncode != 0:
        raise AssertionError(f"parse-framed exited {proc.returncode}: stderr={proc.stderr!r}")
    return parse_cli_output(proc.stdout)


def run_cli_format(binary: str, ev: Event) -> Tuple[int, bytes, str]:
    id_line = "none" if ev.id is None else f"some:{ev.id.hex()}"
    retry_line = "none" if ev.retry is None else f"some:{ev.retry}"
    stdin_text = f"{ev.event.hex()}\n{id_line}\n{retry_line}\n{ev.data.hex()}\n".encode("ascii")
    proc = subprocess.run([binary, "format"], input=stdin_text, capture_output=True, timeout=15)
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace").strip()


def fixed_stream_vectors() -> List[Tuple[str, bytes]]:
    return [
        ("empty", b""),
        ("simple_event", b"data: hello\n\n"),
        ("multiline_data", b"data: line 1\ndata: line 2\ndata: line 3\n\n"),
        ("empty_data_field", b"data:\n\n"),
        ("two_empty_data_fields", b"data:\ndata:\n\n"),
        ("colonless_data", b"data\n\n"),
        ("blank_lines_no_data", b"\n\n\r\n\r\r"),
        ("custom_event_id_retry", b"id: 42\nevent: update\nretry: 1500\ndata: payload\n\n"),
        ("id_persistence_and_clear", b"id: 1\ndata: a\n\ndata: b\n\nid:\ndata: c\n\nid\ndata: d\n\n"),
        ("id_with_nul_ignored", b"id: keep\ndata: a\n\nid: bad\x00id\ndata: b\n\n"),
        ("event_resets_after_blank_even_without_data", b"event: custom\n\ndata: plain\n\n"),
        ("event_empty_defaults_to_message", b"event:\ndata: hi\n\n"),
        ("comments_and_heartbeats", b": ping\n\n:keepalive\ndata: hi\n: mid\ndata: there\n\n"),
        ("mixed_line_endings", b"data: crlf\r\n\r\ndata: lf\n\ndata: cr\r\rdata: mix\r\ndata: two\r\n\r"),
        ("cr_lf_not_double_counted", b"data: a\r\ndata: b\r\n\r\n"),
        ("lf_cr_is_blank_line", b"data: a\n\rdata: b\n\n"),
        ("leading_bom_stripped", b"\xef\xbb\xbfdata: after-bom\n\n"),
        ("double_bom_strips_only_one", b"\xef\xbb\xbf\xef\xbb\xbfdata: nope\n\ndata: yes\n\n"),
        ("partial_bom_ef_only", b"\xefdata: nope\n\ndata: ok\n\n"),
        ("partial_bom_ef_bb_only", b"\xef\xbbdata: nope\n\ndata: ok\n\n"),
        ("partial_bom_ef_cr_lf", b"\xef\r\ndata: ok\r\n\r\n"),
        ("first_colon_and_single_space", b"data: a:b:c\ndata:  two spaces\ndata:\ttab\n\n"),
        ("unknown_fields_ignored", b"foo: bar\nbaz\ndata: ok\nunknown: 123\n\n"),
        (
            "retry_validation_and_overflow",
            (
                b"retry: abc\nretry: -5\nretry: +5\nretry: 12 3\nretry:\n"
                b"retry: 18446744073709551616\nretry: 99999999999999999999999999\n"
                b"data: none\n\n"
                b"retry: 0\ndata: zero\n\n"
                b"retry: 007\ndata: seven\n\n"
                b"retry: 18446744073709551615\ndata: max\n\n"
                b"retry: 3000\nretry: bad\ndata: kept\n\n"
                b"data: next\n\n"
            ),
        ),
        ("dataless_id_and_retry_persist_in_state", b"id: 99\nretry: 2500\n\n"),
        ("unterminated_trailing_data", b"data: complete\n\ndata: incomplete\n"),
        ("utf8_multibyte_payload", "event: café\nid: π-1\ndata: héllo 🌍 日本語\n\n".encode("utf-8")),
    ]


def random_chunks(rng: random.Random, data: bytes) -> List[bytes]:
    chunks: List[bytes] = []
    pos = 0
    while pos < len(data):
        if rng.random() < 0.2:
            chunks.append(b"")  # empty chunk stress test
        step = rng.choice([1, 1, 2, 3, 5, rng.randint(1, max(1, len(data) - pos))])
        chunks.append(data[pos : pos + step])
        pos += step
    if rng.random() < 0.3:
        chunks.append(b"")
    return chunks


def generate_random_stream(rng: random.Random) -> bytes:
    parts: List[bytes] = []
    if rng.random() < 0.35:
        parts.append(b"\xef\xbb\xbf")
    elif rng.random() < 0.15:
        parts.append(rng.choice([b"\xef", b"\xef\xbb"]))

    alphabet = [
        b"data: hello",
        b"data:  leading",
        b"data:",
        b"data",
        b"data: a:b:c",
        b"event: update",
        b"event: ",
        b"event:",
        b"id: 42",
        b"id: ",
        b"id: bad\x00nul",
        b"retry: 0",
        b"retry: 1234",
        b"retry: 18446744073709551615",
        b"retry: 18446744073709551616",
        b"retry: abc",
        b": heartbeat",
        b":",
        b"unknown: value",
        b"colonless",
        b"",
    ]
    eols = [b"\n", b"\r\n", b"\r"]
    for _ in range(rng.randint(0, 30)):
        if rng.random() < 0.15:
            parts.append(bytes(rng.randrange(0, 256) for _ in range(rng.randint(0, 12))))
        else:
            parts.append(rng.choice(alphabet))
        if rng.random() < 0.9:
            parts.append(rng.choice(eols))
    return b"".join(parts)


def check_stream(binary: str, label: str, data: bytes, rng: random.Random) -> None:
    ref = ReferenceSSEParser()
    expected_events = ref.feed(data)
    expected_summary = ref.summary()

    # 1. Whole-buffer feed
    got_events, got_summary = run_cli_parse(binary, data)
    if (got_events, got_summary) != (expected_events, expected_summary):
        raise AssertionError(
            f"[{label}] whole-buffer mismatch:\n"
            f"  got:      {(got_events, got_summary)}\n"
            f"  expected: {(expected_events, expected_summary)}"
        )

    # 2. 1-byte-at-a-time chunking
    got_1b_events, got_1b_summary = run_cli_parse(binary, data, chunk_size=1)
    if (got_1b_events, got_1b_summary) != (expected_events, expected_summary):
        raise AssertionError(
            f"[{label}] 1-byte chunk mismatch:\n"
            f"  got:      {(got_1b_events, got_1b_summary)}\n"
            f"  expected: {(expected_events, expected_summary)}"
        )

    # 3. Random framed chunks (including empty chunks)
    chunks = random_chunks(rng, data)
    got_r_events, got_r_summary = run_cli_parse_framed(binary, chunks)
    if (got_r_events, got_r_summary) != (expected_events, expected_summary):
        raise AssertionError(
            f"[{label}] random-framed chunk mismatch:\n"
            f"  chunks:   {chunks!r}\n"
            f"  got:      {(got_r_events, got_r_summary)}\n"
            f"  expected: {(expected_events, expected_summary)}"
        )


def test_formatting_and_roundtrips(binary: str, rng: random.Random) -> int:
    # Reject invalid events (P4)
    invalid_cases = [
        (Event(data=b"hi", event=b"", id=None, retry=None), "empty_event_type"),
        (Event(data=b"hi", event=b"a\nb", id=None, retry=None), "invalid_event_type"),
        (Event(data=b"hi", event=b"a\rb", id=None, retry=None), "invalid_event_type"),
        (Event(data=b"hi", event=b"message", id=b"1\n2", retry=None), "invalid_id"),
        (Event(data=b"hi", event=b"message", id=b"1\r2", retry=None), "invalid_id"),
        (Event(data=b"hi", event=b"message", id=b"1\x002", retry=None), "invalid_id"),
        (Event(data=b"a\rb", event=b"message", id=None, retry=None), "invalid_data"),
    ]
    for ev, expected_err in invalid_cases:
        rc, stdout, stderr = run_cli_format(binary, ev)
        if rc != 1 or f"error: {expected_err}" not in stderr or stdout:
            raise AssertionError(
                f"expected format error {expected_err!r} for {ev!r}, got rc={rc} stdout={stdout!r} stderr={stderr!r}"
            )

    # Exact wire-format check matching rattle_sse_project_spec.md
    spec_ev = Event(data=b"line 1\nline 2", event=b"update", id=b"42", retry=None)
    rc, wire, stderr = run_cli_format(binary, spec_ev)
    expected_wire = b"id: 42\nevent: update\ndata: line 1\ndata: line 2\n\n"
    if rc != 0 or wire != expected_wire:
        raise AssertionError(f"spec wire format mismatch: got {wire!r}, expected {expected_wire!r}, stderr={stderr!r}")

    # Valid round-trip cases (fixed + randomized)
    valid_events = [
        spec_ev,
        Event(data=b"", event=b"message", id=None, retry=None),
        Event(data=b" leading space", event=b"message", id=b" id-space", retry=0),
        Event(data=b"\n", event=b"message", id=b"", retry=U64_MAX),
        Event(data=b"trailing\n", event=b"tick", id=b"99", retry=250),
        Event(data=b"a:b:c\n:not-a-comment\n", event=b"custom:type", id=b"id:1", retry=10),
        Event(data="héllo 🌍\nline 2".encode("utf-8"), event="év".encode("utf-8"), id="π".encode("utf-8"), retry=42),
    ]

    safe_bytes_no_crlf_nul = [b for b in range(1, 256) if b not in (10, 13)]
    safe_data_bytes = [b for b in range(0, 256) if b != 13]
    for _ in range(80):
        ev_type = (
            b"message"
            if rng.random() < 0.3
            else bytes(rng.choice(safe_bytes_no_crlf_nul) for _ in range(rng.randint(1, 16)))
        )
        ev_id = (
            None
            if rng.random() < 0.3
            else bytes(rng.choice(safe_bytes_no_crlf_nul) for _ in range(rng.randint(0, 16)))
        )
        ev_retry = None if rng.random() < 0.4 else rng.choice([0, 1, 9, 10, 99, 1500, U64_MAX - 1, U64_MAX, rng.randrange(0, 10**12)])
        ev_data = bytes(rng.choice(safe_data_bytes) for _ in range(rng.randint(0, 40)))
        valid_events.append(Event(data=ev_data, event=ev_type, id=ev_id, retry=ev_retry))

    for idx, ev in enumerate(valid_events):
        rc, wire, stderr = run_cli_format(binary, ev)
        ref_wire, ref_err = reference_format(ev)
        if rc != 0 or ref_err is not None or wire != ref_wire:
            raise AssertionError(
                f"format mismatch on case {idx} ({ev!r}): rc={rc} got={wire!r} ref={ref_wire!r} stderr={stderr!r}"
            )
        # Round-trip whole buffer and 1-byte-at-a-time
        for chunk_sz in (None, 1):
            parsed, summary = run_cli_parse(binary, wire, chunk_size=chunk_sz)
            if parsed != [ev]:
                raise AssertionError(
                    f"round-trip failed (chunk_size={chunk_sz}) for {ev!r}: wire={wire!r} parsed={parsed!r}"
                )
            if summary.pending_line != 0 or summary.pending_data != 0:
                raise AssertionError(f"buffers not drained after round-trip: {summary!r}")

    return len(invalid_cases) + len(valid_events)


def test_demo_runs(binary: str) -> None:
    proc = subprocess.run([binary, "demo"], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise AssertionError(f"demo exited {proc.returncode}: {proc.stderr}")
    if "round-trip events parsed: 1" not in proc.stdout:
        raise AssertionError(f"unexpected demo output:\n{proc.stdout}")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} PATH_TO_SSE_CLI", file=sys.stderr)
        return 2
    binary = sys.argv[1]
    rng = random.Random(20261229)

    test_demo_runs(binary)

    vectors = fixed_stream_vectors()
    for label, data in vectors:
        check_stream(binary, label, data, rng)

    fuzz_count = 100
    for i in range(fuzz_count):
        data = generate_random_stream(rng)
        check_stream(binary, f"fuzz_{i}", data, rng)

    fmt_count = test_formatting_and_roundtrips(binary, rng)
    print(
        f"PASS: demo + {len(vectors)} fixed streams + {fuzz_count} fuzzed streams "
        f"(each checked whole, 1-byte, and random-framed) + {fmt_count} format/round-trip cases"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
