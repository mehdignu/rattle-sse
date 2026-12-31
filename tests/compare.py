#!/usr/bin/env python3
"""Differential, conformance, chunk-splitting, security-limit, round-trip, and fuzz tests.

Validates the compiled Rattle binary (`sse_cli`) across two independent layers:
  1. Hardcoded official WPT (`web-platform-tests/wpt/eventsource`) and WHATWG HTML §9.2.6
     conformance & regression vectors (expected outputs are written directly from the
     standard, never derived from a Python parser).
  2. A whole-stream declarative WHATWG §9.2.6 oracle (`whatwg_oracle`) using regex line
     splitting (structurally independent from the byte-by-byte Rattle state machine),
     cross-checked across fixed vectors, randomized fuzz streams, tight resource limits,
     fail-closed poisoning, arbitrary chunk splits, HTTP header safety, and round-trips.
"""

import random
import re
import struct
import subprocess
import sys
from dataclasses import dataclass
from typing import List, Optional, Tuple

U64_MAX = (1 << 64) - 1
DEFAULT_LIMITS = (1_048_640, 1_048_576, 4_096, 4_096)
EOL_RE = re.compile(rb"\r\n|\r|\n")


@dataclass(eq=True)
class Event:
    data: bytes
    event: bytes
    id: Optional[bytes]
    retry: Optional[int]


@dataclass(eq=True)
class ParserSummary:
    error: Optional[str]
    last_id: Optional[bytes]
    last_retry: Optional[int]
    pending_line: int
    pending_data: int


def whatwg_oracle(
    stream: bytes,
    limits: Tuple[int, int, int, int] = DEFAULT_LIMITS,
) -> Tuple[List[Event], ParserSummary]:
    """Whole-stream declarative oracle derived directly from WHATWG HTML §9.2.6.

    Intentionally avoids any byte-by-byte state machine mirroring `sse/src/lib.rt`:
    strips at most one leading UTF-8 BOM, splits lines via the §9.2.6 end-of-line
    grammar (`CRLF | CR | LF`), enforces `Limits` with fail-closed poisoning, and
    commits `last_event_id_buf` to `last_event_id` strictly on blank lines (step 1).
    """
    max_line, max_data, max_event_type, max_id = limits

    # Strip a single leading UTF-8 BOM (EF BB BF). An incomplete 1- or 2-byte prefix
    # at EOF has not yet resolved into line content.
    if stream.startswith(b"\xef\xbb\xbf"):
        body = stream[3:]
    elif stream in (b"\xef", b"\xef\xbb"):
        return [], ParserSummary(None, None, None, 0, 0)
    else:
        body = stream

    events: List[Event] = []
    data_lines: List[bytes] = []
    event_type: bytes = b""
    last_event_id_buf: Optional[bytes] = None
    last_event_id: Optional[bytes] = None
    pending_retry: Optional[int] = None
    last_retry: Optional[int] = None

    def poisoned(err: str) -> Tuple[List[Event], ParserSummary]:
        # Fail-closed: drop all uncommitted buffers; preserve committed last_event_id & last_retry.
        return events, ParserSummary(
            error=err,
            last_id=last_event_id,
            last_retry=last_retry,
            pending_line=0,
            pending_data=0,
        )

    pos = 0
    for match in EOL_RE.finditer(body):
        line = body[pos : match.start()]
        pos = match.end()

        if len(line) > max_line:
            return poisoned("line_too_long")

        # Blank line: WHATWG §9.2.6 "dispatch the event"
        if line == b"":
            # Step 1: Commit last event ID buffer to EventSource's last event ID string.
            last_event_id = last_event_id_buf
            # Step 2: If data buffer is empty, clear data & event type buffers and return.
            if not data_lines:
                event_type = b""
                pending_retry = None
                continue
            # Steps 3-7: Join data lines with LF, default empty event type to "message", emit & reset.
            events.append(
                Event(
                    data=b"\n".join(data_lines),
                    event=event_type if event_type else b"message",
                    id=last_event_id,
                    retry=pending_retry,
                )
            )
            data_lines = []
            event_type = b""
            pending_retry = None
            continue

        # Comment line (starts with ':')
        if line[0] == 0x3A:
            continue

        # Field line: split on first ':', strip at most one leading U+0020 space from value.
        if b":" in line:
            field, val = line.split(b":", 1)
            if val.startswith(b" "):
                val = val[1:]
        else:
            field, val = line, b""

        if field == b"data":
            cur_len = sum(len(part) for part in data_lines) + (len(data_lines) - 1 if data_lines else 0)
            extra = 1 if data_lines else 0
            if cur_len + extra + len(val) > max_data:
                return poisoned("data_too_long")
            data_lines.append(val)
        elif field == b"event":
            if len(val) > max_event_type:
                return poisoned("event_type_too_long")
            event_type = val
        elif field == b"id":
            if len(val) > max_id:
                return poisoned("id_too_long")
            if b"\x00" not in val:
                last_event_id_buf = val
        elif field == b"retry":
            if val and all(0x30 <= c <= 0x39 for c in val):
                ms = int(val.decode("ascii"))
                if ms <= U64_MAX:
                    pending_retry = ms
                    last_retry = ms

    trailing = body[pos:]
    if len(trailing) > max_line:
        return poisoned("line_too_long")

    pending_data = sum(len(part) for part in data_lines) + (len(data_lines) - 1 if data_lines else 0)
    return events, ParserSummary(
        error=None,
        last_id=last_event_id,
        last_retry=last_retry,
        pending_line=len(trailing),
        pending_data=pending_data,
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
    err_val = None if st["error"] == "none" else st["error"]
    last_id = None if st["last_id"] == "none" else bytes.fromhex(st["last_id"].removeprefix("some:"))
    last_retry = None if st["last_retry"] == "none" else int(st["last_retry"].removeprefix("some:"))
    summary = ParserSummary(
        error=err_val,
        last_id=last_id,
        last_retry=last_retry,
        pending_line=int(st["pending_line"]),
        pending_data=int(st["pending_data"]),
    )
    return events, summary


def run_cli_parse(
    binary: str,
    data: bytes,
    chunk_size: Optional[int] = None,
    limits: Optional[Tuple[int, int, int, int]] = None,
) -> Tuple[List[Event], ParserSummary]:
    if limits is None:
        cmd = [binary, "parse"] + ([] if chunk_size is None else [str(chunk_size)])
    else:
        cs = 4096 if chunk_size is None else chunk_size
        cmd = [binary, "parse-limits", *(str(x) for x in limits), str(cs)]
    proc = subprocess.run(cmd, input=data, capture_output=True, timeout=30)
    if proc.returncode != 0:
        raise AssertionError(f"{cmd} exited {proc.returncode}: stderr={proc.stderr!r}")
    return parse_cli_output(proc.stdout)


def run_cli_parse_framed(
    binary: str,
    chunks: List[bytes],
    limits: Optional[Tuple[int, int, int, int]] = None,
) -> Tuple[List[Event], ParserSummary]:
    framed = b"".join(struct.pack(">I", len(c)) + c for c in chunks)
    cmd = [binary, "parse-framed"] + ([] if limits is None else [str(x) for x in limits])
    proc = subprocess.run(cmd, input=framed, capture_output=True, timeout=30)
    if proc.returncode != 0:
        raise AssertionError(f"{cmd} exited {proc.returncode}: stderr={proc.stderr!r}")
    return parse_cli_output(proc.stdout)


def run_cli_format(binary: str, ev: Event) -> Tuple[int, bytes, str]:
    id_line = "none" if ev.id is None else f"some:{ev.id.hex()}"
    retry_line = "none" if ev.retry is None else f"some:{ev.retry}"
    stdin_text = f"{ev.event.hex()}\n{id_line}\n{retry_line}\n{ev.data.hex()}\n".encode("ascii")
    proc = subprocess.run([binary, "format"], input=stdin_text, capture_output=True, timeout=15)
    return proc.returncode, proc.stdout, proc.stderr.decode("utf-8", errors="replace").strip()


def random_chunks(rng: random.Random, data: bytes, min_step: int = 1) -> List[bytes]:
    chunks: List[bytes] = []
    pos = 0
    while pos < len(data):
        if rng.random() < 0.2:
            chunks.append(b"")
        rem = len(data) - pos
        if min_step > 1:
            step = rng.randint(min(min_step, rem), min(min_step * 8, rem))
        else:
            step = rng.choice([1, 1, 2, 3, 5, rng.randint(1, max(1, rem))])
        chunks.append(data[pos : pos + step])
        pos += step
    if rng.random() < 0.3:
        chunks.append(b"")
    return chunks


def test_wpt_and_whatwg_vectors(binary: str, rng: random.Random) -> int:
    """Hardcoded WPT (`eventsource/`) and WHATWG HTML §9.2.6 conformance vectors.

    Expected events and parser summaries are hardcoded directly from the WHATWG HTML
    Living Standard §9.2.6 and official Web Platform Tests, independent of `whatwg_oracle`.
    """
    # Tuple: (label, stream, limits, expected_events, expected_last_id, expected_last_retry, expected_error, test_1byte)
    vectors: List[
        Tuple[
            str,
            bytes,
            Optional[Tuple[int, int, int, int]],
            List[Event],
            Optional[bytes],
            Optional[int],
            Optional[str],
            bool,
        ]
    ] = [
        # WHATWG §9.2.6 Example 1 (stock ticker)
        (
            "whatwg_ex1_yhoo",
            b"data: YHOO\ndata: +2\ndata: 10\n\n",
            None,
            [Event(b"YHOO\n+2\n10", b"message", None, None)],
            None,
            None,
            None,
            True,
        ),
        # WHATWG §9.2.6 Example 2 (4 blocks: comment, id: 1, id clear, double space)
        (
            "whatwg_ex2_four_blocks",
            b": test stream\n\ndata: first event\nid: 1\n\ndata:second event\nid\n\ndata:  third event\n\n",
            None,
            [
                Event(b"first event", b"message", b"1", None),
                Event(b"second event", b"message", b"", None),
                Event(b" third event", b"message", b"", None),
            ],
            b"",
            None,
            None,
            True,
        ),
        # WHATWG §9.2.6 Example 3 (empty data blocks + unterminated trailing data)
        (
            "whatwg_ex3_empty_and_trailing",
            b"data\n\ndata\ndata\n\ndata:",
            None,
            [
                Event(b"", b"message", None, None),
                Event(b"\n", b"message", None, None),
            ],
            None,
            None,
            None,
            True,
        ),
        # WHATWG §9.2.6 Example 4 (single leading space optional and identical)
        (
            "whatwg_ex4_leading_space_equiv",
            b"data:test\n\ndata: test\n\n",
            None,
            [
                Event(b"test", b"message", None, None),
                Event(b"test", b"message", None, None),
            ],
            None,
            None,
            None,
            True,
        ),
        # WPT format-bom.any.js: only leading BOM stripped; mid-stream BOM breaks field name
        (
            "wpt_format_bom",
            b"\xef\xbb\xbfdata:1\n\n\xef\xbb\xbfdata:2\n\ndata:3\n\n",
            None,
            [
                Event(b"1", b"message", None, None),
                Event(b"3", b"message", None, None),
            ],
            None,
            None,
            None,
            True,
        ),
        # WPT format-bom-2.any.js: double leading BOM strips only the first
        (
            "wpt_format_bom_2",
            b"\xef\xbb\xbf\xef\xbb\xbfdata:1\n\ndata:2\n\ndata:3\n\n",
            None,
            [
                Event(b"2", b"message", None, None),
                Event(b"3", b"message", None, None),
            ],
            None,
            None,
            None,
            True,
        ),
        # WPT format-newlines.any.js
        (
            "wpt_format_newlines",
            b"data:test\r\ndata\ndata:test\r\n\r",
            None,
            [Event(b"test\n\ntest", b"message", None, None)],
            None,
            None,
            None,
            True,
        ),
        # WPT format-comments.any.js (including NUL in comment and >2 KiB comments)
        (
            "wpt_format_comments",
            b"data:1\r:\x00\n:\r\ndata:2\n:" + (b"x" * 2049) + b"\rdata:3\n:data:fail\r:" + (b"x" * 2049) + b"\ndata:4\n\n",
            None,
            [Event(b"1\n2\n3\n4", b"message", None, None)],
            None,
            None,
            None,
            False,
        ),
        # WPT format-leading-space.any.js
        (
            "wpt_format_leading_space",
            b"data:\ttest\rdata: \ndata:test\n\n",
            None,
            [Event(b"\ttest\n\ntest", b"message", None, None)],
            None,
            None,
            None,
            True,
        ),
        # WPT format-field-unknown.any.js
        (
            "wpt_format_field_unknown",
            b"data:test\n data\ndata\nfoobar:xxx\njustsometext\n:thisisacommentyay\ndata:test\n\n",
            None,
            [Event(b"test\n\ntest", b"message", None, None)],
            None,
            None,
            None,
            True,
        ),
        # WPT format-field-data.any.js
        (
            "wpt_format_field_data",
            b"data:\n\ndata\ndata\n\ndata:test\n\n",
            None,
            [
                Event(b"", b"message", None, None),
                Event(b"\n", b"message", None, None),
                Event(b"test", b"message", None, None),
            ],
            None,
            None,
            None,
            True,
        ),
        # WPT format-field-id-3.window.js: ID persists across events and resets via `id:` or `id`
        (
            "wpt_format_field_id_3",
            b"id: 1\ndata: a\n\ndata: b\n\nid:\ndata: c\n\nid: 2\ndata: d\n\nid\ndata: e\n\n",
            None,
            [
                Event(b"a", b"message", b"1", None),
                Event(b"b", b"message", b"1", None),
                Event(b"c", b"message", b"", None),
                Event(b"d", b"message", b"2", None),
                Event(b"e", b"message", b"", None),
            ],
            b"",
            None,
            None,
            True,
        ),
        # WPT format-field-id-null.window.js: any U+0000 in id value causes field to be ignored
        (
            "wpt_format_field_id_null",
            (
                b"id: ok\ndata: 1\n\n"
                b"id: \x00\x00\ndata: 2\n\n"
                b"id: x\x00\ndata: 3\n\n"
                b"id: \x00x\ndata: 4\n\n"
                b"id: x\x00x\ndata: 5\n\n"
                b"id:  \x00\ndata: 6\n\n"
            ),
            None,
            [Event(str(i).encode("ascii"), b"message", b"ok", None) for i in range(1, 7)],
            b"ok",
            None,
            None,
            True,
        ),
        # WPT format-field-retry.any.js: decimal (not octal) and applies immediately before blank line
        (
            "wpt_format_field_retry_leading_zero",
            b"retry:03000\ndata:x\n",
            None,
            [],
            None,
            3000,
            None,
            True,
        ),
        # WPT format-field-retry-empty.any.js
        (
            "wpt_format_field_retry_empty",
            b"retry\ndata:test\n\n",
            None,
            [Event(b"test", b"message", None, None)],
            None,
            None,
            None,
            True,
        ),
        # WHATWG §9.2.6 Reconnect Regression #1: uncommitted `id: 2` before drop MUST NOT advance last_id
        (
            "whatwg_reconnect_uncommitted_id_not_exposed",
            b"id: 1\ndata: first\n\nid: 2\ndata: second\n",
            None,
            [Event(b"first", b"message", b"1", None)],
            b"1",
            None,
            None,
            True,
        ),
        # WHATWG §9.2.6 Reconnect Regression #2: initial uncommitted `id: 1` keeps last_id == None
        (
            "whatwg_reconnect_initial_uncommitted_id_none",
            b"id: 1\ndata: partial\n",
            None,
            [],
            None,
            None,
            None,
            True,
        ),
        # WHATWG §9.2.6 Dispatch Step 1: blank line with no data DOES commit last_id
        (
            "whatwg_blank_line_commits_dataless_id",
            b"id: 1\ndata: first\n\nid: 2\n\n",
            None,
            [Event(b"first", b"message", b"1", None)],
            b"2",
            None,
            None,
            True,
        ),
        # Reconnect Regression #3: poison preserves committed last_id and drops uncommitted id_buf
        (
            "poison_preserves_committed_id_drops_uncommitted",
            b"id: 1\ndata: ok\n\nid: 2\ndata: toolong\n\ndata: forged\n\n",
            (64, 4, 16, 16),
            [Event(b"ok", b"message", b"1", None)],
            b"1",
            None,
            "data_too_long",
            True,
        ),
        # Default-limits regression: 70 KB single-line JSON must succeed under Limits::default_limits()
        (
            "default_limits_70kb_single_line_json",
            b'data: {"blob":"' + (b"x" * 70_000) + b'"}\n\n',
            None,
            [Event(b'{"blob":"' + (b"x" * 70_000) + b'"}', b"message", None, None)],
            None,
            None,
            None,
            False,
        ),
        # Default-limits boundary: full 1 MiB single-line `data:` payload fits within 1 MiB + 64 B line limit
        (
            "default_limits_1mib_single_line_data",
            b"data: " + (b"a" * 1_048_576) + b"\n\n",
            None,
            [Event(b"a" * 1_048_576, b"message", None, None)],
            None,
            None,
            None,
            False,
        ),
    ]

    for label, stream, limits, exp_events, exp_last_id, exp_last_retry, exp_err, do_1b in vectors:
        # Cross-check the declarative oracle agrees with the hardcoded standard expectation
        ora_events, ora_summary = whatwg_oracle(stream, DEFAULT_LIMITS if limits is None else limits)
        if (
            ora_events != exp_events
            or ora_summary.last_id != exp_last_id
            or ora_summary.last_retry != exp_last_retry
            or ora_summary.error != exp_err
        ):
            raise AssertionError(
                f"[oracle/{label}] oracle diverged from hardcoded WHATWG/WPT expectation:\n"
                f"  oracle:   {(ora_events, ora_summary)}\n"
                f"  expected: events={exp_events!r} last_id={exp_last_id!r} last_retry={exp_last_retry!r} err={exp_err!r}"
            )

        modes: List[Tuple[str, Tuple[List[Event], ParserSummary]]] = [
            ("whole", run_cli_parse(binary, stream, limits=limits)),
        ]
        if do_1b:
            modes.append(("1-byte", run_cli_parse(binary, stream, chunk_size=1, limits=limits)))
            modes.append(("framed", run_cli_parse_framed(binary, random_chunks(rng, stream), limits=limits)))
        else:
            modes.append(("1024-byte", run_cli_parse(binary, stream, chunk_size=1024, limits=limits)))
            modes.append(
                ("framed", run_cli_parse_framed(binary, random_chunks(rng, stream, min_step=512), limits=limits))
            )

        for mode_name, (got_events, got_summary) in modes:
            if (
                got_events != exp_events
                or got_summary.last_id != exp_last_id
                or got_summary.last_retry != exp_last_retry
                or got_summary.error != exp_err
            ):
                raise AssertionError(
                    f"[wpt/{label}/{mode_name}] mismatch against hardcoded WHATWG/WPT vector:\n"
                    f"  got:      events={got_events!r} summary={got_summary!r}\n"
                    f"  expected: events={exp_events!r} last_id={exp_last_id!r} last_retry={exp_last_retry!r} err={exp_err!r}"
                )
            if exp_err is not None and (got_summary.pending_line != 0 or got_summary.pending_data != 0):
                raise AssertionError(f"[wpt/{label}/{mode_name}] poisoned parser retained pending buffers: {got_summary!r}")

    return len(vectors)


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
        ("uncommitted_id_before_eof", b"id: 1\ndata: a\n\nid: 2\ndata: partial\n"),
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
        ("eof_after_ef", b"\xef"),
        ("eof_after_ef_bb", b"\xef\xbb"),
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


def check_stream(
    binary: str,
    label: str,
    data: bytes,
    rng: random.Random,
    limits: Optional[Tuple[int, int, int, int]] = None,
) -> None:
    expected_events, expected_summary = whatwg_oracle(data, DEFAULT_LIMITS if limits is None else limits)

    # 1. Whole-buffer feed
    got_events, got_summary = run_cli_parse(binary, data, limits=limits)
    if (got_events, got_summary) != (expected_events, expected_summary):
        raise AssertionError(
            f"[{label}] whole-buffer mismatch:\n"
            f"  got:      {(got_events, got_summary)}\n"
            f"  expected: {(expected_events, expected_summary)}"
        )

    # 2. 1-byte-at-a-time chunking
    got_1b_events, got_1b_summary = run_cli_parse(binary, data, chunk_size=1, limits=limits)
    if (got_1b_events, got_1b_summary) != (expected_events, expected_summary):
        raise AssertionError(
            f"[{label}] 1-byte chunk mismatch:\n"
            f"  got:      {(got_1b_events, got_1b_summary)}\n"
            f"  expected: {(expected_events, expected_summary)}"
        )

    # 3. Random framed chunks (including empty chunks)
    chunks = random_chunks(rng, data)
    got_r_events, got_r_summary = run_cli_parse_framed(binary, chunks, limits=limits)
    if (got_r_events, got_r_summary) != (expected_events, expected_summary):
        raise AssertionError(
            f"[{label}] random-framed chunk mismatch:\n"
            f"  chunks:   {chunks!r}\n"
            f"  got:      {(got_r_events, got_r_summary)}\n"
            f"  expected: {(expected_events, expected_summary)}"
        )


def test_security_limits(binary: str, rng: random.Random) -> int:
    # (label, limits, stream, expected_error, expected_event_count, expected_last_id)
    cases: List[Tuple[str, Tuple[int, int, int, int], bytes, Optional[str], int, Optional[bytes]]] = [
        # Exact line boundary succeeds; +1 poisons and suppresses subsequent forged events
        ("line_exact_ok", (11, 64, 16, 16), b"data: 12345\n\n", None, 1, None),
        ("line_over_poisons", (11, 64, 16, 16), b"data: 123456\n\ndata: forged\n\n", "line_too_long", 0, None),
        (
            "line_over_after_valid_event",
            (10, 64, 16, 16),
            b"data: ok\n\n12345678901\ndata: forged\n\n",
            "line_too_long",
            1,
            None,
        ),
        (
            "line_over_preserves_committed_id",
            (10, 64, 16, 16),
            b"id: 7\ndata: ok\n\nid: 8\n12345678901\ndata: forged\n\n",
            "line_too_long",
            1,
            b"7",
        ),
        # BOM with tight max_line_bytes (0 and 1): valid BOM passes, partial BOM poisons cleanly
        ("bom_valid_line_limit_0", (0, 64, 16, 16), b"\xef\xbb\xbf\n\n", None, 0, None),
        ("bom_partial_ef_line_limit_0", (0, 64, 16, 16), b"\xefx\n\n", "line_too_long", 0, None),
        ("bom_partial_efbb_line_limit_1", (1, 64, 16, 16), b"\xef\xbbx\n\n", "line_too_long", 0, None),
        # Data boundary: single line and multi-line newline join
        ("data_exact_multiline_ok", (64, 5, 16, 16), b"data: ab\ndata: cd\n\n", None, 1, None),
        ("data_over_multiline_poisons", (64, 4, 16, 16), b"data: ab\ndata: cd\n\ndata: forged\n\n", "data_too_long", 0, None),
        (
            "data_over_preserves_prior_event",
            (64, 3, 16, 16),
            b"data: abc\n\ndata: abcd\n\ndata: forged\n\n",
            "data_too_long",
            1,
            None,
        ),
        (
            "data_over_preserves_committed_id_drops_uncommitted",
            (64, 3, 16, 16),
            b"id: 1\ndata: abc\n\nid: 2\ndata: abcd\n\ndata: forged\n\n",
            "data_too_long",
            1,
            b"1",
        ),
        # Event type boundary
        ("event_type_exact_ok", (64, 64, 6, 16), b"event: update\ndata: x\n\n", None, 1, None),
        ("event_type_over_poisons", (64, 64, 5, 16), b"event: update\ndata: forged\n\n", "event_type_too_long", 0, None),
        # ID boundary (anti-amplification defense, including oversized NUL-containing ID)
        ("id_exact_ok", (64, 64, 16, 4), b"id: 1234\ndata: x\n\n", None, 1, b"1234"),
        ("id_over_poisons", (64, 64, 16, 4), b"id: 12345\ndata: forged\n\n", "id_too_long", 0, None),
        ("id_over_with_nul_still_poisons", (64, 64, 16, 4), b"id: 12\x00345\ndata: forged\n\n", "id_too_long", 0, None),
        (
            "id_over_preserves_earlier_committed_id",
            (64, 64, 16, 4),
            b"id: 42\ndata: ok\n\nid: 12345\ndata: forged\n\n",
            "id_too_long",
            1,
            b"42",
        ),
    ]

    for label, limits, data, expected_err, expected_ev_count, expected_last_id in cases:
        check_stream(binary, f"sec_{label}", data, rng, limits=limits)
        events, summary = run_cli_parse(binary, data, chunk_size=1, limits=limits)
        if summary.error != expected_err or len(events) != expected_ev_count or summary.last_id != expected_last_id:
            raise AssertionError(
                f"[{label}] expected error={expected_err!r}, events={expected_ev_count}, last_id={expected_last_id!r}; "
                f"got error={summary.error!r}, events={len(events)}, last_id={summary.last_id!r}"
            )
        if expected_err is not None:
            if summary.pending_line != 0 or summary.pending_data != 0:
                raise AssertionError(f"[{label}] poisoned parser retained pending buffers: {summary!r}")

    # Tight-limit fuzzing verifying chunk-independence even across mid-stream limit violations
    tight_limits = (14, 18, 8, 6)
    for i in range(40):
        data = generate_random_stream(rng)
        check_stream(binary, f"sec_tight_fuzz_{i}", data, rng, limits=tight_limits)

    return len(cases) + 40


def test_http_header_safe(binary: str) -> int:
    # Exhaustive check of every single byte 0x00..=0xFF
    for b in range(256):
        expected_safe = (b == 0x09) or (0x20 <= b <= 0x7E)
        proc = subprocess.run([binary, "header-safe"], input=bytes([b]), capture_output=True, timeout=10)
        got_safe = proc.returncode == 0 and proc.stdout.strip() == b"safe"
        if got_safe != expected_safe:
            raise AssertionError(
                f"header-safe mismatch for byte 0x{b:02x}: expected={expected_safe}, rc={proc.returncode}, out={proc.stdout!r}"
            )

    # Multi-byte injection payloads
    payloads = [
        (b"", True),
        (b"event-42\tmeta", True),
        (b"42\r\nX-Injected: evil", False),
        (b"42\nCookie: a=b", False),
        (b"42\x00truncated", False),
        ("π-utf8".encode("utf-8"), False),
    ]
    for data, expected_safe in payloads:
        proc = subprocess.run([binary, "header-safe"], input=data, capture_output=True, timeout=10)
        got_safe = proc.returncode == 0 and proc.stdout.strip() == b"safe"
        if got_safe != expected_safe:
            raise AssertionError(f"header-safe mismatch for {data!r}: expected={expected_safe}, rc={proc.returncode}")

    return 256 + len(payloads)


def test_formatting_and_roundtrips(binary: str, rng: random.Random) -> int:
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

    spec_ev = Event(data=b"line 1\nline 2", event=b"update", id=b"42", retry=None)
    rc, wire, stderr = run_cli_format(binary, spec_ev)
    expected_wire = b"id: 42\nevent: update\ndata: line 1\ndata: line 2\n\n"
    if rc != 0 or wire != expected_wire:
        raise AssertionError(f"spec wire format mismatch: got {wire!r}, expected {expected_wire!r}, stderr={stderr!r}")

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
        for chunk_sz in (None, 1):
            parsed, summary = run_cli_parse(binary, wire, chunk_size=chunk_sz)
            if parsed != [ev]:
                raise AssertionError(
                    f"round-trip failed (chunk_size={chunk_sz}) for {ev!r}: wire={wire!r} parsed={parsed!r}"
                )
            if summary.error is not None or summary.pending_line != 0 or summary.pending_data != 0:
                raise AssertionError(f"buffers not clean after round-trip: {summary!r}")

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

    wpt_count = test_wpt_and_whatwg_vectors(binary, rng)

    vectors = fixed_stream_vectors()
    for label, data in vectors:
        check_stream(binary, label, data, rng)

    fuzz_count = 100
    for i in range(fuzz_count):
        data = generate_random_stream(rng)
        check_stream(binary, f"fuzz_{i}", data, rng)

    sec_count = test_security_limits(binary, rng)
    hdr_count = test_http_header_safe(binary)
    fmt_count = test_formatting_and_roundtrips(binary, rng)
    print(
        f"PASS: demo + {wpt_count} hardcoded WPT/WHATWG vectors + {len(vectors)} fixed streams + "
        f"{fuzz_count} fuzzed streams + {sec_count} security-limit streams + "
        f"{hdr_count} header-safety checks + {fmt_count} format/round-trip cases"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
