"""Server-Sent Events: the live view of a run is its audit trail (M6).

    event_stream(run_dir, last_event_id) -> async iterator of SSE bytes

Tails vera-reports/<run_id>/audit.jsonl by polling its size every 200 ms (no
inotify dependency) and emits each record as

    event: <record.event>
    id: <record.seq>
    data: <record.payload as one-line JSON, redacted again>

Replays from seq 1, or from Last-Event-ID + 1. A comment line
(": heartbeat") goes out whenever nothing else was sent for `heartbeat_s`
(15 s). The stream ends after a terminal record (`run_completed` /
`run_failed`; `run_complete` is accepted as an alias) plus any records that
were already written behind it.

Interactive `probe_request` events are NOT audit records (they are requests,
not decisions; the decisions are audited). They come from the API's
in-memory pending-probe list via `extra()`, are sent without an `id:` line
(so Last-Event-ID keeps tracking the audit seq) and are re-sent to every new
connection while still pending.

The audit trail is redacted when written; payloads are redacted once more
here (idempotent), so the stream can never carry anything the chain does not.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any, AsyncIterator, Callable

from vera import redact as R

TERMINAL_EVENTS = frozenset({"run_completed", "run_complete", "run_failed"})
HEARTBEAT_S = 15.0
POLL_S = 0.2
SSE_HEADERS = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"}
MEDIA_TYPE = "text/event-stream"


def format_event(event: str, data: Any, seq: int | None = None) -> bytes:
    lines = [f"event: {event}"]
    if seq is not None:
        lines.append(f"id: {seq}")
    lines.append("data: " + json.dumps(data, separators=(",", ":"), sort_keys=True))
    return ("\n".join(lines) + "\n\n").encode()


HEARTBEAT = b": heartbeat\n\n"


def parse_last_event_id(value: str | None) -> int | None:
    if value is None or not str(value).strip():
        return None
    try:
        n = int(str(value).strip())
    except ValueError:
        return None
    return n if n >= 0 else None


async def event_stream(
    run_dir: str | Path,
    last_event_id: int | None = None,
    *,
    heartbeat_s: float = HEARTBEAT_S,
    poll_s: float = POLL_S,
    extra: Callable[[], list[dict[str, Any]]] | None = None,
) -> AsyncIterator[bytes]:
    path = Path(run_dir) / "audit.jsonl"
    after = last_event_id or 0
    offset = 0
    buf = b""
    sent_probe_ids: set[str] = set()
    last_sent = time.monotonic()
    done = False
    yield b": vERA audit stream\n\n"  # opens the stream for the client immediately
    while True:
        chunk = b""
        try:
            with path.open("rb") as fh:
                fh.seek(offset)
                chunk = fh.read()
        except FileNotFoundError:
            pass  # run folder not created yet (API run just started)
        if chunk:
            offset += len(chunk)
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                seq = int(rec.get("seq", 0))
                if seq <= after:
                    continue
                after = seq
                ev = str(rec.get("event", "message"))
                payload = R.redact_obj(rec.get("payload", {}), "audit")
                yield format_event(ev, payload, seq)
                last_sent = time.monotonic()
                if ev in TERMINAL_EVENTS:
                    done = True
        if done:
            return
        if extra is not None:
            for req in extra():
                pid = req.get("probe_id")
                if pid and pid not in sent_probe_ids:
                    sent_probe_ids.add(pid)
                    yield format_event("probe_request", R.redact_obj(req, "tool"))
                    last_sent = time.monotonic()
        if time.monotonic() - last_sent >= heartbeat_s:
            yield HEARTBEAT
            last_sent = time.monotonic()
        await asyncio.sleep(poll_s)
