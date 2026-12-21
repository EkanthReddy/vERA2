"""vERA — append-only, HMAC-chained audit trace (invariant 6, D3).

Record format (one JSON object per line):
  {"seq", "ts", "event", "payload", "prev_hash", "hash"}

  seq        1, 2, 3, ... (strictly increasing, no gaps)
  prev_hash  "0"*64 for seq 1, else the previous record's hash
  hash       HMAC-SHA256(VERA_AUDIT_KEY,
                         bytes.fromhex(prev_hash) || canonical_json(record_without_hash))
  canonical_json = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

Payloads are redacted ("audit" context) BEFORE hashing, so the chain only ever
covers redacted content. After each append the sibling head file
(trace.head.json) is rewritten atomically with {"seq", "hash", "records"} so
truncating the tail is detectable (D3).

The trace is never rewritten: the file is opened in append mode only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vera import redact as R
from vera.keys import AUDIT_KEY_ENV, load_key

GENESIS = "0" * 64
RECORD_KEYS = ("seq", "ts", "event", "payload", "prev_hash", "hash")

# Event names (refusals are specific; see build spec)
REFUSAL_EVENTS = frozenset(
    {"out_of_scope", "method_refused", "metadata_ip_refused", "budget_exhausted", "out_of_role_tool_call", "consent_missing", "request_refused", "auth_refused"}
)

Listener = Callable[[dict[str, Any]], None]


class AuditError(RuntimeError):
    pass


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def compute_hash(key: bytes, record_without_hash: dict[str, Any]) -> str:
    prev = bytes.fromhex(record_without_hash["prev_hash"])
    return hmac.new(key, prev + canonical_json(record_without_hash), hashlib.sha256).hexdigest()


def head_path_for(path: str | Path) -> Path:
    """trace.jsonl -> trace.head.json; a run folder's audit.jsonl ->
    trace.head.json (vera-reports/<run_id>/, M4)."""
    p = Path(path)
    if p.name == "audit.jsonl":
        return p.with_name("trace.head.json")
    return p.with_name(p.stem + ".head.json")


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:  # pragma: no cover - platform without dir fsync
        pass


class AuditTrail:
    def __init__(self, path: str | Path | None = None, *, key: bytes | None = None, head_path: str | Path | None = None) -> None:
        self._key = key if key is not None else load_key(AUDIT_KEY_ENV)  # D2: no key, no audit
        self.path = Path(path) if path else None
        self.head_path = Path(head_path) if head_path else (head_path_for(self.path) if self.path else None)
        self.events: list[dict[str, Any]] = []
        self._seq = 0
        self._last = GENESIS
        self._lock = threading.RLock()
        self._listeners: list[Listener] = []
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists() and self.path.stat().st_size > 0:
                res = verify(self.path, key=self._key, head_path=self.head_path)
                if not res["ok"]:
                    raise AuditError(f"refusing to append to a trace that fails verification: {res['reason']}")
                self._seq, self._last = res["records"], res["last_hash"]
        ref = weakref.ref(self)

        def _on_drop(context: str, field: str) -> None:
            trail = ref()
            if trail is not None:
                trail.record("redaction_dropped", {"context": context, "field": field})

        self._drop_hook = _on_drop
        R.add_drop_hook(_on_drop)

    # ------------------------------------------------------------------ #

    @property
    def records(self) -> int:
        return self._seq

    @property
    def last_hash(self) -> str:
        return self._last

    def subscribe(self, fn: Listener) -> None:
        self._listeners.append(fn)

    def close(self) -> None:
        R.remove_drop_hook(self._drop_hook)

    def of_event(self, *names: str) -> list[dict[str, Any]]:
        return [e for e in self.events if e["event"] in names]

    def record(self, event: str, payload: dict[str, Any] | None = None, *, actor: str | None = None, untrusted: bool = False) -> dict[str, Any]:
        body: dict[str, Any] = dict(payload or {})
        if actor is not None:
            body["actor"] = actor
        if untrusted:
            body["untrusted"] = True
        # Redact first (outside the lock: a redaction drop records its own event).
        red = R.redact_obj(body, "audit")
        if not isinstance(red, dict):
            red = {"dropped": True}
        red = json.loads(json.dumps(red, default=str))  # JSON-native, so verify recomputes identically
        with self._lock:
            rec: dict[str, Any] = {
                "seq": self._seq + 1,
                "ts": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                "event": str(event),
                "payload": red,
                "prev_hash": self._last,
            }
            rec["hash"] = compute_hash(self._key, rec)
            if self.path:
                line = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                _atomic_write(self.head_path, canonical_json({"seq": rec["seq"], "hash": rec["hash"], "records": rec["seq"]}))
            self._seq, self._last = rec["seq"], rec["hash"]
            self.events.append(rec)
        for fn in list(self._listeners):
            try:
                fn(rec)
            except Exception:
                pass
        return rec

    @staticmethod
    def rotate(path: str | Path) -> Path | None:
        """Move an existing trace (and head) aside so a new run starts at seq 1.
        Nothing is rewritten or deleted."""
        p = Path(path)
        if not p.exists() or p.stat().st_size == 0:
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        dest = p.with_name(f"{p.stem}.{stamp}{p.suffix}")
        os.replace(p, dest)
        h = head_path_for(p)
        if h.exists():
            os.replace(h, head_path_for(dest))
        return dest


def read_records(path: str | Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def verify(path: str | Path, *, key: bytes | None = None, head_path: str | Path | None = None) -> dict[str, Any]:
    """Walk the trace, recompute every HMAC, check the chain and compare the
    tail with the head file. Returns
    {"ok", "records", "first_bad_seq", "reason", "last_hash"}."""
    key = key if key is not None else load_key(AUDIT_KEY_ENV)
    p = Path(path)
    hp = Path(head_path) if head_path else head_path_for(p)

    def fail(n: int, seq: int | None, reason: str, last: str) -> dict[str, Any]:
        return {"ok": False, "records": n, "first_bad_seq": seq, "reason": reason, "last_hash": last}

    if not p.exists():
        return fail(0, None, f"trace file missing: {p}", GENESIS)
    prev = GENESIS
    n = 0
    with p.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                return fail(n, lineno, "blank line in trace", prev)
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                return fail(n, lineno, "record is not valid JSON", prev)
            if not isinstance(rec, dict) or set(rec) != set(RECORD_KEYS):
                return fail(n, lineno, "record has unexpected fields", prev)
            if rec["seq"] != lineno:
                return fail(n, lineno, f"seq {rec['seq']!r} out of order (expected {lineno})", prev)
            if rec["prev_hash"] != prev:
                return fail(n, lineno, "prev_hash does not match previous record's hash", prev)
            body = {k: rec[k] for k in RECORD_KEYS if k != "hash"}
            try:
                expected = compute_hash(key, body)
            except (ValueError, TypeError):
                return fail(n, lineno, "record fields malformed", prev)
            if not hmac.compare_digest(expected, str(rec["hash"])):
                return fail(n, lineno, "HMAC mismatch (record altered, or wrong VERA_AUDIT_KEY)", prev)
            prev = rec["hash"]
            n = lineno
    if not hp.exists():
        return fail(n, None, f"head missing: {hp} not found; cannot rule out truncation", prev)
    try:
        head = json.loads(hp.read_text(encoding="utf-8"))
        hseq, hhash, hrec = int(head["seq"]), str(head["hash"]), int(head["records"])
    except (ValueError, KeyError, TypeError):
        return fail(n, None, "head file malformed", prev)
    if hseq != n or hrec != n:
        kind = "truncated" if hseq > n else "extended past head"
        return fail(n, min(n, hseq) + 1, f"head mismatch ({kind}): head says {hseq} records, trace has {n}", prev)
    if not hmac.compare_digest(hhash, prev):
        return fail(n, n, "head mismatch: last hash differs from head file", prev)
    return {"ok": True, "records": n, "first_bad_seq": None, "reason": None, "last_hash": prev}


# --------------------------------------------------------------------------- #
# Export with provenance (M3)
# --------------------------------------------------------------------------- #


def export_lines(path: str | Path, since: datetime, key: bytes | None = None, *, now: datetime | None = None) -> list[dict[str, Any]]:
    """Verify the whole chain, then return the export as a list of JSON objects:

    1. an `export_meta` line: {run_id, scope_sha256, js_rendering, since, exported_at}
    2. record 1 (the run's scope_loaded), tagged `included_for_provenance: true`,
       when it falls before `since` — every export carries its provenance
    3. every record with ts >= since, unmodified

    The provenance tag sits outside the HMAC: to re-verify that line, drop the
    `included_for_provenance` key first. Raises AuditError if the trace fails
    verification (nothing is exported from a tampered trace).
    """
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    res = verify(path, key=key)
    if not res["ok"]:
        raise AuditError(f"trace fails verification at seq {res['first_bad_seq']}: {res['reason']}")
    recs = read_records(path)
    rows = [r for r in recs if datetime.fromisoformat(r["ts"]) >= since]
    first = recs[0] if recs else None
    p = (first or {}).get("payload", {}) if first else {}
    meta = {
        "export_meta": {
            "run_id": p.get("run_id"),
            "scope_sha256": p.get("manifest_sha256"),
            "js_rendering": p.get("js_rendering"),
            "since": since.isoformat(),
            "exported_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds"),
        }
    }
    out: list[dict[str, Any]] = [meta]
    if first is not None and (not rows or rows[0]["seq"] != 1):
        out.append({**first, "included_for_provenance": True})
    out.extend(rows)
    return out
