"""Interactive mode + run control (M6).

In `--mode interactive` the probe calls a *confirmer* before every confirming
probe (the five `confirm_*` tools). The confirmer returns allow / deny; a
deny (or a timeout, or an error) skips the probe, is audited as
`probe_denied_by_operator`, and puts an `operator_denied` entry in the
coverage ledger's `blocked` list. An allowed probe is audited as
`probe_allowed_by_operator` and then runs exactly as in allowlist mode.

Two confirmers:

* `cli_confirmer`  — `vera assess --mode interactive`: one stdin prompt per
  probe ("Probe <tool> <endpoint> — allow? [y/N]"); blank / EOF -> deny.
* `ApiConfirmer`   — `vera serve`: publishes a `probe_request` (SSE-only,
  NOT written to the HMAC audit chain) and waits for
  POST /api/assess/{run_id}/confirm; no decision before `expires_at` -> deny.

Not asked: the mapper's crawl (surface_enumerate) and the verifier's
independent_retest of a probe the operator already allowed. Voice
(`vera jarvis`) never runs interactive mode.

`RunControl` lets the API cancel a running assessment: in-flight probes
finish, no new probe starts, pending confirmations resolve as deny.
"""

from __future__ import annotations

import os
import secrets
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

DEFAULT_TIMEOUT_S = 60.0
TIMEOUT_ENV = "VERA_INTERACTIVE_TIMEOUT"

Decision = str  # "allow" | "deny" | "timeout" | "cancelled" | "error"
Confirmer = Callable[[dict[str, Any]], Any]  # returns bool or a Decision


def interactive_timeout(value: float | None = None) -> float:
    if value is not None:
        return float(value)
    try:
        return float(os.environ.get(TIMEOUT_ENV, DEFAULT_TIMEOUT_S))
    except ValueError:
        return DEFAULT_TIMEOUT_S


def normalize(decision: Any) -> Decision:
    if decision is True:
        return "allow"
    if decision is False or decision is None:
        return "deny"
    d = str(decision).lower()
    return d if d in ("allow", "deny", "timeout", "cancelled", "error") else "deny"


def new_probe_id() -> str:
    return f"prb_{secrets.token_hex(6)}"


def _utc(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# --------------------------------------------------------------------------- #
# run control (cancel)
# --------------------------------------------------------------------------- #


class RunControl:
    """Shared between a running pipeline and whoever started it."""

    def __init__(self) -> None:
        self.cancel_event = threading.Event()
        self.audit: Any = None
        self.cancelled_at: str | None = None
        self._lock = threading.Lock()
        self._recorded = False

    @property
    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def attach(self, audit: Any) -> None:
        with self._lock:
            self.audit = audit
            if self.cancelled and not self._recorded:
                self._record()

    def _record(self) -> None:
        self.audit.record("cancel_requested", {"cancelled_at": self.cancelled_at, "by": "operator"})
        self._recorded = True

    def cancel(self) -> str:
        with self._lock:
            if self.cancelled_at is None:
                self.cancelled_at = _utc()
                self.cancel_event.set()
                if self.audit is not None:
                    self._record()
            return self.cancelled_at


# --------------------------------------------------------------------------- #
# CLI confirmer
# --------------------------------------------------------------------------- #

_cli_lock = threading.Lock()


def describe(req: dict[str, Any]) -> str:
    params = ", ".join(f"{k}={v}" for k, v in sorted((req.get("params") or {}).items()))
    return f"Probe {req.get('tool')} {req.get('method', 'GET')} {req.get('endpoint')}" + (f" ({params})" if params else "")


def _readline(inp: Any, timeout_s: float | None) -> str | None:
    """A line from stdin; None on timeout. Real file descriptors wait with
    select(); in-memory streams (tests) are read directly."""
    if timeout_s is not None:
        try:
            import select

            fd = inp.fileno()
            ready, _, _ = select.select([fd], [], [], timeout_s)
            if not ready:
                return None
        except (AttributeError, OSError, ValueError, TypeError):
            pass  # no real fd: read directly
    try:
        return inp.readline()
    except (OSError, ValueError):
        return ""


def cli_confirmer(req: dict[str, Any], *, stdin: Any = None, stderr: Any = None, timeout_s: float | None = None) -> Decision:
    """One prompt per probe on stderr; the answer is read from stdin.
    Only y / yes allows; blank, EOF, anything else or the timeout denies."""
    out = stderr or sys.stderr
    inp = stdin or sys.stdin
    with _cli_lock:
        out.write(f"{describe(req)} — allow? [y/N] ")
        out.flush()
        line = _readline(inp, timeout_s)
        if line is None:
            out.write(f"\n(no answer within {timeout_s:g}s: denied)\n")
            return "timeout"
        if not line:
            out.write("\n")
        return "allow" if line.strip().lower() in ("y", "yes") else "deny"


def make_cli_confirmer(timeout_s: float | None = None) -> Confirmer:
    t = interactive_timeout(timeout_s)
    return lambda req: cli_confirmer(req, timeout_s=t)


# --------------------------------------------------------------------------- #
# API confirmer
# --------------------------------------------------------------------------- #


@dataclass
class PendingProbe:
    request: dict[str, Any]
    event: threading.Event = field(default_factory=threading.Event)
    decision: Decision | None = None
    reason: str | None = None


class ConfirmError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class ApiConfirmer:
    """Per-run broker between the probe thread (waiting) and the API
    (POST confirm). Each run has its own instance: no cross-talk.

    The probe runs in a worker thread, so the wait is a threading.Event, not
    an asyncio.Event (an asyncio.Event cannot be awaited from that thread)."""

    def __init__(self, run_id: str, *, timeout_s: float | None = None, control: RunControl | None = None) -> None:
        self.run_id = run_id
        self.timeout_s = interactive_timeout(timeout_s)
        self.control = control
        self._lock = threading.Lock()
        self._pending: dict[str, PendingProbe] = {}
        self._decided: dict[str, Decision] = {}
        self._order: list[str] = []

    # called by the probe (worker thread)
    def __call__(self, req: dict[str, Any]) -> Decision:
        now = datetime.now(timezone.utc)
        req = {**req, "run_id": self.run_id, "requested_at": _utc(now),
               "expires_at": _utc(now + timedelta(seconds=self.timeout_s)), "timeout_s": self.timeout_s}
        pid = req["probe_id"]
        p = PendingProbe(req)
        with self._lock:
            self._pending[pid] = p
            self._order.append(pid)
        deadline = now.timestamp() + self.timeout_s
        while not p.event.is_set():
            left = deadline - datetime.now(timezone.utc).timestamp()
            if left <= 0:
                break
            if self.control is not None and self.control.cancelled:
                break
            p.event.wait(min(0.1, left))
        with self._lock:
            self._pending.pop(pid, None)
            if p.decision is None:
                p.decision = "cancelled" if (self.control is not None and self.control.cancelled) else "timeout"
            self._decided[pid] = p.decision
        return p.decision

    # called by the API
    def pending(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._pending[i].request for i in self._order if i in self._pending]

    def decide(self, probe_id: str, decision: str, reason: str | None = None) -> Decision:
        if decision not in ("allow", "deny"):
            raise ConfirmError(422, "bad_decision", "decision must be allow or deny")
        with self._lock:
            if probe_id in self._decided:
                raise ConfirmError(409, "already_decided", f"{probe_id} was already decided ({self._decided[probe_id]})")
            p = self._pending.get(probe_id)
            if p is None:
                raise ConfirmError(404, "unknown_probe", f"no pending probe {probe_id} in run {self.run_id}")
            if p.decision is not None:
                raise ConfirmError(409, "already_decided", f"{probe_id} was already decided ({p.decision})")
            p.decision, p.reason = decision, reason
            self._decided[probe_id] = decision
            p.event.set()
            return decision
