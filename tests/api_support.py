"""Shared harness for the M6 API tests: the real app on a real loopback port
(SSE timing must be measured over a socket), operator tokens in a temp store,
and an auto-operator that answers interactive probe requests from the SSE
stream."""

from __future__ import annotations

import contextlib
import json
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

import httpx
import uvicorn

from vera.api import create_app
from vera.tokens import TokenStore


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@dataclass
class Api:
    base: str
    token: str
    store: TokenStore
    reports: Path
    app: Any

    @property
    def h(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"}

    def client(self, **kw: Any) -> httpx.Client:
        return httpx.Client(base_url=self.base, headers=self.h, trust_env=False, timeout=kw.pop("timeout", 30), **kw)

    def get(self, path: str, **kw: Any) -> httpx.Response:
        with self.client() as c:
            return c.get(path, **kw)

    def post(self, path: str, **kw: Any) -> httpx.Response:
        with self.client() as c:
            return c.post(path, **kw)

    def wait(self, run_id: str, timeout: float = 60.0) -> dict:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            st = self.get(f"/api/assess/{run_id}/status").json()
            if st["status"] != "running":
                return st
            time.sleep(0.1)
        raise AssertionError(f"{run_id} still running after {timeout}s")


@contextlib.contextmanager
def running_api(tmp: Path, scope: Path, **kw: Any) -> Iterator[Api]:
    store = TokenStore(tmp / "tokens.json")
    token, _ = store.issue("operator")
    reports = kw.pop("reports_dir", tmp / "reports")
    app = create_app(reports_dir=reports, scope_path=scope, engine=kw.pop("engine", "scripted"),
                     tokens_path=tmp / "tokens.json", **kw)
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(400):
        if server.started:
            break
        time.sleep(0.025)
    assert server.started
    try:
        yield Api(base=f"http://127.0.0.1:{port}", token=token, store=store, reports=reports, app=app)
    finally:
        for rs in list(app.state.vera.runs.values()):
            rs.control.cancel()
            if rs.thread is not None:
                rs.thread.join(timeout=30)
        server.should_exit = True
        t.join(timeout=10)


def parse_sse(lines: Iterator[str]) -> Iterator[dict[str, Any]]:
    """Yields {"event", "id", "data"} per SSE block and {"comment": text} for comments."""
    ev: dict[str, Any] = {}
    for line in lines:
        if line == "":
            if ev:
                yield ev
            ev = {}
        elif line.startswith(":"):
            yield {"comment": line[1:].strip()}
        elif line.startswith("event: "):
            ev["event"] = line[7:]
        elif line.startswith("id: "):
            ev["id"] = int(line[4:])
        elif line.startswith("data: "):
            ev["data"] = json.loads(line[6:])


def drive(api: Api, run_id: str, policy: Callable[[dict], str | None], *, last_event_id: int | None = None) -> list[dict]:
    """Follow a run's SSE stream to its end, answering every probe_request with
    policy(req) -> "allow" | "deny" | None (None = never answer: times out).
    Returns every event seen."""
    seen: list[dict] = []
    headers = dict(api.h)
    if last_event_id is not None:
        headers["Last-Event-ID"] = str(last_event_id)
    with httpx.Client(base_url=api.base, trust_env=False, timeout=None) as c, \
            c.stream("GET", f"/api/assess/{run_id}/events", headers=headers) as r:
        assert r.status_code == 200, r.read()
        for ev in parse_sse(r.iter_lines()):
            seen.append(ev)
            if ev.get("event") == "probe_request":
                decision = policy(ev["data"])
                if decision is not None:
                    resp = api.post(f"/api/assess/{run_id}/confirm", json={"probe_id": ev["data"]["probe_id"], "decision": decision})
                    assert resp.status_code == 200, resp.text
    return seen
