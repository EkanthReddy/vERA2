"""Run examples/demo-vuln-app as a real subprocess on 127.0.0.1 for tests.

Prefers port 5005; falls back to a free loopback port when 5005 is taken (the
scope written for the test always matches the port actually used). Every line
the app prints (its "wire spy") is captured in `.log`.
"""

from __future__ import annotations

import contextlib
import json
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

import httpx

REPO = Path(__file__).resolve().parent.parent
DEMO_DIR = REPO / "examples" / "demo-vuln-app"
DEMO_SECRET = "DEMO-PLAINTEXT-SECRET-DO-NOT-USE"
ADMIN_COOKIE = "demo_session=demo-admin-session-4f9c2a71e8"
USER_COOKIE = "demo_session=demo-user-session-8b3e5d02c4"
DEMO_AUTH = {"admin": {"cookie": ADMIN_COOKIE}, "user": {"cookie": USER_COOKIE}}


def _port() -> int:
    for port in (5005, 0):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return s.getsockname()[1]
    raise RuntimeError("no loopback port")


@dataclass
class DemoApp:
    port: int
    fixes_path: Path
    proc: subprocess.Popen
    log: list[str] = field(default_factory=list)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def fix(self, *names: str) -> None:
        """Switch flaws off while the app runs (simulates the owner shipping a fix)."""
        self.fixes_path.write_text(json.dumps(list(names)))

    def requests(self) -> list[str]:
        """'METHOD /path?query role=x' for every request the app received."""
        return [ln.split("vera-demo: ", 1)[1] for ln in list(self.log) if ln.startswith("vera-demo: ") and " role=" in ln]


@contextlib.contextmanager
def demo_app(tmp_path: Path) -> Iterator[DemoApp]:
    port = _port()
    fixes = tmp_path / "demo-fixes.json"
    fixes.write_text("[]")
    proc = subprocess.Popen(
        [sys.executable, str(DEMO_DIR / "app.py"), "--port", str(port), "--no-color", "--fixes-file", str(fixes)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    app = DemoApp(port=port, fixes_path=fixes, proc=proc)

    def pump() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            app.log.append(line.rstrip("\n"))

    threading.Thread(target=pump, daemon=True).start()
    try:
        with httpx.Client(trust_env=False) as c:
            for _ in range(200):
                try:
                    c.get(app.base + "/__ready__", timeout=0.5)
                    break
                except httpx.HTTPError:
                    if proc.poll() is not None:
                        raise RuntimeError("demo app exited:\n" + "\n".join(app.log))
                    time.sleep(0.05)
        app.log.clear()
        yield app
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def write_demo_scope(tmp_path: Path, port: int, name: str = "vera.scope.json", **kw) -> Path:
    """The demo scope, for whichever port the app is on, encrypted with the
    test key (the shipped examples/demo-vuln-app/vera.scope.json uses the demo key)."""
    from tests.conftest import make_scope

    base = dict(target=f"http://127.0.0.1:{port}", hostnames=["127.0.0.1"], auth=DEMO_AUTH, rate_limit_rps=50.0,
                max_requests=500, operator="vERA test operator")
    base.update(kw)
    p = tmp_path / name
    p.write_text(make_scope(**base).to_json())
    return p


@contextlib.contextmanager
def pipeline_env() -> Iterator[None]:
    """Keys + no proxies for module-scoped fixtures (the autouse conftest
    fixture is function-scoped, so it has not run yet at module setup)."""
    import pytest

    from tests.conftest import TEST_AUDIT_B64, TEST_SECRET_B64
    from vera.keys import AUDIT_KEY_ENV, SECRET_KEY_ENV

    with pytest.MonkeyPatch.context() as mp:
        mp.setenv(SECRET_KEY_ENV, TEST_SECRET_B64)
        mp.setenv(AUDIT_KEY_ENV, TEST_AUDIT_B64)
        for v in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "VERA_DEV_NO_AUTH", "VERA_ENV"):
            mp.delenv(v, raising=False)
        yield


def normalized(doc: dict, *, coverage: bool = False) -> dict:
    """findings.json / coverage.json minus per-run values (run id, times,
    audit position), for comparing two runs."""
    import copy

    d = copy.deepcopy(doc)
    if coverage:
        for k in ("duration_s", "audit_records", "audit_last_hash"):
            d.pop(k, None)
        return d
    for k in ("run_id", "date", "audit_path", "audit_run_id", "audit_records", "audit_last_hash"):
        d["header"].pop(k, None)
    import re

    for sec in ("findings", "hardening", "unverified"):
        for f in d.get(sec, []):
            f.pop("first_seen", None)
            # the target's own Date response header differs second to second
            f["evidence"]["response_excerpt"] = re.sub(r"(?im)^date: .*$", "date: <target clock>", f["evidence"]["response_excerpt"])
    return d
