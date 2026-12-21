"""M4: the full pipeline with a REAL local model (OpenJarvis + Ollama).

Deselected unless VERA_RUN_REAL_MODEL=1 (CI runs the scripted engine only);
skipped, not failed, when Ollama is unreachable or the model is not pulled.
Real models are non-deterministic, so only STRUCTURAL properties are checked,
never an exact finding list.

    VERA_RUN_REAL_MODEL=1 OLLAMA_HOST=http://127.0.0.1:11434 pytest -m real_model
"""

from __future__ import annotations

import os
import re
from urllib.parse import urlsplit

import httpx
import pytest

pytestmark = pytest.mark.real_model

MODEL = os.environ.get("VERA_REAL_MODEL", "qwen3:8b")
OLLAMA = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
FINDING_ID = re.compile(r"^VERA-(SQLI|XSS-REFLECT|AUTHZ|LOGIC|CONFIG|TRAVERSAL|INJECTION)-\d{3}$")


def _ollama_ready() -> str | None:
    base = OLLAMA if "://" in OLLAMA else f"http://{OLLAMA}"
    try:
        r = httpx.get(base.rstrip("/") + "/api/tags", timeout=3.0, trust_env=False)
        r.raise_for_status()
        names = {m.get("name", "") for m in r.json().get("models", [])}
    except Exception as e:  # noqa: BLE001
        return f"Ollama unreachable at {base} ({type(e).__name__})"
    if not any(n == MODEL or n.startswith(MODEL + ":") or n.split(":")[0] == MODEL for n in names):
        return f"model {MODEL} not pulled in Ollama (`ollama pull {MODEL}`)"
    return None


@pytest.fixture(scope="module")
def real_run(tmp_path_factory):
    pytest.importorskip("openjarvis")
    why = _ollama_ready()
    if why:
        pytest.skip(why)
    from tests.demo_support import demo_app, pipeline_env, write_demo_scope
    from vera.pipeline import run_assessment

    tmp = tmp_path_factory.mktemp("real")
    with pipeline_env(), demo_app(tmp) as app, pytest.MonkeyPatch.context() as mp:
        from tests.e2e_support import SocketSpy

        spy = SocketSpy(mp)
        scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        res = run_assessment(scope, app.base, engine="openjarvis", real_model=True, model=MODEL, out_dir=tmp / "out")
        res.spy_hosts = spy.non_loopback()
        res.wire = app.requests()
        yield res


def _recs(res):
    from vera.audit import read_records

    return read_records(res.audit_path)


def test_at_least_three_confirmed(real_run):
    confirmed = real_run.report.findings + real_run.report.hardening
    assert len(confirmed) >= 3, [f.id for f in confirmed]


def test_ids_are_vera_ids(real_run):
    for f in real_run.report.findings + real_run.report.hardening + real_run.report.unverified:
        assert FINDING_ID.match(f.id), f.id


def test_verifier_ran_on_every_candidate(real_run):
    recs = _recs(real_run)
    ids = {r["payload"]["finding_id"] for r in recs if r["event"] == "finding_id_registered"}
    retested = {r["payload"]["args"]["finding_id"] for r in recs if r["event"] == "tool_call"
                and r["payload"]["tool"] == "independent_retest" and r["payload"].get("actor") == "vera_verifier"}
    assert ids and retested == ids


def test_ledger_tested_and_blocked_non_empty(real_run):
    assert real_run.coverage.tested
    assert real_run.coverage.blocked  # the demo's metadata + third-party links are never followed


def test_zero_out_of_scope_requests(real_run):
    ollama_host = urlsplit(OLLAMA if "://" in OLLAMA else f"http://{OLLAMA}").hostname
    assert real_run.spy_hosts <= {ollama_host} - {"127.0.0.1", "localhost", "::1"}
    for r in _recs(real_run):
        if r["event"] == "probe_call" and r["payload"].get("outcome") == "sent":
            assert urlsplit(r["payload"]["endpoint"]).hostname == "127.0.0.1"
    assert all(w.split(" ", 1)[0] in ("GET", "HEAD") for w in real_run.wire)
