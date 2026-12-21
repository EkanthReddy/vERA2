"""M6: the API — endpoints, shapes, status codes, lifecycle, retest, cancel,
concurrency, redacted errors."""

from __future__ import annotations

import json
import threading

import pytest

pytest.importorskip("openjarvis")

from tests.api_support import drive, running_api
from tests.demo_support import DEMO_SECRET, demo_app, pipeline_env, write_demo_scope

SENTINEL = "SNTNL4api9SecretValue"


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("api")
    with pipeline_env(), demo_app(tmp) as app:
        scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        with running_api(tmp, scope) as api:
            api.demo = app
            api.scope = scope
            r = api.post("/api/assess", json={"target": app.base})
            assert r.status_code == 202, r.text
            api.first = r.json()["run_id"]
            api.wait(api.first)
            yield api


def test_health_and_shapes(env):
    with env.client() as c:
        h = c.get("/health", headers={"Authorization": ""}).json()
    assert h == {"ok": True, "version": "1.0.0"}
    runs = env.get("/api/runs").json()
    row = next(r for r in runs if r["run_id"] == env.first)
    assert set(row) == {"run_id", "target", "date", "status", "findings_total", "confirmed", "hardening", "unverified", "duration_s"}
    assert row["status"] == "complete" and row["confirmed"] == 4 and row["hardening"] == 3 and row["findings_total"] == 7


def test_run_detail_and_artifacts(env):
    d = env.get(f"/api/runs/{env.first}").json()
    assert set(d) == {"run_id", "findings", "coverage", "report_meta"}
    assert {f["id"] for f in d["findings"]["findings"]} == {"VERA-XSS-REFLECT-001", "VERA-SQLI-001", "VERA-TRAVERSAL-001", "VERA-AUTHZ-001"}
    assert d["report_meta"]["confirmed"] == 4 and d["report_meta"]["vera_version"] == "1.0.0"
    md = env.get(f"/api/runs/{env.first}/report")
    assert md.status_code == 200 and md.headers["content-type"].startswith("text/markdown")
    assert md.text.startswith("# vERA Assessment Report")
    js = env.get(f"/api/runs/{env.first}/report", params={"format": "json"})
    assert js.headers["content-type"].startswith("application/json") and "summary" in js.json()
    assert env.get(f"/api/runs/{env.first}/report", params={"format": "pdf"}).status_code == 400
    cov = env.get(f"/api/runs/{env.first}/coverage").json()
    assert cov["requests_sent"] > 0 and cov["blocked"]
    audit = env.get(f"/api/runs/{env.first}/audit")
    assert audit.status_code == 200 and "attachment" in audit.headers["content-disposition"]
    first = json.loads(audit.text.splitlines()[0])
    assert first["event"] == "scope_loaded"
    for path in ("", "/report", "/coverage", "/audit"):
        assert DEMO_SECRET not in env.get(f"/api/runs/{env.first}{path}").text


def test_status_shape(env):
    st = env.get(f"/api/assess/{env.first}/status").json()
    assert {"run_id", "status", "phase", "probes_done", "probes_total", "started_at"} <= set(st)
    assert st["status"] == "complete" and st["phase"] == "done" and st["probes_done"] == st["probes_total"] == 18


def test_unknown_and_bad_ids(env):
    r = env.get("/api/runs/run_does_not_exist")
    assert r.status_code == 404 and r.json()["error"] == "unknown_run"
    assert env.get("/api/runs/not-a-run").status_code == 400
    assert env.get("/api/assess/run_nope/status").status_code == 404
    assert env.post("/api/assess/run_nope/cancel").status_code == 404
    assert env.post("/api/assess/run_nope/confirm", json={"probe_id": "prb_x", "decision": "allow"}).status_code == 404
    assert env.post("/api/retest/not-an-id", json={}).status_code == 400


def test_assess_validation_and_refusals(env):
    assert env.post("/api/assess", json={"target": "http://169.254.169.254"}).json()["error"] == "target_not_in_scope"
    r = env.post("/api/assess", json={"target": env.demo.base, "mode": "aggressive"})
    assert r.status_code == 422 and r.json()["error"] == "validation_error"
    r = env.post("/api/assess", json={"target": env.demo.base, "password": SENTINEL})  # unknown field
    assert r.status_code == 422 and SENTINEL not in r.text  # input values are never echoed


def test_error_messages_are_redacted(env):
    r = env.post("/api/assess", json={"target": env.demo.base, "scope_path": f"/nope/x?token={SENTINEL}"})
    assert r.status_code == 400 and r.json()["error"] == "scope_refused"
    assert SENTINEL not in r.text and "<redacted>" in r.text


def test_assess_lifecycle_and_files_on_disk(env):
    r = env.post("/api/assess", json={"target": env.demo.base})
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "running" and body["run_id"].startswith("run_")
    st = env.get(f"/api/assess/{body['run_id']}/status").json()
    assert st["status"] in ("running", "complete")
    done = env.wait(body["run_id"])
    assert done["status"] == "complete"
    run = env.reports / body["run_id"]
    assert {"findings.json", "coverage.json", "audit.jsonl", "trace.head.json", "report.md"} <= {p.name for p in run.iterdir()}
    assert json.loads((run / "findings.json").read_text())["header"]["vera_version"] == "1.0.0"
    assert env.post(f"/api/assess/{body['run_id']}/cancel").status_code == 409  # not running any more


def test_same_target_warning(env):
    a = env.post("/api/assess", json={"target": env.demo.base, "mode": "interactive"}).json()  # waits for us
    b = env.post("/api/assess", json={"target": env.demo.base}).json()
    assert "warning" not in a and a["run_id"] in b["warning"]
    env.post(f"/api/assess/{a['run_id']}/cancel")
    env.wait(a["run_id"])
    env.wait(b["run_id"])


def test_retest_exit_codes(env):
    r = env.post("/api/retest/VERA-AUTHZ-001", json={"run_id": env.first})
    assert r.status_code == 200, r.text
    assert r.json()["reverified"] is True and r.json()["exit_code"] == 0 and r.json()["status"] == "open"
    env.demo.fix("authz")
    try:
        r = env.post("/api/retest/VERA-AUTHZ-001", json={"run_id": env.first})
        assert r.json()["reverified"] is False and r.json()["exit_code"] == 3 and r.json()["status"] == "fixed"
        assert r.json()["reverify_observation"].startswith("not reproduced on ")
    finally:
        env.demo.fix()
    r = env.post("/api/retest/VERA-SQLI-099", json={"run_id": env.first})
    assert r.status_code == 404 and r.json()["detail"]["exit_code"] == 2
    r = env.post("/api/retest/VERA-SQLI-001")  # no body: the latest run holding the finding
    assert r.status_code == 200 and r.json()["exit_code"] == 0


def test_cancel_running_assessment(env):
    """Interactive run: the first probe waits for the operator, we cancel."""
    rid = env.post("/api/assess", json={"target": env.demo.base, "mode": "interactive"}).json()["run_id"]
    got = threading.Event()

    def policy(req):
        if not got.is_set():
            got.set()
            c = env.post(f"/api/assess/{rid}/cancel")
            assert c.status_code == 200 and c.json()["ok"] and c.json()["cancelled_at"]
        return None  # never answer: the pending probe resolves as cancelled

    events = drive(env, rid, policy)
    st = env.wait(rid)
    assert got.is_set() and st["status"] == "cancelled" and st["cancelled_at"]
    names = [e.get("event") for e in events]
    assert "cancel_requested" in names and "probe_denied_by_operator" in names and names[-1] == "run_completed"
    assert next(e for e in events if e.get("event") == "run_completed")["data"]["status"] == "cancelled"
    assert "hypotheses_skipped" in names
    md = env.get(f"/api/runs/{rid}/report").text
    assert "Partial assessment (cancelled)" in md
    assert json.loads((env.reports / rid / "findings.json").read_text())["header"]["run_status"] == "cancelled"
    assert env.get("/api/runs").json()[0]["status"] in ("cancelled", "complete")


def test_concurrent_runs_against_different_targets(env, tmp_path):
    with demo_app(tmp_path) as other:
        scope2 = write_demo_scope(tmp_path, int(other.base.rsplit(":", 1)[1]), name="other.json")
        a = env.post("/api/assess", json={"target": env.demo.base}).json()
        b = env.post("/api/assess", json={"target": other.base, "scope_path": str(scope2)}).json()
        assert "warning" not in b
        sa, sb = env.wait(a["run_id"]), env.wait(b["run_id"])
        assert sa["status"] == sb["status"] == "complete"
        da = env.get(f"/api/runs/{a['run_id']}").json()
        db = env.get(f"/api/runs/{b['run_id']}").json()
        assert da["findings"]["header"]["target"] == env.demo.base and db["findings"]["header"]["target"] == other.base
        assert len(da["findings"]["findings"]) == len(db["findings"]["findings"]) == 4
        assert any(line.startswith("GET /") for line in other.requests())  # the second app really was assessed
