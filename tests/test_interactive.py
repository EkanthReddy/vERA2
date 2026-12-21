"""M6: interactive mode — a confirmer before every confirming probe.
CLI (stdin) and API (SSE probe_request + POST confirm, timeout -> deny)."""

from __future__ import annotations

import io
import json
import threading
import time

import pytest
from typer.testing import CliRunner

pytest.importorskip("openjarvis")

from tests.api_support import drive, running_api
from tests.demo_support import demo_app, pipeline_env, write_demo_scope
from vera.audit import read_records
from vera.cli import app as cli
from vera.interactive import ApiConfirmer, ConfirmError, RunControl, cli_confirmer

TOTAL_PROBES = 18  # scripted playbook against the demo app


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("interactive")
    with pipeline_env(), demo_app(tmp) as app:
        app.scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        app.tmp = tmp
        yield app


def _run_dir(root):
    return next(p for p in root.iterdir() if p.is_dir())


def _events(run, name):
    return [r for r in read_records(run / "audit.jsonl") if r["event"] == name]


# --------------------------------------------------------------------------- #
# confirmer units
# --------------------------------------------------------------------------- #


def test_cli_confirmer_answers():
    req = {"tool": "confirm_reflection", "method": "GET", "endpoint": "/search", "params": {"param": "q"}}
    for text, want in (("y\n", "allow"), ("YES\n", "allow"), ("n\n", "deny"), ("\n", "deny"), ("", "deny"), ("maybe\n", "deny")):
        err = io.StringIO()
        assert cli_confirmer(req, stdin=io.StringIO(text), stderr=err) == want
        assert "Probe confirm_reflection GET /search (param=q) — allow? [y/N]" in err.getvalue()


def test_cli_confirmer_times_out_on_a_real_pipe():
    import os

    r, w = os.pipe()  # nothing is ever written: the prompt must time out, not hang
    try:
        t0 = time.monotonic()
        with os.fdopen(r) as rf:
            got = cli_confirmer({"tool": "confirm_reflection", "endpoint": "/"}, stdin=rf, stderr=io.StringIO(), timeout_s=0.3)
        assert got == "timeout" and 0.25 <= time.monotonic() - t0 < 2
    finally:
        os.close(w)


def test_api_confirmer_timeout_and_errors():
    c = ApiConfirmer("run_unit", timeout_s=0.3)
    t0 = time.monotonic()
    assert c({"probe_id": "prb_a"}) == "timeout"
    assert 0.25 <= time.monotonic() - t0 < 2
    with pytest.raises(ConfirmError) as e:
        c.decide("prb_a", "allow")  # already decided (by the timeout)
    assert e.value.status == 409
    with pytest.raises(ConfirmError) as e:
        c.decide("prb_zzz", "allow")
    assert e.value.status == 404
    ctl = RunControl()
    c2 = ApiConfirmer("run_unit2", timeout_s=30, control=ctl)
    threading.Timer(0.2, ctl.cancel).start()
    assert c2({"probe_id": "prb_b"}) == "cancelled"


# --------------------------------------------------------------------------- #
# CLI interactive
# --------------------------------------------------------------------------- #


def _cli(demo, out, answers):
    return CliRunner().invoke(cli, ["assess", "--target", demo.base, "--scope", str(demo.scope), "--engine", "scripted",
                                    "--mode", "interactive", "--out", str(out)], input=answers)


def test_cli_allow_all(demo, tmp_path):
    r = _cli(demo, tmp_path, "y\n" * TOTAL_PROBES)
    assert r.exit_code == 0, r.output
    assert r.stderr.count("allow? [y/N]") == TOTAL_PROBES
    assert "reserved for M6" not in r.stderr  # the M5 placeholder warning is gone
    run = _run_dir(tmp_path)
    assert len(_events(run, "probe_allowed_by_operator")) == TOTAL_PROBES and not _events(run, "probe_denied_by_operator")
    doc = json.loads((run / "findings.json").read_text())
    assert doc["header"]["mode"] == "interactive" and len(doc["findings"]) == 4


def test_cli_deny_skips_and_audits(demo, tmp_path):
    # first prompt is reflection on /files; deny it, then deny all three /search?q probes
    answers = ["n"] + ["y"] * 5 + ["n", "n", "n"] + ["y"] * 20
    before = len(demo.requests())
    r = _cli(demo, tmp_path, "\n".join(answers) + "\n")
    assert r.exit_code == 0, r.output
    run = _run_dir(tmp_path)
    denied = _events(run, "probe_denied_by_operator")
    assert [(d["payload"]["tool"], d["payload"]["args"]["endpoint"], d["payload"]["args"].get("param")) for d in denied] == [
        ("confirm_reflection", "/files", "name"),
        ("confirm_reflection", "/search", "q"),
        ("confirm_injection_susceptibility", "/search", "q"),
        ("confirm_path_traversal", "/search", "q")]
    assert all(d["payload"]["decision"] == "deny" for d in denied)
    calls = [(c["payload"]["tool"], c["payload"]["args"].get("endpoint"), c["payload"]["args"].get("param"))
             for c in _events(run, "tool_call")]
    assert ("confirm_reflection", "/search", "q") not in calls  # a denied probe never ran
    probe_marks = ("q=vera", "q=%27", "q=..")  # canary / base value / quote / traversal on q (the crawl's q=shoes is fine)
    assert not any(m in w for w in demo.requests()[before:] for m in probe_marks)
    cov = json.loads((run / "coverage.json").read_text())
    blocked = [(b["reason"], b["target"]) for b in cov["blocked"] if b["reason"] == "operator_denied"]
    assert blocked == [("operator_denied", "reflection GET /files param=name"),
                       ("operator_denied", "reflection GET /search param=q"),
                       ("operator_denied", "injection_susceptibility GET /search param=q marker=quote"),
                       ("operator_denied", "path_traversal GET /search param=q")]
    assert "reflection GET /search param=q" not in cov["tested"]  # tested = allowed probes only
    assert "reflection GET /search param=lang" in cov["tested"]
    ids = {f["id"] for f in json.loads((run / "findings.json").read_text())["findings"]}
    assert "VERA-XSS-REFLECT-001" not in ids and "VERA-SQLI-001" in ids
    md = (run / "report.md").read_text()
    assert "`operator_denied`" in md and "denied by the operator (interactive mode)" in md


def test_voice_never_runs_interactive(demo, tmp_path):
    from vera.pipeline import PipelineError, run_assessment

    r = CliRunner().invoke(cli, ["jarvis", f"run a security check on {demo.base}", "--scope", str(demo.scope),
                                 "--engine", "scripted", "--mode", "interactive", "--out", str(tmp_path)])
    assert r.exit_code == 2 and "allowlist-only" in r.output
    with pytest.raises(PipelineError, match="voice front door is allowlist-only"):
        run_assessment(demo.scope, demo.base, engine="scripted", mode="interactive", out_dir=tmp_path,
                       front_door="jarvis", confirmer=lambda req: True)
    with pytest.raises(PipelineError, match="needs an operator confirmer"):
        run_assessment(demo.scope, demo.base, engine="scripted", mode="interactive", out_dir=tmp_path)
    assert not any(tmp_path.iterdir())


# --------------------------------------------------------------------------- #
# API interactive
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def api(demo):
    with pipeline_env(), running_api(demo.tmp / "api", demo.scope, interactive_timeout=0.5) as a:
        yield a


def test_api_allow_and_deny_via_confirm(api, demo):
    rid = api.post("/api/assess", json={"target": demo.base, "mode": "interactive"}).json()["run_id"]
    asked = []

    def policy(req):
        asked.append(req)
        return "deny" if req["tool"] == "confirm_authz_boundary" else "allow"

    events = drive(api, rid, policy)
    st = api.wait(rid)
    assert st["status"] == "complete"
    assert len(asked) == TOTAL_PROBES
    req = asked[0]
    assert {"probe_id", "run_id", "tool", "endpoint", "method", "params", "agent", "requested_at", "expires_at"} <= set(req)
    assert req["run_id"] == rid and req["agent"].startswith("vera_h_")
    run = api.reports / rid
    denied = _events(run, "probe_denied_by_operator")
    assert len(denied) == 5 and {d["payload"]["tool"] for d in denied} == {"confirm_authz_boundary"}
    assert len(_events(run, "probe_allowed_by_operator")) == TOTAL_PROBES - 5
    assert "probe_request" not in {r["event"] for r in read_records(run / "audit.jsonl")}  # SSE-only, never chained
    assert "probe_request" in {e.get("event") for e in events}
    d = api.get(f"/api/runs/{rid}").json()
    assert "VERA-AUTHZ-001" not in {f["id"] for f in d["findings"]["findings"]}
    assert sum(1 for b in d["coverage"]["blocked"] if b["reason"] == "operator_denied") == 5
    assert not any(t.startswith("authz_boundary") for t in d["coverage"]["tested"])


def test_api_timeout_denies(api, demo):
    rid = api.post("/api/assess", json={"target": demo.base, "mode": "interactive"}).json()["run_id"]
    first = []

    def policy(req):
        if not first:
            first.append(req["probe_id"])
            return None  # never answered: must time out (0.5 s) and deny
        return "allow"

    drive(api, rid, policy)
    assert api.wait(rid)["status"] == "complete"
    (d,) = _events(api.reports / rid, "probe_denied_by_operator")
    assert d["payload"]["probe_id"] == first[0] and d["payload"]["decision"] == "timeout"
    late = api.post(f"/api/assess/{rid}/confirm", json={"probe_id": first[0], "decision": "allow"})
    assert late.status_code == 409 and "timeout" in late.json()["message"]  # the timeout already decided it


def test_confirm_unknown_and_already_decided(api, demo):
    rid = api.post("/api/assess", json={"target": demo.base, "mode": "interactive"}).json()["run_id"]
    checked = []

    def policy(req):
        if not checked:
            assert api.post(f"/api/assess/{rid}/confirm", json={"probe_id": "prb_nope", "decision": "allow"}).status_code == 404
            ok = api.post(f"/api/assess/{rid}/confirm", json={"probe_id": req["probe_id"], "decision": "allow"})
            assert ok.status_code == 200 and ok.json() == {"ok": True, "probe_id": req["probe_id"], "decision_recorded": "allow"}
            again = api.post(f"/api/assess/{rid}/confirm", json={"probe_id": req["probe_id"], "decision": "deny"})
            assert again.status_code == 409 and again.json()["error"] == "already_decided"
            bad = api.post(f"/api/assess/{rid}/confirm", json={"probe_id": req["probe_id"], "decision": "maybe"})
            assert bad.status_code == 422
            checked.append(True)
            return None  # already decided above
        return "allow"

    drive(api, rid, policy)
    assert checked and api.wait(rid)["status"] == "complete"
    allowlist = api.post("/api/assess", json={"target": demo.base}).json()["run_id"]
    r = api.post(f"/api/assess/{allowlist}/confirm", json={"probe_id": "prb_x", "decision": "allow"})
    assert r.status_code == 409 and r.json()["error"] == "not_interactive"
    api.wait(allowlist)


def test_concurrent_interactive_runs_no_cross_talk(api, demo):
    a = api.post("/api/assess", json={"target": demo.base, "mode": "interactive"}).json()["run_id"]
    b = api.post("/api/assess", json={"target": demo.base, "mode": "interactive"}).json()["run_id"]
    crossed = []

    def policy_for(this, other):
        def policy(req):
            assert req["run_id"] == this
            if not crossed:  # a probe id of one run is unknown to the other
                r = api.post(f"/api/assess/{other}/confirm", json={"probe_id": req["probe_id"], "decision": "allow"})
                crossed.append(r.status_code)
            return "deny" if this == b else "allow"
        return policy

    ta = threading.Thread(target=drive, args=(api, a, policy_for(a, b)))
    ta.start()
    drive(api, b, policy_for(b, a))
    ta.join(timeout=120)
    assert api.wait(a)["status"] == api.wait(b)["status"] == "complete"
    assert crossed and set(crossed) == {404}
    ra, rb = api.reports / a, api.reports / b
    assert len(_events(ra, "probe_allowed_by_operator")) == TOTAL_PROBES and not _events(ra, "probe_denied_by_operator")
    assert len(_events(rb, "probe_denied_by_operator")) == TOTAL_PROBES and not _events(rb, "probe_allowed_by_operator")
    assert len(json.loads((ra / "findings.json").read_text())["findings"]) == 4
    assert json.loads((rb / "findings.json").read_text())["findings"] == []
