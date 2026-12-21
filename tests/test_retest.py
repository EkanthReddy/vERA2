"""M5: `vera retest <id>` — LIVE, one finding's probe only, fresh canary."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest
from typer.testing import CliRunner

pytest.importorskip("openjarvis")

from tests.conftest import TEST_AUDIT, TEST_AUDIT_B64, TEST_SECRET_B64
from tests.demo_support import demo_app, pipeline_env, write_demo_scope
from vera.audit import read_records, verify
from vera.cli import app as cli
from vera.tokens import AuthDecision

REPO = Path(__file__).resolve().parents[1]
CANARY_RE = re.compile(r"vera-canary-7f3a(?:-[0-9a-f]+)?")


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("retest")
    with pipeline_env(), demo_app(tmp) as app:
        from vera.pipeline import run_assessment

        scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        app.result = run_assessment(scope, app.base, engine="scripted", out_dir=tmp / "out")
        yield app


@pytest.fixture
def run(demo, tmp_path):
    """A private copy of the assessed run (findings, coverage, audit chain, head)."""
    demo.fix()
    dst = tmp_path / "vera-reports" / demo.result.run_id
    shutil.copytree(demo.result.out_dir, dst)
    yield dst
    demo.fix()


def retest(run_dir, fid, *extra):
    return CliRunner().invoke(cli, ["retest", fid, "--from", str(run_dir / "findings.json"), *extra])


def finding(run_dir, fid):
    doc = json.loads((run_dir / "findings.json").read_text())
    return next(f for s in ("findings", "hardening", "unverified") for f in doc[s] if f["id"] == fid)


def new_records(run_dir, event=None):
    recs = read_records(run_dir / "audit.jsonl")
    start = max(r["seq"] for r in recs if r["event"] == "retest_started")
    out = [r for r in recs if r["seq"] >= start]
    return [r for r in out if r["event"] == event] if event else out


def test_still_present_finding_reproduces_exit_0(run):
    r = retest(run, "VERA-XSS-REFLECT-001")
    assert r.exit_code == 0, r.output
    assert "REPRODUCED" in r.output
    ev = finding(run, "VERA-XSS-REFLECT-001")["evidence"]
    assert ev["reverified"] is True
    assert re.match(r"reproduced on \d{4}-\d\d-\d\dT\d\d:\d\dZ with fresh canary vera-canary-7f3a-[0-9a-f]+",
                    ev["reverify_observation"])
    (rec,) = new_records(run, "retest")
    assert rec["payload"]["finding_id"] == "VERA-XSS-REFLECT-001" and rec["payload"]["outcome"] == "reproduced"
    assert rec["payload"]["token_id"].startswith("tok_")
    v = verify(run / "audit.jsonl", key=TEST_AUDIT)
    assert v["ok"]
    hdr = json.loads((run / "findings.json").read_text())["header"]
    assert hdr["audit_records"] == v["records"] and hdr["audit_last_hash"] == v["last_hash"]


def test_fixed_finding_not_reproduced_exit_3(demo, run):
    demo.fix("xss")
    r = retest(run, "VERA-XSS-REFLECT-001")
    assert r.exit_code == 3, r.output
    assert "NOT REPRODUCED" in r.output
    ev = finding(run, "VERA-XSS-REFLECT-001")["evidence"]
    assert ev["reverified"] is False
    assert ev["reverify_observation"].startswith("not reproduced on ")
    assert "may have been fixed or the environment changed" in ev["reverify_observation"]
    (rec,) = new_records(run, "retest")
    assert rec["payload"]["outcome"] == "not_reproduced"


def test_non_canary_probe_retest(demo, run):
    assert retest(run, "VERA-SQLI-001").exit_code == 0
    demo.fix("sqli")
    r = retest(run, "VERA-SQLI-001")
    assert r.exit_code == 3, r.output
    assert finding(run, "VERA-SQLI-001")["evidence"]["reverified"] is False


def _canaries(recs):
    out = set()
    for r in recs:
        if r["event"] == "probe_call" and r["payload"].get("outcome") == "sent":
            out |= {v for _, v in parse_qsl(urlsplit(r["payload"]["endpoint"]).query) if CANARY_RE.search(v)}
    return {CANARY_RE.search(c).group(0) for c in out}


def test_fresh_canary_differs_from_original(run):
    original = _canaries(read_records(run / "audit.jsonl"))
    assert original  # the assessment's own probe + verifier canaries
    assert retest(run, "VERA-XSS-REFLECT-001").exit_code == 0
    first = _canaries(new_records(run))
    assert len(first) == 1 and not (first & original)
    assert next(iter(first)) in finding(run, "VERA-XSS-REFLECT-001")["evidence"]["reverify_observation"]
    assert retest(run, "VERA-XSS-REFLECT-001").exit_code == 0
    second = _canaries(new_records(run))
    assert len(second) == 1 and not (second & (original | first))


def test_retest_sends_only_this_findings_probe(run):
    before = read_records(run / "audit.jsonl")
    assert retest(run, "VERA-TRAVERSAL-001").exit_code == 0
    recs = new_records(run)
    calls = [r for r in recs if r["event"] == "tool_call"]
    assert len(calls) == 1
    assert calls[0]["payload"]["tool"] == "independent_retest"
    assert calls[0]["payload"]["args"] == {"finding_id": "VERA-TRAVERSAL-001"}
    assert calls[0]["payload"]["actor"] == "vera_verifier"
    probes = [r for r in recs if r["event"] == "probe_call"]
    assert probes and all(r["payload"]["tool"] == "independent_retest" for r in probes)  # sent under the retest tool
    assert all(urlsplit(r["payload"]["endpoint"]).path == "/files" for r in probes)
    assert all(r["payload"]["method"] == "GET" for r in probes)
    assert "candidate_emitted" not in {r["event"] for r in recs}  # no new candidates, no pipeline
    assert len(read_records(run / "audit.jsonl")) > len(before)


def test_retest_preserves_other_findings(run):
    before = json.loads((run / "findings.json").read_text())
    cov_before = (run / "coverage.json").read_bytes()
    assert retest(run, "VERA-AUTHZ-001").exit_code == 0
    after = json.loads((run / "findings.json").read_text())
    for k in ("audit_records", "audit_last_hash"):
        before["header"].pop(k)
        after["header"].pop(k)
    for doc in (before, after):
        f = next(x for x in doc["findings"] if x["id"] == "VERA-AUTHZ-001")
        f["evidence"].pop("reverify_observation")
    assert before == after
    assert (run / "coverage.json").read_bytes() == cov_before


def test_retest_rerenders_report(run):
    assert not (run / "report.md").read_text().count("with fresh canary")
    assert retest(run, "VERA-XSS-REFLECT-001").exit_code == 0
    md = (run / "report.md").read_text()
    assert "Independently re-verified: yes — reproduced on " in md and "with fresh canary vera-canary-7f3a-" in md


def test_retest_works_from_files_in_a_new_process(run):
    """No live pipeline: a brand-new process with only the run folder + keys."""
    env = {**{k: v for k, v in os.environ.items() if not k.startswith("VERA_")},
           "VERA_SECRET_KEY": TEST_SECRET_B64, "VERA_AUDIT_KEY": TEST_AUDIT_B64, "PYTHONPATH": str(REPO)}
    for v in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        env.pop(v, None)
    vera = Path(sys.executable).with_name("vera")
    p = subprocess.run([str(vera), "retest", "VERA-SQLI-001", "--reports", str(run.parent)], env=env,
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "VERA-SQLI-001: REPRODUCED" in p.stdout


def test_unknown_finding_exit_2(run):
    r = retest(run, "VERA-SQLI-099")
    assert r.exit_code == 2 and "not in this run's findings.json" in r.output
    assert "Traceback" not in r.output


def test_revoked_token_exit_2(run, monkeypatch):
    from vera.tokens import MemoryTokenStore

    before = (run / "findings.json").read_bytes()
    monkeypatch.setattr(MemoryTokenStore, "check", lambda self, token, role: AuthDecision(False, "tok_revoked", "revoked"))
    r = retest(run, "VERA-XSS-REFLECT-001")
    assert r.exit_code == 2, r.output
    assert "retest failed" in r.output
    assert (run / "findings.json").read_bytes() == before
    refused = [x for x in new_records(run) if x["event"] == "auth_refused"]
    assert refused and refused[0]["payload"]["reason"] == "revoked"
    assert not [x for x in new_records(run) if x["event"] == "probe_call"]


def test_probe_cannot_start_exit_2(run, monkeypatch):
    import contextlib

    import vera.pipeline as P

    @contextlib.contextmanager
    def broken(toolbox):
        raise P.PipelineError("the in-process vERA probe did not start")
        yield  # pragma: no cover

    monkeypatch.setattr(P, "_probe_server", broken)
    r = retest(run, "VERA-XSS-REFLECT-001")
    assert r.exit_code == 2 and "probe did not start" in r.output


def test_tampered_probe_in_findings_is_refused(run):
    doc = json.loads((run / "findings.json").read_text())
    f = next(x for x in doc["findings"] if x["id"] == "VERA-XSS-REFLECT-001")
    f["probe"]["args"]["endpoint"] = "/admin"
    (run / "findings.json").write_text(json.dumps(doc))
    r = retest(run, "VERA-XSS-REFLECT-001")
    assert r.exit_code == 2 and "differs from the audit chain" in r.output


def test_changed_scope_is_refused(run, demo, tmp_path):
    other = write_demo_scope(tmp_path, int(demo.base.rsplit(":", 1)[1]), name="other.json", max_requests=499)
    r = retest(run, "VERA-XSS-REFLECT-001", "--scope", str(other))
    assert r.exit_code == 2 and "scope manifest changed" in r.output
