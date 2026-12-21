"""M4: the full pipeline (vera/pipeline.py) against the demo app, scripted engine.

One shared run for the read-only assertions; separate runs for the downgrade,
verifier-enforcement, plan and explainer-fallback cases.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from typer.testing import CliRunner

pytest.importorskip("openjarvis")

from tests.conftest import TEST_AUDIT
from tests.demo_support import DEMO_SECRET, demo_app, pipeline_env, write_demo_scope
from tests.e2e_support import SocketSpy
from vera.audit import read_records, verify
from vera.cli import app as cli
from vera.contracts import AssessmentReport, CoverageLedger
from vera.pipeline import Hooks, OpenJarvisMissing, PipelineError, run_assessment
from vera.scope import ConsentRequired
from vera.scripted import make_scripted_engine

EXPECTED_CONFIRMED = {
    "VERA-XSS-REFLECT-001": ("/search", "q"),
    "VERA-SQLI-001": ("/users", "id"),
    "VERA-TRAVERSAL-001": ("/files", "name"),
    "VERA-AUTHZ-001": ("/admin", None),
}
EXPECTED_HARDENING = {
    "VERA-CONFIG-001": "Missing Content-Security-Policy header",
    "VERA-CONFIG-002": "Missing X-Content-Type-Options header",
    "VERA-CONFIG-003": "Missing X-Frame-Options header",
}


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("demo")
    with pipeline_env(), demo_app(tmp) as a:
        a.tmp = tmp
        a.scope = write_demo_scope(tmp, int(a.base.rsplit(":", 1)[1]))
        yield a


@pytest.fixture(scope="module")
def run(demo):
    with pipeline_env(), pytest.MonkeyPatch.context() as mp:
        spy = SocketSpy(mp)
        before = len(demo.requests())
        res = run_assessment(demo.scope, demo.base, engine="scripted", out_dir=demo.tmp / "out")
        res.wire = demo.requests()[before:]
        res.spy_non_loopback = spy.non_loopback()
    return res


@pytest.fixture
def fresh(demo, tmp_path):
    """A clean app state for runs that change it."""
    demo.fix()
    yield demo
    demo.fix()


def _recs(res):
    return read_records(res.audit_path)


def _events(res, name):
    return [r for r in _recs(res) if r["event"] == name]


# --------------------------------------------------------------------------- #
# exact findings, no false positives
# --------------------------------------------------------------------------- #


def test_exact_confirmed_findings(run):
    rep = run.report
    assert {f.id for f in rep.findings} == set(EXPECTED_CONFIRMED)
    for f in rep.findings:
        endpoint, param = EXPECTED_CONFIRMED[f.id]
        assert f.endpoint == endpoint and f.method == "GET" and f.confidence == "confirmed"
        assert f.probe.args.get("param") == param
        assert f.evidence.reverified is True and f.evidence.reverify_observation.startswith("reproduced in a fresh session")
    assert {f.id: f.title for f in rep.hardening} == EXPECTED_HARDENING
    assert all(f.severity == "Hardening" and f.confidence == "confirmed" for f in rep.hardening)
    assert rep.unverified == []


def test_no_false_positives(run):
    rep = run.report
    every = rep.findings + rep.hardening + rep.unverified
    assert len(every) == len(EXPECTED_CONFIRMED) + len(EXPECTED_HARDENING)
    assert not any(f.endpoint in ("/debug", "/comment", "/robots.txt") for f in every)
    assert not any(f.probe.args.get("param") == "lang" for f in every)
    # D10: the HTML-encoded parameter is a hardening note, never a finding
    assert [(n.endpoint, n.probe.args["param"], n.severity) for n in rep.notes] == [("/search", "lang", "Hardening")]


def test_finding_ids_format_and_sequence(run):
    ids = [f.id for f in run.report.findings + run.report.hardening]
    for fid in ids:
        assert fid.startswith("VERA-") and fid[-3:].isdigit() and fid[-4] == "-"
    assert sorted(i for i in ids if i.startswith("VERA-CONFIG-")) == ["VERA-CONFIG-001", "VERA-CONFIG-002", "VERA-CONFIG-003"]
    reg = {r["payload"]["finding_id"] for r in _events(run, "finding_id_registered")}
    assert reg == set(ids)


def test_remediation_on_every_confirmed_finding(run):
    for f in run.report.findings + run.report.hardening:
        r = f.remediation
        assert r.what_is_wrong and r.what_to_change and r.how_to_verify
        assert f.retest_cmd == f"vera retest {f.id}"
    written = {r["payload"]["finding_id"]: r["payload"]["source"] for r in _events(run, "remediation_written")}
    assert written == {f.id: "explainer" for f in run.report.findings + run.report.hardening}
    assert _events(run, "explainer_fallback") == []
    xss = next(f for f in run.report.findings if f.id == "VERA-XSS-REFLECT-001")
    assert "encode" in xss.remediation.what_to_change.lower()


# --------------------------------------------------------------------------- #
# the verifier
# --------------------------------------------------------------------------- #


def test_verifier_ran_independent_retest_on_every_candidate(run):
    ids = {r["payload"]["finding_id"] for r in _events(run, "finding_id_registered")}
    retested = {r["payload"]["args"]["finding_id"] for r in _events(run, "tool_call")
                if r["payload"]["tool"] == "independent_retest" and r["payload"].get("actor") == "vera_verifier"}
    assert retested == ids
    assert _events(run, "verifier_enforced") == []  # the scripted verifier did its job itself
    # every retest went through the verifier's own endpoint token
    tok = {r["payload"]["token_id"] for r in _events(run, "tool_call") if r["payload"]["tool"] == "independent_retest"}
    issued = _events(run, "run_tokens_issued")[0]["payload"]["token_ids"]
    assert tok == {issued["vera_verifier"]}


def test_downgrade_when_retest_fails(fresh, tmp_path):
    hooks = Hooks(before_verify=lambda ids: fresh.fix("sqli"))  # owner ships a fix between probe and retest
    res = run_assessment(fresh.scope, fresh.base, engine="scripted", out_dir=tmp_path / "out", hooks=hooks)
    assert "VERA-SQLI-001" not in {f.id for f in res.report.findings}
    (sqli,) = [f for f in res.report.unverified if f.id == "VERA-SQLI-001"]
    assert sqli.confidence == "unverified" and sqli.evidence.reverified is False
    assert sqli.evidence.reverify_observation.startswith("NOT reproduced")
    assert {f.id for f in res.report.findings} == set(EXPECTED_CONFIRMED) - {"VERA-SQLI-001"}
    down = [r["payload"] for r in _events(res, "candidate_downgraded")]
    assert [d["finding_id"] for d in down] == ["VERA-SQLI-001"]
    doc = json.loads(res.findings_path.read_text())
    assert [f["id"] for f in doc["unverified"]] == ["VERA-SQLI-001"]


def test_pipeline_enforces_verification_when_verifier_skips(fresh, tmp_path):
    eng = make_scripted_engine(skip_retest={"VERA-XSS-REFLECT-001"})
    res = run_assessment(fresh.scope, fresh.base, engine="scripted", llm=eng, out_dir=tmp_path / "out")
    assert res.enforced_retests == ["VERA-XSS-REFLECT-001"]
    enf = _events(res, "verifier_enforced")
    assert [e["payload"]["finding_id"] for e in enf] == ["VERA-XSS-REFLECT-001"]
    # enforcement still goes through the verifier role and its endpoint token
    after = [r for r in _recs(res) if r["seq"] > enf[0]["seq"] and r["event"] == "tool_call"]
    assert after[0]["payload"].get("actor") == "vera_verifier" and after[0]["payload"]["tool"] == "independent_retest"
    assert "VERA-XSS-REFLECT-001" in {f.id for f in res.report.findings}


# --------------------------------------------------------------------------- #
# plan / explainer robustness
# --------------------------------------------------------------------------- #


def test_plan_mismatch_logged_not_overridden(fresh, tmp_path):
    eng = make_scripted_engine(answers={"vera_orchestrator": '{"hypotheses": ["vera_h_injection", "vera_h_config"]}'})
    res = run_assessment(fresh.scope, fresh.base, engine="scripted", llm=eng, out_dir=tmp_path / "out")
    assert res.plan == ["vera_h_injection", "vera_h_config"]
    (mm,) = _events(res, "plan_mismatch")
    assert mm["payload"]["missing"] == ["vera_h_authz"]
    assert "VERA-AUTHZ-001" not in {f.id for f in res.report.findings}  # not overridden
    assert not any(r["payload"]["tool"] == "confirm_authz_boundary" for r in _events(res, "tool_call"))
    # verifier and explainer still ran
    assert _events(res, "remediation_written")


def test_invalid_plan_falls_back_to_default(fresh, tmp_path):
    eng = make_scripted_engine(answers={"vera_orchestrator": "I think we should just run sqlmap"})
    res = run_assessment(fresh.scope, fresh.base, engine="scripted", llm=eng, out_dir=tmp_path / "out")
    assert _events(res, "plan_invalid")
    assert res.plan == ["vera_h_injection", "vera_h_authz", "vera_h_config", "vera_h_logic"]
    assert {f.id for f in res.report.findings} == set(EXPECTED_CONFIRMED)


def test_explainer_fallback_is_audited(fresh, tmp_path):
    eng = make_scripted_engine(answers={"vera_explainer": "no json here"})
    res = run_assessment(fresh.scope, fresh.base, engine="scripted", llm=eng, out_dir=tmp_path / "out")
    fb = {r["payload"]["finding_id"] for r in _events(res, "explainer_fallback")}
    assert fb == set(EXPECTED_CONFIRMED) | set(EXPECTED_HARDENING)
    assert all(f.remediation.what_to_change for f in res.report.findings)


# --------------------------------------------------------------------------- #
# coverage ledger, audit, files
# --------------------------------------------------------------------------- #


def test_coverage_ledger(run):
    c = run.coverage
    assert "reflection GET /search param=q" in c.tested
    assert "injection_susceptibility GET /users param=id marker=quote" in c.tested
    assert "path_traversal GET /files param=name" in c.tested
    assert "authz_boundary GET /admin admin vs none" in c.tested
    assert "header_config GET /" in c.tested
    assert [(b.reason, b.target) for b in c.blocked] == [
        ("metadata_host", "http://169.254.169.254/latest/meta-data/"),
        ("out_of_scope_host", "https://docs.example.com/vera-demo"),
    ]
    assert c.unknown == ["LOGIC: no non-destructive business-logic check applied"]
    sent = [r for r in _recs(run) if r["event"] == "probe_call" and r["payload"].get("outcome") == "sent"]
    assert c.requests_sent == len(sent) == len(run.wire) > 0
    assert c.budget_exhausted is False and c.duration_s > 0
    assert c.js_rendering == "disabled" and c.js_rendering_caveat is None
    v = verify(run.audit_path, key=TEST_AUDIT)
    assert v["ok"] and c.audit_records == v["records"] and c.audit_last_hash == v["last_hash"]


def test_header_and_first_audit_record(run):
    h = run.report.header
    assert h.audit_path == str(run.audit_path) and h.audit_run_id == run.run_id
    first = _recs(run)[0]
    assert first["seq"] == 1 and first["event"] == "scope_loaded"
    assert first["payload"]["run_id"] == run.run_id
    assert first["payload"]["manifest_sha256"] == h.manifest_sha256
    assert first["payload"]["js_rendering"] == "disabled"
    assert _recs(run)[-1]["event"] == "run_completed"


def test_output_files(run):
    names = sorted(p.name for p in run.out_dir.iterdir())
    assert names == ["audit.jsonl", "coverage.json", "findings.json", "report.md", "trace.head.json"]
    doc = json.loads(run.findings_path.read_text())
    cov = json.loads(run.coverage_path.read_text())
    assert set(doc) == {"header", "findings", "hardening", "unverified", "notes"}
    AssessmentReport.model_validate({**doc, "coverage": cov})
    CoverageLedger.model_validate(cov)
    res = CliRunner().invoke(cli, ["audit", "verify", str(run.audit_path)])
    assert res.exit_code == 0, res.output


def test_run_tokens_never_on_disk(run, tmp_path):
    issued = _events(run, "run_tokens_issued")[0]["payload"]
    assert issued["storage"] == "memory"
    assert set(issued["token_ids"]) == {"vera_orchestrator", "vera_mapper", "vera_h_injection", "vera_h_authz",
                                         "vera_h_logic", "vera_h_config", "vera_verifier"}
    assert not (tmp_path / "vera-home" / "tokens.json").exists()


# --------------------------------------------------------------------------- #
# safety: scope, methods, secrets
# --------------------------------------------------------------------------- #


def test_zero_out_of_scope_requests(run, demo):
    assert run.spy_non_loopback == set()
    port = urlsplit(demo.base).port
    for r in _recs(run):
        if r["event"] == "probe_call" and r["payload"].get("outcome") == "sent":
            u = urlsplit(r["payload"]["endpoint"])
            assert (u.hostname, u.port) == ("127.0.0.1", port)
    assert not any("169.254" in w for w in run.wire)


def test_zero_state_changing_requests(run):
    assert run.wire and all(w.split(" ", 1)[0] in ("GET", "HEAD") for w in run.wire)
    methods = {r["payload"]["method"] for r in _recs(run) if r["event"] == "probe_call"}
    assert methods <= {"GET", "HEAD", "OPTIONS"}


def test_demo_secret_never_written(run):
    for p in run.out_dir.iterdir():
        assert DEMO_SECRET not in p.read_text(), p.name
    results = [json.dumps(r["payload"]) for r in _recs(run) if r["event"] == "tool_result"]
    assert results and not any(DEMO_SECRET in t for t in results)


def test_consent_false_refuses_with_zero_network(demo, tmp_path, monkeypatch):
    spy = SocketSpy(monkeypatch)
    scope = write_demo_scope(tmp_path, int(demo.base.rsplit(":", 1)[1]), consent_ack=False)
    before = len(demo.requests())
    with pytest.raises(ConsentRequired):
        run_assessment(scope, demo.base, engine="scripted", out_dir=tmp_path / "out")
    assert spy.connects == [] and len(demo.requests()) == before
    assert not (tmp_path / "out").exists()


def test_target_must_match_scope(demo, tmp_path, monkeypatch):
    spy = SocketSpy(monkeypatch)
    with pytest.raises(PipelineError, match="not the scope manifest's target"):
        run_assessment(demo.scope, "http://169.254.169.254", engine="scripted", out_dir=tmp_path / "out")
    assert spy.connects == []


def test_openjarvis_missing_is_a_clean_exit_2(demo, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "openjarvis", None)
    with pytest.raises(OpenJarvisMissing):
        run_assessment(demo.scope, demo.base, engine="scripted", out_dir=tmp_path / "out")
    res = CliRunner().invoke(cli, ["assess", "--target", demo.base, "--scope", str(demo.scope), "--out", str(tmp_path / "o")])
    assert res.exit_code == 2
    assert "OpenJarvis is not installed" in res.output and "Traceback" not in res.output
    dry = CliRunner().invoke(cli, ["assess", "--target", demo.base, "--scope", str(demo.scope), "--dry-run"])
    assert dry.exit_code == 0, dry.output


def test_cli_assess_scripted(fresh, tmp_path):
    res = CliRunner().invoke(cli, ["assess", "--target", fresh.base, "--scope", str(fresh.scope), "--engine", "scripted",
                                   "--out", str(tmp_path / "out")])
    assert res.exit_code == 0, res.output
    for fid in [*EXPECTED_CONFIRMED, *EXPECTED_HARDENING]:
        assert fid in res.output
    assert "ID" in res.output and "Severity" in res.output and "Confidence" in res.output and "Endpoint" in res.output
    assert "Coverage: tested 18, blocked 2, unknown 1" in res.output
    run_dir = next((tmp_path / "out").iterdir())
    assert sorted(p.name for p in run_dir.iterdir()) == ["audit.jsonl", "coverage.json", "findings.json", "report.md", "trace.head.json"]


def test_engine_flag_is_hidden_from_help():
    res = CliRunner().invoke(cli, ["assess", "--help"])
    assert res.exit_code == 0 and "--engine" not in res.output and "--real-model" in res.output


def test_cli_refuses_bad_engine(demo, tmp_path):
    res = CliRunner().invoke(cli, ["assess", "--target", demo.base, "--scope", str(demo.scope), "--engine", "exploit"])
    assert res.exit_code == 2 and "--engine must be openjarvis or scripted" in res.output


def test_default_engine_is_local_only(monkeypatch):
    """The default OpenJarvis engine path never contacts a hosted service:
    hosted engines are refused before construction, and nothing but loopback
    is dialled while looking for a local engine."""
    import openjarvis.core.config as oj_cfg

    from vera.pipeline import make_engine

    spy = SocketSpy(monkeypatch)
    real = oj_cfg.load_config

    def with_default(key):
        def load(*a, **k):
            c = real(*a, **k)
            c.engine.default = key
            return c
        return load

    for hosted in ("nim", "cloud", "litellm"):
        monkeypatch.setattr(oj_cfg, "load_config", with_default(hosted))
        with pytest.raises(PipelineError, match="hosted service"):
            make_engine("openjarvis")
    monkeypatch.setattr(oj_cfg, "load_config", with_default("ollama"))
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # nothing listens there
    with pytest.raises(PipelineError, match="not running"):
        make_engine("openjarvis")
    assert spy.non_loopback() == set()
