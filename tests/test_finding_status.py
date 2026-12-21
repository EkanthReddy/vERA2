"""M6 (Q1): finding status open | fixed, Verified Fixed subsection,
finding_regression."""

from __future__ import annotations

import json
import re

import pytest
from typer.testing import CliRunner

from tests.report_support import finding, write_run
from vera.audit import read_records
from vera.cli import app as cli
from vera.contracts import Finding
from vera.report.builder import build_report, without_generated_at


def _section(md, start, end):
    return md[md.index(start): md.index(end)]


def test_model_defaults_and_fields():
    f = finding("VERA-SQLI-001")
    assert f.status == "open" and f.fixed_at is None and f.fixed_by_retest_at is None
    assert {"status", "fixed_at", "fixed_by_retest_at"} <= set(Finding.model_fields)


def _fixed(fid, **kw):
    from datetime import datetime, timezone

    t = datetime(2026, 12, 22, 9, 0, 0, tzinfo=timezone.utc)
    return finding(fid, reverified=False, **kw).model_copy(update={"status": "fixed", "fixed_at": t, "fixed_by_retest_at": t})


@pytest.fixture
def mixed(tmp_path):
    return write_run(tmp_path, findings=[finding("VERA-SQLI-001"), _fixed("VERA-XSS-REFLECT-001"), finding("VERA-AUTHZ-001"),
                                         _fixed("VERA-TRAVERSAL-001")],
                     hardening=[finding("VERA-CONFIG-001")])


def test_status_column_and_summary_counts(mixed):
    md = build_report(*mixed)
    table = _section(md, "## Confirmed Findings", "## Finding Details")
    assert "| ID | Title | Severity | Confidence | Status | Endpoint |" in table
    rows = {m.group(1): m.group(2) for m in re.finditer(r"^\| (VERA-[A-Z-]+-\d+) \|.*?\| (open|fixed) \|", table, re.M)}
    assert rows == {"VERA-AUTHZ-001": "open", "VERA-SQLI-001": "open", "VERA-TRAVERSAL-001": "fixed", "VERA-XSS-REFLECT-001": "fixed"}
    assert "- **Status:** Confirmed: 4 (open: 2, fixed: 2)" in md
    assert list(rows.values()).count("open") == 2 and list(rows.values()).count("fixed") == 2
    assert "VERA-CONFIG-001" not in table  # still never in the confirmed table


def test_verified_fixed_subsection_holds_only_fixed(mixed):
    md = build_report(*mixed)
    details = _section(md, "## Finding Details", "## Hardening Recommendations")
    open_part, fixed_part = details.split("### Verified Fixed")
    assert re.findall(r"(?m)^### (VERA-\S+)", open_part) == ["VERA-AUTHZ-001", "VERA-SQLI-001"]
    assert re.findall(r"(?m)^#### (VERA-\S+)", fixed_part) == ["VERA-TRAVERSAL-001", "VERA-XSS-REFLECT-001"]
    assert "**Status:** fixed (verified by retest 2026-12-22T09:00:00" in fixed_part
    assert "Independently re-verified: no — NOT reproduced" in fixed_part
    for block in ("**What is wrong**", "**Evidence**", "**How to verify the fix**"):
        assert fixed_part.count(block) == 2
    assert md.index("### Verified Fixed") < md.index("## Hardening Recommendations")


def test_no_subsection_without_fixed_findings(tmp_path):
    md = build_report(*write_run(tmp_path, findings=[finding("VERA-SQLI-001")]))
    assert "Verified Fixed" not in md and "Confirmed: 1 (open: 1, fixed: 0)" in md


def test_all_fixed(tmp_path):
    md = build_report(*write_run(tmp_path, findings=[_fixed("VERA-SQLI-001")]))
    assert "No open findings: every confirmed finding has been verified fixed." in md and "### Verified Fixed" in md


def test_idempotent_with_fixed_findings(mixed):
    a, b = build_report(*mixed), build_report(*mixed)
    assert without_generated_at(a) == without_generated_at(b)
    ja = json.loads(build_report(*mixed, format="json"))
    assert {r["id"]: r["status"] for r in ja["confirmed_findings"]}["VERA-XSS-REFLECT-001"] == "fixed"
    assert ja["summary"]["open"] == 2 and ja["summary"]["fixed"] == 2


# --------------------------------------------------------------------------- #
# live transitions through vera retest
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def demo_run(tmp_path_factory):
    pytest.importorskip("openjarvis")
    from tests.demo_support import demo_app, pipeline_env, write_demo_scope
    from vera.pipeline import run_assessment

    tmp = tmp_path_factory.mktemp("status")
    with pipeline_env(), demo_app(tmp) as app:
        scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        app.result = run_assessment(scope, app.base, engine="scripted", out_dir=tmp / "out")
        yield app


def _f(run, fid):
    doc = json.loads((run.findings_path).read_text())
    return next(f for s in ("findings", "hardening") for f in doc[s] if f["id"] == fid)


def test_retest_marks_fixed_then_regression_reopens(demo_run):
    res = demo_run.result
    fp = str(res.findings_path)
    retest = lambda: CliRunner().invoke(cli, ["retest", "VERA-XSS-REFLECT-001", "--from", fp])  # noqa: E731
    assert _f(res, "VERA-XSS-REFLECT-001")["status"] == "open"
    demo_run.fix("xss")
    try:
        assert retest().exit_code == 3
    finally:
        demo_run.fix()
    f = _f(res, "VERA-XSS-REFLECT-001")
    assert f["status"] == "fixed" and f["fixed_by_retest_at"] and f["fixed_at"] == f["fixed_by_retest_at"]
    md = res.report_path.read_text()
    assert "### Verified Fixed" in md and "Confirmed: 4 (open: 3, fixed: 1)" in md
    assert not [r for r in read_records(res.audit_path) if r["event"] == "finding_regression"]

    assert retest().exit_code == 0  # the flaw is back
    f = _f(res, "VERA-XSS-REFLECT-001")
    assert f["status"] == "open" and f["fixed_at"] is None and f["fixed_by_retest_at"] is None
    (reg,) = [r for r in read_records(res.audit_path) if r["event"] == "finding_regression"]
    assert reg["payload"]["finding_id"] == "VERA-XSS-REFLECT-001" and reg["payload"]["fixed_by_retest_at"]
    retests = [r["payload"] for r in read_records(res.audit_path) if r["event"] == "retest"]
    assert [(r["status_before"], r["status_after"]) for r in retests] == [("open", "fixed"), ("fixed", "open")]
    md = res.report_path.read_text()
    assert "Verified Fixed" not in md and "Confirmed: 4 (open: 4, fixed: 0)" in md
    assert retest().exit_code == 0  # open -> open: no second regression event
    assert len([r for r in read_records(res.audit_path) if r["event"] == "finding_regression"]) == 1
