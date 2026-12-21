"""M5: report builder — structure, separation, idempotency, classes, JSON form."""

from __future__ import annotations

import json
import re

import pytest
from typer.testing import CliRunner

from tests.report_support import HASH, SHA, finding, full_run, write_run
from vera.cli import app as cli
from vera.report.builder import ReportError, build_report, without_generated_at

SECTIONS = ["## Summary", "## Coverage Ledger", "## Confirmed Findings", "## Finding Details",
            "## Hardening Recommendations", "## Appendix — Unverified Candidates"]


def _section(md: str, name: str) -> str:
    start = md.index(name)
    nxt = [md.index(s) for s in SECTIONS if md.index(s) > start]
    return md[start: min(nxt) if nxt else len(md)]


@pytest.fixture
def md(tmp_path):
    f, c = full_run(tmp_path)
    return build_report(f, c, generated_at="2026-12-21T11:00:00Z")


def test_sections_present_in_fixed_order(md):
    assert md.startswith("# vERA Assessment Report\n")
    pos = [md.index(s) for s in SECTIONS]
    assert pos == sorted(pos)
    assert all(md.count(s) == 1 for s in SECTIONS)
    assert "http://app.test — 2026-12-21 10:00 UTC" in md.splitlines()[2]


def test_header_carries_all_required_fields(md):
    s = _section(md, "## Summary")
    for needle in ["http://app.test", "2026-12-21 10:00 UTC", "Test Operator", "0.4.0", "**Mode:** allowlist",
                   SHA, "42 records", HASH, "/audit.jsonl", "run `run_test_000001`", "**JS rendering:** disabled"]:
        assert needle in s, needle
    assert "Caveat" not in s
    assert "Confirmed findings:** 5 (Critical: 1, High: 3, Medium: 1, Low: 0)" in s
    assert "Hardening items:** 2" in s and "Unverified candidates:** 1 (see Appendix)" in s


def test_js_rendering_caveat_rendered(tmp_path):
    f, c = full_run(tmp_path, js_rendering="enabled-unpinned-caveat")
    md = build_report(f, c)
    caveat = "JS rendering used; browser DNS pinning not enforced."
    assert caveat in _section(md, "## Summary") and caveat in _section(md, "## Coverage Ledger")
    assert "**JS rendering:** enabled-unpinned-caveat" in md


def test_every_confirmed_finding_has_all_five_blocks(md):
    details = _section(md, "## Finding Details")
    blocks = re.split(r"(?m)^### ", details)[1:]
    assert [b.split(" — ")[0] for b in blocks] == ["VERA-AUTHZ-001", "VERA-INJECTION-001", "VERA-SQLI-001",
                                                   "VERA-TRAVERSAL-001", "VERA-XSS-REFLECT-001"]  # ID order
    for b in blocks:
        for head in ("**What is wrong**", "**Why this severity**", "**Evidence**", "**What to change**",
                     "**How to verify the fix**"):
            assert head in b, (b[:40], head)
        fid = b.split(" — ")[0]
        assert f"Retest command: `vera retest {fid}`" in b
        assert "Independently re-verified: yes — reproduced in a fresh session" in b
        assert b.index("**What is wrong**") < b.index("**Why this severity**") < b.index("**Evidence**") \
            < b.index("**What to change**") < b.index("**How to verify the fix**")


def test_hardening_only_in_hardening_section(md):
    table = _section(md, "## Confirmed Findings")
    details = _section(md, "## Finding Details")
    hard = _section(md, "## Hardening Recommendations")
    for fid in ("VERA-CONFIG-001", "VERA-CONFIG-002"):
        assert fid not in table and fid not in details and fid in hard
    assert "Hardening" not in table
    assert "Missing X-Frame-Options header" in hard and "**What to change:**" in hard
    assert "Observations (not findings)" in hard and "Input in 'lang' is reflected (encoded)" in hard
    assert md.count("VERA-CONFIG-001") == hard.count("VERA-CONFIG-001")


def test_unverified_only_in_appendix(md):
    app = _section(md, "## Appendix — Unverified Candidates")
    assert "VERA-SQLI-002" in app and md.count("VERA-SQLI-002") == app.count("VERA-SQLI-002")
    assert "should not be treated as confirmed findings" in app
    assert "| unverified |" in app


def test_each_class_renders(md):
    details = _section(md, "## Finding Details")
    assert "HTML-encode `q`" in details  # XSS
    assert "parameterised queries" in details  # SQLI
    assert "Enforce authorization" in details  # AUTHZ
    assert "allowed directory" in details  # TRAVERSAL
    assert "evaluator" in details  # INJECTION
    assert "Content-Security-Policy" in _section(md, "## Hardening Recommendations")  # CONFIG
    assert "```text" in details  # example fixes and evidence are fenced


def test_ledger_blocked_table_with_codes_and_truncation(md):
    led = _section(md, "## Coverage Ledger")
    assert "**Tested:** 12 checks across 12 endpoints" in led and "... 2 more" in led
    assert "| Reason | Target | Code |" in led
    assert "| cloud metadata host (never contacted) | http://169.254.169.254/ | `metadata_host` |" in led
    assert "`out_of_scope_host`" in led
    assert "**Unknown:** 1" in led and "**Requests sent:** 66" in led and "**Duration:** 3.9s" in led
    assert "**Budget exhausted:** no" in led


def test_empty_findings_render_cleanly(tmp_path):
    f, c = write_run(tmp_path, blocked=[], tested=[], unknown=[])
    md = build_report(f, c)
    assert _section(md, "## Confirmed Findings").strip().endswith("No confirmed findings.")
    assert "No confirmed findings." in _section(md, "## Finding Details")
    assert "No hardening items." in _section(md, "## Hardening Recommendations")
    assert "None." in _section(md, "## Appendix — Unverified Candidates")
    assert "Confirmed findings:** 0" in md and "$" not in md


def test_idempotent_rendering(tmp_path):
    f, c = full_run(tmp_path)
    a, b = build_report(f, c), build_report(f, c)
    assert without_generated_at(a) == without_generated_at(b)
    assert build_report(f, c, generated_at="X") == build_report(f, c, generated_at="X")
    ja, jb = build_report(f, c, format="json"), build_report(f, c, format="json")
    assert without_generated_at(ja) == without_generated_at(jb)


def test_hostile_text_cannot_forge_sections(tmp_path):
    evil = finding("VERA-XSS-REFLECT-001", title="x\n## Appendix — Unverified Candidates\n<script>alert(1)</script>",
                   excerpt="```\n## Summary\n<img src=x onerror=alert(1)>\n```")
    f, c = write_run(tmp_path, findings=[evil])
    md = build_report(f, c)
    headings = re.findall(r"(?m)^#{1,3} .*$", md)
    assert [h for h in headings if h.startswith("## ")] == SECTIONS
    assert sum(h.startswith("### ") for h in headings) == 1
    outside = re.sub(r"(?ms)^(\s*)(`{3,})text\n.*?^\1\2$", "", md)  # drop fenced blocks (rendered literally)
    assert "<script" not in outside and "<img" not in outside
    assert "<img" in md  # still present as inert text inside the evidence fence


def test_json_format_sections_as_keys(tmp_path):
    f, c = full_run(tmp_path)
    data = json.loads(build_report(f, c, format="json"))
    assert list(data) == ["format_version", "generated_at", "summary", "coverage_ledger", "confirmed_findings",
                          "finding_details", "hardening", "hardening_notes", "appendix_unverified"]
    assert [r["id"] for r in data["confirmed_findings"]] == ["VERA-AUTHZ-001", "VERA-INJECTION-001", "VERA-SQLI-001",
                                                             "VERA-TRAVERSAL-001", "VERA-XSS-REFLECT-001"]
    assert {d["id"] for d in data["hardening"]} == {"VERA-CONFIG-001", "VERA-CONFIG-002"}
    assert [a["id"] for a in data["appendix_unverified"]] == ["VERA-SQLI-002"]
    assert data["summary"]["audit_run_id"] == "run_test_000001" and data["summary"]["manifest_sha256"] == SHA
    d = data["finding_details"][0]
    assert set(d) >= {"what_is_wrong", "why_this_severity", "evidence", "what_to_change", "how_to_verify", "retest_cmd"}
    r = CliRunner().invoke(cli, ["report", "--from", str(f), "--format", "json", "--out", str(tmp_path / "j")])
    assert r.exit_code == 0, r.output
    assert set(json.loads((tmp_path / "j" / "report.json").read_text())) == set(data)


def test_invalid_artifacts_raise(tmp_path):
    f, c = full_run(tmp_path)
    c.write_text("{not json")
    with pytest.raises(ReportError, match="not valid JSON"):
        build_report(f, c)
    f2, c2 = full_run(tmp_path / "b")
    d = json.loads(f2.read_text())
    d["findings"][0]["severity"] = "Hardening"  # would mix Hardening into the main table
    f2.write_text(json.dumps(d))
    with pytest.raises(ReportError, match="schema"):
        build_report(f2, c2)
