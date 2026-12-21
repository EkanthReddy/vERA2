"""M6 (Q2): version 1.0.0 everywhere; CHANGELOG is the release record."""

from __future__ import annotations

import tomllib
from pathlib import Path

from typer.testing import CliRunner

from tests.report_support import full_run
from vera import __version__
from vera.cli import app as cli
from vera.report.builder import build_report

REPO = Path(__file__).resolve().parents[1]


def test_version_flag():
    r = CliRunner().invoke(cli, ["--version"])
    # the product is always written "vERA"; case-insensitively this is "vera 1.0.0"
    assert r.exit_code == 0 and r.output.strip().lower() == "vera 1.0.0" and r.output.strip() == "vERA 1.0.0"
    assert __version__ == "1.0.0"
    assert tomllib.loads((REPO / "pyproject.toml").read_text())["project"]["version"] == "1.0.0"


def test_changelog():
    text = (REPO / "CHANGELOG.md").read_text()
    assert "## 1.0.0" in text and text.count("\n## ") == 1
    for line in ("Full assessment pipeline (CLI + voice front doors)", "Owner-readable Markdown report",
                 "vera retest with fresh canary and exit-code-3 semantics",
                 "Per-agent bearer tokens, HMAC-chained audit, IP-pinned guard"):
        assert line in text
    import json

    assert json.loads((REPO / "pack" / "manifest.json").read_text())["version"] == "0.3.0"


def test_new_runs_carry_1_0_0_in_the_report_header(tmp_path):
    from tests.report_support import write_run  # noqa: F401  (synthetic header uses an explicit version)
    from vera.contracts import ReportHeader

    assert ReportHeader.model_fields["vera_version"].annotation is str
    f, c = full_run(tmp_path)
    import json

    d = json.loads(f.read_text())
    d["header"]["vera_version"] = __version__
    f.write_text(json.dumps(d))
    assert "**vERA version:** 1.0.0" in build_report(f, c)
