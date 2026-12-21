"""M5 CLI surface: --version, report / retest exit codes, interactive warning."""

from __future__ import annotations

import json
import shutil

import pytest
from typer.testing import CliRunner

from tests.report_support import full_run
from vera import __version__
from vera.cli import app as cli

runner = CliRunner()


def test_version_is_current():
    """Pinned 0.4.0 in M5; M6 (Q2) bumps it to 1.0.0."""
    r = runner.invoke(cli, ["--version"])
    assert r.exit_code == 0 and r.output.strip() == "vERA 1.0.0" and __version__ == "1.0.0"
    import tomllib
    from pathlib import Path

    assert tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())["project"]["version"] == "1.0.0"


def test_report_exit_codes_and_paths(tmp_path):
    f, c = full_run(tmp_path)
    r = runner.invoke(cli, ["report", "--from", str(f), "--coverage", str(c)])
    assert r.exit_code == 0 and f"Report written: {f.parent / 'report.md'}" in r.output
    r = runner.invoke(cli, ["report", "--from", str(f), "--format", "json"])
    assert r.exit_code == 0 and (f.parent / "report.json").is_file()
    json.loads((f.parent / "report.json").read_text())
    assert runner.invoke(cli, ["report", "--from", str(f), "--format", "pdf"]).exit_code == 2
    assert runner.invoke(cli, ["report", "--from", str(tmp_path / "missing.json")]).exit_code == 2
    c.unlink()
    r = runner.invoke(cli, ["report", "--from", str(f)])
    assert r.exit_code == 2 and "coverage.json not found" in r.output


# --------------------------------------------------------------------------- #
# live: one demo run shared by the retest + interactive checks
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    pytest.importorskip("openjarvis")
    from tests.demo_support import demo_app, pipeline_env, write_demo_scope

    tmp = tmp_path_factory.mktemp("cli_m5")
    with pipeline_env(), demo_app(tmp) as app:
        app.scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        app.tmp = tmp
        yield app


def test_interactive_mode_prompts_and_succeeds(demo, tmp_path):
    """M5 pinned a placeholder warning here; M6 implements interactive mode:
    one stdin prompt per confirming probe, no warning."""
    r = runner.invoke(cli, ["assess", "--target", demo.base, "--scope", str(demo.scope), "--engine", "scripted",
                            "--mode", "interactive", "--out", str(tmp_path / "out")], input="y\n" * 18)
    assert r.exit_code == 0, r.output
    assert "reserved for M6" not in r.stderr
    assert r.stderr.count("— allow? [y/N]") == 18
    assert "VERA-SQLI-001" in r.stdout
    run = next((tmp_path / "out").iterdir())
    doc = json.loads((run / "findings.json").read_text())
    assert doc["header"]["mode"] == "interactive"
    from vera.audit import read_records

    started = next(x for x in read_records(run / "audit.jsonl") if x["event"] == "run_started")["payload"]
    assert started["mode_requested"] == "interactive" and started["mode"] == "interactive"
    assert (run / "report.md").is_file()


def test_allowlist_mode_never_prompts(demo, tmp_path):
    r = runner.invoke(cli, ["assess", "--target", demo.base, "--scope", str(demo.scope), "--engine", "scripted",
                            "--out", str(tmp_path / "out")])
    assert r.exit_code == 0 and "allow? [y/N]" not in r.stderr


def test_retest_exit_codes_0_3_2(demo, tmp_path):
    from vera.pipeline import run_assessment

    res = run_assessment(demo.scope, demo.base, engine="scripted", out_dir=tmp_path / "out")
    fp = str(res.findings_path)
    try:
        assert runner.invoke(cli, ["retest", "VERA-AUTHZ-001", "--from", fp]).exit_code == 0
        demo.fix("authz")
        r = runner.invoke(cli, ["retest", "VERA-AUTHZ-001", "--from", fp])
        assert r.exit_code == 3 and "NOT REPRODUCED" in r.output
    finally:
        demo.fix()
    assert runner.invoke(cli, ["retest", "VERA-NOPE-001", "--from", fp]).exit_code == 2
    assert runner.invoke(cli, ["retest", "VERA-AUTHZ-001", "--from", str(tmp_path / "none.json")]).exit_code == 2
