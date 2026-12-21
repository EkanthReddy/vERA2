"""M5: `vera report` is OFFLINE — JSON artifacts in, report out. No probe,
no target, no OpenJarvis, no keys, no sockets."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tests.report_support import full_run
from vera.cli import app as cli
from vera.report.builder import build_report, without_generated_at

REPO = Path(__file__).resolve().parents[1]

_PROBE = r"""
import json, socket, sys
connects = []
orig = socket.socket.connect
socket.socket.connect = lambda s, a: (connects.append(a), orig(s, a))[1]
from typer.testing import CliRunner
from vera.cli import app
r = CliRunner().invoke(app, sys.argv[1:])
heavy = sorted(m for m in sys.modules if m.split(".")[0] in ("probe", "uvicorn", "openjarvis", "mcp", "starlette", "httpx2"))
print(json.dumps({"code": r.exit_code, "out": r.output, "connects": [str(c) for c in connects], "modules": heavy}))
"""


def _run_isolated(args, cwd):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VERA_")}  # no keys at all
    env["PYTHONPATH"] = str(REPO)
    p = subprocess.run([sys.executable, "-c", _PROBE, *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout.strip().splitlines()[-1])


def test_report_needs_no_probe_keys_or_network(tmp_path):
    f, c = full_run(tmp_path / "vera-reports")
    res = _run_isolated(["report", "--from", str(f), "--coverage", str(c)], tmp_path)
    assert res["code"] == 0, res["out"]
    assert res["connects"] == []
    assert res["modules"] == []  # probe server, uvicorn, MCP and OpenJarvis never imported
    assert (f.parent / "report.md").is_file()


def test_report_without_arguments_uses_latest_run(tmp_path):
    old_f, _ = full_run(tmp_path / "vera-reports", run_id="run_old_000001")
    time.sleep(0.01)
    new_f, _ = full_run(tmp_path / "vera-reports", run_id="run_new_000002")
    os.utime(old_f, ns=(1, 1))
    res = _run_isolated(["report"], tmp_path)
    assert res["code"] == 0 and "run_new_000002/report.md" in res["out"]
    assert (new_f.parent / "report.md").is_file() and not (old_f.parent / "report.md").exists()
    assert res["connects"] == [] and res["modules"] == []


def test_report_with_no_runs_exits_2(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(cli, ["report"])
    assert r.exit_code == 2 and "no vERA run" in r.output


def test_out_dir_and_coverage_default(tmp_path):
    f, _ = full_run(tmp_path)
    r = CliRunner().invoke(cli, ["report", "--from", str(f), "--out", str(tmp_path / "elsewhere")])
    assert r.exit_code == 0, r.output
    assert (tmp_path / "elsewhere" / "report.md").is_file() and not (f.parent / "report.md").exists()


# --------------------------------------------------------------------------- #
# a real run's report.md == an offline re-render of its JSON
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def real_run(tmp_path_factory):
    pytest.importorskip("openjarvis")
    from tests.demo_support import demo_app, pipeline_env, write_demo_scope
    from vera.pipeline import run_assessment

    tmp = tmp_path_factory.mktemp("offline")
    with pipeline_env(), demo_app(tmp) as app:
        scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        yield run_assessment(scope, app.base, engine="scripted", out_dir=tmp / "out")


def test_fresh_run_report_equals_offline_rerender(real_run, tmp_path):
    written = real_run.report_path.read_text()
    offline = build_report(real_run.findings_path, real_run.coverage_path)
    assert without_generated_at(written) == without_generated_at(offline)
    # and from copies on another "machine": only the two JSON files
    (tmp_path / "copy").mkdir()
    for name in ("findings.json", "coverage.json"):
        (tmp_path / "copy" / name).write_bytes((real_run.out_dir / name).read_bytes())
    elsewhere = build_report(tmp_path / "copy" / "findings.json")
    assert without_generated_at(elsewhere) == without_generated_at(written)
    for fid in ("VERA-XSS-REFLECT-001", "VERA-SQLI-001", "VERA-TRAVERSAL-001", "VERA-AUTHZ-001", "VERA-CONFIG-003"):
        assert fid in written
    assert "DEMO-PLAINTEXT-SECRET-DO-NOT-USE" not in written
