"""M3: `vera assess --dry-run` — the CLI-canonical check. No OpenJarvis, no
tokens, no network."""

from __future__ import annotations

import socket
import sys

import pytest
from typer.testing import CliRunner

from vera.cli import app
from vera.contracts import JS_UNPINNED_CAVEAT
from vera.scope import manifest_sha256

from tests.conftest import AUTH
from tests.e2e_support import SocketSpy
from tests.test_probe_tools import write_scope

runner = CliRunner()


@pytest.fixture
def isolated(monkeypatch):
    """OpenJarvis unimportable, sockets and DNS watched."""
    for name in [m for m in sys.modules if m == "openjarvis" or m.startswith("openjarvis.")] + ["openjarvis"]:
        monkeypatch.setitem(sys.modules, name, None)
    with pytest.raises(ImportError):
        import openjarvis  # noqa: F401
    spy = SocketSpy(monkeypatch)
    lookups = []

    def no_dns(*a, **k):
        lookups.append(a)
        raise AssertionError("DNS lookup during dry run")

    monkeypatch.setattr(socket, "getaddrinfo", no_dns)
    return spy, lookups


def _dry(scope, target="http://app.test", *extra):
    return runner.invoke(app, ["assess", "--target", target, "--scope", str(scope), "--dry-run", *extra])


def test_dry_run_succeeds_headless_without_openjarvis(tmp_path, isolated):
    spy, lookups = isolated
    scope = write_scope(tmp_path, auth=AUTH)
    r = _dry(scope)
    assert r.exit_code == 0, r.output
    out = r.output
    assert "DRY RUN" in out and "vera 0.3.0" in out
    for agent in ("vera_orchestrator", "vera_mapper", "vera_h_injection", "vera_h_authz", "vera_h_logic", "vera_h_config", "vera_verifier", "vera_explainer"):
        assert agent in out
    for agent in ("vera_orchestrator", "vera_mapper", "vera_h_injection", "vera_h_authz", "vera_h_logic", "vera_h_config", "vera_verifier"):
        assert f"http://127.0.0.1:8765/mcp/{agent}" in out
    assert "vera_explainer" in out and "no endpoint" in out
    assert "Role permissions:" in out and "confirm_injection_susceptibility, confirm_path_traversal, confirm_reflection" in out
    assert "JS rendering:     disabled" in out and "Caveat:" not in out
    assert "Audit path:       ./vera-audit/trace.jsonl" in out
    assert f"manifest_sha256:  {manifest_sha256(scope)}" in out
    assert "not decrypted in a dry run" in out
    assert "Requests sent: 0" in out
    assert spy.connects == [] and lookups == []


def test_dry_run_needs_no_tokens_and_no_keys(tmp_path, isolated, monkeypatch):
    scope = write_scope(tmp_path, auth=AUTH)
    for v in ("VERA_SECRET_KEY", "VERA_AUDIT_KEY"):
        monkeypatch.delenv(v)
    monkeypatch.setenv("VERA_TOKENS_FILE", str(tmp_path / "does-not-exist.json"))
    assert _dry(scope).exit_code == 0


def test_dry_run_shows_rendering_caveat(tmp_path, isolated):
    r = _dry(write_scope(tmp_path, js_rendering="enabled-unpinned-caveat"), "http://app.test", "--audit", "/var/vera/t.jsonl")
    assert r.exit_code == 0
    assert "JS rendering:     enabled-unpinned-caveat" in r.output and f"Caveat:           {JS_UNPINNED_CAVEAT}" in r.output
    assert "/var/vera/t.jsonl" in r.output


def test_dry_run_refusals(tmp_path, isolated):
    spy, _ = isolated
    r = _dry(write_scope(tmp_path, consent_ack=False))
    assert r.exit_code == 2 and "ConsentRequired" in r.output
    r = _dry(write_scope(tmp_path, name="b.json"), "http://other.test")
    assert r.exit_code == 2 and "does not match" in r.output
    r = _dry(tmp_path / "missing.json")
    assert r.exit_code == 2 and "not_found" in r.output
    r = _dry(write_scope(tmp_path, name="c.json"), "http://app.test", "--probe-url", "http://10.0.0.5:8765")
    assert r.exit_code == 2 and "loopback" in r.output
    assert spy.connects == []


def test_assess_full_run_refuses_a_target_outside_the_manifest(tmp_path):
    """M4: a full run is implemented; it still refuses (exit 2, no traceback,
    nothing written) when --target is not the manifest's target."""
    r = runner.invoke(app, ["assess", "--target", "http://other.test", "--scope", str(write_scope(tmp_path)),
                            "--engine", "scripted", "--out", str(tmp_path / "out")])
    assert r.exit_code == 2 and "not the scope manifest's target" in r.output
    assert "Traceback" not in r.output and not (tmp_path / "out").exists()


def test_cli_module_does_not_import_openjarvis():
    import subprocess

    code = "import sys, vera.cli, vera.pack, vera.frontdoor; print([m for m in sys.modules if m.startswith('openjarvis')])"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "[]"
