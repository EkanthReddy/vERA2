"""M6: `vera serve` — loopback by default, TLS warning otherwise, never prints a token."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from vera.cli import SERVE_TLS_WARNING
from vera.cli import app as cli
from vera.tokens import TokenStore


@pytest.fixture
def captured(monkeypatch):
    calls = {}
    import uvicorn

    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: calls.update(kw, app=app))
    return calls


def test_default_is_loopback_8787(captured, tmp_path):
    store = TokenStore(tmp_path / "vera-home" / "tokens.json")
    tok, _ = store.issue("operator")
    r = CliRunner().invoke(cli, ["serve", "--engine", "scripted", "--reports", str(tmp_path)])
    assert r.exit_code == 0, r.output
    assert captured["host"] == "127.0.0.1" and captured["port"] == 8787
    assert "vERA Console: http://127.0.0.1:8787" in r.stdout
    assert "Operator token: 1 active operator token(s) — issue with `vera token issue --role operator`" in r.stdout
    assert tok not in r.output and SERVE_TLS_WARNING not in r.stderr


def test_non_loopback_warns_about_tls(captured, tmp_path):
    r = CliRunner().invoke(cli, ["serve", "--host", "0.0.0.0", "--port", "9999", "--reports", str(tmp_path)])
    assert r.exit_code == 0, r.output
    assert captured["host"] == "0.0.0.0" and captured["port"] == 9999
    assert SERVE_TLS_WARNING in r.stderr and "TLS terminator" in SERVE_TLS_WARNING and "cleartext" in SERVE_TLS_WARNING
    assert "none active" in r.stdout


def test_refuses_without_keys(captured, monkeypatch, tmp_path):
    monkeypatch.delenv("VERA_AUDIT_KEY")
    r = CliRunner().invoke(cli, ["serve", "--reports", str(tmp_path)])
    assert r.exit_code == 2 and "refusing to start" in r.output and not captured


def test_operator_token_issue_prints_export_line(tmp_path):
    r = CliRunner().invoke(cli, ["token", "issue", "--role", "operator"])
    assert r.exit_code == 0, r.output
    assert "export VERA_TOKEN_OPERATOR='" in r.output and "for operator" in r.output
