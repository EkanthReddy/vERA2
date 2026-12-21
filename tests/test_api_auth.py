"""M6: operator-token auth on /api/* (two servers, two schemes)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.report_support import full_run
from vera.api import create_app
from vera.tokens import TokenStore

PROTECTED = [("GET", "/api/runs"), ("GET", "/api/runs/run_test_000001"), ("GET", "/api/runs/run_test_000001/report"),
             ("GET", "/api/runs/run_test_000001/coverage"), ("GET", "/api/runs/run_test_000001/audit"),
             ("POST", "/api/assess"), ("GET", "/api/assess/run_test_000001/status"),
             ("GET", "/api/assess/run_test_000001/events"), ("POST", "/api/assess/run_test_000001/confirm"),
             ("POST", "/api/assess/run_test_000001/cancel"), ("POST", "/api/retest/VERA-SQLI-001")]


@pytest.fixture
def ctx(tmp_path):
    full_run(tmp_path / "reports")
    store = TokenStore(tmp_path / "tokens.json")
    op, op_rec = store.issue("operator")
    agent, _ = store.issue("vera_verifier")
    app = create_app(reports_dir=tmp_path / "reports", scope_path=tmp_path / "none.json", tokens_path=tmp_path / "tokens.json")
    return TestClient(app), store, op, op_rec, agent


@pytest.mark.parametrize("method,path", PROTECTED)
def test_missing_token_is_401(ctx, method, path):
    c = ctx[0]
    r = c.request(method, path, json={})
    assert r.status_code == 401 and r.json()["error"] == "auth_required"
    assert r.headers["www-authenticate"].startswith("Bearer")


def test_malformed_header_is_401(ctx):
    c = ctx[0]
    for value in ("Basic abc", "Bearer", "token-without-scheme"):
        r = c.get("/api/runs", headers={"Authorization": value})
        assert r.status_code == 401, value


def test_operator_token_is_200(ctx):
    c, _, op, _, _ = ctx
    r = c.get("/api/runs", headers={"Authorization": f"Bearer {op}"})
    assert r.status_code == 200 and r.json()[0]["run_id"] == "run_test_000001"
    assert op not in r.text


def test_agent_token_is_403(ctx):
    c, _, _, _, agent = ctx
    r = c.get("/api/runs", headers={"Authorization": f"Bearer {agent}"})
    assert r.status_code == 403 and r.json()["error"] == "forbidden" and agent not in r.text


def test_unknown_and_revoked_tokens_are_401(ctx):
    c, store, op, rec, _ = ctx
    fake = "A" * 43
    r = c.get("/api/runs", headers={"Authorization": f"Bearer {fake}"})
    assert r.status_code == 401 and fake not in r.text
    store.revoke(rec.token_id)
    r = c.get("/api/runs", headers={"Authorization": f"Bearer {op}"})
    assert r.status_code == 401 and "revoked" in r.json()["message"] and op not in r.text


def test_public_endpoints_need_no_token(ctx):
    c = ctx[0]
    assert c.get("/health").json() == {"ok": True, "version": "1.0.0"}
    r = c.get("/")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert c.get("/static/app.js").status_code == 200 and c.get("/static/style.css").status_code == 200


def test_two_servers_two_schemes(tmp_path):
    """An operator token opens nothing on the probe; an agent token opens nothing on the API."""
    store = TokenStore(tmp_path / "t.json")
    op, _ = store.issue("operator")
    agent, _ = store.issue("vera_h_injection")
    assert store.check(op, "vera_h_injection").reason == "wrong_role"
    assert store.check(op, "vera_verifier").reason == "wrong_role"
    assert store.check(agent, "operator").reason == "wrong_role"


def test_token_never_written_to_disk_or_logs(ctx, tmp_path, caplog):
    c, store, op, _, _ = ctx
    with caplog.at_level("DEBUG"):
        c.get("/api/runs", headers={"Authorization": f"Bearer {op}"})
        c.get("/api/runs/run_nope", headers={"Authorization": f"Bearer {op}"})
    assert op not in caplog.text
    assert op not in store.path.read_text()
