"""M3: per-agent bearer tokens — CLI, store, server enforcement, audit."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import uvicorn
from typer.testing import CliRunner

from vera.audit import read_records
from vera.cli import app
from vera.frontdoor import agent_client
from vera.tokens import TokenError, TokenStore, parse_ttl

from probe.server import ProbeAuth, build_agent_server, prepare
from tests.conftest import TEST_AUDIT
from tests.e2e_support import running_probe
from tests.test_probe_tools import make_toolbox, write_scope

runner = CliRunner()
TOKEN_RE = re.compile(r"export VERA_TOKEN_[A-Z_]+='([A-Za-z0-9_-]{43})'")


def _issue(args, tmp_path):
    return runner.invoke(app, ["token", "issue", *args, "--tokens-file", str(tmp_path / "tokens.json")])


# --------------------------------------------------------------------------- #
# CLI + store
# --------------------------------------------------------------------------- #


def test_issue_prints_token_once_and_stores_only_the_hash(tmp_path):
    r = _issue(["--role", "vera_verifier"], tmp_path)
    assert r.exit_code == 0, r.output
    token = TOKEN_RE.search(r.output).group(1)
    assert r.output.count(token) == 1 and "VERA_TOKEN_VERIFIER" in r.output
    tid = re.search(r"Issued (tok_[0-9a-f]{8}) for vera_verifier", r.output).group(1)
    raw = (tmp_path / "tokens.json").read_text()
    assert token not in raw
    rec = json.loads(raw)["tokens"][0]
    import hashlib

    assert rec == {"token_id": tid, "role": "vera_verifier", "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                   "created_at": rec["created_at"], "expires_at": None, "revoked_at": None}
    assert oct((tmp_path / "tokens.json").stat().st_mode & 0o777) == "0o600"
    listing = runner.invoke(app, ["token", "list", "--tokens-file", str(tmp_path / "tokens.json")])
    assert tid in listing.output and "vera_verifier" in listing.output and "active" in listing.output
    assert token not in listing.output and rec["token_sha256"] not in listing.output


def test_issue_with_ttl_and_bad_inputs(tmp_path):
    r = _issue(["--role", "vera_h_injection", "--ttl", "24h"], tmp_path)
    assert r.exit_code == 0
    rec = TokenStore(tmp_path / "tokens.json").records()[0]
    delta = datetime.fromisoformat(rec.expires_at) - datetime.now(timezone.utc)
    assert timedelta(hours=23, minutes=58) < delta <= timedelta(hours=24)
    assert _issue(["--role", "vera_h_injection", "--ttl", "soon"], tmp_path).exit_code == 2
    assert _issue(["--role", "vera_root"], tmp_path).exit_code == 2
    r = _issue(["--role", "vera_explainer"], tmp_path)  # no tools, no endpoint, no token
    assert r.exit_code == 2 and "tool-less" in r.output


@pytest.mark.parametrize("text,expect", [("30s", timedelta(seconds=30)), ("15m", timedelta(minutes=15)), ("7d", timedelta(days=7))])
def test_parse_ttl(text, expect):
    assert parse_ttl(text) == expect
    with pytest.raises(TokenError):
        parse_ttl("0h")


def test_store_check_reasons(tmp_path):
    s = TokenStore(tmp_path / "t.json")
    tok, rec = s.issue("vera_h_config")
    assert s.check(tok, "vera_h_config").ok
    assert s.check(tok, "vera_verifier").reason == "wrong_role" and s.check(tok, "vera_verifier").token_id == rec.token_id
    assert s.check(None, "vera_h_config").reason == "missing"
    assert s.check("short", "vera_h_config").reason == "malformed"
    assert s.check("A" * 43, "vera_h_config").reason == "unknown_token"
    s.revoke(rec.token_id)
    assert s.check(tok, "vera_h_config").reason == "revoked"
    tok2, _ = s.issue("vera_h_config", timedelta(seconds=1))
    data = json.loads(s.path.read_text())
    data["tokens"][-1]["expires_at"] = "2000-01-01T00:00:00+00:00"
    s.path.write_text(json.dumps(data))
    assert TokenStore(s.path).check(tok2, "vera_h_config").reason == "expired"


# --------------------------------------------------------------------------- #
# Server enforcement
# --------------------------------------------------------------------------- #

INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
HDRS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


@pytest.fixture
def served(tmp_path, audit, transport, clock, agent_tokens):
    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.load_scope()
    with running_probe(tb, ProbeAuth(agent_tokens.store)) as base:
        yield base, tb


def _post(base, path, auth=None):
    h = dict(HDRS)
    if auth is not None:
        h["Authorization"] = auth
    with httpx.Client(trust_env=False) as c:
        return c.post(base + path, json=INIT, headers=h)


@pytest.mark.parametrize(
    "path,auth_for,header,reason",
    [
        ("/mcp/vera_verifier", "vera_h_injection", "Bearer {}", "wrong_role"),  # wrong-role token
        ("/mcp/vera_h_config", "vera_verifier", "Bearer {}", "wrong_role"),     # wrong-agent endpoint
        ("/mcp/vera_verifier", None, None, "missing"),
        ("/mcp/vera_verifier", "vera_verifier", "Basic {}", "malformed"),
        ("/mcp/vera_verifier", None, "Bearer " + "Z" * 43, "unknown_token"),
        ("/mcp/vera_explainer", "vera_verifier", "Bearer {}", "unknown_endpoint"),
        ("/mcp", "vera_verifier", "Bearer {}", "unknown_endpoint"),
    ],
)
def test_server_rejects_bad_tokens(served, audit, agent_tokens, transport, path, auth_for, header, reason):
    base, _ = served
    hdr = header.format(agent_tokens[auth_for]) if header and auth_for else header
    r = _post(base, path, hdr)
    assert r.status_code == 401 and r.json() == {"error": "auth_refused", "reason": reason}
    assert r.headers["www-authenticate"].startswith("Bearer")
    rec = audit.of_event("auth_refused")[-1]["payload"]
    assert rec["endpoint"] == path and rec["reason"] == reason
    if reason == "wrong_role":
        assert rec["token_id"] == agent_tokens.ids[auth_for]
    assert not any(t in audit.path.read_text() for t in agent_tokens.values())
    assert not any(t in r.text for t in agent_tokens.values())
    assert transport.calls == [] and not audit.of_event("tool_call")


def test_right_token_is_accepted(served, agent_tokens):
    base, _ = served
    r = _post(base, "/mcp/vera_verifier", f"Bearer {agent_tokens['vera_verifier']}")
    assert r.status_code == 200


@pytest.mark.anyio
async def test_token_id_on_every_probe_call_and_never_the_token(served, audit, agent_tokens):
    base, _ = served
    async with agent_client("vera_h_injection", agent_tokens["vera_h_injection"], base) as c:
        assert not (await c.call_tool("confirm_reflection", {"endpoint": "/search", "param": "q"})).is_error
        assert (await c.call_tool("confirm_reflection", {"endpoint": "http://evil.test/", "param": "q"})).is_error
    async with agent_client("vera_h_config", agent_tokens["vera_h_config"], base) as c:
        assert not (await c.call_tool("confirm_header_config", {"endpoint": "/"})).is_error
    calls = audit.of_event("probe_call")
    assert {r["payload"]["outcome"] for r in calls} == {"sent", "refused"}
    by_tool = {(r["payload"]["tool"], r["payload"]["token_id"]) for r in calls}
    assert by_tool == {("confirm_reflection", agent_tokens.ids["vera_h_injection"]), ("confirm_header_config", agent_tokens.ids["vera_h_config"])}
    assert all(r["payload"]["token_id"] == agent_tokens.ids[r["payload"]["actor"]] for r in audit.of_event("tool_call"))
    raw = audit.path.read_text() + audit.head_path.read_text()
    assert not any(t in raw for t in agent_tokens.values())


@pytest.mark.anyio
async def test_revoke_takes_effect_on_the_running_server(served, audit, agent_tokens, tmp_path):
    base, _ = served
    tok = agent_tokens["vera_verifier"]
    assert _post(base, "/mcp/vera_verifier", f"Bearer {tok}").status_code == 200
    r = runner.invoke(app, ["token", "revoke", agent_tokens.ids["vera_verifier"]])  # uses $VERA_TOKENS_FILE
    assert r.exit_code == 0 and "Revoked" in r.output
    assert _post(base, "/mcp/vera_verifier", f"Bearer {tok}").status_code == 401
    assert audit.of_event("auth_refused")[-1]["payload"]["reason"] == "revoked"
    assert runner.invoke(app, ["token", "revoke", "tok_nope"]).exit_code == 2


def test_mcp_layer_fails_closed_if_auth_layer_is_skipped(tmp_path, audit, transport, clock):
    """Defense in depth: the per-agent MCP app mounted WITHOUT the bearer layer
    still refuses every HTTP message (no verified token_id)."""
    import socket
    import threading
    import time

    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.load_scope()
    bare = build_agent_server(tb, "vera_h_injection").streamable_http_app(streamable_http_path="/mcp/vera_h_injection", host="127.0.0.1")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(bare, host="127.0.0.1", port=port, log_level="critical"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.025)
        r = _post(f"http://127.0.0.1:{port}", "/mcp/vera_h_injection")
        assert r.status_code >= 400 or "error" in r.text
    finally:
        server.should_exit = True
        t.join(timeout=5)
    rec = audit.of_event("auth_refused")[-1]["payload"]
    assert rec["reason"] == "no_verified_token" and rec["source"] == "mcp_middleware"
    assert transport.calls == []


# --------------------------------------------------------------------------- #
# Startup: tokens required; dev bypass only in development
# --------------------------------------------------------------------------- #


def test_prepare_refuses_without_active_tokens(tmp_path):
    p = write_scope(tmp_path)
    with pytest.raises(SystemExit, match="no active agent tokens"):
        prepare(str(p), audit_path=str(tmp_path / "a" / "trace.jsonl"))
    assert not (tmp_path / "a" / "trace.jsonl").exists()  # refused before the audit chain started


@pytest.mark.parametrize("env", [{"VERA_DEV_NO_AUTH": "1"}, {"VERA_DEV_NO_AUTH": "1", "VERA_ENV": "production"},
                                 {"VERA_DEV_NO_AUTH": "true", "VERA_ENV": "development"}])
def test_dev_bypass_refused_outside_development(tmp_path, monkeypatch, env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(SystemExit, match="VERA_ENV=development"):
        prepare(str(write_scope(tmp_path)), audit_path=str(tmp_path / "a" / "trace.jsonl"))


def test_dev_bypass_in_development_is_audited_as_dev_bypass(tmp_path, monkeypatch, transport, clock):
    monkeypatch.setenv("VERA_DEV_NO_AUTH", "1")
    monkeypatch.setenv("VERA_ENV", "development")
    trace = tmp_path / "a" / "trace.jsonl"
    tb = prepare(str(write_scope(tmp_path)), audit_path=str(trace))
    assert tb.auth.dev_bypass is True
    recs = read_records(trace)
    assert recs[0]["event"] == "scope_loaded" and recs[1]["event"] == "dev_auth_bypass"
    # swap in the test transport, then call over HTTP with no Authorization header at all
    from probe.guard import Guard
    from tests.conftest import TEST_SECRET, fake_resolver

    tb.guard = Guard(tb.scope, tb.audit, resolver=fake_resolver(), transport=transport, clock=clock.clock, sleep=clock.sleep, secret_key=TEST_SECRET)
    with running_probe(tb, tb.auth) as base:
        with httpx.Client(trust_env=False) as c:
            assert c.post(base + "/mcp/vera_h_injection", json=INIT, headers=HDRS).status_code == 200
        import anyio

        from mcp.client.client import Client

        async def go():
            async with Client(base + "/mcp/vera_h_injection") as cl:
                return await cl.call_tool("confirm_reflection", {"endpoint": "/search", "param": "q"})

        assert not anyio.run(go).is_error
    tb.audit.close()
    sent = [r for r in read_records(trace) if r["event"] == "probe_call"]
    assert sent and all(r["payload"]["token_id"] == "dev-bypass" for r in sent)
