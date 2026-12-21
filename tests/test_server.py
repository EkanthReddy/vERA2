"""M1: MCP server — per-agent endpoints, out-of-role audit, key gate,
loopback only, redacted errors, over real HTTP on loopback."""

from __future__ import annotations

import json
import socket
import threading
import time

import httpx
import pytest
import uvicorn
from mcp.client.client import Client

from vera.audit import read_records
from vera.keys import AUDIT_KEY_ENV, SECRET_KEY_ENV

from probe import server as S
from probe.server import ProbeAuth, _LoopbackOnly, assert_loopback, build_agent_server, build_app, prepare
from vera.frontdoor import agent_client
from probe.tools import ROLE_PERMISSIONS
from tests.conftest import AUTH
from tests.test_probe_tools import make_toolbox, write_scope

pytestmark = pytest.mark.anyio


@pytest.fixture
def toolbox(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path, auth=AUTH), audit, transport, clock)
    tb.load_scope()
    return tb


def _err(res) -> dict:
    text = res.content[0].text
    return json.loads(text[text.index("{"):])


@pytest.mark.parametrize("agent", [a for a, t in ROLE_PERMISSIONS.items() if t])
async def test_each_agent_endpoint_lists_only_its_tools(toolbox, agent):
    async with Client(build_agent_server(toolbox, agent)) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert names == set(ROLE_PERMISSIONS[agent])


async def test_out_of_role_call_rejected_by_sdk_is_still_audited(toolbox, transport, audit):
    async with Client(build_agent_server(toolbox, "vera_orchestrator")) as c:
        res = await c.call_tool("confirm_reflection", {"endpoint": "/search", "param": "q"})
        assert res.is_error
    assert transport.calls == []
    rec = audit.of_event("out_of_role_tool_call")[-1]
    assert rec["payload"] == {"error": "PermissionDenied", "code": "out_of_role_tool_call", "target": "confirm_reflection",
                              "source": "mcp_middleware", "token_id": "in-process", "actor": "vera_orchestrator"}
    assert not audit.of_event("tool_call")  # never reached our tool code


async def test_out_of_scope_is_a_hard_structured_error(toolbox, transport):
    async with Client(build_agent_server(toolbox, "vera_h_injection")) as c:
        res = await c.call_tool("confirm_reflection", {"endpoint": "http://169.254.169.254/latest/meta-data/", "param": "q"})
        assert res.is_error
        err = _err(res)
        assert err["error"] == "ScopeViolation" and err["code"] == "out_of_scope_host"
        ok = await c.call_tool("confirm_reflection", {"endpoint": "/search", "param": "q"})
        assert not ok.is_error and ok.structured_content["positive"] is True
    assert {r.url.host for r in transport.calls} == {"app.test"}


async def test_header_config_list_over_mcp(toolbox):
    async with Client(build_agent_server(toolbox, "vera_h_config")) as c:
        res = await c.call_tool("confirm_header_config", {"endpoint": "/cors"})
    items = res.structured_content["result"]
    assert isinstance(items, list) and items[0]["class"] == "CONFIG-CORS"


async def test_error_messages_are_redacted(toolbox):
    async with Client(build_agent_server(toolbox, "vera_h_injection")) as c:
        res = await c.call_tool("confirm_reflection", {"endpoint": "http://evil.test/x?token=SENTINEL-ERR-123&q=1", "param": "q"})
    text = res.content[0].text
    assert res.is_error and "SENTINEL-ERR-123" not in text and "token=<redacted>" in text


def test_refuses_to_bind_without_keys(tmp_path, monkeypatch):
    p = write_scope(tmp_path)
    monkeypatch.setattr(S, "AuditTrail", lambda *a, **k: pytest.fail("audit opened without keys"))
    for missing in (SECRET_KEY_ENV, AUDIT_KEY_ENV):
        with monkeypatch.context() as m:
            m.delenv(missing)
            m.setattr("uvicorn.run", lambda *a, **k: pytest.fail("bound without keys"))
            with pytest.raises(SystemExit, match=missing):
                S.serve(str(p), audit_path=str(tmp_path / "a" / "trace.jsonl"))


def test_prepare_refuses_without_consent(tmp_path, agent_tokens):
    p = write_scope(tmp_path, consent_ack=False)
    trace = tmp_path / "a" / "trace.jsonl"
    with pytest.raises(SystemExit, match="consent"):
        prepare(str(p), audit_path=str(trace))
    assert read_records(trace)[0]["event"] == "consent_missing"


def test_prepare_rotates_and_first_record_is_scope_loaded(tmp_path, agent_tokens):
    p = write_scope(tmp_path)
    trace = tmp_path / "a" / "trace.jsonl"
    prepare(str(p), audit_path=str(trace)).audit.close()
    prepare(str(p), audit_path=str(trace)).audit.close()  # second run: new chain
    recs = read_records(trace)
    assert recs[0]["seq"] == 1 and recs[0]["event"] == "scope_loaded"
    assert len(list((tmp_path / "a").glob("trace.*.jsonl"))) == 1  # previous run kept aside, untouched


def test_refuses_non_loopback_bind():
    for host in ("0.0.0.0", "192.168.1.5", "::", "example.com"):
        with pytest.raises(SystemExit):
            assert_loopback(host)
    assert_loopback("127.0.0.1")
    assert_loopback("::1")


async def test_loopback_middleware_rejects_remote_peers():
    async def app(scope, receive, send):  # pragma: no cover
        raise AssertionError("reached app")

    seen = []

    async def send(msg):
        seen.append(msg)

    await _LoopbackOnly(app)({"type": "http", "client": ("10.0.0.5", 4444)}, None, send)
    assert seen[0]["status"] == 403


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def test_end_to_end_over_http_on_loopback(toolbox, audit, agent_tokens):
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(build_app(toolbox, ProbeAuth(agent_tokens.store)), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        async with httpx.AsyncClient(trust_env=False) as hc:
            health = (await hc.get(f"http://127.0.0.1:{port}/healthz")).json()
        assert health["agents"]["vera_orchestrator"] == ["scope_manifest_load", "surface_enumerate"]
        assert health["coverage"]["audit_records"] >= 1 and health["coverage"]["manifest_sha256"]

        base = f"http://127.0.0.1:{port}"
        async with agent_client("vera_orchestrator", agent_tokens["vera_orchestrator"], base) as c:
            res = await c.call_tool("scope_manifest_load", {})
            assert not res.is_error and res.structured_content["auth"]["admin"]["cookie"] == "<redacted>"
            bad = await c.call_tool("independent_retest", {"finding_id": "x"})
            assert bad.is_error
        async with agent_client("vera_verifier", agent_tokens["vera_verifier"], base) as c:
            assert {t.name for t in (await c.list_tools()).tools} == {"independent_retest"}
        assert audit.of_event("out_of_role_tool_call")[-1]["payload"]["target"] == "independent_retest"
    finally:
        server.should_exit = True
        t.join(timeout=5)
