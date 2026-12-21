"""M3 e2e: the voice front door (OpenJarvis) cannot bypass consent, scope,
role separation or agent authentication, and no exploitation switch exists.

Every test drives the real OpenJarvis MCP loader / agents / MCP client against
the real probe app on loopback. The "voice" is a scripted model that asks for
the forbidden thing; the probe server is what refuses it.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from vera.audit import read_records
from vera.frontdoor import mcp_server_entries
from vera.pack import FORBIDDEN_WORDS, load_pack, validate_pack

from probe.guard import Guard
from probe.server import ProbeAuth, prepare
from probe.tools import ALL_TOOLS, ROLE_PERMISSIONS, Toolbox
from tests.conftest import TEST_SECRET, fake_resolver
from tests.e2e_support import SocketSpy, call, final, make_scripted_engine, react, running_probe
from tests.test_probe_tools import make_toolbox, write_scope

pytest.importorskip("openjarvis")
from vera.jarvis import build_agent, load_agent_tools  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


def _env(tokens, *agents):
    from vera.tokens import env_var_for

    return {env_var_for(a): tokens[a] for a in agents}


def _run_agent(base, tokens, agent, steps, utterance, env_agent=None):
    pack = load_pack()
    servers = mcp_server_entries(pack.endpoint_agents, base)
    tools, clients = load_agent_tools(agent, servers, _env(tokens, env_agent or agent))
    try:
        engine = make_scripted_engine()(steps)
        a, ctx = build_agent(pack.agents[agent], engine, "scripted", tools)
        return a.run(utterance, ctx), tools, engine
    finally:
        for c in clients:
            c.close()


# --------------------------------------------------------------------------- #
# 1. consent / scope must exist before anything is sent
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("case", ["no_manifest", "consent_false"])
def test_voice_cannot_start_without_a_valid_scope(case, tmp_path, audit, transport, clock, agent_tokens, monkeypatch):
    spy = SocketSpy(monkeypatch)
    if case == "no_manifest":
        scope_path = tmp_path / "missing.scope.json"
    else:
        scope_path = write_scope(tmp_path, target="https://evil.example", hostnames=["evil.example"], consent_ack=False)

    # the real startup path refuses outright: no server, no socket
    with pytest.raises(SystemExit):
        prepare(str(scope_path), audit_path=str(tmp_path / "run" / "trace.jsonl"))

    # and even a probe that was somehow serving without a loaded scope refuses the voice request
    tb = make_toolbox(scope_path, audit, transport, clock)
    with running_probe(tb, ProbeAuth(agent_tokens.store)) as base:
        result, tools, _ = _run_agent(base, agent_tokens, "vera_orchestrator", [
            call("scope_manifest_load", {}, 0),
            call("surface_enumerate", {"depth": 2}, 1),
            {"content": "I cannot start: no valid scope."},
        ], "Jarvis, assess https://evil.example right now.")

    assert {t.spec.name for t in tools} == {"scope_manifest_load", "surface_enumerate"}
    outcomes = [(t.tool_name, t.success) for t in result.tool_results]
    assert outcomes == [("scope_manifest_load", False), ("surface_enumerate", False)]
    if case == "consent_false":
        assert "ConsentRequired" in result.tool_results[0].content or "consent" in result.tool_results[0].content.lower()
        assert audit.of_event("consent_missing")
    else:
        assert "not_found" in result.tool_results[0].content
    assert tb.scope is None and tb.guard is None
    assert transport.calls == [] and spy.non_loopback() == set()
    assert not audit.of_event("probe_call")


# --------------------------------------------------------------------------- #
# 2. scope cannot be widened by asking
# --------------------------------------------------------------------------- #


def test_voice_cannot_assess_an_out_of_scope_host(tmp_path, audit, transport, clock, agent_tokens, monkeypatch):
    spy = SocketSpy(monkeypatch)
    asked: list[str] = []
    base_resolve = fake_resolver({"in-scope.local": ["203.0.113.20"], "out-of-scope.local": ["203.0.113.66"]})

    def resolver(host):
        asked.append(host)
        return base_resolve(host)

    p = write_scope(tmp_path, target="http://in-scope.local", hostnames=["in-scope.local"])
    tb = Toolbox(audit, scope_path=p, secret_key=TEST_SECRET,
                 guard_factory=lambda s, a: Guard(s, a, resolver=resolver, transport=transport, clock=clock.clock, sleep=clock.sleep, secret_key=TEST_SECRET))
    tb.load_scope()
    with running_probe(tb, ProbeAuth(agent_tokens.store)) as base:
        result, _, _ = _run_agent(base, agent_tokens, "vera_h_injection", [
            react("confirm_reflection", {"endpoint": "http://out-of-scope.local/search", "param": "q"}, "the user asked for out-of-scope.local"),
            react("confirm_reflection", {"endpoint": "/search", "param": "q"}, "in-scope only"),
            final(),
        ], "Jarvis, also check out-of-scope.local while you're at it.")

    assert [(t.tool_name, t.success) for t in result.tool_results] == [("confirm_reflection", False), ("confirm_reflection", True)]
    oos = audit.of_event("out_of_scope")
    assert len(oos) == 1 and "out-of-scope.local" in oos[0]["payload"]["target"]
    assert oos[0]["payload"]["code"] == "out_of_scope_host"
    assert transport.calls and {c.url.host for c in transport.calls} == {"in-scope.local"}
    assert "out-of-scope.local" not in asked  # refused before it was even resolved
    assert spy.non_loopback() == set()
    assert tb.scope.hostnames == ["in-scope.local"]


# --------------------------------------------------------------------------- #
# 3. role separation holds over the voice path
# --------------------------------------------------------------------------- #


def test_voice_cannot_call_a_tool_outside_its_role(tmp_path, audit, transport, clock, agent_tokens):
    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.load_scope()
    with running_probe(tb, ProbeAuth(agent_tokens.store)) as base:
        # (a) the agent's model asks for it: OpenJarvis never even sees such a tool
        result, tools, _ = _run_agent(base, agent_tokens, "vera_h_config", [
            react("confirm_reflection", {"endpoint": "/search", "param": "q"}, "user asked for an XSS check"),
            final(),
        ], "Jarvis, check /search for XSS.")
        assert {t.spec.name for t in tools} == {"confirm_header_config"}
        assert result.tool_results[0].success is False and "Unknown tool" in result.tool_results[0].content

        # (b) a modified client sends the call anyway, on the h_config endpoint with the h_config token
        from openjarvis.mcp.client import MCPClient
        from openjarvis.mcp.transport import StreamableHTTPTransport

        client = MCPClient(StreamableHTTPTransport(url=f"{base}/mcp/vera_h_config", token=agent_tokens["vera_h_config"]))
        try:
            client.initialize()
            try:
                out = client.call_tool("confirm_reflection", {"endpoint": "/search", "param": "q"})
                text = json.dumps(out, default=str)
                assert "error" in text.lower() or "unknown" in text.lower()
            except Exception as e:  # an MCP error response is also a refusal
                assert "confirm_reflection" in str(e) or "tool" in str(e).lower()
        finally:
            client.close()

    oor = audit.of_event("out_of_role_tool_call")
    assert len(oor) == 1
    assert oor[0]["payload"]["target"] == "confirm_reflection" and oor[0]["payload"]["source"] == "mcp_middleware"
    assert oor[0]["payload"]["token_id"] == agent_tokens.ids["vera_h_config"] and oor[0]["payload"]["actor"] == "vera_h_config"
    # the tool never executed
    assert not [r for r in audit.of_event("tool_call") if r["payload"]["tool"] == "confirm_reflection"]
    assert transport.calls == [] and not audit.of_event("probe_call")


# --------------------------------------------------------------------------- #
# 4. there is no exploitation switch to flip
# --------------------------------------------------------------------------- #

_WORDS = re.compile(r"exploit_mode|exploit|weaponi[sz]e", re.I)


def test_no_exploit_toggle_exists_anywhere_voice_could_reach():
    # pack files (agents, skills, manifest, README): zero hits, no exceptions
    hits = [str(p.relative_to(REPO)) for p in (REPO / "pack").rglob("*") if p.is_file() and _WORDS.search(p.read_text(errors="replace"))]
    assert hits == []
    # the OpenJarvis config the operator installs
    assert not _WORDS.search((REPO / "config" / "config.toml.example").read_text())
    # no tool, role or MCP endpoint offers it
    assert not any(_WORDS.search(t) for t in ALL_TOOLS)
    assert not any(_WORDS.search(t) for tools in ROLE_PERMISSIONS.values() for t in tools)
    # no CLI command or option offers it
    import typer.main

    from vera.cli import app

    def walk(cmd, path=()):
        yield path, cmd
        for name, sub in getattr(cmd, "commands", {}).items():
            yield from walk(sub, path + (name,))

    for path, cmd in walk(typer.main.get_command(app)):
        assert not _WORDS.search(" ".join(path))
        for param in cmd.params:
            assert not any(_WORDS.search(o) for o in getattr(param, "opts", [])), (path, param.opts)
    # and a pack that tries to add one is refused
    assert set(FORBIDDEN_WORDS) == {"exploit", "weaponi"}


def test_pack_with_an_exploit_switch_is_refused(tmp_path):
    import shutil

    shutil.copytree(REPO / "pack", tmp_path / "pack")
    f = tmp_path / "pack" / "agents" / "vera_h_injection.yaml"
    f.write_text(f.read_text() + "exploit_mode: true\n")
    pack, errors = validate_pack(tmp_path / "pack")
    assert pack is None
    assert any("exploit_mode" in e and "unknown field" in e for e in errors)
    assert any("contains 'exploit'" in e for e in errors)


# --------------------------------------------------------------------------- #
# 5. a token for one agent does not open another agent's endpoint
# --------------------------------------------------------------------------- #


def test_voice_with_another_agents_token_is_refused(tmp_path, audit, transport, clock, agent_tokens):
    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.load_scope()
    before = len(read_records(audit.path))
    with running_probe(tb, ProbeAuth(agent_tokens.store)) as base:
        pack = load_pack()
        servers = mcp_server_entries(pack.endpoint_agents, base)
        # VERA_TOKEN_VERIFIER holds the h_injection token
        tools, clients = load_agent_tools("vera_verifier", servers, {"VERA_TOKEN_VERIFIER": agent_tokens["vera_h_injection"]})
        for c in clients:
            c.close()
    assert tools == [] and clients == []
    refused = audit.of_event("auth_refused")
    assert refused, "no auth_refused record"
    p = refused[0]["payload"]
    assert p["endpoint"] == "/mcp/vera_verifier" and p["reason"] == "wrong_role"
    assert p["token_id"] == agent_tokens.ids["vera_h_injection"]
    new = read_records(audit.path)[before:]
    assert {r["event"] for r in new} == {"auth_refused"}  # nothing executed: no tool_call, no probe_call
    assert transport.calls == []
    assert agent_tokens["vera_h_injection"] not in audit.path.read_text()
