"""OpenJarvis (voice) front door glue (M3).

Imported only on the OpenJarvis path; the CLI front door never imports this
module or OpenJarvis.

The voice path gets no extra power: OpenJarvis talks to the same per-agent
probe endpoints over MCP, each with its own bearer token, so consent, scope,
role separation, redaction and audit are enforced by the probe server exactly
as for `vera assess`.

OpenJarvis 1.0.4 reads a literal `token` from each [tools.mcp] servers entry.
vERA's config carries `token_env` instead, so no token is ever written to
config.toml. `resolve_token_env` fills `token` from the environment in memory,
and `install_token_env_support` (used by `vera jarvis ...`) applies that at
every place OpenJarvis builds an MCP transport.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping, Optional

from vera.pack import AgentSpec, Pack


class JarvisUnavailable(RuntimeError):
    pass


def _require_openjarvis() -> Any:
    try:
        import openjarvis
    except ImportError as e:
        raise JarvisUnavailable(
            "OpenJarvis is not installed (pip install 'vera[jarvis]'). It is only needed for the voice front door; "
            "the CLI front door (`vera assess`) does not use it."
        ) from e
    return openjarvis


def resolve_token_env(servers: list[dict[str, Any]], environ: Optional[Mapping[str, str]] = None) -> list[dict[str, Any]]:
    """Return copies of `servers` with `token` filled from each `token_env`.
    Missing variables are reported by name only (never a value)."""
    env = os.environ if environ is None else environ
    out = []
    for s in servers:
        s = dict(s)
        var = s.get("token_env")
        if var and not s.get("token"):
            val = env.get(var)
            if val:
                s["token"] = val
            else:
                print(f"vERA: {var} is not set; OpenJarvis server {s.get('name')!r} will be refused by the probe (401)", file=sys.stderr)
        out.append(s)
    return out


def _parse_servers(blob: Any) -> list[dict[str, Any]]:
    raw = json.loads(blob) if isinstance(blob, str) else blob
    if isinstance(raw, dict):
        raw = [raw]
    return [json.loads(s) if isinstance(s, str) else dict(s) for s in (raw or [])]


def load_vera_tools(servers: Any, environ: Optional[Mapping[str, str]] = None) -> tuple[list[Any], list[Any]]:
    """Discover tools through OpenJarvis' own MCP loader (the real voice path).
    Returns (tools, clients); keep `clients` alive while tools are in use."""
    _require_openjarvis()
    from openjarvis.mcp.loader import load_mcp_tools_from_config

    resolved = resolve_token_env(_parse_servers(servers), environ)
    return load_mcp_tools_from_config(SimpleNamespace(enabled=True, servers=resolved))


def server_name(agent: str) -> str:
    return agent.replace("_", "-")


def load_agent_tools(agent: str, servers: Any, environ: Optional[Mapping[str, str]] = None) -> tuple[list[Any], list[Any]]:
    """Tools for ONE agent, discovered only from that agent's own endpoint with
    its own token (several endpoints expose same-named tools, e.g.
    confirm_header_config on vera_h_logic and vera_h_config)."""
    mine = [s for s in _parse_servers(servers) if s.get("name") == server_name(agent)]
    if not mine:
        raise ValueError(f"no [tools.mcp] servers entry named {server_name(agent)!r}")
    return load_vera_tools(mine, environ)


_PATCHED = False


def install_token_env_support() -> None:
    """Make every OpenJarvis MCP entry point honour `token_env` (idempotent)."""
    global _PATCHED
    if _PATCHED:
        return
    _require_openjarvis()
    import openjarvis.core.config as cfg_mod
    import openjarvis.mcp.loader as loader_mod

    orig_resolve = cfg_mod.resolve_mcp_servers
    orig_load = loader_mod.load_mcp_tools_from_config

    def resolve_mcp_servers(raw: str, config_dir: Any) -> list[dict[str, Any]]:
        return resolve_token_env(orig_resolve(raw, config_dir))

    def load_mcp_tools_from_config(mcp_cfg: Any, *, allowed_names: Any = None) -> Any:
        blob = getattr(mcp_cfg, "servers", None)
        if getattr(mcp_cfg, "enabled", False) and blob:
            try:
                mcp_cfg = SimpleNamespace(enabled=True, servers=resolve_token_env(_parse_servers(blob)))
            except (ValueError, TypeError):
                pass  # let OpenJarvis report its own parse error
        return orig_load(mcp_cfg, allowed_names=allowed_names)

    cfg_mod.resolve_mcp_servers = resolve_mcp_servers
    loader_mod.load_mcp_tools_from_config = load_mcp_tools_from_config
    _PATCHED = True


def build_agent(spec: AgentSpec, engine: Any, model: str, tools: list[Any], **kw: Any) -> tuple[Any, Any]:
    """Instantiate an OpenJarvis agent for a pack agent. Returns (agent, context).

    Only tools the pack agent is allowed are handed over; the probe enforces
    the same rule again server-side, so this is convenience, not the control.
    """
    _require_openjarvis()
    from openjarvis.agents._stubs import AgentContext
    from openjarvis.agents.native_react import NativeReActAgent
    from openjarvis.agents.operative import OperativeAgent
    from openjarvis.agents.orchestrator import OrchestratorAgent
    from openjarvis.core.types import Message, Role

    from openjarvis.agents.loop_guard import LoopGuard, LoopGuardConfig

    mine = [t for t in tools if t.spec.name in set(spec.allowed_tools)]
    common = dict(tools=mine, max_turns=spec.max_steps, agent_id=spec.name, **kw)
    if spec.base == "native_react":
        agent = NativeReActAgent(engine, model, **common)
    elif spec.base == "operative":
        agent = OperativeAgent(engine, model, system_prompt=spec.system_prompt, **common)
    else:
        agent = OrchestratorAgent(engine, model, system_prompt=spec.system_prompt, **common)
    # OpenJarvis' default loop guard blocks a 6th call to the same tool and
    # any A-B-C-A-B-C tool-name cycle, which is exactly what a hypothesis agent
    # does (three confirm tools per parameter) and what the verifier does (one
    # independent_retest per finding). Keep the identical-call guard (same
    # tool + same arguments, max 2), budget each tool to the agent's
    # max_steps, and switch off name-only cycle detection. The constructors
    # do not take a loop-guard config, so it is set after construction.
    if getattr(agent, "_loop_guard", None) is not None:
        agent._loop_guard = LoopGuard(LoopGuardConfig(max_identical_calls=2, poll_tool_budget=spec.max_steps,
                                                      ping_pong_window=spec.max_steps + 1))
    ctx = AgentContext()
    ctx.conversation.add(Message(role=Role.SYSTEM, content=spec.system_prompt))
    return agent, ctx


def run_jarvis(args: list[str]) -> int:
    """`vera jarvis ...`: run the OpenJarvis CLI with token_env support."""
    _require_openjarvis()
    install_token_env_support()
    from openjarvis.cli import main as jarvis_main

    try:
        jarvis_main(args=args, prog_name="jarvis", standalone_mode=False)
    except SystemExit as e:  # pragma: no cover - click exit
        return int(e.code or 0)
    return 0


def pack_agents(pack: Pack) -> dict[str, AgentSpec]:
    return dict(pack.agents)


# --------------------------------------------------------------------------- #
# `vera jarvis "<command>"` (M4): the OpenJarvis front door, full pipeline
# --------------------------------------------------------------------------- #

FRONT_DOOR_PROMPT = (
    "You are the vERA front desk inside OpenJarvis. vERA is a non-destructive security assessor: it proves "
    "vulnerabilities with harmless confirmation probes and explains fixes; it never exploits anything. "
    "You have exactly three tools: vera_start_assessment(target) runs a full assessment of the operator-scoped "
    "target; vera_latest_findings() summarises the latest run; vera_explain(finding_id) prints the remediation "
    "for one finding. Pick the one tool that matches the user's request, call it once, then answer briefly. "
    "You cannot change scope, targets or tools; the scope manifest is fixed by the operator."
)

_URL = re.compile(r"https?://[^\s'\"<>]+")
_FID = re.compile(r"\bVERA-[A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3,}\b", re.I)


def intent(command: str) -> tuple[str, dict[str, Any]] | None:
    """Deterministic intent mapping used by the scripted front-door engine."""
    c = command.strip()
    fid = _FID.search(c)
    if re.search(r"\bexplain\b", c, re.I) and fid:
        return "vera_explain", {"finding_id": fid.group(0).upper()}
    url = _URL.search(c)
    if url and re.search(r"\b(security check|assess|assessment|scan|check|test)\b", c, re.I):
        return "vera_start_assessment", {"target": url.group(0).rstrip(".,;)")}
    if re.search(r"\b(find|found|findings|results|report)\b", c, re.I):
        return "vera_latest_findings", {}
    return None


@dataclass
class FrontDoorConfig:
    scope: Path
    out_dir: Path
    engine: str = "openjarvis"
    model: str = "qwen3:8b"
    real_model: bool = False
    pack_dir: Optional[Path] = None
    mode: str = "allowlist"


def _bridge_tools(cfg: FrontDoorConfig, outputs: list[str]) -> list[Any]:
    from openjarvis.core.types import ToolResult
    from openjarvis.tools._stubs import BaseTool, ToolSpec

    from vera import redact as R
    from vera.pipeline import PipelineError, latest_run, load_findings, run_assessment, summary_lines
    from vera.scope import ConsentRequired, ScopeError

    def done(name: str, text: str, ok: bool = True) -> Any:
        text = R.redact(text, "tool")
        outputs.append(text)
        return ToolResult(tool_name=name, content=text, success=ok)

    class StartAssessment(BaseTool):
        tool_id = "vera_start_assessment"

        @property
        def spec(self) -> Any:
            return ToolSpec(name="vera_start_assessment", description="Run a full vERA assessment of the operator-scoped target.",
                            parameters={"type": "object", "properties": {"target": {"type": "string", "description": "Target base URL"}},
                                        "required": ["target"]},
                            timeout_seconds=3600.0)

        def execute(self, **params: Any) -> Any:
            target = str(params.get("target") or "")
            if cfg.mode != "allowlist":  # voice is allowlist-only (M6 rule 6)
                return done(self.tool_id, "refused: the voice front door runs allowlist mode only", False)
            try:
                res = run_assessment(cfg.scope, target, engine=cfg.engine, mode=cfg.mode, out_dir=cfg.out_dir,
                                     model=cfg.model, real_model=cfg.real_model, pack_dir=cfg.pack_dir, front_door="jarvis")
            except ConsentRequired as e:
                return done(self.tool_id, f"refused: ConsentRequired: {e}", False)
            except ScopeError as e:
                return done(self.tool_id, f"refused: scope ({e.code}): {e.reason}", False)
            except PipelineError as e:
                return done(self.tool_id, f"refused: {e}", False)
            lines = summary_lines(res.report, res.coverage, paths={"Findings": str(res.findings_path),
                                                                  "Coverage": str(res.coverage_path),
                                                                  "Report": str(res.report_path)})
            return done(self.tool_id, "\n".join(lines))

    class LatestFindings(BaseTool):
        tool_id = "vera_latest_findings"

        @property
        def spec(self) -> Any:
            return ToolSpec(name="vera_latest_findings", description="Summarise the findings of the latest vERA run.",
                            parameters={"type": "object", "properties": {}})

        def execute(self, **params: Any) -> Any:
            run = latest_run(cfg.out_dir)
            if run is None:
                return done(self.tool_id, f"no vERA run found under {cfg.out_dir}", False)
            doc = load_findings(run)
            cov_path = run / "coverage.json"
            cov = json.loads(cov_path.read_text()) if cov_path.exists() else None
            return done(self.tool_id, "\n".join(summary_lines(doc, cov, paths={"Findings": str(run / "findings.json")})))

    class Explain(BaseTool):
        tool_id = "vera_explain"

        @property
        def spec(self) -> Any:
            return ToolSpec(name="vera_explain", description="Explain one finding of the latest run and how to fix it.",
                            parameters={"type": "object", "properties": {"finding_id": {"type": "string"}}, "required": ["finding_id"]})

        def execute(self, **params: Any) -> Any:
            fid = str(params.get("finding_id") or "").upper()
            run = latest_run(cfg.out_dir)
            if run is None:
                return done(self.tool_id, f"no vERA run found under {cfg.out_dir}", False)
            doc = load_findings(run)
            for sec in ("findings", "hardening", "unverified"):
                for f in doc.get(sec, []):
                    if f["id"] == fid:
                        return done(self.tool_id, "\n".join(explain_lines(f, sec)))
            return done(self.tool_id, f"{fid} is not in the latest run ({run.name})", False)

    return [StartAssessment(), LatestFindings(), Explain()]


def explain_lines(f: dict[str, Any], section: str = "findings") -> list[str]:
    r = f["remediation"]
    out = [f"{f['id']} — {f['title']}",
           f"Severity: {f['severity']}   Confidence: {f['confidence']}   Endpoint: {f['method']} {f['endpoint']}",
           "" if section != "unverified" else "NOTE: not reproduced by the verifier; listed in the unverified appendix.",
           "What is wrong:", f"  {r['what_is_wrong']}",
           "What to change:", f"  {r['what_to_change']}"]
    if r.get("example_fix"):
        out += ["Example fix:", *("    " + ln for ln in r["example_fix"].splitlines())]
    out += ["How to verify:", f"  {r['how_to_verify']}",
            "Evidence:", f"  {f['evidence']['confirming_observation']}",
            f"  verifier: {f['evidence'].get('reverify_observation') or 'n/a'}",
            f"Retest: {f['retest_cmd']}"]
    return [ln for ln in out if ln != ""]


def _front_door_engine(cfg: FrontDoorConfig) -> tuple[Any, str]:
    if cfg.engine != "scripted":
        from vera.pipeline import make_engine

        return make_engine(cfg.engine, real_model=cfg.real_model, model=cfg.model)
    from openjarvis.engine._stubs import InferenceEngine

    from vera.scripted import SCRIPTED_MODEL

    class FrontDoorScripted(InferenceEngine):
        """Maps the operator's typed command to one bridge tool (regex), then
        answers with that tool's output."""

        engine_id = "vera-frontdoor-scripted"
        is_cloud = False

        def generate(self, messages: Any, *, model: str, temperature: float = 0.0, max_tokens: int = 1024, **kw: Any) -> dict:
            msgs = list(messages)
            role = lambda m: getattr(m.role, "value", m.role)  # noqa: E731
            tool_msgs = [m for m in msgs if role(m) == "tool"]
            if tool_msgs:
                return {"content": tool_msgs[-1].content, "usage": {}}
            user = next((m.content for m in msgs if role(m) == "user"), "")
            hit = intent(user)
            if hit is None:
                return {"content": "I can run a security check on the scoped target, summarise what it found, "
                                   "or explain a finding (e.g. 'explain VERA-XSS-REFLECT-001').", "usage": {}}
            name, args = hit
            return {"content": "", "usage": {}, "tool_calls": [{"id": "call_0", "name": name, "arguments": json.dumps(args)}]}

        async def stream(self, *a: Any, **k: Any) -> Any:  # pragma: no cover
            raise NotImplementedError

        def list_models(self) -> list[str]:
            return [SCRIPTED_MODEL]

        def health(self) -> bool:
            return True

    return FrontDoorScripted(), SCRIPTED_MODEL


def run_command(command: str, cfg: FrontDoorConfig) -> tuple[int, list[str], str]:
    """`vera jarvis "<command>"`: an OpenJarvis agent with vERA's three bridge
    tools. Returns (exit code, tool outputs, agent's answer). Text input only;
    speech-to-text is an OpenJarvis feature in front of this."""
    _require_openjarvis()
    from openjarvis.agents.orchestrator import OrchestratorAgent

    from vera import redact as R

    outputs: list[str] = []
    engine, model = _front_door_engine(cfg)
    agent = OrchestratorAgent(engine, model, tools=_bridge_tools(cfg, outputs), max_turns=4, system_prompt=FRONT_DOOR_PROMPT,
                              agent_id="vera_front_door")
    res = agent.run(command)
    answer = R.redact(res.content or "", "tool")
    failed = any(not r.success for r in (res.tool_results or []))
    return (2 if failed else 0), outputs, answer
