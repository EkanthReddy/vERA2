"""vERA assessment pipeline (M4) — shared by both front doors.

    run_assessment(scope_path, target, engine="openjarvis"|"scripted") -> AssessmentResult

`vera assess` (CLI, canonical) and `vera jarvis "run a security check on …"`
(OpenJarvis front door) both call this function, so they share the probe
server, role permissions, tokens, audit chain and output format.

Flow (every step is audited in one HMAC chain, vera-reports/<run_id>/audit.jsonl):

 1. keys + manifest; no consent -> ConsentRequired before any socket opens
 2. record 1 = scope_loaded {run_id, manifest_sha256, js_rendering}
 3. an in-process probe server on an ephemeral 127.0.0.1 port with one
    run-scoped bearer token per agent endpoint (memory only, never on disk)
 4. vera_orchestrator -> plan (hypothesis agents); an unusable plan is
    audited (plan_invalid) and replaced by the default plan
 5. vera_mapper -> surface_enumerate -> SurfaceInventory; if the plan omits
    an agent the inventory suggests, `plan_mismatch` is audited (the plan is
    NOT overridden)
 6. each planned vera_h_* agent runs its confirm tools; candidates come from
    the probe's own store (a model cannot invent one) and get
    VERA-<CLASS>-<nnn> ids
 7. vera_verifier runs independent_retest on every id; any id the agent did
    not retest is retested by the pipeline through the verifier endpoint
    (`verifier_enforced`) — no code path skips verification
 8. vera_explainer writes Remediation for every confirmed finding; a missing
    or invalid answer falls back to the class template (`explainer_fallback`)
 9. run_completed, then the CoverageLedger and findings.json / coverage.json

Agents run as OpenJarvis agent classes (NativeReAct / Operative /
Orchestrator) over MCP, exactly as on the OpenJarvis front door. OpenJarvis is
the LLM runtime; neither its server, its CLI nor voice input is needed.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Optional
from urllib.parse import urlsplit

from pydantic import ValidationError

from vera import __version__
from vera import redact as R
from vera.audit import AuditTrail, head_path_for
from vera.contracts import (
    AssessmentReport,
    BlockedEntry,
    CandidateFinding,
    CoverageLedger,
    Evidence,
    Finding,
    Remediation,
    ReportHeader,
)
from vera.keys import MissingKey, require_keys
from vera.remediation import template
from vera.scope import ConsentRequired, ScopeError, load_manifest, require_consent
from vera.scripted import SCRIPTED_MODEL, task_block
from vera.tokens import MemoryTokenStore, env_var_for

ENGINES = ("openjarvis", "scripted")
HOSTED_ENGINES = frozenset({"cloud", "litellm", "nim"})  # never used: target data stays on this machine
DEFAULT_MODEL = "qwen3:8b"
DEFAULT_OUT = "vera-reports"
HYPOTHESIS_ORDER = ("vera_h_injection", "vera_h_authz", "vera_h_config", "vera_h_logic")

# Hypothesis agent -> the finding classes it covers (for plan / plan_mismatch).
AGENT_CLASSES: dict[str, tuple[str, ...]] = {
    "vera_h_injection": ("SQLI", "XSS-REFLECT", "TRAVERSAL", "INJECTION"),
    "vera_h_authz": ("AUTHZ",),
    "vera_h_config": ("CONFIG",),
    "vera_h_logic": ("LOGIC",),
}
_CLASS_AGENT = {c: a for a, cs in AGENT_CLASSES.items() for c in cs}

# Probe candidate class -> VERA finding class (VERA-<CLASS>-<nnn>).
_VERA_CLASS = {
    "XSS-REFLECT": "XSS-REFLECT",
    "SQLI": "SQLI",
    "TRAVERSAL": "TRAVERSAL",
    "AUTHZ": "AUTHZ",
    "LOGIC": "LOGIC",
    "INJECTION-EVAL": "INJECTION",
}

_SAFE_PATH = re.compile(r"^/[A-Za-z0-9/_\-.~%]{0,200}$")
_SAFE_PARAM = re.compile(r"^[A-Za-z0-9_\-.\[\]]{1,64}$")


def vera_class(candidate_class: str) -> str:
    if candidate_class.startswith("CONFIG"):
        return "CONFIG"
    return _VERA_CLASS.get(candidate_class, re.sub(r"[^A-Z0-9-]", "", candidate_class.upper()) or "MISC")


class PipelineError(RuntimeError):
    """A run could not complete; the message is redacted and safe to print."""


class OpenJarvisMissing(PipelineError):
    pass


@dataclass
class AssessmentResult:
    run_id: str
    out_dir: Path
    report: AssessmentReport
    coverage: CoverageLedger
    plan: list[str]
    findings_path: Path
    coverage_path: Path
    audit_path: Path
    head_path: Path
    candidates: int = 0
    enforced_retests: list[str] = field(default_factory=list)
    report_path: Path | None = None


@dataclass
class Hooks:
    """Test seams. `before_verify(finding_ids)` runs after the hypothesis
    agents and before the verifier (e.g. to fix a flaw so a retest fails)."""

    before_verify: Optional[Callable[[list[str]], None]] = None


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def new_run_id() -> str:
    return f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"


def require_openjarvis() -> None:
    try:
        import openjarvis  # noqa: F401
        from openjarvis.agents.native_react import NativeReActAgent  # noqa: F401
    except ImportError:
        raise OpenJarvisMissing(
            "OpenJarvis is not installed. `vera assess` uses OpenJarvis agent classes as its LLM runtime "
            "(not its server, CLI or voice input). Install it with: pip install 'vera[jarvis]'. "
            "`vera assess --dry-run` works without it."
        ) from None


def _origin(url: str) -> str:
    p = urlsplit(url)
    port = p.port or (443 if p.scheme == "https" else 80)
    return f"{p.scheme}://{(p.hostname or '').lower()}:{port}"


_np_lock = threading.Lock()
_np_users = 0
_np_saved: dict[str, str | None] = {}


@contextlib.contextmanager
def _loopback_no_proxy() -> Iterator[None]:
    """Agent tokens go to the in-process probe on 127.0.0.1 only; make sure no
    HTTP(S)_PROXY can see them (NO_PROXY for loopback). Reference-counted, so
    concurrent runs in one process (vera serve) do not undo each other."""
    global _np_users, _np_saved
    with _np_lock:
        if _np_users == 0:
            _np_saved = {k: os.environ.get(k) for k in ("NO_PROXY", "no_proxy")}
            want = ["127.0.0.1", "localhost", "::1"]
            for k in _np_saved:
                cur = [x.strip() for x in (os.environ.get(k) or "").split(",") if x.strip()]
                os.environ[k] = ",".join(cur + [w for w in want if w not in cur])
        _np_users += 1
    try:
        yield
    finally:
        with _np_lock:
            _np_users -= 1
            if _np_users == 0:
                for k, v in _np_saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


@contextlib.contextmanager
def _probe_server(toolbox: Any) -> Iterator[str]:
    import logging

    import uvicorn

    from probe.server import build_app

    for name in ("httpx", "httpcore", "mcp", "uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.WARNING)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))  # loopback only, ephemeral port
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(build_app(toolbox), log_level="error", lifespan="on"))
    t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True, name="vera-probe")
    t.start()
    try:
        for _ in range(400):
            if server.started:
                break
            time.sleep(0.025)
        if not server.started:
            raise PipelineError("the in-process vERA probe did not start")
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        t.join(timeout=10)
        sock.close()


def _first_json(text: str) -> Any:
    """First JSON object in a model's answer (tolerates prose and fences)."""
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    dec = json.JSONDecoder()
    for m in re.finditer(r"[{\[]", text):
        try:
            obj, _ = dec.raw_decode(text[m.start():])
            return obj
        except ValueError:
            continue
    return None


def parse_plan(text: str) -> list[str] | None:
    """Plan = hypothesis agents to run, from a model's answer. Accepts agent
    names or finding classes; None if nothing usable."""
    obj = _first_json(text)
    items: list[str] = []
    if isinstance(obj, dict):
        raw = obj.get("hypotheses") or obj.get("plan") or obj.get("agents") or []
        items = [str(x) for x in raw] if isinstance(raw, list) else []
    elif isinstance(obj, list):
        items = [str(x) for x in obj]
    if not items:
        items = re.findall(r"vera_h_(?:injection|authz|config|logic)", text or "")
    agents: list[str] = []
    for it in items:
        it = it.strip()
        a = it if it in AGENT_CLASSES else _CLASS_AGENT.get(it.upper())
        if a and a not in agents:
            agents.append(a)
    return [a for a in HYPOTHESIS_ORDER if a in agents] or None


def parse_remediations(text: str) -> dict[str, Any]:
    obj = _first_json(text)
    if isinstance(obj, list):
        obj = {str(x.get("id") or x.get("finding_id")): x for x in obj if isinstance(x, dict)}
    if not isinstance(obj, dict):
        return {}
    if "remediations" in obj and isinstance(obj["remediations"], dict):
        obj = obj["remediations"]
    return obj


# --------------------------------------------------------------------------- #
# engines
# --------------------------------------------------------------------------- #


def make_engine(engine: str, *, real_model: bool = False, model: str | None = None) -> tuple[Any, str]:
    """(InferenceEngine, model name). Local engines only: vERA is local-first
    and never sends target data to a cloud model."""
    if engine == "scripted":
        from vera.scripted import make_scripted_engine

        return make_scripted_engine(), SCRIPTED_MODEL
    if engine != "openjarvis":
        raise PipelineError(f"unknown engine {engine!r}; choose one of: {', '.join(ENGINES)}")
    model = model or DEFAULT_MODEL
    if real_model:
        from openjarvis.engine.ollama import OllamaEngine

        eng = OllamaEngine()  # honours OLLAMA_HOST (default http://127.0.0.1:11434)
        if not eng.health():
            host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
            raise PipelineError(f"Ollama is not reachable at {host}; start it (`ollama serve`) and `ollama pull {model}`")
        return eng, model
    # Only the operator's configured default engine, and only if it is local.
    # OpenJarvis' own discovery health-checks every registered engine,
    # including hosted ones, so it is not used here.
    try:
        import openjarvis.engine  # noqa: F401 - registers engines
        from openjarvis.core.config import load_config
        from openjarvis.core.registry import EngineRegistry
        from openjarvis.engine._discovery import _make_engine

        cfg = load_config()
        key = cfg.engine.default or "ollama"
        if not EngineRegistry.contains(key):
            raise PipelineError(f"OpenJarvis engine {key!r} is not available")
        if key in HOSTED_ENGINES or getattr(EngineRegistry.get(key), "is_cloud", False):
            raise PipelineError(f"OpenJarvis' default engine {key!r} is a hosted service; vERA only uses local engines "
                                "(target data never leaves this machine). Use --real-model for local Ollama.")
        eng = _make_engine(key, cfg)
    except PipelineError:
        raise
    except Exception as e:  # noqa: BLE001 - OpenJarvis config errors
        raise PipelineError(f"OpenJarvis could not build its default engine: {type(e).__name__}") from None
    host = getattr(eng, "_host", None) or getattr(eng, "host", None)
    if isinstance(host, str) and host:
        h = urlsplit(host if "://" in host else f"http://{host}").hostname or ""
        if h not in ("127.0.0.1", "localhost", "::1"):
            raise PipelineError(f"OpenJarvis engine {key!r} points at {h}, not this machine; vERA only uses local engines")
    if not eng.health():
        raise PipelineError(f"OpenJarvis' default engine {key!r} is not running; start it, or pass --real-model "
                            "to use local Ollama")
    return eng, model


# --------------------------------------------------------------------------- #
# the run
# --------------------------------------------------------------------------- #


class _Run:
    def __init__(self, toolbox: Any, pack: Any, engine: Any, model: str, base_url: str, tokens: dict[str, str]) -> None:
        self.toolbox, self.pack, self.engine, self.model = toolbox, pack, engine, model
        self.audit: AuditTrail = toolbox.audit
        self.base_url, self.tokens = base_url, tokens
        self._clients: list[Any] = []
        self._tools: dict[str, list[Any]] = {}

    # -- agents ---------------------------------------------------------- #

    def tools(self, agent: str) -> list[Any]:
        from vera.frontdoor import mcp_server_entries
        from vera.jarvis import load_agent_tools

        if agent not in self._tools:
            if not self.pack.agents[agent].allowed_tools:
                self._tools[agent] = []
            else:
                servers = mcp_server_entries([agent], self.base_url)
                environ = {env_var_for(agent): self.tokens[agent]}
                tools, clients = load_agent_tools(agent, servers, environ)
                self._clients.extend(clients)
                self._tools[agent] = tools
        return self._tools[agent]

    def run_agent(self, agent: str, task: dict[str, Any], instructions: str) -> Any:
        from vera.jarvis import build_agent

        spec = self.pack.agents[agent]
        oj_agent, ctx = build_agent(spec, self.engine, self.model, self.tools(agent))
        text = f"{instructions}\n\nOperator task (fixed by vERA, not by the target):\n{task_block({'agent': agent, **task})}"
        self.audit.record("agent_started", {"agent": agent, "model": self.model}, actor=agent)
        try:
            res = oj_agent.run(text, context=ctx)
        except Exception as e:  # noqa: BLE001 - one agent failing must not stop verification
            self.audit.record("agent_error", {"agent": agent, "error": type(e).__name__, "reason": str(e)[:300]}, actor=agent)
            return None
        calls = [{"tool": r.tool_name, "ok": bool(r.success)} for r in (res.tool_results or [])]
        self.audit.record("agent_finished", {"agent": agent, "turns": res.turns, "tool_calls": calls}, actor=agent)
        return res

    def call_tool(self, agent: str, tool: str, **args: Any) -> Any:
        """A tool call made by the pipeline on an agent's behalf, through that
        agent's own endpoint and token (role separation still applies)."""
        for t in self.tools(agent):
            if t.spec.name == tool:
                return t.execute(**args)
        raise PipelineError(f"{agent} has no tool {tool}")

    def close(self) -> None:
        for c in self._clients:
            with contextlib.suppress(Exception):
                c.close()


def _safe_endpoints(inv: Any) -> tuple[list[dict[str, Any]], list[str]]:
    eps, skipped = [], []
    for e in inv.endpoints if inv else []:
        if e.method != "GET":
            skipped.append(f"{e.method} {e.path} (form recorded, not submitted: non-destructive default)")
            continue
        if not _SAFE_PATH.match(e.path):
            skipped.append(f"GET {e.path[:80]} (path not usable as a probe target)")
            continue
        params = [p for p in e.params if _SAFE_PARAM.match(p)]
        eps.append({"path": e.path, "params": params, "status": e.status, "auth_required": e.auth_required})
    return eps, skipped


def link_block_reason(url: str) -> str:
    """Refusal code for a link the mapper saw but never requested (C2:
    specific codes, same vocabulary as probe/guard.py)."""
    from probe.guard import ALWAYS_BLOCKED_NETS, METADATA_HOSTNAMES, _in, _ip

    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower().rstrip(".")
    except ValueError:
        return "bad_url"
    if p.scheme not in ("http", "https"):
        return "scheme_not_allowed"
    if host in METADATA_HOSTNAMES:
        return "metadata_host"
    ip = _ip(host)
    if ip is not None and _in(ALWAYS_BLOCKED_NETS, ip):
        return "blocked_ip"
    return "out_of_scope_host"


def _applicable(eps: list[dict[str, Any]], roles: list[str]) -> list[str]:
    out = []
    if any(e["params"] for e in eps):
        out.append("vera_h_injection")
    if roles and eps:
        out.append("vera_h_authz")
    if eps:
        out.append("vera_h_config")
    return out


_INSTRUCTIONS = {
    "vera_orchestrator": "Load the scope with scope_manifest_load, then answer with ONLY a JSON object "
                         '{"hypotheses": [...]} naming the hypothesis agents to run, chosen from: '
                         "vera_h_injection, vera_h_authz, vera_h_config, vera_h_logic.",
    "vera_mapper": "Call surface_enumerate once with depth 2, then reply 'done'.",
    "vera_h_injection": "For every endpoint parameter listed in the task, call confirm_reflection, "
                        "confirm_injection_susceptibility (marker_type \"quote\") and confirm_path_traversal. "
                        "Use only the endpoints and parameters listed. Finish with a one-line summary.",
    "vera_h_authz": "For every endpoint listed in the task, call confirm_authz_boundary with role_a set to the most "
                    "privileged role and role_b set to \"none\" (no credentials). Finish with a one-line summary.",
    "vera_h_config": "Call confirm_header_config on \"/\". Finish with a one-line summary.",
    "vera_h_logic": "Only test business logic if a non-destructive check applies; otherwise finish immediately "
                    "with a one-line explanation.",
    "vera_verifier": "Call independent_retest once for EVERY finding id listed in the task. "
                     "Finish with a one-line summary.",
    "vera_explainer": "For every finding in the task, write remediation for the application owner. Answer with ONLY "
                      'a JSON object mapping each finding id to {"what_is_wrong": ..., "what_to_change": ..., '
                      '"example_fix": ... or null, "how_to_verify": ...}. Defensive guidance only.',
}


def _finding_view(fid: str, c: CandidateFinding) -> dict[str, Any]:
    """What the explainer sees: fields already redacted by the probe; target
    text inside the evidence stays in its untrusted-data wrapper."""
    return {
        "id": fid, "class": vera_class(c.class_), "title": c.title, "severity": c.severity, "endpoint": c.endpoint,
        "method": c.method, "rationale": c.rationale, "probe": c.probe.model_dump(),
        "observation": c.evidence.confirming_observation, "response_excerpt": c.evidence.response_excerpt,
    }


def run_assessment(scope_path: str | Path, target: str | None = None, *, confirmer: Any = None,
                   control: Any = None, **kw: Any) -> AssessmentResult:
    """Run the full pack against `target` (must be the manifest's target).

    `mode="interactive"` needs a `confirmer` (vera.interactive); `control`
    (vera.interactive.RunControl) lets a caller cancel the run. A failure after
    the audit chain exists is recorded as `run_failed` before it is raised."""
    from vera.interactive import RunControl

    control = control or RunControl()
    try:
        return _assess(scope_path, target, confirmer=confirmer, control=control, **kw)
    except BaseException as e:
        if control.audit is not None:
            with contextlib.suppress(Exception):
                control.audit.record("run_failed", {"error": type(e).__name__, "reason": R.redact(str(e), "error")[:300]})
        raise


def _assess(
    scope_path: str | Path,
    target: str | None = None,
    *,
    confirmer: Any = None,
    control: Any = None,
    engine: str = "openjarvis",
    run_id: str | None = None,
    mode: str = "allowlist",
    out_dir: str | Path = DEFAULT_OUT,
    model: str | None = None,
    real_model: bool = False,
    pack_dir: str | Path | None = None,
    llm: Any = None,
    hooks: Hooks | None = None,
    front_door: str = "cli",
) -> AssessmentResult:
    """Run the full pack against `target` (must be the manifest's target).

    `llm` overrides the engine instance (tests). Raises ConsentRequired,
    OpenJarvisMissing or PipelineError; never leaves the probe running."""
    from probe.server import ENDPOINT_AGENTS, ProbeAuth
    from probe.tools import Toolbox
    from vera.pack import PackError, default_pack_dir, load_pack

    hooks = hooks or Hooks()
    if mode not in ("interactive", "allowlist"):
        raise PipelineError("mode must be interactive or allowlist")
    mode_requested = mode
    if mode == "interactive":
        if front_door == "jarvis":
            raise PipelineError("interactive confirmation is for the CLI and API only; the voice front door is allowlist-only")
        if confirmer is None:
            raise PipelineError("--mode interactive needs an operator confirmer (CLI prompt or API)")
    if engine not in ENGINES:
        raise PipelineError(f"unknown engine {engine!r}; choose one of: {', '.join(ENGINES)}")
    scope_path = Path(scope_path)

    # 1. keys + manifest + consent: before OpenJarvis, sockets or files.
    try:
        secret_key, audit_key = require_keys()
    except MissingKey as e:
        raise PipelineError(str(e)) from None
    manifest = load_manifest(scope_path)  # ScopeError on a bad manifest
    if not manifest.consent_ack:
        # Audited by the Toolbox below only once a run folder exists; here we
        # refuse before anything is created or sent.
        require_consent(manifest)
    if target and _origin(target) != _origin(manifest.target):
        raise PipelineError(f"target {target} is not the scope manifest's target ({manifest.target}); "
                            "vERA only assesses the target the operator scoped")
    require_openjarvis()
    try:
        pack = load_pack(Path(pack_dir) if pack_dir else default_pack_dir())
    except PackError as e:
        raise PipelineError(f"pack invalid: {'; '.join(e.errors)[:300]}") from None
    if llm is None:
        eng, model_name = make_engine(engine, real_model=real_model, model=model)
    else:
        eng, model_name = llm, (model or SCRIPTED_MODEL)

    # 2. run folder + audit chain; record 1 = scope_loaded.
    run_id = run_id or new_run_id()
    out = Path(out_dir) / run_id
    if out.exists() and any(out.iterdir()):
        raise PipelineError(f"{out} already exists; refusing to overwrite a previous run")
    out.mkdir(parents=True, exist_ok=True)
    audit_path = out / "audit.jsonl"
    audit = AuditTrail(audit_path, key=audit_key)
    toolbox = Toolbox(audit, scope_path=scope_path, secret_key=secret_key, run_id=run_id)
    toolbox.load_scope()  # scope_loaded {run_id, manifest_sha256, js_rendering, ...}
    control.attach(audit)
    toolbox.cancelled = control.cancel_event
    toolbox.confirmer = confirmer if mode == "interactive" else None
    t0 = time.monotonic()
    audit.record("run_started", {"run_id": run_id, "front_door": front_door, "engine": engine, "model": model_name,
                                 "mode": mode, "mode_requested": mode_requested,
                                 "pack_version": pack.manifest.version})

    # 3. run-scoped tokens (memory only) + in-process probe on loopback.
    store = MemoryTokenStore()
    tokens: dict[str, str] = {}
    for agent in sorted(ENDPOINT_AGENTS):
        tok, rec = store.issue(agent)
        tokens[agent] = tok
        R.register_secret(tok)
    audit.record("run_tokens_issued", {"token_ids": {a: r.token_id for a, r in zip(sorted(ENDPOINT_AGENTS), store.records())},
                                       "storage": "memory"})
    toolbox.auth = ProbeAuth(store=store)

    run: _Run | None = None
    enforced: list[str] = []
    plan: list[str] = []
    try:
        with _loopback_no_proxy(), _probe_server(toolbox) as base_url:
            run = _Run(toolbox, pack, eng, model_name, base_url, tokens)
            summary = toolbox.summary
            roles = list((summary.auth or {}) if summary else {})

            # 4. plan
            hyp = [a for a in HYPOTHESIS_ORDER if a in pack.agents]
            res = run.run_agent("vera_orchestrator", {"hypothesis_agents": hyp, "target": manifest.target},
                                _INSTRUCTIONS["vera_orchestrator"])
            parsed = parse_plan(res.content if res else "")
            if parsed is None:
                audit.record("plan_invalid", {"reason": "no hypothesis agents in the orchestrator's answer",
                                              "default": hyp}, actor="vera_orchestrator")
                plan = hyp
            else:
                plan = parsed
            audit.record("plan", {"hypotheses": plan, "classes": [c for a in plan for c in AGENT_CLASSES[a]],
                                  "source": "default" if parsed is None else "orchestrator",
                                  "always": ["vera_mapper", "vera_verifier", "vera_explainer"]}, actor="vera_orchestrator")

            # 5. surface
            if not control.cancelled:
                run.run_agent("vera_mapper", {}, _INSTRUCTIONS["vera_mapper"])
            if toolbox.inventory is None and not control.cancelled:
                audit.record("mapper_enforced", {"reason": "mapper did not enumerate the surface"}, actor="vera_mapper")
                run.call_tool("vera_mapper", "surface_enumerate", depth=2)
            inv = toolbox.inventory
            eps, skipped = _safe_endpoints(inv)
            applicable = _applicable(eps, roles)
            missing = [a for a in applicable if a not in plan]
            if missing:
                audit.record("plan_mismatch", {"plan": plan, "inventory_suggests": applicable, "missing": missing,
                                               "action": "logged; plan not overridden"})

            # 6. hypotheses (a cancel stops new agents; in-flight probes finish)
            for i, agent in enumerate(plan):
                if control.cancelled:
                    audit.record("hypotheses_skipped", {"agents": plan[i:], "reason": "run cancelled"})
                    break
                task: dict[str, Any] = {"endpoints": eps, "roles": roles}
                run.run_agent(agent, task, _INSTRUCTIONS[agent])

            # candidates -> VERA ids (from the probe's own store only)
            seen: set[tuple] = set()
            counters: dict[str, int] = {}
            ids: dict[str, str] = {}  # finding id -> candidate id
            for cid, c in list(toolbox.candidates.items()):
                key = (vera_class(c.class_), c.endpoint, c.method, c.probe.tool, c.probe.args.get("param"),
                       c.title if c.class_.startswith("CONFIG") else "")
                if key in seen:
                    audit.record("candidate_duplicate", {"candidate_id": cid})
                    continue
                seen.add(key)
                vc = vera_class(c.class_)
                counters[vc] = counters.get(vc, 0) + 1
                fid = f"VERA-{vc}-{counters[vc]:03d}"
                toolbox.register_finding_id(fid, cid)
                ids[fid] = cid
            if hooks.before_verify:
                hooks.before_verify(list(ids))

            # 7. verifier — every id, enforced
            if ids:
                run.run_agent("vera_verifier", {"finding_ids": list(ids)}, _INSTRUCTIONS["vera_verifier"])
            for fid in ids:
                if fid not in toolbox.verifications:
                    audit.record("verifier_enforced", {"finding_id": fid, "reason": "verifier agent did not retest it"},
                                 actor="vera_verifier")
                    run.call_tool("vera_verifier", "independent_retest", finding_id=fid)
                    enforced.append(fid)
                if fid not in toolbox.verifications:  # fail closed: never report it as confirmed
                    raise PipelineError(f"{fid} could not be verified")

            confirmed = [f for f in ids if toolbox.verifications[f].reverified]

            # 8. explainer
            views = [_finding_view(f, toolbox.candidates[ids[f]]) for f in confirmed]
            remediations: dict[str, Remediation] = {}
            answer: dict[str, Any] = {}
            if views:
                res = run.run_agent("vera_explainer", {"findings": views}, _INSTRUCTIONS["vera_explainer"])
                answer = parse_remediations(res.content if res else "")
            for v in views:
                fid = v["id"]
                try:
                    rem = Remediation.model_validate(answer[fid])
                    source = "explainer"
                except (KeyError, ValidationError, TypeError):
                    rem = template(v)
                    source = "template"
                    audit.record("explainer_fallback", {"finding_id": fid, "reason": "missing or invalid remediation"},
                                 actor="vera_explainer")
                rem = Remediation.model_validate(R.redact_obj(rem.model_dump(), "evidence"))
                remediations[fid] = rem
                audit.record("remediation_written", {"finding_id": fid, "source": source}, actor="vera_explainer")
    finally:
        if run is not None:
            run.close()

    # 9. findings, ledger, files
    findings: list[Finding] = []
    hardening: list[Finding] = []
    unverified: list[Finding] = []
    for fid, cid in ids.items():
        c = toolbox.candidates[cid]
        vr = toolbox.verifications[fid]
        ev = c.evidence.model_copy(update={"reverified": vr.reverified, "reverify_observation": vr.observation})
        rem = remediations.get(fid) or template(_finding_view(fid, c))
        f = Finding(id=fid, title=c.title, **{"class": vera_class(c.class_)}, severity=c.severity,  # type: ignore[arg-type]
                    confidence=vr.confidence_after, target=c.target, endpoint=c.endpoint, method=c.method, evidence=ev,
                    rationale=c.rationale, remediation=rem, probe=c.probe)
        if not vr.reverified:
            unverified.append(f)
        elif f.severity == "Hardening":
            hardening.append(f)
        else:
            findings.append(f)

    tested = sorted({_tested_line(r) for r in _tool_calls(audit_path, audit_key) if _tested_line(r)})
    probed = {r["payload"]["args"].get("endpoint") for r in _tool_calls(audit_path, audit_key)}
    unknown = sorted(set(skipped) | {f"GET {e['path']} (no hypothesis probe ran)" for e in eps if e["path"] not in probed})
    if "vera_h_logic" in plan:
        unknown.append("LOGIC: no non-destructive business-logic check applied")
    run_status = "cancelled" if control.cancelled else "complete"
    audit.record("run_completed", {"run_id": run_id, "status": run_status, "confirmed": [f.id for f in findings], "hardening": [f.id for f in hardening],
                                   "unverified": [f.id for f in unverified], "verifier_enforced": enforced})
    extra_blocked = [b for b in (inv.blocked if inv else []) if b.reason == "js_rendering_unavailable"]
    extra_blocked += [BlockedEntry(reason=link_block_reason(u), target=u) for u in (inv.out_of_scope_links if inv else [])]
    cov = toolbox.coverage(tested=tested, unknown=unknown, duration_s=round(time.monotonic() - t0, 3))
    seen_b: set[tuple[str, str]] = set()
    blocked: list[BlockedEntry] = []
    for b in [*cov.blocked, *extra_blocked]:
        if (b.reason, b.target) not in seen_b:
            seen_b.add((b.reason, b.target))
            blocked.append(b)
    cov = cov.model_copy(update={"blocked": blocked})
    header = ReportHeader(
        target=manifest.target, operator=manifest.operator, vera_version=__version__, mode=mode,  # type: ignore[arg-type]
        run_id=run_id, manifest_sha256=toolbox.manifest_sha256 or "", audit_records=cov.audit_records,
        audit_last_hash=cov.audit_last_hash, js_rendering=manifest.js_rendering,
        audit_path=str(audit_path), audit_run_id=run_id, run_status=run_status,
    )
    report = AssessmentReport(header=header, coverage=cov, findings=findings, hardening=hardening,
                              unverified=unverified, notes=list(toolbox.hardening_notes))
    findings_path, coverage_path = out / "findings.json", out / "coverage.json"
    doc = report.model_dump(mode="json", by_alias=True)
    doc.pop("coverage")
    findings_path.write_text(json.dumps(R.redact_obj(doc, "evidence"), indent=2) + "\n")
    coverage_path.write_text(json.dumps(R.redact_obj(cov.model_dump(mode="json"), "evidence"), indent=2) + "\n")
    from vera.report.builder import write_report

    report_path = write_report(findings_path, coverage_path)  # offline renderer, same as `vera report`
    return AssessmentResult(
        run_id=run_id, out_dir=out, report=report, coverage=cov, plan=plan, findings_path=findings_path,
        coverage_path=coverage_path, audit_path=audit_path, head_path=head_path_for(audit_path),
        candidates=len(ids), enforced_retests=enforced, report_path=report_path,
    )


def _tool_calls(audit_path: Path, key: bytes) -> list[dict[str, Any]]:
    from vera.audit import read_records

    return [r for r in read_records(audit_path) if r["event"] == "tool_call"
            and r["payload"].get("tool", "").startswith("confirm_")]


def _tested_line(r: dict[str, Any]) -> str:
    from probe.tools import probe_label

    return probe_label(r["payload"]["tool"], r["payload"].get("args", {}))


def latest_run(out_dir: str | Path = DEFAULT_OUT) -> Path | None:
    """The most recent run folder holding a findings.json."""
    root = Path(out_dir)
    if not root.is_dir():
        return None
    runs = [p for p in root.iterdir() if (p / "findings.json").is_file()]
    return max(runs, key=lambda p: (p / "findings.json").stat().st_mtime_ns, default=None)


def load_findings(run_dir: Path) -> dict[str, Any]:
    return json.loads((run_dir / "findings.json").read_text())


__all__ = [
    "AssessmentResult", "ConsentRequired", "Hooks", "OpenJarvisMissing", "PipelineError", "ScopeError",
    "latest_run", "load_findings", "run_assessment", "vera_class",
]


def summary_lines(report: AssessmentReport | dict[str, Any], coverage: CoverageLedger | dict[str, Any] | None = None,
                  *, paths: dict[str, str] | None = None) -> list[str]:
    """The stdout summary both front doors print: findings table + coverage."""
    doc = report.model_dump(mode="json", by_alias=True) if isinstance(report, AssessmentReport) else report
    cov = coverage.model_dump(mode="json") if isinstance(coverage, CoverageLedger) else (coverage or doc.get("coverage") or {})
    rows = [(f["id"], f["severity"], f["confidence"], f"{f['method']} {f['endpoint']}", f["title"])
            for sec in ("findings", "hardening", "unverified") for f in doc.get(sec, [])]
    head = ("ID", "Severity", "Confidence", "Endpoint", "Title")
    widths = [max([len(head[i])] + [len(r[i]) for r in rows]) for i in range(4)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths) + "  {}"
    out = [f"vERA findings — {doc['header']['target']} (run {doc['header']['run_id']})", ""]
    out.append(fmt.format(*head))
    out.append(fmt.format(*("-" * w for w in widths), "-" * 5))
    out += [fmt.format(*r) for r in rows] or ["(no findings)"]
    out.append("")
    n = {s: len(doc.get(s, [])) for s in ("findings", "hardening", "unverified", "notes")}
    out.append(f"Confirmed: {n['findings']}   Hardening: {n['hardening']}   Unverified (appendix): {n['unverified']}   "
               f"Notes: {n['notes']}")
    if cov:
        out.append(f"Coverage: tested {len(cov.get('tested', []))}, blocked {len(cov.get('blocked', []))}, "
                   f"unknown {len(cov.get('unknown', []))}; requests sent {cov.get('requests_sent', 0)}; "
                   f"{cov.get('duration_s', 0):.1f}s; budget exhausted: {'yes' if cov.get('budget_exhausted') else 'no'}")
        for b in cov.get("blocked", []):
            out.append(f"  blocked: {b['reason']}  {b['target']}")
        if cov.get("js_rendering_caveat"):
            out.append(f"Caveat: {cov['js_rendering_caveat']}")
    h = doc["header"]
    out.append(f"Audit: {h.get('audit_path')} ({h['audit_records']} records, last hash {h['audit_last_hash'][:16]}…)")
    for k, v in (paths or {}).items():
        out.append(f"{k}: {v}")
    return out
