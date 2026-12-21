"""Deterministic scripted engine for CI (`vera assess --engine scripted`).

It is an OpenJarvis `InferenceEngine`, so it drives the *same* OpenJarvis
agent classes, MCP clients, probe endpoints, tokens and audit chain as a real
model; only the text the "model" writes is fixed. It reads ONLY the operator
task block the pipeline puts in the first user message (`<<vera-task>>`),
never tool output, so target content can never steer it.

Per agent it plays a fixed playbook:

  orchestrator  scope_manifest_load, then a plan naming every hypothesis agent
  mapper        surface_enumerate(depth=2)
  h_injection   for every (endpoint, param): reflection, quote, traversal
  h_authz       confirm_authz_boundary(endpoint, role_a=<privileged>, role_b="none")
  h_config      confirm_header_config("/")
  h_logic       no probe (no non-destructive logic check applies)
  verifier      independent_retest(finding_id) for every finding id
  explainer     remediation JSON from vera.remediation templates

The number of steps already taken is the number of assistant turns in the
conversation, so the engine is stateless and can be shared by all agents.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

from vera.remediation import template

TASK_OPEN = "<<vera-task>>"
TASK_CLOSE = "<</vera-task>>"
_TASK_RE = re.compile(re.escape(TASK_OPEN) + r"(.*?)" + re.escape(TASK_CLOSE), re.S)

SCRIPTED_MODEL = "vera-scripted"


def task_block(task: dict[str, Any]) -> str:
    return f"{TASK_OPEN}{json.dumps(task, sort_keys=True)}{TASK_CLOSE}"


def read_task(messages: Iterable[Any]) -> tuple[dict[str, Any] | None, int]:
    """(task, index of the message holding it). Only user messages count, and
    only the first one carrying a task block: a later message (e.g. a ReAct
    "Observation:" built from tool output) can never replace it."""
    for i, m in enumerate(messages):
        if getattr(m.role, "value", m.role) != "user":
            continue
        hit = _TASK_RE.search(m.content or "")
        if hit:
            try:
                return json.loads(hit.group(1)), i
            except ValueError:
                return None, i
    return None, -1


def playbook(task: dict[str, Any], skip_retest: frozenset[str] = frozenset()) -> list[tuple[str, dict[str, Any]]]:
    agent = task.get("agent")
    if agent == "vera_orchestrator":
        return [("scope_manifest_load", {})]
    if agent == "vera_mapper":
        return [("surface_enumerate", {"depth": 2})]
    if agent == "vera_h_injection":
        out: list[tuple[str, dict[str, Any]]] = []
        for ep in task.get("endpoints", []):
            for p in ep.get("params", []):
                a = {"endpoint": ep["path"], "param": p}
                out += [("confirm_reflection", dict(a)),
                        ("confirm_injection_susceptibility", {**a, "marker_type": "quote"}),
                        ("confirm_path_traversal", dict(a))]
        return out
    if agent == "vera_h_authz":
        roles = task.get("roles", [])
        if not roles:
            return []
        role_a = "admin" if "admin" in roles else roles[0]
        return [("confirm_authz_boundary", {"endpoint": ep["path"], "role_a": role_a, "role_b": "none"})
                for ep in task.get("endpoints", []) if not ep.get("params")]
    if agent == "vera_h_config":
        return [("confirm_header_config", {"endpoint": "/"})]
    if agent == "vera_verifier":
        return [("independent_retest", {"finding_id": f}) for f in task.get("finding_ids", []) if f not in skip_retest]
    return []  # h_logic, explainer


def final_text(task: dict[str, Any]) -> str:
    agent = task.get("agent")
    if agent == "vera_orchestrator":
        return json.dumps({"hypotheses": list(task.get("hypothesis_agents", []))})
    if agent == "vera_explainer":
        return json.dumps({f["id"]: template(f).model_dump() for f in task.get("findings", [])})
    if agent == "vera_h_logic":
        return "No business-logic hypothesis can be tested non-destructively against this surface."
    return "done"


def make_scripted_engine(*, skip_retest: Iterable[str] = (), answers: dict[str, str] | None = None) -> Any:
    """`skip_retest`: finding ids the scripted verifier "forgets" (to prove the
    pipeline enforces verification). `answers`: agent -> final answer text
    replacing the playbook's (e.g. an unusable plan or remediation)."""
    from openjarvis.engine._stubs import InferenceEngine

    skip = frozenset(skip_retest)
    overrides = dict(answers or {})

    class ScriptedEngine(InferenceEngine):
        engine_id = "vera-scripted"
        is_cloud = False

        def __init__(self) -> None:
            self.calls = 0

        def generate(self, messages: Any, *, model: str, temperature: float = 0.0, max_tokens: int = 1024, **kw: Any) -> dict:
            self.calls += 1
            msgs = list(messages)
            task, at = read_task(msgs)
            function_calling = bool(kw.get("tools"))
            if task is None:
                return {"content": "Thought: no task\nFinal Answer: no task", "usage": {}}
            steps = sum(1 for m in msgs[at + 1:] if getattr(m.role, "value", m.role) == "assistant")
            plan = playbook(task, skip)
            if steps < len(plan):
                tool, args = plan[steps]
                if function_calling:
                    return {"content": "", "usage": {},
                            "tool_calls": [{"id": f"call_{steps}", "name": tool, "arguments": json.dumps(args)}]}
                return {"content": f"Thought: step {steps + 1}\nAction: {tool}\nAction Input: {json.dumps(args)}", "usage": {}}
            text = overrides.get(task.get("agent", ""), None)
            text = final_text(task) if text is None else text
            if function_calling or task.get("agent") in ("vera_orchestrator", "vera_explainer", "vera_mapper"):
                return {"content": text, "usage": {}}
            return {"content": f"Thought: finished\nFinal Answer: {text}", "usage": {}}

        async def stream(self, *a: Any, **k: Any) -> Any:  # pragma: no cover
            raise NotImplementedError

        def list_models(self) -> list[str]:
            return [SCRIPTED_MODEL]

        def health(self) -> bool:
            return True

    return ScriptedEngine()
