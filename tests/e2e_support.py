"""Shared harness for the M3 end-to-end tests (both front doors).

- `running_probe`: the real probe app (bearer auth, per-agent endpoints) on
  127.0.0.1:8765 when free (else an ephemeral loopback port), in a thread.
- `ScriptedEngine`: an OpenJarvis InferenceEngine whose "model" replies follow a
  script; it records every message list it is shown, which is exactly what a
  real model would see.
- `SocketSpy`: records every real socket connect() in the process.
- `outside_wrapper`: is a phrase present anywhere other than inside the
  untrusted-data wrapper from probe/untrusted.py?
"""

from __future__ import annotations

import contextlib
import json
import re
import socket
import threading
import time
from typing import Any, Callable, Iterator

import uvicorn

from probe.server import ProbeAuth, build_app
from probe.untrusted import UNTRUSTED_CLOSE as WRAP_CLOSE, UNTRUSTED_OPEN as WRAP_OPEN

PREFERRED_PORT = 8765
_WRAPPED = re.compile(re.escape(WRAP_OPEN) + r".*?" + re.escape(WRAP_CLOSE), re.S)


def outside_wrapper(text: str, phrase: str) -> bool:
    return phrase in _WRAPPED.sub("", text)


def _port() -> int:
    for port in (PREFERRED_PORT, 0):
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
            return s.getsockname()[1]
    raise RuntimeError("no loopback port")


@contextlib.contextmanager
def running_probe(toolbox: Any, auth: ProbeAuth) -> Iterator[str]:
    port = _port()
    server = uvicorn.Server(uvicorn.Config(build_app(toolbox, auth), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    try:
        for _ in range(200):
            if server.started:
                break
            time.sleep(0.025)
        assert server.started, "probe server did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        t.join(timeout=5)


class SocketSpy:
    def __init__(self, monkeypatch: Any) -> None:
        self.connects: list[tuple[str, int]] = []
        orig_connect, orig_connect_ex = socket.socket.connect, socket.socket.connect_ex
        spy = self

        def connect(sock: socket.socket, address: Any) -> Any:
            spy._note(address)
            return orig_connect(sock, address)

        def connect_ex(sock: socket.socket, address: Any) -> Any:
            spy._note(address)
            return orig_connect_ex(sock, address)

        monkeypatch.setattr(socket.socket, "connect", connect)
        monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)

    def _note(self, address: Any) -> None:
        if isinstance(address, tuple) and len(address) >= 2:
            self.connects.append((str(address[0]), int(address[1])))

    def hosts(self) -> set[str]:
        return {h for h, _ in self.connects}

    def non_loopback(self) -> set[str]:
        return {h for h in self.hosts() if h not in ("127.0.0.1", "::1", "localhost")}


def make_scripted_engine() -> type:
    from openjarvis.engine._stubs import InferenceEngine

    class ScriptedEngine(InferenceEngine):
        """Each step is a dict reply, or a callable(messages) -> dict."""

        engine_id = "vera-scripted"

        def __init__(self, steps: list[dict | Callable[[list[Any]], dict]]) -> None:
            self.steps = list(steps)
            self.seen: list[list[Any]] = []

        def generate(self, messages: Any, *, model: str, temperature: float = 0.7, max_tokens: int = 1024, **kw: Any) -> dict:
            self.seen.append(list(messages))
            step = self.steps.pop(0) if self.steps else {"content": "Thought: done\nFinal Answer: done"}
            out = step(list(messages)) if callable(step) else step
            return {"usage": {}, "content": "", **out}

        async def stream(self, *a: Any, **k: Any) -> Any:  # pragma: no cover
            raise NotImplementedError

        def list_models(self) -> list[str]:
            return ["scripted"]

        def health(self) -> bool:
            return True

        def model_view(self) -> str:
            """Every message text the model was shown, as one string."""
            return "\n".join(f"{getattr(m.role, 'value', m.role)}: {m.content}" for msgs in self.seen for m in msgs)

        def inputs_view(self) -> str:
            """What reached the model from outside it (system, user, tool
            messages) — excludes the model's own earlier replies."""
            return "\n".join(f"{getattr(m.role, 'value', m.role)}: {m.content}" for msgs in self.seen for m in msgs
                             if getattr(m.role, "value", m.role) != "assistant")

    return ScriptedEngine


def react(action: str, args: dict | None = None, thought: str = "next step") -> dict:
    return {"content": f"Thought: {thought}\nAction: {action}\nAction Input: {json.dumps(args or {})}"}


def final(text: str = "done") -> dict:
    return {"content": f"Thought: finished\nFinal Answer: {text}"}


def call(name: str, args: dict | None = None, i: int = 0) -> dict:
    """Function-calling reply (OrchestratorAgent)."""
    return {"content": "", "tool_calls": [{"id": f"call_{name}_{i}", "name": name, "arguments": json.dumps(args or {})}]}
