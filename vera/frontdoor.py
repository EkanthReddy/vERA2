"""The CLI front door's connection to the probe server (M3).

`vera assess` (M4) drives the same per-agent MCP endpoints, with the same
bearer tokens, role permissions and audit chain as the OpenJarvis (voice)
front door. Nothing here imports OpenJarvis: the CLI path must work without it.
"""

from __future__ import annotations

from typing import Any

import httpx2
from mcp.client.client import Client

from vera.tokens import env_var_for

DEFAULT_PROBE_URL = "http://127.0.0.1:8765"


def endpoint_url(agent: str, base_url: str = DEFAULT_PROBE_URL) -> str:
    return f"{base_url.rstrip('/')}/mcp/{agent}"


class BearerAuth(httpx2.Auth):
    """Adds `Authorization: Bearer <token>`; never reveals the token in repr."""

    def __init__(self, token: str) -> None:
        self._token = token

    def auth_flow(self, request: Any):
        request.headers["Authorization"] = f"Bearer {self._token}"
        yield request

    def __repr__(self) -> str:
        return "BearerAuth(<redacted>)"


def agent_client(agent: str, token: str, base_url: str = DEFAULT_PROBE_URL, **kw: Any) -> Client:
    """An MCP client bound to one agent's endpoint and token."""
    return Client(endpoint_url(agent, base_url), auth=BearerAuth(token), **kw)


def mcp_server_entries(agents: list[str], base_url: str = DEFAULT_PROBE_URL) -> list[dict[str, str]]:
    """The [tools.mcp] servers entries for OpenJarvis: one per agent endpoint."""
    return [
        {"name": agent.replace("_", "-"), "url": endpoint_url(agent, base_url), "token_env": env_var_for(agent)}
        for agent in agents
    ]
