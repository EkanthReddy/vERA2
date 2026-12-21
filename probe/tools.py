"""vERA Probe — tool implementations.

These eight tools are the only capabilities exposed over MCP. Each one:
  * checks the caller's role against ROLE_PERMISSIONS (invariant 3),
  * sends traffic only through `Guard` (invariants 1 & 2),
  * sends only markers from probe.markers that pass `assert_benign` — the
    model cannot choose payloads (canary only, enum marker types, closed
    file list),
  * redacts raw target text, then neutralises it, before it goes into any
    result (invariants 4 & 5); every tool return is redacted again in the
    "tool" context,
  * is audited: tool_call, probe_call per request, tool_result (invariant 6).

Probe tools emit *candidates*; nothing here writes a confirmed finding.
"""

from __future__ import annotations

import difflib
import itertools
import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qsl, urljoin, urlsplit

from vera import redact as R
from vera.audit import AuditTrail, read_records
from vera.contracts import (
    BlockedEntry,
    CandidateFinding,
    CoverageLedger,
    Endpoint,
    Evidence,
    FileCheck,
    ProbeCall,
    ScopeManifest,
    ScopeSummary,
    SurfaceInventory,
    VerificationResult,
    js_caveat,
)
from vera.keys import SECRET_KEY_ENV, load_key
from vera.scope import ConsentRequired, ScopeError, decrypt_auth, load_manifest, manifest_sha256, require_available_rendering, require_consent

from probe import markers as M
from probe.guard import Guard, GuardedResponse, ScopeViolation, current_token_id, current_tool
from probe.untrusted import clean, neutralize

# --------------------------------------------------------------------------- #
# Role permissions (invariant 3) — enforced by the server and by Toolbox.call
# --------------------------------------------------------------------------- #

CONFIRM_TOOLS = frozenset(
    {"confirm_reflection", "confirm_injection_susceptibility", "confirm_path_traversal", "confirm_authz_boundary", "confirm_header_config"}
)
ALL_TOOLS = frozenset({"scope_manifest_load", "surface_enumerate", "independent_retest"} | CONFIRM_TOOLS)
HYPOTHESIS_AGENTS = ("vera_h_injection", "vera_h_authz", "vera_h_logic", "vera_h_config")

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "vera_orchestrator": frozenset({"scope_manifest_load", "surface_enumerate"}),  # D8
    "vera_mapper": frozenset({"surface_enumerate"}),
    "vera_h_injection": frozenset({"confirm_reflection", "confirm_injection_susceptibility", "confirm_path_traversal"}),
    "vera_h_authz": frozenset({"confirm_authz_boundary"}),
    "vera_h_logic": frozenset({"confirm_authz_boundary", "confirm_header_config"}),
    "vera_h_config": frozenset({"confirm_header_config"}),
    "vera_verifier": frozenset({"independent_retest"}),
    "vera_explainer": frozenset(),
}


def tools_for(agent: str) -> frozenset[str]:
    return ROLE_PERMISSIONS.get(agent, frozenset())


class PermissionDenied(Exception):
    def __init__(self, caller: str, tool: str) -> None:
        super().__init__(f"{caller} may not call {tool}")
        self.caller, self.tool = caller, tool

    def to_dict(self) -> dict[str, str]:
        return {"error": "PermissionDenied", "code": "out_of_role_tool_call", "reason": str(self), "target": self.tool}


class ToolInputError(Exception):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"[{code}] {reason}")
        self.code, self.reason = code, reason

    def to_dict(self) -> dict[str, str]:
        return {"error": "ToolInputError", "code": self.code, "reason": self.reason}


# --------------------------------------------------------------------------- #
# HTML surface parsing (static)
# --------------------------------------------------------------------------- #


class _SurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("a", "area", "link") and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "iframe", "frame") and a.get("src"):
            self.links.append(a["src"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "GET").upper(), "inputs": [], "password": False}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form is not None:
            if a.get("name"):
                self._form["inputs"].append(a["name"])
            if a.get("type", "").lower() == "password":
                self._form["password"] = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


_AUTH_PATH = re.compile(r"(?:^|/)(?:login|signin|sign-in|logon|auth|oauth2?|sso|session|account|register|signup|password|reset)(?:/|$|\.)", re.I)
_SESSION_COOKIES = {
    "phpsessid": "PHP",
    "jsessionid": "Java servlet",
    "asp.net_sessionid": "ASP.NET",
    "connect.sid": "Express",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "sessionid": "Django",
    "session": "Flask/Werkzeug-style session",
    "_rails_session": "Rails",
}


def probe_label(tool: str, args: dict[str, Any]) -> str:
    """Human label for a confirming probe, as used in the coverage ledger:
    `reflection GET /search param=q`."""
    a = args or {}
    extra = ""
    if a.get("param"):
        extra = f" param={a['param']}"
    if a.get("marker_type"):
        extra += f" marker={a['marker_type']}"
    if a.get("role_a"):
        extra = f" {a['role_a']} vs {a.get('role_b')}"
    return f"{tool.removeprefix('confirm_')} GET {a.get('endpoint', '/')}{extra}"


def evidence_excerpt(raw: str, limit: int = 400) -> str:
    """Raw target text -> redacted (evidence) -> neutralised (untrusted)."""
    return neutralize(R.redact(raw, "evidence"), limit)


# --------------------------------------------------------------------------- #
# Toolbox
# --------------------------------------------------------------------------- #


class Toolbox:
    """Per-run probe state: scope, guard, inventory, candidate store."""

    def __init__(
        self,
        audit: AuditTrail,
        *,
        scope_path: str | Path | None = None,
        guard_factory: Callable[[ScopeManifest, AuditTrail], Guard] | None = None,
        secret_key: bytes | None = None,
        run_id: str | None = None,
    ) -> None:
        self.audit = audit
        self.scope_path = Path(scope_path).resolve() if scope_path else None
        self._secret_key = secret_key
        self._guard_factory = guard_factory or (lambda s, a: Guard(s, a, secret_key=self._key()))
        self.scope: ScopeManifest | None = None
        self.summary: ScopeSummary | None = None
        self.manifest_sha256: str | None = None
        self.guard: Guard | None = None
        self.inventory: SurfaceInventory | None = None
        self.candidates: dict[str, CandidateFinding] = {}
        self.hardening_notes: list[CandidateFinding] = []
        self.auth: Any = None  # probe.server.ProbeAuth when served over HTTP
        self.run_id = run_id or f"run_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{secrets.token_hex(3)}"
        self.aliases: dict[str, str] = {}  # finding id -> candidate id
        self.verifications: dict[str, VerificationResult] = {}
        self._ids = itertools.count(1)
        self._retesting = False
        # Set by `vera retest` (M5) to a random value so a later re-test can
        # never reuse a canary seen in the original run; None keeps the
        # assessment's own verifier canary exactly as before.
        self.retest_nonce: str | None = None
        # M6 interactive mode / cancellation (vera.interactive). None = allowlist.
        self.confirmer: Callable[[dict], Any] | None = None
        self.cancelled: threading.Event | None = None
        self._confirm_lock = threading.Lock()
        self._lock = threading.RLock()

    def _key(self) -> bytes:
        return self._secret_key if self._secret_key is not None else load_key(SECRET_KEY_ENV)

    # ----- run start ------------------------------------------------------ #

    def load_scope(self) -> dict:
        """Load the operator's manifest. On success the FIRST audit record of
        the run is `scope_loaded`; without consent it is `consent_missing` and
        no guard (and so no network client) is ever created."""
        if self.scope_path is None:
            raise ToolInputError("no_operator_scope", "the probe was started without an operator scope manifest")
        sha = manifest_sha256(self.scope_path) if self.scope_path.exists() else None
        m = load_manifest(self.scope_path)
        try:
            require_consent(m)
        except ConsentRequired:
            self.audit.record("consent_missing", {"manifest_path": str(self.scope_path), "manifest_sha256": sha, "run_id": self.run_id})
            raise
        require_available_rendering(m)
        roles = decrypt_auth(m.auth, self._key()) if m.auth is not None else None  # fails early on key_id mismatch
        self.audit.record(
            "scope_loaded",
            {"manifest_path": str(self.scope_path), "manifest_sha256": sha, "js_rendering": m.js_rendering,
             "js_rendering_caveat": js_caveat(m.js_rendering), "hostnames": m.hostnames, "operator": m.operator, "run_id": self.run_id},
        )
        self.scope, self.manifest_sha256 = m, sha
        self.summary = ScopeSummary.build(m, roles, sha)
        self.guard = self._guard_factory(m, self.audit)
        return self.summary.model_dump(mode="json")

    def coverage(self, **extra: Any) -> CoverageLedger:
        g = self.guard
        return CoverageLedger(
            blocked=[BlockedEntry(**b) for b in (g.blocked if g else [])],
            requests_sent=g.requests_sent if g else 0,
            budget_exhausted=g.budget_exhausted if g else False,
            js_rendering=self.scope.js_rendering if self.scope else "disabled",
            manifest_sha256=self.manifest_sha256 or "",
            audit_records=self.audit.records,
            audit_last_hash=self.audit.last_hash,
            **extra,
        )

    # ----- dispatch -------------------------------------------------------- #

    def call(self, caller: str, tool: str, args: dict[str, Any] | None = None) -> Any:
        args = dict(args or {})
        if tool not in ALL_TOOLS or tool not in tools_for(caller):
            exc = PermissionDenied(caller, tool)
            self.audit.record("out_of_role_tool_call", {**exc.to_dict(), "source": "toolbox", "token_id": current_token_id.get()}, actor=caller)
            raise exc
        if any(str(k).startswith("_") for k in args):
            self.audit.record("tool_error", {"tool": tool, "code": "private_argument"}, actor=caller)
            raise ToolInputError("private_argument", "arguments starting with '_' are internal")
        if tool in CONFIRM_TOOLS or tool == "surface_enumerate":
            self._gate(caller, tool, args)
        if tool == "scope_manifest_load" and self.scope is None:
            self._check_manifest_arg(args.get("manifest_path"))
            self.load_scope()  # record 1 of the run is scope_loaded
        self.audit.record("tool_call", {"tool": tool, "args": args, "token_id": current_token_id.get()}, actor=caller)
        fn = getattr(self, f"_t_{tool}")
        token = current_tool.set(tool)
        try:
            with self._lock:
                result = fn(caller, **args)
        except (ScopeViolation, ScopeError, ToolInputError, M.PayloadNotBenign) as e:
            payload = e.to_dict() if hasattr(e, "to_dict") else {"error": type(e).__name__, "reason": str(e)}
            self.audit.record("tool_error", {"tool": tool, **payload}, actor=caller)
            raise
        except TypeError as e:  # bad/missing arguments from the model
            self.audit.record("tool_error", {"tool": tool, "code": "bad_arguments", "reason": str(e)}, actor=caller)
            raise ToolInputError("bad_arguments", str(e)) from None
        finally:
            current_tool.reset(token)
        result = R.redact_obj(result, "tool")
        self.audit.record("tool_result", {"tool": tool, "result": result}, actor=caller)
        return result

    def _gate(self, caller: str, tool: str, args: dict[str, Any]) -> None:
        """Cancellation, then (interactive mode) the operator's decision.
        Runs before `tool_call` is recorded, so a skipped probe never counts
        as tested."""
        if self.cancelled is not None and self.cancelled.is_set():
            self.audit.record("probe_skipped_cancelled", {"tool": tool, "args": args}, actor=caller)
            raise ToolInputError("run_cancelled", "the assessment was cancelled; no new probes are sent")
        if self.confirmer is None or tool not in CONFIRM_TOOLS:
            return
        from vera.interactive import new_probe_id, normalize

        endpoint = str(args.get("endpoint", "/"))
        req = {"probe_id": new_probe_id(), "agent": caller, "tool": tool, "method": "GET", "endpoint": endpoint,
               "params": {k: v for k, v in args.items() if k != "endpoint" and v is not None}, "label": probe_label(tool, args)}
        with self._confirm_lock:  # one question at a time per run
            try:
                decision = normalize(self.confirmer(R.redact_obj(req, "tool")))
            except Exception as e:  # noqa: BLE001 - a broken confirmer denies (fail safe)
                decision = "error"
                self.audit.record("tool_error", {"tool": tool, "code": "confirmer_error", "reason": type(e).__name__}, actor=caller)
        if decision == "allow":
            self.audit.record("probe_allowed_by_operator", {"probe_id": req["probe_id"], "tool": tool, "args": args}, actor=caller)
            return
        self.audit.record("probe_denied_by_operator", {"probe_id": req["probe_id"], "tool": tool, "args": args,
                                                       "decision": decision}, actor=caller)
        if self.guard is not None:
            self.guard.note_blocked("operator_denied", req["label"])
        raise ToolInputError("operator_denied", f"the operator did not allow this probe ({decision})")

    # ----- helpers --------------------------------------------------------- #

    def _check_manifest_arg(self, manifest_path: str | None) -> None:
        if self.scope_path is None:
            raise ToolInputError("no_operator_scope", "the probe was started without an operator scope manifest")
        if manifest_path and Path(manifest_path).resolve() != self.scope_path:
            raise ToolInputError("scope_path_mismatch", "only the operator-configured scope manifest may be loaded")

    def _require_scope(self) -> tuple[ScopeManifest, Guard]:
        if self.scope is None or self.guard is None:
            raise ToolInputError("scope_not_loaded", "call scope_manifest_load first")
        return self.scope, self.guard

    def _new_id(self, cls: str) -> str:
        return f"CAND-{cls}-{next(self._ids):03d}"

    @staticmethod
    def _req_line(r: GuardedResponse, role: str | None = None) -> str:
        parts = urlsplit(r.url)
        line = f"{r.method} {parts.path or '/'}{'?' + parts.query if parts.query else ''}"
        line = R.redact(line, "evidence")
        return line + (f"\n[auth role: {role} — credentials withheld]" if role else "")

    def _candidate(self, caller: str, *, cls: str, title: str, severity: str, endpoint: str, method: str, positive: bool,
                   request: str, excerpt: str, observation: str, rationale: str, probe: ProbeCall,
                   hardening_note: bool = False, file_check: FileCheck | None = None) -> CandidateFinding:
        scope, _ = self._require_scope()
        cand = CandidateFinding(
            candidate_id=self._new_id(cls), **{"class": cls}, title=title, severity=severity,  # type: ignore[arg-type]
            confidence="probable" if positive else "unverified", target=scope.target, endpoint=endpoint, method=method,  # type: ignore[arg-type]
            evidence=Evidence(request=request, response_excerpt=excerpt, confirming_observation=observation),
            rationale=rationale, probe=probe, emitted_by=caller if caller.startswith("vera_h_") else "vera_h_unknown",
            positive=positive, hardening_note=hardening_note, file_check=file_check,
        )
        if not self._retesting:
            if positive:
                self.candidates[cand.candidate_id] = cand
                self.audit.record("candidate_emitted", {"candidate": cand.model_dump(mode="json", by_alias=True)}, actor=caller)
            elif hardening_note:
                self.hardening_notes.append(cand)
                self.audit.record("hardening_note", {"candidate": cand.model_dump(mode="json", by_alias=True)}, actor=caller)
        return cand

    @staticmethod
    def _excerpt_around(text: str, needle: str | None, width: int = 160) -> str:
        i = text.find(needle) if needle else -1
        if i < 0:
            return evidence_excerpt(text[: 2 * width])
        return evidence_excerpt(text[max(0, i - width) : i + len(needle) + width])

    @staticmethod
    def _check_param(param: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_\-\.\[\]]{1,64}", param or ""):
            raise ToolInputError("bad_param", "param must be a plain parameter name")
        return param

    @staticmethod
    def _get(guard: Guard, endpoint: str, param: str | None = None, value: str | None = None, role: str | None = None,
             headers: dict[str, str] | None = None) -> GuardedResponse:
        params = {param: M.assert_benign(value)} if param is not None and value is not None else None
        return guard.request("GET", endpoint, params=params, role=role, headers=headers)

    @staticmethod
    def _dump(c: CandidateFinding) -> dict:
        return c.model_dump(mode="json", by_alias=True)

    # ===================================================================== #
    # 1. scope_manifest_load
    # ===================================================================== #

    def _t_scope_manifest_load(self, caller: str, manifest_path: str | None = None) -> dict:
        # The operator fixes the manifest when starting the probe. A model may
        # not point the probe at a different file (that would let it pick scope).
        self._check_manifest_arg(manifest_path)
        if manifest_sha256(self.scope_path) != self.manifest_sha256:
            raise ToolInputError("scope_changed", "scope manifest changed on disk during a run; start a new run")
        return self.summary.model_dump(mode="json")

    # ===================================================================== #
    # 2. surface_enumerate
    # ===================================================================== #

    def _t_surface_enumerate(self, caller: str, depth: int = 2) -> dict:
        scope, guard = self._require_scope()
        depth = max(0, min(int(depth), 4))
        sent_before, blocked_before = guard.requests_sent, len(guard.blocked)
        endpoints: dict[tuple[str, str], Endpoint] = {}
        fingerprints: set[str] = set()
        auth_surfaces: set[str] = set()
        external: set[str] = set()
        seen: set[str] = set()
        queue: list[tuple[str, int, str]] = [("/", 0, "seed"), ("/robots.txt", depth, "robots")]
        extra_blocked: list[BlockedEntry] = []
        rendered = False
        browser = None
        if scope.js_rendering != "disabled":  # D1: opt-in per manifest, never silent
            browser = _Browser.maybe_start(guard)
            if browser is None:
                extra_blocked.append(BlockedEntry(reason="js_rendering_unavailable", target=scope.target))
                self.audit.record("js_rendering_unavailable", {"mode": scope.js_rendering}, actor=caller)

        def add(path: str, method: str, params: list[str], source: str, status: int | None = None, auth: bool | None = None) -> None:
            key = (method, path)
            ep = endpoints.get(key)
            if ep is None:
                endpoints[key] = Endpoint(path=path, method=method, params=sorted(set(params)), source=source, status=status, auth_required=auth)  # type: ignore[arg-type]
            else:
                ep.params = sorted(set(ep.params) | set(params))
                if status is not None:
                    ep.status = status
                if auth is not None:
                    ep.auth_required = auth

        def enqueue(raw: str, base: str, d: int, source: str) -> None:
            raw = raw.strip()
            if not raw or raw.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                return
            p = urlsplit(urljoin(base, raw))
            if p.scheme not in ("http", "https") or (p.hostname or "").lower() not in scope.hostnames:
                external.add(f"{p.scheme}://{p.netloc}{p.path}")  # seen, never requested
                return
            add(p.path or "/", "GET", [k for k, _ in parse_qsl(p.query, keep_blank_values=True)], source)
            if (p.path or "/") not in seen and d <= depth:
                queue.append((p.path + (("?" + p.query) if p.query else ""), d, source))

        try:
            while queue and len(seen) < 150:
                path_q, d, source = queue.pop(0)
                path_only = urlsplit(path_q).path or "/"
                if path_only in seen:
                    continue
                seen.add(path_only)
                try:
                    r = guard.request("GET", path_q)
                except ScopeViolation as e:
                    if e.code == "budget_exhausted":
                        break
                    continue
                cur = r.url
                cur_path = urlsplit(cur).path or "/"
                auth_req = r.status in (401, 403)
                add(cur_path, "GET", [k for k, _ in parse_qsl(urlsplit(path_q).query, keep_blank_values=True)], source, r.status, auth_req or None)
                if auth_req or "www-authenticate" in r.headers or _AUTH_PATH.search(cur_path):
                    auth_surfaces.add(cur_path)
                for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
                    if r.headers.get(h):
                        fingerprints.add(f"{h}: {clean(r.headers[h], 80)}")
                for cookie in re.findall(r"(?:^|,\s*)([A-Za-z0-9_.\-]+)=", r.headers.get("set-cookie", "")):
                    tech = _SESSION_COOKIES.get(cookie.lower())
                    if tech:
                        fingerprints.add(f"session cookie {cookie} ({tech})")
                if path_only == "/robots.txt":
                    for line in r.text.splitlines():
                        m = re.match(r"\s*(?:dis)?allow\s*:\s*(\S+)", line, re.I)
                        if m and "*" not in m.group(1):
                            enqueue(m.group(1), cur, depth, "robots")
                    continue
                if "html" not in r.headers.get("content-type", ""):
                    continue
                html = r.text
                if browser is not None:
                    rendered_html = browser.render(cur)
                    if rendered_html is not None:
                        html, rendered = rendered_html, True
                parser = _SurfaceParser()
                try:
                    parser.feed(html)
                except Exception:  # malformed markup is target-controlled
                    pass
                for link in parser.links:
                    enqueue(link, cur, d + 1, "js" if rendered else "crawl")
                for form in parser.forms:
                    p = urlsplit(urljoin(cur, form["action"] or cur))
                    if (p.hostname or "").lower() not in scope.hostnames:
                        external.add(f"{p.scheme}://{p.netloc}{p.path}")
                        continue
                    # Forms are recorded, never submitted.
                    add(p.path or "/", form["method"] if form["method"] in ("GET", "POST") else "GET", form["inputs"], "form")
                    if form["password"]:
                        auth_surfaces.add(p.path or "/")
        finally:
            if browser is not None:
                browser.close()

        inv = SurfaceInventory(
            target=scope.target,
            endpoints=sorted(endpoints.values(), key=lambda e: (e.path, e.method)),
            tech_fingerprints=sorted(fingerprints),
            auth_surfaces=sorted(auth_surfaces),
            out_of_scope_links=sorted(external)[:100],
            blocked=[BlockedEntry(**b) for b in guard.blocked[blocked_before:]] + extra_blocked,
            js_rendering=scope.js_rendering,
            js_rendering_caveat=js_caveat(scope.js_rendering),
            rendered_js=rendered,
            requests_sent=guard.requests_sent - sent_before,
        )
        self.inventory = inv
        return inv.model_dump(mode="json")

    # ===================================================================== #
    # 3. confirm_reflection
    # ===================================================================== #

    def _t_confirm_reflection(self, caller: str, endpoint: str, param: str, marker: str | None = None, _guard: Guard | None = None) -> dict:
        _, guard = self._require_scope()
        guard = _guard or guard
        param = self._check_param(param)
        marker = marker or M.CANARY
        if not M.is_canary(marker):
            raise ToolInputError("marker_not_allowed", "marker must be a vERA canary (vera-canary-7f3a[-hex])")
        probe = ProbeCall(tool="confirm_reflection", args={"endpoint": endpoint, "param": param})
        common = dict(cls="XSS-REFLECT", endpoint=endpoint, method="GET", probe=probe)

        r1 = self._get(guard, endpoint, param, marker)
        if marker not in r1.text:
            return self._dump(self._candidate(caller, **common, title=f"No reflection of '{param}'", severity="Low", positive=False,
                                              request=self._req_line(r1), excerpt=evidence_excerpt(r1.text[:200]),
                                              observation="canary not present in response body", rationale="not reflected"))

        # Context check: do HTML metacharacters survive unencoded? No tags, no
        # script, no event handlers — four characters.
        ctx_marker = marker + M.HTML_CONTEXT_SUFFIX
        r2 = self._get(guard, endpoint, param, ctx_marker)
        is_html = "html" in r2.headers.get("content-type", "")
        raw_survives = ctx_marker in r2.text
        encoded = marker in r2.text and not raw_survives
        excerpt = self._excerpt_around(r2.text, marker)
        if is_html and raw_survives:
            return self._dump(self._candidate(
                caller, **common, title=f"Reflected input in '{param}' is not HTML-encoded", severity="Medium", positive=True,
                request=self._req_line(r2), excerpt=excerpt,
                observation=f"canary reflected verbatim in body; HTML metacharacters {M.HTML_CONTEXT_SUFFIX!r} returned unencoded in a text/html response",
                rationale=("User-controlled input is written into an HTML page without encoding, so a crafted link could run script in a "
                           "victim's browser (reflected cross-site scripting). Requires the victim to follow a link, so Medium rather than High."),
            ))
        if is_html and encoded:  # D10: hardening note, never a confirmable candidate
            return self._dump(self._candidate(
                caller, **common, title=f"Input in '{param}' is reflected (encoded)", severity="Hardening", positive=False,
                hardening_note=True, request=self._req_line(r2), excerpt=excerpt,
                observation="canary reflected, HTML metacharacters were encoded",
                rationale="Encoding currently prevents script injection; keep output encoding context-aware and avoid echoing input where not needed.",
            ))
        why = "response is not text/html" if not is_html else "metacharacters did not survive"
        return self._dump(self._candidate(caller, **common, title=f"Input in '{param}' is reflected safely", severity="Low", positive=False,
                                          request=self._req_line(r2), excerpt=excerpt,
                                          observation=f"canary reflected, but {why}", rationale="not exploitable as reflected XSS"))

    # ===================================================================== #
    # 4. confirm_injection_susceptibility
    # ===================================================================== #

    def _t_confirm_injection_susceptibility(self, caller: str, endpoint: str, param: str, marker_type: str, _guard: Guard | None = None) -> dict:
        _, guard = self._require_scope()
        guard = _guard or guard
        param = self._check_param(param)
        mk = M.INJECTION_MARKERS.get(marker_type)
        if mk is None:
            raise ToolInputError("bad_marker_type", f"marker_type must be one of {sorted(M.INJECTION_MARKERS)}")
        probe = ProbeCall(tool="confirm_injection_susceptibility", args={"endpoint": endpoint, "param": param, "marker_type": marker_type})
        base = self._get(guard, endpoint, param, M.BASE_VALUE)

        if mk.kind == "arith":
            r = self._get(guard, endpoint, param, mk.probe)
            hit1 = r.text.count(mk.expect) > base.text.count(mk.expect) and mk.probe not in r.text
            r2 = self._get(guard, endpoint, param, M.ARITH_SECOND[0]) if hit1 else None
            positive = hit1 and r2 is not None and r2.text.count(M.ARITH_SECOND[1]) > base.text.count(M.ARITH_SECOND[1])
            last = r2 or r
            return self._dump(self._candidate(
                caller, cls="INJECTION-EVAL", title=(f"Server-side evaluation of '{param}'" if positive else f"No evaluation of '{param}'"),
                severity="High" if positive else "Low", endpoint=endpoint, method="GET", positive=positive, request=self._req_line(last),
                excerpt=self._excerpt_around(last.text, M.ARITH_SECOND[1] if positive else mk.expect),
                observation=(f"'{mk.probe}' rendered as '{mk.expect}' and '{M.ARITH_SECOND[0]}' as '{M.ARITH_SECOND[1]}' (absent from baseline): input is evaluated server-side"
                             if positive else "arithmetic expressions were not evaluated"),
                rationale="User input reaching an expression or template evaluator can usually be escalated to code execution on the server." if positive else "not evaluated",
                probe=probe,
            ))

        r = self._get(guard, endpoint, param, M.BASE_VALUE + mk.probe)
        ctrl = self._get(guard, endpoint, param, M.BASE_VALUE + mk.control) if mk.control else None
        sig = M.sql_error_signature(r.text)
        ctrl_ok = ctrl is not None and ctrl.status == base.status and not M.sql_error_signature(ctrl.text)
        if sig and not M.sql_error_signature(base.text):
            # raw target text -> redact before it is written into the observation (D4)
            positive, obs = True, f"unbalanced {mk.kind} marker produced database error text ({clean(R.redact(sig, 'evidence'), 80)!r}) absent from the baseline"
            if ctrl_ok:
                obs += f"; the balanced form {mk.control!r} behaved like the baseline"
        elif r.status >= 500 and base.status < 500 and ctrl_ok:
            positive, obs = True, f"unbalanced {mk.kind} marker caused HTTP {r.status}; baseline {base.status}; balanced form {mk.control!r} returned {ctrl.status}"
        else:
            positive, obs = False, f"no parse difference observed (baseline {base.status}, probe {r.status})"
        return self._dump(self._candidate(
            caller, cls="SQLI", title=(f"SQL injection susceptibility in '{param}'" if positive else f"No injection signal in '{param}'"),
            severity="High" if positive else "Low", endpoint=endpoint, method="GET", positive=positive, request=self._req_line(r),
            excerpt=self._excerpt_around(r.text, sig), observation=obs,
            rationale="Input changes how the database parses the query, which normally allows reading or altering data the user should not reach." if positive else "no signal",
            probe=probe,
        ))

    # ===================================================================== #
    # 5. confirm_path_traversal
    # ===================================================================== #

    def _t_confirm_path_traversal(self, caller: str, endpoint: str, param: str, file_signature: str = "etc/os-release", _guard: Guard | None = None) -> dict:
        _, guard = self._require_scope()
        guard = _guard or guard
        param = self._check_param(param)
        sig = M.FILE_SIGNATURES.get(file_signature)
        if sig is None:
            raise ToolInputError("bad_file_signature", f"file_signature must be one of {sorted(M.FILE_SIGNATURES)}")
        probe = ProbeCall(tool="confirm_path_traversal", args={"endpoint": endpoint, "param": param, "file_signature": file_signature})
        base = self._get(guard, endpoint, param, M.TRAVERSAL_BASELINE)
        base_hit = bool(sig.signature.search(base.text))
        length, last = 0, base
        exists = False
        for value in M.traversal_values(sig):
            last = self._get(guard, endpoint, param, value)
            if not base_hit and last.status < 400 and sig.signature.search(last.text):
                exists, length = True, len(last.text.encode())
                break
        # File contents never leave this function: only {exists, bytes}.
        last.text = ""
        return self._dump(self._candidate(
            caller, cls="TRAVERSAL", title=(f"Path traversal via '{param}'" if exists else f"No traversal via '{param}'"),
            severity="High" if exists else "Low", endpoint=endpoint, method="GET", positive=exists,
            request=self._req_line(last), excerpt="[response body withheld]",
            observation=(f"signature of {sig.path} matched ({length} bytes, contents withheld)" if exists else f"signature of {sig.path} not observed"),
            rationale="The application reads files chosen by the user from outside its intended directory; the same flaw exposes configuration and secrets." if exists else "no signal",
            probe=probe, file_check=FileCheck(exists=exists, bytes=length),
        ))

    # ===================================================================== #
    # 6. confirm_authz_boundary
    # ===================================================================== #

    ANONYMOUS = "none"  # role_b value meaning "no credentials at all"

    def _t_confirm_authz_boundary(self, caller: str, endpoint: str, role_a: str, role_b: str, _guard: Guard | None = None) -> dict:
        """Compare what role_a, role_b (or ANONYMOUS) and an unauthenticated
        request receive. A gap is either
          * role_b receives role_a's content while unauthenticated is refused, or
          * unauthenticated receives role_a's content while some configured
            role IS refused (401/403) — the resource is evidently protected,
            but the check is skipped when no credentials are sent.
        Content everyone (every role and anonymous) receives is public."""
        scope, guard = self._require_scope()
        guard = _guard or guard
        roles = set(guard.role_names())
        if not roles:
            raise ToolInputError("no_auth", "scope.auth defines no roles; authz checks need at least one")
        b_ok = role_b in roles or role_b == self.ANONYMOUS
        if role_a not in roles or not b_ok or role_a == role_b:
            raise ToolInputError("bad_roles", f"role_a must be one of {sorted(roles)}; role_b another role or {self.ANONYMOUS!r}")
        probe = ProbeCall(tool="confirm_authz_boundary", args={"endpoint": endpoint, "role_a": role_a, "role_b": role_b})
        ra = guard.request("GET", endpoint, role=role_a)
        anon = guard.request("GET", endpoint)
        rb = anon if role_b == self.ANONYMOUS else guard.request("GET", endpoint, role=role_b)
        others = {r: guard.request("GET", endpoint, role=r) for r in sorted(roles - {role_a, role_b})} if role_b == self.ANONYMOUS else {}

        def sim(x: str, y: str) -> float:
            return difflib.SequenceMatcher(None, x[:20000], y[:20000], autojunk=False).ratio()

        ok = lambda s: 200 <= s < 300  # noqa: E731
        denied = [r for r, resp in ([(role_b, rb)] if role_b != self.ANONYMOUS else []) + list(others.items()) if resp.status in (401, 403)]
        public = ok(anon.status) and ok(ra.status) and sim(ra.text, anon.text) >= 0.95
        same_ab = role_b != self.ANONYMOUS and ok(ra.status) and ok(rb.status) and sim(ra.text, rb.text) >= 0.95
        who = "an unauthenticated request" if role_b == self.ANONYMOUS else role_b
        if same_ab and not public:
            positive, shown = True, rb
            obs = f"{role_b} received the same content as {role_a} (HTTP {rb.status}); unauthenticated request got HTTP {anon.status}, so the resource is protected but not per-role"
            title, why = f"{role_b} can read {role_a}-only resource", f"A lower-privileged user ({role_b}) can read data intended only for {role_a}."
        elif public and denied:
            positive, shown = True, anon
            obs = (f"an unauthenticated request received the same content as {role_a} (HTTP {anon.status}) while role(s) "
                   f"{', '.join(denied)} are refused (HTTP {', '.join(str((rb if r == role_b else others[r]).status) for r in denied)}): "
                   "the access check is skipped when no credentials are sent")
            title, why = (f"Unauthenticated access to {role_a}-only resource",
                          f"Anyone, without logging in, can read data intended only for {role_a}; the check only runs when a session is present.")
        elif public:
            positive, shown, obs = False, anon, "resource is served identically without authentication (public content, not an authorization gap)"
            title, why = f"Authorization boundary holds at {endpoint}", "no gap"
        else:
            positive, shown = False, rb
            obs = f"{role_a}: HTTP {ra.status}, {who}: HTTP {rb.status}; responses differ — boundary holds"
            title, why = f"Authorization boundary holds at {endpoint}", "no gap"
        return self._dump(self._candidate(
            caller, cls="AUTHZ", title=title, severity="High" if positive else "Low", endpoint=endpoint, method="GET",
            positive=positive, request=self._req_line(shown, None if shown is anon else role_b),
            excerpt=evidence_excerpt(shown.text[:300]), observation=obs, rationale=why, probe=probe,
        ))

    # ===================================================================== #
    # 7. confirm_header_config  (D9: returns a list)
    # ===================================================================== #

    def _t_confirm_header_config(self, caller: str, endpoint: str = "/", _guard: Guard | None = None) -> list[dict]:
        _, guard = self._require_scope()
        guard = _guard or guard
        probe = ProbeCall(tool="confirm_header_config", args={"endpoint": endpoint})
        r = guard.request("GET", endpoint, headers={"Origin": M.CORS_PROBE_ORIGIN})
        h = r.headers
        https = urlsplit(r.url).scheme == "https"
        req = self._req_line(r) + f"\nOrigin: {M.CORS_PROBE_ORIGIN}"
        shown = "\n".join(f"{k}: {v}" for k, v in sorted(h.items()) if k != "set-cookie")
        out: list[CandidateFinding] = []

        def emit(cls: str, title: str, sev: str, obs: str, why: str) -> None:
            sev = sev if sev in ("Medium", "Low", "Hardening") else "Medium"  # never above Medium
            out.append(self._candidate(caller, cls=cls, title=title, severity=sev, endpoint=endpoint, method="GET", positive=True,
                                       request=req, excerpt=evidence_excerpt(shown, 480), observation=obs, rationale=why, probe=probe))

        csp = h.get("content-security-policy", "")
        missing = []
        if not csp:
            missing.append(("Content-Security-Policy", "limits what scripts a page may run, reducing the impact of injection bugs"))
        if h.get("x-content-type-options", "").lower() != "nosniff":
            missing.append(("X-Content-Type-Options", "stops browsers guessing content types and executing uploads as scripts"))
        if "x-frame-options" not in h and "frame-ancestors" not in csp:
            missing.append(("X-Frame-Options", "prevents other sites framing this one (clickjacking)"))
        if "referrer-policy" not in h:
            missing.append(("Referrer-Policy", "controls how much of the URL leaks to other sites"))
        if https and "strict-transport-security" not in h:
            missing.append(("Strict-Transport-Security", "forces browsers to always use HTTPS"))
        for name, why in missing:
            emit("CONFIG-HEADER", f"Missing {name} header", "Hardening", f"response has no {name} header", f"Defence-in-depth only: {name} {why}.")

        acao = h.get("access-control-allow-origin", "")
        acac = h.get("access-control-allow-credentials", "").lower() == "true"
        if acao == M.CORS_PROBE_ORIGIN:
            if acac:
                emit("CONFIG-CORS", "CORS reflects arbitrary origins with credentials", "Medium",
                     "Access-Control-Allow-Origin echoed an untrusted origin and Access-Control-Allow-Credentials is true",
                     "Any website can read authenticated responses from this endpoint in a logged-in user's browser.")
            else:
                emit("CONFIG-CORS", "CORS reflects arbitrary origins", "Low",
                     "Access-Control-Allow-Origin echoed an untrusted origin (no credentials)", "Any website can read this endpoint's unauthenticated responses.")
        if https and r.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
            emit("CONFIG-TLS", f"Deprecated TLS version negotiated ({r.tls_version})", "Medium",
                 f"server negotiated {r.tls_version}", "Old TLS versions have known weaknesses and are rejected by modern clients.")
        return [self._dump(c) for c in out]

    # ===================================================================== #
    # 8. independent_retest
    # ===================================================================== #

    def register_finding_id(self, finding_id: str, candidate_id: str) -> None:
        if self._load_candidate(candidate_id) is None:
            raise ToolInputError("unknown_candidate", candidate_id)
        self.aliases[finding_id] = candidate_id
        self.audit.record("finding_id_registered", {"finding_id": finding_id, "candidate_id": candidate_id})

    def _load_candidate(self, cid: str) -> CandidateFinding | None:
        """Memory first, then the audit store (candidate_emitted records)."""
        if cid in self.candidates:
            return self.candidates[cid]
        path = self.audit.path
        if path is None or not path.exists():
            return None
        for rec in read_records(path):
            if rec["event"] == "candidate_emitted" and rec["payload"].get("candidate", {}).get("candidate_id") == cid:
                cand = CandidateFinding.model_validate(rec["payload"]["candidate"])
                self.candidates[cid] = cand
                return cand
            if rec["event"] == "finding_id_registered" and rec["payload"].get("finding_id") == cid:
                return self._load_candidate(rec["payload"]["candidate_id"])
        return None

    def _t_independent_retest(self, caller: str, finding_id: str) -> dict:
        _, guard = self._require_scope()
        cid = self.aliases.get(finding_id, finding_id)
        cand = self._load_candidate(cid)
        if cand is None:
            raise ToolInputError("unknown_finding", f"no stored candidate for {finding_id}")
        cid = cand.candidate_id
        fresh = guard.fresh(actor="vera_verifier")  # new client: no cookies, no pooled connections
        try:
            args = dict(cand.probe.args)
            canary_used = None
            if cand.probe.tool == "confirm_reflection":
                seed = f"retest:{cid}:{len(self.verifications)}" + (f":{self.retest_nonce}" if self.retest_nonce else "")
                canary_used = args["marker"] = M.canary(seed)  # differently seeded canary
            fn = getattr(self, f"_t_{cand.probe.tool}")
            self._retesting = True
            res = fn(cand.emitted_by, _guard=fresh, **args)
        finally:
            self._retesting = False
            fresh.close()
        if cand.probe.tool == "confirm_header_config":  # D9: match the single item
            match = [c for c in res if c["class"] == cand.class_ and c["title"] == cand.title]
            again = bool(match)
            obs = match[0]["evidence"]["confirming_observation"] if again else "condition no longer observed"
        else:
            again = bool(res["positive"]) and res["class"] == cand.class_
            obs = res["evidence"]["confirming_observation"]
        vr = VerificationResult(
            finding_id=finding_id, reverified=again,
            observation=("reproduced in a fresh session: " if again else "NOT reproduced in a fresh session: ") + obs,
            confidence_after="confirmed" if again else "unverified", canary=canary_used,
        )
        if not again:
            self.candidates[cid] = cand.model_copy(update={"confidence": "unverified"})
            self.audit.record("candidate_downgraded", {"candidate_id": cid, "finding_id": finding_id}, actor=caller)
        self.verifications[finding_id] = vr
        return vr.model_dump(mode="json")


# --------------------------------------------------------------------------- #
# Optional JS rendering (D1: opt-in; unpinned -> ledger caveat)
# --------------------------------------------------------------------------- #


class _Browser:
    """Headless Chromium whose page requests are intercepted and fulfilled by
    guard.request (scope, method allowlist, budget, rate limit all apply).
    Anything escaping interception hits a dead proxy; service workers are
    blocked; images/fonts/media are dropped. Chromium's own DNS behaviour is
    not pinned by vERA, hence js_rendering="enabled-unpinned-caveat"."""

    _DEAD_PROXY = "http://127.0.0.1:9"

    def __init__(self, guard: Guard, pw: Any, browser: Any) -> None:
        self.guard, self._pw, self._browser = guard, pw, browser
        self._ctx = browser.new_context(service_workers="block", proxy={"server": self._DEAD_PROXY}, java_script_enabled=True)
        self._ctx.route("**/*", self._route)

    @classmethod
    def maybe_start(cls, guard: Guard) -> "_Browser | None":
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except ImportError:
            return None
        try:
            pw = sync_playwright().start()
            exe = os.environ.get("VERA_CHROMIUM_PATH") or None
            browser = pw.chromium.launch(proxy={"server": cls._DEAD_PROXY}, executable_path=exe)
            return cls(guard, pw, browser)
        except Exception:
            return None

    def _route(self, route: Any) -> None:
        req = route.request
        if req.method.upper() not in ("GET", "HEAD"):
            # Target JavaScript never gets to issue writes, even to allowlisted routes.
            self.guard.audit.record("method_refused", {"code": "browser_non_get", "method": req.method, "target": req.url}, actor=self.guard.actor)
            route.abort()
            return
        if req.resource_type in ("image", "font", "media", "stylesheet"):
            route.abort()  # not needed for mapping; saves budget
            return
        try:
            r = self.guard.request(req.method, req.url, follow_redirects=False)
        except ScopeViolation:
            route.abort()
            return
        hdrs = {k: v for k, v in r.headers.items() if k not in ("content-length", "content-encoding", "transfer-encoding", "set-cookie")}
        route.fulfill(status=r.status, headers=hdrs, body=r.text)

    def render(self, url: str) -> str | None:
        page = self._ctx.new_page()
        try:
            page.goto(url, wait_until="networkidle", timeout=15000)
            return page.content()
        except Exception:
            return None
        finally:
            page.close()

    def close(self) -> None:
        try:
            self._ctx.close()
            self._browser.close()
        finally:
            self._pw.stop()
