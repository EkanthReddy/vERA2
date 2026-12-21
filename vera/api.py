"""vERA API server (M6): FastAPI app, REST + SSE live trace + HTML console.

    create_app(reports_dir=..., scope_path=..., engine=...) -> FastAPI
    vera serve                 (127.0.0.1:8787 by default)

TWO SERVERS, TWO AUTH SCHEMES. This API is the operator's door: every
/api/* route needs `Authorization: Bearer <operator token>`
(`vera token issue --role operator`). Each assessment it starts runs the
normal pipeline, which brings up its OWN ephemeral MCP probe server on
127.0.0.1 with per-agent in-memory tokens (M3/M4) and stops it at the end.
The two are never merged; an operator token is refused by the probe
(wrong_role) and an agent token is refused here (403).

Unauthenticated: GET /health, GET / (console HTML), GET /static/*.
The token value is never logged, audited or returned; error bodies are
{"error", "message", "detail"?} and pass through redact(..., "error").
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from starlette.exceptions import HTTPException as StarletteHTTPException

from vera import __version__
from vera import redact as R
from vera.audit import read_records
from vera.interactive import ApiConfirmer, ConfirmError, RunControl
from vera.tokens import OPERATOR_ROLE, TokenStore

WEB = Path(__file__).with_name("web")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
RUN_RE = re.compile(r"^run_[A-Za-z0-9_\-]{1,80}$")
FINDING_RE = re.compile(r"^VERA-[A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3,}$")
PHASES = {"vera_orchestrator": "plan", "vera_mapper": "map", "vera_h_injection": "hypotheses",
          "vera_h_authz": "hypotheses", "vera_h_config": "hypotheses", "vera_h_logic": "hypotheses",
          "vera_verifier": "verify", "vera_explainer": "explain"}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, detail: Any = None, headers: dict | None = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.detail, self.headers = status, code, message, detail, headers


def _err(status: int, code: str, message: str, detail: Any = None, headers: dict | None = None) -> JSONResponse:
    body: dict[str, Any] = {"error": code, "message": R.redact(str(message), "error")}
    if detail is not None:
        body["detail"] = R.redact_obj(detail, "error")
    return JSONResponse(body, status_code=status, headers=headers)


# --------------------------------------------------------------------------- #
# request bodies
# --------------------------------------------------------------------------- #


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssessBody(_Body):
    target: str
    scope_path: Optional[str] = None
    mode: Literal["allowlist", "interactive"] = "allowlist"
    engine: Optional[Literal["openjarvis", "scripted"]] = None
    real_model: bool = False


class ConfirmBody(_Body):
    probe_id: str
    decision: Literal["allow", "deny"]
    reason: Optional[str] = None


class RetestBody(_Body):
    run_id: Optional[str] = None


# --------------------------------------------------------------------------- #
# state
# --------------------------------------------------------------------------- #


@dataclass
class RunState:
    run_id: str
    target: str
    mode: str
    engine: str
    started_at: str
    control: RunControl = field(default_factory=RunControl)
    confirmer: Optional[ApiConfirmer] = None
    status: str = "running"  # running | complete | cancelled | error
    error: Optional[str] = None
    finished_at: Optional[str] = None
    thread: Optional[threading.Thread] = None


@dataclass
class ApiConfig:
    reports_dir: Path
    scope_path: Path
    engine: str = "openjarvis"
    interactive_timeout: Optional[float] = None
    tokens_path: Optional[Path] = None
    heartbeat_s: float = 15.0
    pack_dir: Optional[Path] = None
    model: Optional[str] = None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ApiState:
    def __init__(self, cfg: ApiConfig) -> None:
        self.cfg = cfg
        self.runs: dict[str, RunState] = {}
        self.lock = threading.Lock()
        self._store: TokenStore | None = None

    def store(self) -> TokenStore:
        if self._store is None:
            self._store = TokenStore(self.cfg.tokens_path)
        return self._store

    def run_dir(self, run_id: str) -> Path:
        if not RUN_RE.match(run_id):
            raise ApiError(400, "bad_run_id", "run_id must look like run_<...>")
        return self.cfg.reports_dir / run_id

    def known(self, run_id: str) -> Path:
        d = self.run_dir(run_id)
        if run_id not in self.runs and not d.is_dir():
            raise ApiError(404, "unknown_run", f"no run {run_id}")
        return d


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def _read_json(p: Path) -> Any:
    try:
        return json.loads(p.read_text())
    except FileNotFoundError:
        raise ApiError(404, "not_found", f"{p.name} not found for this run") from None
    except ValueError:
        raise ApiError(500, "corrupt_artifact", f"{p.name} is not valid JSON") from None


def _progress(run_dir: Path) -> dict[str, Any]:
    phase, done, status = "starting", 0, None
    try:
        recs = read_records(run_dir / "audit.jsonl")
    except (FileNotFoundError, ValueError):
        recs = []
    for r in recs:
        ev = r["event"]
        if ev == "agent_started":
            phase = PHASES.get(r["payload"].get("agent", ""), phase)
        elif ev == "tool_result" and str(r["payload"].get("tool", "")).startswith("confirm_"):
            done += 1
        elif ev == "run_completed":
            phase, status = "done", r["payload"].get("status", "complete")
        elif ev == "run_failed":
            phase, status = "failed", "error"
        elif ev == "cancel_requested" and phase != "done":
            phase = "cancelling"
    return {"phase": phase, "probes_done": done, "terminal_status": status,
            "started_at": recs[0]["ts"] if recs else None}


def _summary(run_dir: Path, state: Optional[RunState]) -> dict[str, Any]:
    run_id = run_dir.name
    out: dict[str, Any] = {"run_id": run_id, "target": state.target if state else None, "date": None,
                           "status": state.status if state else "incomplete", "findings_total": 0, "confirmed": 0,
                           "hardening": 0, "unverified": 0, "duration_s": None}
    fp = run_dir / "findings.json"
    if fp.is_file() and not (state and state.status == "running"):
        try:
            doc = json.loads(fp.read_text())
            h = doc.get("header", {})
            out.update(target=h.get("target"), date=h.get("date"), confirmed=len(doc.get("findings", [])),
                       hardening=len(doc.get("hardening", [])), unverified=len(doc.get("unverified", [])))
            out["findings_total"] = out["confirmed"] + out["hardening"] + out["unverified"]
            if not state:
                out["status"] = h.get("run_status", "complete")
            cov = json.loads((run_dir / "coverage.json").read_text())
            out["duration_s"] = cov.get("duration_s")
        except (OSError, ValueError):
            pass
    elif state is None:
        prog = _progress(run_dir)
        out["status"] = prog["terminal_status"] or "incomplete"
    if out["date"] is None and state is not None:
        out["date"] = state.started_at
    return out


def _find_run_for(state: ApiState, finding_id: str) -> Path:
    root = state.cfg.reports_dir
    runs = sorted((p for p in root.iterdir() if p.is_dir() and RUN_RE.match(p.name) and (p / "findings.json").is_file()),
                  key=lambda p: (p / "findings.json").stat().st_mtime_ns, reverse=True) if root.is_dir() else []
    for run in runs:
        try:
            doc = json.loads((run / "findings.json").read_text())
        except (OSError, ValueError):
            continue
        if any(f.get("id") == finding_id for s in ("findings", "hardening", "unverified") for f in doc.get(s, [])):
            return run
    raise ApiError(404, "unknown_finding", f"{finding_id} is not in any run under {root}")


# --------------------------------------------------------------------------- #
# app
# --------------------------------------------------------------------------- #


def create_app(*, reports_dir: str | Path = "vera-reports", scope_path: str | Path = "vera.scope.json",
               engine: str = "openjarvis", interactive_timeout: float | None = None, tokens_path: str | Path | None = None,
               heartbeat_s: float = 15.0, pack_dir: str | Path | None = None, model: str | None = None) -> FastAPI:
    cfg = ApiConfig(reports_dir=Path(reports_dir), scope_path=Path(scope_path), engine=engine,
                    interactive_timeout=interactive_timeout, tokens_path=Path(tokens_path) if tokens_path else None,
                    heartbeat_s=heartbeat_s, pack_dir=Path(pack_dir) if pack_dir else None, model=model)
    st = ApiState(cfg)
    app = FastAPI(title="vERA API", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.vera = st

    @app.middleware("http")
    async def _security_headers(request: Request, call_next: Any) -> Response:
        # vERA reports missing CSP / XCTO / XFO / Referrer-Policy on targets;
        # its own console sends all of them.
        resp = await call_next(request)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path.startswith("/api/"):
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.exception_handler(ApiError)
    async def _api_error(_req: Request, e: ApiError) -> JSONResponse:
        return _err(e.status, e.code, e.message, e.detail, e.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation(_req: Request, e: RequestValidationError) -> JSONResponse:
        detail = [{"loc": list(x.get("loc", [])), "msg": x.get("msg")} for x in e.errors()]  # never echo input values
        return _err(422, "validation_error", "request body or parameters are invalid", detail)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_req: Request, e: StarletteHTTPException) -> JSONResponse:
        return _err(e.status_code, "not_found" if e.status_code == 404 else "http_error", str(e.detail))

    @app.exception_handler(Exception)
    async def _crash(_req: Request, e: Exception) -> JSONResponse:
        return _err(500, "server_error", f"internal error ({type(e).__name__})")

    # ----- auth ------------------------------------------------------------ #

    def operator(request: Request) -> str:
        values = request.headers.getlist("authorization")
        if not values:
            raise ApiError(401, "auth_required", "missing bearer token: send the operator token (vera token issue --role operator) in the Authorization header",
                           headers={"WWW-Authenticate": 'Bearer realm="vera-api"'})
        scheme, _, token = values[0].strip().partition(" ")
        if len(values) > 1 or scheme.lower() != "bearer" or not token.strip():
            raise ApiError(401, "auth_refused", "malformed authorization header (expected the Bearer scheme)",
                           headers={"WWW-Authenticate": 'Bearer realm="vera-api"'})
        d = st.store().check(token.strip(), OPERATOR_ROLE)
        if d.ok:
            return d.token_id or ""
        if d.reason == "wrong_role":
            raise ApiError(403, "forbidden", "this token is not an operator token")
        raise ApiError(401, "auth_refused", f"token refused ({d.reason})",
                       headers={"WWW-Authenticate": 'Bearer realm="vera-api"'})

    auth = [Depends(operator)]

    # ----- public ---------------------------------------------------------- #

    @app.get("/health")
    def health() -> dict:
        return {"ok": True, "version": __version__}

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(WEB / "index.html", media_type="text/html")

    app.mount("/static", StaticFiles(directory=str(WEB)), name="static")

    # ----- runs (artifacts) ------------------------------------------------- #

    @app.get("/api/runs", dependencies=auth)
    def runs() -> list[dict]:
        root = cfg.reports_dir
        dirs = {p.name: p for p in root.iterdir() if p.is_dir() and RUN_RE.match(p.name)} if root.is_dir() else {}
        with st.lock:
            states = dict(st.runs)
        for rid in states:
            dirs.setdefault(rid, root / rid)
        return [_summary(dirs[r], states.get(r)) for r in sorted(dirs, reverse=True)]

    @app.get("/api/runs/{run_id}", dependencies=auth)
    def run_detail(run_id: str) -> dict:
        d = st.known(run_id)
        doc, cov = _read_json(d / "findings.json"), _read_json(d / "coverage.json")
        meta = None
        if (d / "report.json").is_file():
            meta = _read_json(d / "report.json").get("summary")
        else:
            from vera.report.builder import ReportError, build_report

            try:
                meta = json.loads(build_report(d / "findings.json", d / "coverage.json", format="json"))["summary"]
            except ReportError:
                meta = None
        return {"run_id": run_id, "findings": doc, "coverage": cov, "report_meta": meta}

    @app.get("/api/runs/{run_id}/report", dependencies=auth)
    def run_report(run_id: str, format: str = "md") -> Response:
        if format not in ("md", "json"):
            raise ApiError(400, "bad_format", "format must be md or json")
        d = st.known(run_id)
        from vera.report.builder import ReportError, build_report

        try:
            text = build_report(d / "findings.json", d / "coverage.json", format=format)  # offline renderer
        except ReportError as e:
            raise ApiError(404, "report_unavailable", str(e)) from None
        if format == "json":
            return Response(text, media_type="application/json")
        return Response(text, media_type="text/markdown; charset=utf-8")

    @app.get("/api/runs/{run_id}/coverage", dependencies=auth)
    def run_coverage(run_id: str) -> Any:
        return _read_json(st.known(run_id) / "coverage.json")

    @app.get("/api/runs/{run_id}/audit", dependencies=auth)
    def run_audit(run_id: str) -> Response:
        p = st.known(run_id) / "audit.jsonl"
        if not p.is_file():
            raise ApiError(404, "not_found", "audit.jsonl not found for this run")
        return PlainTextResponse(p.read_text(), headers={"Content-Disposition": f'attachment; filename="{run_id}-audit.jsonl"'})

    # ----- assessments ----------------------------------------------------- #

    @app.post("/api/assess", dependencies=auth, status_code=202)
    def assess(body: AssessBody) -> dict:
        from vera.pipeline import _origin, new_run_id, run_assessment
        from vera.scope import ScopeError, load_manifest

        scope = Path(body.scope_path) if body.scope_path else cfg.scope_path
        engine = body.engine or cfg.engine
        try:
            m = load_manifest(scope)
        except ScopeError as e:
            raise ApiError(400, "scope_refused", f"scope refused ({e.code}): {e.reason}") from None
        if not m.consent_ack:
            raise ApiError(400, "consent_required", "consent_ack is false in the scope manifest")
        if _origin(body.target) != _origin(m.target):
            raise ApiError(400, "target_not_in_scope", f"target is not the scope manifest's target ({m.target})")
        if body.real_model and engine != "openjarvis":
            raise ApiError(400, "bad_engine", "real_model needs engine openjarvis")
        run_id = new_run_id()
        rs = RunState(run_id=run_id, target=m.target, mode=body.mode, engine=engine, started_at=_now())
        if body.mode == "interactive":
            rs.confirmer = ApiConfirmer(run_id, timeout_s=cfg.interactive_timeout, control=rs.control)
        with st.lock:
            same = [r.run_id for r in st.runs.values() if r.status == "running" and r.target == m.target]
            st.runs[run_id] = rs

        def work() -> None:
            try:
                res = run_assessment(scope, body.target, engine=engine, run_id=run_id, mode=body.mode,
                                     out_dir=cfg.reports_dir, model=cfg.model, real_model=body.real_model,
                                     pack_dir=cfg.pack_dir, front_door="api", confirmer=rs.confirmer, control=rs.control)
                rs.status = res.report.header.run_status
            except BaseException as e:  # noqa: BLE001 - recorded, never raised into the server
                rs.status = "error"
                rs.error = R.redact(f"{type(e).__name__}: {e}", "error")[:500]
            finally:
                rs.finished_at = _now()

        rs.thread = threading.Thread(target=work, name=f"vera-run-{run_id}", daemon=True)
        rs.thread.start()
        out: dict[str, Any] = {"run_id": run_id, "status": "running", "mode": body.mode, "engine": engine}
        if same:
            out["warning"] = f"another assessment of {m.target} is already running ({', '.join(same)}); both will run"
        return out

    @app.get("/api/assess/{run_id}/status", dependencies=auth)
    def status(run_id: str) -> dict:
        d = st.known(run_id)
        rs = st.runs.get(run_id)
        prog = _progress(d)
        if rs is not None:
            s = rs.status
        else:
            s = prog["terminal_status"] or ("complete" if (d / "findings.json").is_file() else "incomplete")
        out = {"run_id": run_id, "status": s, "phase": prog["phase"], "probes_done": prog["probes_done"],
               "probes_total": prog["probes_done"] if s != "running" else None,
               "started_at": rs.started_at if rs else prog["started_at"]}
        if rs is not None:
            out.update(mode=rs.mode, finished_at=rs.finished_at, cancelled_at=rs.control.cancelled_at)
            if rs.confirmer is not None:
                out["pending_probes"] = rs.confirmer.pending()
            if rs.error:
                out["error"] = rs.error
        return out

    @app.get("/api/assess/{run_id}/events", dependencies=auth)
    def events(run_id: str, request: Request, last_event_id: Optional[int] = None) -> StreamingResponse:
        from vera.sse import MEDIA_TYPE, SSE_HEADERS, event_stream, parse_last_event_id

        d = st.known(run_id)
        rs = st.runs.get(run_id)
        last = parse_last_event_id(request.headers.get("last-event-id"))
        if last is None:
            last = last_event_id
        extra = rs.confirmer.pending if (rs is not None and rs.confirmer is not None) else None
        return StreamingResponse(event_stream(d, last, heartbeat_s=cfg.heartbeat_s, extra=extra),
                                 media_type=MEDIA_TYPE, headers=SSE_HEADERS)

    @app.post("/api/assess/{run_id}/confirm", dependencies=auth)
    def confirm(run_id: str, body: ConfirmBody) -> dict:
        st.run_dir(run_id)
        rs = st.runs.get(run_id)
        if rs is None:
            raise ApiError(404, "unknown_run", f"no active run {run_id}")
        if rs.confirmer is None:
            raise ApiError(409, "not_interactive", f"{run_id} is not an interactive run")
        try:
            decision = rs.confirmer.decide(body.probe_id, body.decision, body.reason)
        except ConfirmError as e:
            raise ApiError(e.status, e.code, e.message) from None
        return {"ok": True, "probe_id": body.probe_id, "decision_recorded": decision}

    @app.post("/api/assess/{run_id}/cancel", dependencies=auth)
    def cancel(run_id: str) -> dict:
        st.run_dir(run_id)
        rs = st.runs.get(run_id)
        if rs is None:
            raise ApiError(404, "unknown_run", f"no active run {run_id}")
        if rs.status != "running":
            raise ApiError(409, "not_running", f"{run_id} is {rs.status}")
        return {"ok": True, "run_id": run_id, "cancelled_at": rs.control.cancel()}

    # ----- retest ---------------------------------------------------------- #

    @app.post("/api/retest/{finding_id}", dependencies=auth)
    def retest(finding_id: str, body: Optional[RetestBody] = None) -> dict:
        from vera.retest import RetestError, run_retest

        fid = finding_id.strip().upper()
        if not FINDING_RE.match(fid):
            raise ApiError(400, "bad_finding_id", "finding id must look like VERA-<CLASS>-<nnn>")
        run_dir = st.known(body.run_id) if body and body.run_id else _find_run_for(st, fid)
        rs = st.runs.get(run_dir.name)
        if rs is not None and rs.status == "running":
            raise ApiError(409, "run_active", f"{run_dir.name} is still running; retest after it completes")
        try:
            out = run_retest(fid, run_dir / "findings.json")
        except RetestError as e:
            code = 404 if "is not in this run" in str(e) else 400
            raise ApiError(code, "retest_failed", str(e), {"exit_code": 2}) from None
        return {"run_id": run_dir.name, "finding_id": out.finding_id, "reverified": out.reverified,
                "reverify_observation": out.observation, "exit_code": out.exit_code,
                "status": "open" if out.reverified else "fixed"}

    return app
