"""`vera retest <finding_id>` (M5): re-send ONE finding's confirming probe.

LIVE by design (unlike `vera report`): it needs the keys, the scope manifest
the run used, and the target. Steps:

 1. load the finding from findings.json (any section)
 2. open the run's own audit chain (verified on open) and reconstruct the
    probe from it: finding_id_registered -> candidate_emitted.probe. The
    probe in findings.json must match the audit's, so editing findings.json
    cannot make retest send a different probe
 3. the scope manifest must be the one the run used (same SHA-256)
 4. start a probe on an ephemeral 127.0.0.1 port with ONE in-memory token,
    for vera_verifier, and call `independent_retest` over MCP: a fresh
    session (no cookies or pooled connections) and, for reflection, a fresh
    random canary that never appeared in the original run
 5. append a `retest` record to the same chain, update this finding's
    evidence.reverified / reverify_observation in findings.json (everything
    else is preserved) and re-render report.md

Exit codes (cli): 0 reproduced, 3 not reproduced (expected after a fix), 2 error.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vera import redact as R
from vera.audit import AuditError, AuditTrail, read_records
from vera.contracts import AssessmentReport
from vera.keys import MissingKey, require_keys
from vera.scope import ConsentRequired, ScopeError, manifest_sha256
from vera.tokens import MemoryTokenStore

SECTIONS = ("findings", "hardening", "unverified")
EXIT_REPRODUCED, EXIT_NOT_REPRODUCED, EXIT_ERROR = 0, 3, 2


class RetestError(Exception):
    """Retest could not run; the message is safe to print."""


@dataclass
class RetestOutcome:
    finding_id: str
    reverified: bool
    observation: str
    canary: str | None
    findings_path: Path
    report_path: Path
    new_probe_calls: int

    @property
    def exit_code(self) -> int:
        return EXIT_REPRODUCED if self.reverified else EXIT_NOT_REPRODUCED


def latest_findings(reports_dir: str | Path = "vera-reports") -> Path:
    root = Path(reports_dir)
    runs = [p for p in root.iterdir() if (p / "findings.json").is_file()] if root.is_dir() else []
    if not runs:
        raise RetestError(f"no vERA run with a findings.json under {root}/; pass --from")
    return max(runs, key=lambda p: (p / "findings.json").stat().st_mtime_ns) / "findings.json"


def _find(doc: dict, fid: str) -> dict:
    for sec in SECTIONS:
        for f in doc.get(sec, []):
            if f.get("id") == fid:
                return f
    raise RetestError(f"{fid} is not in this run's findings.json")


def _probe_from_audit(records: list[dict], fid: str) -> tuple[str, dict]:
    """(candidate_id, probe) as the run's audit chain recorded them."""
    cid = next((r["payload"]["candidate_id"] for r in records
                if r["event"] == "finding_id_registered" and r["payload"].get("finding_id") == fid), None)
    if cid is None:
        raise RetestError(f"the audit chain has no finding_id_registered record for {fid}")
    cand = next((r["payload"]["candidate"] for r in records
                 if r["event"] == "candidate_emitted" and r["payload"].get("candidate", {}).get("candidate_id") == cid), None)
    if cand is None:
        raise RetestError(f"the audit chain has no candidate_emitted record for {cid}")
    return cid, cand["probe"]


def _now_text(now: datetime | None) -> str:
    return (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def _call_verifier(base_url: str, token: str, fid: str) -> Any:
    import anyio

    from vera.frontdoor import agent_client

    async def go() -> Any:
        async with agent_client("vera_verifier", token, base_url) as c:
            return await c.call_tool("independent_retest", {"finding_id": fid})

    return anyio.run(go)


def run_retest(finding_id: str, findings_path: str | Path | None = None, *, scope_path: str | Path | None = None,
               reports_dir: str | Path = "vera-reports", now: datetime | None = None) -> RetestOutcome:
    from probe.server import ProbeAuth
    from probe.tools import Toolbox
    from vera.pipeline import PipelineError, _loopback_no_proxy, _probe_server
    from vera.report.builder import ReportError, write_report

    fid = finding_id.strip().upper()
    fpath = Path(findings_path) if findings_path else latest_findings(reports_dir)
    run_dir = fpath.parent
    try:
        doc = json.loads(fpath.read_text())
    except (OSError, ValueError) as e:
        raise RetestError(f"cannot read {fpath} ({type(e).__name__})") from None
    finding = _find(doc, fid)
    header = doc.get("header", {})

    try:
        secret_key, audit_key = require_keys()
    except MissingKey as e:
        raise RetestError(str(e)) from None
    audit_path = run_dir / "audit.jsonl"
    if not audit_path.is_file():
        raise RetestError(f"{audit_path} not found; retest reconstructs the probe from the run's audit chain")
    try:
        audit = AuditTrail(audit_path, key=audit_key)  # verifies the whole chain + head before appending
    except AuditError as e:
        raise RetestError(f"audit chain does not verify: {e}") from None
    records = read_records(audit_path)
    cid, probe = _probe_from_audit(records, fid)
    if finding.get("probe") and finding["probe"] != probe:
        raise RetestError(f"{fid}: the probe in findings.json differs from the audit chain's record; refusing")
    first = records[0] if records else {}
    if first.get("event") != "scope_loaded":
        raise RetestError("the audit chain does not start with scope_loaded")
    scope = Path(scope_path) if scope_path else Path(first["payload"]["manifest_path"])
    if not scope.is_file():
        raise RetestError(f"scope manifest {scope} not found; pass --scope")
    if manifest_sha256(scope) != header.get("manifest_sha256"):
        raise RetestError("the scope manifest changed since the assessment (SHA-256 differs); run a new assessment")

    run_id = header.get("run_id") or first["payload"].get("run_id")
    before = sum(1 for r in records if r["event"] == "probe_call")
    toolbox = Toolbox(audit, scope_path=scope, secret_key=secret_key, run_id=run_id)
    toolbox.retest_nonce = secrets.token_hex(8)  # fresh canary: never one from the original run
    audit.record("retest_started", {"finding_id": fid, "candidate_id": cid, "probe_tool": probe["tool"], "run_id": run_id})
    try:
        toolbox.load_scope()
    except (ConsentRequired, ScopeError) as e:
        raise RetestError(f"scope refused: {e}") from None
    store = MemoryTokenStore()
    token, rec = store.issue("vera_verifier")  # the only role allowed to re-run a confirming probe
    R.register_secret(token)
    toolbox.auth = ProbeAuth(store=store)
    try:
        with _loopback_no_proxy(), _probe_server(toolbox) as base_url:
            res = _call_verifier(base_url, token, fid)
    except PipelineError as e:
        raise RetestError(str(e)) from None
    vr = toolbox.verifications.get(fid)
    if getattr(res, "is_error", True) or vr is None:
        audit.record("retest", {"finding_id": fid, "token_id": rec.token_id, "outcome": "error"}, actor="vera_verifier")
        raise RetestError(f"the probe refused or failed the re-test of {fid}")

    when = _now_text(now)
    if vr.reverified:
        obs = f"reproduced on {when} " + (f"with fresh canary {vr.canary}" if vr.canary else
                                           f"in a fresh session ({probe['tool']} uses fixed benign markers, no canary)")
    else:
        obs = f"not reproduced on {when}; the vulnerability may have been fixed or the environment changed"
    obs += f" — {vr.observation}"
    audit.record("retest", {"finding_id": fid, "candidate_id": cid, "token_id": rec.token_id,
                            "outcome": "reproduced" if vr.reverified else "not_reproduced", "canary": vr.canary,
                            "status_before": finding.get("status", "open"),
                            "status_after": "open" if vr.reverified else "fixed"},
                 actor="vera_verifier")
    new_calls = sum(1 for r in read_records(audit_path) if r["event"] == "probe_call") - before

    # update ONLY this finding's re-verification + status; keep every other field
    finding["evidence"]["reverified"] = bool(vr.reverified)
    finding["evidence"]["reverify_observation"] = obs
    stamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    previous = finding.get("status", "open")
    if not vr.reverified:
        finding["status"] = "fixed"
        finding["fixed_at"] = finding.get("fixed_at") or stamp
        finding["fixed_by_retest_at"] = stamp
    else:
        finding["status"] = "open"
        if previous == "fixed":
            audit.record("finding_regression", {"finding_id": fid, "fixed_at": finding.get("fixed_at"),
                                                "fixed_by_retest_at": finding.get("fixed_by_retest_at"),
                                                "reproduced_at": stamp}, actor="vera_verifier")
        finding["fixed_at"] = None
        finding["fixed_by_retest_at"] = None
    header["audit_records"], header["audit_last_hash"] = audit.records, audit.last_hash
    doc = R.redact_obj(doc, "evidence")
    cov_path = run_dir / "coverage.json"
    try:
        cov = json.loads(cov_path.read_text())
        AssessmentReport.model_validate({**doc, "coverage": cov})
    except Exception as e:  # noqa: BLE001
        raise RetestError(f"updated findings.json would not validate ({type(e).__name__}); not written") from None
    tmp = fpath.with_name(fpath.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n")
    tmp.replace(fpath)
    try:
        report = write_report(fpath, cov_path)
    except ReportError as e:
        raise RetestError(f"findings.json updated but report.md could not be rendered: {e}") from None
    return RetestOutcome(finding_id=fid, reverified=bool(vr.reverified), observation=obs, canary=vr.canary,
                         findings_path=fpath, report_path=report, new_probe_calls=new_calls)
