"""Synthetic findings.json / coverage.json for M5 report tests (no network)."""

from __future__ import annotations

import json
from pathlib import Path

from vera.contracts import (
    AssessmentReport, BlockedEntry, CandidateFinding, CoverageLedger, Evidence, Finding, ProbeCall, Remediation, ReportHeader,
)
from vera.remediation import template

HASH = "ab" * 32
SHA = "cd" * 32

CLASS_PROBES = {
    "SQLI": ("confirm_injection_susceptibility", "/users", {"param": "id", "marker_type": "quote"}, "High"),
    "XSS-REFLECT": ("confirm_reflection", "/search", {"param": "q"}, "Medium"),
    "AUTHZ": ("confirm_authz_boundary", "/admin", {"role_a": "admin", "role_b": "none"}, "High"),
    "TRAVERSAL": ("confirm_path_traversal", "/files", {"param": "name", "file_signature": "etc/os-release"}, "High"),
    "INJECTION": ("confirm_injection_susceptibility", "/calc", {"param": "expr", "marker_type": "arith"}, "Critical"),
    "CONFIG": ("confirm_header_config", "/", {}, "Hardening"),
}


def finding(fid: str, *, title: str | None = None, confidence: str = "confirmed", reverified: bool = True,
            request: str | None = None, excerpt: str = "<<untrusted-target-data>>ok<</untrusted-target-data>>",
            severity: str | None = None, cls: str | None = None) -> Finding:
    cls = cls or fid.split("-", 1)[1].rsplit("-", 1)[0]
    tool, ep, args, sev = CLASS_PROBES[cls]
    title = title or (f"Missing Content-Security-Policy header" if cls == "CONFIG" else f"{cls} on {ep}")
    view = {"id": fid, "class": cls, "title": title, "endpoint": ep, "probe": {"tool": tool, "args": {"endpoint": ep, **args}}}
    return Finding(
        id=fid, title=title, **{"class": cls}, severity=severity or sev, confidence=confidence, target="http://app.test",
        endpoint=ep, method="GET",
        evidence=Evidence(request=request or f"GET {ep}?x=1", response_excerpt=excerpt,
                          confirming_observation=f"{cls} signal observed", reverified=reverified,
                          reverify_observation=("reproduced in a fresh session" if reverified else "NOT reproduced in a fresh session")),
        rationale=f"Why {cls} matters.", remediation=template(view), probe=ProbeCall(tool=tool, args={"endpoint": ep, **args}),
    )


def note() -> CandidateFinding:
    return CandidateFinding(
        candidate_id="CAND-XSS-REFLECT-009", **{"class": "XSS-REFLECT"}, title="Input in 'lang' is reflected (encoded)",
        severity="Hardening", confidence="unverified", target="http://app.test", endpoint="/search", method="GET",
        evidence=Evidence(request="GET /search?lang=x", response_excerpt="", confirming_observation="encoded reflection"),
        rationale="Encoded today.", probe=ProbeCall(tool="confirm_reflection", args={"endpoint": "/search", "param": "lang"}),
        emitted_by="vera_h_injection", positive=False, hardening_note=True,
    )


def write_run(root: Path, *, findings=(), hardening=(), unverified=(), notes=(), js_rendering="disabled",
              blocked=None, tested=None, unknown=None, run_id="run_test_000001") -> tuple[Path, Path]:
    run = root / run_id
    run.mkdir(parents=True, exist_ok=True)
    header = ReportHeader(target="http://app.test", date="2026-12-21T10:00:00Z", operator="Test Operator",
                          vera_version="0.4.0", mode="allowlist", run_id=run_id, manifest_sha256=SHA, audit_records=42,
                          audit_last_hash=HASH, js_rendering=js_rendering, audit_path=str(run / "audit.jsonl"),
                          audit_run_id=run_id)
    cov = CoverageLedger(
        tested=tested if tested is not None else [f"reflection GET /p{i} param=q" for i in range(12)],
        blocked=blocked if blocked is not None else [BlockedEntry(reason="metadata_host", target="http://169.254.169.254/"),
                                                     BlockedEntry(reason="out_of_scope_host", target="https://cdn.example.net/x.js")],
        unknown=unknown if unknown is not None else ["LOGIC: no non-destructive business-logic check applied"],
        requests_sent=66, duration_s=3.94, manifest_sha256=SHA, audit_records=42, audit_last_hash=HASH, js_rendering=js_rendering,
    )
    rep = AssessmentReport(header=header, coverage=cov, findings=list(findings), hardening=list(hardening),
                           unverified=list(unverified), notes=list(notes))
    doc = rep.model_dump(mode="json", by_alias=True)
    doc.pop("coverage")
    (run / "findings.json").write_text(json.dumps(doc, indent=2))
    (run / "coverage.json").write_text(json.dumps(cov.model_dump(mode="json"), indent=2))
    return run / "findings.json", run / "coverage.json"


def full_run(root: Path, **kw) -> tuple[Path, Path]:
    return write_run(
        root,
        findings=[finding("VERA-XSS-REFLECT-001"), finding("VERA-SQLI-001"), finding("VERA-AUTHZ-001"),
                  finding("VERA-TRAVERSAL-001"), finding("VERA-INJECTION-001")],
        hardening=[finding("VERA-CONFIG-001"), finding("VERA-CONFIG-002", title="Missing X-Frame-Options header")],
        unverified=[finding("VERA-SQLI-002", confidence="unverified", reverified=False, title="SQLI maybe on /orders")],
        notes=[note()], **kw)
