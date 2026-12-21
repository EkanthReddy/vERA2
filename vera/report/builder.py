"""vERA Report builder (M5): findings.json + coverage.json -> Markdown / JSON.

    build_report(findings_path, coverage_path, format="md") -> str

OFFLINE by design: it reads the two JSON artifacts of a run and nothing else.
No probe, no target, no OpenJarvis, no keys. The same inputs always render
the same output except the `generated_at` line.

Section order is fixed: Summary, Coverage Ledger, Confirmed Findings, Finding
Details, Hardening Recommendations, Appendix (unverified). Hardening items are
never in the confirmed table; anything not confirmed is only in the appendix.

Every value taken from the artifacts goes through the redactor ("evidence"
context) before it is rendered. Target text stays inside fenced code blocks,
and prose is HTML-escaped, so a hostile excerpt cannot add markup or forge
report sections.

The M2 helpers `render_header_md` / `render_ledger_md` are kept for callers
that render a header or ledger on its own.
"""

from __future__ import annotations

import json
import re
import string
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from vera import redact as R
from vera.contracts import AssessmentReport, CoverageLedger, ReportHeader

TEMPLATES = Path(__file__).with_name("templates")
REPORT_FORMAT_VERSION = 1
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
TESTED_SHOWN = 10
GENERATED_RE = re.compile(r"(?m)^_Generated at .*_$")

BLOCK_REASONS = {
    "metadata_host": "cloud metadata host (never contacted)",
    "blocked_ip": "link-local / reserved address (never contacted)",
    "out_of_scope_host": "host outside the scope manifest",
    "loopback_not_scoped": "loopback address not in scope",
    "private_not_scoped": "private address not in scope",
    "path_excluded": "path excluded by the scope manifest",
    "path_not_allowed": "path outside allowed_paths",
    "scheme_not_allowed": "scheme other than http/https",
    "bad_url": "malformed URL",
    "dns_failure": "host did not resolve",
    "method_not_allowed": "state-changing method refused",
    "write_route_not_allowed": "write route not allowed by the operator",
    "body_not_allowed": "request body refused",
    "budget_exhausted": "request budget exhausted",
    "too_many_redirects": "redirect chain too long",
    "js_rendering_unavailable": "JS rendering requested but unavailable",
    "operator_denied": "denied by the operator (interactive mode)",
}


class ReportError(Exception):
    """The artifacts are missing or invalid; the message is safe to print."""


# --------------------------------------------------------------------------- #
# loading
# --------------------------------------------------------------------------- #


def load_artifacts(findings_path: str | Path, coverage_path: str | Path | None = None) -> tuple[dict, dict]:
    """(findings doc, coverage) as validated, redacted JSON-mode dicts."""
    fp = Path(findings_path)
    cp = Path(coverage_path) if coverage_path else fp.with_name("coverage.json")
    docs = []
    for p in (fp, cp):
        if not p.is_file():
            raise ReportError(f"{p} not found")
        try:
            docs.append(json.loads(p.read_text()))
        except (OSError, ValueError) as e:
            raise ReportError(f"{p} is not valid JSON ({type(e).__name__})") from None
    doc, cov = docs
    if not isinstance(doc, dict) or not isinstance(cov, dict):
        raise ReportError("findings.json and coverage.json must hold JSON objects")
    try:
        rep = AssessmentReport.model_validate({**doc, "coverage": cov})
    except ValidationError as e:
        raise ReportError(f"{fp.name}/{cp.name} do not match the vERA schema: {e.error_count()} error(s), "
                          f"first: {e.errors()[0]['loc']} {e.errors()[0]['msg']}") from None
    out = rep.model_dump(mode="json", by_alias=True)
    cov_out = out.pop("coverage")
    return R.redact_obj(out, "evidence"), R.redact_obj(cov_out, "evidence")


# --------------------------------------------------------------------------- #
# structured content (also the --format json output)
# --------------------------------------------------------------------------- #


def _id_key(fid: str) -> tuple[str, int]:
    m = re.match(r"^(.*)-(\d+)$", fid)
    return (m.group(1), int(m.group(2))) if m else (fid, 0)


def _sorted(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda f: _id_key(f["id"]))


def _fmt_date(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return iso


def report_data(doc: dict, cov: dict, *, generated_at: str) -> dict[str, Any]:
    h = doc["header"]
    confirmed = _sorted(doc.get("findings", []))
    hardening = _sorted(doc.get("hardening", []))
    unverified = sorted(doc.get("unverified", []), key=lambda f: _id_key(f.get("id") or f.get("candidate_id", "")))
    counts = {s: sum(1 for f in confirmed if f["severity"] == s) for s in SEVERITY_ORDER}
    tested = list(cov.get("tested", []))
    endpoints = sorted({m.group(1) for t in tested for m in [re.search(r"GET (/\S*)", t)] if m})
    return {
        "format_version": REPORT_FORMAT_VERSION,
        "generated_at": generated_at,
        "summary": {
            "target": h["target"], "date": h["date"], "operator": h["operator"], "vera_version": h["vera_version"],
            "mode": h["mode"], "run_id": h["run_id"], "manifest_sha256": h["manifest_sha256"],
            "audit_path": h.get("audit_path", ""), "audit_run_id": h.get("audit_run_id", ""),
            "audit_records": h["audit_records"], "audit_last_hash": h["audit_last_hash"],
            "js_rendering": h["js_rendering"], "js_rendering_caveat": h.get("js_rendering_caveat"),
            "confirmed": len(confirmed), "confirmed_by_severity": counts,
            "open": sum(1 for f in confirmed if f.get("status", "open") == "open"),
            "fixed": sum(1 for f in confirmed if f.get("status") == "fixed"),
            "run_status": h.get("run_status", "complete"),
            "hardening": len(hardening), "unverified": len(unverified),
        },
        "coverage_ledger": {
            "tested": tested, "tested_endpoints": endpoints,
            "blocked": [{"reason": BLOCK_REASONS.get(b["reason"], b["reason"].replace("_", " ")), "target": b["target"],
                         "code": b["reason"]} for b in cov.get("blocked", [])],
            "unknown": list(cov.get("unknown", [])),
            "requests_sent": cov.get("requests_sent", 0), "duration_s": cov.get("duration_s", 0.0),
            "budget_exhausted": bool(cov.get("budget_exhausted")),
            "audit_path": h.get("audit_path", ""), "audit_records": cov.get("audit_records", 0),
            "audit_last_hash": cov.get("audit_last_hash", ""), "manifest_sha256": cov.get("manifest_sha256", ""),
            "js_rendering": cov.get("js_rendering", "disabled"), "js_rendering_caveat": cov.get("js_rendering_caveat"),
        },
        "confirmed_findings": [_row(f) for f in confirmed],
        "finding_details": [_detail(f) for f in confirmed],
        "hardening": [_detail(f) for f in hardening],
        "hardening_notes": [{"title": n["title"], "method": n["method"], "endpoint": n["endpoint"],
                             "observation": n["evidence"]["confirming_observation"], "rationale": n["rationale"]}
                            for n in doc.get("notes", [])],
        "appendix_unverified": [{"id": f.get("id") or f.get("candidate_id"), "title": f["title"],
                                 "method": f["method"], "endpoint": f["endpoint"], "confidence": f["confidence"],
                                 "observation": f["evidence"].get("reverify_observation") or f["evidence"]["confirming_observation"]}
                                for f in unverified],
    }


def _row(f: dict) -> dict[str, str]:
    return {"id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
            "status": f.get("status", "open"), "endpoint": f"{f['method']} {f['endpoint']}"}


def _detail(f: dict) -> dict[str, Any]:
    ev, rem = f["evidence"], f["remediation"]
    return {
        "id": f["id"], "title": f["title"], "class": f["class"], "severity": f["severity"], "confidence": f["confidence"],
        "status": f.get("status", "open"), "fixed_at": f.get("fixed_at"), "fixed_by_retest_at": f.get("fixed_by_retest_at"),
        "method": f["method"], "endpoint": f["endpoint"],
        "what_is_wrong": rem["what_is_wrong"], "why_this_severity": f["rationale"],
        "evidence": {"request": ev["request"], "response_excerpt": ev["response_excerpt"],
                     "confirming_observation": ev["confirming_observation"], "reverified": bool(ev.get("reverified")),
                     "reverify_observation": ev.get("reverify_observation")},
        "what_to_change": rem["what_to_change"], "example_fix": rem.get("example_fix"),
        "how_to_verify": rem["how_to_verify"], "retest_cmd": f.get("retest_cmd") or f"vera retest {f['id']}",
    }


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #


def _template(name: str) -> string.Template:
    text = (TEMPLATES / name).read_text()
    return string.Template("".join(ln for ln in text.splitlines(keepends=True) if not ln.startswith("#:")))


def _prose(s: Any) -> str:
    """Free text (model- or tool-written): no raw HTML, no forged headings."""
    s = str(s if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"(?m)^(\s*)#", r"\1\\#", s).strip()


def _cell(s: Any) -> str:
    return _prose(s).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _fence(s: Any, indent: str = "  ") -> str:
    s = str(s if s is not None else "")
    run = max((len(m) for m in re.findall(r"`+", s)), default=0)
    f = "`" * max(3, run + 1)
    body = "\n".join(indent + ln for ln in s.splitlines()) if s else indent
    return f"{indent}{f}text\n{body}\n{indent}{f}"


def _table(head: list[str], rows: list[list[Any]]) -> str:
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def _example(fix: str | None) -> str:
    return f"\n**Example fix**\n\n{_fence(fix, '')}\n" if fix else ""


def _md_summary(s: dict) -> str:
    c = s["confirmed_by_severity"]
    lines = []
    if s.get("run_status") == "cancelled":
        lines += ["> **Partial assessment (cancelled).** The operator cancelled this run; it reports only what was "
                  "found and verified before the cancellation. Untested areas are not evidence of safety.", ""]
    lines += [
        f"- **Target:** {_cell(s['target'])}",
        f"- **Operator:** {_cell(s['operator'])}",
        f"- **Date:** {_fmt_date(s['date'])}",
        f"- **vERA version:** {_cell(s['vera_version'])}",
        f"- **Mode:** {_cell(s['mode'])}",
        f"- **Run:** `{s['run_id']}`",
        f"- **Manifest SHA-256:** `{s['manifest_sha256']}`",
        f"- **Audit:** `{s['audit_path']}` (run `{s['audit_run_id']}`, {s['audit_records']} records, last hash `{s['audit_last_hash']}`)",
        f"- **JS rendering:** {s['js_rendering']}",
    ]
    if s.get("js_rendering_caveat"):
        lines.append(f"- **Caveat:** {_prose(s['js_rendering_caveat'])}")
    lines += [
        f"- **Confirmed findings:** {s['confirmed']} (Critical: {c['Critical']}, High: {c['High']}, "
        f"Medium: {c['Medium']}, Low: {c['Low']})",
        f"- **Status:** Confirmed: {s['confirmed']} (open: {s.get('open', s['confirmed'])}, fixed: {s.get('fixed', 0)})",
        f"- **Hardening items:** {s['hardening']}",
        f"- **Unverified candidates:** {s['unverified']} (see Appendix)",
    ]
    return "\n".join(lines)


def _md_ledger(l: dict) -> str:
    tested = l["tested"]
    lines = [f"- **Tested:** {len(tested)} checks across {len(l['tested_endpoints'])} endpoints"]
    lines += [f"  - {_cell(t)}" for t in tested[:TESTED_SHOWN]]
    if len(tested) > TESTED_SHOWN:
        lines.append(f"  - ... {len(tested) - TESTED_SHOWN} more")
    lines.append(f"- **Blocked:** {len(l['blocked'])}")
    if l["blocked"]:
        lines += ["", _table(["Reason", "Target", "Code"], [[b["reason"], b["target"], f"`{b['code']}`"] for b in l["blocked"]]), ""]
    lines.append(f"- **Unknown:** {len(l['unknown'])}")
    lines += [f"  - {_cell(u)}" for u in l["unknown"]]
    lines += [
        f"- **Requests sent:** {l['requests_sent']}",
        f"- **Duration:** {float(l['duration_s']):.1f}s",
        f"- **Budget exhausted:** {'yes' if l['budget_exhausted'] else 'no'}",
        f"- **Audit:** `{l['audit_path']}` ({l['audit_records']} records, last hash `{l['audit_last_hash']}`)",
        f"- **Manifest SHA-256:** `{l['manifest_sha256']}`",
        f"- **JS rendering:** {l['js_rendering']}",
    ]
    if l.get("js_rendering_caveat"):
        lines.append(f"- **Caveat:** {_prose(l['js_rendering_caveat'])}")
    return "\n".join(lines)


def _md_detail(d: dict, heading: str = "###") -> str:
    ev = d["evidence"]
    re_obs = _prose(ev.get("reverify_observation") or "not recorded")
    status = d.get("status", "open")
    if status == "fixed" and d.get("fixed_by_retest_at"):
        status = f"fixed (verified by retest {d['fixed_by_retest_at']})"
    return _template("finding.md.tmpl").substitute(
        heading=heading, status=status,
        id=d["id"], title=_cell(d["title"]), severity=d["severity"], confidence=d["confidence"], method=d["method"],
        endpoint=_cell(d["endpoint"]), what_is_wrong=_prose(d["what_is_wrong"]), why=_prose(d["why_this_severity"]),
        request=_fence(ev["request"]), excerpt=_fence(ev["response_excerpt"]), observation=_prose(ev["confirming_observation"]),
        reverified=("yes — " if ev["reverified"] else "no — ") + re_obs,
        what_to_change=_prose(d["what_to_change"]), example_fix=_example(d.get("example_fix")),
        how_to_verify=_prose(d["how_to_verify"]),
    ).strip()


def _md_hardening(items: list[dict], notes: list[dict]) -> str:
    if not items and not notes:
        return "No hardening items."
    parts = []
    if items:
        parts.append("Defence-in-depth changes. None of these is a confirmed vulnerability on its own.")
        parts.append(_table(["ID", "Item", "Endpoint", "Recommended change"],
                            [[d["id"], d["title"], f"{d['method']} {d['endpoint']}", d["what_to_change"]] for d in items]))
        tmpl = _template("hardening.md.tmpl")
        for d in items:
            parts.append(tmpl.substitute(
                id=d["id"], title=_cell(d["title"]), method=d["method"], endpoint=_cell(d["endpoint"]),
                what_is_wrong=_prose(d["what_is_wrong"]), what_to_change=_prose(d["what_to_change"]),
                example_fix=_example(d.get("example_fix")), how_to_verify=_prose(d["how_to_verify"])).strip())
    if notes:
        parts.append("### Observations (not findings)")
        parts.append(_table(["Observation", "Endpoint", "Detail"],
                            [[n["title"], f"{n['method']} {n['endpoint']}", n["observation"]] for n in notes]))
    return "\n\n".join(parts)


def _md_appendix(rows: list[dict]) -> str:
    if not rows:
        return "None. Every candidate was independently re-verified."
    return ("These candidates were not independently re-verified and should not be treated as confirmed findings.\n\n"
            + _table(["ID", "Title", "Endpoint", "Confidence", "Verifier note"],
                     [[r["id"], r["title"], f"{r['method']} {r['endpoint']}", r["confidence"], r["observation"]] for r in rows]))


def render_md(data: dict) -> str:
    s = data["summary"]
    confirmed = data["confirmed_findings"]
    table = (_table(["ID", "Title", "Severity", "Confidence", "Status", "Endpoint"],
                    [[r["id"], r["title"], r["severity"], r["confidence"], r["status"], r["endpoint"]] for r in confirmed])
             if confirmed else "No confirmed findings.")
    open_d = [d for d in data["finding_details"] if d.get("status", "open") != "fixed"]
    fixed_d = [d for d in data["finding_details"] if d.get("status") == "fixed"]
    details = "\n\n".join(_md_detail(d) for d in open_d)
    if not data["finding_details"]:
        details = "No confirmed findings."
    elif not open_d:
        details = "No open findings: every confirmed finding has been verified fixed."
    if fixed_d:
        details += ("\n\n### Verified Fixed\n\nA later `vera retest` could not reproduce these findings. They stay "
                    "listed so the fix is on record; a reproduction would reopen them.\n\n"
                    + "\n\n".join(_md_detail(d, "####") for d in fixed_d))
    md = _template("report.md.tmpl").substitute(
        target=_cell(s["target"]), date=_fmt_date(s["date"]), generated_at=data["generated_at"],
        summary=_md_summary(s), ledger=_md_ledger(data["coverage_ledger"]), confirmed_table=table, details=details,
        hardening=_md_hardening(data["hardening"], data["hardening_notes"]), appendix=_md_appendix(data["appendix_unverified"]),
    )
    return re.sub(r"\n{3,}", "\n\n", md).strip() + "\n"


# --------------------------------------------------------------------------- #
# entry points
# --------------------------------------------------------------------------- #


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_report(findings_path: str | Path, coverage_path: str | Path | None = None, *, format: str = "md",
                 generated_at: str | None = None) -> str:
    if format not in ("md", "json"):
        raise ReportError("format must be md or json")
    doc, cov = load_artifacts(findings_path, coverage_path)
    data = report_data(doc, cov, generated_at=generated_at or _now())
    if format == "json":
        return json.dumps(data, indent=2, sort_keys=False) + "\n"
    return render_md(data)


def write_report(findings_path: str | Path, coverage_path: str | Path | None = None, *, format: str = "md",
                 out_dir: str | Path | None = None, generated_at: str | None = None) -> Path:
    text = build_report(findings_path, coverage_path, format=format, generated_at=generated_at)
    out = Path(out_dir) if out_dir else Path(findings_path).parent
    out.mkdir(parents=True, exist_ok=True)
    path = out / ("report.md" if format == "md" else "report.json")
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text)
    tmp.replace(path)
    return path


def without_generated_at(text: str) -> str:
    """For comparisons: drop the generated_at line / key."""
    if text.lstrip().startswith("{"):
        d = json.loads(text)
        d.pop("generated_at", None)
        return json.dumps(d, indent=2)
    return GENERATED_RE.sub("", text)


# --------------------------------------------------------------------------- #
# M2 helpers (header / ledger on their own)
# --------------------------------------------------------------------------- #


def render_header_md(h: ReportHeader) -> str:
    lines = [
        "# vERA Report",
        "",
        f"- **Target:** {h.target}",
        f"- **Date:** {h.date.isoformat()}",
        f"- **Operator:** {h.operator}",
        f"- **vERA version:** {h.vera_version}",
        f"- **Mode:** {h.mode}",
        f"- **Run:** {h.run_id}",
        f"- **Manifest SHA-256:** `{h.manifest_sha256}`",
        f"- **Audit records:** {h.audit_records}",
        f"- **Audit last hash:** `{h.audit_last_hash}`",
        f"- **JS rendering:** {h.js_rendering}",
    ]
    if h.js_rendering_caveat:
        lines.append(f"- **Caveat:** {h.js_rendering_caveat}")
    return "\n".join(lines) + "\n"


def render_ledger_md(c: CoverageLedger) -> str:
    lines = [
        "## Coverage Ledger",
        "",
        f"- **Tested:** {len(c.tested)}" + (f" ({', '.join(c.tested)})" if c.tested else ""),
        f"- **Blocked:** {len(c.blocked)}",
        *[f"  - {b.target} — {b.reason}" for b in c.blocked],
        f"- **Unknown:** {len(c.unknown)}" + (f" ({', '.join(c.unknown)})" if c.unknown else ""),
        f"- **Requests sent:** {c.requests_sent}",
        f"- **Duration:** {c.duration_s:.1f}s",
        f"- **Budget exhausted:** {'yes' if c.budget_exhausted else 'no'}",
        f"- **Manifest SHA-256:** `{c.manifest_sha256}`",
        f"- **Audit records:** {c.audit_records}",
        f"- **Audit last hash:** `{c.audit_last_hash}`",
        f"- **JS rendering:** {c.js_rendering}",
    ]
    if c.js_rendering_caveat:
        lines.append(f"- **Caveat:** {c.js_rendering_caveat}")
    return "\n".join(lines) + "\n"
