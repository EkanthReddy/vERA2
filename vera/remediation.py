"""Owner-readable remediation templates, one per finding class.

The explainer agent (vera_explainer) writes the remediation for each confirmed
finding. These templates are what the scripted engine's "explainer" answers
with, and what the pipeline falls back to (audited as `explainer_fallback`)
when a model's answer is missing or does not validate. Every template is
defensive: what to change and how to check the fix, never how to attack.
"""

from __future__ import annotations

from typing import Any

from vera.contracts import Remediation

_HEADER_FIXES: dict[str, tuple[str, str, str]] = {
    # header name -> (why it matters, example, how to verify)
    "Content-Security-Policy": (
        "Without a Content-Security-Policy the browser will run any script that ends up in a page, so a single "
        "output-encoding mistake becomes script execution.",
        "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "content-security-policy",
    ),
    "X-Content-Type-Options": (
        "Without X-Content-Type-Options: nosniff, browsers may guess a response's type and treat uploaded or "
        "user-influenced text as script or HTML.",
        "X-Content-Type-Options: nosniff",
        "x-content-type-options",
    ),
    "X-Frame-Options": (
        "Without X-Frame-Options (or CSP frame-ancestors) any site can frame these pages, which enables "
        "click-jacking.",
        "X-Frame-Options: DENY",
        "x-frame-options",
    ),
    "Referrer-Policy": (
        "Without a Referrer-Policy, full URLs (including query strings) can leak to other sites in the Referer header.",
        "Referrer-Policy: no-referrer",
        "referrer-policy",
    ),
    "Strict-Transport-Security": (
        "Without HSTS a network attacker can downgrade the first visit to plain HTTP.",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "strict-transport-security",
    ),
}


def _param(f: dict[str, Any]) -> str:
    return str((f.get("probe") or {}).get("args", {}).get("param") or "the parameter")


def template(f: dict[str, Any]) -> Remediation:
    """Remediation for a finding given as a JSON-mode dict (id, class, title,
    endpoint, method, probe)."""
    cls = str(f.get("class") or "")
    ep = str(f.get("endpoint") or "/")
    fid = str(f.get("id") or "")
    p = _param(f)
    verify = (f"Apply the change, then run `vera retest {fid}`: it re-sends only this finding's confirming probe "
              "with a fresh canary and should exit 3 (not reproduced).")

    if cls == "XSS-REFLECT":
        return Remediation(
            what_is_wrong=f"{ep} copies the `{p}` parameter into its HTML response without encoding it, so text a "
                          "visitor is tricked into sending is treated as markup by their browser (reflected XSS).",
            what_to_change=f"HTML-encode `{p}` at the point it is written into the page (or let the template engine's "
                           "auto-escaping do it), and add a Content-Security-Policy as a second layer.",
            example_fix="from markupsafe import escape\nreturn f\"<div>Results for {escape(q)}</div>\"",
            how_to_verify=verify,
        )
    if cls == "SQLI":
        return Remediation(
            what_is_wrong=f"{ep} builds an SQL statement by pasting the `{p}` parameter into the query text; a single "
                          "quote changes how the database parses it (SQL injection), and the database error is shown "
                          "to the visitor.",
            what_to_change="Use parameterised queries (placeholders) for every value, never string formatting, and "
                           "return a generic error page instead of database error text.",
            example_fix="db.execute(\"SELECT id, name FROM users WHERE id = ?\", (uid,))",
            how_to_verify=verify,
        )
    if cls == "TRAVERSAL":
        return Remediation(
            what_is_wrong=f"{ep} joins the `{p}` parameter onto a directory path without restricting it, so `../` "
                          "sequences reach files outside the intended folder (path traversal).",
            what_to_change="Resolve the requested path and refuse it unless it stays inside the allowed directory; "
                           "better, map names to an allow-list of files instead of using them as paths.",
            example_fix="base = Path('/srv/files').resolve()\ntarget = (base / name).resolve()\n"
                        "if not target.is_relative_to(base):\n    abort(404)",
            how_to_verify=verify,
        )
    if cls == "AUTHZ":
        return Remediation(
            what_is_wrong=f"{ep} is meant for a privileged role, but the server does not check the caller's identity "
                          "on every path: a request without valid credentials is served the same content "
                          "(broken access control).",
            what_to_change="Enforce authorization on the server for every request to this route: deny by default, "
                           "then allow only authenticated callers with the required role. Do not rely on the absence "
                           "of a cookie or on client-side checks.",
            example_fix="if current_user is None:\n    abort(401)\nif current_user.role != 'admin':\n    abort(403)",
            how_to_verify=verify,
        )
    if cls == "INJECTION":
        return Remediation(
            what_is_wrong=f"{ep} evaluates the `{p}` parameter as an expression on the server (server-side "
                          "evaluation / template injection).",
            what_to_change="Never pass request data to an evaluator or template compiler; treat it as plain data "
                           "and render it with escaping.",
            example_fix=None,
            how_to_verify=verify,
        )
    if cls == "CONFIG":
        title = str(f.get("title") or "")
        for header, (why, example, _) in _HEADER_FIXES.items():
            if header.lower() in title.lower():
                return Remediation(
                    what_is_wrong=f"Responses from {ep} do not send the {header} header. {why}",
                    what_to_change=f"Send {header} on every response (set it once in the web server or a framework "
                                   "after-request hook).",
                    example_fix=example,
                    how_to_verify=f"Request any page and check the `{header}` response header is present; "
                                  f"then run `vera retest {fid}`, which should exit 3 (not reproduced).",
                )
        return Remediation(
            what_is_wrong=f"{title} on {ep}.",
            what_to_change="Tighten the configuration so the setting matches current hardening guidance.",
            example_fix=None,
            how_to_verify=verify,
        )
    return Remediation(
        what_is_wrong=f"{f.get('title') or 'A weakness'} was confirmed on {ep}.",
        what_to_change="Review this endpoint's handling of the reported input and apply the fix appropriate to its class.",
        example_fix=None,
        how_to_verify=verify,
    )
