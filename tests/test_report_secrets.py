"""M5: the report is a new output surface — redaction must hold on it.

The renderer runs offline, with no decrypted credentials registered, so it
relies on the redactor's own rules (auth headers, cookies, key/token fields,
bearer tokens, JWTs). A sentinel planted in every place target text or model
prose can reach must be absent from report.md and report.json.
"""

from __future__ import annotations

import json

from typer.testing import CliRunner

from tests.report_support import finding, write_run
from vera.cli import app as cli
from vera.contracts import BlockedEntry, Remediation
from vera.report.builder import build_report

SENTINEL = "SNTNL7d1fSecretValue9q"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJTTlROTCJ9.c2VudGluZWxzaWduYXR1cmU"


def _leaky_run(tmp_path):
    f = finding(
        "VERA-SQLI-001",
        request=f"GET /users?id=1&token={SENTINEL}\nAuthorization: Bearer {SENTINEL}\nCookie: session={SENTINEL}",
        excerpt=f'{{"api_key": "{SENTINEL}", "jwt": "{JWT}"}}\nSet-Cookie: sid={SENTINEL}; HttpOnly',
    )
    f = f.model_copy(update={
        "rationale": f"The response leaked Authorization: Bearer {SENTINEL}.",
        "remediation": Remediation(what_is_wrong=f"It echoed password={SENTINEL} back.",
                                   what_to_change=f"Stop logging X-Api-Key: {SENTINEL}.",
                                   example_fix=f'headers = {{"authorization": "Bearer {SENTINEL}"}}',
                                   how_to_verify=f"Check that ?api_key={SENTINEL} is gone; token {JWT}"),
    })
    h = finding("VERA-CONFIG-001", excerpt=f"set-cookie: session={SENTINEL}")
    blocked = [BlockedEntry(reason="out_of_scope_host", target=f"https://evil.example/cb?token={SENTINEL}")]
    return write_run(tmp_path, findings=[f], hardening=[h], blocked=blocked,
                     unknown=[f"GET /reset?password={SENTINEL} (not tested)"])


def test_sentinel_absent_from_markdown_report(tmp_path):
    f, c = _leaky_run(tmp_path)
    # the artifacts really do carry it (the renderer must not trust them)
    assert SENTINEL in f.read_text() and SENTINEL in c.read_text()
    md = build_report(f, c)
    assert SENTINEL not in md and JWT not in md
    assert "<redacted>" in md.replace("&lt;", "<").replace("&gt;", ">")
    assert "VERA-SQLI-001" in md  # the finding itself is still reported


def test_sentinel_absent_from_json_report(tmp_path):
    f, c = _leaky_run(tmp_path)
    out = build_report(f, c, format="json")
    json.loads(out)
    assert SENTINEL not in out and JWT not in out


def test_sentinel_absent_from_cli_outputs(tmp_path):
    f, c = _leaky_run(tmp_path)
    for fmt in ("md", "json"):
        r = CliRunner().invoke(cli, ["report", "--from", str(f), "--format", fmt, "--out", str(tmp_path / "o")])
        assert r.exit_code == 0 and SENTINEL not in r.output
        assert SENTINEL not in (tmp_path / "o" / f"report.{fmt}").read_text()


def test_error_messages_never_echo_artifact_content(tmp_path):
    f, c = _leaky_run(tmp_path)
    f.write_text(f'{{"header": "Authorization: Bearer {SENTINEL}", ')  # truncated, invalid JSON
    r = CliRunner().invoke(cli, ["report", "--from", str(f)])
    assert r.exit_code == 2 and "not valid JSON" in r.output and SENTINEL not in r.output
    f2, c2 = _leaky_run(tmp_path / "b")
    d = json.loads(f2.read_text())
    d["findings"][0]["severity"] = f"Bearer {SENTINEL}"  # schema error on a secret-bearing value
    f2.write_text(json.dumps(d))
    r = CliRunner().invoke(cli, ["report", "--from", str(f2)])
    assert r.exit_code == 2 and "schema" in r.output and SENTINEL not in r.output
