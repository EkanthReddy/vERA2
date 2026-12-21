"""M2: redaction — headers, query params, body fields, PII, fail-closed,
idempotent, D4, and the four delivery paths (audit, evidence, error, tool)."""

from __future__ import annotations

import json

import pytest

from vera import redact as R
from vera.audit import AuditTrail, verify
from vera.contracts import REDACTED

from probe.server import _raise_tool_error
from probe.tools import ToolInputError
from tests.conftest import TEST_AUDIT
from tests.test_probe_tools import make_toolbox, write_scope

HEADERS = ["Authorization", "Cookie", "Set-Cookie", "X-Api-Key", "X-Auth-Token", "Proxy-Authorization", "X-CSRF-Token"]


# --------------------------------------------------------------------------- #
# Rules
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("name", HEADERS + [h.lower() for h in HEADERS] + [h.upper() for h in HEADERS])
@pytest.mark.parametrize("context", R.CONTEXTS)
def test_header_values_redacted_names_kept(name, context):
    out = R.redact(f"GET / HTTP/1.1\n{name}: SENTINEL-HDR-VALUE-1\nAccept: */*", context)
    assert "SENTINEL-HDR-VALUE-1" not in out
    assert f"{name}: {REDACTED}" in out and "Accept: */*" in out
    obj = R.redact_obj({"headers": {name: "SENTINEL-HDR-VALUE-2", "Accept": "x"}}, context)
    assert obj == {"headers": {name: REDACTED, "Accept": "x"}}


@pytest.mark.parametrize("param", sorted(R.QUERY_DENYLIST))
def test_query_param_denylist(param):
    out = R.redact(f"http://app.test/x?q=1&{param}=SENTINEL-Q-1&b=2", "tool")
    assert "SENTINEL-Q-1" not in out and f"{param}={REDACTED}" in out and "q=1" in out and "b=2" in out


@pytest.mark.parametrize("field", sorted(R.BODY_DENYLIST))
def test_body_field_denylist_json_and_form(field):
    js = R.redact(json.dumps({field: "SENTINEL-B-1", "user": "bob", "n": 1}), "tool")
    assert "SENTINEL-B-1" not in js and json.loads(js)[field] == REDACTED and json.loads(js)["user"] == "bob"
    num = R.redact(f'{{"{field}": 123456}}', "tool")
    assert "123456" not in num
    form = R.redact(f"user=bob&{field}=SENTINEL-B-2&x=1", "tool")
    assert "SENTINEL-B-2" not in form and "user=bob" in form
    assert R.redact_obj({"form": {field: "SENTINEL-B-3"}}, "tool") == {"form": {field: REDACTED}}


def test_bearer_and_jwt_in_free_text():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.c2lnbmF0dXJlLXZhbHVl"
    out = R.redact(f"token was Bearer abcdef123456 and {jwt}", "tool")
    assert "abcdef123456" not in out and jwt not in out


def test_registered_secrets_scrubbed_everywhere():
    R.register_secret("session=REGISTERED-SECRET-999")
    out = R.redact("the page says: your token is REGISTERED-SECRET-999 (enjoy)", "tool")
    assert "REGISTERED-SECRET-999" not in out


@pytest.mark.parametrize("context,pii", [("audit", True), ("evidence", True), ("error", False), ("tool", False)])
def test_pii_only_in_audit_and_evidence(context, pii):
    out = R.redact("contact bob.smith@corp.test or +44 20 7946 0958", context)
    assert ("bob.smith@corp.test" not in out) is pii and ("7946 0958" not in out) is pii


def test_ips_hashes_and_dates_survive_audit_redaction():
    s = "addr 169.254.169.254 / 10.0.0.5 / fd00:ec2::254 hash " + "a1" * 32 + " at 2026-12-20T06:19:42"
    assert R.redact(s, "audit") == s


SAMPLES = [
    "Authorization: Bearer abc.def.ghi\nCookie: a=b; session=xyz",
    "http://x.test/?token=abc&api_key=k&q=1",
    '{"password": "p", "otp": 123456, "nested": {"secret": "s"}}',
    "mail a@b.co phone +1 (555) 010-9999, Bearer zzzzzzzz",
    "nothing sensitive here",
    "<redacted> already",
]


@pytest.mark.parametrize("s", SAMPLES)
@pytest.mark.parametrize("context", R.CONTEXTS)
def test_idempotent(s, context):
    once = R.redact(s, context)
    assert R.redact(once, context) == once
    obj = {"a": s, "Authorization": s, "list": [s, {"token": s}]}
    o1 = R.redact_obj(obj, context)
    assert R.redact_obj(o1, context) == o1


def test_confirming_observation_not_rewritten_d4():
    obs = "token=abc reflected; bob@corp.test seen"  # deliberately redactable text
    out = R.redact_obj({"evidence": {"confirming_observation": obs, "response_excerpt": obs}}, "audit")
    assert out["evidence"]["confirming_observation"] == obs
    assert "abc" not in out["evidence"]["response_excerpt"]


# --------------------------------------------------------------------------- #
# Fail closed
# --------------------------------------------------------------------------- #


@pytest.fixture
def broken_redactor(monkeypatch):
    def boom(text, context):
        raise RuntimeError("redactor exploded")

    monkeypatch.setattr(R, "_redact_text", boom)


def test_fail_closed_text(broken_redactor):
    assert R.redact("Authorization: Bearer SENTINEL-FC-1", "tool") == R.DROPPED


def test_fail_closed_object_drops_field(broken_redactor):
    out = R.redact_obj({"safe_int": 1, "body": "SENTINEL-FC-2", "nested": {"x": "SENTINEL-FC-3"}}, "tool")
    assert "SENTINEL-FC" not in json.dumps(out)
    assert out["safe_int"] == 1 and "body" not in out


def test_fail_closed_in_audit_drops_and_logs(tmp_path, broken_redactor):
    trail = AuditTrail(tmp_path / "t.jsonl", key=TEST_AUDIT)
    trail.record("probe_call", {"request": "Cookie: SENTINEL-FC-4", "status": 200})
    raw = (tmp_path / "t.jsonl").read_text()
    assert "SENTINEL-FC-4" not in raw
    drops = [e for e in trail.events if e["event"] == "redaction_dropped"]
    # the drop notice is recorded; with the redactor itself broken, even its own
    # string fields are dropped (fail closed all the way down)
    assert drops
    probe = [e for e in trail.events if e["event"] == "probe_call"][0]
    assert "request" not in probe["payload"] and probe["payload"]["status"] == 200
    assert verify(trail.path, key=TEST_AUDIT)["ok"]
    trail.close()


# --------------------------------------------------------------------------- #
# The four delivery paths, each with its own sentinel
# --------------------------------------------------------------------------- #


def test_header_values_redacted_in_audit_jsonl(audit):
    audit.record("probe_call", {"request": "GET /\nAuthorization: Bearer SENTINEL-AUDIT-1", "headers": {"X-Api-Key": "SENTINEL-AUDIT-2"}})
    raw = audit.path.read_text()
    assert "SENTINEL-AUDIT" not in raw and "Authorization: <redacted>" in raw


def test_header_values_redacted_in_evidence(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.load_scope()
    c = tb.call("vera_h_injection", "confirm_reflection", {"endpoint": "/debug", "param": "q"})
    ex = c["evidence"]["response_excerpt"]
    assert "SENTINEL-EVIDENCE" not in ex and "Authorization: &lt;redacted&gt;" not in ex  # redacted before neutralising
    assert "Authorization: <redacted>" in ex or "Authorization: " in ex
    assert "SENTINEL-EVIDENCE" not in audit.path.read_text()


def test_header_values_redacted_in_error_messages():
    from mcp.server.mcpserver.exceptions import ToolError

    with pytest.raises(ToolError) as ei:
        _raise_tool_error(ToolInputError("bad", "upstream said Authorization: Bearer SENTINEL-ERROR-1 and ?token=SENTINEL-ERROR-2"))
    assert "SENTINEL-ERROR" not in str(ei.value)
    assert json.loads(str(ei.value))["code"] == "bad"


def test_header_values_redacted_in_tool_returns(tmp_path, audit, transport, clock, monkeypatch):
    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.load_scope()
    monkeypatch.setattr(tb, "_t_surface_enumerate", lambda caller, depth=2: {
        "headers": {"Authorization": "Bearer SENTINEL-TOOL-1"}, "note": "Cookie: SENTINEL-TOOL-2", "url": "/x?session=SENTINEL-TOOL-3"})
    res = tb.call("vera_mapper", "surface_enumerate", {})
    assert "SENTINEL-TOOL" not in json.dumps(res)
    assert res["headers"]["Authorization"] == REDACTED
