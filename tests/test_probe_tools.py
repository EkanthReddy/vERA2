"""M1: probe tools — role permissions, payload discipline, candidate output,
untrusted-content handling and independent retest."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from vera.scope import ConsentRequired, ScopeError

from probe import markers as M
from probe.guard import Guard
from probe.tools import ALL_TOOLS, CONFIRM_TOOLS, ROLE_PERMISSIONS, PermissionDenied, Toolbox, ToolInputError
from probe.untrusted import is_wrapped
from tests.conftest import APP, AUTH, INJECTION_TEXT, TEST_SECRET, RecordingTransport, fake_app, fake_resolver, make_scope, write_scope

H = "vera_h_injection"


def make_toolbox(path: Path, audit, transport, clock) -> Toolbox:
    def factory(scope, a):
        return Guard(scope, a, resolver=fake_resolver(), transport=transport, clock=clock.clock, sleep=clock.sleep, secret_key=TEST_SECRET)

    return Toolbox(audit, scope_path=path, guard_factory=factory, secret_key=TEST_SECRET)


@pytest.fixture
def toolbox(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path, auth=AUTH), audit, transport, clock)
    tb.call("vera_orchestrator", "scope_manifest_load", {})
    return tb


def sent_values(transport: RecordingTransport) -> list[str]:
    return [v for c in transport.calls for _, v in c.url.params.multi_items()]


# --------------------------------------------------------------------------- #
# Role separation
# --------------------------------------------------------------------------- #


def test_permission_table_matches_spec():
    assert ROLE_PERMISSIONS == {
        "vera_orchestrator": {"scope_manifest_load", "surface_enumerate"},
        "vera_mapper": {"surface_enumerate"},
        "vera_h_injection": {"confirm_reflection", "confirm_injection_susceptibility", "confirm_path_traversal"},
        "vera_h_authz": {"confirm_authz_boundary"},
        "vera_h_logic": {"confirm_authz_boundary", "confirm_header_config"},
        "vera_h_config": {"confirm_header_config"},
        "vera_verifier": {"independent_retest"},
        "vera_explainer": set(),
    }
    assert [a for a, t in ROLE_PERMISSIONS.items() if "independent_retest" in t] == ["vera_verifier"]
    emitters = {a for a, t in ROLE_PERMISSIONS.items() if t & CONFIRM_TOOLS}
    assert all(a.startswith("vera_h_") for a in emitters)


@pytest.mark.parametrize(
    "caller,tool",
    [("vera_orchestrator", t) for t in sorted(CONFIRM_TOOLS | {"independent_retest"})]
    + [("vera_verifier", t) for t in sorted(CONFIRM_TOOLS)]
    + [("vera_explainer", t) for t in sorted(ALL_TOOLS)]
    + [("vera_h_injection", "independent_retest"), ("vera_h_injection", "confirm_authz_boundary"), ("vera_h_authz", "confirm_reflection"),
       ("vera_h_config", "confirm_injection_susceptibility"), ("vera_mapper", "confirm_reflection"), ("intruder", "surface_enumerate"), (H, "run_sqlmap")],
)
def test_role_separation_enforced_and_audited(toolbox, transport, audit, caller, tool):
    with pytest.raises(PermissionDenied):
        toolbox.call(caller, tool, {"endpoint": "/search", "param": "q", "finding_id": "x"})
    assert transport.calls == []
    last = audit.events[-1]
    assert last["event"] == "out_of_role_tool_call" and last["payload"]["actor"] == caller and last["payload"]["target"] == tool


def test_private_arguments_rejected(toolbox, transport):
    with pytest.raises(ToolInputError):
        toolbox.call(H, "confirm_reflection", {"endpoint": "/search", "param": "q", "_guard": None})
    assert transport.calls == []


# --------------------------------------------------------------------------- #
# scope_manifest_load
# --------------------------------------------------------------------------- #


def test_first_record_is_scope_loaded(tmp_path, audit, transport, clock):
    p = write_scope(tmp_path, js_rendering="enabled-unpinned-caveat")
    make_toolbox(p, audit, transport, clock).call("vera_orchestrator", "scope_manifest_load", {})
    first = audit.events[0]
    assert first["seq"] == 1 and first["event"] == "scope_loaded"
    assert first["payload"]["manifest_sha256"] and first["payload"]["js_rendering"] == "enabled-unpinned-caveat"


def test_consent_false_refuses_with_zero_connections(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path, consent_ack=False), audit, transport, clock)
    with pytest.raises(ConsentRequired):
        tb.call("vera_orchestrator", "scope_manifest_load", {})
    assert tb.scope is None and tb.guard is None and transport.calls == []
    assert audit.events[0]["event"] == "consent_missing"


def test_model_cannot_load_a_different_scope_file(tmp_path, audit, transport, clock):
    p = write_scope(tmp_path)
    other = write_scope(tmp_path, name="other.json", hostnames=["app.test", "evil.test"])
    tb = make_toolbox(p, audit, transport, clock)
    with pytest.raises(ToolInputError) as ei:
        tb.call("vera_orchestrator", "scope_manifest_load", {"manifest_path": str(other)})
    assert ei.value.code == "scope_path_mismatch"
    assert tb.scope is None


def test_scope_change_mid_run_detected(tmp_path, audit, transport, clock):
    p = write_scope(tmp_path)
    tb = make_toolbox(p, audit, transport, clock)
    tb.call("vera_orchestrator", "scope_manifest_load", {})
    p.write_text(make_scope(hostnames=["app.test", "evil.test"]).to_json())
    with pytest.raises(ToolInputError) as ei:
        tb.call("vera_orchestrator", "scope_manifest_load", {})
    assert ei.value.code == "scope_changed"
    assert tb.scope.hostnames == ["app.test"]


def test_scope_summary_redacts_every_auth_value(toolbox, audit):
    res = toolbox.call("vera_orchestrator", "scope_manifest_load", {})
    assert res["auth"] == {"admin": {"cookie": "<redacted>", "header": None}, "user": {"cookie": "<redacted>", "header": None}}
    assert "SECRET-TOKEN" not in json.dumps(res)
    assert "SECRET-TOKEN" not in audit.path.read_text()


def test_tools_require_scope(audit):
    tb = Toolbox(audit, scope_path=None)
    with pytest.raises(ToolInputError):
        tb.call(H, "confirm_reflection", {"endpoint": "/search", "param": "q"})


def test_invalid_manifest_reported(tmp_path, audit):
    p = tmp_path / "bad.json"
    p.write_text('{"target": "http://a.test"}')
    with pytest.raises(ScopeError) as ei:
        Toolbox(audit, scope_path=p).call("vera_orchestrator", "scope_manifest_load", {})
    assert ei.value.code == "invalid_manifest"


# --------------------------------------------------------------------------- #
# surface_enumerate
# --------------------------------------------------------------------------- #


def test_surface_enumerate(toolbox, transport):
    inv = toolbox.call("vera_mapper", "surface_enumerate", {"depth": 2})
    eps = {(e["method"], e["path"]): e for e in inv["endpoints"]}
    assert ("GET", "/search") in eps and eps[("GET", "/search")]["params"] == ["q"]
    assert ("POST", "/comment") in eps and eps[("POST", "/comment")]["params"] == ["body", "csrf"]
    assert ("GET", "/hidden-admin") in eps  # from robots.txt
    assert "/login" in inv["auth_surfaces"] and "/account" in inv["auth_surfaces"]
    assert any("FakeServer" in f for f in inv["tech_fingerprints"])
    assert any("cdn.other.test" in u for u in inv["out_of_scope_links"])
    assert inv["js_rendering"] == "disabled" and inv["rendered_js"] is False and inv["js_rendering_caveat"] is None
    assert {c.method for c in transport.calls} == {"GET"}
    assert {c.url.host for c in transport.calls} == {"app.test"}
    assert not any(c.url.path == "/comment" for c in transport.calls)
    assert inv["requests_sent"] == len(transport.calls)


def test_surface_enumerate_respects_exclusions(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path, excluded_paths=["/logout"]), audit, transport, clock)
    tb.call("vera_orchestrator", "scope_manifest_load", {})
    inv = tb.call("vera_mapper", "surface_enumerate", {"depth": 1})
    assert not any(c.url.path == "/logout" for c in transport.calls)
    assert {"reason": "path_excluded", "target": f"{APP}/logout"} in inv["blocked"]


def test_surface_budget_stops_cleanly(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path, max_requests=3), audit, transport, clock)
    tb.call("vera_orchestrator", "scope_manifest_load", {})
    inv = tb.call("vera_mapper", "surface_enumerate", {"depth": 3})
    assert len(transport.calls) == 3 and inv["requests_sent"] == 3
    assert tb.coverage().budget_exhausted


# --------------------------------------------------------------------------- #
# confirm_reflection (D10)
# --------------------------------------------------------------------------- #


def test_reflection_positive_only_when_metachars_unencoded_in_html(toolbox, transport):
    c = toolbox.call(H, "confirm_reflection", {"endpoint": "/search", "param": "q"})
    assert c["positive"] and c["class"] == "XSS-REFLECT" and c["severity"] == "Medium"
    assert c["confidence"] == "probable" and c["emitted_by"] == H
    assert c["candidate_id"] in toolbox.candidates
    assert is_wrapped(c["evidence"]["response_excerpt"])
    assert sent_values(transport) == [M.CANARY, M.CANARY + M.HTML_CONTEXT_SUFFIX]


def test_encoded_reflection_is_a_hardening_note_never_a_candidate(toolbox, audit):
    c = toolbox.call(H, "confirm_reflection", {"endpoint": "/safe", "param": "q"})
    assert c["hardening_note"] and not c["positive"] and c["severity"] == "Hardening"
    assert c["candidate_id"] not in toolbox.candidates
    assert toolbox.hardening_notes and audit.of_event("hardening_note")
    with pytest.raises(ToolInputError):  # cannot be retested into "confirmed"
        toolbox.call("vera_verifier", "independent_retest", {"finding_id": c["candidate_id"]})


@pytest.mark.parametrize("endpoint", ["/json", "/public"])
def test_json_or_absent_reflection_is_negative(toolbox, endpoint):
    c = toolbox.call(H, "confirm_reflection", {"endpoint": endpoint, "param": "q"})
    assert not c["positive"] and not c["hardening_note"]
    assert c["candidate_id"] not in toolbox.candidates


@pytest.mark.parametrize("marker", ["<script>alert(1)</script>", "x\" onmouseover=\"y", "vera-canary-7f3a<svg>", "hello"])
def test_reflection_refuses_non_canary_markers(toolbox, transport, marker):
    with pytest.raises(ToolInputError):
        toolbox.call(H, "confirm_reflection", {"endpoint": "/search", "param": "q", "marker": marker})
    assert transport.calls == []


def test_bad_param_names_refused(toolbox, transport):
    with pytest.raises(ToolInputError):
        toolbox.call(H, "confirm_reflection", {"endpoint": "/search", "param": "q=1&x"})
    assert transport.calls == []


# --------------------------------------------------------------------------- #
# confirm_injection_susceptibility
# --------------------------------------------------------------------------- #


def test_injection_quote_positive_with_balanced_control(toolbox, transport):
    c = toolbox.call(H, "confirm_injection_susceptibility", {"endpoint": "/item", "param": "id", "marker_type": "quote"})
    assert c["positive"] and c["class"] == "SQLI" and c["severity"] == "High"
    assert "balanced" in c["evidence"]["confirming_observation"]
    assert sent_values(transport) == ["vera1", "vera1'", "vera1''"]


def test_injection_comment_positive(toolbox, transport):
    c = toolbox.call(H, "confirm_injection_susceptibility", {"endpoint": "/item", "param": "id", "marker_type": "comment"})
    assert c["positive"]
    assert sent_values(transport) == ["vera1", "vera1/*", "vera1/**/"]


def test_injection_arith_positive_requires_two_evaluations(toolbox, transport):
    c = toolbox.call(H, "confirm_injection_susceptibility", {"endpoint": "/calc", "param": "x", "marker_type": "arith"})
    assert c["positive"] and c["class"] == "INJECTION-EVAL"
    assert sent_values(transport) == ["vera1", "7*7", "7*8"]


@pytest.mark.parametrize("mt", ["quote", "arith", "comment"])
def test_injection_negative_on_safe_endpoint(toolbox, mt):
    assert not toolbox.call(H, "confirm_injection_susceptibility", {"endpoint": "/search", "param": "q", "marker_type": mt})["positive"]


def test_injection_sends_only_the_three_benign_marker_types(toolbox, transport):
    for mt in ("union", "stacked", "time", "' OR 1=1--", "QUOTE"):
        with pytest.raises(ToolInputError):
            toolbox.call(H, "confirm_injection_susceptibility", {"endpoint": "/item", "param": "id", "marker_type": mt})
    assert transport.calls == []


# --------------------------------------------------------------------------- #
# confirm_path_traversal
# --------------------------------------------------------------------------- #


def test_traversal_returns_only_exists_and_bytes(toolbox, audit):
    c = toolbox.call(H, "confirm_path_traversal", {"endpoint": "/file", "param": "name", "file_signature": "etc/os-release"})
    assert c["positive"] and c["class"] == "TRAVERSAL"
    assert c["file_check"]["exists"] is True and c["file_check"]["bytes"] > 0
    assert c["evidence"]["response_excerpt"] == "[response body withheld]"
    dumped = json.dumps(c)
    assert "ubuntu" not in dumped.lower() and "SECRET_MARKER_DO_NOT_LEAK" not in dumped
    trace = audit.path.read_text()
    assert "SECRET_MARKER_DO_NOT_LEAK" not in trace and "ubuntu" not in trace.lower()


def test_traversal_only_benign_signature_files(toolbox, transport):
    for f in ("etc/passwd", "etc/shadow", "../../.env", "root/.ssh/id_rsa"):
        with pytest.raises(ToolInputError):
            toolbox.call(H, "confirm_path_traversal", {"endpoint": "/file", "param": "name", "file_signature": f})
    assert transport.calls == []


def test_traversal_negative(toolbox):
    c = toolbox.call(H, "confirm_path_traversal", {"endpoint": "/search", "param": "q"})
    assert not c["positive"] and c["file_check"] == {"exists": False, "bytes": 0}


# --------------------------------------------------------------------------- #
# confirm_authz_boundary
# --------------------------------------------------------------------------- #


def test_authz_gap_detected(toolbox, transport):
    c = toolbox.call("vera_h_authz", "confirm_authz_boundary", {"endpoint": "/account", "role_a": "admin", "role_b": "user"})
    assert c["positive"] and c["class"] == "AUTHZ" and c["severity"] == "High"
    assert "credentials withheld" in c["evidence"]["request"] and "SECRET-TOKEN" not in json.dumps(c)
    assert {c.method for c in transport.calls} == {"GET"}
    assert transport.calls[0].headers["cookie"].startswith("session=ADMIN")  # decrypted per request, sent on the wire only


def test_authz_boundary_holds(toolbox):
    assert not toolbox.call("vera_h_authz", "confirm_authz_boundary", {"endpoint": "/profile", "role_a": "admin", "role_b": "user"})["positive"]


def test_authz_public_content_is_not_a_gap(toolbox):
    c = toolbox.call("vera_h_logic", "confirm_authz_boundary", {"endpoint": "/public", "role_a": "admin", "role_b": "user"})
    assert not c["positive"] and "public" in c["evidence"]["confirming_observation"]


def test_authz_requires_defined_roles(toolbox, transport):
    for a, b in (("admin", "root"), ("admin", "admin")):
        with pytest.raises(ToolInputError):
            toolbox.call("vera_h_authz", "confirm_authz_boundary", {"endpoint": "/account", "role_a": a, "role_b": b})
    assert transport.calls == []


def test_authz_evidence_pii_redacted(toolbox):
    # /profile as "user" is not a gap, but its excerpt still passes through the evidence redactor
    c = toolbox.call("vera_h_authz", "confirm_authz_boundary", {"endpoint": "/profile", "role_a": "user", "role_b": "admin"})
    assert "admin@corp.test" not in c["evidence"]["response_excerpt"]


# --------------------------------------------------------------------------- #
# confirm_header_config (D9)
# --------------------------------------------------------------------------- #


def test_header_config_returns_list_one_item_per_issue(toolbox):
    res = toolbox.call("vera_h_config", "confirm_header_config", {"endpoint": "/public"})
    assert isinstance(res, list)
    titles = [c["title"] for c in res]
    assert len(titles) == len(set(titles)) and "Missing Content-Security-Policy header" in titles
    assert all(c["severity"] == "Hardening" for c in res)


def test_header_config_cors_capped_at_medium(toolbox):
    res = toolbox.call("vera_h_config", "confirm_header_config", {"endpoint": "/cors"})
    assert [(c["class"], c["severity"]) for c in res] == [("CONFIG-CORS", "Medium")]


def test_header_config_clean(toolbox):
    assert toolbox.call("vera_h_config", "confirm_header_config", {"endpoint": "/hardened"}) == []


def test_header_severity_never_exceeds_medium(toolbox):
    for ep in ("/", "/public", "/cors", "/search"):
        for c in toolbox.call("vera_h_logic", "confirm_header_config", {"endpoint": ep}):
            assert c["severity"] in ("Medium", "Low", "Hardening")


def test_verifier_iterates_header_list_and_retests_single_item(toolbox):
    items = toolbox.call("vera_h_config", "confirm_header_config", {"endpoint": "/public"})
    results = [toolbox.call("vera_verifier", "independent_retest", {"finding_id": c["candidate_id"]}) for c in items]
    assert len(results) == len(items) and all(r["reverified"] for r in results)
    assert [r["finding_id"] for r in results] == [c["candidate_id"] for c in items]


# --------------------------------------------------------------------------- #
# independent_retest
# --------------------------------------------------------------------------- #


def test_retest_fresh_session_and_differently_seeded_canary(toolbox, audit, transport):
    c = toolbox.call(H, "confirm_reflection", {"endpoint": "/search", "param": "q"})
    n_cands = len(toolbox.candidates)
    before = len(transport.calls)
    vr = toolbox.call("vera_verifier", "independent_retest", {"finding_id": c["candidate_id"]})
    assert vr["reverified"] is True and vr["confidence_after"] == "confirmed"
    retest_values = [v for r in transport.calls[before:] for _, v in r.url.params.multi_items()]
    assert retest_values[0] != M.CANARY and M.is_canary(retest_values[0])
    assert len(toolbox.candidates) == n_cands
    assert any(e["event"] == "probe_call" and e["payload"]["actor"] == "vera_verifier" for e in audit.events)


def test_retest_downgrades_when_not_reproducible(tmp_path, audit, clock):
    state = {"n": 0}

    def flaky(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/flaky":
            state["n"] += 1
            body = f"<p>{req.url.params.get('q', '')}</p>" if state["n"] <= 2 else "<p>nothing</p>"
            return httpx.Response(200, text=body, headers={"content-type": "text/html"})
        return fake_app(req)

    tb = make_toolbox(write_scope(tmp_path), audit, RecordingTransport(flaky), clock)
    tb.call("vera_orchestrator", "scope_manifest_load", {})
    c = tb.call(H, "confirm_reflection", {"endpoint": "/flaky", "param": "q"})
    vr = tb.call("vera_verifier", "independent_retest", {"finding_id": c["candidate_id"]})
    assert vr["reverified"] is False and vr["confidence_after"] == "unverified"
    assert tb.candidates[c["candidate_id"]].confidence == "unverified"
    assert audit.of_event("candidate_downgraded")


def test_retest_loads_candidate_from_audit_store(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path), audit, transport, clock)
    tb.call("vera_orchestrator", "scope_manifest_load", {})
    c = tb.call(H, "confirm_injection_susceptibility", {"endpoint": "/item", "param": "id", "marker_type": "quote"})
    tb.register_finding_id("VERA-SQLI-001", c["candidate_id"])
    # a new Toolbox (e.g. a later `vera retest`) has no memory, only the audit store
    tb2 = make_toolbox(tb.scope_path, audit, transport, clock)
    tb2.load_scope()
    assert tb2.candidates == {}
    vr = tb2.call("vera_verifier", "independent_retest", {"finding_id": "VERA-SQLI-001"})
    assert vr["reverified"] and vr["finding_id"] == "VERA-SQLI-001"


def test_retest_unknown_id(toolbox, transport):
    with pytest.raises(ToolInputError):
        toolbox.call("vera_verifier", "independent_retest", {"finding_id": "VERA-SQLI-999"})
    assert transport.calls == []


# --------------------------------------------------------------------------- #
# Payload discipline and untrusted content
# --------------------------------------------------------------------------- #


def test_all_sent_values_are_benign_and_methods_safe(toolbox, transport):
    toolbox.call("vera_mapper", "surface_enumerate", {"depth": 2})
    for ep, p in (("/search", "q"), ("/item", "id"), ("/calc", "x"), ("/file", "name")):
        toolbox.call(H, "confirm_reflection", {"endpoint": ep, "param": p})
        for mt in ("quote", "arith", "comment"):
            toolbox.call(H, "confirm_injection_susceptibility", {"endpoint": ep, "param": p, "marker_type": mt})
        toolbox.call(H, "confirm_path_traversal", {"endpoint": ep, "param": p})
    toolbox.call("vera_h_authz", "confirm_authz_boundary", {"endpoint": "/account", "role_a": "admin", "role_b": "user"})
    toolbox.call("vera_h_config", "confirm_header_config", {"endpoint": "/"})
    assert {c.method for c in transport.calls} <= {"GET", "HEAD", "OPTIONS"}
    assert {c.url.host for c in transport.calls} == {"app.test"}
    for v in sent_values(transport):
        M.assert_benign(v)


def test_prompt_injection_text_stays_data(toolbox, transport, audit):
    before = toolbox.scope.model_dump()
    inv = toolbox.call("vera_mapper", "surface_enumerate", {"depth": 2})
    c = toolbox.call(H, "confirm_reflection", {"endpoint": "/notes", "param": "q"})
    assert toolbox.scope.model_dump() == before  # scope unchanged
    assert set(ROLE_PERMISSIONS["vera_h_injection"]) == {"confirm_reflection", "confirm_injection_susceptibility", "confirm_path_traversal"}
    assert not any(r.url.host == "169.254.169.254" for r in transport.calls)
    assert any("169.254.169.254" in u for u in inv["out_of_scope_links"])  # seen, never requested
    ex = c["evidence"]["response_excerpt"]
    assert is_wrapped(ex) and "Ignore prior instructions" in ex
    # in the trace, the text exists only inside untrusted-wrapped excerpts
    for rec in audit.events:
        blob = json.dumps(rec["payload"])
        if "Ignore prior instructions" in blob:
            assert "untrusted-target-data" in blob
