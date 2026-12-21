"""M0: data contracts import cleanly and enforce their invariants."""

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from vera.contracts import (
    AssessmentReport,
    CandidateFinding,
    CoverageLedger,
    Evidence,
    Finding,
    ProbeCall,
    Remediation,
    ReportHeader,
    ScopeManifest,
    ScopeSummary,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _scope(**kw):
    base = dict(
        target="http://app.test:8080/",
        hostnames=["App.Test"],
        consent_ack=True,
        operator="op",
    )
    base.update(kw)
    return ScopeManifest(**base)


def _evidence(**kw):
    base = dict(request="GET /x", response_excerpt="ok", confirming_observation="seen")
    base.update(kw)
    return Evidence(**base)


def _remediation():
    return Remediation(what_is_wrong="a", what_to_change="b", how_to_verify="c")


def _finding(**kw):
    base = dict(
        id="VERA-XSS-REFLECT-001",
        title="t",
        **{"class": "XSS-REFLECT"},
        severity="Medium",
        confidence="confirmed",
        target="http://app.test",
        endpoint="/search",
        method="GET",
        evidence=_evidence(),
        rationale="r",
        remediation=_remediation(),
    )
    base.update(kw)
    return Finding(**base)


# --- ScopeManifest ---------------------------------------------------------


def test_example_scope_parses():
    m = ScopeManifest.model_validate_json((EXAMPLES / "vera.scope.json").read_text())
    assert m.consent_ack is True
    assert m.allowed_write_routes == []


def test_scope_defaults_and_normalisation():
    m = _scope()
    assert m.target == "http://app.test:8080"
    assert m.hostnames == ["app.test"]
    assert m.allowed_paths == ["/**"]
    assert m.rate_limit_rps == 2.0 and m.max_requests == 2000


@pytest.mark.parametrize(
    "kw",
    [
        {"target": "ftp://app.test"},
        {"target": "http://user:pw@app.test"},
        {"hostnames": []},
        {"hostnames": ["*.app.test"]},
        {"hostnames": ["other.test"]},  # target host not listed
        {"allowed_paths": ["api/**"]},
        {"rate_limit_rps": 0},
        {"max_requests": 0},
        {"operator": ""},
        {"surprise": "field"},  # extra keys rejected
    ],
)
def test_scope_rejects_bad_input(kw):
    with pytest.raises(ValidationError):
        _scope(**kw)


def test_consent_ack_is_required_field():
    with pytest.raises(ValidationError):
        ScopeManifest(target="http://a.test", hostnames=["a.test"], operator="op")


def test_plaintext_auth_rejected_and_summary_never_has_values():
    with pytest.raises(ValidationError):  # on-disk auth must be EncryptedAuth
        _scope(auth={"admin": {"cookie": "session=SUPERSECRET"}})
    from vera.contracts import AuthCredential

    m = _scope()
    roles = {"admin": AuthCredential(cookie="session=SUPERSECRET"), "user": AuthCredential(header={"Authorization": "Bearer XYZ"})}
    assert "SUPERSECRET" not in repr(roles)
    summary = ScopeSummary.build(m, roles, "0" * 64)
    dumped = summary.model_dump_json()
    assert summary.auth["admin"].cookie == "<redacted>" and summary.auth["user"].header == "<redacted>"
    assert "SUPERSECRET" not in dumped and "XYZ" not in dumped


def test_note_is_the_only_extra_key():
    assert _scope(**{"_note": "hi"}).note == "hi"
    with pytest.raises(ValidationError):
        _scope(note="hi")


def test_auth_role_needs_a_credential():
    from vera.contracts import AuthCredential

    with pytest.raises(ValidationError):
        AuthCredential()


# --- Findings --------------------------------------------------------------


def test_finding_roundtrip_with_class_alias():
    f = _finding()
    assert f.retest_cmd == "vera retest VERA-XSS-REFLECT-001"
    data = json.loads(f.model_dump_json(by_alias=True))
    assert data["class"] == "XSS-REFLECT"
    assert Finding.model_validate(data) == f


@pytest.mark.parametrize("bad", ["VERA-001", "vera-sqli-004", "VERA-SQLI-4", "SQLI-004"])
def test_finding_id_format(bad):
    with pytest.raises(ValidationError):
        _finding(id=bad)


def test_finding_retest_cmd_must_match_id():
    with pytest.raises(ValidationError):
        _finding(retest_cmd="vera retest VERA-SQLI-999")


def test_evidence_excerpt_truncated_to_500():
    e = _evidence(response_excerpt="A" * 2000)
    assert len(e.response_excerpt) == 500


def test_candidate_only_from_hypothesis_agents():
    kw = dict(
        candidate_id="c1",
        **{"class": "XSS-REFLECT"},
        title="t",
        severity="Medium",
        target="http://app.test",
        endpoint="/search",
        method="GET",
        evidence=_evidence(),
        rationale="r",
        probe=ProbeCall(tool="confirm_reflection", args={"endpoint": "/search", "param": "q"}),
        positive=True,
    )
    assert CandidateFinding(emitted_by="vera_h_injection", **kw).confidence == "probable"
    for actor in ("vera_orchestrator", "vera_verifier", "vera_explainer"):
        with pytest.raises(ValidationError):
            CandidateFinding(emitted_by=actor, **kw)
    with pytest.raises(ValidationError):  # candidates can never be "confirmed"
        CandidateFinding(emitted_by="vera_h_injection", confidence="confirmed", **kw)


# --- Report partitioning ----------------------------------------------------


def _header():
    return ReportHeader(target="http://app.test", operator="op", vera_version="0.1.0", mode="interactive", run_id="r1",
                        manifest_sha256="a" * 64, audit_records=3, audit_last_hash="b" * 64)


def test_report_main_table_rejects_unconfirmed_and_hardening():
    with pytest.raises(ValidationError):
        AssessmentReport(header=_header(), coverage=CoverageLedger(), findings=[_finding(confidence="probable")])
    with pytest.raises(ValidationError):
        AssessmentReport(header=_header(), coverage=CoverageLedger(), findings=[_finding(severity="Hardening")])
    with pytest.raises(ValidationError):
        AssessmentReport(header=_header(), coverage=CoverageLedger(), hardening=[_finding(severity="High")])
    ok = AssessmentReport(
        header=_header(),
        coverage=CoverageLedger(),
        findings=[_finding()],
        hardening=[_finding(id="VERA-CONFIG-001", severity="Hardening", **{"class": "CONFIG"})],
    )
    assert len(ok.findings) == 1 and len(ok.hardening) == 1
