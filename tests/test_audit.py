"""M2: HMAC-chained audit trace, head file, verify, refusal events, ledger and
report-header provenance."""

from __future__ import annotations

import hashlib
import hmac
import json
import os

import pytest

from vera.audit import GENESIS, AuditError, AuditTrail, canonical_json, head_path_for, read_records, verify
from vera.contracts import JS_UNPINNED_CAVEAT, ReportHeader
from vera.keys import AUDIT_KEY_ENV, MissingKey
from vera.report.builder import render_header_md, render_ledger_md
from vera.scope import ConsentRequired

from probe.guard import BudgetExhausted, ScopeViolation
from probe.tools import PermissionDenied
from tests.conftest import TEST_AUDIT, make_scope
from tests.test_probe_tools import make_toolbox, write_scope


def _trail(tmp_path, n=5) -> AuditTrail:
    t = AuditTrail(tmp_path / "trace.jsonl", key=TEST_AUDIT)
    for i in range(n):
        t.record("probe_call", {"i": i, "request": f"GET /{i}"})
    return t


# --------------------------------------------------------------------------- #
# Chain
# --------------------------------------------------------------------------- #


def test_record_format_and_chain(tmp_path):
    t = _trail(tmp_path)
    recs = read_records(t.path)
    assert [r["seq"] for r in recs] == [1, 2, 3, 4, 5]
    assert recs[0]["prev_hash"] == GENESIS == "0" * 64
    for prev, cur in zip(recs, recs[1:]):
        assert cur["prev_hash"] == prev["hash"]
    for r in recs:
        assert set(r) == {"seq", "ts", "event", "payload", "prev_hash", "hash"}
        body = {k: v for k, v in r.items() if k != "hash"}
        expect = hmac.new(TEST_AUDIT, bytes.fromhex(r["prev_hash"]) + json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()
        assert r["hash"] == expect
    assert verify(t.path, key=TEST_AUDIT) == {"ok": True, "records": 5, "first_bad_seq": None, "reason": None, "last_hash": recs[-1]["hash"]}


def test_head_file_written_atomically(tmp_path):
    t = _trail(tmp_path, 3)
    head = json.loads(head_path_for(t.path).read_text())
    assert head == {"seq": 3, "hash": t.last_hash, "records": 3}
    assert head_path_for(t.path).name == "trace.head.json"
    assert not list(tmp_path.glob("*.tmp"))


def test_hash_covers_redacted_form_only(tmp_path):
    t = AuditTrail(tmp_path / "trace.jsonl", key=TEST_AUDIT)
    t.record("probe_call", {"request": "GET /?token=RAW-SECRET-1\nCookie: RAW-SECRET-2"})
    raw = t.path.read_text()
    assert "RAW-SECRET" not in raw
    assert verify(t.path, key=TEST_AUDIT)["ok"]  # chain recomputes from the redacted record alone


@pytest.mark.parametrize("bad_seq", [1, 3, 5])
def test_mutating_one_record_fails_at_that_seq(tmp_path, bad_seq):
    t = _trail(tmp_path)
    lines = t.path.read_text().splitlines()
    rec = json.loads(lines[bad_seq - 1])
    rec["payload"]["request"] = "GET /tampered"
    lines[bad_seq - 1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    t.path.write_text("\n".join(lines) + "\n")
    res = verify(t.path, key=TEST_AUDIT)
    assert not res["ok"] and res["first_bad_seq"] == bad_seq and "HMAC" in res["reason"]


def test_rehashing_without_key_still_fails(tmp_path):
    """An attacker can recompute a plain SHA chain but not the HMAC."""
    t = _trail(tmp_path, 2)
    lines = t.path.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["payload"]["i"] = 99
    body = {k: v for k, v in rec.items() if k != "hash"}
    rec["hash"] = hashlib.sha256(bytes.fromhex(body["prev_hash"]) + canonical_json(body)).hexdigest()
    lines[1] = json.dumps(rec)
    t.path.write_text("\n".join(lines) + "\n")
    assert verify(t.path, key=TEST_AUDIT)["first_bad_seq"] == 2


def test_deleting_a_middle_record_fails(tmp_path):
    t = _trail(tmp_path)
    lines = t.path.read_text().splitlines()
    del lines[2]
    t.path.write_text("\n".join(lines) + "\n")
    res = verify(t.path, key=TEST_AUDIT)
    assert not res["ok"] and res["first_bad_seq"] == 3


def test_truncating_the_tail_fails_via_head(tmp_path):
    t = _trail(tmp_path)
    lines = t.path.read_text().splitlines()
    t.path.write_text("\n".join(lines[:3]) + "\n")  # chain of 3 is internally valid
    res = verify(t.path, key=TEST_AUDIT)
    assert not res["ok"] and "head mismatch" in res["reason"] and "truncated" in res["reason"]
    assert res["first_bad_seq"] == 4


def test_missing_head_file_fails_clearly(tmp_path):
    t = _trail(tmp_path)
    head_path_for(t.path).unlink()
    res = verify(t.path, key=TEST_AUDIT)
    assert not res["ok"] and res["reason"].startswith("head missing")


def test_wrong_key_fails(tmp_path):
    t = _trail(tmp_path, 2)
    res = verify(t.path, key=b"x" * 32)
    assert not res["ok"] and res["first_bad_seq"] == 1


def test_refuses_to_append_to_tampered_trace(tmp_path):
    t = _trail(tmp_path, 3)
    t.close()
    head_path_for(t.path).unlink()
    with pytest.raises(AuditError):
        AuditTrail(t.path, key=TEST_AUDIT)


def test_continues_chain_on_valid_trace(tmp_path):
    t = _trail(tmp_path, 2)
    t.close()
    t2 = AuditTrail(t.path, key=TEST_AUDIT)
    t2.record("probe_call", {"i": 9})
    assert verify(t.path, key=TEST_AUDIT)["records"] == 3


def test_no_audit_key_no_audit(tmp_path, monkeypatch):
    monkeypatch.delenv(AUDIT_KEY_ENV)
    with pytest.raises(MissingKey):
        AuditTrail(tmp_path / "trace.jsonl")
    assert not (tmp_path / "trace.jsonl").exists()


def test_append_only_file_mode(tmp_path):
    t = _trail(tmp_path, 2)
    before = t.path.read_bytes()
    t.record("probe_call", {"i": 3})
    assert t.path.read_bytes().startswith(before)


def test_rotate_moves_aside_without_rewriting(tmp_path):
    t = _trail(tmp_path, 2)
    t.close()
    original = t.path.read_bytes()
    dest = AuditTrail.rotate(t.path)
    assert dest.read_bytes() == original and not t.path.exists()
    assert verify(dest, key=TEST_AUDIT)["ok"]


# --------------------------------------------------------------------------- #
# Run records
# --------------------------------------------------------------------------- #


def test_record_one_is_scope_loaded(tmp_path, audit, transport, clock):
    p = write_scope(tmp_path, js_rendering="enabled-unpinned-caveat")
    make_toolbox(p, audit, transport, clock).load_scope()
    r1 = read_records(audit.path)[0]
    assert r1["seq"] == 1 and r1["event"] == "scope_loaded"
    assert r1["payload"]["manifest_path"] == str(p.resolve())
    assert r1["payload"]["manifest_sha256"] == hashlib.sha256(p.read_bytes()).hexdigest()
    assert r1["payload"]["js_rendering"] == "enabled-unpinned-caveat"


def _run(tmp_path, audit, transport, clock, **scope_kw):
    tb = make_toolbox(write_scope(tmp_path, **scope_kw), audit, transport, clock)
    tb.load_scope()
    return tb


@pytest.mark.parametrize(
    "event,action",
    [
        ("out_of_scope", lambda tb: tb.guard.request("GET", "http://evil.test/")),
        ("method_refused", lambda tb: tb.guard.request("DELETE", "/public")),
        ("metadata_ip_refused", None),
        ("budget_exhausted", None),
        ("out_of_role_tool_call", lambda tb: tb.call("vera_orchestrator", "confirm_reflection", {"endpoint": "/", "param": "q"})),
        ("consent_missing", None),
    ],
)
def test_every_refusal_event_type_is_recorded(tmp_path, audit, transport, clock, event, action):
    if event == "consent_missing":
        tb = make_toolbox(write_scope(tmp_path, consent_ack=False), audit, transport, clock)
        with pytest.raises(ConsentRequired):
            tb.load_scope()
    elif event == "metadata_ip_refused":
        tb = make_toolbox(write_scope(tmp_path, target="http://metadata.google.internal", hostnames=["metadata.google.internal"]), audit, transport, clock)
        tb.load_scope()
        with pytest.raises(ScopeViolation):
            tb.guard.request("GET", "/computeMetadata/v1/")
    elif event == "budget_exhausted":
        tb = _run(tmp_path, audit, transport, clock, max_requests=1)
        tb.guard.request("GET", "/public")
        with pytest.raises(BudgetExhausted):
            tb.guard.request("GET", "/public")
    else:
        tb = _run(tmp_path, audit, transport, clock)
        with pytest.raises((ScopeViolation, PermissionDenied)):
            action(tb)
    recs = [r for r in read_records(audit.path) if r["event"] == event]
    assert len(recs) == 1
    assert verify(audit.path, key=TEST_AUDIT)["ok"]
    if event not in ("consent_missing", "out_of_role_tool_call"):
        pc = read_records(audit.path)[-1]
        assert pc["event"] == "probe_call" and pc["payload"]["outcome"] == "refused"
    assert transport.calls == [] or event == "budget_exhausted"


def test_probe_call_record_shape(tmp_path, audit, transport, clock):
    tb = _run(tmp_path, audit, transport, clock)
    tb.call("vera_h_injection", "confirm_reflection", {"endpoint": "/search", "param": "q"})
    pc = [r for r in read_records(audit.path) if r["event"] == "probe_call"][0]["payload"]
    assert pc["tool"] == "confirm_reflection" and pc["method"] == "GET" and pc["outcome"] == "sent"
    assert {"endpoint", "request", "reason"} <= set(pc)


# --------------------------------------------------------------------------- #
# Ledger and report header provenance
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("mode,caveat", [("disabled", None), ("enabled-unpinned-caveat", JS_UNPINNED_CAVEAT)])
def test_ledger_and_header_carry_provenance(tmp_path, audit, transport, clock, mode, caveat):
    tb = _run(tmp_path, audit, transport, clock, js_rendering=mode)
    tb.guard.request("GET", "/public")
    led = tb.coverage()
    hdr = ReportHeader(target=tb.scope.target, operator=tb.scope.operator, vera_version="0.1.0", mode="interactive", run_id="r1",
                       manifest_sha256=led.manifest_sha256, audit_records=led.audit_records, audit_last_hash=led.audit_last_hash,
                       js_rendering=led.js_rendering)
    assert led.manifest_sha256 == tb.manifest_sha256 and len(led.manifest_sha256) == 64
    assert led.audit_records == audit.records and led.audit_last_hash == audit.last_hash
    assert led.js_rendering == hdr.js_rendering == mode
    assert led.js_rendering_caveat == hdr.js_rendering_caveat == caveat
    for md in (render_header_md(hdr), render_ledger_md(led)):
        assert led.manifest_sha256 in md and led.audit_last_hash in md and f"Audit records:** {led.audit_records}" in md
        assert f"JS rendering:** {mode}" in md
        assert (JS_UNPINNED_CAVEAT in md) is (caveat is not None)
