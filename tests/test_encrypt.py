"""M2: scope.auth encryption at rest (D6, D7) and no plaintext anywhere."""

from __future__ import annotations

import base64
import json

import pytest

from vera.contracts import EncryptedAuth, ReportHeader
from vera.keys import key_id
from vera.report.builder import render_header_md, render_ledger_md
from vera.scope import KeyMismatch, ScopeError, decrypt_auth, encrypt_auth, load_manifest

from tests.conftest import ADMIN_COOKIE, TEST_SECRET, USER_COOKIE, write_scope
from tests.test_probe_tools import make_toolbox

ROLES = {
    "admin": {"cookie": ADMIN_COOKIE, "header": {"Authorization": "Bearer SENTINEL-HDR-ADMIN-2"}},
    "user": {"cookie": USER_COOKIE},
}
SENTINELS = (ADMIN_COOKIE.split("=", 1)[1], "SENTINEL-HDR-ADMIN-2", USER_COOKIE.split("=", 1)[1])


def test_roundtrip_and_format():
    enc = encrypt_auth(ROLES, TEST_SECRET)
    assert enc.key_id == key_id(TEST_SECRET) and len(enc.key_id) == 8
    assert len(base64.b64decode(enc.nonce)) == 12
    roles = decrypt_auth(enc, TEST_SECRET)
    assert roles["admin"].cookie.get_secret_value() == ROLES["admin"]["cookie"]
    assert roles["admin"].header["Authorization"].get_secret_value() == "Bearer SENTINEL-HDR-ADMIN-2"
    assert encrypt_auth(ROLES, TEST_SECRET).nonce != enc.nonce  # fresh nonce each time


def test_on_disk_manifest_has_no_plaintext(tmp_path):
    p = write_scope(tmp_path, auth=ROLES)
    raw = p.read_text()
    for s in SENTINELS + ("session=", "Bearer"):
        assert s not in raw
    data = json.loads(raw)
    assert set(data["auth"]) == {"key_id", "nonce", "ciphertext"}
    # only auth is encrypted (D6)
    assert data["target"] == "http://app.test" and data["hostnames"] == ["app.test"]


def test_wrong_key_fails_with_key_id_mismatch():
    enc = encrypt_auth(ROLES, TEST_SECRET)
    other = b"o" * 32
    with pytest.raises(KeyMismatch) as ei:
        decrypt_auth(enc, other)
    assert str(ei.value.reason) == f"key_id mismatch: manifest written with {key_id(TEST_SECRET)}, current key is {key_id(other)}"


def test_tampered_ciphertext_fails_cleanly():
    enc = encrypt_auth(ROLES, TEST_SECRET)
    ct = bytearray(base64.b64decode(enc.ciphertext))
    ct[0] ^= 1
    bad = EncryptedAuth(key_id=enc.key_id, nonce=enc.nonce, ciphertext=base64.b64encode(bytes(ct)).decode())
    with pytest.raises(ScopeError) as ei:
        decrypt_auth(bad, TEST_SECRET)
    assert ei.value.code == "auth_decrypt_failed"


def test_key_id_forgery_does_not_bypass_aead():
    """Changing key_id to match a different key fails: key_id is bound as AAD."""
    other = b"o" * 32
    enc = encrypt_auth(ROLES, TEST_SECRET)
    forged = enc.model_copy(update={"key_id": key_id(other)})
    with pytest.raises(ScopeError) as ei:
        decrypt_auth(forged, other)
    assert ei.value.code == "auth_decrypt_failed"


def test_load_with_wrong_key_refuses_run(tmp_path, audit, transport, clock):
    p = write_scope(tmp_path, auth=ROLES)
    tb = make_toolbox(p, audit, transport, clock)
    tb._secret_key = b"o" * 32
    with pytest.raises(KeyMismatch):
        tb.load_scope()
    assert tb.guard is None and transport.calls == []


def test_scope_manifest_load_returns_redacted_values_only(tmp_path, audit, transport, clock):
    tb = make_toolbox(write_scope(tmp_path, auth=ROLES), audit, transport, clock)
    res = tb.call("vera_orchestrator", "scope_manifest_load", {})
    assert res["auth"] == {"admin": {"cookie": "<redacted>", "header": "<redacted>"}, "user": {"cookie": "<redacted>", "header": None}}


def test_plaintext_credentials_appear_nowhere(tmp_path, audit, transport, clock):
    """Full run touching credentials: they reach the wire (that is their job)
    and nothing else — not the audit JSONL, tool returns, or report text."""
    tb = make_toolbox(write_scope(tmp_path, auth=ROLES), audit, transport, clock)
    returns = [tb.call("vera_orchestrator", "scope_manifest_load", {})]
    returns.append(tb.call("vera_mapper", "surface_enumerate", {"depth": 1}))
    for ep in ("/account", "/profile", "/public"):
        returns.append(tb.call("vera_h_authz", "confirm_authz_boundary", {"endpoint": ep, "role_a": "admin", "role_b": "user"}))
    cand = next(r for r in returns if isinstance(r, dict) and r.get("positive"))
    returns.append(tb.call("vera_verifier", "independent_retest", {"finding_id": cand["candidate_id"]}))
    led = tb.coverage()
    hdr = ReportHeader(target=tb.scope.target, operator="op", vera_version="0.1.0", mode="interactive", run_id="r",
                       manifest_sha256=led.manifest_sha256, audit_records=led.audit_records, audit_last_hash=led.audit_last_hash)
    surfaces = {
        "audit": audit.path.read_text() + audit.head_path.read_text(),
        "tool returns": json.dumps(returns),
        "report": render_header_md(hdr) + render_ledger_md(led) + led.model_dump_json() + hdr.model_dump_json(),
        "manifest": tb.scope_path.read_text(),
    }
    for name, text in surfaces.items():
        for s in SENTINELS:
            assert s not in text, f"{s} leaked into {name}"
    wire = [c.headers.get("cookie", "") + c.headers.get("authorization", "") for c in transport.calls]
    assert any(SENTINELS[0] in w for w in wire)  # it did get used — on the wire only


def test_manifest_with_wrong_key_still_loads_schema(tmp_path):
    p = write_scope(tmp_path, auth=ROLES)
    m = load_manifest(p)  # schema load needs no key; decrypt happens only in the probe
    assert m.auth is not None and m.auth.key_id == key_id(TEST_SECRET)
