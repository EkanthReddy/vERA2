"""M2: scope manifest — schema, unknown fields, consent gate, sha256."""

from __future__ import annotations

import hashlib
import json
import socket

import pytest

from vera.scope import ConsentRequired, ScopeError, load_manifest, load_scope, manifest_sha256, write_manifest

from probe.guard import Guard
from probe.tools import Toolbox
from tests.conftest import TEST_SECRET, make_scope, write_scope


def _write(tmp_path, data: dict):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(data))
    return p


BASE = {"target": "http://app.test", "hostnames": ["app.test"], "consent_ack": True, "operator": "op"}


def test_minimal_manifest_defaults(tmp_path):
    m = load_manifest(_write(tmp_path, BASE))
    assert m.allowed_paths == ["/**"] and m.allowed_write_routes == [] and m.js_rendering == "disabled"
    assert m.rate_limit_rps == 2.0 and m.max_requests == 2000 and m.auth is None


def test_unknown_top_level_field_rejected_except_note(tmp_path):
    with pytest.raises(ScopeError) as ei:
        load_manifest(_write(tmp_path, {**BASE, "widen_scope": True}))
    assert ei.value.code == "invalid_manifest" and "widen_scope" in ei.value.reason and "_note" in ei.value.reason
    assert load_manifest(_write(tmp_path, {**BASE, "_note": "staging only"})).note == "staging only"
    with pytest.raises(ScopeError):
        load_manifest(_write(tmp_path, {**BASE, "note": "no underscore"}))


def test_plaintext_auth_on_disk_rejected(tmp_path):
    with pytest.raises(ScopeError) as ei:
        load_manifest(_write(tmp_path, {**BASE, "auth": {"admin": {"cookie": "session=PLAINTEXT"}}}))
    assert ei.value.code == "plaintext_auth"


@pytest.mark.parametrize("bad", ["not json", "[]"])
def test_bad_files(tmp_path, bad):
    p = tmp_path / "s.json"
    p.write_text(bad)
    with pytest.raises(ScopeError):
        load_manifest(p)


def test_missing_file(tmp_path):
    with pytest.raises(ScopeError) as ei:
        load_manifest(tmp_path / "nope.json")
    assert ei.value.code == "not_found"


def test_consent_gate(tmp_path):
    p = _write(tmp_path, {**BASE, "consent_ack": False})
    assert load_manifest(p).consent_ack is False  # schema-valid...
    with pytest.raises(ConsentRequired):  # ...but refused for assessment
        load_scope(p)


def test_consent_false_zero_outbound_connections(tmp_path, audit, monkeypatch):
    attempts = []

    def boom(*a, **k):
        attempts.append(a)
        raise AssertionError("network used")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)  # not even DNS
    p = write_scope(tmp_path, consent_ack=False)
    tb = Toolbox(audit, scope_path=p, secret_key=TEST_SECRET, guard_factory=lambda s, a: Guard(s, a, secret_key=TEST_SECRET))
    with pytest.raises(ConsentRequired):
        tb.call("vera_orchestrator", "scope_manifest_load", {})
    assert attempts == [] and tb.guard is None


def test_manifest_sha256_is_over_exact_bytes(tmp_path):
    p = write_scope(tmp_path)
    assert manifest_sha256(p) == hashlib.sha256(p.read_bytes()).hexdigest()
    p.write_text(p.read_text() + " ")
    assert manifest_sha256(p) == hashlib.sha256(p.read_bytes()).hexdigest()


def test_write_manifest_roundtrip_and_no_overwrite(tmp_path):
    m = make_scope(auth={"admin": {"cookie": "session=X"}})
    p = tmp_path / "vera.scope.json"
    sha = write_manifest(m, p)
    assert sha == manifest_sha256(p)
    assert load_manifest(p).model_dump() == m.model_dump()
    with pytest.raises(FileExistsError):
        write_manifest(m, p)
    write_manifest(m, p, force=True)
    assert oct(p.stat().st_mode & 0o777) == "0o600"
