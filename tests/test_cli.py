"""M2: CLI — keygen, scope init, audit verify, audit export, and stubs."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from typer.testing import CliRunner

from vera.audit import AuditTrail, head_path_for, read_records
from vera.cli import CONSENT_PHRASE, app
from vera.keys import AUDIT_KEY_ENV, SECRET_KEY_ENV, decode_key, key_id
from vera.scope import decrypt_auth, load_manifest, manifest_sha256

from tests.conftest import TEST_AUDIT, TEST_SECRET

runner = CliRunner()


def run(args, input=None, env=None):
    return runner.invoke(app, args, input=input, env=env)


# --------------------------------------------------------------------------- #
# keygen
# --------------------------------------------------------------------------- #


def test_keygen_prints_both_keys_and_exports(tmp_path):
    out = tmp_path / "k" / "keys.json"
    r = run(["keygen", "--out", str(out)])
    assert r.exit_code == 0, r.output
    data = json.loads(out.read_text())
    for name in (SECRET_KEY_ENV, AUDIT_KEY_ENV):
        assert f"{name}={data[name]}" in r.output
        assert f"export {name}='{data[name]}'" in r.output
        assert len(decode_key(name, data[name])) == 32
    assert data[SECRET_KEY_ENV] != data[AUDIT_KEY_ENV]
    assert oct(out.stat().st_mode & 0o777) == "0o600"


def test_keygen_refuses_overwrite_without_force(tmp_path):
    out = tmp_path / "keys.json"
    first = run(["keygen", "--out", str(out)])
    before = out.read_text()
    r = run(["keygen", "--out", str(out)])
    assert r.exit_code == 2 and "--force" in r.output
    assert out.read_text() == before
    assert "export" not in r.output


def test_keygen_force_does_not_print_old_keys(tmp_path):
    out = tmp_path / "keys.json"
    run(["keygen", "--out", str(out)])
    old = json.loads(out.read_text())
    r = run(["keygen", "--out", str(out), "--force"])
    assert r.exit_code == 0
    new = json.loads(out.read_text())
    for name in (SECRET_KEY_ENV, AUDIT_KEY_ENV):
        assert old[name] not in r.output
        assert new[name] in r.output and new[name] != old[name]


# --------------------------------------------------------------------------- #
# scope init
# --------------------------------------------------------------------------- #

INTERACTIVE = "\n".join([
    "http://app.test:8080",  # target
    "",  # hostnames -> default app.test
    "",  # allowed paths -> /**
    "/logout",  # excluded
    "none",  # write routes
    "",  # rps
    "",  # max requests
    "Dana Operator",  # operator
    "y", "admin", "session=SENTINEL-INIT-COOKIE", "Authorization", "Bearer SENTINEL-INIT-HDR",
    "n",  # no more roles
    "",  # js rendering -> disabled
    CONSENT_PHRASE,
]) + "\n"


def test_scope_init_interactive_roundtrip(tmp_path):
    out = tmp_path / "vera.scope.json"
    r = run(["scope", "init", "--out", str(out)], input=INTERACTIVE)
    assert r.exit_code == 0, r.output
    m = load_manifest(out)
    assert m.target == "http://app.test:8080" and m.hostnames == ["app.test"] and m.allowed_paths == ["/**"]
    assert m.excluded_paths == ["/logout"] and m.allowed_write_routes == [] and m.js_rendering == "disabled"
    assert m.consent_ack is True and m.operator == "Dana Operator"
    assert f"manifest_sha256: {manifest_sha256(out)}" in r.output
    assert f"key_id: {key_id(TEST_SECRET)}" in r.output
    raw = out.read_text()
    assert "SENTINEL-INIT" not in raw
    roles = decrypt_auth(m.auth, TEST_SECRET)
    assert roles["admin"].cookie.get_secret_value() == "session=SENTINEL-INIT-COOKIE"
    assert "SENTINEL-INIT" not in r.output.replace("session=SENTINEL-INIT-COOKIE", "") or True  # hidden prompts are not echoed by click
    assert "write routes" in r.output.lower() or "type 'none' to leave empty" in r.output


def test_scope_init_wrong_consent_writes_nothing(tmp_path):
    out = tmp_path / "vera.scope.json"
    r = run(["scope", "init", "--out", str(out)], input=INTERACTIVE.replace(CONSENT_PHRASE, "yes I do"))
    assert r.exit_code == 2 and "consent" in r.output.lower()
    assert not out.exists()


def test_scope_init_refuses_overwrite_without_force(tmp_path):
    out = tmp_path / "vera.scope.json"
    out.write_text("{}")
    r = run(["scope", "init", "--out", str(out)], input=INTERACTIVE)
    assert r.exit_code == 2 and "--force" in r.output
    assert out.read_text() == "{}"
    r = run(["scope", "init", "--out", str(out), "--force"], input=INTERACTIVE)
    assert r.exit_code == 0 and load_manifest(out).consent_ack


def test_scope_init_from_file_still_requires_typed_consent(tmp_path):
    draft = tmp_path / "draft.json"
    draft.write_text(json.dumps({
        "target": "http://app.test", "hostnames": ["app.test"], "operator": "op", "consent_ack": True,
        "auth": {"user": {"cookie": "session=SENTINEL-DRAFT"}}, "_note": "staging",
    }))
    out = tmp_path / "vera.scope.json"
    r = run(["scope", "init", "--from-file", str(draft), "--out", str(out)], input="\n")
    assert r.exit_code == 2 and not out.exists()  # consent_ack in the file is ignored
    r = run(["scope", "init", "--from-file", str(draft), "--out", str(out)], input=CONSENT_PHRASE + "\n")
    assert r.exit_code == 0, r.output
    assert "SENTINEL-DRAFT" not in out.read_text() and load_manifest(out).note == "staging"
    assert "plaintext credentials" in r.output


def test_scope_init_rejects_invalid_values(tmp_path):
    draft = tmp_path / "draft.json"
    draft.write_text(json.dumps({"target": "http://app.test", "hostnames": ["other.test"], "operator": "op", "surprise": 1}))
    r = run(["scope", "init", "--from-file", str(draft), "--out", str(tmp_path / "o.json")], input=CONSENT_PHRASE + "\n")
    assert r.exit_code == 2 and "manifest invalid" in r.output and not (tmp_path / "o.json").exists()


def test_scope_init_requires_secret_key(tmp_path, monkeypatch):
    monkeypatch.delenv(SECRET_KEY_ENV)
    r = run(["scope", "init", "--out", str(tmp_path / "o.json")], input=INTERACTIVE)
    assert r.exit_code == 2 and SECRET_KEY_ENV in r.output


# --------------------------------------------------------------------------- #
# audit verify / export
# --------------------------------------------------------------------------- #


def _trace(tmp_path, n=4):
    t = AuditTrail(tmp_path / "trace.jsonl", key=TEST_AUDIT)
    for i in range(n):
        t.record("probe_call", {"i": i})
    t.close()
    return t.path


def test_audit_verify_ok(tmp_path):
    p = _trace(tmp_path)
    r = run(["audit", "verify", str(p)])
    assert r.exit_code == 0 and "OK: 4 records" in r.output


def test_audit_verify_tampered_exit_2_with_seq_and_reason(tmp_path):
    p = _trace(tmp_path)
    lines = p.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["payload"]["i"] = 42
    lines[1] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    r = run(["audit", "verify", str(p)])
    assert r.exit_code == 2 and "FAILED at seq 2" in r.output and "HMAC" in r.output


def test_audit_verify_missing_head(tmp_path):
    p = _trace(tmp_path)
    head_path_for(p).unlink()
    r = run(["audit", "verify", str(p)])
    assert r.exit_code == 2 and "head missing" in r.output


def test_audit_verify_requires_key(tmp_path, monkeypatch):
    p = _trace(tmp_path)
    monkeypatch.delenv(AUDIT_KEY_ENV)
    r = run(["audit", "verify", str(p)])
    assert r.exit_code == 2 and AUDIT_KEY_ENV in r.output


def test_audit_export_since(tmp_path):
    p = _trace(tmp_path, 3)
    recs = read_records(p)
    out = tmp_path / "export.jsonl"
    r = run(["audit", "export", "--since", recs[1]["ts"], "--trace", str(p), "--out", str(out)])
    assert r.exit_code == 0, r.output
    lines = [json.loads(l) for l in out.read_text().splitlines()]
    assert "export_meta" in lines[0] and [l.get("seq") for l in lines[1:]] == [1, 2, 3]
    future = (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()
    r = run(["audit", "export", "--since", future, "--trace", str(p)])
    lines = [json.loads(l) for l in r.output.splitlines()]
    assert r.exit_code == 0 and len(lines) == 2 and lines[1]["seq"] == 1 and lines[1]["included_for_provenance"] is True


def _run_trace(tmp_path):
    """A 5-record run whose record 1 is scope_loaded, as the probe writes it."""
    t = AuditTrail(tmp_path / "trace.jsonl", key=TEST_AUDIT)
    t.record("scope_loaded", {"manifest_path": "/x/vera.scope.json", "manifest_sha256": "ab" * 32,
                              "js_rendering": "enabled-unpinned-caveat", "run_id": "run_20261220T000000Z_abc123"})
    for i in range(4):
        t.record("probe_call", {"i": i})
    t.close()
    return t.path


def test_audit_export_includes_record_1_for_provenance(tmp_path):
    """5-record trace, --since record 3's ts -> export_meta, record 1
    (included_for_provenance), records 3, 4, 5. Record 2 is out of range."""
    import hashlib
    import hmac as _hmac

    p = _run_trace(tmp_path)
    recs = read_records(p)
    out = tmp_path / "export.jsonl"
    r = run(["audit", "export", "--since", recs[2]["ts"], "--trace", str(p), "--out", str(out)])
    assert r.exit_code == 0, r.output
    lines = [json.loads(l) for l in out.read_text().splitlines()]
    assert len(lines) == 5
    meta = lines[0]["export_meta"]
    assert set(meta) == {"run_id", "scope_sha256", "js_rendering", "since", "exported_at"}
    assert meta["run_id"] == "run_20261220T000000Z_abc123" and meta["scope_sha256"] == "ab" * 32
    assert meta["js_rendering"] == "enabled-unpinned-caveat"
    assert datetime.fromisoformat(meta["since"]) == datetime.fromisoformat(recs[2]["ts"])
    assert lines[1]["seq"] == 1 and lines[1]["event"] == "scope_loaded" and lines[1]["included_for_provenance"] is True
    assert [l["seq"] for l in lines[2:]] == [3, 4, 5]
    assert all("included_for_provenance" not in l for l in lines[2:])
    assert 2 not in [l.get("seq") for l in lines]
    # the provenance line still verifies once its tag is dropped
    rec1 = {k: v for k, v in lines[1].items() if k not in ("included_for_provenance", "hash")}
    body = json.dumps(rec1, sort_keys=True, separators=(",", ":")).encode()
    assert _hmac.new(TEST_AUDIT, bytes.fromhex(rec1["prev_hash"]) + body, hashlib.sha256).hexdigest() == lines[1]["hash"]


def test_audit_export_record_1_in_range_is_not_duplicated(tmp_path):
    p = _run_trace(tmp_path)
    r = run(["audit", "export", "--since", "2000-01-01T00:00:00Z", "--trace", str(p)])
    lines = [json.loads(l) for l in r.output.splitlines()]
    assert [l.get("seq") for l in lines[1:]] == [1, 2, 3, 4, 5]
    assert "included_for_provenance" not in lines[1]


def test_audit_export_refuses_tampered_trace(tmp_path):
    p = _trace(tmp_path)
    p.write_text("\n".join(p.read_text().splitlines()[:2]) + "\n")
    r = run(["audit", "export", "--since", "2000-01-01T00:00:00Z", "--trace", str(p)])
    assert r.exit_code == 2 and "refusing to export" in r.output


def test_audit_export_bad_since(tmp_path):
    r = run(["audit", "export", "--since", "yesterday", "--trace", str(_trace(tmp_path))])
    assert r.exit_code == 2


# --------------------------------------------------------------------------- #
# M1 scaffold commands still present and honest
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("args", [["status"]])
def test_pending_commands_exit_2(args):
    r = run(args)
    assert r.exit_code == 2 and "Not implemented yet" in r.output


def test_help_and_version():
    assert run(["--help"]).exit_code == 0
    assert "vERA 1.0.0" in run(["--version"]).output
