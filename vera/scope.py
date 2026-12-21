"""vERA — scope manifest: load, validate, consent gate, sha256, auth crypto.

Only `scope.auth` is encrypted (D6), with AES-256-GCM under VERA_SECRET_KEY.
The ciphertext carries key_id = first 8 hex of SHA-256(key) (D7) and the
key_id is bound as associated data, so a manifest written under one key
fails with a clear "key_id mismatch" message under another.

decrypt_auth() is meant to be called only inside the probe process, per
request; its plaintext is never written, logged or returned by a tool.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from vera import redact as R
from vera.contracts import JS_RENDERING_AVAILABLE, AuthCredential, EncryptedAuth, ScopeManifest
from vera.keys import key_id

AAD_PREFIX = b"vera-scope-auth-v1|"


class ScopeError(Exception):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"[{code}] {reason}")
        self.code = code
        self.reason = reason

    def to_dict(self) -> dict[str, str]:
        return {"error": type(self).__name__, "code": self.code, "reason": self.reason}


class ConsentRequired(ScopeError):
    def __init__(self) -> None:
        super().__init__("consent_required", "consent_ack is false: the operator has not confirmed authorisation to test this target")


class KeyMismatch(ScopeError):
    def __init__(self, written: str, current: str) -> None:
        super().__init__("key_id_mismatch", f"key_id mismatch: manifest written with {written}, current key is {current}")


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #


def manifest_sha256(path: str | Path) -> str:
    """SHA-256 over the file bytes exactly as written."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def parse_manifest(raw: Any) -> ScopeManifest:
    try:
        return ScopeManifest.model_validate(raw)
    except ValidationError as e:
        msgs = []
        for x in e.errors():
            loc = ".".join(map(str, x["loc"]))
            msg = "unknown field (only '_note' is allowed as an extra key)" if x["type"] == "extra_forbidden" else x["msg"]
            msgs.append(f"{loc}: {msg}")
        raise ScopeError("invalid_manifest", "; ".join(msgs)) from None


def load_manifest(path: str | Path) -> ScopeManifest:
    """Validate schema only. Does not enforce consent (see require_consent)."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ScopeError("not_found", f"scope manifest {p} does not exist") from None
    except json.JSONDecodeError as e:
        raise ScopeError("invalid_json", f"scope manifest is not valid JSON ({e.msg})") from None
    if isinstance(raw, dict) and isinstance(raw.get("auth"), dict) and "ciphertext" not in raw["auth"]:
        raise ScopeError("plaintext_auth", "scope.auth must be encrypted on disk; create the manifest with `vera scope init`")
    return parse_manifest(raw)


def require_consent(m: ScopeManifest) -> ScopeManifest:
    if not m.consent_ack:
        raise ConsentRequired()
    return m


def require_available_rendering(m: ScopeManifest) -> ScopeManifest:
    if m.js_rendering not in JS_RENDERING_AVAILABLE:
        raise ScopeError(
            "js_rendering_reserved",
            f"js_rendering={m.js_rendering!r} is reserved for M3; use 'disabled' or 'enabled-unpinned-caveat'",
        )
    return m


def load_scope(path: str | Path) -> ScopeManifest:
    """Schema + consent + rendering mode. Raises before any network call."""
    return require_available_rendering(require_consent(load_manifest(path)))


# --------------------------------------------------------------------------- #
# Auth crypto
# --------------------------------------------------------------------------- #


def _plain_auth(roles: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for role, cred in roles.items():
        if not isinstance(cred, dict):
            raise ScopeError("invalid_auth", f"auth role {role!r} must be an object")
        AuthCredential.model_validate(cred)  # shape check
        c: dict[str, Any] = {}
        if cred.get("cookie"):
            c["cookie"] = str(cred["cookie"])
        if cred.get("header"):
            c["header"] = {str(k): str(v) for k, v in dict(cred["header"]).items()}
        out[str(role)] = c
    return out


def encrypt_auth(roles: dict[str, dict[str, Any]], key: bytes) -> EncryptedAuth:
    kid = key_id(key)
    nonce = secrets.token_bytes(12)
    plaintext = json.dumps(_plain_auth(roles), sort_keys=True, separators=(",", ":")).encode()
    ct = AESGCM(key).encrypt(nonce, plaintext, AAD_PREFIX + kid.encode())
    return EncryptedAuth(key_id=kid, nonce=base64.b64encode(nonce).decode(), ciphertext=base64.b64encode(ct).decode())


def decrypt_auth(enc: EncryptedAuth, key: bytes) -> dict[str, AuthCredential]:
    current = key_id(key)
    if enc.key_id != current:
        raise KeyMismatch(enc.key_id, current)
    try:
        pt = AESGCM(key).decrypt(base64.b64decode(enc.nonce), base64.b64decode(enc.ciphertext), AAD_PREFIX + enc.key_id.encode())
    except (InvalidTag, ValueError):
        raise ScopeError("auth_decrypt_failed", "scope.auth could not be decrypted (ciphertext altered or corrupted)") from None
    data = json.loads(pt)
    roles = {r: AuthCredential.model_validate(c) for r, c in data.items()}
    # From here on, any echo of these values anywhere is scrubbed.
    for c in roles.values():
        if c.cookie is not None:
            R.register_secret(c.cookie.get_secret_value())
        for v in (c.header or {}).values():
            R.register_secret(v.get_secret_value())
    return roles


# --------------------------------------------------------------------------- #
# Writing (vera scope init)
# --------------------------------------------------------------------------- #


def write_manifest(m: ScopeManifest, path: str | Path, *, force: bool = False) -> str:
    """Round-trip validate, refuse to overwrite unless force (D5), write
    atomically, return the SHA-256 of the written bytes."""
    p = Path(path)
    if p.exists() and not force:
        raise FileExistsError(str(p))
    text = m.to_json() + "\n"
    again = parse_manifest(json.loads(text))  # round-trip
    if again.model_dump() != m.model_dump():
        raise ScopeError("roundtrip_failed", "manifest did not survive a JSON round-trip")
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, p)
    return manifest_sha256(p)
