"""vERA — key material (D2).

Two independent 32-byte keys, base64 in the environment:
  VERA_SECRET_KEY  encrypts scope.auth (AES-256-GCM)
  VERA_AUDIT_KEY   authenticates the audit chain (HMAC-SHA256)

Keys are never stored in the manifest, audit log or report. `vera keygen`
writes them to ~/.vera/keys.json (0600) and prints export lines.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
from pathlib import Path

SECRET_KEY_ENV = "VERA_SECRET_KEY"
AUDIT_KEY_ENV = "VERA_AUDIT_KEY"
KEY_BYTES = 32
DEFAULT_KEYS_PATH = Path("~/.vera/keys.json")


class MissingKey(RuntimeError):
    def __init__(self, name: str, why: str = "is not set") -> None:
        super().__init__(f"{name} {why}; run `vera keygen` and export the printed lines")
        self.name = name


def decode_key(name: str, value: str) -> bytes:
    try:
        raw = base64.b64decode(value.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise MissingKey(name, "is not valid base64") from None
    if len(raw) != KEY_BYTES:
        raise MissingKey(name, f"must decode to {KEY_BYTES} bytes (got {len(raw)})")
    return raw


def load_key(name: str) -> bytes:
    value = os.environ.get(name)
    if not value:
        raise MissingKey(name)
    return decode_key(name, value)


def require_keys() -> tuple[bytes, bytes]:
    return load_key(SECRET_KEY_ENV), load_key(AUDIT_KEY_ENV)


def key_id(key: bytes) -> str:
    """D7: first 8 hex of SHA-256 over the raw (decoded) key bytes."""
    return hashlib.sha256(key).hexdigest()[:8]


def new_key_b64() -> str:
    return base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode()


def write_keys_file(path: Path, secret_b64: str, audit_b64: str, *, force: bool) -> None:
    path = path.expanduser()
    if path.exists() and not force:
        raise FileExistsError(str(path))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({SECRET_KEY_ENV: secret_b64, AUDIT_KEY_ENV: audit_b64}, fh, indent=2)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
