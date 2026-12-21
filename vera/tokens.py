"""Per-agent bearer tokens for the probe server (M3).

A token is 32 random bytes, base64url-encoded, shown to the operator exactly
once by `vera token issue`. Only its SHA-256 is stored, in ~/.vera/tokens.json
(mode 0600):

    {"version": 1, "tokens": [{"token_id", "role", "token_sha256",
                               "created_at", "expires_at", "revoked_at"}]}

The probe server maps token -> role -> allowed tools. The audit trail records
the token_id, never the token. Nothing in this module returns or logs a raw
token except `issue()`, whose caller prints it once.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

TOKENS_FILE_ENV = "VERA_TOKENS_FILE"
DEFAULT_TOKENS_PATH = Path("~/.vera/tokens.json")
TOKEN_BYTES = 32
DEV_BYPASS_TOKEN_ID = "dev-bypass"
_TTL = re.compile(r"^(\d+)([smhd])$")
_TOKEN_SHAPE = re.compile(r"^[A-Za-z0-9_-]{43}$")  # 32 bytes, base64url, no padding


class TokenError(Exception):
    pass


def default_tokens_path() -> Path:
    return Path(os.environ.get(TOKENS_FILE_ENV) or DEFAULT_TOKENS_PATH).expanduser()


def token_roles() -> dict[str, frozenset[str]]:
    """Roles that have a probe endpoint (and so can hold a token)."""
    from probe.tools import ROLE_PERMISSIONS

    return {a: t for a, t in ROLE_PERMISSIONS.items() if t}


OPERATOR_ROLE = "operator"  # M6: the API server's operator token (never valid on a probe endpoint)


def issuable_roles() -> set[str]:
    """Every role `vera token issue` accepts: agent roles + the operator."""
    return set(token_roles()) | {OPERATOR_ROLE}


def parse_ttl(text: str) -> timedelta:
    m = _TTL.match(text.strip().lower())
    if not m or int(m.group(1)) <= 0:
        raise TokenError(f"bad --ttl {text!r}: use a positive number with s, m, h or d (e.g. 24h)")
    n, unit = int(m.group(1)), m.group(2)
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]: n})


def _sha(token: str) -> str:
    return hashlib.sha256(token.encode("ascii", "replace")).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


@dataclass
class TokenRecord:
    token_id: str
    role: str
    token_sha256: str
    created_at: str
    expires_at: Optional[str] = None
    revoked_at: Optional[str] = None

    def status(self, now: datetime | None = None) -> str:
        if self.revoked_at:
            return "revoked"
        if self.expires_at and datetime.fromisoformat(self.expires_at) <= (now or _now()):
            return "expired"
        return "active"


@dataclass(frozen=True)
class AuthDecision:
    ok: bool
    token_id: Optional[str]
    reason: str  # "ok" | missing | malformed | unknown_token | revoked | expired | wrong_role


class TokenStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path).expanduser() if path else default_tokens_path()
        self._records: list[TokenRecord] = []
        self._stamp: tuple[int, int] | None = None
        self.reload(force=True)

    # ------------------------------------------------------------------ #

    def reload(self, force: bool = False) -> None:
        """Re-read the file if it changed (so `vera token revoke` takes effect
        on the next request without restarting the probe)."""
        try:
            st = self.path.stat()
        except FileNotFoundError:
            self._records, self._stamp = [], None
            return
        stamp = (st.st_mtime_ns, st.st_size)
        if not force and stamp == self._stamp:
            return
        try:
            data = json.loads(self.path.read_text())
            recs = [TokenRecord(**r) for r in data.get("tokens", [])]
        except (ValueError, TypeError) as e:
            raise TokenError(f"{self.path} is not a valid vERA tokens file ({type(e).__name__})") from None
        self._records, self._stamp = recs, stamp

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = self.path.with_name(self.path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"version": 1, "tokens": [asdict(r) for r in self._records]}, f, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)
        self.reload(force=True)

    # ------------------------------------------------------------------ #

    def records(self) -> list[TokenRecord]:
        self.reload()
        return list(self._records)

    def active(self) -> list[TokenRecord]:
        now = _now()
        return [r for r in self.records() if r.status(now) == "active"]

    def issue(self, role: str, ttl: timedelta | None = None) -> tuple[str, TokenRecord]:
        roles = issuable_roles()
        if role not in roles:
            raise TokenError(f"unknown or tool-less role {role!r}; roles that can hold a token: {', '.join(sorted(roles))}")
        self.reload()
        token = base64.urlsafe_b64encode(secrets.token_bytes(TOKEN_BYTES)).rstrip(b"=").decode()
        now = _now()
        ids = {r.token_id for r in self._records}
        tid = f"tok_{secrets.token_hex(4)}"
        while tid in ids:
            tid = f"tok_{secrets.token_hex(4)}"
        rec = TokenRecord(token_id=tid, role=role, token_sha256=_sha(token), created_at=_iso(now),
                          expires_at=_iso(now + ttl) if ttl else None)
        self._records.append(rec)
        self._save()
        return token, rec

    def revoke(self, token_id: str) -> TokenRecord:
        self.reload()
        for r in self._records:
            if r.token_id == token_id:
                if not r.revoked_at:
                    r.revoked_at = _iso(_now())
                    self._save()
                return r
        raise TokenError(f"no token with id {token_id!r}")

    def check(self, token: str | None, role: str) -> AuthDecision:
        """Constant-time lookup by hash. Never echoes the token."""
        if not token:
            return AuthDecision(False, None, "missing")
        if not _TOKEN_SHAPE.match(token):
            return AuthDecision(False, None, "malformed")
        self.reload()
        digest = _sha(token)
        match: TokenRecord | None = None
        for r in self._records:  # no early exit: same work whether or not it matches
            if hmac.compare_digest(r.token_sha256, digest):
                match = r
        if match is None:
            return AuthDecision(False, None, "unknown_token")
        status = match.status()
        if status != "active":
            return AuthDecision(False, match.token_id, status)
        if match.role != role:
            return AuthDecision(False, match.token_id, "wrong_role")
        return AuthDecision(True, match.token_id, "ok")


def env_var_for(role: str) -> str:
    """vera_h_injection -> VERA_TOKEN_H_INJECTION (the config.toml token_env)."""
    return "VERA_TOKEN_" + role.removeprefix("vera_").upper()


class MemoryTokenStore(TokenStore):
    """Run-scoped tokens that exist only in this process (M4 pipeline).

    `vera assess` starts its own probe for one run; it issues one token per
    agent endpoint here, hands them to the agents in memory and drops them
    when the run ends. Nothing (not even the hashes) is written to disk."""

    def __init__(self) -> None:
        self.path = Path("<memory>")
        self._records = []
        self._stamp = None

    def reload(self, force: bool = False) -> None:  # nothing on disk
        return

    def _save(self) -> None:
        return
