"""vERA — secret and PII redaction.

    redact(text, context)      -> str
    redact_obj(obj, context)   -> same shape, redacted (dict/list/str/scalars)

context ∈ {"audit", "evidence", "error", "tool"}

Rules
  * Header denylist (case-insensitive): Authorization, Cookie, Set-Cookie,
    X-Api-Key, X-Auth-Token, Proxy-Authorization, X-CSRF-Token. Names are kept,
    values become "<redacted>" — in "Name: value" lines, in JSON/dict keys,
    and in k=v pairs.
  * Query-param denylist and body-field denylist (JSON + form): values
    become "<redacted>".
  * Bearer/Basic tokens and JWTs anywhere in free text.
  * Known secrets: every credential value decrypted in this process is
    registered (register_secret) and scrubbed wherever it appears — e.g. a
    page that echoes your session token back.
  * PII (email, phone) only in "audit" and "evidence" contexts. Patterns are
    deliberately loose; over-redaction is an accepted cost.
  * D4: the `confirming_observation` key is never rewritten. Tools redact any
    raw target text *before* writing it into that field.

Guarantees
  * FAIL CLOSED: if redacting a value raises, the value is dropped (dict key
    removed / string replaced by "<dropped>"); the caller never sees it. The
    drop is reported to on_drop hooks (the audit trail) without the value.
  * IDEMPOTENT: redact(redact(x, c), c) == redact(x, c).
"""

from __future__ import annotations

import json
import re
import threading
from typing import Any, Callable, Literal

from vera.contracts import REDACTED

Context = Literal["audit", "evidence", "error", "tool"]
CONTEXTS = ("audit", "evidence", "error", "tool")
DROPPED = "<dropped>"
PII_CONTEXTS = frozenset({"audit", "evidence"})
NEVER_REWRITE_KEYS = frozenset({"confirming_observation"})

HEADER_DENYLIST = frozenset(
    {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token", "proxy-authorization", "x-csrf-token"}
)
QUERY_DENYLIST = frozenset(
    {"token", "key", "secret", "password", "pwd", "auth", "session", "sid", "jwt", "access_token", "refresh_token", "api_key", "apikey"}
)
BODY_DENYLIST = frozenset({"password", "passwd", "secret", "token", "otp", "pin", "cvv"})
KEY_DENYLIST = HEADER_DENYLIST | QUERY_DENYLIST | BODY_DENYLIST

_hdr_alt = "|".join(re.escape(h) for h in sorted(HEADER_DENYLIST, key=len, reverse=True))
_kv_alt = "|".join(re.escape(k) for k in sorted(QUERY_DENYLIST | BODY_DENYLIST | HEADER_DENYLIST, key=len, reverse=True))

# "Authorization: Bearer x" lines (and inline "Cookie: a=b; c=d" up to end of line)
_HEADER_LINE = re.compile(rf"(?im)(^|[\r\n]|\b)((?:{_hdr_alt})\s*:\s*)([^\r\n]+)")
# JSON "key": value  (string, number, bool, null)
_JSON_FIELD = re.compile(rf'(?i)("(?:{_kv_alt})"\s*:\s*)("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false|null)')
# python-repr style 'key': 'value'
_PY_FIELD = re.compile(rf"(?i)('(?:{_kv_alt})'\s*:\s*)('(?:[^'\\]|\\.)*'|-?\d+(?:\.\d+)?)")
# k=v in query strings, form bodies and cookie strings
_KV = re.compile(rf"(?i)((?:^|[?&;,\s\"'])(?:{_kv_alt})=)([^&;#\s\"',]*)")
_BEARER = re.compile(r"(?i)\b(bearer|basic|token)\s+(?!<redacted>)[A-Za-z0-9\-._~+/]{6,}=*")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")
_EMAIL = re.compile(r"(?i)[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+")
# No "." in the separator set: dotted IPv4 addresses must survive in the audit trail.
_PHONE = re.compile(r"(?<![\w<.])\+?\d(?:[\s()\-]*\d){8,14}(?![\w>.])")

_secrets_lock = threading.Lock()
_known_secrets: set[str] = set()
_drop_hooks: list[Callable[[str, str], None]] = []
_in_hook = threading.local()


def register_secret(value: str | None) -> None:
    """Scrub this exact value everywhere from now on (min length 4)."""
    if value and len(value) >= 4:
        with _secrets_lock:
            _known_secrets.add(value)
            # cookie strings: also each individual cookie value
            for part in re.split(r";\s*", value):
                if "=" in part:
                    v = part.split("=", 1)[1]
                    if len(v) >= 4:
                        _known_secrets.add(v)


def clear_secrets() -> None:  # tests
    with _secrets_lock:
        _known_secrets.clear()


def add_drop_hook(fn: Callable[[str, str], None]) -> None:
    _drop_hooks.append(fn)


def remove_drop_hook(fn: Callable[[str, str], None]) -> None:
    if fn in _drop_hooks:
        _drop_hooks.remove(fn)


def _report_drop(context: str, field: str) -> None:
    if getattr(_in_hook, "active", False):
        return
    _in_hook.active = True
    try:
        for fn in list(_drop_hooks):
            try:
                fn(context, field)
            except Exception:
                pass
    finally:
        _in_hook.active = False


# --------------------------------------------------------------------------- #
# Core text redaction
# --------------------------------------------------------------------------- #


def _redact_text(text: str, context: str) -> str:
    if context not in CONTEXTS:
        raise ValueError(f"unknown redaction context {context!r}")
    with _secrets_lock:
        secrets = sorted(_known_secrets, key=len, reverse=True)
    for s in secrets:
        if s in text:
            text = text.replace(s, REDACTED)
    text = _HEADER_LINE.sub(lambda m: m.group(1) + m.group(2) + REDACTED, text)
    text = _JSON_FIELD.sub(lambda m: m.group(1) + f'"{REDACTED}"', text)
    text = _PY_FIELD.sub(lambda m: m.group(1) + f"'{REDACTED}'", text)
    text = _KV.sub(lambda m: m.group(1) + REDACTED, text)
    text = _JWT.sub(REDACTED, text)
    text = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    if context in PII_CONTEXTS:
        text = _EMAIL.sub("<redacted-email>", text)
        text = _PHONE.sub("<redacted-phone>", text)
    return text


def redact(text: str, context: Context) -> str:
    """Redact a string. Fail-closed: on any internal error returns "<dropped>"."""
    if not isinstance(text, str):
        text = str(text)
    try:
        return _redact_text(text, context)
    except Exception:
        _report_drop(context, "<text>")
        return DROPPED


def redact_obj(obj: Any, context: Context) -> Any:
    """Recursively redact a JSON-like structure. Keys on the denylist have their
    value replaced wholesale; `confirming_observation` is left untouched (D4).
    A value whose redaction raises is dropped (fail closed)."""
    try:
        return _redact_obj(obj, context)
    except Exception:
        _report_drop(context, "<root>")
        return DROPPED


def _redact_obj(obj: Any, context: Context, *, _key: str | None = None) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            try:
                if ks.lower() in KEY_DENYLIST and v is not None and not isinstance(v, (dict, list)):
                    out[ks] = REDACTED
                elif ks.lower() in HEADER_DENYLIST and isinstance(v, (dict, list)):
                    out[ks] = REDACTED
                elif ks in NEVER_REWRITE_KEYS:
                    out[ks] = v
                else:
                    out[ks] = _redact_obj(v, context, _key=ks)
            except Exception:
                _report_drop(context, ks)
        return out
    if isinstance(obj, (list, tuple)):
        res = []
        for item in obj:
            try:
                res.append(_redact_obj(item, context, _key=_key))
            except Exception:
                _report_drop(context, f"{_key}[]")
        return res
    if isinstance(obj, str):
        r = _redact_text(obj, context)  # may raise -> caller drops the field
        return r
    return obj


def redact_json_text(text: str, context: Context) -> str:
    """Redact a JSON document given as text, preserving JSON validity when it
    parses (used for error payloads)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return redact(text, context)
    return json.dumps(redact_obj(data, context))
