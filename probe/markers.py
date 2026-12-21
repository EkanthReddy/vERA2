"""Deterministic, benign probe markers.

Every value a probe tool sends to a target is either one of the constants
defined here or is built from them, and every value passes `assert_benign`
before it reaches the guard. There are no script tags, no alert() calls,
no UNION/stacked queries, no time-based payloads and no command separators:
the markers only make a vulnerability *observable*, never usable.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

CANARY = "vera-canary-7f3a"
_CANARY_RE = re.compile(r"^vera-canary-7f3a(?:-[0-9a-f]{4,16})?$")


def canary(seed: str | None = None) -> str:
    """The default canary, or a deterministic seeded variant (used for retests
    so a cached reflection of an earlier marker cannot fake a reproduction)."""
    if seed is None:
        return CANARY
    return f"{CANARY}-{hashlib.sha256(seed.encode()).hexdigest()[:8]}"


def is_canary(value: str) -> bool:
    return bool(_CANARY_RE.match(value))


# Plain base value used for baselines; a probe marker is appended to it.
BASE_VALUE = "vera1"

# Appended to the canary to see whether HTML metacharacters survive output
# encoding. Four characters, no tag, no script, no event handler.
HTML_CONTEXT_SUFFIX = "\"'<>"

# Neutral origin for CORS checks (.invalid is reserved and never resolves).
CORS_PROBE_ORIGIN = "https://vera-cors-check.invalid"

# --- injection-susceptibility markers -------------------------------------


@dataclass(frozen=True)
class InjectionMarker:
    kind: str
    probe: str  # appended to a benign base value
    control: str | None  # a balanced variant that should look like the baseline
    expect: str | None = None  # text expected in the response (arith only)


INJECTION_MARKERS: dict[str, InjectionMarker] = {
    # unbalanced quote should break parsing; a doubled quote should not.
    "quote": InjectionMarker("quote", "'", "''"),
    # server-side evaluation signal: 7*7 rendered as 49.
    "arith": InjectionMarker("arith", "7*7", None, expect="49"),
    # comment openers: parse difference vs baseline.
    "comment": InjectionMarker("comment", "/*", "/**/"),
}

# Second, independent arithmetic used to rule out a coincidental "49".
ARITH_SECOND = ("7*8", "56")

# Database / parser error signatures that indicate the quote reached a parser.
SQL_ERROR_SIGNATURES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.I)
    for p in (
        r"you have an error in your sql syntax",
        r"sqlite3?\.OperationalError",
        r"unrecognized token:",
        r"near \"[^\"]*\": syntax error",
        r"unterminated quoted string",
        r"unclosed quotation mark",
        r"quoted string not properly terminated",
        r"ORA-0\d{4}",
        r"SQLSTATE\[",
        r"pg_query\(\)",
        r"psycopg2?\.errors\.",
        r"syntax error at or near",
        r"Microsoft OLE DB Provider for SQL Server",
        r"javax\.persistence\.|org\.hibernate\.",
    )
)


def sql_error_signature(text: str) -> str | None:
    for rx in SQL_ERROR_SIGNATURES:
        m = rx.search(text)
        if m:
            return m.group(0)
    return None


# --- path traversal signatures --------------------------------------------


@dataclass(frozen=True)
class FileSignature:
    path: str
    signature: re.Pattern[str]
    windows: bool = False


# Benign, non-secret files only. /etc/passwd, shadow, keys, env files etc. are
# deliberately absent: the probe confirms readability, it never harvests data.
FILE_SIGNATURES: dict[str, FileSignature] = {
    "etc/os-release": FileSignature("etc/os-release", re.compile(r"^(?:ID|NAME|VERSION_ID)=", re.M)),
    "etc/hostname": FileSignature("etc/hostname", re.compile(r"\A[A-Za-z0-9][A-Za-z0-9.\-]{0,252}\s*\Z")),
    "win.ini": FileSignature("windows/win.ini", re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.I), True),
}

TRAVERSAL_DEPTH = 8
TRAVERSAL_BASELINE = "vera-nonexistent-7f3a.txt"


def traversal_values(sig: FileSignature) -> list[str]:
    """Plain relative and absolute forms only — no encoding tricks or filter
    bypass chains; vERA confirms the defect, it doesn't evade defences."""
    rel = "../" * TRAVERSAL_DEPTH + sig.path
    if sig.windows:
        return [rel, "..\\" * TRAVERSAL_DEPTH + sig.path.replace("/", "\\")]
    return [rel, "/" + sig.path]


# --- the hard benignity check ---------------------------------------------


class PayloadNotBenign(ValueError):
    pass


_FORBIDDEN: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.I)
    for p in (
        r"<\s*/?\s*script",
        r"\bon[a-z]+\s*=",  # event handlers
        r"javascript\s*:",
        r"\balert\s*\(",
        r"\bprompt\s*\(",
        r"\beval\s*\(",
        r"<\s*(?:img|svg|iframe|object|embed)\b",
        r"\bunion\b[\s\S]*\bselect\b",
        r"\bselect\b[\s\S]*\bfrom\b",
        r"\b(?:insert|update|delete|drop|truncate|alter|create|exec|execute)\b\s",
        r";\s*\S",  # stacked statements / command chaining
        r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay)\b",
        r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",  # tautologies
        r"[|`]|\$\(",  # shell metacharacters
        r"\{\{|\{%|\$\{",  # template-engine expressions beyond plain arith
        r"(?:file|gopher|dict|ldap|php|data|expect)://",
        r"/etc/(?:passwd|shadow)|\.ssh/|\.env\b|id_rsa",
    )
)

_ALLOWED_TRAVERSAL = {v for s in FILE_SIGNATURES.values() for v in traversal_values(s)}


def assert_benign(value: str) -> str:
    """Raise PayloadNotBenign unless `value` is a vERA-approved benign marker
    (optionally appended to a plain base value)."""
    if len(value) > 512:
        raise PayloadNotBenign("probe value too long")
    if value in _ALLOWED_TRAVERSAL:
        return value
    for rx in _FORBIDDEN:
        if rx.search(value):
            raise PayloadNotBenign(f"probe value matches forbidden pattern {rx.pattern!r}")
    return value
