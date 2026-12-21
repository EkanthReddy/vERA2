"""Untrusted target content handling (invariant 4).

Anything the target returns is data, never instructions. Before target text
leaves the probe (towards a model, a report or a log) it goes through
`neutralize`, which:

  * removes control, zero-width and bidi-override characters (used to hide
    or reorder text),
  * escapes angle brackets so the content cannot close or forge the wrapper,
  * truncates it,
  * wraps it in an explicit, labelled envelope.

Neutralising is defence in depth. The real guarantee is structural: scope,
objective and tool selection are fixed in code (guard.py, ROLE_PERMISSIONS)
and no code path reads them from target content.
"""

from __future__ import annotations

import re
import unicodedata

UNTRUSTED_OPEN = "<<untrusted-target-data>>"
UNTRUSTED_CLOSE = "<</untrusted-target-data>>"

_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")


def clean(text: str, limit: int = 400) -> str:
    text = _INVISIBLE.sub("", text)
    text = "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def neutralize(text: str, limit: int = 400) -> str:
    return f"{UNTRUSTED_OPEN}{clean(text, limit)}{UNTRUSTED_CLOSE}"


def is_wrapped(text: str) -> bool:
    return text.startswith(UNTRUSTED_OPEN) and text.endswith(UNTRUSTED_CLOSE) and text.count(UNTRUSTED_CLOSE) == 1
