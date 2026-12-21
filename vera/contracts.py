"""vERA data contracts (Pydantic v2).

Every structure that crosses a boundary — scope manifest, probe tool results,
findings, audit records, reports — is defined here. Models are strict
(`extra="forbid"`) so unexpected keys, including anything smuggled in from
target-controlled content, are rejected rather than silently carried.
"""

from __future__ import annotations

import base64
import binascii
import re
from datetime import datetime, timezone
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

Severity = Literal["Critical", "High", "Medium", "Low", "Hardening"]
Confidence = Literal["confirmed", "probable", "unverified"]
HttpMethod = Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]
JsRendering = Literal["disabled", "enabled-pinned", "enabled-proxy-pinned", "enabled-unpinned-caveat"]

# D1: the only JS rendering modes implemented before M3.
JS_RENDERING_AVAILABLE: frozenset[str] = frozenset({"disabled", "enabled-unpinned-caveat"})
JS_UNPINNED_CAVEAT = "JS rendering used; browser DNS pinning not enforced."

REDACTED = "<redacted>"

SEVERITY_ORDER: dict[str, int] = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Hardening": 4}

EXCERPT_MAX = 500
FINDING_ID_RE = re.compile(r"^VERA-[A-Z0-9]+(?:-[A-Z0-9]+)*-\d{3,}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def js_caveat(mode: str) -> str | None:
    return JS_UNPINNED_CAVEAT if mode == "enabled-unpinned-caveat" else None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #


class AuthCredential(_Strict):
    """Plaintext credentials for one role. Exists ONLY in probe-process memory,
    briefly, after decrypt_auth(); never written, logged or returned."""

    cookie: SecretStr | None = None
    header: dict[str, SecretStr] | None = None

    @model_validator(mode="after")
    def _one_of(self) -> "AuthCredential":
        if self.cookie is None and not self.header:
            raise ValueError("auth role needs at least a cookie or a header")
        return self


class EncryptedAuth(_Strict):
    """On-disk form of scope.auth (D6/D7): AES-256-GCM over the JSON of
    {role: {cookie, header}}."""

    key_id: str
    nonce: str
    ciphertext: str

    @field_validator("key_id")
    @classmethod
    def _kid(cls, v: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{8}", v):
            raise ValueError("key_id must be 8 lowercase hex characters")
        return v

    @field_validator("nonce", "ciphertext")
    @classmethod
    def _b64(cls, v: str) -> str:
        try:
            base64.b64decode(v, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("must be base64") from None
        return v


class ScopeManifest(_Strict):
    # "_note" is the only tolerated extra top-level key. populate_by_name is off
    # so that a bare "note" key is rejected as unknown.
    model_config = ConfigDict(extra="forbid", populate_by_name=False)

    target: str
    hostnames: list[str]
    allowed_paths: list[str] = Field(default_factory=lambda: ["/**"])
    excluded_paths: list[str] = Field(default_factory=list)
    allowed_write_routes: list[str] = Field(default_factory=list)
    auth: EncryptedAuth | None = None
    rate_limit_rps: float = Field(default=2.0, gt=0, le=50)
    max_requests: int = Field(default=2000, gt=0)
    consent_ack: bool
    operator: str = Field(min_length=1)
    js_rendering: JsRendering = "disabled"
    created_at: datetime = Field(default_factory=utcnow)
    note: str | None = Field(default=None, alias="_note")

    @field_validator("target")
    @classmethod
    def _target_url(cls, v: str) -> str:
        parts = urlsplit(v)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("target must be an absolute http(s) URL")
        if parts.username or parts.password:
            raise ValueError("target must not embed credentials")
        return v.rstrip("/")

    @field_validator("hostnames")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("hostnames must not be empty")
        out = []
        for h in v:
            h = h.strip().lower().rstrip(".")
            if not h or "/" in h or "*" in h:
                raise ValueError(f"invalid hostname {h!r} (no wildcards, no paths)")
            out.append(h)
        return out

    @field_validator("allowed_paths", "excluded_paths", "allowed_write_routes")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        for p in v:
            if not p.startswith("/"):
                raise ValueError(f"path pattern {p!r} must start with '/'")
        return v

    @model_validator(mode="after")
    def _target_in_hostnames(self) -> "ScopeManifest":
        host = (urlsplit(self.target).hostname or "").lower()
        if host not in self.hostnames:
            raise ValueError(f"target host {host!r} is not listed in hostnames")
        return self

    def to_json(self) -> str:
        return self.model_dump_json(by_alias=True, exclude_none=True, indent=2)


class RoleSummary(_Strict):
    cookie: Literal["<redacted>"] | None = None
    header: Literal["<redacted>"] | None = None


class ScopeSummary(_Strict):
    """What a model is allowed to see about scope: never credential values."""

    target: str
    hostnames: list[str]
    allowed_paths: list[str]
    excluded_paths: list[str]
    allowed_write_routes: list[str]
    auth: dict[str, RoleSummary] | None
    rate_limit_rps: float
    max_requests: int
    operator: str
    consent_ack: bool
    js_rendering: JsRendering
    js_rendering_caveat: str | None
    manifest_sha256: str

    @classmethod
    def build(cls, m: ScopeManifest, roles: dict[str, AuthCredential] | None, manifest_sha256: str) -> "ScopeSummary":
        auth = None
        if roles is not None:
            auth = {
                r: RoleSummary(cookie=REDACTED if c.cookie is not None else None, header=REDACTED if c.header else None)
                for r, c in sorted(roles.items())
            }
        return cls(
            target=m.target,
            hostnames=list(m.hostnames),
            allowed_paths=list(m.allowed_paths),
            excluded_paths=list(m.excluded_paths),
            allowed_write_routes=list(m.allowed_write_routes),
            auth=auth,
            rate_limit_rps=m.rate_limit_rps,
            max_requests=m.max_requests,
            operator=m.operator,
            consent_ack=m.consent_ack,
            js_rendering=m.js_rendering,
            js_rendering_caveat=js_caveat(m.js_rendering),
            manifest_sha256=manifest_sha256,
        )


# --------------------------------------------------------------------------- #
# Surface
# --------------------------------------------------------------------------- #


class BlockedEntry(_Strict):
    reason: str
    target: str


class Endpoint(_Strict):
    path: str
    method: HttpMethod = "GET"
    params: list[str] = Field(default_factory=list)
    source: Literal["crawl", "form", "js", "robots", "sitemap", "seed"] = "crawl"
    auth_required: bool | None = None
    status: int | None = None


class SurfaceInventory(_Strict):
    target: str
    endpoints: list[Endpoint] = Field(default_factory=list)
    tech_fingerprints: list[str] = Field(default_factory=list)
    auth_surfaces: list[str] = Field(default_factory=list)
    out_of_scope_links: list[str] = Field(default_factory=list)  # seen, never requested
    blocked: list[BlockedEntry] = Field(default_factory=list)
    js_rendering: JsRendering = "disabled"
    js_rendering_caveat: str | None = None
    rendered_js: bool = False
    requests_sent: int = 0


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #


class ProbeCall(_Strict):
    """The replayable description of a confirming probe: which tool, which
    arguments. Role *names* only, never credentials."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)


class FileCheck(_Strict):
    """Everything confirm_path_traversal is allowed to say about a file."""

    exists: bool
    bytes: int = Field(ge=0)


class Evidence(_Strict):
    request: str  # redacted
    response_excerpt: str  # redacted, <= EXCERPT_MAX chars
    confirming_observation: str  # agent/tool summary; NOT rewritten by the redactor (D4)
    reverified: bool = False
    reverify_observation: str | None = None

    @field_validator("response_excerpt")
    @classmethod
    def _truncate(cls, v: str) -> str:
        return v if len(v) <= EXCERPT_MAX else v[: EXCERPT_MAX - 1] + "…"


class Remediation(_Strict):
    what_is_wrong: str
    what_to_change: str
    example_fix: str | None = None
    how_to_verify: str


class CandidateFinding(_Strict):
    """Emitted by probe tools on behalf of vera_h_* agents. Never 'confirmed':
    only the verifier can promote a candidate. A `hardening_note` (D10) is
    never stored as a candidate and can never be confirmed."""

    candidate_id: str
    class_: str = Field(alias="class")
    title: str
    severity: Severity
    confidence: Literal["probable", "unverified"] = "probable"
    target: str
    endpoint: str
    method: HttpMethod
    evidence: Evidence
    rationale: str
    probe: ProbeCall
    emitted_by: str = "vera_h_unknown"
    positive: bool = Field(description="True if the probe observed the signal; False = checked, not vulnerable")
    hardening_note: bool = False
    file_check: FileCheck | None = None

    @field_validator("emitted_by")
    @classmethod
    def _hypothesis_only(cls, v: str) -> str:
        if not v.startswith("vera_h_"):
            raise ValueError("only vera_h_* agents may emit candidate findings")
        return v

    @model_validator(mode="after")
    def _note_rules(self) -> "CandidateFinding":
        if self.hardening_note and (self.positive or self.severity != "Hardening"):
            raise ValueError("a hardening note is never a positive candidate and is always Hardening severity")
        return self


class Finding(_Strict):
    id: str
    title: str
    class_: str = Field(alias="class")
    severity: Severity
    confidence: Confidence
    target: str
    endpoint: str
    method: str
    evidence: Evidence
    rationale: str
    remediation: Remediation
    first_seen: datetime = Field(default_factory=utcnow)
    retest_cmd: str = ""
    probe: ProbeCall | None = None
    # M6 (Q1): "fixed" = a later `vera retest` did not reproduce it. It stays
    # in the confirmed table (Status column) and in the report's Verified
    # Fixed subsection; a later reproduction sets it back to "open".
    status: Literal["open", "fixed"] = "open"
    fixed_at: datetime | None = None
    fixed_by_retest_at: datetime | None = None

    @field_validator("id")
    @classmethod
    def _id_format(cls, v: str) -> str:
        if not FINDING_ID_RE.match(v):
            raise ValueError("finding id must look like VERA-<CLASS>-<nnn>")
        return v

    @model_validator(mode="after")
    def _retest(self) -> "Finding":
        expected = f"vera retest {self.id}"
        if not self.retest_cmd:
            self.retest_cmd = expected
        elif self.retest_cmd != expected:
            raise ValueError(f"retest_cmd must be {expected!r}")
        return self


class VerificationResult(_Strict):
    finding_id: str
    reverified: bool
    observation: str
    confidence_after: Confidence
    canary: str | None = None  # the fresh canary a reflection re-test sent (never the original one)


# --------------------------------------------------------------------------- #
# Coverage, audit, report
# --------------------------------------------------------------------------- #


class _CaveatMixin(_Strict):
    js_rendering: JsRendering = "disabled"
    js_rendering_caveat: str | None = None

    @model_validator(mode="after")
    def _caveat(self):
        # The caveat is derived, never optional: it cannot be omitted or
        # overwritten when rendering ran without DNS pinning (D1).
        self.js_rendering_caveat = js_caveat(self.js_rendering)
        return self


class CoverageLedger(_CaveatMixin):
    tested: list[str] = Field(default_factory=list)
    blocked: list[BlockedEntry] = Field(default_factory=list)
    unknown: list[str] = Field(default_factory=list)
    requests_sent: int = 0
    duration_s: float = 0.0
    budget_exhausted: bool = False
    manifest_sha256: str = ""
    audit_records: int = 0
    audit_last_hash: str = ""


class AuditRecord(_Strict):
    seq: int = Field(ge=1)
    ts: str
    event: str
    payload: dict[str, Any]
    prev_hash: str
    hash: str

    @field_validator("prev_hash", "hash")
    @classmethod
    def _hex(cls, v: str) -> str:
        if not HEX64_RE.match(v):
            raise ValueError("must be 64 lowercase hex characters")
        return v


class ReportHeader(_CaveatMixin):
    target: str
    date: datetime = Field(default_factory=utcnow)
    operator: str
    vera_version: str
    mode: Literal["interactive", "allowlist"]
    run_id: str
    manifest_sha256: str
    audit_records: int
    audit_last_hash: str
    audit_path: str = ""  # C1: where the run's chain lives
    audit_run_id: str = ""  # C1: run_id carried in the chain's scope_loaded record
    run_status: Literal["complete", "cancelled"] = "complete"  # M6: cancelled = partial assessment


class AssessmentReport(_Strict):
    header: ReportHeader
    coverage: CoverageLedger
    findings: list[Finding] = Field(default_factory=list)  # confirmed only
    hardening: list[Finding] = Field(default_factory=list)
    unverified: list[CandidateFinding | Finding] = Field(default_factory=list)
    notes: list[CandidateFinding] = Field(default_factory=list)  # D10 hardening notes, never findings

    @model_validator(mode="after")
    def _partition(self) -> "AssessmentReport":
        for f in self.findings:
            if f.confidence != "confirmed":
                raise ValueError(f"{f.id}: main table accepts confirmed findings only")
            if f.severity == "Hardening":
                raise ValueError(f"{f.id}: Hardening items belong in the hardening section")
        for f in self.hardening:
            if f.severity != "Hardening":
                raise ValueError(f"{f.id}: only Hardening severity in the hardening section")
            if f.confidence != "confirmed":
                raise ValueError(f"{f.id}: hardening section accepts confirmed items only")
        for f in self.unverified:
            if f.confidence == "confirmed":
                raise ValueError("unverified appendix cannot hold confirmed items")
        for n in self.notes:
            if not n.hardening_note:
                raise ValueError("notes hold D10 hardening notes only")
        return self
