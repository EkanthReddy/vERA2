"""vERA Probe — scope, method, IP, budget and rate enforcement.

`Guard` is the ONLY object in vERA that sends traffic to a target. Probe tools
hand it a method + URL; before anything leaves the process it checks, in order:

  1. URL parses; scheme is http/https; no embedded credentials
  2. hostname is listed in scope.hostnames
  3. hostname is not a cloud-metadata hostname (even if listed)
  4. hostname resolves; EVERY address is checked:
       - link-local / metadata / reserved (incl. IPv6-mapped, 6to4 and NAT64
         forms) are always refused
       - loopback only if a loopback literal / "localhost" is in hostnames
       - private ranges only if "in scope": an IP literal listed in hostnames,
         or an address a scoped hostname resolved to when the run started
  5. path, normalised (%2e%2e, //, dot-segments), against allowed/excluded paths
  6. method allowlist (GET/HEAD/OPTIONS); POST only on allowed_write_routes;
     a body only on such a POST; PUT/PATCH/DELETE never
  7. budget (max_requests -> BudgetExhausted), then rate limit (token bucket)
  8. connect to the CHECKED IP: the network backend connects to the address
     pinned by step 4 for this request and never resolves again. Redirects
     are never followed by the client: each hop goes back through steps 1-7.
     Proxy environment variables are never read.
  9. every decision is audited: `probe_call` (outcome sent|refused) plus a
     specific refusal event (out_of_scope, metadata_ip_refused,
     method_refused, budget_exhausted, request_refused).

Credentials: scope.auth is decrypted per request, only when a role is used;
plaintext lives in a local variable for the duration of one send and every
value is registered with the redactor so any echo of it is scrubbed.
"""

from __future__ import annotations

import contextvars
import ipaddress
import posixpath
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import unquote, urljoin, urlsplit

import httpcore
import httpx

from vera import redact as R
from vera.audit import AuditTrail
from vera.contracts import ScopeManifest
from vera.keys import SECRET_KEY_ENV, load_key

Resolver = Callable[[str], list[str]]

# Set by probe.tools around each tool call so probe_call records name the tool.
current_tool: contextvars.ContextVar[str] = contextvars.ContextVar("vera_current_tool", default="-")
# Set by probe.server from the verified bearer token (M3); never the token itself.
# "in-process" means the Toolbox was driven directly, not over HTTP.
current_token_id: contextvars.ContextVar[str] = contextvars.ContextVar("vera_current_token_id", default="in-process")

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
WRITE_METHOD = "POST"
NEVER_METHODS = frozenset({"PUT", "PATCH", "DELETE", "TRACE", "CONNECT"})

MAX_BODY_BYTES = 1_000_000
MAX_REDIRECTS = 5
TIMEOUT_S = 10.0
USER_AGENT = "vERA-probe/0.1 (+non-destructive security assessment)"

ALWAYS_BLOCKED_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "169.254.0.0/16",  # link-local, incl. 169.254.169.254 metadata
        "fe80::/10",
        "0.0.0.0/8",
        "::/128",
        "100.100.100.200/32",  # Alibaba Cloud metadata
        "fd00:ec2::254/128",  # AWS IPv6 metadata
        "224.0.0.0/4",
        "ff00::/8",
        "255.255.255.255/32",
    )
)
LOOPBACK_NETS = tuple(ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128"))
PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "198.18.0.0/15", "fc00::/7")
)
NAT64_NET = ipaddress.ip_network("64:ff9b::/96")

METADATA_HOSTNAMES = frozenset(
    {
        "169.254.169.254",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.packet.net",
        "metadata.platformequinix.com",
        "metadata.tencentyun.com",
        "metadata.azure.internal",
    }
)

# Headers a tool may never set: credentials come only from scope roles,
# routing only from the URL.
_FORBIDDEN_TOOL_HEADERS = frozenset(
    {
        "host", "cookie", "authorization", "proxy-authorization", "x-forwarded-host", "x-forwarded-for",
        "x-original-url", "x-rewrite-url", "content-length", "transfer-encoding", "connection",
    }
)

# refusal code -> audit event name
_EVENT_FOR_CODE = {
    "bad_url": "out_of_scope",
    "scheme_not_allowed": "out_of_scope",
    "out_of_scope_host": "out_of_scope",
    "path_excluded": "out_of_scope",
    "path_not_allowed": "out_of_scope",
    "loopback_not_scoped": "out_of_scope",
    "private_not_scoped": "out_of_scope",
    "metadata_host": "metadata_ip_refused",
    "blocked_ip": "metadata_ip_refused",
    "method_not_allowed": "method_refused",
    "write_route_not_allowed": "method_refused",
    "body_not_allowed": "method_refused",
    "budget_exhausted": "budget_exhausted",
}


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #


class ScopeViolation(Exception):
    """A request refused before leaving the process. Always a hard error."""

    def __init__(self, code: str, reason: str, target: str) -> None:
        super().__init__(f"[{code}] {reason}: {target}")
        self.code = code
        self.reason = reason
        self.target = target

    @property
    def event(self) -> str:
        return _EVENT_FOR_CODE.get(self.code, "request_refused")

    def to_dict(self) -> dict[str, str]:
        return {"error": type(self).__name__, "code": self.code, "reason": self.reason, "target": self.target}


class MethodNotAllowed(ScopeViolation):
    pass


class BudgetExhausted(ScopeViolation):
    pass


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({i[4][0] for i in infos})


def _embedded_v4(ip: ipaddress._BaseAddress) -> ipaddress.IPv4Address | None:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip.sixtofour:
            return ip.sixtofour
        if ip in NAT64_NET:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _ip(a: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(a.split("%", 1)[0].strip("[]"))
    except ValueError:
        return None


def _in(nets, ip) -> bool:
    return any(c in n for c in filter(None, (ip, _embedded_v4(ip))) for n in nets if c.version == n.version)


def _is_loopback_literal(host: str) -> bool:
    if host == "localhost":
        return True
    ip = _ip(host)
    return ip is not None and _in(LOOPBACK_NETS, ip)


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    if pattern.endswith("/**"):
        stem, tail = pattern[:-3], "(?:/.*)?"
    else:
        stem, tail = pattern, ""
    out = []
    i = 0
    while i < len(stem):
        if stem.startswith("**", i):
            out.append(".*")
            i += 2
        elif stem[i] == "*":
            out.append("[^/]*")
            i += 1
        elif stem[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(stem[i]))
            i += 1
    return re.compile("^" + "".join(out) + tail + "$")


def normalise_path(raw: str) -> str:
    p = unquote(raw or "/")
    if "\x00" in p or "\\" in p:
        return p  # refused by check(), never normalised away
    p = re.sub(r"/{2,}", "/", p)
    norm = posixpath.normpath(p) if p not in ("", "/") else "/"
    return norm if norm.startswith("/") else "/" + norm


@dataclass
class Decision:
    method: str
    url: str
    host: str
    path: str
    addresses: list[str]


@dataclass
class GuardedResponse:
    status: int
    headers: dict[str, str]
    text: str
    url: str
    method: str
    elapsed_s: float
    truncated: bool = False
    redirect_chain: list[str] = field(default_factory=list)
    tls_version: str | None = None


# --------------------------------------------------------------------------- #
# Network backend: connect to the checked IP, never re-resolve
# --------------------------------------------------------------------------- #


class PinnedBackend(httpcore.SyncBackend):
    """Connects to the address check() validated for this request. A connect
    for a host with no pinned address is refused (it cannot have passed the
    guard). TLS SNI and certificate verification still use the hostname."""

    def __init__(self, guard: "Guard") -> None:
        self._guard = guard

    def connect_tcp(self, host: str, port: int, timeout=None, local_address=None, socket_options=None):  # type: ignore[override]
        addr = self._guard._pinned_address(host)
        if addr is None:
            self._guard._refuse(ScopeViolation("unpinned_connect", "connection to a host the guard did not check", f"{host}:{port}"), "CONNECT")
        return super().connect_tcp(addr, port, timeout=timeout, local_address=local_address, socket_options=socket_options)

    def connect_unix_socket(self, *a, **kw):  # pragma: no cover - never allowed
        raise ScopeViolation("unix_socket", "unix sockets are never allowed", str(a[:1]))


# --------------------------------------------------------------------------- #
# Guard
# --------------------------------------------------------------------------- #


class _Counters:
    """Shared across fresh sessions of one run: a retest in a new session
    still spends the run's budget and obeys its rate limit."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sent = 0
        self.next_slot: float | None = None
        self.blocked: list[dict[str, str]] = []


class Guard:
    def __init__(
        self,
        scope: ScopeManifest,
        audit: AuditTrail,
        *,
        resolver: Resolver | None = None,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        actor: str = "vera_probe",
        secret_key: bytes | None = None,
        _counters: _Counters | None = None,
        _scoped_private: frozenset[str] | None = None,
    ) -> None:
        self.scope = scope
        self.audit = audit
        self.actor = actor
        self._resolver = resolver or default_resolver
        self._clock = clock
        self._sleep = sleep
        self._secret_key = secret_key
        self._counters = _counters or _Counters()
        self._transport_override = transport
        self._hosts = frozenset(scope.hostnames)
        self._loopback_scoped = any(_is_loopback_literal(h) for h in scope.hostnames)
        self._allowed = [_glob_to_regex(p) for p in scope.allowed_paths]
        self._excluded = [_glob_to_regex(p) for p in scope.excluded_paths]
        self._writes = [_glob_to_regex(p) for p in scope.allowed_write_routes]
        self._min_interval = 1.0 / scope.rate_limit_rps
        self._pin = threading.local()
        self._scoped_private = _scoped_private if _scoped_private is not None else self._compute_scoped_private()
        self._client = self._make_client()

    # ----- construction -------------------------------------------------- #

    def _compute_scoped_private(self) -> frozenset[str]:
        """Private addresses that are 'in scope': IP literals the operator
        listed, plus what each scoped hostname resolved to at run start."""
        out: set[str] = set()
        for h in self.scope.hostnames:
            ip = _ip(h)
            if ip is not None:
                out.add(str(ip))
                continue
            if h in METADATA_HOSTNAMES:
                continue
            try:
                for a in self._resolver(h):
                    aip = _ip(a)
                    if aip is not None and _in(PRIVATE_NETS, aip):
                        out.add(str(aip))
            except (OSError, UnicodeError, StopIteration):
                pass
        return frozenset(out)

    def _make_client(self) -> httpx.Client:
        if self._transport_override is not None:
            transport = self._transport_override
        else:
            transport = httpx.HTTPTransport(trust_env=False, retries=0)
            ssl_ctx = transport._pool._ssl_context  # noqa: SLF001
            transport._pool = httpcore.ConnectionPool(ssl_context=ssl_ctx, network_backend=PinnedBackend(self))  # noqa: SLF001
        return httpx.Client(
            transport=transport,
            follow_redirects=False,
            trust_env=False,  # never route via env proxies: we pin the destination
            timeout=TIMEOUT_S,
            headers={"User-Agent": USER_AGENT},
        )

    def fresh(self, actor: str | None = None) -> "Guard":
        """A new session: new client, no cookies or pooled connections; same
        scope, same budget and rate limiter."""
        return Guard(
            self.scope,
            self.audit,
            resolver=self._resolver,
            transport=self._transport_override,
            clock=self._clock,
            sleep=self._sleep,
            actor=actor or self.actor,
            secret_key=self._secret_key,
            _counters=self._counters,
            _scoped_private=self._scoped_private,
        )

    def close(self) -> None:
        self._client.close()

    # ----- accounting ---------------------------------------------------- #

    def note_blocked(self, reason: str, target: str) -> None:
        """A probe that was never attempted (e.g. operator_denied) still
        belongs in the coverage ledger's `blocked` list."""
        with self._counters.lock:
            self._counters.blocked.append({"reason": reason, "target": R.redact(target, "audit")})

    @property
    def requests_sent(self) -> int:
        return self._counters.sent

    @property
    def budget_exhausted(self) -> bool:
        return self._counters.sent >= self.scope.max_requests

    @property
    def blocked(self) -> list[dict[str, str]]:
        return list(self._counters.blocked)

    # ----- policy -------------------------------------------------------- #

    def _refuse(self, exc: ScopeViolation, method: str) -> None:
        with self._counters.lock:
            self._counters.blocked.append({"reason": exc.code, "target": R.redact(exc.target, "audit")})
        self.audit.record(exc.event, {"method": method, **exc.to_dict()}, actor=self.actor)
        self.audit.record(
            "probe_call",
            {"tool": current_tool.get(), "endpoint": exc.target, "method": method, "request": f"{method} {exc.target}", "outcome": "refused", "reason": exc.code,
             "token_id": current_token_id.get()},
            actor=self.actor,
        )
        raise exc

    def _validated_addresses(self, host: str, label: str) -> list[str]:
        try:
            addrs = self._resolver(host)
        except (OSError, UnicodeError):
            raise ScopeViolation("dns_failure", "could not resolve host", label) from None
        if not addrs:
            raise ScopeViolation("dns_failure", "host resolved to no addresses", label)
        for a in addrs:
            ip = _ip(a)
            if ip is None:
                raise ScopeViolation("blocked_ip", f"unparseable address {a!r}", label)
            if _in(ALWAYS_BLOCKED_NETS, ip):
                raise ScopeViolation("blocked_ip", f"{a} is link-local/metadata/reserved", label)
            if _in(LOOPBACK_NETS, ip) and not self._loopback_scoped:
                raise ScopeViolation("loopback_not_scoped", f"{a} is loopback and loopback is not in scope", label)
            if _in(PRIVATE_NETS, ip) and str(ip) not in self._scoped_private:
                raise ScopeViolation("private_not_scoped", f"{a} is a private address not established as in scope", label)
        return addrs

    def resolve_url(self, url_or_path: str) -> str:
        """Join a relative endpoint onto scope.target. Absolute and
        scheme-relative inputs are kept as-is — and then checked, so
        `//evil.example/x` is refused as out of scope."""
        u = url_or_path.strip()
        if u.lower().startswith(("http://", "https://", "//")) or re.match(r"^[a-z][a-z0-9+.-]*:", u, re.I):
            return urljoin(self.scope.target + "/", u)
        return self.scope.target + (u if u.startswith("/") else "/" + u)

    def check(self, method: str, url: str, *, has_body: bool = False) -> Decision:
        method = method.upper()
        # 1. URL + scheme
        try:
            parts = urlsplit(url)
            host = (parts.hostname or "").lower().rstrip(".")
            _ = parts.port
        except ValueError:
            self._refuse(ScopeViolation("bad_url", "URL does not parse", url), method)
        if parts.scheme not in ("http", "https"):
            self._refuse(ScopeViolation("scheme_not_allowed", f"scheme {parts.scheme!r} is not http/https", url), method)
        if parts.username or parts.password:
            self._refuse(ScopeViolation("bad_url", "URL must not embed credentials", url), method)
        if not host:
            self._refuse(ScopeViolation("bad_url", "URL has no host", url), method)
        # 2. hostname in scope
        if host not in self._hosts:
            self._refuse(ScopeViolation("out_of_scope_host", f"host {host!r} is not in scope.hostnames", url), method)
        # 3. metadata hostnames (refused even when listed)
        if host in METADATA_HOSTNAMES:
            self._refuse(ScopeViolation("metadata_host", "cloud metadata hostname", url), method)
        # 4. resolve; check every address
        try:
            addrs = self._validated_addresses(host, url)
        except ScopeViolation as e:
            self._refuse(e, method)
        # 5. path
        raw_path = parts.path or "/"
        if "\x00" in unquote(raw_path) or "\\" in unquote(raw_path):
            self._refuse(ScopeViolation("path_not_allowed", "path contains NUL or backslash", url), method)
        path = normalise_path(raw_path)
        if any(rx.match(path) or rx.match(raw_path) for rx in self._excluded):
            self._refuse(ScopeViolation("path_excluded", f"{path} matches excluded_paths", url), method)
        if not any(rx.match(path) for rx in self._allowed):
            self._refuse(ScopeViolation("path_not_allowed", f"{path} is outside allowed_paths", url), method)
        # 6. method
        if method in NEVER_METHODS:
            self._refuse(MethodNotAllowed("method_not_allowed", f"{method} is never allowed", url), method)
        if method == WRITE_METHOD:
            if not any(rx.match(path) for rx in self._writes):
                self._refuse(MethodNotAllowed("write_route_not_allowed", f"POST to {path} is not in allowed_write_routes", url), method)
        elif method not in SAFE_METHODS:
            self._refuse(MethodNotAllowed("method_not_allowed", f"{method} is not in the allowlist", url), method)
        elif has_body:
            self._refuse(MethodNotAllowed("body_not_allowed", f"{method} with a request body is not allowed", url), method)
        return Decision(method=method, url=url, host=host, path=path, addresses=addrs)

    def _spend_budget_and_wait(self, method: str, url: str) -> None:
        c = self._counters
        with c.lock:
            over = c.sent >= self.scope.max_requests
            if not over:
                c.sent += 1
                now = self._clock()
                slot = now if c.next_slot is None else max(now, c.next_slot)
                c.next_slot = slot + self._min_interval
                wait = slot - now
        if over:
            self._refuse(BudgetExhausted("budget_exhausted", f"max_requests={self.scope.max_requests} reached", url), method)
        if wait > 0:
            self._sleep(wait)

    def _pinned_address(self, host: str) -> str | None:
        pins = getattr(self._pin, "map", None) or {}
        return pins.get(host.lower().strip("[]").rstrip("."))

    # ----- credentials --------------------------------------------------- #

    def _role_headers(self, role: str | None, label: str) -> dict[str, str]:
        if role is None:
            return {}
        from vera.scope import decrypt_auth  # local import: avoids a cycle

        if self.scope.auth is None:
            raise ScopeViolation("unknown_role", f"role {role!r}: scope has no auth", label)
        key = self._secret_key if self._secret_key is not None else load_key(SECRET_KEY_ENV)
        roles = decrypt_auth(self.scope.auth, key)  # per request; plaintext is local only
        cred = roles.get(role)
        if cred is None:
            raise ScopeViolation("unknown_role", f"role {role!r} is not defined in scope.auth", label)
        h: dict[str, str] = {}
        if cred.cookie is not None:
            h["Cookie"] = cred.cookie.get_secret_value()
        for k, v in (cred.header or {}).items():
            h[k] = v.get_secret_value()
        return h

    def role_names(self) -> list[str]:
        if self.scope.auth is None:
            return []
        from vera.scope import decrypt_auth

        key = self._secret_key if self._secret_key is not None else load_key(SECRET_KEY_ENV)
        return sorted(decrypt_auth(self.scope.auth, key))

    # ----- sending ------------------------------------------------------- #

    def request(
        self,
        method: str,
        url_or_path: str,
        *,
        params: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
        role: str | None = None,
        data: dict[str, str] | None = None,
        follow_redirects: bool = True,
    ) -> GuardedResponse:
        method = method.upper()
        url = self.resolve_url(url_or_path)
        if params:
            url = str(httpx.URL(url).copy_merge_params(params))
        safe_headers = {k: v for k, v in (headers or {}).items() if k.lower() not in _FORBIDDEN_TOOL_HEADERS}
        dropped = sorted(set(headers or {}) - set(safe_headers))
        if role is not None:
            try:
                self._role_headers(role, url)  # validate role before anything is sent
            except ScopeViolation as e:
                self._refuse(e, method)

        chain: list[str] = []
        origin = (urlsplit(url).scheme, urlsplit(url).netloc)
        cur_method, cur_url, cur_data = method, url, data
        started = time.monotonic()
        for hop in range(MAX_REDIRECTS + 1):
            decision = self.check(cur_method, cur_url, has_body=bool(cur_data))
            self._spend_budget_and_wait(cur_method, cur_url)
            same_origin = (urlsplit(cur_url).scheme, urlsplit(cur_url).netloc) == origin
            send_headers = dict(safe_headers)
            if same_origin:  # never forward credentials across origins
                send_headers.update(self._role_headers(role, cur_url))
            self._client.cookies.clear()  # no implicit session state between probes
            req_line = f"{cur_method} {cur_url}\nheaders: {', '.join(sorted(send_headers)) or '-'}" + (f"\n[auth role: {role}]" if role else "")
            self.audit.record(
                "probe_call",
                {"tool": current_tool.get(), "endpoint": cur_url, "method": cur_method, "request": req_line, "outcome": "sent",
                 "reason": None, "role": role, "address": decision.addresses[0], "dropped_headers": dropped,
                 "token_id": current_token_id.get()},
                actor=self.actor,
            )
            self._pin.map = {decision.host: decision.addresses[0]}
            try:
                resp, text, truncated, tls = self._send(cur_method, cur_url, send_headers, cur_data)
            finally:
                self._pin.map = {}
                send_headers.clear()
            self.audit.record(
                "response",
                {"url": cur_url, "status": resp.status_code, "bytes": len(text), "truncated": truncated, "content_type": resp.headers.get("content-type")},
                actor=self.actor,
                untrusted=True,
            )
            loc = resp.headers.get("location")
            if follow_redirects and resp.status_code in (301, 302, 303, 307, 308) and loc:
                if hop == MAX_REDIRECTS:
                    self._refuse(ScopeViolation("too_many_redirects", f"more than {MAX_REDIRECTS} redirects", cur_url), cur_method)
                chain.append(cur_url)
                cur_url = urljoin(cur_url, loc)
                if resp.status_code in (301, 302, 303):
                    cur_method, cur_data = ("HEAD" if cur_method == "HEAD" else "GET"), None
                continue
            return GuardedResponse(
                status=resp.status_code,
                headers={k: ", ".join(resp.headers.get_list(k)) for k in {k.lower() for k in resp.headers.keys()}},
                text=text,
                url=cur_url,
                method=cur_method,
                elapsed_s=time.monotonic() - started,
                truncated=truncated,
                redirect_chain=chain,
                tls_version=tls,
            )
        raise AssertionError("unreachable")  # pragma: no cover

    def _send(self, method: str, url: str, headers: dict[str, str], data: dict[str, str] | None):
        req = self._client.build_request(method, url, headers=headers, data=data)
        resp = self._client.send(req, stream=True)
        tls = None
        try:
            stream = resp.extensions.get("network_stream")
            ssl_obj = stream.get_extra_info("ssl_object") if stream is not None else None
            tls = ssl_obj.version() if ssl_obj is not None else None
        except Exception:  # pragma: no cover - informational only
            tls = None
        buf = bytearray()
        truncated = False
        try:
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > MAX_BODY_BYTES:
                    truncated = True
                    del buf[MAX_BODY_BYTES:]
                    break
        finally:
            resp.close()
        text = bytes(buf).decode(resp.encoding or "utf-8", errors="replace")
        return resp, text, truncated, tls
