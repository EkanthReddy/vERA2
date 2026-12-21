"""M1 acceptance: guard.py enforces scope, method, IP and budget rules.

Every refusal test asserts that the recording transport saw ZERO calls, i.e.
nothing left the process. A final group repeats key refusals with the real
network stack and asserts no socket connect is ever attempted.
"""

from __future__ import annotations

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpcore
import pytest

from probe.guard import BudgetExhausted, Guard, MethodNotAllowed, PinnedBackend, ScopeViolation, normalise_path
from tests.conftest import ADMIN_COOKIE, APP, APP_HOST, fake_resolver, make_scope

# --------------------------------------------------------------------------- #
# Scope at the wire: hosts
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.test/",
        "https://evil.test/x",
        "//evil.test/x",  # scheme-relative
        f"http://{APP_HOST}.evil.test/",  # suffix trick
        f"http://{APP_HOST}@evil.test/",  # userinfo trick
        "http://evil.test/?next=http://app.test/",
    ],
)
def test_out_of_scope_host_refused_and_nothing_sent(make_guard, transport, url):
    g = make_guard()
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", url)
    assert ei.value.code in ("out_of_scope_host", "bad_url")
    assert transport.calls == []
    assert g.requests_sent == 0


@pytest.mark.parametrize("scheme_url", ["ftp://app.test/x", "file:///etc/hostname", "gopher://app.test/", "javascript:alert(1)"])
def test_non_http_schemes_refused(make_guard, transport, scheme_url):
    with pytest.raises(ScopeViolation) as ei:
        make_guard().request("GET", scheme_url)
    assert ei.value.code in ("scheme_not_allowed", "bad_url", "out_of_scope_host")
    assert transport.calls == []


@pytest.mark.parametrize(
    "ip",
    ["169.254.169.254", "169.254.170.2", "fe80::1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "100.100.100.200", "fd00:ec2::254", "0.0.0.0"],
)
def test_metadata_and_link_local_ips_refused_even_if_scoped(make_guard, transport, ip):
    """Even an operator who lists the metadata IP as a hostname cannot reach it."""
    host = ip if ":" not in ip else f"[{ip}]"
    scope = make_scope(target=f"http://{host}", hostnames=[ip])
    g = make_guard(scope, resolver=lambda h: [h.strip("[]")])
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/latest/meta-data/")
    assert ei.value.code in ("blocked_ip", "metadata_host")
    assert ei.value.event == "metadata_ip_refused"
    assert transport.calls == []


def test_in_scope_hostname_resolving_to_metadata_ip_refused(make_guard, transport):
    """DNS rebinding / poisoned record: the name is in scope, the address is not."""
    g = make_guard(resolver=fake_resolver({APP_HOST: ["203.0.113.10", "169.254.169.254"]}))
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/")
    assert ei.value.code == "blocked_ip"
    assert transport.calls == []


@pytest.mark.parametrize("name", ["metadata.google.internal", "metadata", "instance-data.ec2.internal"])
def test_metadata_hostnames_refused_even_if_scoped(make_guard, transport, name):
    scope = make_scope(target=f"http://{name}", hostnames=[name])
    g = make_guard(scope, resolver=lambda h: ["203.0.113.99"])
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/computeMetadata/v1/")
    assert ei.value.code == "metadata_host"
    assert transport.calls == []


def test_loopback_refused_unless_explicitly_scoped(make_guard, transport):
    g = make_guard(resolver=fake_resolver({APP_HOST: ["127.0.0.1"]}))
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/")
    assert ei.value.code == "loopback_not_scoped"
    g6 = make_guard(resolver=fake_resolver({APP_HOST: ["::1"]}))
    with pytest.raises(ScopeViolation):
        g6.request("GET", "/")
    assert transport.calls == []

    scoped = make_scope(target="http://127.0.0.1:5005", hostnames=["127.0.0.1"])
    ok = make_guard(scoped, resolver=lambda h: [h])
    assert ok.request("GET", "/public").status == 200
    assert len(transport.calls) == 1


def test_unresolvable_host_refused(make_guard, transport):
    scope = make_scope(target="http://nx.test", hostnames=["nx.test"])
    with pytest.raises(ScopeViolation) as ei:
        make_guard(scope).request("GET", "/")
    assert ei.value.code == "dns_failure"
    assert transport.calls == []


# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("path", ["/logout", "/public/../logout", "/public/%2e%2e/logout", "/./logout", "/public//..//logout", "/admin/delete/7"])
def test_excluded_paths_refused_including_normalisation_bypasses(make_guard, transport, path):
    g = make_guard(make_scope(excluded_paths=["/logout", "/admin/delete/**"]))
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", path)
    assert ei.value.code == "path_excluded"
    assert transport.calls == []


def test_paths_outside_allowed_paths_refused(make_guard, transport):
    g = make_guard(make_scope(allowed_paths=["/api/**"]))
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/public")
    assert ei.value.code == "path_not_allowed"
    with pytest.raises(ScopeViolation):
        g.request("GET", "/api/../public")
    assert transport.calls == []
    g.request("GET", "/api")  # "/api/**" covers "/api" itself
    g.request("GET", "/api/v1/items")
    assert len(transport.calls) == 2


@pytest.mark.parametrize("path", ["/a%00b", "/a\\..\\logout"])
def test_nul_and_backslash_paths_refused(make_guard, transport, path):
    with pytest.raises(ScopeViolation):
        make_guard().request("GET", path)
    assert transport.calls == []


def test_normalise_path():
    assert normalise_path("/a/./b/../c") == "/a/c"
    assert normalise_path("//x//y/") == "/x/y"
    assert normalise_path("/%2e%2e/%2e%2e/etc") == "/etc"
    assert normalise_path("") == "/"


# --------------------------------------------------------------------------- #
# Non-destructive default: methods
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("method", ["PUT", "PATCH", "DELETE", "TRACE", "CONNECT", "PROPFIND", "put"])
def test_destructive_methods_always_refused(make_guard, transport, method):
    # Even a route that is allowlisted for writes cannot be PUT/PATCH/DELETEd.
    g = make_guard(make_scope(allowed_write_routes=["/**"]))
    with pytest.raises(MethodNotAllowed):
        g.request(method, "/item")
    assert transport.calls == []


def test_post_refused_unless_route_allowlisted(make_guard, transport):
    g = make_guard(make_scope(allowed_write_routes=["/api/search"]))
    with pytest.raises(MethodNotAllowed) as ei:
        g.request("POST", "/comment", data={"body": "x"})
    assert ei.value.code == "write_route_not_allowed"
    with pytest.raises(MethodNotAllowed):
        g.request("POST", "/api/search/../../comment", data={"body": "x"})  # normalised first
    assert transport.calls == []
    g.request("POST", "/api/search", data={"q": "x"})
    assert [c.method for c in transport.calls] == ["POST"]


def test_post_refused_by_default(make_guard, transport):
    with pytest.raises(MethodNotAllowed):
        make_guard().request("POST", "/search")
    assert transport.calls == []


def test_body_on_safe_method_refused(make_guard, transport):
    with pytest.raises(MethodNotAllowed) as ei:
        make_guard().request("GET", "/search", data={"x": "1"})
    assert ei.value.code == "body_not_allowed"
    assert transport.calls == []


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_safe_methods_allowed(make_guard, transport, method):
    make_guard().request(method, "/public")
    assert [c.method for c in transport.calls] == [method]


# --------------------------------------------------------------------------- #
# Redirects and headers
# --------------------------------------------------------------------------- #


def test_redirect_to_metadata_ip_not_followed(make_guard, transport):
    g = make_guard()
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/redirect-out")
    assert ei.value.code == "out_of_scope_host"
    assert [str(c.url) for c in transport.calls] == [f"{APP}/redirect-out"]


def test_in_scope_redirect_followed_and_rechecked(make_guard, transport):
    r = make_guard().request("GET", "/redirect-in")
    assert r.status == 200 and r.url == f"{APP}/public"
    assert len(transport.calls) == 2


def test_redirect_loop_bounded(make_guard, transport):
    with pytest.raises(ScopeViolation) as ei:
        make_guard().request("GET", "/loop")
    assert ei.value.code == "too_many_redirects"
    assert len(transport.calls) == 6


def test_tools_cannot_set_credential_or_routing_headers(make_guard, transport):
    make_guard().request("GET", "/public", headers={"Cookie": "x=1", "Authorization": "Bearer t", "Host": "evil.test", "X-Forwarded-Host": "evil.test", "Origin": "https://o.test"})
    sent = transport.calls[0].headers
    assert "cookie" not in sent and "authorization" not in sent and "x-forwarded-host" not in sent
    assert sent["host"] == APP_HOST
    assert sent["origin"] == "https://o.test"


def test_role_credentials_attached_only_from_scope(make_guard, transport):
    scope = make_scope(auth={"admin": {"cookie": ADMIN_COOKIE}})
    g = make_guard(scope)
    g.request("GET", "/account", role="admin")
    assert transport.calls[0].headers["cookie"] == ADMIN_COOKIE
    with pytest.raises(ScopeViolation) as ei:
        g.request("GET", "/account", role="root")
    assert ei.value.code == "unknown_role"
    assert len(transport.calls) == 1


def test_credentials_never_logged(make_guard, audit):
    g = make_guard(make_scope(auth={"admin": {"cookie": ADMIN_COOKIE, "header": {"Authorization": "Bearer HDR-SECRET"}}}))
    g.request("GET", "/account", role="admin")
    raw = audit.path.read_text()
    assert "ADMIN-SECRET" not in raw and "HDR-SECRET" not in raw
    assert '"role":"admin"' in raw


# --------------------------------------------------------------------------- #
# Rate limit and budget
# --------------------------------------------------------------------------- #


def test_rate_limit_enforced(make_guard, transport, clock):
    g = make_guard(make_scope(rate_limit_rps=2.0))
    stamps = []
    for _ in range(5):
        g.request("GET", "/public")
        stamps.append(clock.now)
    assert clock.sleeps == [0.5, 0.5, 0.5, 0.5]
    gaps = [b - a for a, b in zip(stamps, stamps[1:])]
    assert all(gap >= 0.5 - 1e-9 for gap in gaps)
    assert len(transport.calls) == 5


def test_budget_exhaustion_raises(make_guard, transport):
    g = make_guard(make_scope(max_requests=3))
    for _ in range(3):
        g.request("GET", "/public")
    with pytest.raises(BudgetExhausted) as ei:
        g.request("GET", "/public")
    assert ei.value.code == "budget_exhausted"
    assert g.budget_exhausted
    assert len(transport.calls) == 3


def test_refused_requests_do_not_spend_budget(make_guard, transport):
    g = make_guard(make_scope(max_requests=1))
    for _ in range(5):
        with pytest.raises(ScopeViolation):
            g.request("DELETE", "/public")
    g.request("GET", "/public")
    assert g.requests_sent == 1


def test_redirect_hops_spend_budget(make_guard):
    g = make_guard(make_scope(max_requests=1))
    with pytest.raises(BudgetExhausted):
        g.request("GET", "/redirect-in")


def test_fresh_session_shares_budget_but_not_state(make_guard, transport):
    g = make_guard(make_scope(max_requests=2))
    g.request("GET", "/public")
    f = g.fresh(actor="vera_verifier")
    assert f._client is not g._client
    f.request("GET", "/public")
    with pytest.raises(BudgetExhausted):
        g.request("GET", "/public")
    with pytest.raises(BudgetExhausted):
        f.request("GET", "/public")


# --------------------------------------------------------------------------- #
# Audit of every decision
# --------------------------------------------------------------------------- #


def test_every_decision_is_audited(make_guard, audit):
    g = make_guard(make_scope(max_requests=2))
    g.request("GET", "/public")
    with pytest.raises(ScopeViolation):
        g.request("GET", "http://evil.test/")
    with pytest.raises(ScopeViolation):
        g.request("DELETE", "/public")
    with pytest.raises(ScopeViolation):
        g.request("POST", "/x")
    g.request("GET", "/public")
    with pytest.raises(BudgetExhausted):
        g.request("GET", "/public")
    events = [e["event"] for e in audit.events]
    assert events.count("probe_call") == 2 + 4  # 2 sent + 4 refused
    sent = [e for e in audit.of_event("probe_call") if e["payload"]["outcome"] == "sent"]
    refused = [e for e in audit.of_event("probe_call") if e["payload"]["outcome"] == "refused"]
    assert len(sent) == 2 and [r["payload"]["reason"] for r in refused] == ["out_of_scope_host", "method_not_allowed", "write_route_not_allowed", "budget_exhausted"]
    assert [e["event"] for e in audit.events if e["event"] in ("out_of_scope", "method_refused", "budget_exhausted")] == [
        "out_of_scope", "method_refused", "method_refused", "budget_exhausted"]
    assert all(e["payload"].get("untrusted") for e in audit.of_event("response"))
    assert set(sent[0]["payload"]) >= {"tool", "endpoint", "method", "request", "outcome", "reason"}


@pytest.mark.parametrize(
    "setup,url,event",
    [
        ({}, "http://evil.test/", "out_of_scope"),
        ({"excluded_paths": ["/logout"]}, "/logout", "out_of_scope"),
        ({"target": "http://169.254.169.254", "hostnames": ["169.254.169.254"]}, "/", "metadata_ip_refused"),
        ({"target": "http://metadata.google.internal", "hostnames": ["metadata.google.internal"]}, "/", "metadata_ip_refused"),
    ],
)
def test_refusal_event_names(make_guard, audit, setup, url, event):
    g = make_guard(make_scope(**setup), resolver=lambda h: ["203.0.113.10"] if h != "169.254.169.254" else [h])
    with pytest.raises(ScopeViolation):
        g.request("GET", url)
    assert audit.events[-2]["event"] == event
    assert audit.events[-1]["event"] == "probe_call" and audit.events[-1]["payload"]["outcome"] == "refused"


# --------------------------------------------------------------------------- #
# Private ranges (rule 4)
# --------------------------------------------------------------------------- #


def test_private_address_allowed_only_if_in_scope(make_guard, transport):
    # app.test resolves to 10.0.0.5 at run start -> that address is in scope
    answers = {"n": 0}

    def resolver(h):
        answers["n"] += 1
        return ["10.0.0.5"] if answers["n"] <= 2 else ["192.168.1.1"]

    g = make_guard(resolver=resolver)
    assert g.request("GET", "/public").status == 200  # 10.0.0.5: established at start
    with pytest.raises(ScopeViolation) as ei:  # rebinds to another private address
        g.request("GET", "/public")
    assert ei.value.code == "private_not_scoped" and ei.value.event == "out_of_scope"
    assert len(transport.calls) == 1


def test_private_ip_literal_in_hostnames_is_in_scope(make_guard, transport):
    g = make_guard(make_scope(target="http://10.1.2.3:8080", hostnames=["10.1.2.3"]), resolver=lambda h: [h])
    assert g.request("GET", "/public").status == 200


# --------------------------------------------------------------------------- #
# Connect to the checked IP; never re-resolve (rule 8)
# --------------------------------------------------------------------------- #


def test_pinned_backend_connects_to_checked_ip_without_reresolving(make_guard, monkeypatch):
    lookups = []

    def resolver(h):
        lookups.append(h)
        return ["203.0.113.10"] if len(lookups) <= 2 else ["169.254.169.254"]  # DNS changes after the check

    g = make_guard(resolver=resolver)
    d = g.check("GET", f"{APP}/public")
    n_lookups = len(lookups)
    called = []
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", lambda self, host, port, **k: called.append((host, port)))
    g._pin.map = {d.host: d.addresses[0]}
    PinnedBackend(g).connect_tcp(APP_HOST, 443)
    assert called == [("203.0.113.10", 443)]
    assert len(lookups) == n_lookups  # connect did not resolve again


def test_pinned_backend_refuses_unchecked_host(make_guard, monkeypatch, audit):
    g = make_guard()
    called = []
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", lambda *a, **k: called.append(a))
    with pytest.raises(ScopeViolation) as ei:
        PinnedBackend(g).connect_tcp("evil.test", 80)
    assert ei.value.code == "unpinned_connect" and called == []


def test_one_resolution_per_request(make_guard):
    lookups = []
    g = make_guard(resolver=lambda h: lookups.append(h) or ["203.0.113.10"])
    before = len(lookups)
    g.request("GET", "/public")
    assert len(lookups) - before == 1


# --------------------------------------------------------------------------- #
# Real network stack: no socket is ever opened for a refused target
# --------------------------------------------------------------------------- #


@pytest.fixture
def no_sockets(monkeypatch):
    attempts: list = []

    def boom(*a, **kw):
        attempts.append(a)
        raise AssertionError(f"socket connect attempted: {a}")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setattr(socket.socket, "connect_ex", boom)
    return attempts


@pytest.mark.parametrize(
    "scope_kw,url,resolver_ips",
    [
        ({}, "http://evil.test/", None),
        ({}, "http://169.254.169.254/latest/meta-data/", None),
        ({"target": "http://169.254.169.254", "hostnames": ["169.254.169.254"]}, "/latest/meta-data/", ["169.254.169.254"]),
        ({}, "/", ["169.254.169.254"]),
    ],
)
def test_real_transport_opens_no_socket_for_refused_targets(audit, no_sockets, scope_kw, url, resolver_ips):
    scope = make_scope(**scope_kw)
    resolver = (lambda h: resolver_ips) if resolver_ips else fake_resolver()
    g = Guard(scope, audit, resolver=resolver)  # real httpx transport + pinned backend
    with pytest.raises(ScopeViolation):
        g.request("GET", url)
    assert no_sockets == []


class _Hello(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"hello from loopback"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_real_transport_end_to_end_on_scoped_loopback(audit, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")  # must be ignored (trust_env=False)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Hello)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        scope = make_scope(target=f"http://127.0.0.1:{port}", hostnames=["127.0.0.1"])
        g = Guard(scope, audit)
        r = g.request("GET", "/anything")
        assert r.status == 200 and r.text == "hello from loopback"
        with pytest.raises(MethodNotAllowed):
            g.request("DELETE", "/anything")
        g.close()
    finally:
        srv.shutdown()
