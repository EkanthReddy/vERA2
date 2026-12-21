"""M6: the console is local, dependency-free and inserts target text as text."""

from __future__ import annotations

import re
from pathlib import Path

from fastapi.testclient import TestClient

from vera.api import WEB, create_app


def _client(tmp_path):
    return TestClient(create_app(reports_dir=tmp_path, scope_path=tmp_path / "s.json", tokens_path=tmp_path / "t.json"))


def test_index_has_login_runs_and_form(tmp_path):
    html = _client(tmp_path).get("/").text
    for needle in ('id="login"', 'id="token"', 'id="run-table"', 'id="assess-form"', 'name="target"', 'name="scope_path"',
                   'name="mode"', "<option>interactive</option>", 'name="engine"', "<option>scripted</option>",
                   'id="trace"', 'id="confirms"', "vERA Console", '/static/app.js', '/static/style.css'):
        assert needle in html, needle
    assert "Content-Security-Policy" in html and "script-src 'self'" in html


def test_assets_are_fully_local(tmp_path):
    c = _client(tmp_path)
    for name in ("app.js", "style.css"):
        r = c.get(f"/static/{name}")
        assert r.status_code == 200
        urls = re.findall(r"https?://[^\s'\"`)]+", r.text)
        assert all(re.match(r"https?://(127\.0\.0\.1|localhost)(:\d+)?", u) for u in urls), urls
    html = (WEB / "index.html").read_text()
    assert not re.findall(r"(?:src|href)=\"https?://", html)


def test_js_is_small_vanilla_and_text_only(tmp_path):
    js = (WEB / "app.js").read_text()
    assert len(js.splitlines()) < 300
    assert "innerHTML" not in js and "outerHTML" not in js and "insertAdjacentHTML" not in js and "eval(" not in js
    assert "textContent" in js
    assert "import " not in js and "require(" not in js  # no modules, no build step
    for path in ("/api/runs", "/api/assess", "/events", "/confirm", "/cancel", "/api/retest/", "report?format=md", "\"audit\"", "audit.jsonl"):
        assert path in js, path
    assert not (Path(WEB) / "package.json").exists()


def test_console_sends_its_own_security_headers(tmp_path):
    c = _client(tmp_path)
    for path in ("/", "/static/app.js", "/health"):
        h = c.get(path).headers
        assert "frame-ancestors 'none'" in h["content-security-policy"] and "script-src 'self'" in h["content-security-policy"]
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY" and h["referrer-policy"] == "no-referrer"
    assert c.get("/api/runs").headers["cache-control"] == "no-store"
