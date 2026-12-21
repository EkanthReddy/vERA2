"""M6: SSE = the audit trail, live. Replay, Last-Event-ID, heartbeat, close,
real-time delivery, CLI-started runs, redaction."""

from __future__ import annotations

import asyncio
import json
import threading
import time

import httpx
import pytest

from tests.api_support import parse_sse
from tests.conftest import TEST_AUDIT
from vera.audit import AuditTrail
from vera.sse import HEARTBEAT_S, SSE_HEADERS, event_stream, format_event, parse_last_event_id


def _trail(tmp_path, n=5, terminal=True):
    run = tmp_path / "run_sse_000001"
    run.mkdir(parents=True, exist_ok=True)
    a = AuditTrail(run / "audit.jsonl", key=TEST_AUDIT)
    a.record("scope_loaded", {"run_id": run.name})
    for i in range(n - 2):
        a.record("tool_call", {"tool": "confirm_reflection", "i": i})
    if terminal:
        a.record("run_completed", {"status": "complete"})
    return run, a


async def _collect(gen, limit=10_000, timeout=10.0):
    out = []

    async def go():
        async for chunk in gen:
            out.append(chunk.decode())
            if len(out) >= limit:
                return

    await asyncio.wait_for(go(), timeout)
    return out


def _events(chunks):
    return list(parse_sse(iter("".join(chunks).split("\n"))))


def test_format_and_headers():
    assert format_event("plan", {"b": 1, "a": 2}, 7) == b'event: plan\nid: 7\ndata: {"a":2,"b":1}\n\n'
    assert format_event("probe_request", {"x": 1}) == b'event: probe_request\ndata: {"x":1}\n\n'
    assert SSE_HEADERS["Cache-Control"] == "no-cache" and SSE_HEADERS["X-Accel-Buffering"] == "no"
    assert HEARTBEAT_S == 15.0
    assert parse_last_event_id("12") == 12 and parse_last_event_id("x") is None and parse_last_event_id(None) is None


def test_replay_from_seq_1_and_close_after_terminal(tmp_path):
    run, _ = _trail(tmp_path, n=6)
    evs = [e for e in _events(asyncio.run(_collect(event_stream(run, None, poll_s=0.01)))) if "event" in e]
    assert [e["id"] for e in evs] == [1, 2, 3, 4, 5, 6]
    assert evs[0]["event"] == "scope_loaded" and evs[-1]["event"] == "run_completed"  # and the generator ended


def test_last_event_id_resumes_from_n_plus_1(tmp_path):
    run, _ = _trail(tmp_path, n=6)
    evs = [e for e in _events(asyncio.run(_collect(event_stream(run, 3, poll_s=0.01)))) if "event" in e]
    assert [e["id"] for e in evs] == [4, 5, 6]


def test_heartbeat_when_idle(tmp_path):
    run, _ = _trail(tmp_path, n=3, terminal=False)

    async def go():
        t0 = time.monotonic()
        async for chunk in event_stream(run, 3, heartbeat_s=0.3, poll_s=0.05):
            if chunk == b": heartbeat\n\n":
                return time.monotonic() - t0

    took = asyncio.run(asyncio.wait_for(go(), 5))
    assert 0.25 <= took < 2.0


def test_live_event_arrives_within_1s(tmp_path):
    run, trail = _trail(tmp_path, n=3, terminal=False)
    arrivals = {}

    async def go():
        async for chunk in event_stream(run, None, poll_s=0.2):
            text = chunk.decode()
            if "event: plan" in text:
                arrivals["plan"] = time.monotonic()
            if "event: run_completed" in text:
                return

    def writer():
        time.sleep(0.5)  # well after the client connected and replayed
        arrivals["written"] = time.monotonic()
        trail.record("plan", {"hypotheses": ["vera_h_injection"]})
        time.sleep(0.3)
        trail.record("run_completed", {"status": "complete"})

    t = threading.Thread(target=writer)
    t.start()
    asyncio.run(asyncio.wait_for(go(), 10))
    t.join()
    assert arrivals["plan"] - arrivals["written"] < 1.0


def test_partial_lines_wait_for_newline(tmp_path):
    run = tmp_path / "run_sse_partial"
    run.mkdir()
    rec = {"seq": 1, "event": "scope_loaded", "payload": {"a": 1}}
    line = json.dumps(rec)
    (run / "audit.jsonl").write_text(line[:10])

    async def go():
        out = []
        agen = event_stream(run, None, poll_s=0.05)
        async for chunk in agen:
            out.append(chunk.decode())
            if len(out) == 1:  # banner; now complete the line + add a terminal record
                with (run / "audit.jsonl").open("a") as fh:
                    fh.write(line[10:] + "\n" + json.dumps({"seq": 2, "event": "run_failed", "payload": {}}) + "\n")
        return out

    evs = [e for e in _events(asyncio.run(asyncio.wait_for(go(), 5))) if "event" in e]
    assert [(e["event"], e["id"]) for e in evs] == [("scope_loaded", 1), ("run_failed", 2)]


def test_sse_redacts_even_an_unredacted_record(tmp_path):
    """The chain is redacted at write time; SSE re-checks. A raw line planted
    in the file (bypassing AuditTrail) still goes out redacted."""
    run = tmp_path / "run_sse_raw"
    run.mkdir()
    secret = "SNTNLsse77SecretValue"
    rows = [{"seq": 1, "event": "probe_call", "payload": {"request": f"GET /x\nAuthorization: Bearer {secret}",
                                                         "cookie": f"session={secret}"}},
            {"seq": 2, "event": "run_completed", "payload": {}}]
    (run / "audit.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    out = "".join(asyncio.run(_collect(event_stream(run, None, poll_s=0.01))))
    assert secret not in out and "<redacted>" in out


def test_probe_request_extra_events_have_no_id(tmp_path):
    run, _ = _trail(tmp_path, n=3, terminal=False)
    pending = [{"probe_id": "prb_1", "tool": "confirm_reflection"}]
    chunks = []

    async def go():
        async for chunk in event_stream(run, None, poll_s=0.01, extra=lambda: pending):
            chunks.append(chunk.decode())
            if "probe_request" in chunks[-1]:
                return

    asyncio.run(asyncio.wait_for(go(), 5))
    (ev,) = [e for e in _events(chunks) if e.get("event") == "probe_request"]
    assert "id" not in ev and ev["data"]["probe_id"] == "prb_1"


# --------------------------------------------------------------------------- #
# through the API (auth, Last-Event-ID header, CLI-started and API-started runs)
# --------------------------------------------------------------------------- #


@pytest.fixture(scope="module")
def live(tmp_path_factory):
    pytest.importorskip("openjarvis")
    from tests.api_support import running_api
    from tests.demo_support import demo_app, pipeline_env, write_demo_scope
    from vera.pipeline import run_assessment

    tmp = tmp_path_factory.mktemp("sse_api")
    with pipeline_env(), demo_app(tmp) as app:
        scope = write_demo_scope(tmp, int(app.base.rsplit(":", 1)[1]))
        cli_run = run_assessment(scope, app.base, engine="scripted", out_dir=tmp / "reports")  # CLI path, no API
        with running_api(tmp, scope, reports_dir=tmp / "reports") as api:
            api.cli_run = cli_run
            api.demo = app
            yield api


def _stream(api, run_id, headers=None):
    with httpx.Client(base_url=api.base, trust_env=False, timeout=30) as c, \
            c.stream("GET", f"/api/assess/{run_id}/events", headers={**api.h, **(headers or {})}) as r:
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        assert r.headers["cache-control"] == "no-cache" and r.headers["x-accel-buffering"] == "no"
        return [e for e in parse_sse(r.iter_lines()) if "event" in e]


def test_api_stream_replays_a_cli_started_run(live):
    from tests.demo_support import DEMO_SECRET
    from vera.audit import read_records

    rid = live.cli_run.run_id
    evs = _stream(live, rid)
    recs = read_records(live.cli_run.audit_path)
    assert [e["id"] for e in evs] == [r["seq"] for r in recs][: len(evs)]
    assert evs[0]["event"] == "scope_loaded" and evs[-1]["event"] == "run_completed"
    assert DEMO_SECRET not in json.dumps(evs)
    resumed = _stream(live, rid, {"Last-Event-ID": "200"})
    assert resumed[0]["id"] == 201 and resumed[-1]["event"] == "run_completed"


def test_api_stream_follows_an_api_started_run(live):
    rid = live.post("/api/assess", json={"target": live.demo.base}).json()["run_id"]
    evs = _stream(live, rid)  # connects immediately; the run folder may not exist yet
    names = [e["event"] for e in evs]
    assert names[0] == "scope_loaded" and names[-1] == "run_completed"
    assert {"plan", "agent_started", "probe_call", "candidate_emitted", "remediation_written"} <= set(names)
    assert [e["id"] for e in evs] == list(range(1, len(evs) + 1))


def test_api_stream_requires_auth(live):
    with httpx.Client(base_url=live.base, trust_env=False) as c:
        r = c.get(f"/api/assess/{live.cli_run.run_id}/events")
    assert r.status_code == 401
