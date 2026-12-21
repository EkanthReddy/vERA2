# vERA

**Proves it. Explains it. Never weaponizes it.**

vERA is a local-first, autonomous security assessor that plugs into OpenJarvis. It
discovers vulnerabilities in an application you are authorised to test, proves each
one with a non-destructive confirmation probe, independently re-verifies it, and writes
remediation guidance the application owner can act on. It never performs exploitation.

## Safety invariants (enforced in code)

1. **Scope at the wire.** Every outbound request is checked against `vera.scope.json`
   inside the probe server before it leaves the process. Link-local, loopback (unless
   scoped) and cloud-metadata targets are refused.
2. **Non-destructive by default.** Only GET/HEAD/OPTIONS. POST only on routes listed in
   `allowed_write_routes`. PUT/PATCH/DELETE are always refused.
3. **Role separation.** Only `vera_h_*` agents emit candidates; only `vera_verifier`
   re-runs probes; the orchestrator never calls a probe tool. Each agent has its own
   MCP endpoint and bearer token; a token opens only its own agent's endpoint.
4. **Untrusted target content.** Responses are wrapped as untrusted data and can never
   change scope, objectives or tool selection.
5. **Secrets.** Credentials are encrypted at rest (`VERA_SECRET_KEY`); tokens, cookies,
   Authorization headers and PII are redacted from evidence and logs.
6. **Audit.** Every decision, tool call, request and response goes to an append-only,
   HMAC-chained JSONL trace (`VERA_AUDIT_KEY`), with the agent's `token_id` (never the
   token) on every probe call.

## Two front doors, CLI canonical

Both front doors call the same `vera.pipeline.run_assessment`, so they share the probe,
role permissions, per-agent tokens, audit chain, findings and coverage-ledger format.

- **CLI (canonical):** `vera assess --target <url> --scope vera.scope.json` runs the
  whole pack: plan → map → hypotheses → independent re-test of **every** candidate →
  remediation. It uses OpenJarvis agent classes as its LLM runtime, but needs no
  OpenJarvis server, no `vera jarvis` and no voice. It starts its own probe on an
  ephemeral `127.0.0.1` port with run-scoped tokens held in memory only. If OpenJarvis
  is not installed it says so and exits 2. `vera assess --dry-run` checks scope and pack
  and shows the endpoints and permissions it would use. It sends nothing, needs no
  tokens and works without OpenJarvis.
- **OpenJarvis:** `vera jarvis "run a security check on http://127.0.0.1:5005"` drives
  the same pipeline through an OpenJarvis agent with three bridge tools
  (`vera_start_assessment`, `vera_latest_findings`, `vera_explain`). It produces the
  same `findings.json` as `vera assess` (`tests/test_pipeline_voice.py`). It cannot
  bypass consent, scope, role separation, authentication, redaction or audit, and the
  target must be the one in the operator's manifest.
  `vera jarvis` takes **text**. Voice input is an OpenJarvis feature: OpenJarvis'
  speech-to-text turns speech into the same text command in front of this.

```bash
vera assess --target http://127.0.0.1:5005 --scope vera.scope.json   # [--mode allowlist|interactive] [--out DIR]
vera assess ... --real-model --model qwen3:8b                         # OpenJarvis + local Ollama (OLLAMA_HOST)
vera jarvis "run a security check on http://127.0.0.1:5005" --scope vera.scope.json
vera jarvis "what did it find?"
vera jarvis "explain VERA-XSS-REFLECT-001"
```

Each run writes `vera-reports/<run_id>/`:

| File | Contents |
|---|---|
| `findings.json` | header (target, run id, manifest SHA-256, `audit_path`, `audit_run_id`, audit record count + last hash), `findings` (confirmed), `hardening`, `unverified` (re-test failed), `notes` (D10) |
| `coverage.json` | ledger: `tested`, `blocked` (specific refusal codes), `unknown`, `requests_sent`, `duration_s`, `budget_exhausted`, `js_rendering`, audit records + last hash |
| `audit.jsonl` + `trace.head.json` | the run's HMAC chain; `vera audit verify vera-reports/<run_id>/audit.jsonl` |
| `report.md` | the owner-readable vERA Report (see below); regenerate any time with `vera report` |

**`--mode`.** `allowlist` (default) runs every probe the playbook or model chooses,
within scope. `interactive` asks the operator before **every confirming probe** (the
five `confirm_*` tools) and sends nothing until the operator answers:

```text
Probe confirm_reflection GET /search (param=q) — allow? [y/N]
```

- Only `y` / `yes` allows. Blank, EOF, anything else, or no answer within
  `--interactive-timeout` (default `$VERA_INTERACTIVE_TIMEOUT` or 60 s) denies.
- A denied probe never runs. It is audited as `probe_denied_by_operator` (with the
  decision: deny / timeout / cancelled) and appears in the ledger's `blocked` list
  with code `operator_denied`. It is never counted as tested.
- Not asked: the mapper's read-only crawl, and the verifier's `independent_retest` of a
  probe the operator already allowed.

**Voice is allowlist-only.** `vera jarvis` refuses `--mode interactive`, and the
pipeline refuses interactive mode for the voice front door. Interactive confirmation
exists only for a human at the CLI or the API.

Finding ids are `VERA-<CLASS>-<nnn>` (`SQLI`, `XSS-REFLECT`, `AUTHZ`, `LOGIC`, `CONFIG`,
`TRAVERSAL`; `INJECTION` for server-side evaluation), numbered per class. Only
candidates stored by the probe's confirm tools can become findings. A model cannot
invent one. The pipeline re-tests through the verifier's own endpoint any id the
verifier agent skipped (`verifier_enforced` in the audit). A missing or invalid
remediation from the explainer falls back to a class template (`explainer_fallback`).
If the orchestrator's plan leaves out a hypothesis that the surface suggests, the
pipeline logs `plan_mismatch` and does not override the plan.

### Engines: CI vs real model

| Engine | Flag | Used by |
|---|---|---|
| scripted | `--engine scripted` (hidden from `--help`) | CI and `make demo-scripted`. A deterministic stand-in "model" driving the same OpenJarvis agents, MCP endpoints, tokens and audit chain. Exact findings are asserted. |
| OpenJarvis, configured local engine | default | your OpenJarvis `engine.default`, only if it is local. Hosted engines (`cloud`, `litellm`, `nim`) and any engine URL that isn't loopback are refused. OpenJarvis' all-engine discovery is not used, because it would health-check hosted APIs. |
| OpenJarvis + Ollama | `--real-model [--model qwen3:8b]` | `make demo`, `make test-real-model`. Only structural properties are asserted (≥3 confirmed, VERA ids, verifier on every candidate, non-empty tested + blocked, zero out-of-scope requests). Real models are not deterministic. |

`@pytest.mark.real_model` tests are deselected unless `VERA_RUN_REAL_MODEL=1`. They use
`OLLAMA_HOST` (default `http://127.0.0.1:11434`) and `qwen3:8b`, and are **skipped**,
not failed, when Ollama is unreachable or the model is not pulled. CI runs the scripted
engine only. Run the real-model job nightly or by hand on a machine with Ollama:

### Real-model demo

```bash
ollama serve &              # OLLAMA_HOST defaults to http://127.0.0.1:11434
ollama pull qwen3:8b
make demo                   # demo app + vera assess --real-model, then stops the app
make test-real-model        # checks Ollama first, then VERA_RUN_REAL_MODEL=1 pytest -m real_model
```

`make test-real-model` exits 2 with "Ollama not reachable at …" when Ollama is not
running. It does not report a silent pass of skipped tests.

## Demo

> **examples/demo-vuln-app is DELIBERATELY VULNERABLE. Do not deploy. Do not expose
> beyond 127.0.0.1.**

```bash
pip install -e ".[jarvis,demo]"
make demo-scripted   # demo app + vera assess --engine scripted (no model needed)
make demo            # demo app + vera assess --real-model (needs `ollama serve` + qwen3:8b)
```

Both targets start the demo app on `127.0.0.1:5005`, run one assessment with the demo
scope (encrypted with the **published demo keys** in
`examples/demo-vuln-app/demo-keys.env`; never reuse them), print the findings table and
coverage summary, and stop the app. Expected with the scripted engine:
`VERA-XSS-REFLECT-001`, `VERA-SQLI-001`, `VERA-TRAVERSAL-001`, `VERA-AUTHZ-001`, and
`VERA-CONFIG-001..003` (missing CSP / X-Content-Type-Options / X-Frame-Options,
Hardening). `/debug`'s demo API key never appears in any audit record, tool return or
output file.

## Report and retest

### `vera report`: offline

```bash
vera report                                   # latest run in vera-reports/ -> report.md next to it
vera report --from vera-reports/<run>/findings.json [--coverage .../coverage.json] [--format md|json] [--out DIR]
```

`vera report` reads only `findings.json` and `coverage.json`. It needs no probe, no
target, no OpenJarvis and no keys, so you can regenerate the report on any machine from
the two files. The same inputs always render the same report, apart from its
`Generated at` line. Exit 0, or 2 for missing or invalid files. `--format json` writes
`report.json`: the same sections as keys (`summary`, `coverage_ledger`,
`confirmed_findings`, `finding_details`, `hardening`, `hardening_notes`,
`appendix_unverified`).

The report's sections, always in this order:

1. **Summary.** Target, operator, date, vERA version, mode, run, manifest SHA-256,
   audit path / run / record count / last hash, JS rendering (+ caveat), and counts by
   severity.
2. **Coverage Ledger.** Tested (first 10), blocked (reason / target / code), unknown,
   requests, duration, budget, audit.
3. **Confirmed Findings.** A table of confirmed findings only. Never Hardening, never
   unverified.
4. **Finding Details.** Per finding: What is wrong, Why this severity, Evidence
   (redacted, fenced), What to change (+ example fix), How to verify the fix
   (+ retest command).
5. **Hardening Recommendations.** Hardening items only, plus observations that are not
   findings (D10).
6. **Appendix — Unverified Candidates.** Anything not independently re-verified.

Every value is redacted again before rendering. Target text stays inside fenced code
blocks and prose is HTML-escaped, so a hostile page cannot add markup or forge a
section. The templates are `vera/report/templates/*.md.tmpl` (stdlib
`string.Template`, variables documented at the top of each file), so wording can be
edited locally.

### `vera retest`: live

```bash
vera retest VERA-XSS-REFLECT-001 [--from vera-reports/<run>/findings.json] [--scope vera.scope.json]
```

Re-sends **only** that finding's confirming probe:
1. It reconstructs the probe from the run's own audit chain, which is verified first.
   If the probe in `findings.json` differs from the chain's, the retest is refused.
2. It requires the same scope manifest (same SHA-256) the run used.
3. It starts an ephemeral probe on 127.0.0.1 with one in-memory `vera_verifier` token.
4. It calls `independent_retest` in a fresh session. A reflection finding gets a fresh
   random canary that never appeared in the original run.
5. It appends `retest_started` and `retest` (finding id, token id, outcome, canary) to
   the same chain.
6. It updates only that finding's `evidence.reverified` and `reverify_observation` in
   `findings.json`, then re-renders `report.md`.

| Exit | Meaning |
|---|---|
| 0 | reproduced: the problem is still there |
| 3 | not reproduced: what you expect after applying the fix |
| 2 | the retest could not run (unknown id, missing keys or audit, changed scope, probe refused) |

It needs the keys, the target and the scope manifest. Unlike `vera report`, it is not
offline.

vERA is **Python-only by design**: one language for the probe, guard, CLI and the
OpenJarvis integration. There is no Go port.

## API and console: `vera serve`

```bash
vera token issue --role operator              # prints `export VERA_TOKEN_OPERATOR='…'` once; only the hash is stored
vera serve                                    # http://127.0.0.1:8787 (loopback only by default)
vera serve --engine scripted --scope vera.scope.json --interactive-timeout 60 --reports vera-reports
```

The API is a **separate server with a separate credential**. `/api/*` needs
`Authorization: Bearer <operator token>`. An agent token gets 403, and a missing,
unknown or revoked token gets 401. Each assessment the API starts brings up its own
ephemeral MCP probe on 127.0.0.1, with per-agent in-memory tokens, exactly like
`vera assess`. An operator token opens nothing on the probe. The two servers are never
merged.

**TLS.** `vera serve --host 0.0.0.0` (or any non-loopback address) prints a warning:
put the API behind a TLS terminator (nginx, caddy). Otherwise the operator token
crosses the network in cleartext.

| Method | Path | Auth | Returns |
|---|---|---|---|
| GET | `/health` | none | `{ok, version}` |
| GET | `/` , `/static/*` | none | the console (HTML/JS/CSS, all local) |
| GET | `/api/runs` | operator | `[{run_id, target, date, status, findings_total, confirmed, hardening, unverified, duration_s}]` |
| GET | `/api/runs/{run_id}` | operator | `{findings, coverage, report_meta}` |
| GET | `/api/runs/{run_id}/report?format=md\|json` | operator | the report (rendered offline from the JSON) |
| GET | `/api/runs/{run_id}/coverage` | operator | coverage.json |
| GET | `/api/runs/{run_id}/audit` | operator | audit.jsonl (download) |
| POST | `/api/assess` | operator | body `{target, scope_path?, mode, engine?, real_model}` → 202 `{run_id, status, warning?}` |
| GET | `/api/assess/{run_id}/status` | operator | `{status: running\|complete\|cancelled\|error, phase, probes_done, probes_total, started_at, pending_probes?}` |
| GET | `/api/assess/{run_id}/events` | operator | SSE live trace (below) |
| POST | `/api/assess/{run_id}/confirm` | operator | `{probe_id, decision: allow\|deny, reason?}` → `{ok, probe_id, decision_recorded}`; 404 unknown, 409 already decided |
| POST | `/api/assess/{run_id}/cancel` | operator | `{ok, cancelled_at}`; 409 if not running |
| POST | `/api/retest/{finding_id}` | operator | `{run_id?}` → `{reverified, reverify_observation, exit_code: 0\|3, status}`; errors carry `detail.exit_code = 2` |

Errors are `{"error": "<code>", "message": "<human>", "detail"?}` with codes 400, 401,
403, 404, 409, 422 and 500. Messages are redacted, and validation errors never echo
input values.

**SSE live trace.** `/api/assess/{run_id}/events` tails the run's `audit.jsonl`:
- `event:` is the audit event, `id:` its seq, and `data:` its (redacted) payload.
- It replays from seq 1, or resumes from `Last-Event-ID` + 1.
- It sends `: heartbeat` every 15 s and closes after `run_completed` (or `run_failed`).
- It works for API runs and CLI runs alike.
- Interactive `probe_request` events are the one exception. They are *requests*, not
  decisions, so they are not written to the HMAC chain. The stream takes them from the
  API's in-memory pending list, sends them without an `id:` (so `Last-Event-ID` keeps
  tracking the chain), and re-sends them on reconnect while they are still pending.
  The decisions are audited.

```bash
H="Authorization: Bearer $VERA_TOKEN_OPERATOR"
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"target":"http://127.0.0.1:5005","mode":"interactive"}' http://127.0.0.1:8787/api/assess
curl -sN -H "$H" http://127.0.0.1:8787/api/assess/<run_id>/events            # watch; probe_request events appear
curl -s -H "$H" -H 'Content-Type: application/json' -d '{"probe_id":"prb_…","decision":"allow"}' http://127.0.0.1:8787/api/assess/<run_id>/confirm
```

**Interactive over the API.** Each pending probe waits until its `expires_at`
(`--interactive-timeout`, default 60 s). No decision by then means deny. Runs never
share confirmation queues: a probe id is only known to its own run.

**Cancel.** `POST /api/assess/{run_id}/cancel` records `cancel_requested`. In-flight
probes finish, no new confirming probe or crawl starts, pending confirmations resolve
as denied (`cancelled`), and the remaining hypothesis agents are skipped
(`hypotheses_skipped`). The verifier still re-tests every candidate already found,
because nothing is ever reported as confirmed without it. The report is marked
**Partial assessment (cancelled)** (`header.run_status = "cancelled"`).

**Concurrency.** Several runs may run at once, each with its own probe, tokens and
audit chain. A second run against a target that is already being assessed gets a
`warning` in the response but is allowed.

**Console tour** (`http://127.0.0.1:8787/`):
1. Paste the operator token. It is kept in this browser's localStorage, so use the
   console on a machine you trust.
2. The run list shows every run in `vera-reports/`.
3. Click a run to see its metadata, the live trace (SSE through `fetch`, because
   `EventSource` cannot send the Authorization header), Allow/Deny cards for pending
   interactive probes, findings with their status, a Retest button per finding, the
   coverage summary, and report.md / audit.jsonl downloads.
4. The "New assessment" form posts to `/api/assess`.

It is vanilla JS with no dependencies, no build step and no CDN, under a strict
same-origin Content-Security-Policy. Target text is only ever inserted as text.

## Finding status

`vera retest` that does not reproduce a finding sets `status: "fixed"` and
`fixed_at` / `fixed_by_retest_at`. The finding stays in the Confirmed Findings table
(Status column) and moves from the main Finding Details to the **Verified Fixed**
subsection at the end of that section. If a later retest reproduces it, it goes back to
`open` and the audit gets `finding_regression`. The Summary shows
`Confirmed: N (open: X, fixed: Y)`.

## Running with OpenJarvis

```bash
pip install -e ".[jarvis]"                  # agent runtime for full runs; dry runs never need it
vera pack validate
vera pack install --openjarvis-dir ~/.openjarvis   # copies agents + skills, merges [tools.mcp]
vera token issue --role vera_orchestrator   # repeat per agent; each token is printed once
vera token issue --role vera_h_injection --ttl 24h
vera-probe --scope vera.scope.json          # standalone probe: loopback only; refuses without tokens
vera jarvis-run ...                         # the OpenJarvis CLI itself, with token_env support
```

**Token per agent, via environment variables.** `config.toml` lists one MCP server per
agent (`/mcp/<agent>`) with a `token_env` such as `VERA_TOKEN_H_INJECTION`; the token
itself is never written to config, and `~/.vera/tokens.json` (0600) stores only SHA-256
hashes. So the raw tokens cannot be recovered from disk: export each one when you issue
it (`vera token issue` prints the `export` line), or keep them in your secrets manager
and export them before launch. OpenJarvis 1.0.4 itself reads only a literal `token`
field, so launch it through the wrapper `vera jarvis-run ...`, which fills each server's
token from its `token_env` in memory. `vera token list` / `vera token revoke <id>`
manage tokens; a revoked token is refused on its next request. (`vera assess` and
`vera jarvis "<command>"` do not use these long-lived tokens. Each run issues its own
in-memory tokens for its own probe.)

**`VERA_DEV_NO_AUTH=1` is test-only.** It disables agent authentication (audited as
`token_id="dev-bypass"`) and the probe refuses to start with it unless
`VERA_ENV=development`.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
export VERA_SECRET_KEY=... VERA_AUDIT_KEY=...   # `vera keygen` (M2)
pip install -e ".[jarvis,demo,api]"   # agent runtime + demo app + API (pipeline, e2e and API tests)
pytest                             # scripted engine; real_model tests deselected
vera-probe --scope vera.scope.json
```

## Status

| Milestone | Scope | State |
|---|---|---|
| M0 | Scaffold, contracts | done |
| M1 | Guard + Probe (MCP on 127.0.0.1:8765, per-agent `/mcp/<agent>`) — revised to combined spec | done (gate M1) |
| M2 | Scope encryption, redaction, HMAC audit, keygen/scope init/audit CLI | done (gate M2) |
| M3 | Agent pack + skills, per-agent tokens and URLs, pack validate/install, assess --dry-run, e2e safety proofs | done (gate M3) |
| M4 | Pipeline (both front doors) + verifier + explainer + demo app, scripted + real-model engines | done (gate M4) |
| M5 | Report builder + templates, `vera report` (offline), `vera retest` (live) | done (gate M5) |
| M6 | `vera serve` API + SSE + console, interactive mode (CLI/API), cancel, finding status, v1.0.0 | done (gate M6) |
