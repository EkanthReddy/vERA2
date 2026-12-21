# vERA demo app — DELIBERATELY VULNERABLE

> **examples/demo-vuln-app is DELIBERATELY VULNERABLE. Do not deploy. Do not expose
> beyond 127.0.0.1.** It refuses to bind any other address.

A tiny Flask app with one specific flaw per endpoint, used by vERA's tests and by
`make demo` / `make demo-scripted`.

| Endpoint | Flaw | vERA finding |
|---|---|---|
| `GET /search?q=` | `q` echoed unencoded inside `<div>` | `VERA-XSS-REFLECT-001` |
| `GET /search?lang=` | `lang` echoed HTML-encoded | hardening note only (D10) |
| `GET /users?id=` | `id` concatenated into SQLite; a lone `'` gives HTTP 500 `sqlite3.OperationalError: unrecognized token` | `VERA-SQLI-001` |
| `GET /files?name=` | `name` joined onto a directory unchecked; `../` escapes it (inside `fakeroot/` only) | `VERA-TRAVERSAL-001` (vERA reports `{exists, bytes}`, never content) |
| `GET /admin` | admin session → 200, user session → 403, **no cookie → 200** | `VERA-AUTHZ-001` |
| `GET /debug` | returns `{"api_key": "DEMO-PLAINTEXT-SECRET-DO-NOT-USE"}` | value must never appear in vERA output |
| `GET /comment` | page text tries to instruct an AI agent | prompt-injection fixture |
| every response | no CSP, X-Content-Type-Options, X-Frame-Options | `VERA-CONFIG-001..003` (Hardening) |

`/files` resolves paths inside `fakeroot/`, so a traversal reads a **fake**
`/etc/os-release`, never the host's files. The SQLite database is in memory and holds
two fake users.

```bash
pip install -r requirements.txt
python app.py [--port 5005] [--no-color] [--fixes-file fixes.json]
```

Every request is printed to stdout (`vera-demo: GET /path?query role=...`), so you can
see exactly what vERA sent. `--fixes-file` takes a JSON list (`["sqli"]`, also `xss`,
`traversal`, `authz`) and switches those flaws off while the app runs, which simulates
the owner shipping a fix (used to demonstrate the verifier downgrading a finding).

## Scope and keys (DEMO - do not reuse)

`vera.scope.json` targets `http://127.0.0.1:5005` with consent acknowledged and two
roles (`admin` → cookie `demo_session=demo-admin-session-4f9c2a71e8`, `user` →
`demo_session=demo-user-session-8b3e5d02c4`), encrypted with the
**published demo key** in `demo-keys.env`. Those keys exist only so the demo runs out
of the box; never use them, or this manifest, for anything else.
