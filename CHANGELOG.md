# Changelog

vERA uses semantic versioning. The agent pack (`pack/manifest.json`) is versioned
separately (currently 0.3.0).

## 1.0.0 — M5

First presentable release (M5 owner-readable report; M6 API and console).

- Full assessment pipeline (CLI + voice front doors)
- Owner-readable Markdown report
- vera retest with fresh canary and exit-code-3 semantics
- Per-agent bearer tokens, HMAC-chained audit, IP-pinned guard
- `vera serve`: FastAPI API on 127.0.0.1:8787 with operator-token auth, SSE live
  trace of the audit chain, local HTML console (no CDN, no build step)
- Interactive mode for the CLI (stdin prompt per probe) and the API (confirm
  endpoint, fail-safe timeout → deny); voice stays allowlist-only
- Finding status (`open` / `fixed`), "Verified Fixed" report subsection, and the
  `finding_regression` audit event
- Cancellation of API runs with a "Partial assessment (cancelled)" report note
