"""vERA command-line interface.

  vera keygen [--out ~/.vera/keys.json] [--force]
  vera scope init [--from-file PATH] [--out vera.scope.json] [--force]
  vera audit verify PATH
  vera audit export --since ISO8601 [--trace PATH] [--out PATH]
  vera token issue --role AGENT [--ttl 24h] | revoke TOKEN_ID | list
  vera pack validate [--pack DIR]
  vera pack install [--pack DIR] [--openjarvis-dir DIR] [--openjarvis-config PATH] [--force]
  vera assess --target URL --scope PATH --dry-run
  vera jarvis [ARGS...]          OpenJarvis (voice) front door with token_env support
  vera report | retest | status   (later milestones)

Commands whose milestone has not landed yet exit with code 2 and say so —
they never pretend to have done work.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

import typer

from vera import PRODUCT, TAGLINE, __version__
from vera import redact as R
from vera.audit import AuditError, export_lines, read_records, verify
from vera.contracts import JS_RENDERING_AVAILABLE, ScopeManifest, js_caveat
from vera.keys import AUDIT_KEY_ENV, DEFAULT_KEYS_PATH, SECRET_KEY_ENV, MissingKey, key_id, load_key, new_key_b64, write_keys_file
from vera.scope import ScopeError, encrypt_auth, parse_manifest, write_manifest

CONSENT_PHRASE = "I have authorization to test this target"
DEFAULT_TRACE = "./vera-audit/trace.jsonl"

app = typer.Typer(name="vera", help=f"{PRODUCT} — {TAGLINE}", no_args_is_help=True, add_completion=False)
scope_app = typer.Typer(help="Create and inspect the scope manifest (vera.scope.json).", no_args_is_help=True)
pack_app = typer.Typer(help="Manage the vERA Pack for OpenJarvis.", no_args_is_help=True)
audit_app = typer.Typer(help="Verify and export the HMAC-chained audit trace.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")
app.add_typer(pack_app, name="pack")
app.add_typer(audit_app, name="audit")
token_app = typer.Typer(help="Issue, list and revoke per-agent bearer tokens for the probe server.", no_args_is_help=True)
app.add_typer(token_app, name="token")


def _pending(milestone: str) -> None:
    typer.secho(f"Not implemented yet (lands in {milestone}).", fg=typer.colors.YELLOW, err=True)
    raise typer.Exit(code=2)


def _fail(msg: str, code: int = 2) -> None:
    typer.secho(msg, fg=typer.colors.RED, err=True)
    raise typer.Exit(code=code)


def _version_cb(value: bool) -> None:
    if value:
        typer.echo(f"{PRODUCT} {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(None, "--version", callback=_version_cb, is_eager=True, help="Show version and exit."),
) -> None:
    """vERA discovers, proves and explains vulnerabilities. It never exploits them."""


# --------------------------------------------------------------------------- #
# keygen (D2)
# --------------------------------------------------------------------------- #


@app.command()
def keygen(
    out: Path = typer.Option(DEFAULT_KEYS_PATH, "--out", help="Where to write the keys file (mode 0600)."),
    force: bool = typer.Option(False, "--force", help="Replace an existing keys file. The old keys are not printed."),
) -> None:
    """Generate VERA_SECRET_KEY and VERA_AUDIT_KEY."""
    path = out.expanduser()
    if path.exists() and not force:
        _fail(f"{path} already exists; refusing to overwrite (use --force to replace it — the old keys will not be shown)")
    secret_b64, audit_b64 = new_key_b64(), new_key_b64()  # the old file is never read
    write_keys_file(path, secret_b64, audit_b64, force=force)
    typer.echo(f"Wrote {path} (mode 0600).")
    typer.echo(f"{SECRET_KEY_ENV}={secret_b64}")
    typer.echo(f"{AUDIT_KEY_ENV}={audit_b64}")
    typer.echo("")
    typer.echo("# add to your shell:")
    typer.echo(f"export {SECRET_KEY_ENV}='{secret_b64}'")
    typer.echo(f"export {AUDIT_KEY_ENV}='{audit_b64}'")
    if force:
        typer.secho("Note: manifests encrypted with the previous VERA_SECRET_KEY can no longer be decrypted; "
                    "audit traces signed with the previous VERA_AUDIT_KEY can no longer be verified.", fg=typer.colors.YELLOW, err=True)


# --------------------------------------------------------------------------- #
# scope init (D5, D6, D7)
# --------------------------------------------------------------------------- #


def _split(value: str) -> list[str]:
    value = (value or "").strip()
    if value.lower() in ("", "none"):
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def _prompt_roles() -> dict[str, dict[str, Any]]:
    roles: dict[str, dict[str, Any]] = {}
    while typer.confirm("Add an auth role (credentials are encrypted before writing)?", default=False):
        name = typer.prompt("  role name").strip()
        cookie = typer.prompt("  Cookie header value (blank for none)", default="", show_default=False, hide_input=True)
        cred: dict[str, Any] = {}
        if cookie:
            cred["cookie"] = cookie
        hname = typer.prompt("  extra header name, e.g. Authorization (blank for none)", default="", show_default=False).strip()
        if hname:
            cred["header"] = {hname: typer.prompt(f"  {hname} value", hide_input=True)}
        if not cred:
            typer.secho("  a role needs a cookie or a header; skipped", fg=typer.colors.YELLOW)
            continue
        roles[name] = cred
    return roles


@scope_app.command("init")
def scope_init(
    out: Path = typer.Option(Path("vera.scope.json"), "--out", help="Where to write the manifest."),
    from_file: Optional[Path] = typer.Option(None, "--from-file", help="Draft JSON supplying the answers (auth may be plaintext; it is encrypted). Consent is still typed."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing manifest."),
) -> None:
    """Create vera.scope.json. Requires typing the consent statement exactly."""
    if out.exists() and not force:
        _fail(f"{out} already exists; refusing to overwrite (use --force)")
    try:
        key = load_key(SECRET_KEY_ENV)
    except MissingKey as e:
        _fail(str(e))

    if from_file is not None:
        try:
            draft = json.loads(from_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            _fail(f"cannot read {from_file}: {e}")
        if not isinstance(draft, dict):
            _fail("draft must be a JSON object")
        draft.pop("consent_ack", None)  # consent is never taken from a file
        roles = draft.pop("auth", None) or {}
        if isinstance(roles, dict) and "ciphertext" in roles:
            _fail("--from-file expects plaintext roles to encrypt; this draft already has encrypted auth")
        fields = draft
    else:
        target = typer.prompt("Target base URL (e.g. https://app.example.com)").strip()
        host = (urlsplit(target).hostname or "").lower()
        fields = {
            "target": target,
            "hostnames": _split(typer.prompt("Hostnames in scope (comma-separated)", default=host)),
            "allowed_paths": _split(typer.prompt("Allowed paths (globs, comma-separated)", default="/**")) or ["/**"],
            "excluded_paths": _split(typer.prompt("Excluded paths (comma-separated; type 'none' to leave empty)", default="none")),
            "allowed_write_routes": _split(typer.prompt("Routes allowed to receive POST (comma-separated; type 'none' to leave empty)", default="none")),
            "rate_limit_rps": typer.prompt("Rate limit (requests/second)", default=2.0, type=float),
            "max_requests": typer.prompt("Max requests per run", default=2000, type=int),
            "operator": typer.prompt("Operator name").strip(),
        }
        roles = _prompt_roles()
        while True:
            js = typer.prompt("JS rendering (disabled | enabled-unpinned-caveat)", default="disabled").strip()
            if js in JS_RENDERING_AVAILABLE:
                break
            typer.echo(f"  choose one of: {', '.join(sorted(JS_RENDERING_AVAILABLE))}", err=True)
        fields["js_rendering"] = js

    typer.echo("")
    typer.echo(f"To confirm you are authorised to test {fields.get('target')}, type exactly:\n  {CONSENT_PHRASE}")
    typed = typer.prompt("Consent", default="", show_default=False)
    if typed.strip() != CONSENT_PHRASE:
        _fail("consent statement did not match; nothing written")

    data = {**fields, "consent_ack": True}
    if roles:
        try:
            data["auth"] = encrypt_auth(roles, key).model_dump()
        except (ScopeError, ValueError) as e:
            _fail(f"invalid auth roles: {e}")
    data.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    try:
        manifest = parse_manifest(data)
        sha = write_manifest(manifest, out, force=force)
    except ScopeError as e:
        _fail(f"manifest invalid: {e.reason}")
    except FileExistsError:
        _fail(f"{out} already exists; refusing to overwrite (use --force)")
    typer.echo(f"Wrote {out}")
    typer.echo(f"manifest_sha256: {sha}")
    typer.echo(f"key_id: {key_id(key)}")
    if from_file is not None and roles:
        typer.secho(f"Note: {from_file} still contains plaintext credentials; delete it when done.", fg=typer.colors.YELLOW, err=True)


# --------------------------------------------------------------------------- #
# audit verify / export (D3)
# --------------------------------------------------------------------------- #


def _audit_key() -> bytes:
    try:
        return load_key(AUDIT_KEY_ENV)
    except MissingKey as e:
        _fail(str(e))
    raise AssertionError  # pragma: no cover


@audit_app.command("verify")
def audit_verify(path: Path = typer.Argument(..., help="trace.jsonl (its trace.head.json must sit beside it)")) -> None:
    """Recompute every HMAC, check the chain and the head file. Exit 0 ok, 2 on failure."""
    res = verify(path, key=_audit_key())
    if res["ok"]:
        typer.echo(f"OK: {res['records']} records; last hash {res['last_hash']}")
        return
    seq = res["first_bad_seq"]
    _fail(f"FAILED at seq {seq if seq is not None else '-'}: {res['reason']} ({res['records']} records verified before the failure)")


@audit_app.command("export")
def audit_export(
    since: str = typer.Option(..., "--since", help="ISO 8601 timestamp; records at or after it are exported."),
    trace: Path = typer.Option(Path(DEFAULT_TRACE), "--trace", help="trace.jsonl to export from."),
    out: Optional[Path] = typer.Option(None, "--out", help="Output file (default: stdout)."),
) -> None:
    """Export already-redacted records after verifying the whole chain.

    The first line is export_meta (run_id, scope_sha256, js_rendering, since,
    exported_at). Record 1 (scope_loaded) is always included for provenance.
    """
    try:
        cutoff = datetime.fromisoformat(since.replace("Z", "+00:00"))
    except ValueError:
        _fail(f"--since is not an ISO 8601 timestamp: {since!r}")
    try:
        lines = export_lines(trace, cutoff, key=_audit_key())
    except AuditError as e:
        _fail(f"refusing to export: {e}")
    text = "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in lines)
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")
        n = sum(1 for r in lines if "seq" in r)
        typer.echo(f"Exported {n} records (+ export_meta) to {out}", err=True)


# --------------------------------------------------------------------------- #
# token (M3)
# --------------------------------------------------------------------------- #

_TOKENS_OPT = typer.Option(None, "--tokens-file", help="Token hash store (default $VERA_TOKENS_FILE or ~/.vera/tokens.json).")


def _store(path: Optional[Path]) -> Any:
    from vera.tokens import TokenError, TokenStore

    try:
        return TokenStore(path)
    except TokenError as e:
        _fail(str(e))


@token_app.command("issue")
def token_issue(
    role: str = typer.Option(..., "--role", help="Agent role (e.g. vera_verifier) or `operator` for the API (vera serve)."),
    ttl: Optional[str] = typer.Option(None, "--ttl", help="Lifetime such as 24h, 30m, 7d (default: no expiry)."),
    tokens_file: Optional[Path] = _TOKENS_OPT,
) -> None:
    """Issue a bearer token for one agent. It is printed once; only its hash is kept."""
    from vera.tokens import TokenError, env_var_for, parse_ttl

    store = _store(tokens_file)
    try:
        token, rec = store.issue(role, parse_ttl(ttl) if ttl else None)
    except TokenError as e:
        _fail(str(e))
    var = env_var_for(role)
    typer.echo(f"Issued {rec.token_id} for {rec.role} (expires: {rec.expires_at or 'never'}).")
    typer.echo(f"The token is shown once, below; only its SHA-256 is stored in {store.path}.")
    typer.echo("# add to the environment OpenJarvis (`vera jarvis`) or `vera assess` runs in:")
    typer.echo(f"export {var}='{token}'")


@token_app.command("revoke")
def token_revoke(token_id: str = typer.Argument(..., help="e.g. tok_1a2b3c4d"), tokens_file: Optional[Path] = _TOKENS_OPT) -> None:
    """Revoke a token. A running probe refuses it on the next request."""
    from vera.tokens import TokenError

    store = _store(tokens_file)
    try:
        rec = store.revoke(token_id)
    except TokenError as e:
        _fail(str(e))
    typer.echo(f"Revoked {rec.token_id} ({rec.role}) at {rec.revoked_at}.")


@token_app.command("list")
def token_list(tokens_file: Optional[Path] = _TOKENS_OPT) -> None:
    """List tokens (ids, roles, dates, status — never the token)."""
    store = _store(tokens_file)
    recs = store.records()
    if not recs:
        typer.echo(f"No tokens in {store.path}. Issue one with `vera token issue --role <agent>`.")
        return
    typer.echo(f"{'TOKEN_ID':<14} {'ROLE':<18} {'CREATED':<26} {'EXPIRES':<26} STATUS")
    for r in recs:
        typer.echo(f"{r.token_id:<14} {r.role:<18} {r.created_at:<26} {(r.expires_at or '-'):<26} {r.status()}")


# --------------------------------------------------------------------------- #
# pack (M3)
# --------------------------------------------------------------------------- #

_PACK_OPT = typer.Option(None, "--pack", help="Pack directory (default: the bundled vERA pack, or $VERA_PACK_DIR).")


@pack_app.command("validate")
def pack_validate(pack: Optional[Path] = _PACK_OPT) -> None:
    """Check manifest.json, every agent YAML and every SKILL.md."""
    from vera.pack import default_pack_dir, validate_pack

    root = pack or default_pack_dir()
    p, errors = validate_pack(root)
    if errors:
        typer.secho(f"Pack at {root} is INVALID ({len(errors)} error(s)):", fg=typer.colors.RED, err=True)
        for e in errors:
            typer.echo(f"  - {e}", err=True)
        raise typer.Exit(code=2)
    assert p is not None
    typer.echo(f"Pack OK: {p.manifest.name} {p.manifest.version} at {root}")
    typer.echo(f"  agents ({len(p.agents)}): {', '.join(p.manifest.agents)}")
    typer.echo(f"  skills ({len(p.skills)}): {', '.join(p.manifest.skills)}")
    typer.echo("  every agent's allowed_tools is within the probe's role permissions")


@pack_app.command("install")
def pack_install(
    pack: Optional[Path] = _PACK_OPT,
    openjarvis_dir: Optional[Path] = typer.Option(None, "--openjarvis-dir", help="OpenJarvis home (default $OPENJARVIS_HOME or ~/.openjarvis)."),
    openjarvis_config: Optional[Path] = typer.Option(None, "--openjarvis-config", help="OpenJarvis config.toml (default <openjarvis-dir>/config.toml)."),
    probe_url: str = typer.Option("http://127.0.0.1:8765", "--probe-url", help="Base URL of the vERA probe (loopback)."),
    force: bool = typer.Option(False, "--force", help="Replace vera-* MCP entries whose URL differs."),
) -> None:
    """Copy agents + skills into OpenJarvis and merge per-agent MCP servers into its config. Starts nothing."""
    from vera.pack import PackError, install_pack, validate_pack

    p, errors = validate_pack(pack)
    if errors:
        _fail("refusing to install an invalid pack:\n" + "\n".join(f"  - {e}" for e in errors))
    try:
        summary = install_pack(p, openjarvis_dir=openjarvis_dir, config_path=openjarvis_config, base_url=probe_url, force=force)
    except PackError as e:
        _fail("refusing to install:\n" + "\n".join(f"  - {x}" for x in e.errors))
    typer.echo(f"Installed vERA pack {p.manifest.version}")
    typer.echo(f"  agents installed ({len(summary.agents)}): {', '.join(summary.agents)}")
    typer.echo(f"  skills installed ({len(summary.skills)}): {', '.join(summary.skills)}")
    typer.echo(f"  MCP entries added ({len(summary.mcp_added)}): {', '.join(summary.mcp_added) or '-'}")
    if summary.mcp_unchanged:
        typer.echo(f"  MCP entries already present ({len(summary.mcp_unchanged)}): {', '.join(summary.mcp_unchanged)}")
    if summary.mcp_replaced:
        typer.echo(f"  MCP entries replaced (--force) ({len(summary.mcp_replaced)}): {', '.join(summary.mcp_replaced)}")
    typer.echo(f"  config: {summary.config_path}" + (f" (backup: {summary.backup_path.name})" if summary.backup_path else ""))
    for w in summary.warnings:
        typer.secho(f"  warning: {w}", fg=typer.colors.YELLOW)
    typer.echo("Nothing was started. Issue tokens with `vera token issue --role <agent>` and launch OpenJarvis via `vera jarvis`.")


# --------------------------------------------------------------------------- #
# assess (dry run in M3; full pipeline in M4)
# --------------------------------------------------------------------------- #


def _norm_url(u: str) -> str:
    parts = urlsplit(u.strip())
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path.rstrip('/')}"


@app.command()
def assess(
    target: str = typer.Option(..., "--target", help="Base URL; must match the scope manifest."),
    scope: Path = typer.Option(Path("vera.scope.json"), "--scope", help="Path to scope manifest."),
    mode: str = typer.Option("allowlist", "--mode", help="allowlist | interactive (prompt before every confirming probe)"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate scope + pack and show what would be used. Sends nothing."),
    pack: Optional[Path] = _PACK_OPT,
    probe_url: str = typer.Option("http://127.0.0.1:8765", "--probe-url", help="Base URL of the vERA probe (loopback)."),
    audit: str = typer.Option(DEFAULT_TRACE, "--audit", help="Dry run only: audit path a standalone probe would write."),
    out: Path = typer.Option(Path("vera-reports"), "--out", help="Run output folder (vera-reports/<run_id>/...)."),
    real_model: bool = typer.Option(False, "--real-model", help="Use a real local model: OpenJarvis + Ollama (OLLAMA_HOST)."),
    model: str = typer.Option("qwen3:8b", "--model", help="Model name for the OpenJarvis engine."),
    engine: Optional[str] = typer.Option(None, "--engine", hidden=True, help="openjarvis | scripted (CI)."),
    interactive_timeout: Optional[float] = typer.Option(None, "--interactive-timeout",
                                                        help="Seconds to answer each probe prompt (default $VERA_INTERACTIVE_TIMEOUT or 60); no answer = deny."),
) -> None:
    """Run the pipeline: map -> hypothesise -> confirm -> verify -> explain.

    The CLI is the canonical front door: it needs no OpenJarvis server, no
    voice and no `vera jarvis`. It uses OpenJarvis agent classes as the LLM
    runtime and starts its own probe on loopback for the run.
    """
    if not dry_run:
        _assess_run(target, scope, mode, out, engine, real_model, model, pack, interactive_timeout=interactive_timeout)
        return

    from vera.frontdoor import endpoint_url
    from vera.pack import PackError, default_pack_dir, load_pack
    from vera.scope import ConsentRequired, load_manifest, manifest_sha256, require_available_rendering, require_consent
    from vera.tokens import env_var_for

    try:
        m = load_manifest(scope)
        require_consent(m)
        require_available_rendering(m)
    except ConsentRequired as e:
        _fail(f"ConsentRequired: {e}")
    except ScopeError as e:
        _fail(f"scope refused ({e.code}): {e.reason}")
    if _norm_url(target) != _norm_url(m.target):
        _fail(f"--target {target!r} does not match the scope manifest target {m.target!r}; the manifest is the authority")
    if urlsplit(probe_url).hostname not in ("127.0.0.1", "::1", "localhost"):
        _fail(f"--probe-url must be loopback; got {probe_url!r}")
    root = pack or default_pack_dir()
    try:
        p = load_pack(root)
    except PackError as e:
        _fail("pack invalid:\n" + "\n".join(f"  - {x}" for x in e.errors))

    caveat = js_caveat(m.js_rendering)
    w = 18
    typer.echo(f"{PRODUCT} assess — DRY RUN (no requests will be sent)")
    typer.echo(f"{'Target:':<{w}}{m.target}")
    typer.echo(f"{'Mode:':<{w}}{mode}")
    typer.echo(f"{'Scope manifest:':<{w}}{scope}")
    typer.echo(f"{'manifest_sha256:':<{w}}{manifest_sha256(scope)}")
    typer.echo(f"{'Hostnames:':<{w}}{', '.join(m.hostnames)}")
    typer.echo(f"{'Budget:':<{w}}{m.max_requests} requests at {m.rate_limit_rps} req/s")
    typer.echo(f"{'Auth:':<{w}}" + (f"encrypted (key_id {m.auth.key_id}); not decrypted in a dry run" if m.auth else "none"))
    typer.echo(f"{'JS rendering:':<{w}}{m.js_rendering}")
    if caveat:
        typer.echo(f"{'Caveat:':<{w}}{caveat}")
    typer.echo(f"{'Audit path:':<{w}}{audit}")
    typer.echo(f"{'Pack:':<{w}}{p.manifest.name} {p.manifest.version} ({root})")
    typer.echo(f"{'Agents:':<{w}}{len(p.agents)}: {', '.join(p.manifest.agents)}")
    typer.echo("")
    typer.echo("MCP endpoints that would be used:")
    for a in p.manifest.agents:
        if a in p.endpoint_agents:
            typer.echo(f"  {a:<18} {endpoint_url(a, probe_url):<52} token: ${env_var_for(a)}")
        else:
            typer.echo(f"  {a:<18} (no endpoint: reasoning only, no tools)")
    typer.echo("")
    typer.echo("Role permissions:")
    typer.echo(f"  {'AGENT':<18} {'BASE':<13} TOOLS")
    for a in p.manifest.agents:
        spec = p.agents[a]
        typer.echo(f"  {a:<18} {spec.base:<13} {', '.join(sorted(spec.allowed_tools)) or '(none)'}")
    typer.echo("")
    typer.echo("Front door: CLI (canonical). OpenJarvis not required. Requests sent: 0.")
    typer.echo(f"A full run starts its own probe on an ephemeral 127.0.0.1 port with run-scoped in-memory tokens "
               f"and writes {out}/<run_id>/{{findings.json,coverage.json,audit.jsonl,trace.head.json}}.")


def _assess_run(target: str, scope: Path, mode: str, out: Path, engine: Optional[str], real_model: bool, model: str,
                pack: Optional[Path], *, front_door: str = "cli", interactive_timeout: Optional[float] = None) -> None:
    from vera.pipeline import OpenJarvisMissing, PipelineError, run_assessment, summary_lines
    from vera import redact as R
    from vera.scope import ConsentRequired

    if mode not in ("interactive", "allowlist"):
        _fail("--mode must be interactive or allowlist")
    engine = engine or "openjarvis"
    if engine not in ("openjarvis", "scripted"):
        _fail("--engine must be openjarvis or scripted")
    if real_model and engine != "openjarvis":
        _fail("--real-model needs --engine openjarvis")
    try:
        from vera.interactive import make_cli_confirmer

        confirmer = make_cli_confirmer(interactive_timeout) if mode == "interactive" else None
        if confirmer is not None:
            typer.secho("Interactive mode: you will be asked before every confirming probe (y = allow; anything else denies).",
                        err=True)
        res = run_assessment(scope, target, engine=engine, mode=mode, out_dir=out, model=model, real_model=real_model,
                             pack_dir=pack, front_door=front_door, confirmer=confirmer)
    except OpenJarvisMissing as e:
        _fail(str(e))
    except ConsentRequired as e:
        _fail(f"ConsentRequired: {e}")
    except ScopeError as e:
        _fail(f"scope refused ({e.code}): {e.reason}")
    except PipelineError as e:
        _fail(R.redact(f"assessment failed: {e}", "error"))
    except Exception as e:  # noqa: BLE001 - exit 2 with a redacted one-liner, never a traceback
        _fail(R.redact(f"assessment failed: {type(e).__name__}: {e}", "error"))
    paths = {"Findings": str(res.findings_path), "Coverage": str(res.coverage_path), "Report": str(res.report_path)}
    for line in summary_lines(res.report, res.coverage, paths=paths):
        typer.echo(line)


# --------------------------------------------------------------------------- #
# OpenJarvis (voice) front door (M3)
# --------------------------------------------------------------------------- #


@app.command()
def jarvis(
    command: str = typer.Argument(..., help='e.g. "run a security check on http://127.0.0.1:5005", "what did it find?", '
                                            '"explain VERA-XSS-REFLECT-001"'),
    scope: Path = typer.Option(Path("vera.scope.json"), "--scope", help="Path to scope manifest (fixes the target)."),
    out: Path = typer.Option(Path("vera-reports"), "--out", help="Run output folder."),
    model: str = typer.Option("qwen3:8b", "--model", help="Model name for the OpenJarvis engine."),
    real_model: bool = typer.Option(False, "--real-model", help="Use a real local model: OpenJarvis + Ollama (OLLAMA_HOST)."),
    mode: str = typer.Option("allowlist", "--mode", help="allowlist only: the voice front door never runs interactive mode."),
    pack: Optional[Path] = _PACK_OPT,
    engine: Optional[str] = typer.Option(None, "--engine", hidden=True, help="openjarvis | scripted (CI)."),
) -> None:
    """The OpenJarvis front door: a typed command -> the same pipeline as `vera assess`.

    Text input only; voice (speech-to-text) is an OpenJarvis feature in front
    of this. It runs the same probe, roles, tokens, audit chain and findings
    format as `vera assess`, and has no extra powers.
    """
    from vera import redact as R
    from vera.jarvis import FrontDoorConfig, JarvisUnavailable, run_command
    from vera.pipeline import PipelineError

    engine = engine or "openjarvis"
    if engine not in ("openjarvis", "scripted"):
        _fail("--engine must be openjarvis or scripted")
    if real_model and engine != "openjarvis":
        _fail("--real-model needs --engine openjarvis")
    if mode != "allowlist":
        _fail("vera jarvis is allowlist-only: interactive confirmation is for `vera assess --mode interactive` "
              "and the API (`vera serve`), never the voice front door")
    cfg = FrontDoorConfig(scope=scope, out_dir=out, engine=engine, model=model, real_model=real_model, pack_dir=pack, mode=mode)
    try:
        code, outputs, answer = run_command(command, cfg)
    except JarvisUnavailable as e:
        _fail(str(e))
    except PipelineError as e:
        _fail(R.redact(f"vera jarvis failed: {e}", "error"))
    except Exception as e:  # noqa: BLE001
        _fail(R.redact(f"vera jarvis failed: {type(e).__name__}: {e}", "error"))
    for text in outputs:
        typer.echo(text)
    if answer.strip() and (not outputs or answer.strip() != outputs[-1].strip()):
        typer.echo(("" if not outputs else "\n") + f"Jarvis: {answer.strip()}")
    raise typer.Exit(code=code)


SERVE_TLS_WARNING = (
    "WARNING: binding the vERA API to a non-loopback address. Put it behind a TLS terminator (nginx, caddy): "
    "otherwise the operator bearer token travels in cleartext on the wire."
)


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (loopback by default)."),
    port: int = typer.Option(8787, "--port", help="Port."),
    interactive_timeout: Optional[float] = typer.Option(None, "--interactive-timeout",
                                              help="Seconds an interactive probe waits for a decision (default $VERA_INTERACTIVE_TIMEOUT or 60); then deny."),
    engine: str = typer.Option("openjarvis", "--engine", help="Default engine for API runs: openjarvis | scripted."),
    scope: Path = typer.Option(Path("vera.scope.json"), "--scope", help="Default scope manifest for POST /api/assess."),
    reports: Path = typer.Option(Path("vera-reports"), "--reports", help="Run folder root."),
    tokens_file: Optional[Path] = typer.Option(None, "--tokens-file", help="Token hashes (default $VERA_TOKENS_FILE or ~/.vera/tokens.json)."),
) -> None:
    """Start the vERA API + console (FastAPI, SSE live trace). Operator token required on /api/*."""
    import ipaddress

    from vera.interactive import interactive_timeout as _timeout
    from vera.keys import require_keys
    from vera.tokens import OPERATOR_ROLE, TokenError, TokenStore

    if engine not in ("openjarvis", "scripted"):
        _fail("--engine must be openjarvis or scripted")
    try:
        require_keys()
    except MissingKey as e:
        _fail(f"refusing to start: {e}")
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host == "localhost"
    if not loopback:
        typer.secho(SERVE_TLS_WARNING, fg=typer.colors.YELLOW, err=True)
    try:
        store = TokenStore(tokens_file)
    except TokenError as e:
        _fail(f"refusing to start: {e}")
    active = [r for r in store.active() if r.role == OPERATOR_ROLE]
    try:
        from vera.api import create_app
    except ImportError:
        _fail("the API needs FastAPI: pip install 'vera[api]'")
    shown = f"[{host}]" if ":" in host else host
    typer.echo(f"vERA Console: http://{shown}:{port}")
    typer.echo("Operator token: " + (f"{len(active)} active operator token(s)" if active else "none active")
               + " — issue with `vera token issue --role operator` (the value is shown once, then only its hash is kept)")
    typer.echo(f"Interactive timeout: {_timeout(interactive_timeout):g}s · default engine: {engine} · reports: {reports}")
    import logging

    import uvicorn

    for name in ("httpx", "httpcore", "mcp"):
        logging.getLogger(name).setLevel(logging.WARNING)
    api = create_app(reports_dir=reports, scope_path=scope, engine=engine, interactive_timeout=interactive_timeout,
                     tokens_path=tokens_file)
    uvicorn.run(api, host=host, port=port, log_level="warning")


@app.command("jarvis-run", context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def jarvis_run(ctx: typer.Context) -> None:
    """Run the OpenJarvis CLI itself with vERA's token_env support (VERA_TOKEN_* from your environment)."""
    from vera.jarvis import JarvisUnavailable, run_jarvis

    try:
        code = run_jarvis(list(ctx.args))
    except JarvisUnavailable as e:
        _fail(str(e))
    raise typer.Exit(code=code)


# --------------------------------------------------------------------------- #
# Later milestones
# --------------------------------------------------------------------------- #


@app.command()
def report(
    from_: Optional[Path] = typer.Option(None, "--from", help="findings.json (default: the latest run in vera-reports/)."),
    coverage: Optional[Path] = typer.Option(None, "--coverage", help="coverage.json (default: next to --from)."),
    format: str = typer.Option("md", "--format", help="md | json"),
    out: Optional[Path] = typer.Option(None, "--out", help="Output directory (default: the run's directory)."),
    reports: Path = typer.Option(Path("vera-reports"), "--reports", help="Where to look for the latest run."),
) -> None:
    """Render a run as a vERA Report (offline: reads findings.json + coverage.json only)."""
    from vera.report.builder import ReportError, write_report

    if format not in ("md", "json"):
        _fail("--format must be md or json")
    findings = from_ or _latest_findings(reports)
    try:
        path = write_report(findings, coverage, format=format, out_dir=out)
    except ReportError as e:
        _fail(R.redact(f"report failed: {e}", "error"))
    except OSError as e:
        _fail(R.redact(f"report failed: {type(e).__name__}: {e}", "error"))
    typer.echo(f"Report written: {path}")


def _latest_findings(reports: Path) -> Path:
    runs = [p for p in reports.iterdir() if (p / "findings.json").is_file()] if reports.is_dir() else []
    if not runs:
        _fail(f"no vERA run with a findings.json under {reports}/; pass --from")
    return max(runs, key=lambda p: (p / "findings.json").stat().st_mtime_ns) / "findings.json"


@app.command()
def retest(
    finding_id: str = typer.Argument(..., help="e.g. VERA-SQLI-001"),
    from_: Optional[Path] = typer.Option(None, "--from", help="findings.json (default: the latest run in vera-reports/)."),
    scope: Optional[Path] = typer.Option(None, "--scope", help="Scope manifest (default: the one the run used; must be unchanged)."),
    reports: Path = typer.Option(Path("vera-reports"), "--reports", help="Where to look for the latest run."),
) -> None:
    """Re-send ONLY this finding's confirming probe (fresh session, fresh canary).

    Exit 0: still reproduced. Exit 3: not reproduced (expected after a fix).
    Exit 2: retest could not run.
    """
    from vera.retest import RetestError, run_retest

    try:
        out = run_retest(finding_id, from_, scope_path=scope, reports_dir=reports)
    except RetestError as e:
        _fail(R.redact(f"retest failed: {e}", "error"))
    except Exception as e:  # noqa: BLE001 - exit 2, never a traceback
        _fail(R.redact(f"retest failed: {type(e).__name__}: {e}", "error"))
    verdict = "REPRODUCED (still present)" if out.reverified else "NOT REPRODUCED"
    typer.echo(f"{out.finding_id}: {verdict}")
    typer.echo(f"  {out.observation}")
    typer.echo(f"  probe calls sent: {out.new_probe_calls}")
    typer.echo(f"Findings updated: {out.findings_path}")
    typer.echo(f"Report updated:   {out.report_path}")
    raise typer.Exit(code=out.exit_code)


@app.command()
def status() -> None:
    """Show the coverage ledger and run state of the current/last run."""
    _pending("M4")


if __name__ == "__main__":  # pragma: no cover
    app()
