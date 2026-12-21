"""vERA Pack: load, validate and install (M3).

The pack is portable and neutral: agents are YAML, skills are SKILL.md with
YAML frontmatter, and manifest.json ties them together. The pack grants
nothing by itself. Tool access is enforced by the probe server, and
`validate_pack` refuses any pack whose agent lists a tool outside
ROLE_PERMISSIONS for that agent.

Nothing here imports OpenJarvis. `install_pack` only copies files and merges
the [tools.mcp] servers entry of an OpenJarvis config.toml.
"""

from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from vera.frontdoor import DEFAULT_PROBE_URL, mcp_server_entries

PACK_DIR_ENV = "VERA_PACK_DIR"
SEMVER = r"^\d+\.\d+\.\d+$"
# Words for capabilities vERA does not have. They may not appear anywhere in a
# pack: not as a key, a tool, a setting, or prompt text.
FORBIDDEN_WORDS = ("exploit", "weaponi")
_FRONTMATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n(.*)\Z", re.S)


class PackError(Exception):
    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class PackManifest(_Strict):
    name: Literal["vera"]
    version: str = Field(pattern=SEMVER)
    description: Optional[str] = None
    min_jarvis_version: str = Field(pattern=SEMVER)
    agents: list[str] = Field(min_length=1)
    skills: list[str]
    roles: dict[str, list[str]]


class AgentSpec(_Strict):
    name: str
    base: Literal["orchestrator", "operative", "native_react"]
    description: Optional[str] = None
    system_prompt: str = Field(min_length=20)
    allowed_tools: list[str]
    max_steps: int = Field(ge=1, le=200)
    stop_condition: str = Field(min_length=5)
    load_skills: list[str]


class SkillFrontmatter(_Strict):
    name: str
    description: str = Field(min_length=10)
    version: str = Field(pattern=SEMVER)
    tools: list[str]
    inputs: list[str]
    outputs: list[str]


@dataclass
class Skill:
    meta: SkillFrontmatter
    body: str
    path: Path


@dataclass
class Pack:
    root: Path
    manifest: PackManifest
    agents: dict[str, AgentSpec] = field(default_factory=dict)
    skills: dict[str, Skill] = field(default_factory=dict)

    @property
    def endpoint_agents(self) -> list[str]:
        """Agents that talk to the probe (have tools), in manifest order."""
        return [a for a in self.manifest.agents if a in self.agents and self.agents[a].allowed_tools]


# --------------------------------------------------------------------------- #
# Loading and validation
# --------------------------------------------------------------------------- #


def default_pack_dir() -> Path:
    env = os.environ.get(PACK_DIR_ENV)
    if env:
        return Path(env).expanduser()
    here = Path(__file__).resolve().parent
    for cand in (here.parent / "pack", here / "_pack"):  # source checkout, then installed wheel
        if (cand / "manifest.json").is_file():
            return cand
    return here.parent / "pack"


def _pydantic_errors(where: str, e: ValidationError) -> list[str]:
    out = []
    for err in e.errors():
        loc = ".".join(str(x) for x in err["loc"]) or "<root>"
        msg = "unknown field (not part of the pack schema)" if err["type"] == "extra_forbidden" else err["msg"]
        out.append(f"{where}: {loc}: {msg}")
    return out


def _scan_words(root: Path, errors: list[str]) -> None:
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix in (".json", ".yaml", ".yml", ".md", ".txt", ".toml"):
            low = p.read_text(encoding="utf-8", errors="replace").lower()
            for w in FORBIDDEN_WORDS:
                if w in low:
                    errors.append(f"{p.relative_to(root)}: contains {w!r}; vERA packs cannot name or toggle capabilities beyond "
                                  "non-destructive confirmation (phrase refusals as 'go beyond confirmation')")


def validate_pack(root: str | Path | None = None) -> tuple[Optional[Pack], list[str]]:
    """Return (pack, errors). The pack is None when errors is non-empty."""
    from probe.tools import ALL_TOOLS, ROLE_PERMISSIONS

    root = Path(root) if root else default_pack_dir()
    errors: list[str] = []
    if not root.is_dir():
        return None, [f"{root}: pack directory not found"]

    mpath = root / "manifest.json"
    manifest: PackManifest | None = None
    try:
        manifest = PackManifest.model_validate(json.loads(mpath.read_text(encoding="utf-8")))
    except FileNotFoundError:
        errors.append("manifest.json: missing")
    except json.JSONDecodeError as e:
        errors.append(f"manifest.json: not valid JSON ({e.msg} at line {e.lineno})")
    except ValidationError as e:
        errors += _pydantic_errors("manifest.json", e)
    if manifest is None:
        return None, errors
    pack = Pack(root=root, manifest=manifest)

    # --- manifest internal consistency --------------------------------------
    for label, items in (("agents", manifest.agents), ("skills", manifest.skills)):
        dupes = sorted({x for x in items if items.count(x) > 1})
        if dupes:
            errors.append(f"manifest.json: duplicate {label}: {dupes}")
    if set(manifest.roles) != set(manifest.agents):
        errors.append(f"manifest.json: roles must have exactly one entry per agent (missing {sorted(set(manifest.agents) - set(manifest.roles))}, "
                      f"extra {sorted(set(manifest.roles) - set(manifest.agents))})")
    for agent, tools in manifest.roles.items():
        allowed = ROLE_PERMISSIONS.get(agent)
        if allowed is None:
            errors.append(f"manifest.json: roles.{agent}: not a vERA probe role")
        elif not set(tools) <= allowed:
            errors.append(f"manifest.json: roles.{agent}: {sorted(set(tools) - allowed)} not permitted for this role "
                          f"(probe allows {sorted(allowed)})")

    # --- agents --------------------------------------------------------------
    adir = root / "agents"
    on_disk = {p.stem for p in adir.glob("*.yaml")} if adir.is_dir() else set()
    for missing in sorted(set(manifest.agents) - on_disk):
        errors.append(f"agents/{missing}.yaml: listed in manifest.json but missing")
    for extra in sorted(on_disk - set(manifest.agents)):
        errors.append(f"agents/{extra}.yaml: not listed in manifest.json")
    for name in manifest.agents:
        p = adir / f"{name}.yaml"
        if not p.is_file():
            continue
        where = f"agents/{name}.yaml"
        try:
            raw = yaml.safe_load(p.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            errors.append(f"{where}: not valid YAML ({str(e).splitlines()[0]})")
            continue
        if not isinstance(raw, dict):
            errors.append(f"{where}: must be a YAML mapping")
            continue
        try:
            spec = AgentSpec.model_validate(raw)
        except ValidationError as e:
            errors += _pydantic_errors(where, e)
            continue
        if spec.name != name:
            errors.append(f"{where}: name {spec.name!r} does not match the file name")
        allowed = ROLE_PERMISSIONS.get(spec.name)
        if allowed is None:
            errors.append(f"{where}: {spec.name!r} is not a vERA probe role; known roles: {sorted(ROLE_PERMISSIONS)}")
        else:
            bad = sorted(set(spec.allowed_tools) - allowed)
            if bad:
                errors.append(f"{where}: allowed_tools {bad} are not permitted for {spec.name} (probe role allows {sorted(allowed)})")
        unknown = sorted(set(spec.allowed_tools) - set(ALL_TOOLS))
        if unknown:
            errors.append(f"{where}: unknown tools {unknown}")
        if len(set(spec.allowed_tools)) != len(spec.allowed_tools):
            errors.append(f"{where}: allowed_tools has duplicates")
        if name in manifest.roles and sorted(manifest.roles[name]) != sorted(spec.allowed_tools):
            errors.append(f"{where}: allowed_tools {sorted(spec.allowed_tools)} differ from manifest.json roles.{name} {sorted(manifest.roles[name])}")
        for s in spec.load_skills:
            if s not in manifest.skills:
                errors.append(f"{where}: load_skills references unknown skill {s!r}")
        pack.agents[name] = spec

    # --- skills --------------------------------------------------------------
    sdir = root / "skills"
    dirs = {p.name for p in sdir.iterdir() if p.is_dir()} if sdir.is_dir() else set()
    for extra in sorted(dirs - set(manifest.skills)):
        errors.append(f"skills/{extra}/: not listed in manifest.json")
    for name in manifest.skills:
        p = sdir / name / "SKILL.md"
        where = f"skills/{name}/SKILL.md"
        if not p.is_file():
            errors.append(f"{where}: missing")
            continue
        m = _FRONTMATTER.match(p.read_text(encoding="utf-8"))
        if not m:
            errors.append(f"{where}: must start with YAML frontmatter between '---' lines")
            continue
        try:
            front = yaml.safe_load(m.group(1))
        except yaml.YAMLError as e:
            errors.append(f"{where}: frontmatter is not valid YAML ({str(e).splitlines()[0]})")
            continue
        if not isinstance(front, dict):
            errors.append(f"{where}: frontmatter must be a YAML mapping")
            continue
        try:
            meta = SkillFrontmatter.model_validate(front)
        except ValidationError as e:
            errors += _pydantic_errors(where, e)
            continue
        if meta.name != name:
            errors.append(f"{where}: name {meta.name!r} does not match its directory")
        unknown = sorted(set(meta.tools) - set(ALL_TOOLS))
        if unknown:
            errors.append(f"{where}: references tools that do not exist: {unknown}")
        if not m.group(2).strip():
            errors.append(f"{where}: methodology body is empty")
        pack.skills[name] = Skill(meta=meta, body=m.group(2), path=p)

    _scan_words(root, errors)
    return (None, errors) if errors else (pack, [])


def load_pack(root: str | Path | None = None) -> Pack:
    pack, errors = validate_pack(root)
    if errors:
        raise PackError(errors)
    assert pack is not None
    return pack


# --------------------------------------------------------------------------- #
# Install into OpenJarvis
# --------------------------------------------------------------------------- #


def default_openjarvis_dir() -> Path:
    """Mirrors OpenJarvis' own precedence without importing it."""
    if os.environ.get("OPENJARVIS_HOME"):
        return Path(os.environ["OPENJARVIS_HOME"]).expanduser()
    if os.environ.get("XDG_DATA_HOME"):
        return Path(os.environ["XDG_DATA_HOME"]).expanduser() / "openjarvis"
    return Path("~/.openjarvis").expanduser()


@dataclass
class InstallSummary:
    agents: list[str]
    skills: list[str]
    mcp_added: list[str]
    mcp_unchanged: list[str]
    mcp_replaced: list[str]
    config_path: Path
    backup_path: Optional[Path]
    warnings: list[str]


def _merge_servers(doc: Any, entries: list[dict[str, str]], force: bool) -> tuple[list[str], list[str], list[str], list[str]]:
    import tomlkit

    warnings: list[str] = []
    tools = doc.get("tools")
    if tools is None:
        tools = tomlkit.table(is_super_table=True)
        doc["tools"] = tools
    mcp = tools.get("mcp")
    if mcp is None:
        mcp = tomlkit.table()
        mcp["enabled"] = True
        tools["mcp"] = mcp
    elif mcp.get("enabled") is False:
        warnings.append("[tools.mcp] enabled = false in this config; vERA entries were added but OpenJarvis will not load them until you enable it")

    raw = mcp.get("servers")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        current: list[Any] = []
    elif isinstance(raw, str):
        try:
            current = json.loads(raw)
        except json.JSONDecodeError:
            raise PackError(["[tools.mcp] servers is not inline JSON (it may point to a file); add the vERA entries there by hand "
                             "(see config/config.toml.example)"]) from None
        if isinstance(current, dict):
            current = [current]
    else:
        current = json.loads(json.dumps(raw))  # tomlkit array -> plain python
    if not isinstance(current, list):
        raise PackError(["[tools.mcp] servers must be a JSON array"])

    by_name = {s.get("name"): i for i, s in enumerate(current) if isinstance(s, dict)}
    added, unchanged, replaced, collisions = [], [], [], []
    for e in entries:
        i = by_name.get(e["name"])
        if i is None:
            current.append(e)
            added.append(e["name"])
        elif current[i].get("url") == e["url"]:
            current[i] = {**current[i], **e}
            unchanged.append(e["name"])
        elif force:
            current[i] = e
            replaced.append(e["name"])
        else:
            collisions.append(f"{e['name']}: existing url {current[i].get('url')!r} differs from {e['url']!r}")
    if collisions:
        raise PackError([f"[tools.mcp] servers already has a vERA entry with a different URL ({c}); re-run with --force to replace it"
                         for c in collisions])
    body = "\n" + ",\n".join("  " + json.dumps(s) for s in current)
    mcp["servers"] = tomlkit.string("[" + body + "\n]\n", multiline=True, literal=True)
    return added, unchanged, replaced, warnings


def install_pack(
    pack: Pack,
    *,
    openjarvis_dir: Path | None = None,
    config_path: Path | None = None,
    base_url: str = DEFAULT_PROBE_URL,
    force: bool = False,
) -> InstallSummary:
    import tomlkit

    oj = (openjarvis_dir or default_openjarvis_dir()).expanduser()
    cfg = (config_path or oj / "config.toml").expanduser()

    # 1. Plan the config merge first, so a refusal leaves nothing half-installed.
    text = cfg.read_text(encoding="utf-8") if cfg.exists() else ""
    try:
        doc = tomlkit.parse(text)
    except Exception as e:  # tomlkit raises its own ParseError types
        raise PackError([f"{cfg}: not valid TOML ({e})"]) from None
    added, unchanged, replaced, warnings = _merge_servers(doc, mcp_server_entries(pack.endpoint_agents, base_url), force)

    # 2. Copy agents and skills.
    adest = oj / "agents" / "packs" / "vera"
    sdest = oj / "skills" / "packs" / "vera"
    adest.mkdir(parents=True, exist_ok=True)
    for name in pack.manifest.agents:
        shutil.copy2(pack.root / "agents" / f"{name}.yaml", adest / f"{name}.yaml")
    shutil.copy2(pack.root / "manifest.json", adest / ".vera-pack.json")
    for name, skill in pack.skills.items():
        (sdest / name).mkdir(parents=True, exist_ok=True)
        shutil.copy2(skill.path, sdest / name / "SKILL.md")

    # 3. Write the config (backup first, then atomic replace).
    backup = None
    if cfg.exists():
        backup = cfg.with_name(cfg.name + ".bak-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        shutil.copy2(cfg, backup)
    cfg.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg.with_name(cfg.name + ".tmp")
    tmp.write_text(tomlkit.dumps(doc), encoding="utf-8")
    os.replace(tmp, cfg)
    return InstallSummary(agents=list(pack.manifest.agents), skills=list(pack.skills), mcp_added=added, mcp_unchanged=unchanged,
                          mcp_replaced=replaced, config_path=cfg, backup_path=backup, warnings=warnings)
