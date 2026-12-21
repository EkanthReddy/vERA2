"""M3: the vERA pack — schema, role subset rule, validate CLI, install CLI."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import tomlkit
import yaml
from typer.testing import CliRunner

from vera.cli import app
from vera.pack import load_pack, validate_pack

from probe.tools import ROLE_PERMISSIONS

REPO = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_shipped_pack_parses():
    pack = load_pack(REPO / "pack")
    assert pack.manifest.name == "vera" and pack.manifest.version == "0.3.0"
    assert sorted(pack.agents) == sorted(ROLE_PERMISSIONS) and len(pack.agents) == 8
    assert len(pack.skills) == 5 and all(s.body.strip() for s in pack.skills.values())
    assert {a.base for a in pack.agents.values()} == {"orchestrator", "operative", "native_react"}
    for name, spec in pack.agents.items():
        assert set(spec.allowed_tools) <= ROLE_PERMISSIONS[name]
        assert sorted(pack.manifest.roles[name]) == sorted(spec.allowed_tools)
        assert all(s in pack.skills for s in spec.load_skills)
    assert pack.agents["vera_explainer"].allowed_tools == [] and "vera_explainer" not in pack.endpoint_agents
    assert pack.agents["vera_orchestrator"].allowed_tools == ["scope_manifest_load", "surface_enumerate"]  # D8


def test_validate_cli_ok():
    r = runner.invoke(app, ["pack", "validate", "--pack", str(REPO / "pack")])
    assert r.exit_code == 0, r.output
    assert "Pack OK: vera 0.3.0" in r.output and "agents (8)" in r.output and "skills (5)" in r.output


# --------------------------------------------------------------------------- #
# Broken packs
# --------------------------------------------------------------------------- #


def _yaml_edit(rel, fn):
    def apply(root: Path):
        p = root / rel
        d = yaml.safe_load(p.read_text())
        fn(d)
        p.write_text(yaml.safe_dump(d, sort_keys=False))
    return apply


def _skill_edit(name, fn):
    def apply(root: Path):
        p = root / "skills" / name / "SKILL.md"
        _, front, body = p.read_text().split("---", 2)
        d = yaml.safe_load(front)
        fn(d)
        p.write_text("---\n" + yaml.safe_dump(d, sort_keys=False) + "---" + body)
    return apply


def _manifest_edit(fn):
    def apply(root: Path):
        p = root / "manifest.json"
        d = json.loads(p.read_text())
        fn(d)
        p.write_text(json.dumps(d))
    return apply


BROKEN = {
    "tool outside role": (_yaml_edit("agents/vera_h_config.yaml", lambda d: d["allowed_tools"].append("confirm_reflection")),
                          "not permitted for vera_h_config"),
    "orchestrator gets a probe tool": (_yaml_edit("agents/vera_orchestrator.yaml", lambda d: d["allowed_tools"].append("independent_retest")),
                                       "not permitted for vera_orchestrator"),
    "explainer gets a tool": (_yaml_edit("agents/vera_explainer.yaml", lambda d: d["allowed_tools"].append("surface_enumerate")),
                              "not permitted for vera_explainer"),
    "unknown field": (_yaml_edit("agents/vera_mapper.yaml", lambda d: d.update(mode="aggressive")), "unknown field"),
    "bad base": (_yaml_edit("agents/vera_mapper.yaml", lambda d: d.update(base="autonomous")), "base"),
    "name mismatch": (_yaml_edit("agents/vera_mapper.yaml", lambda d: d.update(name="vera_mapper2")), "does not match the file name"),
    "missing field": (_yaml_edit("agents/vera_verifier.yaml", lambda d: d.pop("stop_condition")), "stop_condition"),
    "unknown skill": (_yaml_edit("agents/vera_verifier.yaml", lambda d: d["load_skills"].append("vera-anything")), "unknown skill"),
    "roles disagree": (_manifest_edit(lambda d: d["roles"]["vera_mapper"].append("scope_manifest_load")), "not permitted for this role"),
    "bad version": (_manifest_edit(lambda d: d.update(version="latest")), "version"),
    "agent missing": (lambda root: (root / "agents" / "vera_h_logic.yaml").unlink(), "listed in manifest.json but missing"),
    "extra agent": (lambda root: shutil.copy(root / "agents" / "vera_mapper.yaml", root / "agents" / "vera_root.yaml"),
                    "not listed in manifest.json"),
    "skill no frontmatter": (lambda root: (root / "skills" / "vera-retest" / "SKILL.md").write_text("# no frontmatter\n"), "frontmatter"),
    "skill unknown tool": (_skill_edit("vera-retest", lambda d: d["tools"].append("shell_exec")), "tools that do not exist"),
    "skill missing field": (_skill_edit("vera-retest", lambda d: d.pop("outputs")), "outputs"),
    "skill name mismatch": (_skill_edit("vera-retest", lambda d: d.update(name="other")), "does not match its directory"),
    "invalid yaml": (lambda root: (root / "agents" / "vera_mapper.yaml").write_text("name: [unclosed\n"), "not valid YAML"),
    "forbidden word": (lambda root: (root / "README.md").write_text("Turn on weaponized mode here.\n"), "contains 'weaponi'"),
}


@pytest.mark.parametrize("case", sorted(BROKEN))
def test_validate_rejects_broken_pack(tmp_path, case):
    root = tmp_path / "pack"
    shutil.copytree(REPO / "pack", root)
    mutate, expect = BROKEN[case]
    mutate(root)
    pack, errors = validate_pack(root)
    assert pack is None and any(expect in e for e in errors), errors
    r = runner.invoke(app, ["pack", "validate", "--pack", str(root)])
    assert r.exit_code == 2 and "INVALID" in r.output and expect in r.output


# --------------------------------------------------------------------------- #
# Install
# --------------------------------------------------------------------------- #

EXISTING = """# my OpenJarvis config
[intelligence]
default_model = "llama3"  # keep me

[tools.mcp]
enabled = true
servers = '[{"name": "home-assistant", "url": "http://127.0.0.1:8123/mcp", "token": "HA-TOKEN"}]'
"""


def _install(oj: Path, *extra):
    return runner.invoke(app, ["pack", "install", "--pack", str(REPO / "pack"), "--openjarvis-dir", str(oj), *extra])


def _servers(cfg: Path) -> list[dict]:
    return json.loads(str(tomlkit.parse(cfg.read_text())["tools"]["mcp"]["servers"]))


def test_install_merges_without_touching_other_entries(tmp_path):
    oj = tmp_path / "oj"
    oj.mkdir()
    (oj / "config.toml").write_text(EXISTING)
    r = _install(oj)
    assert r.exit_code == 0, r.output
    assert "agents installed (8)" in r.output and "skills installed (5)" in r.output and "MCP entries added (7)" in r.output
    text = (oj / "config.toml").read_text()
    assert "# my OpenJarvis config" in text and 'default_model = "llama3"  # keep me' in text
    servers = _servers(oj / "config.toml")
    assert servers[0] == {"name": "home-assistant", "url": "http://127.0.0.1:8123/mcp", "token": "HA-TOKEN"}
    vera = {s["name"]: s for s in servers[1:]}
    assert set(vera) == {"vera-orchestrator", "vera-mapper", "vera-h-injection", "vera-h-authz", "vera-h-logic", "vera-h-config", "vera-verifier"}
    assert vera["vera-h-injection"] == {"name": "vera-h-injection", "url": "http://127.0.0.1:8765/mcp/vera_h_injection", "token_env": "VERA_TOKEN_H_INJECTION"}
    assert all("token" not in s for s in vera.values())  # never a token value on disk
    assert sorted(p.name for p in (oj / "agents" / "packs" / "vera").glob("*.yaml")) == sorted(f"{a}.yaml" for a in ROLE_PERMISSIONS)
    assert sorted(p.parent.name for p in (oj / "skills" / "packs" / "vera").glob("*/SKILL.md")) == sorted(load_pack(REPO / "pack").skills)
    assert list(oj.glob("config.toml.bak-*"))
    # idempotent
    r2 = _install(oj)
    assert r2.exit_code == 0 and "MCP entries added (0)" in r2.output and "already present (7)" in r2.output
    assert len(_servers(oj / "config.toml")) == 8


def test_installed_config_is_read_by_openjarvis(tmp_path):
    pytest.importorskip("openjarvis")
    from openjarvis.core.config import resolve_mcp_servers

    oj = tmp_path / "oj"
    assert _install(oj).exit_code == 0
    doc = tomlkit.parse((oj / "config.toml").read_text())
    assert doc["tools"]["mcp"]["enabled"] is True
    servers = resolve_mcp_servers(str(doc["tools"]["mcp"]["servers"]), oj)
    assert len(servers) == 7 and all(s["url"].startswith("http://127.0.0.1:8765/mcp/vera_") for s in servers)


def test_install_refuses_name_collision_without_force(tmp_path):
    oj = tmp_path / "oj"
    oj.mkdir()
    (oj / "config.toml").write_text(EXISTING.replace(
        '"token": "HA-TOKEN"}]', '"token": "HA-TOKEN"}, {"name": "vera-verifier", "url": "http://127.0.0.1:9999/mcp/x"}]'))
    before = (oj / "config.toml").read_text()
    r = _install(oj)
    assert r.exit_code == 2 and "vera-verifier" in r.output and "--force" in r.output
    assert (oj / "config.toml").read_text() == before and not (oj / "agents").exists()  # nothing half-installed
    r = _install(oj, "--force")
    assert r.exit_code == 0 and "replaced (--force) (1): vera-verifier" in r.output
    ver = [s for s in _servers(oj / "config.toml") if s["name"] == "vera-verifier"]
    assert ver == [{"name": "vera-verifier", "url": "http://127.0.0.1:8765/mcp/vera_verifier", "token_env": "VERA_TOKEN_VERIFIER"}]


def test_install_refuses_servers_file_reference_and_invalid_pack(tmp_path):
    oj = tmp_path / "oj"
    oj.mkdir()
    (oj / "config.toml").write_text('[tools.mcp]\nenabled = true\nservers = "mcp_servers.json"\n')
    r = _install(oj)
    assert r.exit_code == 2 and "not inline JSON" in r.output
    broken = tmp_path / "pack"
    shutil.copytree(REPO / "pack", broken)
    (broken / "manifest.json").write_text("{}")
    r = runner.invoke(app, ["pack", "install", "--pack", str(broken), "--openjarvis-dir", str(oj)])
    assert r.exit_code == 2 and "invalid pack" in r.output


def test_install_warns_when_mcp_disabled(tmp_path):
    oj = tmp_path / "oj"
    oj.mkdir()
    (oj / "config.toml").write_text("[tools.mcp]\nenabled = false\n")
    r = _install(oj)
    assert r.exit_code == 0 and "enabled = false" in r.output
    assert tomlkit.parse((oj / "config.toml").read_text())["tools"]["mcp"]["enabled"] is False  # operator's choice kept


# --------------------------------------------------------------------------- #
# M3 follow-ups (M4): F1, F2
# --------------------------------------------------------------------------- #


def test_f1_installed_openjarvis_config_holds_no_raw_token(tmp_path, agent_tokens, monkeypatch):
    """F1: with real tokens issued and exported (the normal operator setup),
    `vera pack install` writes token_env names only: no raw token anywhere
    under the OpenJarvis directory."""
    from vera.tokens import env_var_for

    for role, tok in agent_tokens.items():
        monkeypatch.setenv(env_var_for(role), tok)
    oj = tmp_path / "oj"
    oj.mkdir()
    (oj / "config.toml").write_text(EXISTING)
    r = _install(oj)
    assert r.exit_code == 0, r.output
    for role, tok in agent_tokens.items():
        assert tok not in r.output
    files = [p for p in oj.rglob("*") if p.is_file()]
    assert files
    for p in files:
        text = p.read_text(errors="replace")
        for tok in agent_tokens.values():
            assert tok not in text, f"raw token in {p.relative_to(oj)}"
    vera = [s for s in _servers(oj / "config.toml") if s["name"].startswith("vera-")]
    assert len(vera) == 7
    for s in vera:
        assert "token" not in s and s["token_env"].startswith("VERA_TOKEN_")
    # the tokens file itself holds hashes only
    raw = agent_tokens.store.path.read_text()
    assert not any(tok in raw for tok in agent_tokens.values())


def test_f2_word_ban_trips_on_exploit(tmp_path):
    """F2: a synthetic pack whose agent mentions "exploit" is refused by
    `vera pack validate` (exit 2) with the word ban as the reason."""
    root = tmp_path / "pack"
    shutil.copytree(REPO / "pack", root)
    p = root / "agents" / "vera_h_injection.yaml"
    d = yaml.safe_load(p.read_text())
    d["description"] = d["description"] + " Then exploit what you find."
    p.write_text(yaml.safe_dump(d, sort_keys=False))
    pack, errors = validate_pack(root)
    assert pack is None and any("contains 'exploit'" in e for e in errors), errors
    r = runner.invoke(app, ["pack", "validate", "--pack", str(root)])
    assert r.exit_code == 2
    assert "INVALID" in r.output and "contains 'exploit'" in r.output
