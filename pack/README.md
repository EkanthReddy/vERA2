# vERA pack

Agents and skills for running vERA through OpenJarvis (or any host that reads this
neutral format).

- `manifest.json` — pack name, version, minimum OpenJarvis version, agent and skill
  lists, and the role → tools table.
- `agents/*.yaml` — one file per agent: `name`, `base` (orchestrator | operative |
  native_react), `system_prompt`, `allowed_tools`, `max_steps`, `stop_condition`,
  `load_skills`, optional `description`.
- `skills/<name>/SKILL.md` — YAML frontmatter (`name`, `description`, `version`,
  `tools`, `inputs`, `outputs`) followed by the methodology in Markdown.

The pack does not grant anything. Tool access is enforced by the vERA probe server:
each agent has its own MCP endpoint and bearer token, and an agent's
`allowed_tools` must be a subset of the probe's role table. `vera pack validate`
refuses a pack that lists more.

```
vera pack validate
vera pack install --openjarvis-dir ~/.openjarvis
```
