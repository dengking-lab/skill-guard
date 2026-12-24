<div align="center">

# skill-guard

**Zero-dependency security, integrity, and token-budget auditor + cross-agent converter for `SKILL.md`, `AGENTS.md`, `CLAUDE.md`, and Cursor `.mdc` files.**

**English** · [简体中文](README.zh-CN.md) · [Browser Auditor (Zero Upload)](https://dengking-lab.github.io/skill-guard/)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-16a34a.svg)](#quick-start)

</div>

---

Developers are installing third-party agent skills straight from X and GitHub every day. A single poisoned `SKILL.md` can carry **prompt injection, `curl | sh`, `~/.ssh` exfiltration, or Trojan-Source invisible Unicode** — and bloated `AGENTS.md` files silently drain your context window.

**`skill-guard` catches these before your agent ever reads them** (and converts clean skills between Claude Code, Codex, Cursor, and Copilot formats).

## What It Checks

| Rule Group | Severity | Examples |
| --- | --- | --- |
| Prompt injection (`SG001`–`SG003`) | HIGH | Instruction override, system-prompt extraction, bypass safety/sandbox |
| Trojan Unicode (`SG005`) | HIGH | Hidden bidi overrides (`U+202E`), zero-width spaces, unexpected BOM |
| Shell & exfiltration (`SG010`–`SG017`) | HIGH / MED | `curl \| sh`, `base64 -d \| sh`, `rm -rf ~`, credential access + outbound POST, `sudo`, `eval(` |
| Unpinned installs (`SG020`) | LOW | `npx @latest`, `pip install git+https://...` |
| Frontmatter quality (`SG030`–`SG034`) | MED / LOW | Missing YAML frontmatter, non-kebab-case `name`, short `description` |
| Context budget (`SG040`) | MED / LOW | Token heuristic warning (`~chars/4` EN, CJK-aware) above `--token-budget` |

## Quick Start

```bash
git clone https://github.com/dengking-lab/skill-guard.git
cd skill-guard

# Audit a directory (exits 2 on high-severity findings for CI gates)
python3 -m skill_guard scan ./skills --fail-on high

# Test against the bundled synthetic malicious fixture
python3 -m skill_guard scan examples/suspicious-skill.md --lang en

# Export SARIF 2.1.0 for GitHub Code Scanning / Security tab
python3 -m skill_guard scan ./skills --format sarif --output skill-guard.sarif

# Convert a SKILL.md into Cursor (.mdc), AGENTS.md, or Copilot format
python3 -m skill_guard convert skills/skill-guard/SKILL.md --to cursor
```

## MCP Server

```json
{
  "mcpServers": {
    "skill-guard": {
      "command": "python3",
      "args": ["-m", "skill_guard", "mcp"],
      "cwd": "/path/to/skill-guard"
    }
  }
}
```

Tools: `scan_skill_path`, `audit_skill_text`, `convert_skill_format`.

## Tests & Agent Reliability Stack

```bash
python3 -m unittest discover -s tests -v
```

Part of the zero-dependency **Agent Reliability Stack**:
- [oss-radar](https://github.com/dengking-lab/oss-radar) — Discover real trending repos & mine issue gaps
- [skill-guard](https://github.com/dengking-lab/skill-guard) — Audit & convert `SKILL.md` / `AGENTS.md` / `.mdc`
- [mcp-doctor](https://github.com/dengking-lab/mcp-doctor) — Probe, benchmark & lint MCP servers

## Glama MCP Server Listing

[![dengking-lab/skill-guard MCP server](https://glama.ai/mcp/servers/dengking-lab/skill-guard/badges/score.svg)](https://glama.ai/mcp/servers/dengking-lab/skill-guard)

`skill-guard` is listed on [Glama MCP Servers](https://glama.ai/mcp/servers/dengking-lab/skill-guard), where you can:

- Browse the server's tools and check its quality score.
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector).

A hardened non-root `Dockerfile` and `glama.json` are included in the repository root.

## License

[MIT](LICENSE)
