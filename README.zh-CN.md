<div align="center">

# skill-guard

**零依赖的 AI Agent Skill（`SKILL.md` / `AGENTS.md` / `CLAUDE.md` / Cursor `.mdc`）安全审计、Token 预算体检与格式转换工具。**

[English](README.md) · **简体中文** · [浏览器端零上传检测台](https://dengking-lab.github.io/skill-guard/?lang=zh)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-16a34a.svg)](#快速开始)

</div>

---

越来越多开发者直接从 GitHub / X 复制安装第三方 `SKILL.md` 与 `AGENTS.md`。一份带毒技能包就可能暗藏**提示词注入、`curl | sh`、密钥外传或隐形 Unicode 控制字符**；过大的规则文件也会悄悄烧掉你的上下文预算。

`skill-guard` 在 Agent 读取之前先做安全与质量把关，并支持在 Claude Code、Codex、Cursor 与 Copilot 格式之间一键转换。

## 快速开始

```bash
git clone https://github.com/dengking-lab/skill-guard.git
cd skill-guard

# 扫描技能目录（发现高危问题时返回退出码 2，可直接用于 CI）
python3 -m skill_guard scan ./skills --lang zh --fail-on high

# 导出 SARIF 2.1.0 接入 GitHub Code Scanning
python3 -m skill_guard scan ./skills --format sarif --output skill-guard.sarif

# 将 SKILL.md 转为 Cursor (.mdc) / AGENTS.md / Copilot 格式
python3 -m skill_guard convert skills/skill-guard/SKILL.md --to cursor
```

## 测试与开源三件套

```bash
python3 -m unittest discover -s tests -v
```

所属零依赖 **Agent 可靠性三件套**：
- [oss-radar](https://github.com/dengking-lab/oss-radar) — 过滤刷星假热榜、从真实 Issue 挖掘机会
- [skill-guard](https://github.com/dengking-lab/skill-guard) — 审计与转换 `SKILL.md` / `AGENTS.md` / `.mdc`
- [mcp-doctor](https://github.com/dengking-lab/mcp-doctor) — MCP Server 健康体检、测速与工具投毒检测

协议：[MIT](LICENSE)
