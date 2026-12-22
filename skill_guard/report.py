"""Markdown (EN/ZH), JSON, and SARIF 2.1.0 report renderers for skill-guard."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .scanner import SkillReport

SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def _norm_lang(lang: str) -> str:
    return "zh" if (lang or "en").strip().lower().startswith("zh") else "en"


def render_json(reports: list[SkillReport]) -> str:
    payload = {
        "tool": "skill-guard",
        "version": __version__,
        "summary": {
            "files_scanned": len(reports),
            "passed": sum(1 for r in reports if r.verdict == "PASS"),
            "warned": sum(1 for r in reports if r.verdict == "WARN"),
            "blocked": sum(1 for r in reports if r.verdict == "BLOCK"),
            "total_findings": sum(len(r.findings) for r in reports),
            "total_tokens": sum(r.estimated_tokens for r in reports),
        },
        "reports": [r.to_dict() for r in reports],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(reports: list[SkillReport]) -> str:
    """Render GitHub Code Scanning compatible SARIF 2.1.0 JSON."""
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for rep in reports:
        for f in rep.findings:
            if f.rule_id not in rules_seen:
                rules_seen[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.category,
                    "shortDescription": {"text": f.message},
                    "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL.get(f.severity, "warning"),
                    "message": {"text": f.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": rep.path},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                }
            )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "skill-guard",
                        "version": __version__,
                        "informationUri": "https://github.com/dengking-lab/skill-guard",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def render_markdown(reports: list[SkillReport], *, lang: str = "en") -> str:
    code = _norm_lang(lang)
    passed = sum(1 for r in reports if r.verdict == "PASS")
    warned = sum(1 for r in reports if r.verdict == "WARN")
    blocked = sum(1 for r in reports if r.verdict == "BLOCK")

    if code == "zh":
        lines = [
            "# skill-guard 审计报告",
            "",
            f"> 扫描文件：**{len(reports)}** · 通过：**{passed}** · 警告：**{warned}** · 拦截：**{blocked}**",
            "",
            "| 文件 | 状态 | 信任分 | 估算 Token | 问题数 |",
            "| --- | --- | ---: | ---: | ---: |",
        ]
    else:
        lines = [
            "# skill-guard Audit Report",
            "",
            f"> Scanned: **{len(reports)}** · PASS: **{passed}** · WARN: **{warned}** · BLOCK: **{blocked}**",
            "",
            "| File | Verdict | Trust Score | Est. Tokens | Findings |",
            "| --- | --- | ---: | ---: | ---: |",
        ]

    for r in reports:
        lines.append(f"| `{r.path}` | **{r.verdict}** | {r.trust_score}/100 | ~{r.estimated_tokens:,} | {len(r.findings)} |")

    for r in reports:
        if not r.findings:
            continue
        lines.extend(["", f"## `{r.path}` ({r.verdict} · {r.trust_score}/100)", ""])
        for f in r.findings:
            snip = f" — `{f.snippet}`" if f.snippet else ""
            lines.append(f"- **[{f.severity.upper()}] {f.rule_id}** (line {f.line}, `{f.category}`): {f.message}{snip}")

    return "\n".join(lines).rstrip() + "\n"
