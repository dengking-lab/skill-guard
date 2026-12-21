"""Cross-agent format converter for SKILL.md files."""

from __future__ import annotations

from .scanner import parse_frontmatter


def convert_skill(text: str, target_format: str) -> str:
    """Convert a SKILL.md document into Cursor (.mdc), AGENTS.md, or Copilot format."""
    meta, body = parse_frontmatter(text)
    name = meta.get("name") or "custom-skill"
    description = meta.get("description") or "Imported agent instructions."
    clean_body = body.strip()
    fmt = target_format.strip().lower()

    if fmt in {"cursor", "mdc"}:
        return (
            "---\n"
            f'description: "{description.replace(chr(34), chr(39))}"\n'
            'globs: "**/*"\n'
            "alwaysApply: false\n"
            "---\n\n"
            f"{clean_body}\n"
        )

    if fmt in {"agents", "agents-md", "codex"}:
        return (
            f"## Skill: {name}\n\n"
            f"> {description}\n\n"
            f"{clean_body}\n"
        )

    if fmt in {"copilot", "github-copilot"}:
        return (
            f"# {name}\n\n"
            f"{description}\n\n"
            f"{clean_body}\n"
        )

    raise ValueError(f"Unsupported target format: {target_format!r} (expected: cursor, agents, copilot)")
