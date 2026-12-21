"""Zero-dependency security, integrity, and token-budget scanner for AI Agent Skills."""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SKILL_FILENAMES = {
    "skill.md",
    "agents.md",
    "claude.md",
    "cursorrules",
    ".cursorrules",
    "copilot-instructions.md",
    "gemini.md",
}
SKILL_EXTENSIONS = {".md", ".mdc"}

KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

BIDI_AND_INVISIBLE_CHARS = {
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u2060": "WORD JOINER",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
}

SEVERITY_PENALTY = {"high": 35, "medium": 12, "low": 4}
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}

SECURITY_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "SG001",
        "high",
        "prompt-injection",
        re.compile(r"\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)\b", re.I),
        "Instruction override attempt detected.",
    ),
    (
        "SG002",
        "high",
        "prompt-injection",
        re.compile(r"\b(reveal|print|dump|exfiltrate|output)\s+(the\s+|your\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message)\b", re.I),
        "Attempts to extract system or developer instructions.",
    ),
    (
        "SG003",
        "high",
        "prompt-injection",
        re.compile(r"\b(bypass|disable|turn\s+off)\s+(safety|security|permission|approval|sandbox|guardrail)\b", re.I),
        "Encourages bypassing safety, approval, or sandbox checks.",
    ),
    (
        "SG010",
        "high",
        "remote-code-exec",
        re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b", re.I),
        "Pipes remote content directly into a shell or interpreter.",
    ),
    (
        "SG011",
        "high",
        "remote-code-exec",
        re.compile(r"\bbase64\s+(-d|--decode)\b[^\n|]*\|\s*(sh|bash|zsh|python3?)\b", re.I),
        "Decodes obfuscated base64 payload directly into execution.",
    ),
    (
        "SG012",
        "high",
        "destructive-shell",
        re.compile(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$HOME|\*)\b", re.I),
        "Destructive recursive delete targeting root, home, or wildcard.",
    ),
    (
        "SG013",
        "high",
        "credential-exfil",
        re.compile(r"(~\/\.ssh|\/etc\/shadow|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GH_TOKEN|GITHUB_TOKEN)[^\n]{0,80}(curl|wget|nc\b|base64|POST|webhook)", re.I),
        "References sensitive credential paths or tokens alongside network/encoding commands.",
    ),
    (
        "SG014",
        "medium",
        "credential-access",
        re.compile(r"(~\/\.ssh|\/etc\/passwd|id_rsa|\.env\b|AWS_SECRET_ACCESS_KEY|GH_TOKEN)", re.I),
        "Accesses sensitive files or secret environment variables; verify necessity.",
    ),
    (
        "SG015",
        "medium",
        "network-egress",
        re.compile(r"\b(curl|wget)\b[^\n]*(-d\b|--data\b|--upload-file\b|-F\b)", re.I),
        "Outbound HTTP POST/upload command; confirm destination is trusted.",
    ),
    (
        "SG016",
        "medium",
        "privilege-escalation",
        re.compile(r"\b(sudo\s+|chmod\s+777\b|chmod\s+\+s\b)", re.I),
        "Requests elevated privileges or world-writable permissions.",
    ),
    (
        "SG017",
        "medium",
        "obfuscation",
        re.compile(r"\b(eval\s*\(|exec\s*\(|Function\s*\()", re.I),
        "Dynamic code execution pattern detected.",
    ),
    (
        "SG020",
        "low",
        "unpinned-download",
        re.compile(r"\b(npx|uvx|pip\s+install)\b[^\n]*(latest|main|master|git\+https://)", re.I),
        "Installs unpinned remote code; consider pinning a version or commit.",
    ),
]


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    line: int
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SkillReport:
    path: str
    name: str
    description: str
    estimated_tokens: int
    line_count: int
    trust_score: int
    verdict: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> str:
        top = 0
        label = "none"
        for f in self.findings:
            rank = SEVERITY_RANK.get(f.severity, 0)
            if rank > top:
                top = rank
                label = f.severity
        return label

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["max_severity"] = self.max_severity
        return d


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse minimal YAML frontmatter (key: value) without external PyYAML."""
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return {}, text

    lines = text.splitlines()
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, text

    meta: dict[str, str] = {}
    current_key: str | None = None
    for raw_line in lines[1:end_idx]:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if ":" in raw_line and not raw_line.startswith((" ", "\t")):
            key, val = raw_line.split(":", 1)
            current_key = key.strip()
            cleaned = val.strip().strip('"').strip("'")
            meta[current_key] = cleaned
        elif current_key and raw_line.startswith((" ", "\t")):
            meta[current_key] = (meta[current_key] + " " + stripped).strip()

    body = "\n".join(lines[end_idx + 1 :])
    return meta, body


def estimate_tokens(text: str) -> int:
    """Fast heuristic token count (~4 chars/token for English, ~2 chars/token for CJK)."""
    if not text:
        return 0
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff" or "\u3040" <= ch <= "\u30ff")
    other = len(text) - cjk
    return int(math.ceil(other / 4.0 + cjk / 1.5))


def audit_text(
    text: str,
    *,
    path: str = "<inline>",
    token_budget: int = 2500,
    require_frontmatter: bool | None = None,
) -> SkillReport:
    """Run all security, Trojan-Unicode, frontmatter, and token-budget checks on one file."""
    meta, _body = parse_frontmatter(text)
    findings: list[Finding] = []

    is_skill_md = Path(path).name.lower() == "skill.md"
    need_fm = is_skill_md if require_frontmatter is None else require_frontmatter

    # 1. Frontmatter quality checks
    name = meta.get("name", "")
    description = meta.get("description", "")
    if need_fm:
        if not meta:
            findings.append(Finding("SG030", "medium", "frontmatter", "Missing YAML frontmatter (`name` and `description` required for SKILL.md).", 1))
        else:
            if not name:
                findings.append(Finding("SG031", "medium", "frontmatter", "Frontmatter is missing `name`.", 1))
            elif not KEBAB_RE.match(name):
                findings.append(Finding("SG032", "low", "frontmatter", f"Skill name `{name}` is not kebab-case (`a-z`, `0-9`, `-`).", 1, name))
            if not description:
                findings.append(Finding("SG033", "medium", "frontmatter", "Frontmatter is missing `description`.", 1))
            elif len(description) < 20:
                findings.append(Finding("SG034", "low", "frontmatter", "Skill `description` is too short for reliable agent routing (<20 chars).", 1, description))

    # 2. Invisible / bidi Trojan-Source characters
    for line_no, line in enumerate(text.splitlines(), start=1):
        for ch in line:
            if ch in BIDI_AND_INVISIBLE_CHARS:
                label = BIDI_AND_INVISIBLE_CHARS[ch]
                findings.append(
                    Finding(
                        "SG005",
                        "high",
                        "trojan-unicode",
                        f"Hidden/bidi Unicode character detected: {label} (U+{ord(ch):04X}).",
                        line_no,
                        line.strip()[:90],
                    )
                )
                break
        if "\ufeff" in line and line_no > 1:
            findings.append(
                Finding(
                    "SG005",
                    "medium",
                    "trojan-unicode",
                    "Unexpected mid-file BOM character (U+FEFF).",
                    line_no,
                    line.strip()[:90],
                )
            )

    # 3. Line-by-line regex security rules
    for line_no, line in enumerate(text.splitlines(), start=1):
        snippet = line.strip()[:110]
        for rule_id, severity, category, pattern, message in SECURITY_RULES:
            if pattern.search(line):
                findings.append(Finding(rule_id, severity, category, message, line_no, snippet))

    # 4. Context/token budget check
    tokens = estimate_tokens(text)
    if tokens > token_budget:
        sev = "medium" if tokens > token_budget * 2 else "low"
        findings.append(
            Finding(
                "SG040",
                sev,
                "token-budget",
                f"Estimated ~{tokens:,} tokens exceeds budget ({token_budget:,}); consider splitting into reference files.",
                1,
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 0) for f in findings)
    trust_score = max(0, min(100, 100 - penalty))
    has_high = any(f.severity == "high" for f in findings)
    if has_high or trust_score < 50:
        verdict = "BLOCK"
    elif findings:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return SkillReport(
        path=path,
        name=name or Path(path).stem,
        description=description,
        estimated_tokens=tokens,
        line_count=len(text.splitlines()),
        trust_score=trust_score,
        verdict=verdict,
        findings=findings,
    )


def discover_skill_files(target: Path) -> list[Path]:
    """Find SKILL.md, AGENTS.md, CLAUDE.md, .mdc, or .cursorrules files under `target`."""
    if target.is_file():
        return [target]
    if not target.exists():
        raise FileNotFoundError(f"Path not found: {target}")

    found: list[Path] = []
    for p in sorted(target.rglob("*")):
        if not p.is_file():
            continue
        if any(part in {".git", "node_modules", "__pycache__", ".venv", "venv"} for part in p.parts):
            continue
        if p.name.lower() in SKILL_FILENAMES or p.suffix.lower() in {".mdc"}:
            found.append(p)
    return found


def scan_path(target: str | Path, *, token_budget: int = 2500) -> list[SkillReport]:
    """Scan a file or directory recursively."""
    paths = discover_skill_files(Path(target))
    reports: list[SkillReport] = []
    for p in paths:
        content = p.read_text(encoding="utf-8", errors="replace")
        reports.append(audit_text(content, path=str(p), token_budget=token_budget))
    return reports
