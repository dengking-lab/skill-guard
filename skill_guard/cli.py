"""Command-line interface for skill-guard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .converter import convert_skill
from .mcp_server import serve_stdio
from .report import render_json, render_markdown, render_sarif
from .scanner import SEVERITY_RANK, scan_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-guard",
        description="Zero-dependency security, integrity, and token-budget auditor for AI Agent Skills.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan one or more skill files or directories recursively.")
    scan.add_argument("targets", nargs="*", default=["."], help="Paths to SKILL.md, AGENTS.md, or directories (default: .).")
    scan.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown", help="Output format.")
    scan.add_argument("--lang", choices=["en", "zh"], default="en", help="Display language for Markdown reports (default: en).")
    scan.add_argument("--token-budget", type=int, default=2500, help="Warn when estimated tokens exceed this budget (default: 2500).")
    scan.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high", help="Exit with code 2 when findings meet this severity (default: high).")
    scan.add_argument("--output", "-o", help="Write output to file path.")

    conv = sub.add_parser("convert", help="Convert SKILL.md into Cursor (.mdc), AGENTS.md, or Copilot format.")
    conv.add_argument("file", help="Path to source SKILL.md file.")
    conv.add_argument("--to", dest="target_format", choices=["cursor", "agents", "copilot"], required=True, help="Target format.")
    conv.add_argument("--output", "-o", help="Write converted output to file path.")

    sub.add_parser("mcp", help="Run the zero-dependency stdio MCP server.")
    return parser


def _write_output(content: str, output_path: str | None) -> None:
    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "mcp":
            return serve_stdio()

        if args.command == "convert":
            src = Path(args.file).read_text(encoding="utf-8")
            _write_output(convert_skill(src, args.target_format), args.output)
            return 0

        if args.command == "scan":
            reports = []
            for t in (args.targets or ["."]):
                reports.extend(scan_path(t, token_budget=args.token_budget))
            if args.format == "json":
                out = render_json(reports)
            elif args.format == "sarif":
                out = render_sarif(reports)
            else:
                out = render_markdown(reports, lang=args.lang)
            _write_output(out, args.output)

            threshold = SEVERITY_RANK[args.fail_on]
            if threshold > 0:
                worst = max((SEVERITY_RANK.get(r.max_severity, 0) for r in reports), default=0)
                if worst >= threshold:
                    return 2
            return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
