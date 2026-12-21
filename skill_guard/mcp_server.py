"""Zero-dependency stdio MCP server (JSON-RPC 2.0) for skill-guard."""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .converter import convert_skill
from .scanner import audit_text, scan_path

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "scan_skill_path",
        "description": "Recursively scan a file or directory of AI agent skills (SKILL.md, AGENTS.md, CLAUDE.md, .mdc) for prompt injection, dangerous commands, Trojan Unicode, frontmatter errors, and token bloat.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory path to scan."},
                "token_budget": {"type": "integer", "minimum": 100, "default": 2500},
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_skill_text",
        "description": "Audit raw SKILL.md / AGENTS.md text content for security risks and quality issues.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw markdown text of the skill or rules file."},
                "filename": {"type": "string", "default": "SKILL.md"},
                "token_budget": {"type": "integer", "minimum": 100, "default": 2500},
            },
            "required": ["content"],
        },
    },
    {
        "name": "convert_skill_format",
        "description": "Convert a SKILL.md document into Cursor (.mdc), Codex/OpenAI (AGENTS.md), or GitHub Copilot instructions format.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "target_format": {"type": "string", "enum": ["cursor", "agents", "copilot"]},
            },
            "required": ["content", "target_format"],
        },
    },
]


def _text_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "scan_skill_path":
            reps = scan_path(str(args["path"]), token_budget=int(args.get("token_budget", 2500)))
            return _text_result(json.dumps([r.to_dict() for r in reps], indent=2, ensure_ascii=False))
        if name == "audit_skill_text":
            rep = audit_text(
                str(args["content"]),
                path=str(args.get("filename", "SKILL.md")),
                token_budget=int(args.get("token_budget", 2500)),
            )
            return _text_result(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
        if name == "convert_skill_format":
            out = convert_skill(str(args["content"]), str(args["target_format"]))
            return _text_result(out)
        return _text_result(f"Unknown tool: {name}", is_error=True)
    except (OSError, ValueError, KeyError) as exc:
        return _text_result(str(exc), is_error=True)


def handle_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}
    if msg_id is None:
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "skill-guard", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "arguments must be an object"}}
        return {"jsonrpc": "2.0", "id": msg_id, "result": _call_tool(str(params.get("name") or ""), args)}
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def serve_stdio() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        if not isinstance(msg, dict):
            continue
        resp = handle_message(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
