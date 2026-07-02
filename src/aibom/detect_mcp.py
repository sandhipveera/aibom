"""Detection of MCP servers from config files.

MCP servers are declared in JSON configs (.mcp.json, claude_desktop_config.json,
.cursor/mcp.json, etc.) under an "mcpServers" object. This is the freshest,
least-covered part of the market and the prototype's differentiator.
"""

from __future__ import annotations

import json
from pathlib import Path

from .catalog import classify_mcp_server
from .schema import Location, MCPServer

MCP_CONFIG_NAMES = {
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
}


def is_mcp_config(path: Path) -> bool:
    return path.name in MCP_CONFIG_NAMES or (path.suffix == ".json" and "mcp" in path.name.lower())


def scan_mcp_config(path: Path, root: Path) -> list[MCPServer]:
    rel = str(path.relative_to(root))
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return []

    servers_obj = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers_obj, dict):
        return []

    out: list[MCPServer] = []
    for name, cfg in servers_obj.items():
        if not isinstance(cfg, dict):
            continue
        command = cfg.get("command", "")
        args = cfg.get("args", []) or []
        args = [str(a) for a in args]
        caps, scope = classify_mcp_server(command + " " + " ".join(args), args)
        out.append(
            MCPServer(
                name=name,
                command=(command + " " + " ".join(args)).strip(),
                location=Location(rel, 0),
                args=args,
                capabilities=caps,
                scope=scope,
            )
        )
    return out
