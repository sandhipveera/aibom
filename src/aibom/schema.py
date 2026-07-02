"""AI-BOM schema — the core data model for the Agentic AI Posture tool.

Deliberately stdlib-only (dataclasses) for the Phase-0 prototype so it runs with
zero install. In the real product these become Pydantic models shared with the
FastAPI API layer.

The graph we build per repo:

    Agent ──uses──> Model
      │
      └──grants──> Tool ──(if MCP)──> MCPServer
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Location:
    """Where in the codebase a component was detected."""

    file: str
    line: int

    def __str__(self) -> str:
        return f"{self.file}:{self.line}"


@dataclass
class Model:
    """An LLM endpoint an agent talks to."""

    provider: str  # openai | anthropic | google | unknown
    name: str  # e.g. gpt-4o, claude-opus-4-8 (or "unknown")
    location: Location
    framework: str = "direct-sdk"  # langchain | crewai | autogen | direct-sdk


@dataclass
class Tool:
    """A capability granted to an agent."""

    name: str
    location: Location
    kind: str  # decorator | tool_object | function | mcp
    # Coarse capability tags inferred from name/source — drives risk scoring.
    capabilities: list[str] = field(default_factory=list)
    mcp_server: Optional[str] = None


@dataclass
class MCPServer:
    """A Model Context Protocol server wired into the project."""

    name: str
    command: str  # the launch command, e.g. "npx @modelcontextprotocol/server-filesystem /"
    location: Location
    args: list[str] = field(default_factory=list)
    # Inferred from the known-server catalog + args.
    capabilities: list[str] = field(default_factory=list)
    scope: str = "unknown"  # broad | scoped | unknown


@dataclass
class Agent:
    """An autonomous LLM agent — the unit AppSec cares about governing."""

    name: str
    framework: str
    location: Location
    models: list[str] = field(default_factory=list)  # model names
    tools: list[str] = field(default_factory=list)  # tool names
    has_human_in_loop: bool = False


@dataclass
class Finding:
    """A risk/posture issue mapped to a standard."""

    rule_id: str
    title: str
    severity: Severity
    location: Location
    detail: str
    standard: str  # e.g. "OWASP LLM06: Excessive Agency"
    component: str = ""  # name of the agent/tool/server implicated


@dataclass
class AIBOM:
    """The full AI Bill of Materials for one scanned target."""

    target: str
    agents: list[Agent] = field(default_factory=list)
    models: list[Model] = field(default_factory=list)
    tools: list[Tool] = field(default_factory=list)
    mcp_servers: list[MCPServer] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    secrets: list[Finding] = field(default_factory=list)

    def to_json(self) -> str:
        def _enc(o):
            if isinstance(o, Enum):
                return o.value
            return asdict(o) if hasattr(o, "__dataclass_fields__") else str(o)

        return json.dumps(self, default=_enc, indent=2)
