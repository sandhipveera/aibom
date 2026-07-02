"""Risk rules over the AI-BOM, each mapped to a standard (OWASP LLM Top 10).

This is the posture engine. In production the fuzzy rules (e.g. "is this agent
prompt-injection reachable?") would add an LLM-judge pass on top of these
deterministic checks — the verity rule+judge pattern.
"""

from __future__ import annotations

from .catalog import DESTRUCTIVE_CAPS
from .schema import AIBOM, Finding, Severity

OWASP = {
    "excessive_agency": "OWASP LLM06: Excessive Agency",
    "supply_chain": "OWASP LLM03: Supply Chain",
    "prompt_injection": "OWASP LLM01: Prompt Injection",
    "info_disclosure": "OWASP LLM02: Sensitive Information Disclosure",
    "unbounded": "OWASP LLM10: Unbounded Consumption",
}


def evaluate(bom: AIBOM) -> list[Finding]:
    findings: list[Finding] = []
    tool_caps = {t.name: t.capabilities for t in bom.tools}

    # R1: Over-permissioned / broad-scope MCP server.
    for s in bom.mcp_servers:
        if s.scope == "broad":
            findings.append(Finding(
                rule_id="MCP-001",
                title=f"Broadly-scoped MCP server '{s.name}'",
                severity=Severity.HIGH,
                location=s.location,
                detail=f"Server '{s.name}' ({s.command}) grants {', '.join(s.capabilities) or 'wide'} "
                       f"access with broad scope. Constrain it to specific paths/resources.",
                standard=OWASP["excessive_agency"],
                component=s.name,
            ))
        # R2: exec/shell MCP server at all is notable.
        if "exec" in s.capabilities:
            findings.append(Finding(
                rule_id="MCP-002",
                title=f"MCP server '{s.name}' can execute commands",
                severity=Severity.HIGH,
                location=s.location,
                detail="Command/shell execution exposed to an LLM is a high-impact agency risk.",
                standard=OWASP["excessive_agency"],
                component=s.name,
            ))
        # R3: unknown/untrusted server.
        if s.scope == "unknown":
            findings.append(Finding(
                rule_id="MCP-003",
                title=f"Unrecognized MCP server '{s.name}'",
                severity=Severity.MEDIUM,
                location=s.location,
                detail="Server not in the known-good catalog; verify its source and granted scope.",
                standard=OWASP["supply_chain"],
                component=s.name,
            ))

    # R4: Agent holds destructive tools with no human-in-the-loop.
    for a in bom.agents:
        agent_caps: set[str] = set()
        for tname in a.tools:
            agent_caps.update(tool_caps.get(tname, []))
        destructive = agent_caps & DESTRUCTIVE_CAPS
        if destructive and not a.has_human_in_loop:
            findings.append(Finding(
                rule_id="AGENT-001",
                title=f"Agent '{a.name}' has destructive tools without human approval",
                severity=Severity.HIGH,
                location=a.location,
                detail=f"Agent can {', '.join(sorted(destructive))} but has no human-in-the-loop gate.",
                standard=OWASP["excessive_agency"],
                component=a.name,
            ))
        # R5: Agent with no tools but exec-capable model is fine; agent with many tools = wide blast radius.
        if len(a.tools) >= 5:
            findings.append(Finding(
                rule_id="AGENT-002",
                title=f"Agent '{a.name}' has a wide tool surface ({len(a.tools)} tools)",
                severity=Severity.LOW,
                location=a.location,
                detail="Large tool surfaces increase prompt-injection blast radius; review necessity.",
                standard=OWASP["prompt_injection"],
                component=a.name,
            ))

    return findings
