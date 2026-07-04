"""JS/TS detection — ground truth over the sample_js fixtures."""
from __future__ import annotations

from pathlib import Path

from aibom.scan import scan_target

FIXTURES = Path(__file__).parent / "fixtures" / "sample_js"


def _scan():
    return scan_target(str(FIXTURES))


def test_models_across_frameworks():
    bom = _scan()
    got = {(m.provider, m.name) for m in bom.models}
    # Vercel provider calls, LangChain client, OpenAI node client
    assert ("openai", "gpt-4o") in got            # agent.ts + openai-node.mjs
    assert ("anthropic", "claude-3-5-sonnet-latest") in got  # mastra.ts
    assert ("openai", "gpt-4o-mini") in got       # langchain.ts ChatOpenAI


def test_tools_detected():
    bom = _scan()
    names = {t.name for t in bom.tools if t.kind != "mcp"}
    assert {"deleteUser", "searchDocs", "get_weather"} <= names


def test_agents_across_frameworks():
    bom = _scan()
    frameworks = {a.framework for a in bom.agents}
    assert "vercel-ai-sdk" in frameworks   # agent.ts (tools + maxSteps)
    assert "mastra" in frameworks          # mastra.ts
    assert "langgraph" in frameworks       # langchain.ts createReactAgent
    mastra = next(a for a in bom.agents if a.framework == "mastra")
    assert mastra.name == "support-agent"


def test_destructive_tool_triggers_agent_finding():
    bom = _scan()
    # deleteUser -> capability 'delete'; the Vercel agent holds it with no HITL
    rules = {f.rule_id for f in bom.findings}
    assert "AGENT-001" in rules


def test_vercel_agent_links_file_local_tools_and_model():
    bom = _scan()
    agent = next(
        a for a in bom.agents if a.framework == "vercel-ai-sdk" and "deleteUser" in a.tools
    )
    assert "gpt-4o" in agent.models


def test_gateway_model_ids():
    # AI SDK v5 gateway idiom: "provider/model" string IDs (models list + languageModel call)
    bom = _scan()
    got = {(m.provider, m.name) for m in bom.models}
    assert ("openai", "gpt-4o") in got
    assert ("xai", "grok-2") in got
    assert ("anthropic", "claude-3-5-sonnet") in got
