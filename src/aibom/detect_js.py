"""Heuristic detection of AI components in JavaScript / TypeScript.

Regex/line-based and zero-dependency — less precise than the Python AST detector,
but it covers the high-frequency idioms where most agentic AI now ships:
Vercel AI SDK, the OpenAI/Anthropic Node SDKs, LangChain.js / LangGraph.js, and
Mastra. A tree-sitter backend can replace these internals later without changing
the interface. MCP servers are detected separately (language-agnostic JSON).
"""
from __future__ import annotations

import re
from pathlib import Path

from .catalog import infer_capabilities
from .detect_python import _scan_secrets  # language-agnostic secret patterns
from .schema import Agent, Finding, Location, Model, Tool

JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

# provider function/class name -> canonical provider
_PROVIDER = {
    "openai": "openai", "createOpenAI": "openai", "ChatOpenAI": "openai",
    "OpenAI": "openai", "AzureOpenAI": "openai", "AzureChatOpenAI": "openai",
    "anthropic": "anthropic", "createAnthropic": "anthropic",
    "ChatAnthropic": "anthropic", "Anthropic": "anthropic",
    "google": "google", "createGoogleGenerativeAI": "google",
    "ChatGoogleGenerativeAI": "google", "GoogleGenerativeAI": "google",
    "mistral": "mistral", "groq": "groq", "xai": "xai", "cohere": "cohere",
    "deepseek": "deepseek", "togetherai": "together", "fireworks": "fireworks",
    "bedrock": "bedrock",
}

# Vercel-style provider call: openai('gpt-4o') / anthropic("claude-...")
_PROVIDER_CALL = re.compile(
    r"\b(openai|anthropic|google|mistral|groq|xai|cohere|deepseek|togetherai|fireworks|bedrock)"
    r"\s*\(\s*['\"]([A-Za-z0-9._:\-/]+)['\"]"
)
# Gateway / registry model IDs: "openai/gpt-4o", "xai/grok-...", languageModel("anthropic/...")
_MODEL_ID = re.compile(
    r"['\"]((?:openai|anthropic|google|xai|mistral|groq|cohere|deepseek|meta|"
    r"bedrock|azure|together|fireworks|perplexity)/[A-Za-z0-9._:\-]+)['\"]"
)
# client class construction: new ChatOpenAI({...}) / new OpenAI()
_CLIENT_NEW = re.compile(
    r"\bnew\s+(ChatOpenAI|ChatAnthropic|ChatGoogleGenerativeAI|AzureChatOpenAI|"
    r"OpenAI|Anthropic|AzureOpenAI|GoogleGenerativeAI)\b"
)
_MODEL_KW = re.compile(r"\bmodel(?:Name)?\s*:\s*['\"]([A-Za-z0-9._:\-/]+)['\"]")
_NAME_KW = re.compile(r"\b(?:name|id)\s*:\s*['\"]([A-Za-z0-9._\-]+)['\"]")

# tools
_TOOL_KEY = re.compile(r"(\w+)\s*:\s*tool\s*\(")                         # name: tool({...})
_TOOL_CONST = re.compile(r"\b(?:const|let|var)\s+(\w+)\s*=\s*tool\s*\(")  # const x = tool(
_LC_TOOL_NEW = re.compile(r"\bnew\s+(DynamicStructuredTool|DynamicTool|StructuredTool)\s*\(")
_MASTRA_TOOL = re.compile(r"\bcreateTool\s*\(\s*\{(.*?)\}", re.DOTALL)

# agents
_MASTRA_AGENT = re.compile(r"\bnew\s+Agent\s*\(\s*\{(.*?)\}\s*\)", re.DOTALL)
_FW_MARKERS = [
    (re.compile(r"\bcreateReactAgent\s*\("), "langgraph"),
    (re.compile(r"\bnew\s+AgentExecutor\s*\("), "langchain"),
    (re.compile(r"\bnew\s+StateGraph\s*\("), "langgraph"),
    (re.compile(r"\bcreateAgent\s*\("), "langchain"),
]
_VERCEL_CALL = re.compile(r"\b(generateText|streamText|generateObject)\s*\(")
_VERCEL_AGENTIC = re.compile(r"maxSteps|stopWhen|stepCountIs|maxToolRoundtrips|experimental_")
_VERCEL_TOOLS = re.compile(r"\btools\b|activeTools", re.IGNORECASE)


def _strip_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)        # block comments
    src = re.sub(r"(?<!:)//.*$", "", src, flags=re.M)            # line comments (keep URLs)
    return src


def _line(rel: str, code: str, pos: int) -> Location:
    return Location(rel, code.count("\n", 0, pos) + 1)


def _find_models(code: str, rel: str) -> list[Model]:
    out: list[Model] = []
    seen: set[tuple[str, str]] = set()

    def add(provider: str, name: str, pos: int, framework: str) -> None:
        key = (provider, name)
        if key in seen:
            return
        seen.add(key)
        out.append(Model(provider, name, _line(rel, code, pos), framework))

    for m in _PROVIDER_CALL.finditer(code):
        add(_PROVIDER.get(m.group(1), m.group(1)), m.group(2), m.start(), "vercel-ai-sdk")
    for m in _MODEL_ID.finditer(code):
        provider, _, name = m.group(1).partition("/")
        add(_PROVIDER.get(provider, provider), name, m.start(), "gateway")
    for m in _CLIENT_NEW.finditer(code):
        provider = _PROVIDER.get(m.group(1), "unknown")
        framework = "langchain" if m.group(1).startswith(("Chat", "AzureChat")) else "direct-sdk"
        km = _MODEL_KW.search(code[m.end():m.end() + 260])
        add(provider, km.group(1) if km else "unknown", m.start(), framework)
    return out


def _find_tools(code: str, rel: str) -> list[Tool]:
    out: list[Tool] = []
    seen: set[str] = set()

    def add(name: str, pos: int) -> None:
        if not name or name in seen:
            return
        seen.add(name)
        out.append(Tool(name, _line(rel, code, pos), kind="tool_object",
                        capabilities=infer_capabilities(name)))

    for rx in (_TOOL_KEY, _TOOL_CONST):
        for m in rx.finditer(code):
            add(m.group(1), m.start())
    for m in _LC_TOOL_NEW.finditer(code):
        nm = _NAME_KW.search(code[m.end():m.end() + 260])
        add(nm.group(1) if nm else "tool", m.start())
    for m in _MASTRA_TOOL.finditer(code):
        nm = _NAME_KW.search(m.group(1))
        if nm:
            add(nm.group(1), m.start())
    return out


def _find_agents(code: str, rel: str, tools: list[Tool], models: list[Model]) -> list[Agent]:
    stem = Path(rel).name
    for suf in sorted(JS_SUFFIXES, key=len, reverse=True):
        if stem.endswith(suf):
            stem = stem[: -len(suf)]
            break
    tool_names = list(dict.fromkeys(t.name for t in tools))
    model_names = list(dict.fromkeys(
        m.name if m.name != "unknown" else f"{m.provider}:unknown" for m in models
    ))

    agents: list[Agent] = []
    made: set[tuple[str, str]] = set()

    def add(name: str, framework: str, pos: int) -> None:
        key = (name, framework)
        if key in made:
            return
        made.add(key)
        agents.append(Agent(name=name, framework=framework, location=_line(rel, code, pos),
                            models=model_names, tools=tool_names, has_human_in_loop=False))

    # Mastra: `new Agent({ name: '...' , ... })`
    for m in _MASTRA_AGENT.finditer(code):
        nm = _NAME_KW.search(m.group(1))
        add(nm.group(1) if nm else stem, "mastra", m.start())
    # One agent per framework marker present in the file
    for rx, framework in _FW_MARKERS:
        m = rx.search(code)
        if m:
            add(stem, framework, m.start())
    # Vercel AI SDK agentic loop: generateText/streamText with tools + a stop condition
    for m in _VERCEL_CALL.finditer(code):
        window = code[m.start():m.start() + 900]
        if _VERCEL_TOOLS.search(window) and _VERCEL_AGENTIC.search(window):
            add(stem, "vercel-ai-sdk", m.start())
            break
    return agents


def scan_js_file(path: Path, root: Path) -> tuple[list[Model], list[Tool], list[Agent], list[Finding]]:
    rel = str(path.relative_to(root))
    try:
        src = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return [], [], [], []
    code = _strip_comments(src)
    models = _find_models(code, rel)
    tools = _find_tools(code, rel)
    agents = _find_agents(code, rel, tools, models)
    secrets = _scan_secrets(src, rel)  # run on raw source
    return models, tools, agents, secrets
