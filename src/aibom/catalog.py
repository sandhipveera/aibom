"""Detection knowledge: what to look for and how risky it is.

This catalog is the seed of the product's moat. In production it grows
continuously (the "research treadmill") and would be versioned + signed. For the
Phase-0 prototype it's a hand-curated starting set that's good enough to prove
detection works on real code.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# LLM client classes / factories -> (provider, framework)
# Matched against the call name in the AST (e.g. `ChatAnthropic(...)`).
# ---------------------------------------------------------------------------
LLM_CLIENTS: dict[str, tuple[str, str]] = {
    # LangChain
    "ChatOpenAI": ("openai", "langchain"),
    "ChatAnthropic": ("anthropic", "langchain"),
    "ChatGoogleGenerativeAI": ("google", "langchain"),
    "AzureChatOpenAI": ("openai", "langchain"),
    # Direct SDKs
    "OpenAI": ("openai", "direct-sdk"),
    "AsyncOpenAI": ("openai", "direct-sdk"),
    "Anthropic": ("anthropic", "direct-sdk"),
    "AsyncAnthropic": ("anthropic", "direct-sdk"),
    # Google
    "GenerativeModel": ("google", "direct-sdk"),
}

# Keyword args that carry the model name, in priority order.
MODEL_KWARGS = ("model", "model_name", "deployment_name", "azure_deployment")

# ---------------------------------------------------------------------------
# Agent constructors -> framework. Matched against the call name.
# ---------------------------------------------------------------------------
AGENT_CONSTRUCTORS: dict[str, str] = {
    "create_react_agent": "langchain",
    "create_openai_functions_agent": "langchain",
    "create_tool_calling_agent": "langchain",
    "AgentExecutor": "langchain",
    "initialize_agent": "langchain",
    "Agent": "crewai",  # also AutoGen ConversableAgent below
    "ConversableAgent": "autogen",
    "AssistantAgent": "autogen",
    "ReActAgent": "llamaindex",
    "FunctionAgent": "llamaindex",
}

# ---------------------------------------------------------------------------
# Tool decorators / constructors. Matched against decorator or call name.
# ---------------------------------------------------------------------------
TOOL_DECORATORS = {"tool"}
TOOL_CONSTRUCTORS = {"Tool", "StructuredTool", "FunctionTool", "Tool.from_function"}

# ---------------------------------------------------------------------------
# Capability inference: substring in a tool/server name -> capability tag.
# Capability tags drive the risk rules.
# ---------------------------------------------------------------------------
CAPABILITY_KEYWORDS: dict[str, list[str]] = {
    "filesystem": ["file", "fs", "read_file", "write_file", "directory", "path"],
    "exec": ["shell", "bash", "exec", "command", "subprocess", "run_code", "python_repl", "terminal"],
    "network": ["http", "request", "fetch", "url", "api_call", "webhook", "curl"],
    "database": ["sql", "query", "database", "db_", "postgres", "mongo"],
    "delete": ["delete", "remove", "drop", "destroy", "rm_"],
    "email": ["email", "smtp", "send_mail", "sendgrid"],
    "secrets": ["secret", "credential", "token", "api_key", "vault"],
    "git": ["git_", "github", "commit", "push", "merge"],
    "payments": ["payment", "stripe", "charge", "refund", "transfer"],
}

# Destructive capabilities that warrant human-in-the-loop.
DESTRUCTIVE_CAPS = {"exec", "delete", "payments", "email", "git"}

# ---------------------------------------------------------------------------
# Known MCP servers -> (capabilities, base risk). The args are inspected to
# decide whether scope is broad or scoped.
# ---------------------------------------------------------------------------
MCP_SERVER_CATALOG: dict[str, dict] = {
    "server-filesystem": {"caps": ["filesystem"], "broad_args": ["/", "~", "$HOME", "/Users", "/home"]},
    "server-shell": {"caps": ["exec"], "broad_args": []},
    "server-git": {"caps": ["git", "filesystem"], "broad_args": []},
    "server-github": {"caps": ["git", "network"], "broad_args": []},
    "server-postgres": {"caps": ["database"], "broad_args": []},
    "server-sqlite": {"caps": ["database"], "broad_args": []},
    "server-brave-search": {"caps": ["network"], "broad_args": []},
    "server-fetch": {"caps": ["network"], "broad_args": []},
    "server-slack": {"caps": ["network", "email"], "broad_args": []},
    "server-memory": {"caps": [], "broad_args": []},
    "server-puppeteer": {"caps": ["network", "exec"], "broad_args": []},
}


def infer_capabilities(name: str) -> list[str]:
    """Map a tool/function name to coarse capability tags."""
    lowered = name.lower()
    caps = []
    for cap, keywords in CAPABILITY_KEYWORDS.items():
        if any(kw in lowered for kw in keywords):
            caps.append(cap)
    return caps


def classify_mcp_server(command: str, args: list[str]) -> tuple[list[str], str]:
    """Return (capabilities, scope) for an MCP server from its launch command."""
    blob = (command + " " + " ".join(args)).lower()
    caps: list[str] = []
    scope = "scoped"
    matched = None
    for key, meta in MCP_SERVER_CATALOG.items():
        if key in blob:
            matched = meta
            caps.extend(meta["caps"])
            break
    if matched is None:
        # Unknown server — infer from the command name, treat scope as unknown.
        caps = infer_capabilities(blob)
        return list(dict.fromkeys(caps)), "unknown"

    # Known server: decide scope from args.
    broad_markers = matched["broad_args"]
    all_args = " ".join(args) if args else command
    if broad_markers and any(b in all_args for b in broad_markers):
        scope = "broad"
    elif "filesystem" in caps and not args:
        scope = "broad"  # filesystem server with no path = everything
    return list(dict.fromkeys(caps)), scope
