"""AST-based detection of agents, models, tools and secrets in Python source.

stdlib `ast` only. This is the proof that we can auto-extract the AI-BOM from
real LangChain/CrewAI/AutoGen/direct-SDK code without running it.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from .catalog import (
    AGENT_CONSTRUCTORS,
    LLM_CLIENTS,
    MODEL_KWARGS,
    TOOL_CONSTRUCTORS,
    TOOL_DECORATORS,
    infer_capabilities,
)
from .schema import Agent, Finding, Location, Model, Severity, Tool

# LangChain builders that produce a runnable later wrapped by an executor.
_BUILDER_CONSTRUCTORS = {
    "create_react_agent",
    "create_openai_functions_agent",
    "create_tool_calling_agent",
}

# Loose patterns for hardcoded provider keys.
SECRET_PATTERNS = [
    ("openai-key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("anthropic-key", re.compile(r"sk-ant-[A-Za-z0-9\-]{20,}")),
    ("aws-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google-key", re.compile(r"AIza[0-9A-Za-z\-_]{30,}")),
]


@dataclass
class ModuleInfo:
    """Per-file symbol table consumed by the cross-file link pass in scan.py."""

    relpath: str
    module: str  # dotted module path, e.g. "src.react_agent.tools"
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # local -> (module, original)
    tool_lists: dict[str, list[str]] = field(default_factory=dict)  # list var -> tool names
    tool_names: set[str] = field(default_factory=set)  # tools defined here
    model_vars: dict[str, str] = field(default_factory=dict)  # var -> model name
    # Model names found as config defaults, e.g. a Configuration dataclass with
    # `model: str = field(default="anthropic/claude-...")` — LangGraph templates.
    model_defaults: list[str] = field(default_factory=list)


def _module_of(relpath: str) -> str:
    """`src/react_agent/tools.py` -> `src.react_agent.tools`; drop `__init__`."""
    parts = relpath[:-3].split("/") if relpath.endswith(".py") else relpath.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _call_name(node: ast.Call) -> str:
    """Best-effort dotted/simple name for a call's function."""
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ""


def _str_arg(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kwarg(node: ast.Call, names: tuple[str, ...]) -> str | None:
    for kw in node.keywords:
        if kw.arg in names:
            v = _str_arg(kw.value)
            if v:
                return v
    return None


class PythonScanner(ast.NodeVisitor):
    def __init__(self, relpath: str):
        self.relpath = relpath
        self.models: list[Model] = []
        self.tools: list[Tool] = []
        self.agents: list[Agent] = []
        # Track the most recently seen models/tools so a nearby agent can claim them.
        self._recent_model_names: list[str] = []
        self._recent_tool_names: list[str] = []
        # LangGraph idiom signals (no explicit agent/tool constructors).
        self._graph_builder = False   # saw StateGraph(...)
        self._graph_compiled = False  # saw .compile(...)
        self._binds_tools = False     # saw .bind_tools(...)
        self._graph_loc: Location | None = None
        self._tool_list_names: list[str] = []  # names from `TOOLS = [...]`
        # Cross-file linkage state.
        self.module = _module_of(relpath)
        self.imports: dict[str, tuple[str, str]] = {}  # local -> (module, original)
        self._tool_lists: dict[str, list[str]] = {}  # list var -> element names
        self._model_vars: dict[str, str] = {}  # var -> model name
        self._model_defaults: list[str] = []  # config-default model names
        # Imported names used as tools/models that only the link pass can resolve.
        self._pending_tool_refs: list[str] = []
        self._pending_model_refs: list[str] = []

    def _loc(self, node: ast.AST) -> Location:
        return Location(self.relpath, getattr(node, "lineno", 0))

    # `from pkg.tools import TOOLS` / `from .tools import TOOLS as T` ----------
    def visit_ImportFrom(self, node: ast.ImportFrom):
        if node.level:  # relative import: resolve against this file's package
            pkg = self.module.split(".")[:-1]
            pkg = pkg[: len(pkg) - (node.level - 1)] if node.level > 1 else pkg
            src = ".".join(pkg + ([node.module] if node.module else []))
        else:
            src = node.module or ""
        for alias in node.names:
            self.imports[alias.asname or alias.name] = (src, alias.name)
        self.generic_visit(node)

    # Module-level `TOOLS = [search, ...]` — bare functions used as tools.
    # Also captures `llm = ChatOpenAI(...)` so imported model vars can link.
    def visit_Assign(self, node: ast.Assign):
        targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        self._handle_tool_list(targets, node.value, node)
        self._handle_model_default(targets, node.value)
        self._visit_with_model_capture(targets, node)

    def visit_AnnAssign(self, node: ast.AnnAssign):
        targets = [node.target.id] if isinstance(node.target, ast.Name) else []
        self._handle_tool_list(targets, node.value, node)
        self._handle_model_default(targets, node.value)
        self._visit_with_model_capture(targets, node)

    def _handle_model_default(self, targets, value) -> None:
        """Config-default model names: `model: str = "p/m"` or `= field(default="p/m")`.

        The LangGraph template idiom — the runtime model name lives in a
        Configuration/Context dataclass, not at the client call site.
        """
        if not any(t.lower() in ("model", "model_name", "llm", "chat_model") for t in targets):
            return
        default = _str_arg(value) if value is not None else None
        if default is None and isinstance(value, ast.Call) and _call_name(value) == "field":
            default = _kwarg(value, ("default",))
        if default:
            self._model_defaults.append(default)

    def _visit_with_model_capture(self, targets, node) -> None:
        n_models = len(self.models)
        self.generic_visit(node)
        if targets and len(self.models) > n_models and isinstance(node.value, ast.Call):
            m = self.models[-1]
            name = m.name if m.name != "unknown" else f"{m.provider}:unknown"
            for t in targets:
                self._model_vars[t] = name

    def _handle_tool_list(self, targets, value, node) -> None:
        if not any(t in ("TOOLS", "tools", "AGENT_TOOLS") for t in targets):
            return
        if isinstance(value, (ast.List, ast.Tuple)):
            for el in value.elts:
                if isinstance(el, ast.Name):
                    self._tool_list_names.append(el.id)
                    for t in targets:
                        self._tool_lists.setdefault(t, []).append(el.id)
                    self.tools.append(
                        Tool(el.id, self._loc(node), kind="function",
                             capabilities=infer_capabilities(el.id))
                    )

    # @tool decorated functions ------------------------------------------------
    def visit_FunctionDef(self, node: ast.FunctionDef):
        for dec in node.decorator_list:
            dec_name = dec.attr if isinstance(dec, ast.Attribute) else (
                dec.id if isinstance(dec, ast.Name) else _call_name(dec) if isinstance(dec, ast.Call) else ""
            )
            if dec_name in TOOL_DECORATORS:
                caps = infer_capabilities(node.name + " " + ast.get_docstring(node) or node.name)
                tool = Tool(node.name, self._loc(node), kind="decorator", capabilities=caps)
                self.tools.append(tool)
                self._recent_tool_names.append(node.name)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call):
        name = _call_name(node)

        # LLM client instantiation -> Model
        if name in LLM_CLIENTS:
            provider, framework = LLM_CLIENTS[name]
            model_name = _kwarg(node, MODEL_KWARGS)
            if model_name is None and node.args:
                model_name = _str_arg(node.args[0])
            self.models.append(
                Model(provider, model_name or "unknown", self._loc(node), framework)
            )
            self._recent_model_names.append(model_name or f"{provider}:unknown")

        # Tool constructor -> Tool
        elif name in TOOL_CONSTRUCTORS:
            tname = _kwarg(node, ("name",)) or (_str_arg(node.args[0]) if node.args else None) or name
            caps = infer_capabilities(tname)
            self.tools.append(Tool(tname, self._loc(node), kind="tool_object", capabilities=caps))
            self._recent_tool_names.append(tname)

        # Agent constructor -> Agent (try to link tools/models)
        elif name in AGENT_CONSTRUCTORS:
            framework = AGENT_CONSTRUCTORS[name]
            aname = _kwarg(node, ("name", "role")) or name
            tools, pending_tools = self._tools_from_call(node)
            pending_models = self._model_refs_from_call(node)
            hitl = self._has_human_in_loop(node)
            agent = Agent(
                name=aname,
                framework=framework,
                location=self._loc(node),
                models=list(self._recent_model_names),
                tools=tools or list(self._recent_tool_names),
                has_human_in_loop=hitl,
            )
            # LangChain `create_*_agent(...)` builders feed into an AgentExecutor;
            # they are not standalone agents. Tag so finalize() can collapse them.
            agent._is_builder = name in _BUILDER_CONSTRUCTORS  # type: ignore[attr-defined]
            agent._pending_tool_refs = pending_tools  # type: ignore[attr-defined]
            agent._pending_model_refs = pending_models  # type: ignore[attr-defined]
            self.agents.append(agent)

        # Model factory: init_chat_model(model, model_provider=...) — LangChain.
        elif name in ("init_chat_model", "load_chat_model"):
            provider = _kwarg(node, ("model_provider",)) or "unknown"
            model_name = _str_arg(node.args[0]) if node.args else None
            self.models.append(Model(provider, model_name or "unknown", self._loc(node), "langchain"))
            self._recent_model_names.append(model_name or f"{provider}:unknown")

        # LangGraph agent-graph signals.
        elif name == "StateGraph":
            self._graph_builder = True
            self._graph_loc = self._loc(node)
        elif name == "compile":
            self._graph_compiled = True
        elif name == "bind_tools":
            self._binds_tools = True
            self._recent_tool_names.extend(self._tools_from_call_arg(node))
            # `model.bind_tools(...)` where `model` was imported -> link pass.
            recv = node.func.value if isinstance(node.func, ast.Attribute) else None
            if isinstance(recv, ast.Name) and recv.id in self.imports and recv.id not in self._model_vars:
                self._pending_model_refs.append(recv.id)
        elif name == "ToolNode":
            self._recent_tool_names.extend(self._tools_from_call_arg(node))

        self.generic_visit(node)

    def _tools_from_call_arg(self, node: ast.Call) -> list[str]:
        """Resolve a tools argument that may reference a TOOLS list by name."""
        names: list[str] = []
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            if isinstance(arg, ast.Name):
                if arg.id in self._tool_lists:
                    names.extend(self._tool_lists[arg.id])
                elif arg.id in self.imports:  # imported list -> link pass
                    self._pending_tool_refs.append(arg.id)
            elif isinstance(arg, (ast.List, ast.Tuple)):
                for el in arg.elts:
                    if isinstance(el, ast.Name):
                        names.append(el.id)
                    elif isinstance(el, ast.Attribute):
                        # `tools.upsert_memory` — module-attribute tool ref.
                        names.append(el.attr)
        return names

    def finalize(self) -> list[Agent]:
        """Collapse builder→executor duplicates; synthesize LangGraph agents."""
        # LangGraph: a compiled StateGraph or a model that binds tools is an agent.
        if not self.agents and (self._graph_builder and self._graph_compiled or self._binds_tools):
            agent = Agent(
                name=self.relpath.rsplit("/", 1)[-1].replace(".py", ""),
                framework="langgraph",
                location=self._graph_loc or Location(self.relpath, 0),
                models=list(self._recent_model_names),
                tools=list(dict.fromkeys(self._recent_tool_names or self._tool_list_names)),
                has_human_in_loop=False,
            )
            agent._pending_tool_refs = list(dict.fromkeys(self._pending_tool_refs))  # type: ignore[attr-defined]
            agent._pending_model_refs = list(dict.fromkeys(self._pending_model_refs))  # type: ignore[attr-defined]
            self.agents.append(agent)

        has_executor = any(not getattr(a, "_is_builder", False) for a in self.agents)
        if has_executor:
            kept = [a for a in self.agents if not getattr(a, "_is_builder", False)]
            # Enrich an executor that didn't capture tools from a sibling builder.
            builders = [a for a in self.agents if getattr(a, "_is_builder", False)]
            if builders:
                for a in kept:
                    if not a.tools:
                        a.tools = builders[0].tools
                    if not getattr(a, "_pending_tool_refs", []):
                        a._pending_tool_refs = getattr(builders[0], "_pending_tool_refs", [])  # type: ignore[attr-defined]
            return kept
        return self.agents

    def _tools_from_call(self, node: ast.Call) -> tuple[list[str], list[str]]:
        """Extract tool names from a `tools=[...]` kwarg or positional arg.

        Returns (resolved names, pending imported refs for the link pass).
        """
        names: list[str] = []
        pending: list[str] = []
        candidates = []
        for kw in node.keywords:
            if kw.arg in ("tools", "functions"):
                candidates.append(kw.value)
        for arg in node.args:
            if isinstance(arg, (ast.List, ast.Tuple)):
                candidates.append(arg)
            elif isinstance(arg, ast.Name) and "tool" in arg.id.lower():
                # e.g. `create_react_agent(model, TOOLS)` with a bare name.
                candidates.append(arg)
        for c in candidates:
            if isinstance(c, ast.Name):
                if c.id in self._tool_lists:
                    names.extend(self._tool_lists[c.id])
                elif c.id in self.imports:
                    pending.append(c.id)
            elif isinstance(c, (ast.List, ast.Tuple)):
                for el in c.elts:
                    if isinstance(el, ast.Name):
                        names.append(el.id)
                    elif isinstance(el, ast.Attribute):
                        names.append(el.attr)
                    elif isinstance(el, ast.Call):
                        n = _kwarg(el, ("name",)) or _call_name(el)
                        names.append(n)
                    elif isinstance(el, ast.Constant) and isinstance(el.value, str):
                        names.append(el.value)
        return names, pending

    def _model_refs_from_call(self, node: ast.Call) -> list[str]:
        """Imported names passed as the model/llm of an agent constructor."""
        refs: list[str] = []
        for kw in node.keywords:
            if kw.arg in ("llm", "model", "chat_model") and isinstance(kw.value, ast.Name):
                if kw.value.id in self.imports and kw.value.id not in self._model_vars:
                    refs.append(kw.value.id)
        return refs

    def _has_human_in_loop(self, node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg in ("human_input_mode", "interrupt_before", "require_approval"):
                # Any non-NEVER value counts as some gating.
                v = _str_arg(kw.value)
                if v is None or v.upper() != "NEVER":
                    return True
        return False


def scan_python_file(
    path: Path, root: Path
) -> tuple[list[Model], list[Tool], list[Agent], list[Finding], ModuleInfo | None]:
    rel = str(path.relative_to(root))
    try:
        src = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return [], [], [], [], None

    secrets = _scan_secrets(src, rel)

    try:
        tree = ast.parse(src)
    except SyntaxError:
        return [], [], [], secrets, None

    scanner = PythonScanner(rel)
    scanner.visit(tree)
    agents = scanner.finalize()
    info = ModuleInfo(
        relpath=rel,
        module=scanner.module,
        imports=scanner.imports,
        tool_lists=scanner._tool_lists,
        tool_names={t.name for t in scanner.tools},
        model_vars=scanner._model_vars,
        model_defaults=scanner._model_defaults,
    )
    return scanner.models, scanner.tools, agents, secrets, info


def _scan_secrets(src: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for i, line in enumerate(src.splitlines(), start=1):
        for sid, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append(
                    Finding(
                        rule_id=f"SECRET-{sid}",
                        title=f"Hardcoded {sid.replace('-', ' ')}",
                        severity=Severity.CRITICAL,
                        location=Location(rel, i),
                        detail="A provider credential appears to be hardcoded in source.",
                        standard="OWASP LLM02: Sensitive Information Disclosure",
                        component=sid,
                    )
                )
    return findings
