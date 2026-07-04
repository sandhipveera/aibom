"""Walk a target repo, run all detectors, build the AI-BOM, evaluate risk."""

from __future__ import annotations

from pathlib import Path

from .detect_js import JS_SUFFIXES, scan_js_file
from .detect_mcp import is_mcp_config, scan_mcp_config
from .detect_python import ModuleInfo, scan_python_file
from .risk import evaluate
from .schema import AIBOM

IGNORE_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}


def scan_target(target: str) -> AIBOM:
    root = Path(target).resolve()
    bom = AIBOM(target=str(root))
    modules: list[ModuleInfo] = []

    for path in _walk(root):
        if path.suffix == ".py":
            models, tools, agents, secrets, info = scan_python_file(path, root)
            bom.models.extend(models)
            bom.tools.extend(tools)
            bom.agents.extend(agents)
            bom.secrets.extend(secrets)
            if info:
                modules.append(info)
        elif is_mcp_config(path):
            bom.mcp_servers.extend(scan_mcp_config(path, root))
        elif path.suffix in JS_SUFFIXES:
            models, tools, agents, secrets = scan_js_file(path, root)
            bom.models.extend(models)
            bom.tools.extend(tools)
            bom.agents.extend(agents)
            bom.secrets.extend(secrets)

    _link_cross_file(bom, modules)

    # Link MCP servers to tools as capabilities they expose.
    for s in bom.mcp_servers:
        for cap in s.capabilities:
            bom.tools.append(_mcp_tool(s, cap))

    bom.findings = evaluate(bom)
    bom.findings.extend(bom.secrets)
    return bom


def _link_cross_file(bom: AIBOM, modules: list[ModuleInfo]) -> None:
    """Resolve agents' pending imported tool/model references across files.

    Detection is file-local; this pass joins each agent's unresolved imported
    names (`from .tools import TOOLS`) against the defining module's symbols.
    """
    by_file = {m.relpath: m for m in modules}
    by_module = {m.module: m for m in modules if m.module}

    def resolve(target: str) -> ModuleInfo | None:
        if target in by_module:
            return by_module[target]
        # src-layout tolerance: import `react_agent.tools` matches module
        # `src.react_agent.tools` (and vice versa) on a dotted suffix.
        for mod, mi in by_module.items():
            if mod.endswith("." + target) or target.endswith("." + mod):
                return mi
        return None

    for agent in bom.agents:
        src = by_file.get(agent.location.file)
        if src is None:
            continue
        for ref in getattr(agent, "_pending_tool_refs", []):
            imp = src.imports.get(ref)
            mi = resolve(imp[0]) if imp else None
            if mi is None:
                continue
            names = mi.tool_lists.get(imp[1]) or ([imp[1]] if imp[1] in mi.tool_names else [])
            agent.tools = list(dict.fromkeys(agent.tools + names))
        for ref in getattr(agent, "_pending_model_refs", []):
            imp = src.imports.get(ref)
            mi = resolve(imp[0]) if imp else None
            if mi and imp[1] in mi.model_vars and mi.model_vars[imp[1]] not in agent.models:
                agent.models.append(mi.model_vars[imp[1]])

        # Fall back to config defaults (`model: str = field(default="p/m")` in an
        # imported Configuration/Context class) when detection found no usable name.
        if not agent.models or all(m in _UNKNOWN_MODELS for m in agent.models):
            defaults = _config_model_defaults(src, resolve)
            if defaults:
                agent.models = defaults

    # Refine fully-unknown Model inventory entries the same way.
    for m in bom.models:
        if m.provider == "unknown" and m.name == "unknown":
            src = by_file.get(m.location.file)
            defaults = _config_model_defaults(src, resolve) if src else []
            if defaults:
                m.provider, _, m.name = defaults[0].rpartition("/") if "/" in defaults[0] else ("unknown", "", defaults[0])


_UNKNOWN_MODELS = {"unknown", "unknown:unknown"}


def _config_model_defaults(src: ModuleInfo, resolve) -> list[str]:
    """Model-name defaults visible from `src`: its own, then its imports'."""
    defaults = list(src.model_defaults)
    for mod, _orig in src.imports.values():
        mi = resolve(mod)
        if mi is not None:
            defaults.extend(mi.model_defaults)
    return list(dict.fromkeys(defaults))


def _mcp_tool(server, cap):
    from .schema import Tool

    return Tool(
        name=f"{server.name}:{cap}",
        location=server.location,
        kind="mcp",
        capabilities=[cap],
        mcp_server=server.name,
    )


def _walk(root: Path):
    for path in root.rglob("*"):
        if any(part in IGNORE_DIRS for part in path.parts):
            continue
        if path.is_file():
            yield path
