"""CLI entry point: `aibom <target> [--json] [--upload]`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .github_comment import post_or_update_comment
from .scan import scan_target
from .schema import Severity
from .upload import UploadError, upload_bom

SITE = "https://scopesafe.net"
APP = "https://app.scopesafe.net"
REPO = "https://github.com/sandhipveera/aibom"

SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
SEV_LABEL = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED ",
    Severity.LOW: "LOW ",
    Severity.INFO: "INFO",
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="aibom", description="Agentic AI Bill of Materials scanner")
    p.add_argument("target", help="path to a repo to scan")
    p.add_argument("--json", action="store_true", help="emit the raw AI-BOM as JSON")
    p.add_argument("--upload", action="store_true",
                   help="upload the scan to the ScopeSafe platform (AIBOM_TOKEN, AIBOM_API_URL)")
    p.add_argument("--project", help="platform project name (default: target directory name)")
    p.add_argument("--api-url", help="platform API base URL (default: AIBOM_API_URL)")
    p.add_argument("--branch", help="branch name recorded with the scan")
    p.add_argument("--commit-sha", help="commit sha recorded with the scan")
    p.add_argument("--github-comment", action="store_true",
                   help="post/update a sticky comment on the PR (GitHub Actions; no-op off a PR)")
    args = p.parse_args(argv)

    bom = scan_target(args.target)

    if args.upload:
        return _upload(bom, args)

    if args.json:
        print(bom.to_json())
        return 0

    _print_report(bom)
    if args.github_comment:
        post_or_update_comment(_render_local_comment(bom))
    crit_or_high = sum(1 for f in bom.findings if f.severity in (Severity.CRITICAL, Severity.HIGH))
    return 1 if crit_or_high else 0


def _upload(bom, args) -> int:
    project = args.project or Path(args.target).resolve().name
    try:
        result = upload_bom(
            json.loads(bom.to_json()),
            project=project,
            api_url=args.api_url,
            branch=args.branch,
            commit_sha=args.commit_sha,
            source="ci" if os.environ.get("CI") else "cli",
        )
    except UploadError as exc:
        print(f"aibom: {exc}", file=sys.stderr)
        return 2

    f = result["counts"]["findings"]
    gate = result["gate"]
    print(f"aibom: uploaded scan {result['scan_id']} (project '{project}')")
    print(f"  findings: {f['new']} new, {f['recurring']} recurring, {f['resolved']} resolved")
    print(f"  gate: {gate['verdict']} — {gate['reason']}")
    _write_github_summary(project, result)
    if args.github_comment:
        post_or_update_comment(_render_upload_comment(project, result))
    return 1 if gate["verdict"] == "fail" else 0


def _render_upload_comment(project: str, result: dict) -> str:
    """Rich PR comment for an uploaded scan: diff + gate + dashboard/upgrade upsell."""
    counts, gate = result.get("counts", {}), result.get("gate", {})
    f = counts.get("findings", {})
    n = lambda d, k: d.get(k, 0)  # noqa: E731
    verdict = gate.get("verdict", "?")
    icon = {"pass": "✅", "fail": "❌"}.get(verdict, "⏭️")
    lines = [
        f"## {icon} ScopeSafe AI — `{project}`",
        "",
        f"**Gate:** `{verdict}` — {gate.get('reason', '')}",
        "",
        "| Agents | Models | Tools | MCP | 🆕 New | ♻️ Recurring | ✅ Resolved |",
        "|--:|--:|--:|--:|--:|--:|--:|",
        f"| {n(counts,'agents')} | {n(counts,'models')} | {n(counts,'tools')} | "
        f"{n(counts,'mcp_servers')} | {n(f,'new')} | {n(f,'recurring')} | {n(f,'resolved')} |",
        "",
    ]
    pid = result.get("project_id")
    if pid:
        lines.append(f"📊 **[View findings, history & trends →]({APP}/ai/projects/{pid})**")
    if verdict == "skipped":
        lines.append(
            f"🔒 CI gating is a paid feature — **[upgrade →]({APP}/billing)** to fail PRs on "
            "new critical/high AI risk."
        )
    lines += ["", f"<sub>Powered by [ScopeSafe AI]({SITE}/ai) · the open-source `aibom` scanner · "
              "no code executed</sub>"]
    return "\n".join(lines)


def _render_local_comment(bom) -> str:
    """PR comment for a local scan (no upload): inventory + findings + signup upsell."""
    from collections import Counter

    sev = Counter(fi.severity.value for fi in bom.findings)
    n_models = len({(m.provider, m.name) for m in bom.models})
    n_tools = len([t for t in bom.tools if t.kind != "mcp"])
    lines = [
        "## 🔎 ScopeSafe AI — AI Bill of Materials",
        "",
        f"This PR's code contains **{len(bom.agents)} agents**, **{n_models} models**, "
        f"**{n_tools} tools**, and **{len(bom.mcp_servers)} MCP servers**.",
    ]
    if bom.findings:
        parts = ", ".join(f"**{v}** {k}" for k, v in sev.items())
        lines += ["", f"⚠️ Posture findings (OWASP LLM Top 10): {parts}.", ""]
        for fi in sorted(bom.findings, key=lambda x: SEV_ORDER[x.severity])[:5]:
            lines.append(f"- `{SEV_LABEL[fi.severity].strip()}` **{fi.rule_id}** {fi.title} — `{fi.location}`")
        extra = len(bom.findings) - 5
        if extra > 0:
            lines.append(f"- …and {extra} more")
    else:
        lines += ["", "✅ No AI posture findings in this change."]
    lines += [
        "",
        f"➡️ Track these across every scan and **fail PRs on new critical risk** — "
        f"**[connect this repo to ScopeSafe, free →]({SITE})**",
        "",
        f"<sub>Ran by the open-source [`aibom`]({REPO}) scanner · no code executed</sub>",
    ]
    return "\n".join(lines)


def _write_github_summary(project: str, result: dict) -> None:
    """Append a markdown summary to the GitHub Actions job summary, if present."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    counts, gate = result.get("counts", {}), result.get("gate", {})
    f = counts.get("findings", {})
    n = lambda d, k: d.get(k, 0)  # noqa: E731 — summary is best-effort on any server response
    icon = {"pass": "✅", "fail": "❌"}.get(gate.get("verdict"), "⏭️")
    lines = [
        f"## {icon} aibom scan — `{project}`",
        "",
        f"**Gate:** {gate.get('verdict', '?')} — {gate.get('reason', '')}",
        "",
        "| Agents | Models | Tools | MCP servers | New | Recurring | Resolved |",
        "|---|---|---|---|---|---|---|",
        f"| {n(counts, 'agents')} | {n(counts, 'models')} | {n(counts, 'tools')} | "
        f"{n(counts, 'mcp_servers')} | {n(f, 'new')} | {n(f, 'recurring')} | {n(f, 'resolved')} |",
        "",
    ]
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    except OSError:
        pass  # summary is best-effort; never fail the scan over it


def main_entry() -> None:  # console_script wrapper
    sys.exit(main())


def _print_report(bom) -> None:
    print("\n\033[1mAI Bill of Materials\033[0m  —  " + bom.target)
    print("=" * 72)

    print("\n\033[1mInventory\033[0m")
    print(f"  Agents     : {len(bom.agents)}")
    print(f"  Models     : {len(set((m.provider, m.name) for m in bom.models))}")
    print(f"  Tools      : {len([t for t in bom.tools if t.kind != 'mcp'])}")
    print(f"  MCP servers: {len(bom.mcp_servers)}")

    if bom.agents:
        print("\n\033[1mAgents\033[0m")
        for a in bom.agents:
            hitl = "human-in-loop" if a.has_human_in_loop else "NO approval gate"
            print(f"  • {a.name} [{a.framework}] @ {a.location}")
            print(f"      models: {', '.join(a.models) or '—'}")
            print(f"      tools : {', '.join(a.tools) or '—'}  ({hitl})")

    if bom.mcp_servers:
        print("\n\033[1mMCP servers\033[0m")
        for s in bom.mcp_servers:
            print(f"  • {s.name}  [scope={s.scope}]  caps={', '.join(s.capabilities) or '—'}")
            print(f"      {s.command}")

    findings = sorted(bom.findings, key=lambda f: SEV_ORDER[f.severity])
    print(f"\n\033[1mFindings\033[0m ({len(findings)})")
    if not findings:
        print("  none")
    for f in findings:
        print(f"  [{SEV_LABEL[f.severity]}] {f.rule_id}  {f.title}")
        print(f"         {f.location}  ·  {f.standard}")
        print(f"         {f.detail}")
    print()


if __name__ == "__main__":
    sys.exit(main())
