"""PR-comment rendering + sticky post/update (GitHub API mocked)."""
from __future__ import annotations

import json
from pathlib import Path

import aibom.cli as cli
import aibom.github_comment as gc
from aibom.scan import scan_target

FIXTURES = Path(__file__).parent / "fixtures"


# ── rendering ────────────────────────────────────────────────────────────────
def test_render_upload_comment_gate_fail():
    result = {
        "project_id": "p123",
        "counts": {"agents": 1, "models": 1, "tools": 4, "mcp_servers": 0,
                   "findings": {"new": 1, "recurring": 0, "resolved": 0}},
        "gate": {"verdict": "fail", "reason": "1 new high finding"},
    }
    md = cli._render_upload_comment("payments", result)
    assert "ScopeSafe AI — `payments`" in md
    assert "`fail`" in md
    assert "/ai/projects/p123" in md  # dashboard deep link
    assert "no code executed" in md


def test_render_upload_comment_free_tier_shows_upgrade():
    result = {
        "project_id": "p1",
        "counts": {"agents": 0, "models": 0, "tools": 0, "mcp_servers": 0,
                   "findings": {"new": 0, "recurring": 0, "resolved": 0}},
        "gate": {"verdict": "skipped", "reason": "upgrade"},
    }
    md = cli._render_upload_comment("demo", result)
    assert "upgrade" in md.lower() and "/billing" in md


def test_render_local_comment_lists_findings_and_signup():
    bom = scan_target(str(FIXTURES / "sample_multifile"))
    md = cli._render_local_comment(bom)
    assert "AI Bill of Materials" in md
    assert "AGENT-001" in md            # planted HIGH finding surfaced
    assert "connect this repo to ScopeSafe" in md  # signup upsell
    assert "1 agents" in md or "**1** agents" in md


def test_render_local_comment_clean_repo():
    bom = scan_target(str(FIXTURES / "sample_app" / "does-not-exist"))  # empty scan
    md = cli._render_local_comment(bom)
    assert "No AI posture findings" in md


# ── sticky post/update ───────────────────────────────────────────────────────
def _setup_pr_env(tmp_path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7}}))
    monkeypatch.setenv("GITHUB_REPOSITORY", "acme/repo")
    monkeypatch.setenv("GITHUB_TOKEN", "tok")
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))


def test_post_when_no_existing_comment(tmp_path, monkeypatch):
    _setup_pr_env(tmp_path, monkeypatch)
    calls = []

    def fake_req(method, url, token, body=None):
        calls.append((method, url, body))
        return [] if method == "GET" else {"id": 1}

    monkeypatch.setattr(gc, "_req", fake_req)
    assert gc.post_or_update_comment("hello") is True
    methods = [c[0] for c in calls]
    assert methods == ["GET", "POST"]  # no existing → create
    assert gc.MARKER in calls[-1][2]["body"]


def test_update_existing_comment(tmp_path, monkeypatch):
    _setup_pr_env(tmp_path, monkeypatch)
    calls = []

    def fake_req(method, url, token, body=None):
        calls.append((method, url, body))
        if method == "GET":
            return [{"id": 42, "body": f"{gc.MARKER}\nold"}]
        return {"id": 42}

    monkeypatch.setattr(gc, "_req", fake_req)
    assert gc.post_or_update_comment("new body") is True
    assert calls[-1][0] == "PATCH"
    assert "issues/comments/42" in calls[-1][1]  # updates in place, no duplicate


def test_no_pr_context_is_noop(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert gc.post_or_update_comment("x") is False


def test_api_failure_is_swallowed(tmp_path, monkeypatch):
    _setup_pr_env(tmp_path, monkeypatch)

    def boom(*a, **k):
        raise OSError("network down")

    monkeypatch.setattr(gc, "_req", boom)
    assert gc.post_or_update_comment("x") is False  # never raises
