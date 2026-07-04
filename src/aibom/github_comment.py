"""Post (and keep updating) a single sticky PR comment from GitHub Actions.

The upsell loop: on a pull request, surface the AI-BOM + findings right where
the developer is, with a link to track/gate them on ScopeSafe. Best-effort —
any failure is swallowed so it never breaks a build. stdlib only.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

MARKER = "<!-- scopesafe-aibom -->"
_API = "https://api.github.com"
_TIMEOUT = 20


def _pr_context() -> tuple[str, int, str] | None:
    """(repo, pr_number, token) when running on a PR with a token, else None."""
    repo = os.environ.get("GITHUB_REPOSITORY")
    token = os.environ.get("GITHUB_TOKEN")
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not (repo and token and event_path and os.path.exists(event_path)):
        return None
    try:
        with open(event_path, encoding="utf-8") as fh:
            event = json.load(fh)
    except (OSError, ValueError):
        return None
    number = (event.get("pull_request") or {}).get("number")
    if not number:
        return None
    return repo, int(number), token


def _req(method: str, url: str, token: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "scopesafe-aibom",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.load(resp)


def post_or_update_comment(body: str) -> bool:
    """Upsert the sticky comment on the current PR. Returns True on success."""
    ctx = _pr_context()
    if ctx is None:
        return False
    repo, number, token = ctx
    marked = f"{MARKER}\n{body}"
    try:
        comments = _req(
            "GET", f"{_API}/repos/{repo}/issues/{number}/comments?per_page=100", token
        )
        existing = next(
            (c for c in comments if MARKER in (c.get("body") or "")), None
        ) if isinstance(comments, list) else None
        if existing:
            _req("PATCH", f"{_API}/repos/{repo}/issues/comments/{existing['id']}", token,
                 {"body": marked})
        else:
            _req("POST", f"{_API}/repos/{repo}/issues/{number}/comments", token,
                 {"body": marked})
        return True
    except (urllib.error.HTTPError, urllib.error.URLError, OSError, ValueError):
        return False  # best-effort; never fail the build over a comment
