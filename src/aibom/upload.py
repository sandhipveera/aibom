"""Upload a scanned AI-BOM to the ScopeSafe platform. stdlib only (urllib).

Auth: a workspace API token (`aibom_...`) from the platform's settings page,
passed via AIBOM_TOKEN. The server stores the scan, diffs findings against
the project's history, and returns a gate verdict the CLI turns into an
exit code — that's the CI gating flow.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from . import __version__

SCHEMA_VERSION = "1"


class UploadError(Exception):
    pass


def upload_bom(
    bom: dict,
    *,
    project: str,
    api_url: str | None = None,
    token: str | None = None,
    branch: str | None = None,
    commit_sha: str | None = None,
    source: str = "cli",
) -> dict:
    """POST the AI-BOM to the platform; returns the server's scan summary."""
    api_url = (api_url or os.environ.get("AIBOM_API_URL") or "").rstrip("/")
    if not api_url:
        raise UploadError("No API URL: pass --api-url or set AIBOM_API_URL")
    token = token or os.environ.get("AIBOM_TOKEN")

    body = {
        "project": project,
        "branch": branch,
        "commit_sha": commit_sha,
        "source": source,
        "tool_version": __version__,
        "schema_version": SCHEMA_VERSION,
        "bom": bom,
    }
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        api_url + "/api/ai/scans",
        data=json.dumps(body).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = json.load(exc).get("detail", "")
        except Exception:
            pass
        raise UploadError(f"Upload failed ({exc.code}): {detail or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise UploadError(f"Cannot reach {api_url}: {exc.reason}") from exc
