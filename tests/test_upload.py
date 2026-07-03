"""Upload flow — request shape and CLI exit-code mapping (no network)."""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

import aibom.cli as cli
import aibom.upload as upload_mod
from aibom.upload import UploadError, upload_bom

FIXTURES = Path(__file__).parent / "fixtures"


def test_upload_requires_api_url(monkeypatch):
    monkeypatch.delenv("AIBOM_API_URL", raising=False)
    with pytest.raises(UploadError, match="No API URL"):
        upload_bom({}, project="p")


def test_upload_request_shape(monkeypatch):
    captured = {}

    def fake_urlopen(req, timeout=0):
        captured["url"] = req.full_url
        captured["auth"] = req.get_header("Authorization")
        captured["body"] = json.loads(req.data)
        return io.StringIO(json.dumps({"ok": True}))

    monkeypatch.setattr(upload_mod.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("AIBOM_TOKEN", "aibom_deadbeef")

    result = upload_bom({"agents": []}, project="demo",
                        api_url="https://api.example.com/", branch="main")
    assert result == {"ok": True}
    assert captured["url"] == "https://api.example.com/api/ai/scans"
    assert captured["auth"] == "Bearer aibom_deadbeef"
    body = captured["body"]
    assert body["project"] == "demo"
    assert body["branch"] == "main"
    assert body["schema_version"] == "1"
    assert body["bom"] == {"agents": []}


def _fake_result(verdict):
    return {
        "scan_id": "s1", "project_id": "p1",
        "counts": {"findings": {"new": 1, "recurring": 0, "resolved": 0}},
        "gate": {"verdict": verdict, "reason": "test"},
    }


@pytest.mark.parametrize("verdict,code", [("fail", 1), ("pass", 0), ("skipped", 0)])
def test_cli_upload_exit_codes(monkeypatch, capsys, verdict, code):
    # hermetic: don't inherit the CI runner's GITHUB_STEP_SUMMARY
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.setattr(cli, "upload_bom", lambda *a, **k: _fake_result(verdict))
    rc = cli.main([str(FIXTURES / "sample_multifile"), "--upload", "--api-url", "http://x"])
    assert rc == code
    assert f"gate: {verdict}" in capsys.readouterr().out


def test_cli_upload_writes_github_summary(monkeypatch, tmp_path):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(cli, "upload_bom", lambda *a, **k: _fake_result("fail"))
    cli.main([str(FIXTURES / "sample_multifile"), "--upload", "--api-url", "http://x"])
    text = summary.read_text()
    assert "aibom scan" in text and "fail" in text
    # minimal server response must not crash the summary (best-effort contract)
    assert "| 0 | 0 | 0 | 0 | 1 | 0 | 0 |" in text


def test_cli_upload_error_exits_2(monkeypatch, capsys):
    def boom(*a, **k):
        raise UploadError("Cannot reach http://x: refused")

    monkeypatch.setattr(cli, "upload_bom", boom)
    rc = cli.main([str(FIXTURES / "sample_multifile"), "--upload", "--api-url", "http://x"])
    assert rc == 2
    assert "Cannot reach" in capsys.readouterr().err
