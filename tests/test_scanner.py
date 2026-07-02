"""Ground-truth tests against the planted fixtures."""
from __future__ import annotations

from pathlib import Path

from aibom.cli import main
from aibom.scan import scan_target

FIXTURES = Path(__file__).parent / "fixtures"


def test_sample_app_ground_truth():
    bom = scan_target(str(FIXTURES / "sample_app"))

    agents = {(a.name, tuple(sorted(a.tools)), tuple(a.models)) for a in bom.agents}
    assert agents == {
        ("researcher", ("run_shell", "send_email"), ("gpt-4o",)),
        ("AgentExecutor", ("delete_record", "read_file", "search_web"),
         ("claude-3-5-sonnet-latest",)),
    }
    assert {(m.provider, m.name) for m in bom.models} == {
        ("openai", "gpt-4o"), ("anthropic", "claude-3-5-sonnet-latest"),
    }
    assert {(s.name, s.scope) for s in bom.mcp_servers} == {
        ("filesystem", "broad"), ("shell", "scoped"),
        ("github", "scoped"), ("internal-crm", "unknown"),
    }
    assert len(bom.secrets) == 1


def test_sample_multifile_cross_file_linkage():
    bom = scan_target(str(FIXTURES / "sample_multifile"))

    assert len(bom.agents) == 1
    agent = bom.agents[0]
    assert agent.framework == "langgraph"
    # tools and model live in sibling modules — resolved by the link pass
    assert set(agent.tools) == {"search_web", "delete_record"}
    assert "claude-fable-5" in agent.models
    assert "AGENT-001" in {f.rule_id for f in bom.findings}


def test_cli_exit_code_gates_on_high_findings(capsys):
    assert main([str(FIXTURES / "sample_multifile")]) == 1  # AGENT-001 is HIGH
    assert main([str(FIXTURES / "sample_multifile"), "--json"]) == 0
    out = capsys.readouterr().out
    assert '"agents"' in out  # JSON emitted
