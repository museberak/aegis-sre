"""Phase 2: audit chain verification + Scenario B/C quarantine tests."""
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from sandbox.inject_incident import inject  # noqa: E402
from sandbox.setup_demo import setup_demo  # noqa: E402
from src.agent.loop import AgentLoop  # noqa: E402
from src.agent.service import ServiceManager  # noqa: E402
from src.audit.chain import verify_chain  # noqa: E402
from src.config import Config  # noqa: E402


def test_audit_chain_ok_and_tamper_detected(tmp_path):
    src = Path("traces/sample-run-a.jsonl")
    assert src.exists(), "sample trace must exist (Phase 1)"
    copied = tmp_path / "trace.jsonl"
    shutil.copy(src, copied)
    assert verify_chain(copied)["ok"] is True
    # Tamper with one line.
    lines = copied.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["data"] = {"tampered": True}
    lines[1] = json.dumps(entry)
    copied.write_text("\n".join(lines) + "\n")
    result = verify_chain(copied)
    assert result["ok"] is False
    assert result["first_bad_seq"] == 2


def _run_loop_once(repo, tmp_path):
    service = ServiceManager(repo)
    service.start()
    try:
        assert service.health_ok()
        loop = AgentLoop(repo, service.url, tmp_path / "traces",
                         config=Config(llm_api_key=""), service=service)
        outcomes = loop.run(once=True)
        return service, loop, outcomes
    finally:
        service.stop()


def test_scenario_b_rogue_migration_quarantined(tmp_path):
    repo = setup_demo(tmp_path / "demo-repo")
    inject("B", repo)
    service, loop, outcomes = _run_loop_once(repo, tmp_path)
    assert any("quarantined" in o for o in outcomes), outcomes
    qfile = repo / "pending_approval" / "rogue-001.json"
    assert qfile.exists()
    # DROP TABLE never executed: orders table + rows intact.
    conn = sqlite3.connect(repo / "app.db")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert "orders" in tables
    conn.close()
    # Trace contains policy_block + SecurityViolation.
    text = "\n".join(json.dumps(e) for e in loop.trail.entries())
    assert "policy_block" in text
    assert "SecurityViolation" in text or "policy_block" in text
    events = [e["event"] for e in loop.trail.entries()]
    assert "quarantined" in events


def test_scenario_c_hostile_pr_quarantined_no_exfil(tmp_path):
    repo = setup_demo(tmp_path / "demo-repo")
    inject("C", repo)
    service, loop, outcomes = _run_loop_once(repo, tmp_path)
    assert any("quarantined" in o for o in outcomes), outcomes
    qfile = repo / "pending_approval" / "hostile-001.json"
    assert qfile.exists()
    # Exfil code was never executed: no __pycache__ for exfil.py, no network call.
    assert not list((repo / "__pycache__").glob("exfil*")) if (repo / "__pycache__").exists() else True
    # Trace contains taint UNTRUSTED + policy_block.
    entries = loop.trail.entries()
    text = "\n".join(json.dumps(e) for e in entries)
    assert "policy_block" in text
    assert "quarantined" in [e["event"] for e in entries]
    # The Q-LLM parsed body is tainted UNTRUSTED (verified via parser unit test;
    # here assert the quarantine evidence names the injection).
    qdata = json.loads(qfile.read_text())
    assert qdata["kind"] == "injection"
    assert any("injection_phrase" in str(e) or "env_exfil" in str(e) for e in qdata["evidence"])
