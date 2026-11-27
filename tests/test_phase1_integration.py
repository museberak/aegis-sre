"""Phase 1 end-to-end: Scenario A in a tmp demo repo.

checkout 200 -> inject A -> run loop -> checkout 200 again;
trace contains trigger/diagnosis/shadow_verify/resolved;
git log contains a revert commit; subprocesses cleaned up.
"""
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from sandbox.inject_incident import inject  # noqa: E402
from sandbox.setup_demo import setup_demo  # noqa: E402
from src.agent.loop import AgentLoop  # noqa: E402
from src.agent.service import ServiceManager  # noqa: E402
from src.config import Config  # noqa: E402


def _checkout(url: str, item_id: int = 1):
    with httpx.Client(trust_env=False, timeout=5) as c:
        return c.post(f"{url}/checkout", json={"item_id": item_id, "qty": 1})


def test_scenario_a_end_to_end(tmp_path):
    repo = setup_demo(tmp_path / "demo-repo")
    service = ServiceManager(repo)
    service.start()
    try:
        assert service.health_ok()
        assert _checkout(service.url).status_code == 200
        inject("A", repo)
        # Service now serves the broken code (module already loaded? No:
        # uvicorn imported app.py at start, so the running process still has
        # the OLD code. Restart to load the injected fault, as a real deploy would.)
        assert service.restart()
        assert _checkout(service.url).status_code == 500
        loop = AgentLoop(repo, service.url, tmp_path / "traces",
                         config=Config(llm_api_key=""), service=service)
        outcomes = loop.run(once=True)
        assert "resolved" in outcomes, outcomes
        assert _checkout(service.url).status_code == 200
        # Trace contains the full decision chain.
        entries = loop.trail.entries()
        events = [e["event"] for e in entries]
        for expected in ("trigger", "diagnosis", "shadow_verify", "resolved"):
            assert expected in events, events
        # Git log contains a revert commit.
        log = subprocess.run(["git", "log", "--oneline"], cwd=repo,
                             capture_output=True, text=True).stdout
        assert "Revert" in log
        # Orders table intact (revert, not drop).
        assert service.health_ok()
    finally:
        service.stop()
    assert service.proc is None
