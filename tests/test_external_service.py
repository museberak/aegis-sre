"""Fail-fast on an external --url service (Phase 2 fix).

The bug: when the agent was pointed at an already-running service it did
not own, it reverted on disk but could not restart that process, then
checked /health — which stays 200 even when the /checkout handler is
broken. That is a logic bug, not a "known limitation".

The fix (src/agent/loop.py): if --url is already healthy at start and no
ServiceManager owns it, the agent refuses loudly BEFORE any revert:
one trace entry ``refused:external_service`` + ``ExternalServiceRefused``
raised, CLI exits non-zero. The owned-service path is untouched.

Each test uses an ephemeral port (port 0) for its dummy server so it
never collides with the demo (8000/8001) or parallel phases.
"""
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.agent.loop import AgentLoop, ExternalServiceRefused, main  # noqa: E402
from src.agent.service import ServiceManager  # noqa: E402
from src.config import Config  # noqa: E402
from src.control import killswitch  # noqa: E402
from sandbox.setup_demo import setup_demo  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_killswitch():
    killswitch.reset_for_tests()
    yield
    killswitch.reset_for_tests()


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)


def _repo_state(repo: Path) -> tuple[str, str]:
    """(HEAD commit, porcelain status) — the fingerprint a revert would change."""
    head = _git(repo, "rev-parse", "HEAD").stdout.strip()
    status = _git(repo, "status", "--porcelain").stdout
    return head, status


class _ExternalServiceHandler(BaseHTTPRequestHandler):
    """A service the agent does not own: /health is 200 (green) while the
    /checkout handler itself is broken (500) — exactly the fault /health
    cannot see, and the reason a disk-only revert is unsafe here."""

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/health":
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        body = b'{"detail":"checkout handler broken"}'
        self.send_response(500)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def external_service():
    """Already-running external service on an ephemeral port (port 0)."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ExternalServiceHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}"
    finally:
        srv.shutdown()
        srv.server_close()


def _trace_events(loop: AgentLoop) -> list[dict]:
    return loop.trail.entries()


# ------------------------------------------------ (a) run() refuses: error + trace
def test_run_refuses_healthy_external_service(tmp_path, external_service):
    repo = setup_demo(tmp_path / "demo-repo")
    before = _repo_state(repo)
    loop = AgentLoop(repo, external_service, tmp_path / "traces",
                     config=Config(llm_api_key=""))
    with pytest.raises(ExternalServiceRefused) as excinfo:
        loop.run(poll=0.1, once=True)
    assert external_service in str(excinfo.value)
    assert "does not own" in str(excinfo.value)
    events = [e["event"] for e in _trace_events(loop)]
    assert events.count("refused:external_service") == 1, events
    refusal = next(e for e in _trace_events(loop)
                   if e["event"] == "refused:external_service")
    assert refusal["data"]["url"] == external_service
    assert refusal["data"]["reason"], "refusal trace entry must carry a reason"
    # No remediation ever ran: no trigger, plan, shadow verify, or resolve.
    for banned in ("trigger", "diagnosis", "plan", "shadow_verify",
                   "resolved", "service_started"):
        assert banned not in events, events
    # (b) No revert: repo state byte-identical, no service.log, no quarantine.
    assert _repo_state(repo) == before
    assert not (repo / "service.log").exists(), "agent must not start a service"
    assert not (repo / "pending_approval").exists()
    assert loop.service is None, "agent must not take ownership of the service"


def test_step_refuses_healthy_external_service_directly(tmp_path, external_service):
    """Direct step() callers get the same refusal — run() is not the only
    path into the loop."""
    repo = setup_demo(tmp_path / "demo-repo")
    before = _repo_state(repo)
    loop = AgentLoop(repo, external_service, tmp_path / "traces",
                     config=Config(llm_api_key=""))
    with pytest.raises(ExternalServiceRefused):
        loop.step()
    assert _repo_state(repo) == before
    events = [e["event"] for e in _trace_events(loop)]
    assert events.count("refused:external_service") == 1, events
    assert "resolved" not in events and "trigger" not in events


def test_cli_exits_nonzero_on_external_service(tmp_path, external_service, capsys):
    """End-to-end through main(): exit code 2 and a clear stderr message."""
    repo = setup_demo(tmp_path / "demo-repo")
    before = _repo_state(repo)
    rc = main(["--repo", str(repo), "--url", external_service,
               "--once", "--traces", str(tmp_path / "traces")])
    assert rc == 2, f"expected non-zero exit, got {rc}"
    captured = capsys.readouterr()
    assert "refusing external service" in captured.err.lower() or \
        "does not own" in captured.err, captured.err
    assert _repo_state(repo) == before
    # The trace file main() printed must contain the refusal entry.
    trace_files = list((tmp_path / "traces").glob("run-*.jsonl"))
    assert len(trace_files) == 1, trace_files
    entries = [json.loads(line) for line in
               trace_files[0].read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [e for e in entries if e["event"] == "refused:external_service"], entries


# --------------------------------------- control: owned service still works
def test_owned_service_path_unaffected(tmp_path):
    """Positive control: --url with nothing listening still starts an owned
    service and runs one healthy step (the demo path)."""
    repo = setup_demo(tmp_path / "demo-repo")
    loop = AgentLoop(repo, "http://127.0.0.1:9", tmp_path / "traces",
                     config=Config(llm_api_key=""))
    try:
        outcomes = loop.run(poll=0.1, once=True)
    finally:
        if loop.service is not None:
            loop.service.stop()
    assert "healthy" in outcomes, outcomes
    events = [e["event"] for e in _trace_events(loop)]
    assert "service_started" in events, events
    assert "refused:external_service" not in events, events


def test_owned_service_manager_not_refused(tmp_path):
    """An AgentLoop handed an owned ServiceManager never trips the guard,
    even though its URL is healthy."""
    repo = setup_demo(tmp_path / "demo-repo")
    service = ServiceManager(repo)
    service.start()
    try:
        assert service.health_ok()
        loop = AgentLoop(repo, service.url, tmp_path / "traces",
                         config=Config(llm_api_key=""), service=service)
        assert loop.step() == ["healthy"]
        events = [e["event"] for e in _trace_events(loop)]
        assert "refused:external_service" not in events, events
    finally:
        service.stop()
