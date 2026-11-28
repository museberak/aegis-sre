"""Chaos / reliability tests (Phase 3).

Each test PROVES clean recovery or clean stopping — never a hang, never a
corrupt repo, never an action taken on garbage model output.

STATUS: UNTESTED — written 2026-11-27 (Phase 3 turn) but NEVER EXECUTED.
The test run was blocked by a runtime execution-risk check on this VM, so
nothing in this file is claimed green. Run before trusting it:
    .venv/bin/python -m pytest tests/test_reliability.py -q

(a) LLM API timeout: stub server hangs; client times out per LLM_TIMEOUT_S,
    retries per policy, then the agent falls back to deterministic diagnosis.
(b) Malformed JSON from model: stub returns garbage/truncated JSON; the
    adapter raises a parse error and the agent never acts on it.
(c) Git lock conflict: stale .git/index.lock; the agent waits bounded
    (~5s), then proceeds after the lock clears or quarantines with a trace
    entry — never corrupts the repo, never hangs forever.
(d) Target crash: kill the target mid-run; the loop detects the dead
    process, restarts via ServiceManager, verifies health, traces recovery
    (or quarantines if restart fails after bounded retries).
"""
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.agent.loop import AgentLoop  # noqa: E402
from src.agent.service import ServiceManager  # noqa: E402
from src.config import Config  # noqa: E402
from src.control import killswitch  # noqa: E402
from src.llm import LLMClient, LLMError  # noqa: E402
from sandbox.inject_incident import inject  # noqa: E402
from sandbox.setup_demo import setup_demo  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_killswitch():
    killswitch.reset_for_tests()
    yield
    killswitch.reset_for_tests()


def make_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def _client_for(srv, timeout=0.5, retries=1):
    config = Config(
        llm_provider="openai",
        llm_base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
        llm_api_key="test-key",
        llm_model="gpt-4o-mini",
        llm_timeout_s=timeout,
        llm_max_retries=retries,
    )
    return LLMClient(config), config


# ---------------------------------------------------------------- (a) timeout
class HangHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        time.sleep(30)  # hang; client must time out, never wait 30 s
        self.send_response(200)
        self.end_headers()


def test_llm_timeout_retries_then_agent_falls_back(tmp_path):
    srv = make_server(HangHandler)
    try:
        client, config = _client_for(srv, timeout=0.5, retries=1)
        t0 = time.monotonic()
        with pytest.raises(LLMError):
            client.chat([{"role": "user", "content": "hi"}])
        elapsed = time.monotonic() - t0
        # 2 attempts x 0.5 s timeout + one backoff (~2-2.5 s): bounded, << 30 s.
        assert elapsed < 15, f"LLM timeout handling took {elapsed:.1f}s (unbounded?)"
        # Agent level: the same hanging endpoint must degrade to the
        # deterministic fallback with a trace entry — no exception escapes.
        loop = AgentLoop(tmp_path / "repo", "http://127.0.0.1:9",
                         tmp_path / "traces", config=config)
        advisory = loop._llm_advisory("checkout-500", ["ref:diag:checkout-500"])
        assert advisory["mode"] == "deterministic-fallback", advisory
        events = [e["event"] for e in loop.trail.entries()]
        assert "llm_advisory" in events, events
        assert "resolved" not in events and "plan" not in events
    finally:
        srv.shutdown()


# ------------------------------------------------------- (b) malformed JSON
def _garbage_handler(body: bytes):
    class GarbageHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return GarbageHandler


@pytest.mark.parametrize("body", [
    b"{not json",  # garbage
    b'{"choices": [{"message": {"content": "hi"}}',  # truncated mid-object
    b"",  # empty body
])
def test_malformed_json_from_model_never_acted_on(tmp_path, body):
    srv = make_server(_garbage_handler(body))
    try:
        client, config = _client_for(srv, timeout=5, retries=0)
        with pytest.raises(LLMError):
            client.chat([{"role": "user", "content": "hi"}])
        # Agent level: parse failure -> deterministic fallback, no action.
        loop = AgentLoop(tmp_path / "repo", "http://127.0.0.1:9",
                         tmp_path / "traces", config=config)
        advisory = loop._llm_advisory("checkout-500", ["ref:diag:checkout-500"])
        assert advisory["mode"] == "deterministic-fallback", advisory
        events = [e["event"] for e in loop.trail.entries()]
        assert "llm_advisory" in events, events
        assert "resolved" not in events and "plan" not in events
    finally:
        srv.shutdown()


# ------------------------------------------------------- (c) git lock conflict
def _loop_for_lock_test(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    return repo, AgentLoop(repo, "http://127.0.0.1:9", tmp_path / "traces",
                           config=Config(llm_api_key=""))


def test_git_lock_quarantines_with_trace_and_never_deletes_lock(tmp_path):
    repo, loop = _loop_for_lock_test(tmp_path)
    lock = repo / ".git" / "index.lock"
    lock.write_text("pid 99999\n", encoding="utf-8")
    t0 = time.monotonic()
    outcomes = loop.step()  # default bounded wait (~5 s) inside _git_lock_blocked
    elapsed = time.monotonic() - t0
    assert outcomes == ["quarantined:git_lock"], outcomes
    assert elapsed < 10, f"git-lock wait took {elapsed:.1f}s (must be bounded)"
    assert lock.exists(), "agent must never delete a lock file it does not own"
    events = [e["event"] for e in loop.trail.entries()]
    assert "git_lock" in events, events
    # No git operation ran against the locked repo: nothing was committed.
    assert not (repo / ".git" / "COMMIT_EDITMSG").exists()


def test_git_lock_cleared_mid_wait_proceeds(tmp_path):
    repo, loop = _loop_for_lock_test(tmp_path)
    lock = repo / ".git" / "index.lock"
    lock.write_text("pid 99999\n", encoding="utf-8")
    threading.Timer(0.3, lambda: lock.unlink(missing_ok=True)).start()
    t0 = time.monotonic()
    assert loop._git_lock_blocked(wait_s=5.0) is False
    assert time.monotonic() - t0 < 2.0, "agent kept waiting after the lock cleared"
    assert loop._git_lock_blocked() is False  # no lock at all -> not blocked


# ---------------------------------------------------------- (d) target crash
def _kill_service_proc(service: ServiceManager) -> None:
    assert service.proc is not None and service.proc.poll() is None
    os.killpg(os.getpgid(service.proc.pid), signal.SIGKILL)
    # 30 s, not 5: on a loaded/shared-CPU machine the test process may
    # not be scheduled to reap the dead child for seconds after SIGKILL.
    # (One clean-room failure, 28 Nov 2026, was this deadline expiring
    # under 3-way parallel load; the test itself was not wrong.)
    deadline = time.monotonic() + 30
    while service.proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert service.proc.poll() is not None, "target process survived SIGKILL"


def test_target_crash_restarts_and_recovers(tmp_path):
    repo = setup_demo(tmp_path / "demo-repo")
    service = ServiceManager(repo)
    service.start()
    try:
        assert service.health_ok()
        loop = AgentLoop(repo, service.url, tmp_path / "traces",
                         config=Config(llm_api_key=""), service=service)
        _kill_service_proc(service)
        outcomes = loop.step()
        assert "recovered:restart" in outcomes, outcomes
        assert service.health_ok(), "service unhealthy after agent restart"
        events = [e["event"] for e in loop.trail.entries()]
        assert "target_crashed" in events, events
        assert "service_restarted" in events, events
    finally:
        service.stop()


def test_target_crash_restart_failure_quarantines(tmp_path, monkeypatch):
    repo = setup_demo(tmp_path / "demo-repo")
    service = ServiceManager(repo)
    service.start()
    try:
        assert service.health_ok()
        loop = AgentLoop(repo, service.url, tmp_path / "traces",
                         config=Config(llm_api_key=""), service=service)
        _kill_service_proc(service)
        monkeypatch.setattr(service, "restart", lambda: False)
        outcomes = loop.step()
        assert outcomes == ["quarantined"], outcomes
        events = [e["event"] for e in loop.trail.entries()]
        assert "target_crashed" in events, events
        assert "quarantined" in events, events
        # Bounded: one step only — the loop never spins retrying forever.
        assert "service_restarted" not in events, events
    finally:
        service.stop()


def test_checkout_roundtrip_after_crash_recovery(tmp_path):
    """Recovery is real: checkout works again after the crash restart."""
    repo = setup_demo(tmp_path / "demo-repo")
    service = ServiceManager(repo)
    service.start()
    try:
        loop = AgentLoop(repo, service.url, tmp_path / "traces",
                         config=Config(llm_api_key=""), service=service)
        _kill_service_proc(service)
        assert "recovered:restart" in loop.step()
        with httpx.Client(trust_env=False, timeout=5) as c:
            r = c.post(f"{service.url}/checkout", json={"item_id": 1, "qty": 1})
        assert r.status_code == 200, r.text
    finally:
        service.stop()
