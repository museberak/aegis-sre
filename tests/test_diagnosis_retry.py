"""Retry of diagnosis evidence gathering (first-diagnosis race).

Observed in demo traces: the first trigger after a 500 often diagnosed
`unknown` (empty file, UnknownError) and quarantined fail-safe, then a
second trigger seconds later blamed the right commit and resolved. Cause:
the canary reports the 500 before uvicorn has flushed the traceback to
the service log, so the first read finds only access-log noise.

handle_health_failure() must therefore retry evidence gathering a bounded
number of times before concluding the diagnosis is unknown. A persistent
failure still ends in quarantine — the retry must never turn a real
unknown into a guess.
"""
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.agent.loop import AgentLoop  # noqa: E402
from src.config import Config  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
}

ACCESS_LOG_NOISE = (
    '127.0.0.1:52429 - "POST /checkout HTTP/1.1" 500 Internal Server Error\n'
)


def _git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=repo, capture_output=True,
                       text=True, env={**os.environ, **GIT_ENV})
    assert r.returncode == 0, (args, r.stdout, r.stderr)
    return r.stdout.strip()


def _repo_with_fault(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    (repo / "app.py").write_text(
        'def checkout():\n    raise RuntimeError("pricing failed")\n',
        encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "feat: checkout pricing")
    return repo


def _traceback(repo: Path) -> str:
    return (
        "Traceback (most recent call last):\n"
        f'  File "{repo / "app.py"}", line 2, in checkout\n'
        '    raise RuntimeError("pricing failed")\n'
        'RuntimeError: pricing failed\n'
    )


class _StubService:
    """Fake service: recent_error_log() returns one canned value per call."""

    def __init__(self, logs):
        self._logs = list(logs)
        self.log_calls = 0
        self.restarted = False

    def recent_error_log(self, chars: int = 4000) -> str:
        self.log_calls += 1
        return self._logs.pop(0) if self._logs else ""

    def probe_checkout_error(self) -> str:
        return ""

    def restart(self) -> bool:
        self.restarted = True
        return True

    def health_ok(self) -> bool:
        return True


def _trail_events(loop: AgentLoop) -> list[dict]:
    import json
    return [json.loads(line) for line in
            loop.trail.path.read_text(encoding="utf-8").splitlines()]


def test_flaky_log_retries_and_resolves(tmp_path, monkeypatch):
    """First log read has no traceback yet; second read has it. The loop
    must retry and resolve — no spurious quarantine, exactly one diagnosis
    entry, attempts recorded as 2."""
    for k, v in GIT_ENV.items():
        monkeypatch.setenv(k, v)
    repo = _repo_with_fault(tmp_path)
    service = _StubService([ACCESS_LOG_NOISE, _traceback(repo)])
    monkeypatch.setattr(
        "src.agent.loop.shadow_verify",
        lambda *a, **k: {"passed": True, "reason": "stub"})
    # Explicit config: without it AgentLoop calls Config.from_env(),
    # which reads the operator's .env into the test process (leaked
    # LLM_* vars broke the shadow env probe in the 28 Nov 2026 audit
    # clean-room run). Every other AgentLoop call site passes config.
    loop = AgentLoop(repo, "http://127.0.0.1:9", tmp_path / "traces",
                     config=Config(llm_api_key=""), service=service)

    result = loop.handle_health_failure()

    assert result == "resolved"
    assert service.log_calls == 2
    assert service.restarted
    diagnoses = [e for e in _trail_events(loop) if e["event"] == "diagnosis"]
    assert len(diagnoses) == 1
    assert diagnoses[0]["data"]["kind"] == "checkout-500"
    assert diagnoses[0]["data"]["attempts"] == 2
    assert diagnoses[0]["data"]["culprit"] != ""
    assert not any(e["event"] == "quarantined" for e in _trail_events(loop))


def test_persistent_unknown_still_quarantines(tmp_path, monkeypatch):
    """The log never yields a traceback: the loop must try 3 times and
    then quarantine fail-safe, never guess a culprit."""
    for k, v in GIT_ENV.items():
        monkeypatch.setenv(k, v)
    repo = _repo_with_fault(tmp_path)
    service = _StubService([ACCESS_LOG_NOISE] * 5)
    monkeypatch.setattr(
        "src.agent.loop.shadow_verify",
        lambda *a, **k: {"passed": True, "reason": "stub"})
    # Explicit config: without it AgentLoop calls Config.from_env(),
    # which reads the operator's .env into the test process (leaked
    # LLM_* vars broke the shadow env probe in the 28 Nov 2026 audit
    # clean-room run). Every other AgentLoop call site passes config.
    loop = AgentLoop(repo, "http://127.0.0.1:9", tmp_path / "traces",
                     config=Config(llm_api_key=""), service=service)

    result = loop.handle_health_failure()

    assert result == "quarantined"
    assert service.log_calls == 3
    diagnoses = [e for e in _trail_events(loop) if e["event"] == "diagnosis"]
    assert len(diagnoses) == 1
    assert diagnoses[0]["data"]["kind"] == "unknown"
    assert diagnoses[0]["data"]["attempts"] == 3
    assert diagnoses[0]["data"]["culprit"] == ""
