"""The target service runs repo code, so it must not inherit the
operator's environment.

ServiceManager used to pass `dict(os.environ)` to the uvicorn
subprocess: any secret in the agent's environment (LLM key, proxy
credentials, ...) was readable from the target process, whose code
comes from the repo — including the faulting commit. It now gets a
minimal env (PATH, PYTHONPATH, DATABASE_URL, HOME, LANG) only.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from sandbox.setup_demo import setup_demo  # noqa: E402
from src.agent.service import ServiceManager  # noqa: E402


def test_target_service_does_not_inherit_operator_env(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_AUDIT_MARKER_SECRET", "MARKER-VALUE-DO-NOT-USE")
    repo = setup_demo(tmp_path / "demo-repo")
    service = ServiceManager(repo)
    service.start()
    try:
        assert service.health_ok()
        raw = Path(f"/proc/{service.proc.pid}/environ").read_bytes().split(b"\0")
        keys = {e.split(b"=", 1)[0].decode() for e in raw if b"=" in e}
        assert "AEGIS_AUDIT_MARKER_SECRET" not in keys
        # The app still gets what it needs.
        assert "DATABASE_URL" in keys
        assert "PYTHONPATH" in keys
    finally:
        service.stop()
