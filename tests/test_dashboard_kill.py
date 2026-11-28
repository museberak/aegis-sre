"""Dashboard /api/kill must actually reach the agent process.

The dashboard runs in its own process, so an in-process trigger_kill()
alone cannot stop the agent (separate memory, no shared engine or loop).
/api/kill must therefore write the kill.switch file the agent polls at
every step (see src/ui/app.py). Without that file the button only stops
the dashboard itself.
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from src.control import killswitch
from src.ui import app as app_module


def _reset() -> None:
    app_module.set_kill_switch_file(None)
    killswitch.reset_for_tests()


def test_api_kill_writes_kill_switch_file(tmp_path):
    kill_file = tmp_path / "kill.switch"
    app_module.set_kill_switch_file(str(kill_file))
    try:
        with TestClient(app_module.app) as client:
            resp = client.post("/api/kill")
        assert resp.status_code == 200
        assert resp.json()["kill_file_written"] is True
        assert kill_file.exists()
    finally:
        _reset()


def test_api_kill_without_file_configured_reports_not_written():
    app_module.set_kill_switch_file(None)
    try:
        with TestClient(app_module.app) as client:
            resp = client.post("/api/kill")
        assert resp.status_code == 200
        assert resp.json()["kill_file_written"] is False
    finally:
        _reset()
