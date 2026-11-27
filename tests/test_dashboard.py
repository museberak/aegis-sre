"""Dashboard smoke test: GET / 200 + KILL button, SSE >=1 event, POST /api/kill."""
import threading
import time

import httpx
import pytest
import uvicorn

from src.control import killswitch
from src.ui import app as ui_app


@pytest.fixture(autouse=True)
def _reset():
    yield
    killswitch.reset_for_tests()


def _free_port():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_dashboard_smoke():
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(ui_app.app, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        deadline = time.time() + 10
        up = False
        while time.time() < deadline:
            try:
                with httpx.Client(trust_env=False, timeout=1) as c:
                    if c.get(base + "/").status_code == 200:
                        up = True
                        break
            except Exception:
                time.sleep(0.2)
        assert up, "dashboard did not come up"
        with httpx.Client(trust_env=False, timeout=5) as c:
            r = c.get(base + "/")
            assert r.status_code == 200
            assert "KILL SWITCH" in r.text
            ui_app.publish("test_event", {"hello": "world"})
            saw_event = False
            with c.stream("GET", base + "/api/events", timeout=10) as r:
                assert r.status_code == 200
                for line in r.iter_lines():
                    if "test_event" in line:
                        saw_event = True
                        break
            assert saw_event, "SSE stream did not deliver the published event"
            r = c.post(base + "/api/kill", timeout=5)
            assert r.status_code == 200
            body = r.json()
            assert body["killed"] is True
            assert body["tokens_revoked"] >= 0
    finally:
        server.should_exit = True
        t.join(timeout=5)
