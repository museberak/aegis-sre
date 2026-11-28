"""ServiceManager: run the target service as a uvicorn subprocess."""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

from ..control import killswitch


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServiceManager:
    def __init__(self, repo: Path, port: int | None = None):
        # Resolve to absolute: callers may pass a relative path (demo.sh
        # passes --repo sandbox/demo-repo) while the uvicorn subprocess runs
        # with cwd=self.repo — a relative DATABASE_URL would then resolve
        # against the subprocess cwd and point at a nonexistent nested path.
        self.repo = Path(repo).resolve()
        self.port = port or free_port()
        self.proc: subprocess.Popen | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        # Minimal env for the target service: it runs repo code (the
        # faulting commit is in the repo), so it must never inherit the
        # operator's environment — an LLM key, proxy credentials, or any
        # other secret in the parent env would be readable from the
        # target process. Only what the app needs: PATH, PYTHONPATH,
        # DATABASE_URL, HOME, LANG.
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "PYTHONPATH": str(self.repo),
            "DATABASE_URL": f"sqlite:///{self.repo / 'app.db'}",
            "HOME": os.environ.get("HOME", str(self.repo)),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "PYTHONNOUSERSITE": "1",
        }
        self.log_path = self.repo / "service.log"
        self._log_fh = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1",
             "--port", str(self.port)],
            cwd=self.repo, env=env, start_new_session=True,
            stdout=subprocess.DEVNULL, stderr=self._log_fh,
        )
        killswitch.register_child_pgroup(os.getpgid(self.proc.pid))
        self.wait_for_health(timeout=15)

    def wait_for_health(self, timeout: float = 15) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                with httpx.Client(trust_env=False, timeout=1.0) as c:
                    if c.get(f"{self.url}/health").status_code == 200:
                        return True
            except Exception:
                pass
            time.sleep(0.2)
        return False

    def health_ok(self) -> bool:
        try:
            with httpx.Client(trust_env=False, timeout=2.0) as c:
                return c.get(f"{self.url}/health").status_code == 200
        except Exception:
            return False

    def probe_checkout_error(self) -> str:
        """Return error body text from a failing checkout probe."""
        try:
            with httpx.Client(trust_env=False, timeout=2.0) as c:
                items = c.get(f"{self.url}/items").json()
                if not items:
                    return "RuntimeError: no items seeded"
                r = c.post(f"{self.url}/checkout", json={"item_id": items[0]["id"], "qty": 1})
                return r.text
        except Exception as exc:
            return f"{type(exc).__name__}: {exc}"

    def restart(self) -> bool:
        self.stop()
        self.start()
        return self.health_ok()

    def stop(self) -> None:
        if self.proc is None:
            return
        try:
            pgid = os.getpgid(self.proc.pid)
            killswitch.unregister_child_pgroup(pgid)
            os.killpg(pgid, signal.SIGTERM)
            self.proc.wait(timeout=5)
        except Exception:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except Exception:
                pass
        self.proc = None
        try:
            self._log_fh.close()
        except Exception:
            pass

    def recent_error_log(self, chars: int = 4000) -> str:
        try:
            data = self.log_path.read_bytes()[-chars:]
            return data.decode("utf-8", errors="replace")
        except Exception:
            return ""
