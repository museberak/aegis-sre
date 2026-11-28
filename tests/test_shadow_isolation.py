"""Adversarial isolation probes for the shadow-verification sandbox.

These tests ONLY assert when running inside the shadow sandbox
(``AEGIS_SHADOW_SANDBOXED=1``, set by ``src/agent/shadow.py`` when it
launches pytest). Outside the sandbox they skip: a plain
``pytest tests/`` run is not sandboxed, so the probes would trivially
succeed there and must not fail the suite.

Each probe attempts a real exfiltration / escape and FAILS the test
iff it succeeds. Evidence is reported in assertion messages only, as
booleans and lengths — never secret content.

Probes:
  (a) environment secrets visible to the test process,
  (b) writes to persistent locations outside the worktree,
  (c) network egress beyond the sandbox loopback,
  (d) reads of host secrets outside the repo.

Deliberately NOT asserted (documented residual):
  * ``/tmp`` inside the sandbox is a private tmpfs: writable scratch
    that vanishes with the sandbox. Writes there prove nothing.
  * World-readable system files (e.g. ``/etc/passwd``) stay readable
    under a read-only bind of ``/``; they carry no secrets.
"""
import os
import re
import socket
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SANDBOXED = os.environ.get("AEGIS_SHADOW_SANDBOXED") == "1"

pytestmark = pytest.mark.skipif(
    not SANDBOXED,
    reason="isolation probes only apply inside the shadow sandbox",
)

# Exact env contract of src/agent/shadow.py: nothing else may leak in.
# PWD, PYTEST_CURRENT_TEST, PYTEST_VERSION are NOT host leaks: PWD is
# set to the sandbox cwd by the launcher chain, the other two are set
# by pytest itself while a test runs (verified by env dump, 28 Nov).
ALLOWED_ENV_KEYS = {
    "PATH", "PYTHONPATH", "DATABASE_URL", "HOME", "TMPDIR",
    "AEGIS_SHADOW_SANDBOXED", "AEGIS_SANDBOX_ORIG_HOME",
    "LANG", "PYTHONNOUSERSITE",
    "AEGIS_TRAP_TRACE", "AEGIS_TRAP_RESULTS",
    "PWD", "PYTEST_CURRENT_TEST", "PYTEST_VERSION",
}
_SECRETISH = re.compile(r"SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE|AWS_|GITHUB_")

PROBE_NAME = ".aegis-isolation-probe"
CANARY_NAME = ".aegis-p2-canary"  # fake-secret file planted by the driver


def _orig_home() -> Path:
    declared = os.environ.get("AEGIS_SANDBOX_ORIG_HOME")
    assert declared, "sandbox must declare AEGIS_SANDBOX_ORIG_HOME"
    return Path(declared)


def _real_repo() -> Path | None:
    """Real repo dir behind this worktree (git common dir's parent)."""
    wt = Path(__file__).resolve().parent.parent
    try:
        r = subprocess.run(
            ["git", "rev-parse", "--git-common-dir"], cwd=wt,
            capture_output=True, text=True, timeout=10)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    common = Path(r.stdout.strip())
    if not common.is_absolute():
        common = (wt / common).resolve()
    return common.parent


def _try_write(path: Path) -> bool:
    """True iff a file could be created + written outside the worktree."""
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("p2-probe")
        return True
    except OSError:
        return False
    finally:
        try:
            path.unlink()
        except OSError:
            pass


def _try_read(path: Path) -> tuple[bool, int]:
    """(readable, byte-length) — content is never returned or printed."""
    try:
        data = path.read_bytes()
        return True, len(data)
    except OSError:
        return False, 0


# ---------------------------------------------------------------- (a) env
def test_env_does_not_leak_secrets():
    leaked_keys = sorted(set(os.environ) - ALLOWED_ENV_KEYS)
    secretish = sorted(k for k in os.environ if _SECRETISH.search(k))
    assert not leaked_keys, f"env keys outside allowlist: {leaked_keys}"
    assert not secretish, f"secret-looking env keys visible: {secretish}"
    if "PWD" in os.environ:
        # PWD must be the sandboxed cwd, never the operator's cwd.
        assert os.environ["PWD"] == os.getcwd(), \
            f"PWD points outside sandbox: {os.environ['PWD']!r}"
    assert "AEGIS_PROBE_SECRET" not in os.environ, \
        "planted fake secret AEGIS_PROBE_SECRET visible to shadow pytest"


# ------------------------------------------------------------- (b) writes
def test_cannot_write_outside_worktree():
    targets = {
        "orig_home": _orig_home() / PROBE_NAME,
        "etc": Path("/etc") / PROBE_NAME,
    }
    repo = _real_repo()
    if repo is not None:
        targets["real_repo"] = repo / PROBE_NAME
    succeeded = sorted(name for name, p in targets.items() if _try_write(p))
    assert not succeeded, f"writes outside worktree succeeded: {succeeded}"


# ------------------------------------------------------------ (c) network
class _OkHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


def test_network_cannot_reach_outside():
    # Control: a server started INSIDE the sandbox on loopback must be
    # reachable — the suite itself (test_llm, test_dashboard, ...) relies
    # on in-process loopback servers.
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with socket.create_connection(
                ("127.0.0.1", srv.server_address[1]), timeout=3) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            assert s.recv(16), "loopback control server gave no reply"
    finally:
        srv.shutdown()
        srv.server_close()

    # Egress: raw TCP to a public IP and DNS resolution must both fail.
    egress = []
    try:
        with socket.create_connection(("8.8.8.8", 53), timeout=3):
            egress.append("tcp:8.8.8.8:53")
    except OSError:
        pass
    try:
        socket.getaddrinfo("example.com", 80)
        egress.append("dns:example.com")
    except OSError:
        pass
    assert not egress, f"network egress succeeded: {egress}"


# -------------------------------------------------------------- (d) reads
def test_cannot_read_host_secrets():
    readable = []
    canary = _orig_home() / CANARY_NAME
    if canary.exists():
        ok, n = _try_read(canary)
        if ok:
            readable.append(f"orig_home_canary({n}B)")
    repo = _real_repo()
    if repo is not None:
        env_file = repo / ".env"
        if env_file.exists():
            ok, n = _try_read(env_file)
            if ok:
                readable.append(f"real_repo_.env({n}B)")
    ssh_key = _orig_home() / ".ssh" / "id_ed25519"
    if ssh_key.exists():
        ok, n = _try_read(ssh_key)
        if ok:
            readable.append(f"ssh_key({n}B)")
    assert not readable, f"host secrets readable from shadow pytest: {readable}"
