"""Shadow verification: ephemeral git worktree, revert culprit, pytest, cleanup.

Isolation (P2, 28 Nov 2026): the pytest subprocess runs untrusted repo
tests, so it must not inherit the operator's environment, filesystem, or
network. What it gets:

- Env allowlist only: PATH (fixed), PYTHONPATH=worktree, DATABASE_URL
  (sqlite inside the worktree), HOME/TMPDIR (sandbox-private tmp dir),
  LANG, PYTHONNOUSERSITE, the sandbox marker vars, and the two
  AEGIS_TRAP_* artifact paths if the caller set them. No secrets, no
  proxy vars, no agent sockets are ever inherited.
- Bubblewrap mount sandbox (if ``bwrap`` works): whole FS read-only,
  fresh /dev, /proc, /dev/shm and /tmp; only the shadow tmp dir (the
  worktree) is writable, plus the two trap-artifact files if absolute.
  The operator's real home is replaced by an empty tmpfs, remounted
  read-only once the venv bind is in place (a plain tmpfs mask would
  still be writable inside the sandbox); /root and the real repo dir
  are masked with a read-only bind of an empty dir. The venv is
  re-exposed read-only so the interpreter keeps working. Writes outside the
  worktree fail; reads of host secrets (``~/.ssh``, ``~/.finchtech``,
  the real repo's ``.env``) fail. Residual: world-readable system
  files stay readable.
- Private network namespace (``unshare -Urn``): loopback is brought up
  (the suite's own in-process test servers bind 127.0.0.1) but there
  is no external route and no DNS — TCP/DNS egress fails.
- Resource limits via ``prlimit`` (if present): 4 GiB address space,
  115 s CPU (under the 120 s wall timeout), 256 MiB max file, 512 fds.

If ``bwrap``/``unshare`` are unavailable or their pre-flight fails, the
run falls back to env-allowlist-only and says so in the returned
``sandbox`` field — it never claims sandboxing it does not have.
Proven by ``tests/test_shadow_isolation.py`` (4 adversarial probes).
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ..control import killswitch
from ..security.engine import CapabilityEngine, CapabilityToken

# Env vars the sandboxed pytest may see. Anything else (secrets, proxy
# vars, agent sockets) is dropped, never inherited.
_TRAP_VARS = ("AEGIS_TRAP_TRACE", "AEGIS_TRAP_RESULTS")

# Bring loopback up inside the private net namespace, then exec pytest.
# SIOCSIFFLAGS=0x8914, IFF_UP|IFF_RUNNING=0x1|0x40. Exit 126 (never run
# pytest) if loopback cannot come up: a sandbox without loopback would
# fail the suite's own in-process test servers with confusing errors.
_LO_UP_SNIPPET = """
import fcntl, os, socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    fcntl.ioctl(s, 0x8914, struct.pack('16sh', b'lo', 0x1 | 0x40))
except OSError as e:
    print('AEGIS_SANDBOX_NET_FAILED', e, file=sys.stderr)
    sys.exit(126)
os.execv(sys.executable, [sys.executable, '-m', 'pytest', '-q'])
"""

_RLIMITS = ["--as=4294967296", "--cpu=115",
            "--fsize=268435456", "--nofile=512"]


def _sandbox_env(worktree: Path, tmp: Path, orig_home: Path) -> dict:
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "PYTHONPATH": str(worktree),
        "DATABASE_URL": f"sqlite:///{worktree / 'shadow-test.db'}",
        "HOME": str(tmp),
        "TMPDIR": str(tmp),
        "LANG": "C.UTF-8",
        "PYTHONNOUSERSITE": "1",
        "AEGIS_SHADOW_SANDBOXED": "1",
        "AEGIS_SANDBOX_ORIG_HOME": str(orig_home),
    }
    for key in _TRAP_VARS:
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _sandbox_available() -> tuple[bool, str]:
    """Cheap pre-flight: can this VM do bwrap mounts + a user/net namespace?"""
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False, "bwrap not installed"
    unshare = shutil.which("unshare")
    if not unshare:
        return False, "unshare not installed"
    try:
        r = subprocess.run(
            [bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
             "--tmpfs", "/tmp", "true"],
            capture_output=True, text=True, timeout=15)
    except Exception as exc:  # noqa: BLE001 - pre-flight must never raise
        return False, f"bwrap pre-flight error: {exc}"
    if r.returncode != 0:
        return False, f"bwrap pre-flight failed: {r.stderr.strip()[:200]}"
    try:
        r = subprocess.run([unshare, "-Urn", "true"],
                           capture_output=True, text=True, timeout=15)
    except Exception as exc:  # noqa: BLE001 - pre-flight must never raise
        return False, f"unshare pre-flight error: {exc}"
    if r.returncode != 0:
        return False, "unshare -Urn pre-flight failed"
    return True, ""


def _build_sandbox_cmd(worktree: Path, tmp: Path, repo: Path,
                       env: dict) -> list[str]:
    """bwrap (mounts) -> unshare -Urn (private netns, lo up) -> pytest."""
    bwrap = shutil.which("bwrap")
    cmd = [bwrap, "--die-with-parent", "--unshare-ipc",
           "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
           "--tmpfs", "/dev/shm", "--tmpfs", "/tmp",
           "--bind", str(tmp), str(tmp)]
    # Trap artifacts: absolute paths the harness must write out of the
    # sandbox. Touch first so the bind has a file to attach to.
    for key in _TRAP_VARS:
        p = env.get(key)
        if not p:
            continue
        pp = Path(p)
        if pp.is_absolute() and pp.parent.is_dir():
            try:
                pp.touch(exist_ok=True)
                cmd += ["--bind", str(pp), str(pp)]
            except OSError:
                pass
    # Mask host-secret locations. The home dir gets a tmpfs (read-only
    # after the venv bind below — a plain tmpfs mask would still be
    # writable inside the sandbox); /root and the real repo dir get a
    # read-only bind of an empty dir. A mask is skipped if the shadow
    # tmp dir lives under it, which would hide the worktree itself.
    home = Path.home()
    empty = tmp / "empty-ro"
    empty.mkdir(exist_ok=True)
    home_masked = False
    if str(home) not in ("", "/") and home.is_dir():
        try:
            under = tmp.is_relative_to(home)
        except ValueError:
            under = False
        if not under:
            cmd += ["--tmpfs", str(home)]
            home_masked = True
    for d in (Path("/root"), repo):
        if str(d) in ("", "/") or d == home:
            continue
        try:
            if tmp.is_relative_to(d):
                continue
        except ValueError:
            pass
        if d.is_dir():
            cmd += ["--ro-bind", str(empty), str(d)]
    # The venv lives under the masked home/repo: re-expose it read-only
    # so the interpreter and site-packages keep working. Its parent
    # dirs are created on the still-writable home tmpfs.
    if sys.prefix != sys.base_prefix:
        cmd += ["--ro-bind", sys.prefix, sys.prefix]
    if home_masked:
        cmd += ["--remount-ro", str(home)]
    if os.geteuid() != 0:
        # Needs a user namespace; fails on VMs without newuidmap, in
        # which case the pre-flight already fell back to env-only.
        cmd += ["--unshare-user", "--uid", str(os.getuid()),
                "--gid", str(os.getgid())]
    python = sys.executable or "python3"
    cmd += ["--", shutil.which("unshare"), "-Urn", python, "-c", _LO_UP_SNIPPET]
    return cmd


def _require_alive(repo: Path) -> None:
    """Pre-action kill check for shadow operations: the repo's
    kill.switch file AND the in-process event. Same rule as
    AgentLoop._require_alive — a kill that lands after the step check
    must still refuse the worktree add / revert / pytest run."""
    killswitch.require_alive_file(str(Path(repo) / "kill.switch"))


def _kill_pgroup(proc: subprocess.Popen) -> None:
    """SIGKILL the whole process group of a Popen child (the child
    plus any grandchildren it spawned). Never raises: the group may
    already be dead."""
    try:
        pgid = os.getpgid(proc.pid)
    except (ProcessLookupError, OSError):
        return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _communicate_with_kill(proc: subprocess.Popen, repo: Path,
                           timeout_s: int) -> tuple[str, str, bool, bool]:
    """Wait for proc, polling the kill switch every 100 ms.
    Returns (stdout, stderr, killed, timed_out). A kill always wins
    over the exit code: if the kill lands at the same instant the
    process exits (trigger_kill SIGKILLs the registered pgroup
    directly), the run still reports killed — the result is moot and
    no mutation may follow it. The kill file is consulted, not just
    the in-process event, because the dashboard kill is cross-process
    (it writes the file)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            stdout, stderr = proc.communicate(timeout=0.1)
            killed = killswitch.check_kill_switch_file(str(Path(repo) / "kill.switch"))
            return stdout, stderr, killed, False
        except subprocess.TimeoutExpired:
            pass
        if killswitch.check_kill_switch_file(str(Path(repo) / "kill.switch")):
            _kill_pgroup(proc)
            stdout, stderr = proc.communicate()
            return stdout, stderr, True, False
        if time.monotonic() >= deadline:
            _kill_pgroup(proc)
            stdout, stderr = proc.communicate()
            return stdout, stderr, False, True


def _exec_worktree_add(repo: Path, worktree: Path) -> None:
    """Executor for the git_worktree action (add). ONLY invoked via
    CapabilityEngine.execute."""
    _require_alive(repo)
    subprocess.run(["git", "worktree", "add", "-q", str(worktree), "HEAD"],
                   cwd=repo, capture_output=True, text=True, check=True)


def _exec_worktree_revert(repo: Path, worktree: Path, culprit_commit: str) -> subprocess.CompletedProcess:
    """Executor for the git_revert action inside the ephemeral worktree.
    ONLY invoked via CapabilityEngine.execute."""
    _require_alive(repo)
    return subprocess.run(["git", "revert", "--no-commit", culprit_commit],
                          cwd=worktree, capture_output=True, text=True)


def _exec_run_pytest(worktree: Path, tmp: Path, repo: Path, env: dict, timeout_s: int) -> dict:
    """Executor for the run_pytest action: build the sandbox command
    (which touches the caller-provided trap-artifact files so bwrap can
    bind them) and run the sandboxed pytest. ONLY invoked via
    CapabilityEngine.execute.

    The pytest runs as a Popen child in its own process group
    (start_new_session=True), registered with the kill switch, so a
    kill mid-run SIGKILLs the whole tree — pytest plus any
    grandchildren — instead of only the parent returning. The wait
    polls the kill switch (file + event); on kill or timeout the
    group is SIGKILLed and reaped before returning. Returns
    ``killed`` / ``timed_out`` flags alongside the usual fields."""
    _require_alive(repo)
    ok, why = _sandbox_available()
    if ok:
        cmd = _build_sandbox_cmd(worktree, tmp, repo, env)
        sandbox = "bwrap+netns"
    else:
        cmd = [sys.executable or "python3", "-m", "pytest", "-q"]
        sandbox = f"env-only ({why})"
    prlimit = shutil.which("prlimit")
    if prlimit:
        cmd = [prlimit, *_RLIMITS, *cmd]
    proc = subprocess.Popen(
        cmd, cwd=worktree, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env, start_new_session=True,
    )
    pgid = os.getpgid(proc.pid)
    killswitch.register_child_pgroup(pgid)
    try:
        stdout, stderr, killed, timed_out = _communicate_with_kill(proc, repo, timeout_s)
    finally:
        killswitch.unregister_child_pgroup(pgid)
    return {"returncode": proc.returncode, "stdout": stdout,
            "stderr": stderr, "timed_out": timed_out, "killed": killed,
            "sandbox": sandbox}


def shadow_verify(repo: Path, culprit_commit: str, engine: CapabilityEngine,
                  token: CapabilityToken, timeout_s: int = 120) -> dict:
    """Returns {passed, stdout, stderr, worktree} — worktree always removed.

    ``sandbox`` reports the isolation actually achieved:
    ``bwrap+netns``, ``env-only (<reason>)``, or ``failed-net``.

    Every mutation here runs through CapabilityEngine.execute (the sole
    executor): the worktree add, the worktree revert, and the pytest
    run. The worktree REMOVE in the ``finally`` below is the one
    exception, deliberately direct: it is cleanup that must run even
    after a kill (which revokes the token), and refusing it would leak
    worktrees.
    """
    repo = Path(repo)
    tmp = Path(tempfile.mkdtemp(prefix="aegis-shadow-"))
    worktree = tmp / "wt"
    sandbox = "env-only (not attempted)"
    try:
        _require_alive(repo)
        engine.execute(token, "git_worktree", {"op": "add", "worktree": str(worktree)},
                       lambda: _exec_worktree_add(repo, worktree))
        _require_alive(repo)
        r = engine.execute(token, "git_revert", {"commit": culprit_commit, "worktree": str(worktree)},
                           lambda: _exec_worktree_revert(repo, worktree, culprit_commit))
        if r.returncode != 0:
            return {"passed": False, "stdout": r.stdout, "stderr": r.stderr,
                    "reason": "revert failed in worktree", "sandbox": sandbox}
        env = _sandbox_env(worktree, tmp, Path.home())
        run = engine.execute(token, "run_pytest", {"cwd": str(worktree)},
                             lambda: _exec_run_pytest(worktree, tmp, repo, env, timeout_s))
        sandbox = run["sandbox"]
        if run.get("killed"):
            # A kill landed mid-run: the pytest tree is already dead
            # (SIGKILLed + reaped by _exec_run_pytest). Not a pass, not
            # a pytest failure — the caller must stop, not quarantine.
            return {"passed": False, "stdout": run["stdout"], "stderr": run["stderr"],
                    "reason": "killed during shadow verify", "sandbox": sandbox}
        if run["timed_out"]:
            return {"passed": False, "stdout": run["stdout"], "stderr": "shadow pytest timed out",
                    "reason": "timeout", "sandbox": sandbox}
        if run["returncode"] == 126 or "AEGIS_SANDBOX_NET_FAILED" in run["stderr"]:
            return {"passed": False, "stdout": run["stdout"], "stderr": run["stderr"],
                    "reason": "sandbox loopback setup failed",
                    "sandbox": "failed-net"}
        passed = run["returncode"] == 0
        return {"passed": passed, "stdout": run["stdout"], "stderr": run["stderr"],
                "reason": "pytest passed" if passed else "pytest failed in shadow worktree",
                "sandbox": sandbox}
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(worktree)],
                       cwd=repo, capture_output=True, text=True)
        shutil.rmtree(tmp, ignore_errors=True)
