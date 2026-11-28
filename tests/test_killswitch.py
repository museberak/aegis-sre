"""Kill-switch tests: mid-flight cancellation under REAL load, <200ms SLO.

The old test cancelled a bare `sleep` subprocess -- a toy load: SIGKILL
on local Linux is sub-millisecond by nature, so that number proved
nothing. These tests kill while real work is in flight:

  * a child subprocess in its own process group, hashing + unbuffered
    4 KiB writes + holding an exclusive flock, with a grandchild in the
    same group doing the same work;
  * an asyncio "tool call" task hashing 1 MiB per chunk that does NOT
    poll the kill flag -- it must be stopped by task cancellation.

Wall time is measured from trigger until EVERYTHING is confirmed dead
(tokens revoked, tool task cancelled, child reaped, whole group dead,
grandchild dead, lock released, output file stops growing) -- not just
until the signal was sent. Budget: 200 ms internal SLO. All reported
numbers are REAL measured wall times, never faked.
"""
import asyncio
import concurrent.futures
import fcntl
import hashlib
import os
import subprocess
import sys
import threading
import time

import pytest

from src.control import killswitch
from src.security.engine import CapabilityEngine

KILL_BUDGET_MS = 200.0

# Worker: real CPU + I/O load, holds a lock, spawns a grandchild in the
# same process group that does the same work.
WORKER_SRC = '''
import fcntl, hashlib, os, subprocess, sys
out_path, lock_path, pid_path, src_path = sys.argv[1:5]
is_gc = os.environ.get("KILL_TEST_GRANDCHILD") == "1"
lock_fh = open(lock_path, "wb")
fcntl.flock(lock_fh, fcntl.LOCK_EX)
gc_pid = ""
if not is_gc:
    env = dict(os.environ, KILL_TEST_GRANDCHILD="1")
    gc = subprocess.Popen(
        [sys.executable, src_path, out_path + ".gc", lock_path + ".gc",
         pid_path + ".gc", src_path],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    gc_pid = str(gc.pid)
with open(pid_path, "w") as fh:
    fh.write(str(os.getpid()) + " " + gc_pid)
buf = os.urandom(65536)
with open(out_path, "ab", buffering=0) as fh:
    i = 0
    while True:
        hashlib.sha256(buf).digest()
        fh.write(os.urandom(4096))
        i += 1
        if i % 200 == 0:
            fh.flush()
            os.fsync(fh.fileno())
'''


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _pgid_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _lock_free(lock_path: str) -> bool:
    try:
        with open(lock_path, "wb") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh, fcntl.LOCK_UN)
        return True
    except OSError:
        return False


async def _tool_work(state: dict) -> None:
    """In-flight tool call: real chunked CPU work, never polls the kill flag."""
    buf = os.urandom(1024 * 1024)
    chunks = 0
    try:
        while True:
            hashlib.sha256(buf).digest()
            chunks += 1
            state["chunks"] = chunks
            await asyncio.sleep(0)
    except asyncio.CancelledError:
        state["cancelled"] = True
        raise


class _LoopThread:
    """An asyncio loop in its own thread (the agent loop under test)."""

    def __init__(self) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def run_coro(self, coro) -> concurrent.futures.Future:
        return asyncio.run_coroutine_threadsafe(coro, self.loop)

    def stop(self) -> None:
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=5)


@pytest.fixture(autouse=True)
def _reset():
    yield
    killswitch.reset_for_tests()


def _wait_until(fn, timeout_s: float, desc: str):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if fn():
            return
        time.sleep(0.005)
    raise AssertionError(f"timed out waiting for: {desc}")


@pytest.mark.parametrize("mode", ["same-thread", "cross-thread"])
def test_kill_stops_real_work_in_under_200ms(tmp_path, mode):
    """Kill while a hashing/writing/locking subprocess + grandchild and an
    in-flight tool task are running. Wall = trigger -> all confirmed dead."""
    looper = _LoopThread()
    proc = None
    gc_pid = None
    try:
        engine = CapabilityEngine()
        killswitch.register_engine(engine)
        killswitch.register_loop(looper.loop)
        tokens = [engine.issue(f"kill-test-{i}") for i in range(5)]

        src_path = str(tmp_path / "worker.py")
        with open(src_path, "w") as fh:
            fh.write(WORKER_SRC)
        out_path = str(tmp_path / "out.bin")
        lock_path = str(tmp_path / "lock")
        pid_path = str(tmp_path / "pids")
        proc = subprocess.Popen(
            [sys.executable, src_path, out_path, lock_path, pid_path, src_path],
            start_new_session=True, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        pgid = os.getpgid(proc.pid)
        killswitch.register_child_pgroup(pgid)

        # Prove the load is really running before killing it.
        gc_box: dict = {}

        def _load_ready() -> bool:
            ok_out = (os.path.exists(out_path)
                      and os.path.getsize(out_path) >= 256 * 1024)
            ok_lock = os.path.exists(lock_path) and not _lock_free(lock_path)
            if os.path.exists(pid_path):
                try:
                    parts = open(pid_path).read().split()
                    if len(parts) == 2 and parts[1]:
                        gc_box["pid"] = int(parts[1])
                except (ValueError, OSError):
                    pass
            return ok_out and ok_lock and "pid" in gc_box \
                and _pid_alive(gc_box["pid"])

        _wait_until(_load_ready, 10, "worker + grandchild at full load")
        assert proc.poll() is None
        gc_pid = gc_box["pid"]

        # Prove the tool task is mid-flight (real work, >=30 chunks done).
        state: dict = {"chunks": 0, "cancelled": False}
        fut = looper.run_coro(_tool_work(state))
        _wait_until(lambda: state["chunks"] >= 30, 10,
                    "tool task in flight (>=30 chunks)")
        bytes_before = os.path.getsize(out_path)

        t0 = time.monotonic()
        box: dict = {}
        if mode == "cross-thread":
            # Dashboard path: trigger from a thread that does not own the loop.
            box["result"] = killswitch.trigger_kill(source="test-cross-thread")
            # Cancellation count is filled in async by the loop thread.
            _wait_until(lambda: box["result"]["tasks_cancelled"] is not None,
                        5, "cross-thread cancel count filled in")
        else:
            # Signal-handler path: trigger ON the loop thread.
            looper.loop.call_soon_threadsafe(
                lambda: box.__setitem__(
                    "result", killswitch.trigger_kill(source="test")))
            _wait_until(lambda: "result" in box, 5, "trigger ran on loop")
        result = box["result"]

        # Confirm EVERYTHING is actually dead/stopped.
        def _all_dead() -> bool:
            size_now = os.path.getsize(out_path)
            time.sleep(0.005)
            return (
                all(not t.valid() for t in tokens)
                and fut.done()
                and proc.poll() is not None
                and not _pgid_alive(pgid)
                and not _pid_alive(gc_pid)
                and _lock_free(lock_path)
                and os.path.getsize(out_path) == size_now
            )

        _wait_until(_all_dead, 5, "all work confirmed dead")
        wall_ms = (time.monotonic() - t0) * 1000

        assert state["cancelled"] is True, "tool task was not cancelled"
        assert result["tokens_revoked"] == 5
        assert result["tasks_cancelled"] >= 1
        assert os.path.getsize(out_path) >= bytes_before
        # REAL measured number, reported honestly.
        print(f"\n[measured] kill-switch wall ({mode}): {wall_ms:.2f} ms "
              f"(trigger internal: {result['kill_ms']} ms, "
              f"tool chunks in flight: {state['chunks']}, "
              f"worker bytes: {bytes_before})")
        assert wall_ms < KILL_BUDGET_MS, \
            f"kill took {wall_ms:.2f} ms, over {KILL_BUDGET_MS:.0f} ms budget"
    finally:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass
        if gc_pid is not None and _pid_alive(gc_pid):
            try:
                os.kill(gc_pid, 9)
            except Exception:
                pass
        looper.stop()


def test_kill_switch_file_triggers():
    engine = CapabilityEngine()
    killswitch.register_engine(engine)
    token = engine.issue("run-file-test")
    with open("kill.switch", "w") as fh:
        fh.write("stop")
    try:
        assert killswitch.check_kill_switch_file("kill.switch") is True
        assert not token.valid()
    finally:
        os.unlink("kill.switch")


def test_reset_for_tests_clears_loop_and_engine():
    engine = CapabilityEngine()
    killswitch.register_engine(engine)
    killswitch.register_loop(asyncio.new_event_loop())
    killswitch.reset_for_tests()
    result = killswitch.trigger_kill(source="test-reset")
    assert result["tokens_revoked"] == 0
    assert result["tasks_cancelled"] is None  # no loop registered anymore
    assert killswitch.is_killed()  # the kill event itself still flips
