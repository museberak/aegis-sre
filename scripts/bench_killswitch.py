"""Honest kill-switch benchmark with REAL load (not a toy sleep).

Per round, while the kill is triggered:
  * a child subprocess in its own process group is doing REAL work:
    continuous SHA-256 hashing + unbuffered 4 KiB writes to a file,
    holding an exclusive flock on a lock file;
  * a grandchild in the SAME process group is doing the same work
    (proves the whole group dies, not just the direct child);
  * an asyncio "tool call" task is in flight doing REAL chunked work
    (hashing 1 MiB per chunk, yielding between chunks) and does NOT
    poll the kill flag -- it must be stopped by task cancellation.

Measured wall time = trigger -> ALL of these confirmed:
  all capability tokens revoked, asyncio tool task cancelled/done,
  child reaped, whole process group dead, grandchild dead,
  lock released, output file stops growing.

Structure note: trigger_kill cancels EVERY task on the registered loop,
including whatever task would await the confirmation -- so the harness
drives the loop from a background thread and polls confirmations
synchronously from the main thread. That mirrors production: the agent
loop's own driver task is also cancelled by a kill (the run aborts).

Modes:
  same-thread  -- trigger runs ON the loop thread (the SIGTERM/SIGINT
                  signal-handler path in src/agent/loop.py).
  cross-thread -- trigger runs from another thread (the dashboard path
                  in src/ui/app.py).

Usage: .venv/bin/python scripts/bench_killswitch.py [--rounds N]
"""
from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import fcntl
import hashlib
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.control import killswitch
from src.security.engine import CapabilityEngine

# Worker source, written to a file per round and re-execed by the worker
# itself to spawn its grandchild (same process group).
WORKER_TEMPLATE = '''
import fcntl, hashlib, os, subprocess, sys
out_path, lock_path, pid_path, src_path = sys.argv[1:5]
is_gc = os.environ.get("KILL_BENCH_GRANDCHILD") == "1"
lock_fh = open(lock_path, "wb")
fcntl.flock(lock_fh, fcntl.LOCK_EX)
gc_pid = ""
if not is_gc:
    env = dict(os.environ, KILL_BENCH_GRANDCHILD="1")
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


async def tool_work(state: dict) -> None:
    """Simulated in-flight tool call: real chunked CPU work, no kill polling."""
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


class LoopThread:
    """An asyncio loop running in its own thread, driven from the main thread."""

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


def one_round(round_no: int, cross_thread: bool, workdir: str,
              looper: LoopThread) -> dict:
    killswitch.reset_for_tests()
    engine = CapabilityEngine()
    killswitch.register_engine(engine)
    killswitch.register_loop(looper.loop)
    tokens = [engine.issue(f"bench-{round_no}-{i}") for i in range(5)]

    src_path = os.path.join(workdir, "worker.py")
    with open(src_path, "w") as fh:
        fh.write(WORKER_TEMPLATE)
    out_path = os.path.join(workdir, "out.bin")
    lock_path = os.path.join(workdir, "lock")
    pid_path = os.path.join(workdir, "pids")
    proc = subprocess.Popen(
        [sys.executable, src_path, out_path, lock_path, pid_path, src_path],
        start_new_session=True, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL)
    pgid = os.getpgid(proc.pid)
    killswitch.register_child_pgroup(pgid)

    # Wait until the load is PROVABLY running: output growing, lock held,
    # grandchild alive.
    gc_pid = None
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        ok_out = os.path.exists(out_path) and os.path.getsize(out_path) >= 256 * 1024
        ok_lock = os.path.exists(lock_path) and not _lock_free(lock_path)
        if os.path.exists(pid_path):
            try:
                parts = open(pid_path).read().split()
                if len(parts) == 2 and parts[1]:
                    gc_pid = int(parts[1])
            except (ValueError, OSError):
                pass
        if ok_out and ok_lock and gc_pid and _pid_alive(gc_pid):
            break
        time.sleep(0.01)
    else:
        raise RuntimeError(f"round {round_no}: worker never reached full load")
    assert proc.poll() is None

    # Start the in-flight tool task and wait until it is provably mid-work.
    state: dict = {"chunks": 0, "cancelled": False}
    fut = looper.run_coro(tool_work(state))
    deadline = time.monotonic() + 10
    while state["chunks"] < 30 and time.monotonic() < deadline:
        time.sleep(0.005)
    assert state["chunks"] >= 30, "tool task never got in flight"

    bytes_before = os.path.getsize(out_path)
    box: dict = {}
    t0 = time.monotonic()
    if cross_thread:
        # Dashboard path: trigger from a thread that does not own the loop.
        box["result"] = killswitch.trigger_kill(source="bench-cross-thread")
    else:
        # Signal-handler path: trigger ON the loop thread.
        looper.loop.call_soon_threadsafe(
            lambda: box.__setitem__(
                "result", killswitch.trigger_kill(source="bench")))
        deadline = time.monotonic() + 5
        while "result" not in box and time.monotonic() < deadline:
            time.sleep(0.001)
        if "result" not in box:
            raise RuntimeError(f"round {round_no}: trigger never ran on loop")
    result = box["result"]

    # Confirm EVERYTHING is actually dead/stopped, not just "signal sent".
    # Record when each condition FIRST becomes true, so the report can say
    # honestly which leg dominates the wall time (vs. blaming "the kill").
    first_true: dict = {}
    confirm_deadline = time.monotonic() + 5
    while True:
        now = time.monotonic()
        checks = {
            "tokens_dead": all(not t.valid() for t in tokens),
            "task_done": fut.done(),
            "child_reaped": proc.poll() is not None,
            "pgid_dead": not _pgid_alive(pgid),
            "gc_dead": gc_pid is not None and not _pid_alive(gc_pid),
            "lock_free": _lock_free(lock_path),
        }
        for name, ok in checks.items():
            if ok and name not in first_true:
                first_true[name] = round((now - t0) * 1000, 2)
        size_now = os.path.getsize(out_path)
        time.sleep(0.005)
        size_stable = os.path.getsize(out_path) == size_now
        if size_stable and "file_stable" not in first_true:
            first_true["file_stable"] = round((time.monotonic() - t0) * 1000, 2)
        if (all(checks.values()) and size_stable):
            break
        if time.monotonic() > confirm_deadline:
            raise RuntimeError(
                f"round {round_no}: not all confirmed dead: "
                + " ".join(f"{k}={v}" for k, v in checks.items())
                + f" size_stable={size_stable}")
    t1 = time.monotonic()
    try:
        proc.kill()
    except Exception:
        pass
    if gc_pid is not None and _pid_alive(gc_pid):
        try:
            os.kill(gc_pid, 9)
        except Exception:
            pass
    killswitch.reset_for_tests()
    return {
        "round": round_no,
        "mode": "cross-thread" if cross_thread else "same-thread",
        "wall_ms": round((t1 - t0) * 1000, 2),
        "trigger_internal_ms": result["kill_ms"],
        "tokens_revoked": result["tokens_revoked"],
        "tasks_cancelled": result["tasks_cancelled"],
        "tool_chunks_before_kill": state["chunks"],
        "tool_cancelled": state["cancelled"],
        "worker_bytes_written": bytes_before,
        "first_true_ms": first_true,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--cross-thread-rounds", type=int, default=2)
    args = ap.parse_args()
    results = []
    looper = LoopThread()
    try:
        with tempfile.TemporaryDirectory(prefix="kill-bench-") as workdir:
            for i in range(1, args.rounds + 1):
                r = one_round(i, False, workdir, looper)
                results.append(r)
                print(f"round {i} same-thread: wall={r['wall_ms']} ms "
                      f"(trigger internal {r['trigger_internal_ms']} ms, "
                      f"tokens={r['tokens_revoked']}, "
                      f"tool chunks={r['tool_chunks_before_kill']}, "
                      f"worker bytes={r['worker_bytes_written']}, "
                      f"first_true={r['first_true_ms']})",
                      flush=True)
            for j in range(1, args.cross_thread_rounds + 1):
                r = one_round(args.rounds + j, True, workdir, looper)
                results.append(r)
                print(f"round {args.rounds + j} cross-thread: wall={r['wall_ms']} ms "
                      f"(trigger internal {r['trigger_internal_ms']} ms, "
                      f"tokens={r['tokens_revoked']}, "
                      f"tool chunks={r['tool_chunks_before_kill']}, "
                      f"worker bytes={r['worker_bytes_written']}, "
                      f"first_true={r['first_true_ms']})",
                      flush=True)
    finally:
        looper.stop()
    walls = [r["wall_ms"] for r in results]
    same = [r["wall_ms"] for r in results if r["mode"] == "same-thread"]
    cross = [r["wall_ms"] for r in results if r["mode"] == "cross-thread"]
    print("\n== kill-switch honest bench (real load) ==")
    print(f"rounds: {len(results)} (same-thread {len(same)}, "
          f"cross-thread {len(cross)})")
    print("load per round: 5 capability tokens; child subprocess hashing + "
          "unbuffered 4 KiB writes + exclusive flock + grandchild in same "
          "pgroup; asyncio tool task hashing 1 MiB/chunk (>=30 chunks "
          "in flight, no kill polling)")
    print(f"wall all: median={statistics.median(walls):.2f} ms "
          f"min={min(walls):.2f} ms max={max(walls):.2f} ms")
    if same:
        print(f"wall same-thread: median={statistics.median(same):.2f} ms "
              f"min={min(same):.2f} ms max={max(same):.2f} ms")
    if cross:
        print(f"wall cross-thread: median={statistics.median(cross):.2f} ms "
              f"min={min(cross):.2f} ms max={max(cross):.2f} ms")
    print(f"internal SLO budget: 200 ms (wall to confirmed dead, all rounds "
          f"{'PASS' if max(walls) < 200 else 'FAIL'})")
    print("Meaning: this is the time to STOP real in-flight work and confirm "
          "it dead -- not a speed trophy. SIGKILL on local Linux is "
          "sub-millisecond by nature; the number proves the plumbing "
          "(revoke + killpg + cancel + confirm) works under load, nothing more.")


if __name__ == "__main__":
    main()
