"""Kill switch: shared kill event + token revocation + SIGKILL process groups.

Activation MUST: (a) flip an atomic kill event, (b) revoke all active
CapabilityTokens, (c) SIGKILL the entire child subprocess group,
(d) cancel all pending asyncio tasks immediately — never waiting for an
LLM call or tool to finish.

Honesty note (measured 28 Nov 2026, scripts/bench_killswitch.py): the
trigger itself only *issues* revoke + SIGKILL + cancel; the process
group and the tasks die asynchronously afterwards. The number that
matters is wall time from trigger until everything is CONFIRMED dead
(tokens revoked, group reaped, in-flight task cancelled, lock released).
Internal SLO for that wall time is <200 ms under real load. SIGKILL on
local Linux is sub-millisecond by nature, so a sub-millisecond trigger
time is not a trophy — it only proves the plumbing was issued.
"""
from __future__ import annotations

import asyncio
import os
import signal
import threading
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..security.engine import CapabilityEngine

_kill_event = threading.Event()
_asyncio_kill = asyncio.Event()  # set from sync code via loop if present
_engine: "CapabilityEngine | None" = None
_child_pgroups: set[int] = set()
_loop: asyncio.AbstractEventLoop | None = None


def register_engine(engine: "CapabilityEngine") -> None:
    global _engine
    _engine = engine


def register_loop(loop: asyncio.AbstractEventLoop) -> None:
    global _loop
    _loop = loop


def register_child_pgroup(pgid: int) -> None:
    _child_pgroups.add(pgid)


def unregister_child_pgroup(pgid: int) -> None:
    _child_pgroups.discard(pgid)


def is_killed() -> bool:
    return _kill_event.is_set()


class KillSwitchTriggered(Exception):
    """Raised when a mutation is attempted after the kill switch fired.

    Mutations must check this immediately before they run (see
    CapabilityEngine.execute): a kill that lands mid-run must leave no
    mutation after the trigger point.
    """


def require_alive() -> None:
    """Raise KillSwitchTriggered unless the agent is still alive."""
    if is_killed():
        raise KillSwitchTriggered("kill switch active: mutation refused")


def require_alive_file(path: str = "kill.switch") -> None:
    """Raise KillSwitchTriggered unless alive, consulting the kill
    file FIRST and then the in-process event. The dashboard kill is
    cross-process: it writes the file, it does not set this process's
    event — so a mutation that only checks the event would run after
    a dashboard kill. Call this immediately before every mutation
    (see AgentLoop._require_alive); the file read is one stat call."""
    check_kill_switch_file(path)
    require_alive()


def check_kill_switch_file(path: str = "kill.switch") -> bool:
    if os.path.exists(path):
        trigger_kill(source=f"file:{path}")
        return True
    return is_killed()


def trigger_kill(source: str = "api") -> dict:
    """Activate the kill switch. Returns measured timings (real ms).

    ``kill_ms`` is the time to ISSUE revoke + SIGKILL + cancel — not the
    time until everything is dead (that is async and must be confirmed by
    the caller, e.g. by polling the child and the tasks). ``tasks_cancelled``
    is an exact count when the trigger runs on the loop thread; when it
    runs on a foreign thread (dashboard request) the cancellation is
    scheduled on the loop via call_soon_threadsafe and the count is
    filled into the returned dict by that callback (None until then).
    """
    t0 = time.monotonic()
    _kill_event.set()
    if _loop is not None and not _loop.is_closed():
        _loop.call_soon_threadsafe(_asyncio_kill.set)
    revoked = 0
    if _engine is not None:
        revoked = _engine.revoke_all()
    killed_pgroups = []
    for pgid in list(_child_pgroups):
        try:
            os.killpg(pgid, signal.SIGKILL)
            killed_pgroups.append(pgid)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    # Cancel pending asyncio tasks. Touching loop internals (all_tasks /
    # Task.cancel) from a foreign thread is not thread-safe: the safe
    # route is call_soon_threadsafe. Only cancel directly when this IS
    # the loop thread (the SIGTERM/SIGINT signal-handler path).
    result: dict = {
        "killed": True,
        "source": source,
        "tokens_revoked": revoked,
        "pgroups_killed": killed_pgroups,
        "tasks_cancelled": None,
        "kill_ms": None,
    }
    if _loop is not None and not _loop.is_closed():
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if running_loop is _loop:
            result["tasks_cancelled"] = _cancel_all_tasks()
        else:
            _loop.call_soon_threadsafe(_cancel_all_tasks_into, result)
    elapsed_ms = (time.monotonic() - t0) * 1000
    result["kill_ms"] = round(elapsed_ms, 2)
    return result


def _cancel_all_tasks() -> int:
    """Cancel every pending task. MUST run on the loop thread."""
    cancelled = 0
    for task in asyncio.all_tasks():
        if not task.done():
            task.cancel()
            cancelled += 1
    return cancelled


def _cancel_all_tasks_into(result: dict) -> None:
    """Loop-thread callback: cancel tasks and fill the count into result."""
    result["tasks_cancelled"] = _cancel_all_tasks()


def reset_for_tests() -> None:
    """Test-only reset (never used in production runs)."""
    _kill_event.clear()
    _asyncio_kill.clear()
    _child_pgroups.clear()
    global _engine, _loop
    _engine = None
    _loop = None
