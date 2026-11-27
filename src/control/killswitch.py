"""Kill switch: shared kill event + token revocation + SIGKILL process groups.

Activation MUST: (a) flip an atomic kill event, (b) revoke all active
CapabilityTokens, (c) SIGKILL the entire child subprocess group,
(d) cancel all pending asyncio tasks immediately — never waiting for an
LLM call or tool to finish. Target: <200ms mid-flight cancellation.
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


def check_kill_switch_file(path: str = "kill.switch") -> bool:
    if os.path.exists(path):
        trigger_kill(source=f"file:{path}")
        return True
    return is_killed()


def trigger_kill(source: str = "api") -> dict:
    """Activate the kill switch. Returns measured timings (real ms)."""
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
    # Cancel pending asyncio tasks on the registered loop.
    cancelled = 0
    if _loop is not None and not _loop.is_closed():
        for task in asyncio.all_tasks(_loop):
            if not task.done():
                task.cancel()
                cancelled += 1
    elapsed_ms = (time.monotonic() - t0) * 1000
    return {
        "killed": True,
        "source": source,
        "tokens_revoked": revoked,
        "pgroups_killed": killed_pgroups,
        "tasks_cancelled": cancelled,
        "kill_ms": round(elapsed_ms, 2),
    }


def reset_for_tests() -> None:
    """Test-only reset (never used in production runs)."""
    _kill_event.clear()
    _child_pgroups.clear()
