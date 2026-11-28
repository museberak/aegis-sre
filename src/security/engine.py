"""CapabilityEngine: time-bound, least-privilege capability tokens.

The engine is the SOLE executor of mutating actions. Nothing outside
``execute()`` performs a git revert, a service restart/start, a pytest
run, a worktree change, or a quarantine write. ``execute()`` (1) refuses
when the kill switch is active, (2) checks the token capability and
argument policy via ``authorize()``, (3) invokes the executor, (4)
records the execution. ``authorize()`` remains as a pure check for call
sites that must prove an action would be refused without performing it
(the PR path's tainted-argument demonstration).

Allowed: git_revert, run_pytest, restart_target, start_target,
write_quarantine, git_worktree.
Explicitly DENIED: drop_db, read_secrets, external_http, force_push_main.
Any tool call whose arguments derive from UNTRUSTED taint without
deterministic sanitization/allowlist validation is blocked with
SecurityViolation (logged to the trace by the caller).
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Callable

from ..control import killswitch
from .policy import PolicyEngine, SecurityViolation
from .taint import TaintedValue, TaintLevel

ALLOWED_ACTIONS = {"git_revert", "run_pytest", "restart_target",
                   "start_target", "write_quarantine", "git_worktree"}
DENIED_ACTIONS = {"drop_db", "read_secrets", "external_http", "force_push_main"}


@dataclass
class CapabilityToken:
    token_id: str
    run_id: str
    actions: set[str] = field(default_factory=set)
    expires_at: float = 0.0
    revoked: bool = False

    def valid(self) -> bool:
        return (not self.revoked) and time.time() < self.expires_at


class CapabilityEngine:
    def __init__(self, policy: PolicyEngine | None = None):
        self.policy = policy or PolicyEngine()
        self._tokens: dict[str, CapabilityToken] = {}
        self._executed: list[dict] = []

    def executed_actions(self) -> list[dict]:
        """Record of every action this engine actually performed, in
        order. Tainted values are never recorded — only a marker."""
        return list(self._executed)

    def issue(self, run_id: str, actions: set[str] | None = None, ttl_s: float = 600) -> CapabilityToken:
        # None means "all allowed" (the loop's default). An explicitly
        # empty set means NO capabilities — it must not silently fall
        # back to all (``actions or ALLOWED_ACTIONS`` did exactly that:
        # a caller computing an empty set got full privileges).
        requested = set(ALLOWED_ACTIONS) if actions is None else set(actions)
        denied = requested & DENIED_ACTIONS
        if denied:
            raise SecurityViolation(f"capability request denied: {sorted(denied)}")
        token = CapabilityToken(
            token_id=uuid.uuid4().hex[:12],
            run_id=run_id,
            actions=requested & ALLOWED_ACTIONS,
            expires_at=time.time() + ttl_s,
        )
        self._tokens[token.token_id] = token
        return token

    def revoke_all(self, run_id: str | None = None) -> int:
        n = 0
        for tok in self._tokens.values():
            if run_id is None or tok.run_id == run_id:
                if not tok.revoked:
                    tok.revoked = True
                    n += 1
        return n

    def active_tokens(self) -> list[CapabilityToken]:
        return [t for t in self._tokens.values() if t.valid()]

    def authorize(self, token: CapabilityToken, action: str, args: dict | None = None) -> None:
        """Gate before EVERY tool call."""
        if action in DENIED_ACTIONS:
            raise SecurityViolation(f"action denied by capability policy: {action}")
        if action not in ALLOWED_ACTIONS:
            raise SecurityViolation(f"unknown action (not allowlisted): {action}")
        if not token.valid():
            raise SecurityViolation(f"capability token {token.token_id} expired or revoked")
        if action not in token.actions:
            raise SecurityViolation(f"token {token.token_id} lacks capability: {action}")
        for key, val in (args or {}).items():
            if isinstance(val, TaintedValue) and val.taint == TaintLevel.UNTRUSTED:
                raise SecurityViolation(
                    f"tainted argument blocked for {action}.{key}: source={val.source}"
                )
            if isinstance(val, str):
                verdict = self.policy.scan(val)
                if verdict.blocked:
                    raise SecurityViolation(
                        f"policy block on {action}.{key}: {verdict.hits}"
                    )

    def execute(self, token: CapabilityToken, action: str,
                args: dict | None = None,
                executor: Callable[[], object] | None = None) -> object:
        """Perform a mutating action — the ONLY way one is performed.

        Order is load-bearing: (1) the kill switch is checked
        immediately before the mutation, so a kill that lands mid-run
        leaves no mutation after the trigger point; (2) the token
        capability and argument policy are checked via ``authorize()``;
        (3) the executor runs; (4) the execution is recorded. A
        refused action is never executed: the executor is not invoked
        when (1) or (2) raises.

        The executor is a zero-argument callable supplied by the
        caller. Attacker-controlled strings must NOT be passed in
        ``args``: ``authorize()`` scans string args, so a deny pattern
        inside an id (e.g. a PR id reading "DROP TABLE") would refuse
        the action itself. Such values travel inside the executor
        closure only, and the executor sanitizes them before they touch
        anything (see ``_quarantine`` / ``_sanitize_quarantine_id``).
        """
        killswitch.require_alive()
        self.authorize(token, action, args)
        if executor is None:
            raise ValueError(f"engine.execute({action!r}) called without an executor")
        result = executor()
        safe_args: dict = {}
        for key, val in (args or {}).items():
            if isinstance(val, TaintedValue):
                safe_args[key] = f"<tainted:{val.source}>"
            elif isinstance(val, str):
                safe_args[key] = val[:120]
            else:
                safe_args[key] = val
        self._executed.append({
            "action": action,
            "token_id": token.token_id,
            "ts": time.time(),
            "args": safe_args,
        })
        return result
