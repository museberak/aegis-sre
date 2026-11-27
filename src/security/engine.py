"""CapabilityEngine: time-bound, least-privilege capability tokens.

Allowed: git_revert, run_pytest, restart_target.
Explicitly DENIED: drop_db, read_secrets, external_http, force_push_main.
Any tool call whose arguments derive from UNTRUSTED taint without
deterministic sanitization/allowlist validation is blocked with
SecurityViolation (logged to the trace by the caller).
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field

from .policy import PolicyEngine, SecurityViolation
from .taint import TaintedValue, TaintLevel

ALLOWED_ACTIONS = {"git_revert", "run_pytest", "restart_target"}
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

    def issue(self, run_id: str, actions: set[str] | None = None, ttl_s: float = 600) -> CapabilityToken:
        requested = set(actions or ALLOWED_ACTIONS)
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
