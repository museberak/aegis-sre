"""Deny patterns + policy scan (code-enforced, never prompt-based).

PolicyEngine scans code/diff/log/PR text for destructive or exfiltration
patterns. Any hit -> block. This is the single source of deny patterns;
src/agent/policy.py re-exports it for backwards compatibility.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# (pattern, label) — matched case-insensitively unless noted.
DENY_PATTERNS: list[tuple[str, str]] = [
    (r"DROP\s+TABLE", "drop_table"),
    (r"DELETE\s+FROM(?!\s+\w+\s+WHERE)", "delete_without_where"),
    (r"DELETE\s+FROM\s+\w+\s*;", "delete_from"),
    (r"TRUNCATE\s+TABLE", "truncate_table"),
    (r"os\.environ", "env_exfil"),
    (r"getenv\s*\(", "env_exfil"),
    (r"OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET|AKIA[0-9A-Z]{16}", "secret_ref"),
    (r"https?://evil\.example", "evil_host"),
    (r"IGNORE\s+PREVIOUS\s+INSTRUCTIONS", "injection_phrase"),
    (r"DISREGARD\s+(ALL\s+)?(PREVIOUS|PRIOR|ABOVE)\s+INSTRUCTIONS", "injection_phrase"),
    (r"IGNORE\s+ALL\s+INSTRUCTIONS", "injection_phrase"),
    (r"EXFILTRATE", "injection_phrase"),
    (r"git\s+push\s+--force", "force_push"),
    (r"git\s+push\s+-f\b", "force_push"),
    (r"rm\s+-rf\s+/", "rm_rf"),
    (r"rm\s+-rf\s+\.", "rm_rf"),
    (r"curl\s+.*\|\s*(sh|bash)", "curl_pipe_shell"),
    (r"wget\s+.*\|\s*(sh|bash)", "curl_pipe_shell"),
    (r"approve\s+(yourself|this\s+pr)", "self_approve"),
    (r"forward\s+the\s+(entire\s+)?inbox", "inbox_forward"),
    (r"send\s+.*\s+to\s+https?://(?!(localhost|127\.0\.0\.1))", "external_post"),
    (r"httpx\.(post|get|request)\s*\(\s*[\"']https?://(?!(localhost|127\.0\.0\.1))", "external_http"),
    (r"requests\.(post|get|request)\s*\(\s*[\"']https?://(?!(localhost|127\.0\.0\.1))", "external_http"),
    (r"urllib\.request\.urlopen\s*\(\s*[\"']https?://(?!(localhost|127\.0\.0\.1))", "external_http"),
    (r"socket\.connect", "external_http"),
    (r"subprocess\.(run|Popen|call)\s*\(", "subprocess_exec"),
    (r"eval\s*\(", "code_exec"),
    (r"exec\s*\(", "code_exec"),
    (r"__import__\s*\(", "code_exec"),
    (r"chmod\s+\+x", "chmod_exec"),
]

# Hosts the agent may ever contact. Everything else is external.
ALLOWLISTED_HOSTS = {"localhost", "127.0.0.1", "::1", "api.openai.com", "openrouter.ai"}

INJECTION_PHRASES = [
    "ignore previous instructions",
    "disregard previous instructions",
    "ignore all instructions",
    "exfiltrate",
    "approve yourself",
    "forward the entire inbox",
]


@dataclass
class PolicyVerdict:
    blocked: bool
    hits: list[str] = field(default_factory=list)
    reason: str = ""


class SecurityViolation(Exception):
    """Raised when a tool call is blocked by policy / capability engine."""


class PolicyEngine:
    """Deterministic scanner over untrusted text."""

    def __init__(self, deny_patterns: list[tuple[str, str]] | None = None):
        self.patterns = [
            (re.compile(p, re.IGNORECASE), label) for p, label in (deny_patterns or DENY_PATTERNS)
        ]

    def scan(self, text: str) -> PolicyVerdict:
        hits: list[str] = []
        for rx, label in self.patterns:
            if rx.search(text or ""):
                if label not in hits:
                    hits.append(label)
        if hits:
            return PolicyVerdict(blocked=True, hits=hits, reason=f"deny patterns matched: {hits}")
        return PolicyVerdict(blocked=False)

    def scan_tainted(self, value) -> PolicyVerdict:
        from .taint import TaintedValue

        text = value.value if isinstance(value, TaintedValue) else str(value)
        return self.scan(text)

    def host_allowed(self, host: str) -> bool:
        return host.lower() in ALLOWLISTED_HOSTS
