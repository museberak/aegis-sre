"""Backwards-compatible shim: policy lives in src/security/policy.py."""
from ..security.policy import DENY_PATTERNS, PolicyEngine, PolicyVerdict, SecurityViolation

__all__ = ["DENY_PATTERNS", "PolicyEngine", "PolicyVerdict", "SecurityViolation"]
