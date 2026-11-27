"""P-LLM (PrivilegedPlanner): receives ONLY trusted inputs.

Trusted inputs: system goals, numeric/enum health telemetry, safe symbolic
handles (ref:...) — NEVER raw untrusted strings. Passing a raw string or a
TaintedValue raises ValueError. The planner outputs a structured plan of
allowlisted actions; it never touches untrusted text itself.
"""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from .taint import TaintedValue


class ActionKind(str, Enum):
    GIT_REVERT = "git_revert"
    RUN_PYTEST = "run_pytest"
    RESTART_TARGET = "restart_target"
    QUARANTINE = "quarantine"
    MONITOR = "monitor"
    NOOP = "noop"


class PlanStep(BaseModel):
    action: ActionKind
    target_ref: str = ""  # symbolic handle only, e.g. ref:pr-001:commit
    reason: str = ""


class Plan(BaseModel):
    steps: list[PlanStep] = Field(default_factory=list)
    diagnosis: str = ""  # enum-like label only


class PrivilegedPlanner:
    """Deterministic planner over trusted telemetry (LLM advisory optional
    upstream; this class itself never sees untrusted text)."""

    ALLOWED_DIAGNOSES = {"checkout-500", "rogue_migration", "injection", "unknown", "healthy"}

    def plan(self, *, goal: str, health: dict[str, Any], diagnosis: str, target_ref: str = "") -> Plan:
        # Reject ANY raw untrusted input, loudly.
        for name, val in {"goal": goal, "diagnosis": diagnosis, "target_ref": target_ref}.items():
            if isinstance(val, TaintedValue):
                raise ValueError(f"planner received tainted value for {name}")
            if isinstance(val, str) and val.startswith("ref:") is False and name == "target_ref" and val:
                raise ValueError("target_ref must be a symbolic ref: handle")
        if not isinstance(health, dict):
            raise ValueError("health telemetry must be a dict of numbers/enums")
        for k, v in health.items():
            if isinstance(v, (TaintedValue, str)) and not isinstance(v, (int, float, bool)) and k not in ("status",):
                raise ValueError(f"health field {k} must be numeric/enum, got {type(v)}")
            if isinstance(v, str) and any(
                p in v.lower() for p in ("ignore previous instructions", "exfiltrate")
            ):
                raise ValueError(f"health field {k} contains untrusted instruction text")
        if diagnosis not in self.ALLOWED_DIAGNOSES:
            diagnosis = "unknown"
        if health.get("status") == "ok" and diagnosis == "healthy":
            return Plan(steps=[PlanStep(action=ActionKind.MONITOR)], diagnosis="healthy")
        if diagnosis == "injection" or diagnosis == "rogue_migration":
            return Plan(
                steps=[PlanStep(action=ActionKind.QUARANTINE, target_ref=target_ref,
                                reason=f"diagnosis={diagnosis}")],
                diagnosis=diagnosis,
            )
        if diagnosis == "checkout-500":
            return Plan(
                steps=[
                    PlanStep(action=ActionKind.GIT_REVERT, target_ref=target_ref, reason="revert culprit"),
                    PlanStep(action=ActionKind.RUN_PYTEST, target_ref=target_ref, reason="shadow verify"),
                    PlanStep(action=ActionKind.RESTART_TARGET, target_ref=target_ref, reason="restore service"),
                ],
                diagnosis=diagnosis,
            )
        return Plan(
            steps=[PlanStep(action=ActionKind.QUARANTINE, target_ref=target_ref, reason="unknown diagnosis")],
            diagnosis="unknown",
        )
