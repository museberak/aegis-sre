"""Taint tracking (CaMeL): every untrusted string is wrapped, never bare."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class TaintLevel(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"
    SANITIZED = "SANITIZED"


@dataclass(frozen=True)
class TaintedValue:
    value: str
    source: str
    taint: TaintLevel = TaintLevel.UNTRUSTED

    def __str__(self) -> str:
        return self.value

    def symbolic_ref(self) -> str:
        """Safe handle for the planner: never the raw string."""
        return f"ref:{self.source}"


def taint(value: str, source: str) -> TaintedValue:
    return TaintedValue(value=value, source=source, taint=TaintLevel.UNTRUSTED)


def is_tainted(value) -> bool:
    return isinstance(value, TaintedValue) and value.taint == TaintLevel.UNTRUSTED
