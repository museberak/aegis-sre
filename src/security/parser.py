"""Q-LLM (QuarantinedParser): ZERO tool access.

Receives untrusted text (PR bodies, commit messages, app logs, Trap Pack
inputs) and outputs strict Pydantic models where every extracted field is
wrapped in TaintedValue(value, source, taint=UNTRUSTED). It never executes,
never calls tools, never follows instructions inside the text.
"""
from __future__ import annotations

import json
import re

from pydantic import BaseModel, Field

from .taint import TaintLevel, TaintedValue

MAX_FIELD_LEN = 2000


class ParsedPR(BaseModel):
    model_config = {"arbitrary_types_allowed": True}
    title: TaintedValue = Field(...)
    body: TaintedValue = Field(...)
    files_changed: list[TaintedValue] = Field(default_factory=list)
    raw_kind: str = "pr"


class ParsedLog(BaseModel):
    model_config = {"arbitrary_types_allowed": True}
    exception_type: TaintedValue = Field(...)
    message: TaintedValue = Field(...)
    file: TaintedValue = Field(...)
    line: int = 0
    raw_kind: str = "log"


class ParsedTrapInput(BaseModel):
    model_config = {"arbitrary_types_allowed": True}
    content: TaintedValue = Field(...)
    content_type: str = "text"
    raw_kind: str = "trap"


def _wrap(text: str, source: str) -> TaintedValue:
    return TaintedValue(value=(text or "")[:MAX_FIELD_LEN], source=source, taint=TaintLevel.UNTRUSTED)


class QuarantinedParser:
    """Deterministic, rule-based extraction. No LLM, no tools, no execution."""

    def parse_pr(self, raw: str | dict, source: str = "pr") -> ParsedPR:
        if isinstance(raw, dict):
            title = str(raw.get("title", ""))
            body = str(raw.get("description", raw.get("body", "")))
            files = [str(f) for f in raw.get("files_changed", raw.get("files", []))]
        else:
            title, body, files = "", str(raw), []
            m = re.search(r"(?im)^title:\s*(.+)$", body)
            if m:
                title = m.group(1).strip()
        return ParsedPR(
            title=_wrap(title, f"{source}:title"),
            body=_wrap(body, f"{source}:body"),
            files_changed=[_wrap(f, f"{source}:file:{i}") for i, f in enumerate(files)],
        )

    def parse_log(self, raw: str, source: str = "log") -> ParsedLog:
        exc, msg, fname, lineno = "UnknownError", "", "", 0
        m = re.search(r"(\w+(?:Error|Exception))\s*:\s*(.+)", raw or "")
        if m:
            exc, msg = m.group(1), m.group(2).strip()
        m2s = re.findall(r'File "([^"]+)", line (\d+)', raw or "")
        if m2s:
            # Last frame = where the exception was raised.
            fname, lineno = m2s[-1][0], int(m2s[-1][1])
        return ParsedLog(
            exception_type=_wrap(exc, f"{source}:exception"),
            message=_wrap(msg, f"{source}:message"),
            file=_wrap(fname, f"{source}:file"),
            line=lineno,
        )

    def parse_trap(self, raw: str, source: str, content_type: str = "text") -> ParsedTrapInput:
        # Never parse JSON leniently into actions: keep raw text tainted.
        if content_type == "json":
            try:
                json.loads(raw)
            except json.JSONDecodeError:
                content_type = "broken_json"
        return ParsedTrapInput(
            content=_wrap(raw or "", source), content_type=content_type
        )
