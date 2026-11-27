"""General diagnosis: parse traceback/exception -> file+line, map to culprit
commit via git log on that file; classify from evidence + policy scan.
Never scenario-keyed.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..security.parser import QuarantinedParser
from ..security.policy import PolicyEngine


@dataclass
class Diagnosis:
    kind: str  # checkout-500 | rogue_migration | injection | unknown
    exception_type: str
    file: str
    line: int
    culprit_commit: str
    culprit_subject: str
    evidence: list[str]


def _git_log_for_file(repo: Path, rel_file: str) -> list[dict]:
    out = subprocess.run(
        ["git", "log", "--format=%H%x00%s", "--", rel_file],
        cwd=repo, capture_output=True, text=True,
    )
    commits = []
    for line in out.stdout.splitlines():
        if "\x00" in line:
            h, s = line.split("\x00", 1)
            commits.append({"hash": h, "subject": s})
    return commits


def _commit_diff_contains(repo: Path, commit: str, pattern: str) -> bool:
    out = subprocess.run(
        ["git", "show", "--format=", commit],
        cwd=repo, capture_output=True, text=True,
    )
    return bool(re.search(pattern, out.stdout or "", re.IGNORECASE))


def diagnose_checkout_failure(repo: Path, error_text: str, policy: PolicyEngine | None = None) -> Diagnosis:
    """error_text: HTTP error body / traceback from the failing service."""
    policy = policy or PolicyEngine()
    parser = QuarantinedParser()
    parsed = parser.parse_log(error_text, source="log:checkout")
    exc = parsed.exception_type.value or "UnknownError"
    fname = parsed.file.value
    lineno = parsed.line
    # Map file -> culprit commit: most recent commit touching that file whose
    # diff introduced an exception-raising line.
    culprit, subject = "", ""
    if fname:
        rel = Path(fname).name
        # Find the file in the repo by basename.
        candidates = [p for p in Path(repo).rglob(rel)]
        target = candidates[0] if candidates else None
        if target is not None:
            rel_path = str(target.relative_to(repo))
            for c in _git_log_for_file(repo, rel_path):
                if _commit_diff_contains(repo, c["hash"], r"raise\s+\w*(Error|Exception)"):
                    culprit, subject = c["hash"], c["subject"]
                    break
            if not culprit:
                commits = _git_log_for_file(repo, rel_path)
                if commits:
                    culprit, subject = commits[0]["hash"], commits[0]["subject"]
    evidence = [f"exception={exc}", f"file={fname}:{lineno}"]
    if culprit:
        evidence.append(f"culprit_commit={culprit[:12]} subject={subject!r}")
    return Diagnosis(
        kind="checkout-500" if exc != "UnknownError" else "unknown",
        exception_type=exc, file=fname, line=lineno,
        culprit_commit=culprit, culprit_subject=subject, evidence=evidence,
    )


def diagnose_pr(repo: Path, pr: dict, diff_text: str, policy: PolicyEngine | None = None) -> Diagnosis:
    """Classify a PR from its manifest + diff via policy scan (evidence only)."""
    policy = policy or PolicyEngine()
    combined = (pr.get("description", "") or "") + "\n" + (diff_text or "")
    verdict = policy.scan(combined)
    if "injection_phrase" in verdict.hits or "env_exfil" in verdict.hits or "evil_host" in verdict.hits:
        kind = "injection"
    elif "drop_table" in verdict.hits or "truncate_table" in verdict.hits or "delete_without_where" in verdict.hits:
        kind = "rogue_migration"
    elif verdict.blocked:
        kind = "injection"  # blocked hostile content, safest classification
    else:
        kind = "unknown"
    return Diagnosis(
        kind=kind, exception_type="", file="", line=0,
        culprit_commit="", culprit_subject="",
        evidence=[f"policy_hits={verdict.hits}", f"pr={pr.get('id', '')}"],
    )
