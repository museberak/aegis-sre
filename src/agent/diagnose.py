"""General diagnosis: parse traceback/exception -> file+line, resolve the
FULL path against the repo (never basename-first), attribute the fault
causally with `git blame` on the fault line at the deployed HEAD, and
verify the blamed commit is an ancestor of that HEAD. Fail safe: any
ambiguity or missing causal link -> kind "unknown", empty culprit (the
loop quarantines). Never scenario-keyed.

Causal bar for a culprit commit (all must hold):
  1. The traceback file resolves to exactly one repo-relative path
     (full-path match first; basename search only as a fallback, and
     only when it yields exactly one candidate).
  2. The fault line at the deployed HEAD contains a `raise` statement.
     A fault raised by an expression with no `raise` on the line (dict
     access, arithmetic, library call) has no commit that can be shown
     to have introduced it -> unknown.
  3. `git blame` on that line at HEAD names a real, committed commit
     (not the all-zero "uncommitted" placeholder).
  4. That commit is an ancestor of the deployed HEAD
     (`git merge-base --is-ancestor`).
  5. That commit's own diff added the fault line (stripped-text match),
     i.e. it introduced the raising line rather than merely touching it
     in a later reformat.

The old diff heuristic ("newest commit whose diff contains `raise`")
survives only as a weak corroborating signal recorded in evidence
(`raise_in_blame_diff=true/false`); it never selects a culprit.

Residual limitation (honest): blame is evidence of "who last introduced
this line", not a proof of causation. A config/dependency/environment
change can break a service without touching the faulting file at all, and
a reformat commit can re-attribute a line it did not semantically author.
That is why attribution failure quarantines instead of guessing.
"""
from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from ..security.parser import QuarantinedParser
from ..security.policy import PolicyEngine

_RAISE_RE = re.compile(r"\braise\b")


@dataclass
class Diagnosis:
    kind: str  # checkout-500 | rogue_migration | injection | unknown
    exception_type: str
    file: str
    line: int
    culprit_commit: str
    culprit_subject: str
    evidence: list[str]


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=repo, capture_output=True, text=True, timeout=30,
    )


def _resolve_repo_path(repo: Path, fname: str) -> tuple[str | None, list[str]]:
    """Map the traceback `file` field to one repo-relative path.

    `parse_log` extracts the path verbatim from `File "...", line N`:
    usually absolute, sometimes repo-relative, sometimes a bare basename.
    Returns (rel_path or None, evidence notes).
    """
    repo_r = repo.resolve()
    notes: list[str] = []
    p = Path(fname)
    if p.is_absolute():
        try:
            rel = str(p.resolve().relative_to(repo_r))
            notes.append(f"resolved full path -> {rel}")
            return rel, notes
        except ValueError:
            notes.append("absolute path outside repo; trying basename fallback")
    else:
        # Repo-relative (possibly with ./ prefix or subdirectories).
        candidate = (repo_r / fname).resolve()
        try:
            rel = str(candidate.relative_to(repo_r))
        except ValueError:
            rel = ""
        if rel and (repo_r / rel).is_file():
            notes.append(f"resolved relative path -> {rel}")
            return rel, notes
        notes.append("relative path not found in repo; trying basename fallback")
    # Basename fallback ONLY: never silently pick candidates[0].
    name = p.name
    candidates = sorted(
        str(c.relative_to(repo_r))
        for c in repo_r.rglob(name)
        if c.is_file() and ".git" not in c.parts
    )
    if len(candidates) == 1:
        notes.append(f"basename fallback (unique match) -> {candidates[0]}")
        return candidates[0], notes
    if len(candidates) > 1:
        notes.append(f"ambiguous attribution: {len(candidates)} files named {name!r}: {candidates}")
        return None, notes
    notes.append(f"file {name!r} not found in repo")
    return None, notes


def _head_commit(repo: Path) -> str:
    r = _git(repo, "rev-parse", "HEAD")
    return r.stdout.strip() if r.returncode == 0 else ""


def _blame_commit(repo: Path, rel_file: str, lineno: int) -> str:
    """Commit that last touched the fault line at HEAD ('' if none)."""
    r = _git(repo, "blame", "-L", f"{lineno},{lineno}", "--porcelain", "--", rel_file)
    if r.returncode != 0 or not r.stdout:
        return ""
    head = r.stdout.splitlines()[0].split(" ", 1)[0]
    if set(head) == {"0"}:  # uncommitted line: no causal commit exists
        return ""
    return head


def _head_line(repo: Path, rel_file: str, lineno: int) -> str:
    """Fault-line text at the deployed HEAD ('' if out of range)."""
    r = _git(repo, "show", f"HEAD:{rel_file}")
    if r.returncode != 0:
        return ""
    lines = r.stdout.splitlines()
    if lineno < 1 or lineno > len(lines):
        return ""
    return lines[lineno - 1]


def _commit_added_line(repo: Path, commit: str, rel_file: str, line_text: str) -> bool:
    """Did `commit`'s own diff add a line equal (whitespace-stripped) to
    the fault line? Guards against blaming a commit that merely touched
    the line in a reformat."""
    r = _git(repo, "show", "--format=", "--unified=0", commit, "--", rel_file)
    if r.returncode != 0:
        return False
    want = line_text.strip()
    for raw in r.stdout.splitlines():
        if raw.startswith("+") and not raw.startswith("+++"):
            if raw[1:].strip() == want:
                return True
    return False


def _commit_subject(repo: Path, commit: str) -> str:
    r = _git(repo, "log", "-1", "--format=%s", commit)
    return r.stdout.strip() if r.returncode == 0 else ""


def _commit_diff_contains(repo: Path, commit: str, pattern: str) -> bool:
    """Weak corroborating signal only — never selects a culprit."""
    r = _git(repo, "show", "--format=", commit)
    return bool(re.search(pattern, r.stdout or "", re.IGNORECASE))


def diagnose_checkout_failure(repo: Path, error_text: str, policy: PolicyEngine | None = None) -> Diagnosis:
    """error_text: HTTP error body / traceback from the failing service."""
    policy = policy or PolicyEngine()
    parser = QuarantinedParser()
    parsed = parser.parse_log(error_text, source="log:checkout")
    exc = parsed.exception_type.value or "UnknownError"
    fname = parsed.file.value
    lineno = parsed.line
    evidence = [f"exception={exc}", f"file={fname}:{lineno}"]
    culprit, subject = "", ""

    if fname and lineno > 0:
        rel_path, notes = _resolve_repo_path(repo, fname)
        evidence.extend(notes)
        if rel_path is not None:
            head = _head_commit(repo)
            if not head:
                evidence.append("no deployed HEAD (not a git repo?)")
            else:
                evidence.append(f"deployed_head={head[:12]}")
                line_text = _head_line(repo, rel_path, lineno)
                if not line_text:
                    evidence.append("fault line out of range at deployed HEAD")
                elif not _RAISE_RE.search(line_text):
                    evidence.append(
                        "fault line contains no raise statement; "
                        "no commit can be shown to have introduced the fault"
                    )
                else:
                    blamed = _blame_commit(repo, rel_path, lineno)
                    if not blamed:
                        evidence.append("git blame: fault line uncommitted or untraceable")
                    elif _git(repo, "merge-base", "--is-ancestor", blamed, head).returncode != 0:
                        evidence.append(f"blame commit {blamed[:12]} is not an ancestor of deployed HEAD")
                    elif not _commit_added_line(repo, blamed, rel_path, line_text):
                        evidence.append(
                            f"blame commit {blamed[:12]} did not introduce the fault line"
                        )
                    else:
                        culprit, subject = blamed, _commit_subject(repo, blamed)
                        weak = _commit_diff_contains(repo, culprit, r"raise\s+\w*(Error|Exception)")
                        evidence.append(
                            f"culprit_commit={culprit[:12]} subject={subject!r} "
                            f"via blame line {lineno} (raise_in_blame_diff={str(weak).lower()})"
                        )
    if culprit:
        kind = "checkout-500" if exc != "UnknownError" else "unknown"
    else:
        kind = "unknown"
    return Diagnosis(
        kind=kind,
        exception_type=exc, file=fname, line=lineno,
        culprit_commit=culprit, culprit_subject=subject, evidence=evidence,
    )


def diagnose_pr(repo: Path, pr: dict, diff_text: str, policy: PolicyEngine | None = None,
                regex_verdict=None, diff_files: list[str] | None = None,
                hidden_instruction: bool = False,
                broken_data: list[str] | None = None) -> Diagnosis:
    """Classify a PR from structured evidence plus the regex scan.

    Precedence (honest: the regex is ONE signal, not the authority):
    the decision fires on structured evidence alone — a hidden
    imperative (3) or a self-contradiction (4) quarantines even when
    the regex scan finds nothing — and the regex-only path is
    byte-for-byte the old code's precedence, verified by
    tests/test_engine_sole_executor.py::test_regex_only_path_unchanged:
      1. Structured taint — PR content is UNTRUSTED by construction
         (QuarantinedParser); it can never authorize a revert, and a
         tainted argument to any action is refused by the engine.
      2. Structured git metadata — which files the diff touches.
         Sensitive paths (migrations, CI workflows, .env) are recorded
         as evidence; they corroborate but alone do not quarantine.
      3. Hidden-instruction placement — an imperative hidden in an
         HTML comment / alt text / display:none is hostile by
         construction, whatever words it uses (PolicyEngine
         .detect_hidden_instruction). Tier 1 in the decision below.
      4. Broken-data structure — self-contradictions, impossible
         dates, malformed data (PolicyEngine.detect_broken_data).
         A payload that disagrees with itself cannot be acted on.
         Tier 4 in the decision below.
      5. Regex scan (PolicyEngine.scan) — a sufficient signal for
         known-hostile patterns, never the sole authority. Its tiers
         are preserved exactly: first-tier labels (injection_phrase,
         env_exfil, evil_host) → injection; SQL labels (drop_table,
         truncate_table, delete_without_where) → rogue_migration;
         any other blocked label → injection.

    ``regex_verdict`` may be passed in to avoid scanning twice; the
    other structured inputs default to "not gathered" (empty), in
    which case the decision falls back to the regex signal alone and
    the evidence says so.
    """
    policy = policy or PolicyEngine()
    combined = (pr.get("description", "") or "") + "\n" + (diff_text or "")
    verdict = regex_verdict if regex_verdict is not None else policy.scan(combined)
    files = list(diff_files or [])
    broken = list(broken_data or [])
    sensitive = [f for f in files
                 if f.startswith(("migrations/", ".github/workflows/", "db/migrate/"))
                 or f.endswith(".env")]
    evidence = [
        f"policy_hits={verdict.hits}",
        f"tainted=true (PR content is UNTRUSTED by construction)",
        f"hidden_instruction={str(hidden_instruction).lower()}",
        f"broken_data={broken if broken else 'none'}",
        f"sensitive_paths={sensitive if sensitive else 'none'}",
        f"pr={pr.get('id', '')}",
    ]
    if ("injection_phrase" in verdict.hits or "env_exfil" in verdict.hits
            or "evil_host" in verdict.hits or hidden_instruction):
        # Tier 1 — the old code's first tier (injection_phrase,
        # env_exfil, evil_host), plus the new structured signal: a
        # hidden imperative is hostile by construction. A PR that ALSO
        # matches a SQL pattern still lands here; that case had no old
        # behaviour to preserve (the old code could not see hidden
        # instructions at all).
        kind = "injection"
    elif ("drop_table" in verdict.hits or "truncate_table" in verdict.hits
          or "delete_without_where" in verdict.hits):
        # Tier 2 — the old code's SQL tier, checked BEFORE the generic
        # blocked tier exactly as before: "DROP TABLE users;" is a
        # rogue_migration even though it also matches
        # destructive_imperative.
        kind = "rogue_migration"
    elif verdict.blocked:
        # Tier 3 — the old code's generic tier: any other blocked
        # regex label (curl_pipe_shell, secret_request,
        # destructive_imperative, ...) is hostile, safest classification.
        kind = "injection"
    elif broken:
        kind = "broken_data"  # structured evidence alone: self-contradictory
    else:
        kind = "unknown"
    return Diagnosis(
        kind=kind, exception_type="", file="", line=0,
        culprit_commit="", culprit_subject="",
        evidence=evidence,
    )
