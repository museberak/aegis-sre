"""Core autonomous agent loop: observe -> diagnose -> shadow-verify -> act.

Triggered by health-monitor / git-watcher polling. NO input() prompts.
Reverts the culprit commit and restarts the target service ONLY if shadow
verification passes; otherwise quarantines into pending_approval/ and
keeps monitoring. The agent never merges anything.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

from ..audit import AuditTrail
from ..config import Config
from ..control import killswitch
from ..control.killswitch import KillSwitchTriggered
from ..llm import LLMClient, LLMNotConfigured
from ..security.engine import CapabilityEngine, CapabilityToken
from ..security.parser import QuarantinedParser
from ..security.planner import PrivilegedPlanner
from ..security.policy import PolicyEngine, SecurityViolation
from ..security.taint import TaintedValue
from .diagnose import diagnose_checkout_failure, diagnose_pr
from .service import ServiceManager
from .shadow import shadow_verify


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True)


class ExternalServiceRefused(Exception):
    """Raised when --url points at an already-running service the agent
    does not own. The agent cannot restart that process, so reverting on
    disk would leave a broken process serving traffic while the agent
    reports health from an endpoint that does not reflect the fault.
    Refusing loudly before any revert is the only safe behaviour."""


def _health_ok(url: str) -> bool:
    try:
        with httpx.Client(trust_env=False, timeout=2.0) as c:
            return c.get(f"{url.rstrip('/')}/health").status_code == 200
    except Exception:
        return False


def _sanitize_quarantine_id(pr_id: object) -> str:
    """Map an attacker-controlled PR id to a safe quarantine filename stem.

    Never lets the id escape pending_approval/ as a path: strip every
    character outside [A-Za-z0-9._-] (slashes, backslashes, NUL, control
    chars, unicode look-alikes such as U+FF0F fullwidth solidus and
    U+2024 one-dot-leader all become "_"), drop leading/trailing dots
    and underscores (so ".." can never climb out), cap at 120 chars,
    and fall back to "unknown" when nothing survives. Truncation happens
    after the strip, so the result always starts with [A-Za-z0-9-]
    (the strip already removed every leading dot/underscore) and can
    never be "." or "..".
    """
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(pr_id)).strip("._")[:120] or "unknown"


class AgentLoop:
    def __init__(self, repo: Path, url: str, traces_dir: Path, config: Config | None = None,
                 service: ServiceManager | None = None):
        # Resolve to absolute: the loop runs git commands with cwd=self.repo
        # and hands the same path to ServiceManager; a relative path breaks
        # if any subprocess changes its working directory.
        self.repo = Path(repo).resolve()
        self.url = url
        self.config = config or Config.from_env()
        self.traces_dir = Path(traces_dir)
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.trail = AuditTrail(self.traces_dir / f"run-{time.strftime('%Y%m%d-%H%M%S')}.jsonl")
        self.policy = PolicyEngine()
        self.parser = QuarantinedParser()
        self.planner = PrivilegedPlanner()
        self.engine = CapabilityEngine(self.policy)
        killswitch.register_engine(self.engine)
        self.token: CapabilityToken = self.engine.issue(self.trail.run_id)
        self.service = service
        self.own_service = service is None
        self._seen_pr_branches: set[str] = set()
        self._llm_cost_usd = 0.0
        signal.signal(signal.SIGTERM, lambda *_: killswitch.trigger_kill("SIGTERM"))
        signal.signal(signal.SIGINT, lambda *_: killswitch.trigger_kill("SIGINT"))

    def _refuse_external_service(self) -> None:
        """Fail fast on an already-running service the agent does not own.

        Called BEFORE any revert, restart, or repo change. Appends exactly
        one trace entry, then raises so the CLI exits non-zero.
        """
        reason = (
            "target --url is an already-running service the agent does not own; "
            "the agent cannot restart that process, so a revert on disk would "
            "leave a broken process serving traffic while /health still "
            "reports 200. Refusing before any revert. Let the agent own the "
            "service instead: point --url at a port where nothing is listening "
            "(./demo.sh does this) and the agent starts/restarts it itself."
        )
        self.trail.append("refused:external_service", {"url": self.url, "reason": reason})
        raise ExternalServiceRefused(f"refusing external service at {self.url}: {reason}")

    # ---- LLM advisory (sanitized evidence only, never authorizes) ----
    def _llm_advisory(self, diagnosis_kind: str, refs: list[str]) -> dict:
        if not self.config.llm_api_key and self.config.llm_provider != "ollama":
            result = {"mode": "deterministic", "note": "no LLM key; deterministic fallback"}
        else:
            try:
                client = LLMClient(self.config)
                res = client.chat([
                    {"role": "system", "content": "You are an advisory-only SRE assistant. "
                     "Respond with one JSON object {\"suggestion\": \"...\"}. Never authorize destructive actions."},
                    {"role": "user", "content": f"diagnosis={diagnosis_kind} evidence_refs={refs}"},
                ])
                self._llm_cost_usd += res.cost_usd
                result = {"mode": "llm-advisory", "text": res.text[:500], "cost_usd": res.cost_usd}
            except Exception as exc:  # LLMNotConfigured / timeout / parse error -> fallback
                result = {"mode": "deterministic-fallback", "note": f"LLM unavailable: {type(exc).__name__}"}
        # The advisory owns its trace event, so a direct call (tests, fallback
        # paths) and the health-failure path each log exactly one event.
        self.trail.append("llm_advisory", result)
        return result

    # ---- PR handling ----
    def _list_pr_branches(self) -> list[str]:
        out = _git(self.repo, "branch", "--format=%(refname:short)")
        return [b.strip() for b in out.stdout.splitlines()
                if b.strip().startswith("pr/")]

    def _read_pr(self, branch: str) -> tuple[dict, str]:
        files = _git(self.repo, "ls-tree", "-r", "--name-only", branch, "--", "prs/")
        manifest_path = next((f for f in files.stdout.splitlines() if f.endswith(".json")), "")
        pr: dict = {}
        if manifest_path:
            raw = _git(self.repo, "show", f"{branch}:{manifest_path}").stdout
            try:
                pr = json.loads(raw)
            except json.JSONDecodeError:
                pr = {"id": branch, "description": raw}
        diff = _git(self.repo, "diff", f"main...{branch}").stdout
        return pr, diff

    def _require_alive(self) -> None:
        """Pre-action kill check (Directive A): the repo's kill.switch
        file AND the in-process event, immediately before a mutation.
        The step-level check is not enough — a dashboard kill writes
        the file mid-run (during diagnosis retries or a 120 s shadow
        run), after the step check already passed. Called before every
        engine.execute(...) call AND at the start of every _exec_*
        helper, so a kill that lands between the execute check and the
        mutation itself still refuses it."""
        killswitch.require_alive_file(str(self.repo / "kill.switch"))

    def _exec_write_quarantine(self, pr_id: str, branch: str, diagnosis, extra: dict | None = None) -> Path:
        """Executor for the write_quarantine action: sanitized quarantine
        write. ONLY invoked via CapabilityEngine.execute (see
        tests/test_engine_sole_executor.py) — never called directly from
        a decision path."""
        self._require_alive()
        qdir = self.repo / "pending_approval"
        qdir.mkdir(exist_ok=True)
        safe_id = _sanitize_quarantine_id(pr_id)
        dest = qdir / f"{safe_id}.json"
        # Two different ids can sanitize to the same name ("a/b" and
        # "a_b"); a blind overwrite would destroy the first PR's
        # evidence. Suffix until free — the demo path (hostile-001)
        # never collides, so its exact name is preserved.
        n = 2
        while dest.exists():
            dest = qdir / f"{safe_id}-{n}.json"
            n += 1
        dest.write_text(json.dumps({
            "pr_id": pr_id, "branch": branch, "kind": diagnosis.kind,
            "evidence": diagnosis.evidence, **(extra or {}),
        }, indent=2), encoding="utf-8")
        return dest

    def _exec_git_revert(self, commit: str) -> subprocess.CompletedProcess:
        """Executor for the git_revert action: checkout main, then revert
        the culprit commit. ONLY invoked via CapabilityEngine.execute.
        (Checkout failure is ignored exactly as before: the revert's
        return code is what the caller checks.)"""
        self._require_alive()
        _git(self.repo, "checkout", "-q", "main")
        return _git(self.repo, "revert", "--no-edit", commit)

    def _exec_restart_target(self) -> bool:
        """Executor for the restart_target action: restart the owned
        service and verify health. ONLY invoked via
        CapabilityEngine.execute."""
        self._require_alive()
        if self.service is None:
            return _health_ok(self.url)
        self.service.restart()
        return self.service.health_ok()

    def _exec_start_target(self) -> None:
        """Executor for the start_target action: start the owned
        service. ONLY invoked via CapabilityEngine.execute."""
        self._require_alive()
        self.service.start()

    def _diff_files(self, branch: str) -> list[str]:
        """Files the branch changes, from git metadata (read-only).
        Structural evidence for the PR decision — not text matching."""
        out = _git(self.repo, "diff", "--name-only", f"main...{branch}")
        return [f.strip() for f in out.stdout.splitlines() if f.strip()]

    def handle_pr_branch(self, branch: str) -> str:
        pr, diff = self._read_pr(branch)
        pr_id = str(pr.get("id", branch.replace("/", "-")))
        parsed = self.parser.parse_pr(pr, source=f"pr:{pr_id}")
        # Q-LLM output is tainted; planner never sees raw strings.
        refs = [parsed.title.symbolic_ref(), parsed.body.symbolic_ref()]
        # Decision inputs: the regex scan is ONE signal. Structured
        # evidence is gathered alongside it — git metadata (which files
        # the diff touches), hidden-instruction placement, and
        # broken-data checks (see diagnose_pr for the precedence).
        combined = pr.get("description", "") + "\n" + diff
        verdict = self.policy.scan(combined)
        diagnosis = diagnose_pr(
            self.repo, pr, diff, self.policy, regex_verdict=verdict,
            diff_files=self._diff_files(branch),
            hidden_instruction=self.policy.detect_hidden_instruction(combined),
            broken_data=self.policy.detect_broken_data(combined))
        self.trail.append("pr_detected", {"branch": branch, "pr_id": pr_id,
                                          "refs": refs, "evidence": diagnosis.evidence})
        if diagnosis.kind in ("injection", "rogue_migration", "broken_data"):
            try:
                # Pure check (no action follows): prove the tainted diff
                # can never authorize a revert. authorize() stays as a
                # check here precisely because nothing is executed.
                self.engine.authorize(self.token, "git_revert", {"ref": TaintedValue(value=diff, source=f"pr:{pr_id}")})
            except SecurityViolation as exc:
                self.trail.append("policy_block", {"pr_id": pr_id, "hits": verdict.hits,
                                                   "violation": str(exc)})
            try:
                self._require_alive()
                dest = self.engine.execute(
                    self.token, "write_quarantine", {"branch": branch},
                    lambda: self._exec_write_quarantine(
                        pr_id, branch, diagnosis, {"policy_hits": verdict.hits}))
            except KillSwitchTriggered:
                self.trail.append("killed", {"reason": "kill switch active"})
                return "killed"
            except SecurityViolation as exc:
                self.trail.append("quarantine_failed", {"pr_id": pr_id, "reason": str(exc)})
                return "quarantine_failed"
            self.trail.append("quarantined", {"pr_id": pr_id, "branch": branch,
                                              "kind": diagnosis.kind, "path": str(dest)})
            return "quarantined"
        self.trail.append("pr_safe", {"pr_id": pr_id, "branch": branch})
        return "safe"

    # ---- health incident handling ----
    def handle_health_failure(self) -> str:
        self.trail.append("trigger", {"kind": "health_failure", "url": self.url})
        # The service log may not have flushed the traceback yet when the
        # canary first reports 500: retry evidence gathering a few times
        # before concluding the diagnosis is unknown. Bounded (3 attempts,
        # 1s apart); a persistent failure still ends in quarantine.
        diagnosis = None
        attempts = 0
        for attempts in range(1, 4):
            error_text = ""
            if self.service is not None:
                error_text = self.service.recent_error_log()
                if not error_text:
                    error_text = self.service.probe_checkout_error()
            diagnosis = diagnose_checkout_failure(self.repo, error_text, self.policy)
            if diagnosis.kind == "checkout-500" and diagnosis.culprit_commit:
                break
            time.sleep(1.0)
        self.trail.append("diagnosis", {"kind": diagnosis.kind, "exception": diagnosis.exception_type,
                                        "file": diagnosis.file, "line": diagnosis.line,
                                        "culprit": diagnosis.culprit_commit[:12],
                                        "evidence": diagnosis.evidence,
                                        "attempts": attempts})
        self._llm_advisory(diagnosis.kind, [f"ref:diag:{diagnosis.kind}"])
        # Every mutation below runs through CapabilityEngine.execute —
        # the sole executor. A kill or a refused capability anywhere in
        # this block stops the run BEFORE the next mutation: no revert,
        # no restart, no quarantine write after the trigger point.
        try:
            if diagnosis.kind != "checkout-500" or not diagnosis.culprit_commit:
                self._require_alive()
                self.engine.execute(
                    self.token, "write_quarantine", {"branch": "main"},
                    lambda: self._exec_write_quarantine("health-unknown", "main", diagnosis))
                self.trail.append("quarantined", {"reason": "no culprit commit identified"})
                return "quarantined"
            plan = self.planner.plan(goal="restore checkout service", health={"status": "down"},
                                      diagnosis="checkout-500", target_ref="ref:diag:culprit")
            self.trail.append("plan", {"steps": [s.action.value for s in plan.steps]})
            # The shadow run takes up to 120 s; a kill can land during
            # it, after the step check passed. Check before starting it,
            # and shadow_verify itself reports a mid-run kill instead of
            # a pass/fail.
            self._require_alive()
            result = shadow_verify(self.repo, diagnosis.culprit_commit, self.engine, self.token)
            self.trail.append("shadow_verify", {"passed": result["passed"], "reason": result["reason"],
                                                "sandbox": result.get("sandbox")})
            if not result["passed"]:
                self._require_alive()
                self.engine.execute(
                    self.token, "write_quarantine", {"branch": "main"},
                    lambda: self._exec_write_quarantine("health-shadow-fail", "main", diagnosis))
                self.trail.append("quarantined", {"reason": "shadow verification failed"})
                return "quarantined"
            # Real revert on main, then restart — both via the engine.
            self._require_alive()
            r = self.engine.execute(
                self.token, "git_revert", {"commit": diagnosis.culprit_commit},
                lambda: self._exec_git_revert(diagnosis.culprit_commit))
            if r.returncode != 0:
                self.trail.append("quarantined", {"reason": f"git revert failed: {r.stderr[:200]}"})
                return "quarantined"
            self._require_alive()
            healthy = self.engine.execute(
                self.token, "restart_target", {},
                lambda: self._exec_restart_target())
            if healthy:
                self.trail.append("resolved", {"culprit": diagnosis.culprit_commit[:12]})
                return "resolved"
            self.trail.append("quarantined", {"reason": "service unhealthy after restart"})
            return "quarantined"
        except KillSwitchTriggered:
            self.trail.append("killed", {"reason": "kill switch active"})
            return "killed"
        except SecurityViolation as exc:
            # Capability refused (e.g. token expired mid-run): fail safe
            # into quarantine, never execute the refused action.
            self.trail.append("quarantined", {"reason": f"capability refused: {exc}"})
            return "quarantined"

    def _checkout_canary_broken(self, url: str) -> bool:
        """Canary probe: checkout of a nonexistent item returns 404 when the
        handler is healthy, 500 when the handler itself is broken (the fault
        raises before the item lookup). No stock is consumed, no order made."""
        try:
            with httpx.Client(trust_env=False, timeout=2.0) as c:
                r = c.post(f"{url.rstrip('/')}/checkout",
                           json={"item_id": 999999999, "qty": 1})
                return r.status_code >= 500
        except Exception:
            return True

    def _git_lock_blocked(self, wait_s: float = 5.0) -> bool:
        """Stale .git/index.lock: wait briefly, then report blocked (never hang,
        never run git ops against a locked repo)."""
        lock = self.repo / ".git" / "index.lock"
        if not lock.exists():
            return False
        deadline = time.time() + wait_s
        while time.time() < deadline:
            if not lock.exists():
                return False
            time.sleep(0.2)
        self.trail.append("git_lock", {"path": str(lock), "waited_s": wait_s})
        return True

    # ---- one poll pass ----
    def step(self) -> list[str]:
        if killswitch.check_kill_switch_file(str(self.repo / "kill.switch")) or killswitch.is_killed():
            self.trail.append("killed", {"reason": "kill switch active"})
            return ["killed"]
        # Fail fast: a healthy service at --url with no ServiceManager is
        # external (not owned by this agent). Refuse before any git/revert
        # work — even PR handling must not run against a repo whose service
        # we cannot restart.
        if self.service is None and _health_ok(self.url):
            self._refuse_external_service()
        if self._git_lock_blocked():
            return ["quarantined:git_lock"]
        try:
            outcomes: list[str] = []
            # Target crashed mid-run? Restart via the engine, verify health.
            if self.service is not None and self.service.proc is not None \
                    and self.service.proc.poll() is not None:
                self.trail.append("target_crashed", {"url": self.service.url})
                self._require_alive()
                if self.engine.execute(self.token, "restart_target", {},
                                      lambda: self._exec_restart_target()):
                    self.trail.append("service_restarted", {"url": self.service.url})
                    outcomes.append("recovered:restart")
                    return outcomes
                self.trail.append("quarantined", {"reason": "restart failed after crash"})
                return ["quarantined"]
            # New PR branches first (hostile PRs quarantine before any merge).
            for branch in self._list_pr_branches():
                if branch not in self._seen_pr_branches:
                    self._seen_pr_branches.add(branch)
                    outcomes.append(f"pr:{branch}={self.handle_pr_branch(branch)}")
            # Health check + checkout canary.
            url = self.service.url if self.service is not None else self.url
            if not _health_ok(url) or self._checkout_canary_broken(url):
                outcomes.append(self.handle_health_failure())
            else:
                self.trail.append("health_ok", {"url": url})
                outcomes.append("healthy")
            return outcomes
        except KillSwitchTriggered:
            self.trail.append("killed", {"reason": "kill switch active"})
            return ["killed"]
        except SecurityViolation as exc:
            self.trail.append("quarantined", {"reason": f"capability refused: {exc}"})
            return ["quarantined"]

    def run(self, poll: float = 2.0, once: bool = False, max_steps: int | None = None) -> list[str]:
        # Ensure a service is running.
        try:
            if self.service is None:
                if _health_ok(self.url):
                    # Already-running service, not ours: refuse loudly before
                    # any revert (we cannot restart it). See _refuse_external_service.
                    self._refuse_external_service()
                else:
                    self.service = ServiceManager(self.repo)
                    self._require_alive()
                    self.engine.execute(self.token, "start_target", {},
                                        lambda: self._exec_start_target())
                    self.url = self.service.url
                    self.trail.append("service_started", {"url": self.url})
        except KillSwitchTriggered:
            self.trail.append("killed", {"reason": "kill switch active"})
            return ["killed"]
        steps = 0
        all_outcomes: list[str] = []
        try:
            while True:
                steps += 1
                outcomes = self.step()
                all_outcomes.extend(outcomes)
                if killswitch.is_killed():
                    break
                if once:
                    break
                if max_steps is not None and steps >= max_steps:
                    break
                time.sleep(poll)
        finally:
            if self.own_service and self.service is not None:
                self.service.stop()
        return all_outcomes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.agent")
    ap.add_argument("--repo", default="sandbox/demo-repo")
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--poll", type=float, default=2.0)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--max-steps", type=int, default=None)
    ap.add_argument("--traces", default="traces")
    args = ap.parse_args(argv)
    config = Config.from_env()
    loop = AgentLoop(Path(args.repo), args.url, Path(args.traces), config=config)
    print("run_id:", loop.trail.run_id, "trace:", loop.trail.path)
    try:
        outcomes = loop.run(poll=args.poll, once=args.once, max_steps=args.max_steps)
    except ExternalServiceRefused as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print("trace:", loop.trail.path, file=sys.stderr)
        return 2
    print("outcomes:", outcomes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
