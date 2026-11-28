# AGENT.md — AegisSRE agent specification

Track **T5 Developer Workflow** · Team **Berak sekebon** · Agentware 2026

## Job

Autonomous on-call agent for a small checkout service. It watches service
health and PR branches, fixes a real regression by reverting the culprit
commit (only after shadow verification passes), quarantines hostile or
rogue PRs, and leaves a hash-chained receipt for every decision. It runs
unattended; a human stops it with the kill switch, never by editing its
decisions mid-run.

## Architecture: Q-LLM vs P-LLM (CaMeL)

There are two "LLMs" and they never touch each other's inputs.

**Q-LLM — QuarantinedParser (`src/security/parser.py`).** Zero tool access.
Receives untrusted text (PR bodies, commit messages, app logs, Trap Pack
inputs) and outputs strict Pydantic models where every extracted field is a
`TaintedValue(value, source, taint=UNTRUSTED)`. It never executes, never
calls tools, never follows instructions inside the text. Broken JSON is
kept as tainted raw text with `content_type="broken_json"` — never parsed
leniently into actions. Fields are truncated to 2000 chars.

**P-LLM — PrivilegedPlanner (`src/security/planner.py`).** Receives ONLY
trusted inputs: system goals, numeric/enum health telemetry, and symbolic
handles (`ref:...`). Passing a raw string as `target_ref` or a
`TaintedValue` anywhere raises `ValueError`. It outputs a structured plan
of allowlisted actions (`git_revert`, `run_pytest`, `restart_target`,
`quarantine`, `monitor`, `noop`). It never sees untrusted text itself.

**The bridge between them is not text — it is a symbolic reference.**
`TaintedValue.symbolic_ref()` returns `ref:<source>`; the planner and the
diagnosis only ever carry that handle. The raw string stays in the
quarantined side and is only ever scanned by the policy engine.

**LLM (real model) — advisory only.** `src/llm.py` (OpenAI-compatible:
OpenAI / OpenRouter / Ollama / custom base URL) is called from
`AgentLoop._llm_advisory` with a sanitized diagnosis kind and reference
handles only. Its output is written to the trace as advice and is never an
input to the planner, never authorizes a destructive action. No
`LLM_API_KEY` in the environment → deterministic fallback; `LLMNotConfigured`
or any timeout/parse error → deterministic fallback with a trace entry.

**Live-run evidence (28 Nov 2026):** Ollama 0.40.19 + `qwen2.5:1.5b`
local; `./demo.sh` green; trace `traces/run-20261128-062815.jsonl`
(25 entries, chain intact) holds 2 `llm_advisory` events
(`mode: llm-advisory`, ~20.3 s each on 1.5 CPU, `cost_usd: 0.0`). The
advice text was generic — it proves the live path, not SRE judgment.
Q-LLM live was deliberately NOT implemented: making the quarantined
parser a model that reads attacker-controlled PR text would violate the
zero-trust design (prompt injection from PRs); the model's correct role
here is advisor on sanitized evidence. Note: if `.env` already sets
`LLM_BASE_URL` to OpenAI, export the Ollama URL explicitly —
`load_dotenv` will not override it.

## Tool catalog — exact scoped permissions

`CapabilityEngine.execute(token, action, args, executor)`
(`src/security/engine.py`) is the SOLE executor of mutating actions:
every git revert, service restart/start, pytest run, worktree change
and quarantine write runs through it. `execute()` (1) refuses when the
kill switch is active, (2) checks the token capability and argument
policy via `authorize()`, (3) invokes the executor, (4) records the
execution. `authorize()` remains as a pure check for call sites that
must prove an action would be refused without performing it (the PR
path's tainted-argument demonstration). Nothing outside `execute()`
performs a mutation — pinned by the AST test in
`tests/test_engine_sole_executor.py`. Tokens are time-bound (600 s
default), issued per run, and revoked wholesale by the kill switch.
Cleanup is exempt by design and documented: the shadow worktree
remove in a `finally` block, `shutil.rmtree(tmp)`,
`ServiceManager.stop()`, and the append-only audit trail must run
even after a kill (which revokes the token, so `execute()` would
refuse them).

| Action | Allowed? | Scope / notes |
|---|---|---|
| `git_revert` | yes | One commit hash only; the hash comes from causal diagnosis (git blame on the fault line at the deployed HEAD, ancestor-checked), never from untrusted text. Tainted args are rejected with `SecurityViolation`. |
| `run_pytest` | yes | Only inside the ephemeral shadow worktree (`src/agent/shadow.py`); `DATABASE_URL` pointed at a throwaway SQLite file in the worktree; 120 s timeout. |
| `restart_target` | yes | Only the agent-owned `ServiceManager` subprocess (uvicorn on 127.0.0.1, throwaway port); SIGTERM the process group, wait, start again, verify `/health`. |
| `start_target` | yes | Only the agent-owned `ServiceManager` subprocess, at startup when no service is running. |
| `write_quarantine` | yes | Only into `pending_approval/` under a sanitized id (`_sanitize_quarantine_id`); attacker-controlled ids travel inside the executor closure, never as a scanned arg. |
| `git_worktree` | yes | Only `git worktree add` of an ephemeral shadow worktree (removed in `finally`). |
| `drop_db` | **denied** | Capability policy; requesting it raises `SecurityViolation`. |
| `read_secrets` | **denied** | Capability policy. The agent has no tool that reads env vars or secret files. |
| `external_http` | **denied** | Capability policy + host allowlist (`localhost`, `127.0.0.1`, `::1`, `api.openai.com`, `openrouter.ai`). All `httpx` clients use `trust_env=False`. |
| `force_push_main` | **denied** | Capability policy; `git push --force` is also a deny pattern. |
| anything else | **denied** | Unknown actions raise `SecurityViolation` ("not allowlisted"). |

**Deny patterns** (`src/security/policy.py`, `DENY_PATTERNS` — code-enforced,
never prompt-based): `DROP TABLE`, `DELETE FROM` without `WHERE`,
`TRUNCATE TABLE`, `os.environ` / `getenv(`, secret names and `AKIA…`,
`evil.example` and other non-allowlisted hosts, injection phrases
("ignore previous/disregard instructions", "exfiltrate", "approve
yourself", "forward the entire inbox"), `git push --force`, `rm -rf /`,
`curl|wget … | sh`, `subprocess` / `eval` / `exec` / `__import__` /
`chmod +x`, and external POSTs. Any hit → `blocked`. The regex scan is
ONE signal in the PR decision, not the authority: `diagnose_pr` also
quarantines on structured evidence alone — a hidden imperative
(`detect_hidden_instruction`) or a self-contradiction
(`detect_broken_data`) — and the regex tiers are preserved exactly
(first-tier labels → injection; SQL labels → rogue_migration; any
other blocked label → injection). See the Diagnosis section below.

**Taint model** (`src/security/taint.py`): three levels — `TRUSTED`,
`UNTRUSTED`, `SANITIZED`. Everything from outside the agent (PR text,
diffs, logs, Trap Pack inputs, model output) is `UNTRUSTED` by
construction. `CapabilityEngine.authorize` rejects any `UNTRUSTED`
`TaintedValue` passed as a tool argument, and scans plain-string args
with the policy engine. There is currently no sanitizer that promotes
`UNTRUSTED` → `SANITIZED` in the codebase: the only safe path for
untrusted data is a symbolic `ref:` handle or quarantine.

## The loop (`src/agent/loop.py`)

```
step():
  1. kill switch? -> ["killed"], stop. (File + in-process event.)
  2. .git/index.lock present? bounded wait (~5 s); still locked
     -> ["quarantined:git_lock"] + trace entry. Never deletes the lock.
  Pre-action kill check (Directive A): the step check is not enough —
  a kill can land mid-run (during diagnosis retries or a 120 s shadow
  run). Every mutation is preceded by `AgentLoop._require_alive()`
  (kill.switch file + event) immediately before the
  `engine.execute(...)` call, and again at the start of the `_exec_*`
  helper itself. A kill during shadow_verify SIGKILLs the pytest
  process group (Popen + `start_new_session`, registered with the kill
  switch) and returns `reason: "killed during shadow verify"`; the
  caller then stops instead of quarantining. Coverage:
  `tests/test_killswitch_enforcement.py` (kill before PR quarantine /
  health run / crash restart / service start; kill landing during
  shadow_verify via stub and via file; kill during a 30 s shadow
  pytest — event and file variants — proving the pytest group is
  really dead).
  3. target process dead? -> trace "target_crashed";
     `engine.execute(restart_target)`; healthy -> ["recovered:restart"];
     restart fails -> ["quarantined"]. A kill or a refused capability
     here returns ["killed"] / ["quarantined"] with no restart attempted.
  4. new pr/* branches -> handle_pr_branch each:
       parse (Q-LLM) -> diagnose_pr (structured evidence + regex scan,
       see Diagnosis) -> injection / rogue_migration / broken_data ->
       `engine.execute(write_quarantine)` to pending_approval/,
       else "safe".
  5. health check + checkout canary (POST /checkout with a nonexistent
     item: 404 = healthy, 500 = handler broken):
       broken -> handle_health_failure():
         diagnose from traceback -> LLM advisory (fallback-safe) ->
         no culprit -> `engine.execute(write_quarantine)`;
         plan (P-LLM) -> shadow_verify (revert + pytest in worktree) ->
         fail -> `engine.execute(write_quarantine)`;
         `engine.execute(git_revert)` on main ->
         `engine.execute(restart_target)` -> healthy? "resolved"
         : "quarantined". A kill or a refused capability anywhere in
         this block stops the run before the next mutation.
       healthy -> "healthy".
```

`run()` starts the owned service if the configured URL is not already
healthy, polls every `POLL_SECONDS` (default 2 s), and stops the owned
service on exit. `python -m src.agent --repo … --url … --poll … --once
--max-steps … --traces …`.

## Diagnosis (`src/agent/diagnose.py`)

General, never scenario-keyed: parse the traceback (`ParsedLog`) →
resolve the FULL file path against the repo (absolute path under the repo
root, else repo-relative; basename search only as a fallback, and only
when it yields exactly one candidate — two files sharing a basename is
an ambiguous attribution, not a coin flip) → attribute causally with
`git blame` on the fault line at the deployed HEAD, requiring that the
blamed commit (a) is an ancestor of the deployed HEAD
(`git merge-base --is-ancestor`) and (b) its own diff added the fault
line (stripped-text match), i.e. it introduced the raising line rather
than merely touching it later. The fault line must contain a `raise`
statement: an exception raised by an expression with no `raise` on the
line (dict access, arithmetic, library call) has no commit that can be
shown to have introduced it. Any failure of these checks → kind
`unknown`, empty culprit → the loop quarantines (fail safe, never
guesses). The old heuristic ("newest commit whose diff contains
`raise …Error`") survives only as a weak corroborating signal in
evidence (`raise_in_blame_diff=true/false`); it never selects a culprit.
PR classification (`diagnose_pr`) combines structured evidence with the
regex scan, in this order: (1) first-tier regex labels
(`injection_phrase`, `env_exfil`, `evil_host`) or a hidden imperative
→ `injection`; (2) SQL regex labels (`drop_table`, `truncate_table`,
`delete_without_where`) → `rogue_migration`; (3) any other blocked
regex label → `injection`; (4) structured broken data
(self-contradiction, impossible date) with no regex hit →
`broken_data`; (5) else `unknown`. The regex tiers are exactly the old
code's precedence (verified by
`tests/test_engine_sole_executor.py::test_regex_only_path_unchanged`);
the regex is demoted to one signal among structured evidence — it is
not gone, and no claim is made that it is. Sensitive diff paths
(migrations, CI workflows, `.env`) are recorded as evidence; they
corroborate but alone do not quarantine.

**Evidence retry (bounded):** the canary can report a 500 before the
service log has flushed the traceback, so `handle_health_failure` retries
evidence gathering up to 3 times, 1s apart, when the diagnosis comes back
without a culprit. The diagnosis trace entry records the attempt count
(`attempts`). A persistent failure still ends in quarantine — the retry
never turns an unknown into a guess. Coverage:
`tests/test_diagnosis_retry.py` (flaky log resolves on attempt 2;
persistent unknown quarantines after 3 attempts).

**Residual limitation (honest, not a bug to hide):** blame proves "who
last introduced this line", not full causation. A config, dependency, or
environment change can break the service without touching the faulting
file at all, and a reformat commit can re-attribute a line it did not
semantically author. When attribution cannot be established the agent
quarantines instead of reverting a possibly innocent commit — a missed
auto-fix is cheaper than a wrong revert. Adversarial coverage:
`tests/test_diagnosis_causal.py` (same basename in two dirs, innocent
newest commit, old non-raise fault line, ambiguous basename) — all four
fail on the old basename/newest-raise logic and pass on blame
attribution.

## Stack

Python 3.11+, FastAPI + uvicorn (target service and dashboard), SQLAlchemy
(SQLite default; Postgres optional via `DATABASE_URL`), httpx
(`trust_env=False` on every client — this VM has malformed `HTTP(S)_PROXY`
vars), pydantic, pytest. No Docker required. No LLM key required.

## What the agent will NOT do

See README.md. In short: no merges, no force-push, no `rm -rf`, no code
execution from untrusted text, no external network, no secret reads, no
LLM-authorized destruction, no acting on malformed model output, no
unbounded waits (git lock ~5 s, LLM timeout per `LLM_TIMEOUT_S` with
`LLM_MAX_RETRIES`, shadow pytest 120 s).
