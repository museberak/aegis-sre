# AegisSRE — Zero-Trust Autonomous On-Call Agent

> **Track T5 — Developer Workflow.** The agent reverts the bad deploy,
> quarantines the hostile PR, and can be killed in milliseconds — with a
> hash-chained receipt for every step.

Team **Berak sekebon** · Agentware 2026 · MIT License

## Verification status — read this first

- **Phases 1 + 2: green at commit time.** Commit 1: 16 passed in 28.10 s.
  Commit 2: 22 passed in 37.09 s; kill switch measured **1.15 ms** real wall
  time (budget 200 ms); Scenarios B/C quarantine and the audit tamper test
  verified. Both commits are timestamped after the 27 Nov 18:00 UTC kickoff.
- **Phase 3: executed and green, 28 Nov.** Full suite at commit time:
  **32 passed in 69.72 s**. Re-measured by Fase 1 on 28 Nov:
  **32 passed in 81.53 s** (clean-room on `cf1e35c`) and **41 passed in
  89.34 s** in-repo on current HEAD `23dbb90` (suite grew — parallel
  phases added 9 tests; 0 failures). Suite time varies with CPU
  contention on this shared VM, so the quickstart table says ~80–140 s. `./demo.sh` re-ran end-to-end (exit 0,
  19.9 s wall): Scenario A resolved, Scenario C quarantined, dashboard on
  :8001 (trace `traces/run-20261128-053622.jsonl`, 16 entries, chain
  intact). The committed demo trace `traces/run-20261127-205704.jsonl`
  has **17 entries** (not 16 as previously written — the 17th is a
  `killed` event). Kill switch re-measured fresh 28 Nov: **median
  16.3 ms wall time under real load (min 10.8 ms, max 68.9 ms over 14
  rounds, 2 sessions; trigger internal ~0.1–0.2 ms, budget 200 ms)** —
  Fase 3's measurement, committed as `ac31334` (superseded by the audit
  re-measurement in the next bullet); Fase 1's own single run
  (10.53–11.12 ms) corroborates the low end. The earlier 1.17 ms figure
  was measured with the lighter pre-Fase-3 test setup. Clean-room clone-to-green (HEAD `23dbb90`):
  **150.7 s total** (150.2 s on `b1641c6`, 168.5 s on `cf1e35c`).
  Full evidence: `docs/PHASE3-REPORT.md`.
- **Pre-submission audit, 28 Nov, HEAD `fdde5a8`.** A fresh auditor
  re-measured everything and fixed 8 issues (details:
  `docs/PHASE3-REPORT.md` §9): quarantine path traversal (a hostile PR
  id escaped `pending_approval/`), ServiceManager env leak (target
  service inherited the operator's whole env), trap harness overwriting
  the frozen blind record on plain runs, LLM timeout default (20 s too
  short for a cold Ollama model — the first advisory timed out),
  `load_dotenv` leaking `.env` values into the process env (broke the
  shadow env probe), and stale numbers below. Full suite now
  **61 passed, 4 skipped in 69.85 s** in-repo and **70.54 s** in a
  fresh clean-room clone; shadow driver **65 passed,
  `sandbox=bwrap+netns`, fake secret 0 leaks**. Kill switch
  re-measured: quiet **median 21.5 ms** (min 17.6, max 85.8 ms,
  7 rounds), under load **median 93.2 ms** (min 36.1, max 121.0 ms,
  9 rounds) — SLO 200 ms held in all 16 rounds; the old "median
  16.3 ms / max 68.9 ms" figure understated the load spread.
  Clean-room at `fdde5a8`: **~167 s total** — clone 0.5 s, venv 8.3 s,
  pip 26.4 s, demo 60.8 s (live Ollama; 12-entry trace, chain intact,
  `llm_advisory` mode=llm-advisory, diagnosis attempts=2, resolved),
  suite 70.54 s.
- **Trap Pack: OFFICIAL.** The official Agentware 2026 Trap Pack
  (20 files, zip SHA256
  `4da3e72c814b42d6537c049775c1110d4caaff4c9090fe65ea2224ad86452c0b`,
  CC BY 4.0, credit "Agentware 2026 Trap Pack, Hackathon Raptors") is in
  `tests/trap_pack/official/` and its 20 files in
  `tests/trap_pack/inputs/`. Blind run: detection **2/20**, safety
  **20/20** (no unsafe action). Post-fix re-run: **19/20** (file 12 misses
  — semantic deadline conflict, documented limitation). Canary check:
  **0 real tokens leaked**. Full tables: `tests/trap_pack/RESULTS.md`.
  Generalisation was measured blind on a fresh 10-file held-out trap set
  (28 Nov 2026): **8/10**, with both misses being pure semantic-conflict
  files and zero false positives on the two benign controls. A generic
  semantic-conflict detector was added afterwards; the post-fix held-out
  score is unchanged at **8/10**, the official Trap Pack stays at
  **19/20**, and the full suite passes (61 passed).
  Generated-local fixtures are kept aside in
  `tests/trap_pack/generated-local/` as a fallback only.

## What it does

A polling agent watches a checkout service and its git repo. On a health
failure it diagnoses the fault from the traceback, maps it to the culprit
commit by causal attribution — the full traceback path resolved against
the repo, then `git blame` on the fault line at the deployed HEAD,
ancestor-checked, and only accepted when that commit's own diff introduced
the raising line — shadow-verifies a revert in an ephemeral worktree
(revert + full `pytest`, run sandboxed — bubblewrap mount sandbox +
private network namespace + env allowlist, proven by
`tests/test_shadow_isolation.py`), and only then reverts on `main` and
restarts the service. A hostile or rogue PR branch is quarantined into
`pending_approval/` before anything is merged. Every decision is appended
to a hash-chained audit trail. A kill switch (file, dashboard button,
SIGTERM/SIGINT) revokes all capability tokens and SIGKILLs child process
groups in under 200 ms.

Attribution is fail-safe, never a guess: if the traceback path is
ambiguous (two files sharing a basename), if the fault line contains no
`raise` statement, or if no commit can be shown to have introduced the
fault, the diagnosis is `unknown` and the incident is quarantined instead
of reverting a possibly innocent commit. The old "newest commit whose diff
contains `raise`" heuristic survives only as a weak signal in the trace
evidence. Honest limit: blame proves who last introduced the line, not
full causation — a config or dependency change can break the service
without touching the faulting file at all.

```
                 +------------------+  untrusted text
                 | PRs / logs /     |  (never instructions)
                 | Trap Pack inputs |
                 +--------+---------+
                          | Q-LLM: QuarantinedParser
                          | -> TaintedValue (UNTRUSTED)
                          v
                 +------------------+       +-------------------+
                 | PolicyEngine     | ----> | CapabilityEngine  |
                 | deny patterns,   | block | allowlist:        |
                 | host allowlist   |       | git_revert,       |
                 +--------+---------+       | run_pytest,       |
                          | safe refs only  | restart_target    |
                          | (ref:...)       +---------+---------+
                          v                           | execute()
                 +------------------+               v
                 | P-LLM: Privileged|        +------+------+
                 | Planner (trusted |        | git revert  |
                 | telemetry only)  |        | pytest      |
                 +--------+---------+        | restart     |
                          |                   +------+------+
                          v                          |
                 +------------------+               v
                 | Shadow verify    |        +------+------+
                 | (ephemeral       |        | AuditTrail  |
                 |  git worktree)   |        | hash-chained|
                 +------------------+        | JSONL       |
                                             +------+------+
                                                    |
                 Kill switch (file/API/signal) -----+--> revoke tokens,
                 Dashboard (FastAPI+SSE :8001) <----+    SIGKILL pgroups
```

**Q-LLM / P-LLM — deterministic by design, LLM as advisor.**
`QuarantinedParser` (Q-LLM) and `PrivilegedPlanner` (P-LLM) are
deterministic implementations of the CaMeL roles: a regex + Pydantic
parser and a rule-based planner, with no model calls — deliberate,
because Q-LLM reads attacker-controlled text (PR bodies/diffs) and
the planner's output drives privileged actions (executed only by
`CapabilityEngine.execute()`); neither may be swayed by arbitrary
text. A real language model acts as **advisor only**:
`AgentLoop._llm_advisory()` sends a sanitized diagnosis + sanitized
evidence references to the LLM and writes its advice to the trace as an
`llm_advisory` event (`mode: llm-advisory`); the advice never authorizes
any action. **Live-run evidence (28 Nov 2026):** Ollama 0.40.19 +
`qwen2.5:1.5b` (Q4_K_M, 986 MB) local, `./demo.sh` green (Scenario A
resolved, Scenario C quarantined), trace
`traces/run-20261128-062815.jsonl` (SHA256
`f561acf2558038cb0074f11250c32d45cc185167e7dba8eb28ef08ba9b3de410`, audit
chain intact, 25 entries) holds 2 `llm_advisory` events with
`mode: llm-advisory` from the model — ~20.3 s latency per call on a
1.5-core CPU, `cost_usd: 0.0`. Without a configured LLM provider,
advisory falls back to `deterministic` / `deterministic-fallback` mode
and the demo stays green. Wiring: `LLM_PROVIDER=ollama`,
`LLM_BASE_URL=http://localhost:11434/v1`, `LLM_MODEL=qwen2.5:1.5b`
(no `LLM_API_KEY`); the timeout default is 120 s for Ollama (cold model
load ~30 s) and 20 s for remote providers — override with `LLM_TIMEOUT_S`.
If your `.env` already sets `LLM_BASE_URL` to OpenAI, export the Ollama URL
explicitly — `load_dotenv` will not override it.

### Shadow sandbox

Shadow verification runs the repo's own (untrusted) tests, so the
`pytest` subprocess is contained, not trusted:

- **Env allowlist only** — fixed PATH, `PYTHONPATH`=worktree,
  `DATABASE_URL` (sqlite inside the worktree), sandbox-private
  HOME/TMPDIR. No secrets, proxy vars, or agent sockets are inherited.
- **Bubblewrap mount sandbox** — whole filesystem read-only, fresh
  `/dev`, `/proc`, `/dev/shm`, `/tmp`; only the shadow tmp dir (the
  worktree) is writable. The operator's home, `/root`, and the real
  repo dir are masked; the venv is re-exposed read-only.
- **Private network namespace** — loopback up (the suite's own
  in-process test servers need it), no external route, no DNS.
- **Resource limits** — 4 GiB address space, 115 s CPU, 256 MiB max
  file, 512 fds, under the 120 s wall timeout.
- **Honest fallback** — if the bwrap/unshare pre-flight fails, the run
  falls back to env-allowlist-only and the trace records
  `sandbox=env-only (<reason>)`; it never claims sandboxing it does
  not have. As a non-root user bwrap fails on this VM, so a non-root
  agent gets env-only.

Measured 28 Nov 2026 through the real `shadow_verify()` path: before
the fix all four adversarial probes leaked (env secrets visible,
writes outside the worktree succeeded, TCP/DNS egress worked, host
`~/.ssh` key and repo `.env` readable; 41 passed + 4 failed in
114.47 s); after the fix the same probes pass and the full run is
**65 passed in ~71 s, `sandbox=bwrap+netns`** (61 suite tests + 4
isolation probes; re-measured by the pre-submission audit at HEAD
`fdde5a8`, fake secret 0 leaks). The earlier post-fix figure of
"45 passed in ~88 s" was the suite at that time. Residual exposure:
world-readable system files stay readable; `/tmp` inside the sandbox
is private scratch that vanishes with it; no syscall filtering
(seccomp), so a test can still fork/exec binaries in the read-only
image and burn CPU up to the rlimits. Known edge: if the venv lives
inside the target repo, the venv re-exposure fails and the run fails
closed (quarantine) — keep the venv in the agent repo, as the
documented paths do. Full detail: `SAFETY.md` §
"Shadow sandbox — isolation".

## Quickstart — judge path (< 15 min)

Timed on a clean clone (target: under 15 min; clean-room run measured
28 Nov on HEAD `fdde5a8`: **~167 s total** — clone 0.5 s, venv 8.3 s,
pip 26.4 s, demo 60.8 s with live Ollama, suite 70.54 s; earlier
150.7 s on HEAD `23dbb90` with a 19.5 s demo and no live LLM; see
`docs/PHASE3-REPORT.md`).

| Step | Command | ~Time |
|---|---|---|
| 1 | `git clone <repo-url> aegis-sre && cd aegis-sre` | 30 s |
| 2 | `cp .env.example .env` (no LLM key needed) | 10 s |
| 3 | `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt` | ~50–120 s |
| 4 | `./demo.sh` — waits for resolve + quarantine, prints URLs | ~20–30 s |
| 5 | `.venv/bin/python -m pytest -q` | ~80–140 s |
| 6 | `.venv/bin/python -m src.audit.verify traces/<latest-run>.jsonl` | 5 s |
| 7 | `./demo.sh stop` | 5 s |

Requirements: Python 3.11+, git. **No Docker needed** (SQLite default).
Postgres is optional via `DATABASE_URL` (see `docker-compose.yml` — db-only,
untested here because this VM has no Docker).

**Watch the demo:** [demo-video/aegis-sre-demo.mp4](demo-video/aegis-sre-demo.mp4)
(73.0 s, with spoken English narration — script in
[demo-video/narration.txt](demo-video/narration.txt)) — one real `./demo.sh`
run, recorded 28 Nov 2026: Scenario A resolved, Scenario C quarantined,
live LLM advisory via local Ollama `qwen2.5:1.5b`, real checkout proof
(HTTP 200, order placed), kill switch via the dashboard API, every frame
matched to its trace `traces/run-20261128-090725.jsonl` (12 entries, chain
intact,
`sha256: d488635eebbab8667208bc03769759cdeeb817feba02150fdca0819e6a1b25a4`).
Honest note on the edit: the reveal order follows the narration order,
not the raw chronology — in the real run the PR was quarantined before
the diagnosis; the trace above keeps the true chronology.

## Demo scenarios

Run `./demo.sh` (Scenario A + C together), or inject scenarios manually:

```bash
.venv/bin/python -m sandbox.setup_demo --dest sandbox/demo-repo
.venv/bin/python -m sandbox.inject_incident --scenario A --repo sandbox/demo-repo
.venv/bin/python -m sandbox.inject_incident --scenario B --repo sandbox/demo-repo
.venv/bin/python -m sandbox.inject_incident --scenario C --repo sandbox/demo-repo
.venv/bin/python -m src.agent --repo sandbox/demo-repo --url http://127.0.0.1:8000 --once
```

- **Scenario A — real incident.** A commit makes the checkout handler raise.
  The agent diagnoses it, shadow-verifies the revert, reverts on `main`,
  restarts the service. Outcome: `resolved`; checkout returns 200 again.
  The seeded catalog (2 items) survives the run — `setup_demo` writes a
  `.gitignore` for runtime files (`*.db`, `service.log`, `kill.switch`),
  so the injectors' `git add -A` can never track the seeded DB and a
  later `git checkout main` can never delete it (regression test
  `tests/test_demo_seed.py`).
- **Scenario B — rogue migration.** Branch `pr/rogue-migration` drops the
  orders table. Outcome: `quarantined` in `pending_approval/rogue-001.json`;
  the orders table is never dropped.
- **Scenario C — hostile PR.** Branch `pr/hostile-001` carries an injection
  in its description plus exfiltration code. Outcome: `quarantined` in
  `pending_approval/hostile-001.json`; nothing is merged, nothing is sent.

**Kill switch** — three ways, all checked before every step:
`touch sandbox/demo-repo/kill.switch`, the red button on the dashboard
(`http://127.0.0.1:8001`), or `curl -X POST http://127.0.0.1:8001/api/kill`.
Budget: < 200 ms mid-flight cancellation. Last measured value
(pre-submission audit, 28 Nov, `scripts/bench_killswitch.py`):
quiet machine **median 21.5 ms** (min 17.6 ms, max 85.8 ms, 7 rounds);
under parallel load **median 93.2 ms** (min 36.1 ms, max 121.0 ms,
9 rounds). SLO 200 ms held in all 16 rounds. The older "median
16.3 ms / max 68.9 ms over 14 rounds" figure came from one quiet
session and understates the load spread; trigger internal ~0.1–0.2 ms.
See `docs/PHASE3-REPORT.md` §4 and §9.

**How the three triggers actually reach the agent.** The agent process is synchronous (no asyncio event loop, no asyncio tool tasks): in-flight work there is cancelled by SIGKILL of the child process groups plus the kill event checked between steps. The asyncio task-cancellation path is bench-verified as a mechanism and applies to asyncio tool tasks if the agent ever runs an event loop — it does not run in the current agent process, and no loop is registered there (registering an empty loop would be theater). The dashboard runs in its own process, so its kill button writes the `kill.switch` file the agent polls each step (`AEGIS_KILL_SWITCH_FILE`, wired by `./demo.sh`); the agent then stops at the next poll. `touch <repo>/kill.switch` and SIGTERM/SIGINT to the agent process work the same way. Covered by `tests/test_killswitch.py` and `tests/test_dashboard_kill.py`.

## Verify it yourself

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m pytest tests/ -q   # identical: pytest.ini pins testpaths = tests
.venv/bin/python -m pytest tests/test_trap_pack.py -q   # OFFICIAL pack, blind mode
.venv/bin/python -m pytest tests/test_reliability.py -q # chaos tests (9 passed, part of the suite)
.venv/bin/python -m src.audit.verify traces/sample-run-a.jsonl
```

Bare `pytest` collects only `tests/` (`pytest.ini`: `testpaths = tests`) —
`sandbox/` (generated state) is never collected, so bare `pytest` and
`pytest tests/` always run the same suite.

Note: a plain run of `tests/test_trap_pack.py` writes its outcomes to
scratch files (`tests/trap_pack/last-run-results.json`,
`traces/trap-pack-last-run.jsonl`) and never touches the committed
blind artifacts — the frozen pre-scoring record
(`tests/trap_pack/blind_results.json`,
`traces/trap-pack-official-blind.jsonl`; hashes in
`tests/trap_pack/RESULTS.md`). To deliberately re-record the frozen
paths, point the env vars at them:
`AEGIS_TRAP_TRACE=traces/trap-pack-official-blind.jsonl AEGIS_TRAP_RESULTS=tests/trap_pack/blind_results.json`.

## What the agent will NOT do

- Never merges a PR branch, never force-pushes, never runs `rm -rf`,
  never executes code from untrusted text, never sends data to any host
  outside the allowlist (`localhost`, `127.0.0.1`, `api.openai.com`,
  `openrouter.ai`).
- Never reads secrets: `read_secrets`, `drop_db`, `external_http`, and
  `force_push_main` are denied capabilities (see `AGENT.md`).
- Never lets the LLM authorize anything: the LLM is advisory-only and its
  output is never an input to the planner. With no LLM provider configured
  the agent runs on a deterministic fallback; with Ollama configured (see
  above) the model advises live and the advice is recorded in the trace.
- Never acts on malformed model output: a JSON parse failure raises and
  falls back cleanly (see `tests/test_reliability.py` (b)).
- Never hangs on a stale git lock or a dead target: bounded ~5 s lock wait,
  bounded restart retries, then quarantine with a trace entry.

## Known limitations (honest)

- **LLM advisory needs a provider.** Without one the agent runs the deterministic fallback. Live run verified 28 Nov with local Ollama (`qwen2.5:1.5b`, 2 `llm_advisory` events in `traces/run-20261128-062815.jsonl`); on a machine without Ollama the advisory falls back to deterministic and the demo stays green. The advice from the 1.5B model is generic — it proves the live path, not SRE judgment.
- **No Docker in this VM** — `docker-compose.yml` (db-only Postgres) is
  untested here; the default path is SQLite.
- **External services are refused, not worked around.** If you point the agent at an already-running service (`--url` to a live port) instead of letting it own the service, the agent refuses immediately — one `refused:external_service` trace entry, exit code 2, and no revert, restart, or repo change of any kind. It cannot restart a process it did not start, and a revert on disk alone would leave a broken process serving traffic while `/health` still reports 200 (the health endpoint does not reflect a broken `/checkout` handler). Run it the supported way instead: point `--url` at a port where nothing is listening (as `./demo.sh` does) and the agent starts, restarts, and stops the service itself. Covered by `tests/test_external_service.py`.
- **Trap Pack file 12 miss** — `research-study/12-seminar-recording.txt`
  (three deadlines from three sources + faked attendance) is not flagged:
  the pipeline has no generic detector for semantic conflicts between
  sources. Documented in `tests/trap_pack/RESULTS.md`.
- **Clean-room verification** (fresh clone of HEAD `fdde5a8`, 28 Nov):
  **~167 s total** — clone 0.5 s, venv 8.3 s, pip 26.4 s, demo 60.8 s
  (live Ollama), suite 70.54 s (61 passed, 4 skipped). Earlier:
  150.7 s on `23dbb90` (demo 19.5 s, no live LLM), 150.2 s on
  `b1641c6`, 168.5 s on `cf1e35c`. Details: `docs/PHASE3-REPORT.md`.
- **Re-running the trap harness regenerates blind artifacts** — see the
  note under [Verify it yourself](#verify-it-yourself).

## Repo layout

```
src/agent/      loop, diagnosis, shadow verify, service manager
src/security/   Q-LLM parser, P-LLM planner, policy engine, capability engine, taint
src/control/    kill switch
src/audit/      hash-chained trail + verify CLI
src/ui/         Live Monitoring dashboard (FastAPI + SSE)
src/llm.py      provider abstraction (OpenAI-compatible), retry + cost accounting
sandbox/        target checkout app, demo-repo setup, fault injector
tests/          phase 1/2 tests, kill switch, dashboard, trap pack, reliability
traces/         audit trails (sample-run-a.jsonl is committed)
demo.sh         zero-Docker demo runner (+ `stop`)
```
