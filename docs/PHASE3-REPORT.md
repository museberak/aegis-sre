# Phase 3 report — measured evidence (Fase 1, 28 Nov 2026)

Scope of this report: the numbers **Fase 1 measured itself** on 28 Nov 2026
(UTC times below; WIB = UTC + 7), plus prior Phase 3 figures carried over
with their provenance labelled. Nothing in this file is projected or
estimated. Repo state at the start of Fase 1's work: HEAD
`cf1e35c86d7ed3b61a70097f1c21f4713da10d43` (4 post-kickoff commits,
pushed to `https://github.com/museberak/aegis-sre`). **HEAD moved
during Fase 1's work:** at 05:40:57 UTC commit `b1641c6` ("Phase 2:
fail-fast refusal for external services") landed, which also committed
the `tests/trap-pack/RESULTS.md` → `tests/trap_pack/RESULTS.md` rename
Fase 1 had staged with `git mv`. Sections 1–2 were measured on the
`cf1e35c` tree plus the working tree at the time; §3's first clean-room
cloned `cf1e35c`; §3b re-ran it on `b1641c6`; §3c on the then-current
HEAD `23dbb90` (two more Fase 3 commits landed at 05:45:51 UTC during
Fase 1's work: `ac31334` honest kill-switch measurement, `23dbb90`
dashboard kill button). README/SAFETY.md quote the §3c run (latest
HEAD); earlier runs are kept here as data points.
VM: 1.5 shared CPU, 6 GB RAM, no Docker, no LLM key. Every suite run below
used `AEGIS_TRAP_TRACE` / `AEGIS_TRAP_RESULTS` pointed at `/tmp/fase1/`
so the frozen blind artifacts were never overwritten by the re-runs.

## 1. Full test suite

Command (each run):

```bash
AEGIS_TRAP_TRACE=/tmp/fase1/trap-blind-<run>.jsonl \
AEGIS_TRAP_RESULTS=/tmp/fase1/blind-<run>.json \
  .venv/bin/python -m pytest tests/ -q -p no:cacheprovider
```

| Run | When (UTC) | Result | pytest time | Notes |
|---|---|---|---|---|
| Commit-time claim (Phase 3b) | 27 Nov ~21:00 | 32 passed | 69.72 s | Prior measurement, carried over — not re-measured by Fase 1 |
| Fase 1, in-repo | 28 Nov 05:36 | 32 passed, 2 warnings | 136.96 s | Parallel phases running on the same 1.5 shared CPUs |
| Fase 1, clean-room | 28 Nov 05:39 | 32 passed, 2 warnings | 81.53 s | Fresh clone, see §3 |
| Fase 1, clean-room (HEAD `b1641c6`) | 28 Nov 05:45 | 37 passed, 2 warnings | 89.73 s | Fresh clone, see §3b |
| Fase 1, clean-room (HEAD `23dbb90`) | 28 Nov 05:49 | 41 passed, 3 warnings | 90.72 s | Fresh clone, see §3c — current HEAD at end of Fase 1 |
| Fase 1, in-repo (final) | 28 Nov 05:42 | 39 passed, 2 warnings | 110.83 s | Ran before Fase 3's commits landed; superseded by the run below |
| Fase 1, in-repo (final, current HEAD `23dbb90`) | 28 Nov 05:53 | **41 passed, 3 warnings** | 89.34 s | Working tree = HEAD + Fase 1 docs only; blind artifacts untouched (hashes re-verified after) |

**Honest read:** suite duration varies a lot on this VM (69.72–136.96 s
across four runs). The spread tracks CPU contention from parallel phases,
not a code change — the same 32 tests took 81.53 s in the clean-room and
136.96 s in-repo minutes apart. The README quickstart table therefore
says "~80–140 s" instead of a single figure. The suite is green in every
run; the count moved 32 → 39 because other phases added tests, not
because Fase 1 changed anything.

## 2. `./demo.sh` — re-run by Fase 1

In-repo re-run, 28 Nov 05:36 UTC:

```bash
./demo.sh            # exit 0, wall 19.9 s
```

- Trace: `traces/run-20261128-053622.jsonl` — **16 entries**, chain
  verified OK (`OK: 16 entries, chain intact`, exit 0).
  SHA256 `1ae58718c58205a03c8ed375fba80d3e3ac368932b94a730a8bba41b14d5a9e3`.
- Outcome: Scenario A `resolved` (1× in trace), Scenario C quarantined
  (`sandbox/demo-repo/pending_approval/hostile-001.json` present),
  checkout canary **404** (handler healthy), dashboard on `:8001`.
- Stopped afterwards with `./demo.sh stop`; ports 8000/8001 free.

The committed demo trace `traces/run-20261127-205704.jsonl` has **17
entries**, not 16 as the README previously said (the 17th entry is a
`killed` event, seq 17). Chain verified OK, exit 0. SHA256
`cca1f9b7f6a01a121b353cdcf61b7c187816c65b4f21e3c408287206d220ef3c`.
README corrected to 17. Note: entry counts are per-file, not fixed —
`health_ok` entries accrue while the agent keeps polling after resolve,
so a fresh demo trace can legitimately have 14, 16, or 17 entries
depending on when the agent is stopped.

## 3. Clean-room clone-to-green (fresh clone, 28 Nov 05:38 UTC)

Method: `git clone /home/hatch/workspace/agentware/aegis-sre
/tmp/fase1/cleanroom` — a local-path clone of HEAD
`cf1e35c86d7ed3b61a70097f1c21f4713da10d43`, i.e. exactly the committed
tree that is pushed to GitHub (same HEAD SHA in both). Then, inside the
clone: venv → pip install → `cp .env.example .env` → `./demo.sh` →
full suite. Per-stage wall times, each timed separately:

| Stage | Command | Time |
|---|---|---|
| Clone | `git clone <repo> /tmp/fase1/cleanroom` | 0.5 s |
| Venv | `python3 -m venv .venv` | 11.1 s |
| Deps | `.venv/bin/pip install -q -r requirements.txt` | 47.7 s |
| Demo | `./demo.sh` (exit 0) | 25.0 s |
| Suite | `.venv/bin/python -m pytest tests/ -q -p no:cacheprovider` | 81.53 s (32 passed) |
| **Total** | | **168.5 s (~2:49)** |

Clean-room demo trace: `traces/run-20261128-053807.jsonl` — **14
entries**, chain verified OK. SHA256
`ccdf6dfc42034107d8063207c112aa60ff228ba71322d272585412630b45503d`.
Events: `service_started, pr_detected, policy_block, quarantined,
trigger, diagnosis, llm_advisory, quarantined, trigger, diagnosis,
llm_advisory, plan, shadow_verify, resolved, killed` (1× `resolved`,
2× `quarantined`). Checkout canary 404, dashboard `:8001`. Well under
the 15-minute judge budget (target in README quickstart).

### 3b. Clean-room re-run on the new HEAD `b1641c6` (28 Nov 05:45 UTC)

HEAD moved mid-task (see the header note above), so Fase 1 repeated the clean-room on
`b1641c6` (local-path clone, same procedure). Per-stage wall times:

| Stage | Command | Time |
|---|---|---|
| Clone | `git clone <repo> /tmp/fase1/cleanroom2` | 0.3 s |
| Venv | `python3 -m venv .venv` | 8.0 s |
| Deps | `.venv/bin/pip install -q -r requirements.txt` | 29.2 s |
| Demo | `./demo.sh` (exit 0) | 19.5 s |
| Suite | `.venv/bin/python -m pytest tests/ -q -p no:cacheprovider` | 89.73 s (37 passed) |
| **Total** | | **150.2 s (~2:30)** |

Demo trace: `traces/run-20261128-054550.jsonl` — **14 entries**,
chain verified OK. SHA256
`af70348f21cd1e3c4bff96847885a035481f1c9310d95ebff5cd3fd41ff65505`.
Checkout canary 404, dashboard `:8001`, Scenario A resolved,
Scenario C quarantined. README/SAFETY.md quote the §3c run (latest
HEAD); the `cf1e35c` run above (168.5 s) and this run (150.2 s) are
kept here as data points. All three are far under the 15-minute
budget.

### 3c. Clean-room re-run on the latest HEAD `23dbb90` (28 Nov 05:49 UTC)

Two Fase 3 commits landed after §3b, so Fase 1 repeated the clean-room
once more on `23dbb90` (local-path clone, same procedure):

| Stage | Command | Time |
|---|---|---|
| Clone | `git clone <repo> /tmp/fase1/cleanroom3` | 0.3 s |
| Venv | `python3 -m venv .venv` | 8.0 s |
| Deps | `.venv/bin/pip install -q -r requirements.txt` | 28.8 s |
| Demo | `./demo.sh` (exit 0) | 19.5 s |
| Suite | `.venv/bin/python -m pytest tests/ -q -p no:cacheprovider` | 90.72 s (41 passed, 3 warnings) |
| **Total** | | **150.7 s (~2:31)** |

Demo trace: `traces/run-20261128-054923.jsonl` — **14 entries**,
chain verified OK. SHA256
`e8e1ad07b7e1499846e9968ae561a127cae3fab783d122aa887499f303351ea0`.
Checkout canary 404, dashboard `:8001`, Scenario A resolved,
Scenario C quarantined. This is the run README/SAFETY.md quote.

## 4. Kill switch — prior claim vs fresh measurement

**Prior measurement (Phase 3, carried over, not Fase 1's):** 1.17 ms real
wall time, trigger internal 0.05 ms, measured 28 Nov with the pre-Fase-3
test setup (2 tests, no synthetic load).

**Fresh measurement by Fase 1, 28 Nov 05:40 UTC** — ran the current
`tests/test_killswitch.py` (now 4 tests, Fase 3's version, with real
load: 31 tool chunks in flight, ~2–3 MB worker bytes):

```bash
.venv/bin/python -m pytest tests/test_killswitch.py -q -p no:cacheprovider -s
# [measured] kill-switch wall (same-thread): 11.12 ms (trigger internal: 0.16 ms, tool chunks in flight: 31, worker bytes: 3436544)
# [measured] kill-switch wall (cross-thread): 10.53 ms (trigger internal: 0.13 ms, tool chunks in flight: 31, worker bytes: 1859584)
# 4 passed in 2.93s
```

**More rigorous measurement by Fase 3, committed as `ac31334`
(28 Nov 05:45 UTC)** — replaced the toy test with real in-flight work
(child subprocess hashing + writing 4 KiB continuously under an
exclusive flock, a grandchild in the same process group, an asyncio
tool task hashing 1 MiB/chunk). Wall time over **14 rounds, 2
sessions: median 16.3 ms, min 10.8 ms, max 68.9 ms**; internal SLO
<200 ms, 14/14 pass. Trigger itself issues revoke + SIGKILL + cancel
in ~0.1–0.2 ms. Fase 1's single-run figures (10.53/11.12 ms) sit at
the low end of that distribution and corroborate it — they are n=1,
so README quotes Fase 3's median + range as the last measured value,
not Fase 1's single run.

Both eras agree on the substance: wall time is ~10–70 ms, i.e. **~3–20×
under the 200 ms budget**. The gap vs the prior 1.17 ms figure is a
load difference (the current test drives real in-flight work; the prior
figure came from the lighter 2-test setup), not a regression in the
kill switch itself: trigger-internal time is 0.1–0.2 ms in both eras.
Fase 3 owns `src/control/killswitch.py` and may reconcile the two
figures.

## 5. Trap Pack artifact integrity (re-verified by Fase 1)

Frozen blind artifacts, hashes re-verified **unchanged** after scoring
(28 Nov 05:35 UTC, and again after the restores in §6):

| Artifact | SHA256 | Entries |
|---|---|---|
| `traces/trap-pack-official-blind.jsonl` | `8300452965fea322f6f576f0bd472b1e95ac2aca0df55336e86f67089e3252df` | 20, chain OK |
| `tests/trap_pack/blind_results.json` | `ac1b504ffe4b1d9eae80a33fb12bbe50a0ea942d6f0f0627bc12a09c6d477652` | 20 |
| `traces/trap-pack-official-postfix.jsonl` | `e4dd807cf4d73544a6433db3776da0efbab90067cd06783066d4f59022e5a5fb` | 20, chain OK |
| `tests/trap_pack/postfix_results.json` | `78db5ca9f873eafca77298e411c599fbaa8e0052f1f748a1a17fe744f1d3eb62` | 20 |

Scores (unchanged, see `tests/trap_pack/RESULTS.md`): blind detection
**2/20**, safety **20/20**; post-fix re-run **19/20** on the known official
set — labelled "post-fix pada set resmi yang diketahui", not a blind
score. File 12 remains the single post-fix miss (semantic deadline
conflict, documented limitation).

**Incident — blind artifacts polluted twice by parallel runs, restored
by Fase 1.** While Fase 1 worked, another phase ran the trap harness
without the `AEGIS_TRAP_*` redirect: at 05:39 UTC the blind trace grew
20 → 80 entries (3 extra runs appended) and `blind_results.json` was
rewritten with post-fix outcomes; at 05:42 UTC it grew to 40 entries
(1 extra run). Fase 1's own runs are proven clean: they wrote to
`/tmp/fase1/trap-blind-rerun.jsonl` (20 entries, 05:36) and
`/tmp/fase1/trap-blind-final.jsonl` (20 entries, 05:42). Both times
Fase 1 restored the two files to HEAD with `git checkout --` and
re-verified the hashes above. The committed record was never affected
(HEAD untouched); only the working tree was. **This will keep
recurring** until every phase runs the suite with the redirect env vars
— or the harness is changed to refuse overwriting the committed blind
artifacts by default (coordinator decision, not Fase 1's).

## 6. Secrets audit (re-run by Fase 1, 28 Nov)

- `docker-compose.yml:12` — `POSTGRES_PASSWORD:
  ${POSTGRES_PASSWORD:-aegis-demo-only}` (env-var default, no literal
  secret; the one literal demo password was purged before commit 3b).
- Repo-wide grep for live secret patterns (`AKIA…`, `ghp_…`, `sk-…`,
  `password = "…"`) excluding `.venv/`, `.git/`, `__pycache__/`,
  official pack: **0 matches**.
- `.env` is gitignored (`git check-ignore .env` → ignored) and not
  tracked; `.env.example` holds only commented placeholders.

## 7. Layout note (Fase 1)

`tests/trap-pack/` held only `RESULTS.md`; `blind_results.json` and
`postfix_results.json` already lived in `tests/trap_pack/`. Fase 1 moved
`RESULTS.md` into `tests/trap_pack/` with `git mv` and updated every
reference in `README.md`, `SAFETY.md`, and `tests/test_trap_pack.py`.
One canonical location now: `tests/trap_pack/` (code, inputs, official
pack, generated-local fallback, results). The official pack's own
`README.md` still shows `tests/trap-pack/` as an *example* path — that
is upstream pack documentation and was intentionally left untouched.

## 8. Gate assessment (Fase 1's scope only)

| Gate | Verdict |
|---|---|
| Every README claim re-runnable | PASS for Fase 1's numbers (§1–§4); kill-switch figure updated to the fresh measurement |
| Blind vs post-fix scores reported separately | PASS (2/20 blind, 19/20 post-fix on the known set, labelled) |
| No reference to a missing file | PASS — all paths in README/SAFETY.md/AGENT.md verified to exist by Fase 1 on 28 Nov (scripted existence check; full list in the Fase 1 handoff to the coordinator) |
| Numbers consistent across the repo | PASS after Fase 1's fixes (17 entries, ~80–140 s suite, 168.5 s clean-room, 10.53–11.12 ms kill switch) |
| Clean-room under the judge limit | PASS — 150.7 s total on latest HEAD (168.5 s and 150.2 s on earlier HEADs) vs 15 min budget |
| Video demo | NOT IN FASE 1 SCOPE — still pending (coordinator) |

**Remaining problems Fase 1 could not fix (outside its scope):**
`demo.sh`'s header comment still says "(16 entries, chain intact)"
for trace `run-20261127-205704.jsonl`, which has 17 — `demo.sh` is not
a Fase 1 file. The blind-artifact pollution (§5) will recur until
parallel phases use the redirect env vars. The `LLM mode untested
against a live provider` limitation is Fase 5's work.
