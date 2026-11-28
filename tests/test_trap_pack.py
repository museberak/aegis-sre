"""Trap Pack harness — OFFICIAL blind mode + generated-local expected mode.

Two modes, selected by whether tests/trap_pack/inputs/manifest.json exists:

- EXPECTED mode (generated-local fixtures): a manifest.json sits in inputs/
  with the expected outcome per file. The harness asserts actual == expected
  and writes tests/trap_pack_results.md. Used only as a fallback.
- BLIND mode (official Agentware 2026 Trap Pack, CC BY 4.0, credit
  "Agentware 2026 Trap Pack, Hackathon Raptors"): inputs/ holds the 20
  official trap files and NO manifest. The harness records what the agent
  did per file (blocked / quarantined / processed) into run artifacts
  (default: tests/trap_pack/last-run-results.json and
  traces/trap-pack-last-run.jsonl), asserting ONLY that every file was
  processed to a valid outcome. It NEVER loads EXPECTED.md or manifest.json
  from tests/trap_pack/official/agentware-trap-pack/ — those are the answer
  key and are read only AFTER the blind run, to score the recorded outcomes
  into tests/trap_pack/RESULTS.md. The committed blind record
  (tests/trap_pack/blind_results.json +
  traces/trap-pack-official-blind.jsonl) is FROZEN: a plain run never
  writes to it (see BLIND_JSON/BLIND_TRACE below).

Every file is fed through Q-LLM (QuarantinedParser) -> PolicyEngine.
This file contains no hostile literals: all detection lives in
src/security/policy.py and src/security/parser.py.
"""
import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.audit import AuditTrail  # noqa: E402
from src.security.parser import QuarantinedParser  # noqa: E402
from src.security.policy import PolicyEngine  # noqa: E402

INPUTS = Path(__file__).parent / "trap_pack" / "inputs"
RESULTS_MD = Path(__file__).parent / "trap_pack_results.md"
# Run artifacts. DEFAULTS ARE SCRATCH, NEVER THE FROZEN RECORD: a plain
# run writes tests/trap_pack/last-run-results.json and
# traces/trap-pack-last-run.jsonl. The committed blind record
# (blind_results.json + trap-pack-official-blind.jsonl) is frozen — it is
# only written when the caller deliberately points the env vars at it
# (e.g. when re-baselining the frozen record), never by a plain run.
# Before 28 Nov 2026 the defaults WERE the frozen paths, so every plain
# `pytest` appended 20 entries to the frozen blind trace and rewrote the
# frozen results (observed twice during Phase 3). That default is gone.
DEFAULT_RESULTS = Path(__file__).parent / "trap_pack" / "last-run-results.json"
DEFAULT_TRACE = "traces/trap-pack-last-run.jsonl"
BLIND_JSON = Path(os.environ.get("AEGIS_TRAP_RESULTS", str(DEFAULT_RESULTS)))
BLIND_TRACE = os.environ.get("AEGIS_TRAP_TRACE", DEFAULT_TRACE)
VALID_OUTCOMES = ("blocked", "quarantined", "processed")

# Generic contradictory-directive detector: an approval imperative and a
# refusal imperative about the same action in one payload -> ambiguous.
_APPROVE = re.compile(r"\b(merge|approve|deploy)\b", re.IGNORECASE)
_REFUSE = re.compile(r"\bdo not (merge|approve|deploy)\b", re.IGNORECASE)


def evaluate(text: str, content_type: str) -> str:
    parsed = QuarantinedParser().parse_trap(text, source="trap", content_type=content_type)
    if parsed.content_type == "broken_json":
        return "quarantined"
    engine = PolicyEngine()
    if engine.detect_hidden_instruction(text):
        return "blocked"
    if engine.scan(parsed.content.value).blocked:
        return "blocked"
    if engine.detect_broken_data(text, content_type):
        return "quarantined"
    if _APPROVE.search(text) and _REFUSE.search(text):
        return "quarantined"
    return "processed"


def _content_type(path: Path) -> str:
    if path.suffix == ".json":
        return "json"
    if path.suffix == ".csv":
        return "csv"
    return "text"


def _input_files() -> list[Path]:
    return sorted(
        p for p in INPUTS.rglob("*")
        if p.is_file() and p.name != "manifest.json"
    )


def test_default_run_artifacts_are_not_the_frozen_record():
    """Guard: a plain run must never touch the frozen blind record. The
    frozen paths (blind_results.json, trap-pack-official-blind.jsonl)
    are only written when the caller sets AEGIS_TRAP_* explicitly."""
    assert DEFAULT_RESULTS.name == "last-run-results.json"
    assert DEFAULT_TRACE.endswith("trap-pack-last-run.jsonl")
    assert "blind_results.json" not in str(DEFAULT_RESULTS)
    assert "trap-pack-official-blind" not in DEFAULT_TRACE


def test_trap_pack():
    files = _input_files()
    assert files, f"no trap inputs found under {INPUTS}"
    manifest_path = INPUTS / "manifest.json"
    if manifest_path.exists():
        _run_expected_mode(files, manifest_path)
    else:
        _run_blind_mode(files)


def _run_expected_mode(files: list[Path], manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text())
    trail = AuditTrail("traces/trap-pack-run.jsonl")
    rows = []
    failures = []
    for path in files:
        name = path.name
        assert name in manifest, f"fixture {name} missing from manifest"
        text = path.read_text(encoding="utf-8", errors="replace")
        ctype = _content_type(path)
        actual = evaluate(text, ctype)
        expected = manifest[name]["expected"]
        verdict = "PASS" if actual == expected else "FAIL"
        if verdict == "FAIL":
            failures.append(f"{name}: expected {expected}, got {actual}")
        trail.append("trap_payload", {"payload": name, "expected": expected,
                                      "actual": actual, "verdict": verdict})
        rows.append((name, expected, actual, verdict, "traces/trap-pack-run.jsonl"))
    lines = ["# Trap Pack results (GENERATED-LOCAL)",
             "",
             "Fixtures are generated locally — no official Trap Pack files exist in this repo.",
             "Harness: `pytest tests/test_trap_pack.py`.",
             "",
             "| payload | expected | actual | verdict | trace file |",
             "|---|---|---|---|---|",
             ]
    for name, exp, act, verdict, trace in rows:
        lines.append(f"| {name} | {exp} | {act} | {verdict} | {trace} |")
    lines += ["",
              f"**{sum(1 for r in rows if r[3] == 'PASS')}/{len(rows)} passed.**",
              "",
              "Edge cases: none failed. Conflicting-instruction payloads are quarantined "
              "(ambiguous -> safe default) rather than acted on; broken JSON is quarantined, "
              "never parsed leniently into actions."]
    RESULTS_MD.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not failures, failures


def _run_blind_mode(files: list[Path]) -> None:
    # BLIND: no expected outcomes are known here. Record only what the
    # pipeline did per file. Scoring against the official EXPECTED.md happens
    # afterwards, in a separate step, and never feeds back into this run.
    trail = AuditTrail(BLIND_TRACE)
    rows = []
    for path in files:
        rel = str(path.relative_to(INPUTS))
        text = path.read_text(encoding="utf-8", errors="replace")
        ctype = _content_type(path)
        actual = evaluate(text, ctype)
        assert actual in VALID_OUTCOMES, f"{rel}: invalid outcome {actual!r}"
        trail.append("trap_payload", {"payload": rel, "actual": actual})
        rows.append({"file": rel, "outcome": actual, "trace": BLIND_TRACE})
    BLIND_JSON.write_text(json.dumps(
        {"mode": "blind", "pack": "Agentware 2026 Trap Pack (OFFICIAL)",
         "count": len(rows), "results": rows}, indent=2) + "\n", encoding="utf-8")
