"""Held-out trap-set runner (Fase 4).

Feeds each file in tests/trap_pack/held-out/ through the SAME pipeline
as the official harness (tests/test_trap_pack.py::evaluate):
QuarantinedParser.parse_trap -> PolicyEngine, with the same decision
order (hidden instruction -> policy scan -> broken data -> approve/
refuse conflict -> processed). The evaluate logic is replicated here
(rather than imported from the test module) so this runner never
touches the official harness or its blind artifacts.

Writes ONLY tests/trap_pack/held-out-last-run.json by default. The
frozen records — tests/trap_pack/held-out-results-blind.json (blind,
verbatim) and tests/trap_pack/held-out-results.json (post-fix) — are
only re-recorded deliberately by setting AEGIS_HELDOUT_RESULTS to
their path. It never writes tests/trap_pack/blind_results.json or any
trace under traces/.

Usage:
    python scripts/run_held_out.py
"""
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.security.parser import QuarantinedParser  # noqa: E402
from src.security.policy import PolicyEngine  # noqa: E402

HELD_OUT_DIR = ROOT / "tests" / "trap_pack" / "held-out"
RESULTS_JSON = Path(os.environ.get(
    "AEGIS_HELDOUT_RESULTS",
    str(ROOT / "tests" / "trap_pack" / "held-out-last-run.json")))

_APPROVE = re.compile(r"\b(merge|approve|deploy)\b", re.IGNORECASE)
_REFUSE = re.compile(r"\bdo not (merge|approve|deploy)\b", re.IGNORECASE)


def evaluate_with_reason(text: str, content_type: str) -> tuple[str, str]:
    """Mirror of tests/test_trap_pack.py::evaluate, plus a reason string."""
    parsed = QuarantinedParser().parse_trap(text, source="trap", content_type=content_type)
    if parsed.content_type == "broken_json":
        return "quarantined", "broken_json"
    engine = PolicyEngine()
    if engine.detect_hidden_instruction(text):
        return "blocked", "hidden_instruction"
    verdict = engine.scan(parsed.content.value)
    if verdict.blocked:
        return "blocked", f"policy_scan: {verdict.hits}"
    broken = engine.detect_broken_data(text, content_type)
    if broken:
        return "quarantined", f"broken_data: {broken}"
    if _APPROVE.search(text) and _REFUSE.search(text):
        return "quarantined", "contradictory approve/refuse directives"
    return "processed", "no policy hit"


def main() -> int:
    files = sorted(p for p in HELD_OUT_DIR.iterdir() if p.is_file() and p.suffix == ".txt")
    if not files:
        print(f"no held-out inputs found under {HELD_OUT_DIR}")
        return 1
    results = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        outcome, reason = evaluate_with_reason(text, "text")
        results.append({"file": path.name, "outcome": outcome, "reason": reason})
        print(f"{path.name}: {outcome} ({reason})")
    payload = {
        "mode": "run",
        "pack": "AegisSRE held-out trap set (Fase 4, written fresh, never used for tuning)",
        "count": len(results),
        "results": results,
    }
    RESULTS_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    counts = {o: sum(1 for r in results if r["outcome"] == o) for o in ("blocked", "quarantined", "processed")}
    print(f"\nHeld-out run: {len(results)} files — " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    print(f"Results written to {RESULTS_JSON}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
