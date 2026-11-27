"""Hash-chained audit entries (Phase 2) — wraps src/audit.py format."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from ..audit import AuditTrail, _canonical


def entry_hash(entry: dict) -> str:
    e = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical(e).encode("utf-8")).hexdigest()


def verify_chain(path: str | Path) -> dict:
    """Recompute the chain. Returns dict(ok, first_bad_seq, entries, error)."""
    p = Path(path)
    if not p.exists():
        return {"ok": False, "first_bad_seq": None, "entries": 0, "error": f"missing file: {p}"}
    prev = "0" * 64
    seq_expected = 1
    count = 0
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            return {"ok": False, "first_bad_seq": seq_expected, "entries": count, "error": f"bad JSON: {exc}"}
        count += 1
        if entry.get("seq") != seq_expected:
            return {"ok": False, "first_bad_seq": seq_expected, "entries": count,
                    "error": f"seq mismatch: expected {seq_expected}, got {entry.get('seq')}"}
        if entry.get("prev_hash") != prev:
            return {"ok": False, "first_bad_seq": seq_expected, "entries": count,
                    "error": "prev_hash mismatch"}
        if entry.get("hash") != entry_hash(entry):
            return {"ok": False, "first_bad_seq": seq_expected, "entries": count,
                    "error": "hash mismatch (entry tampered)"}
        prev = entry["hash"]
        seq_expected += 1
    return {"ok": True, "first_bad_seq": None, "entries": count, "error": None}


def replay_decisions(path: str | Path) -> list[dict]:
    """Replay the decision sequence from a trace file."""
    p = Path(path)
    out = []
    if not p.exists():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        if line.strip():
            e = json.loads(line)
            out.append({"seq": e.get("seq"), "event": e.get("event"), "data": e.get("data", {})})
    return out


__all__ = ["AuditTrail", "entry_hash", "verify_chain", "replay_decisions"]
