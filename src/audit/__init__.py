"""Hash-chained JSONL audit trail.

Every entry: seq, ts, run_id, event, data, prev_hash, hash where
hash = sha256(canonical JSON of the entry without `hash`).
Compatible with src/audit/chain.py + verify.py (Phase 2).
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path


def _canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _entry_hash(entry_without_hash: dict) -> str:
    return hashlib.sha256(_canonical(entry_without_hash).encode("utf-8")).hexdigest()


class AuditTrail:
    def __init__(self, path: str | Path, run_id: str | None = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.seq = 0
        self.prev_hash = "0" * 64
        if self.path.exists() and self.path.stat().st_size:
            # Resume chain from existing file.
            for line in self.path.read_text(encoding="utf-8").splitlines():
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    continue
                self.seq = max(self.seq, int(e.get("seq", 0)))
                self.prev_hash = e.get("hash", self.prev_hash)

    def append(self, event: str, data: dict | None = None) -> dict:
        self.seq += 1
        entry = {
            "seq": self.seq,
            "ts": datetime.now(timezone.utc).isoformat(),
            "run_id": self.run_id,
            "event": event,
            "data": data or {},
            "prev_hash": self.prev_hash,
        }
        entry["hash"] = _entry_hash(entry)
        self.prev_hash = entry["hash"]
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(_canonical(entry) + "\n")
        return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                out.append(json.loads(line))
        return out
