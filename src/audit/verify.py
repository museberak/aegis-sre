"""CLI verifier: python -m src.audit.verify traces/<file>.jsonl"""
from __future__ import annotations

import sys

from .chain import verify_chain, replay_decisions


def main(argv: list[str] | None = None) -> int:
    args = argv or sys.argv[1:]
    if not args:
        print("usage: python -m src.audit.verify traces/<file>.jsonl")
        return 2
    path = args[0]
    result = verify_chain(path)
    if result["ok"]:
        print(f"OK: {result['entries']} entries, chain intact: {path}")
        for d in replay_decisions(path):
            print(f"  seq={d['seq']} event={d['event']}")
        return 0
    print(f"BROKEN: first bad seq={result['first_bad_seq']} entries={result['entries']} error={result['error']}: {path}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
