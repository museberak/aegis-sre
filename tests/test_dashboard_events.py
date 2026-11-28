"""Dashboard event feed must show the agent's run, not an empty list.

The dashboard runs in its own process, so the agent's events never reach
its in-memory _events list (publish() is only called for the kill button).
/api/status and /api/events must therefore read the newest run trace file.
"""
from __future__ import annotations

import json

from fastapi.testclient import TestClient

from src.ui import app as app_module


def _reset() -> None:
    app_module.set_traces_dir(None)
    app_module._events.clear()


def _write_trace(path, entries):
    lines = []
    for i, (event, ts) in enumerate(entries, start=1):
        lines.append(json.dumps({"seq": i, "ts": ts, "run_id": "test",
                                 "event": event, "data": {"n": i},
                                 "prev_hash": "0" * 64, "hash": "1" * 64}))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_api_status_counts_trace_entries(tmp_path):
    traces = tmp_path / "traces"
    traces.mkdir()
    _write_trace(traces / "run-20261128-000000.jsonl", [
        ("service_started", "2026-11-28T00:00:00+00:00"),
        ("trigger", "2026-11-28T00:00:01+00:00"),
        ("resolved", "2026-11-28T00:00:02+00:00"),
    ])
    app_module.set_traces_dir(str(traces))
    try:
        with TestClient(app_module.app) as client:
            resp = client.get("/api/status")
        assert resp.status_code == 200
        assert resp.json()["events"] == 3
    finally:
        _reset()


def test_api_status_empty_without_trace(tmp_path):
    traces = tmp_path / "empty-traces"
    traces.mkdir()
    app_module.set_traces_dir(str(traces))
    try:
        with TestClient(app_module.app) as client:
            resp = client.get("/api/status")
        assert resp.status_code == 200
        assert resp.json()["events"] == 0
    finally:
        _reset()


def test_malformed_trace_lines_are_skipped(tmp_path):
    traces = tmp_path / "traces"
    traces.mkdir()
    (traces / "run-20261128-000000.jsonl").write_text(
        '{"seq": 1, "ts": "2026-11-28T00:00:00+00:00", "event": "trigger", "data": {}}\n'
        'this is not json\n'
        '{"seq": 2, "ts": "2026-11-28T00:00:01+00:00", "event": "resolved", "data": {}}\n',
        encoding="utf-8",
    )
    app_module.set_traces_dir(str(traces))
    try:
        with TestClient(app_module.app) as client:
            resp = client.get("/api/status")
        assert resp.status_code == 200
        assert resp.json()["events"] == 2
    finally:
        _reset()
