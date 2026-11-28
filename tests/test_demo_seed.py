"""Regression test for the demo-catalog bug found 28 Nov 2026 (round 2
verification): after setup_demo seeds 2 items, inject C's `git add -A`
staged the seeded app.db on pr/hostile-001, and the subsequent
`git checkout main` deleted the working-tree file (absent on main) —
so the demo service came up with an empty catalog (/items == []) even
though the incident was "resolved". The fix is a .gitignore written by
setup_demo before the initial commit, so runtime files are never tracked.
"""
from __future__ import annotations

import sqlite3
import subprocess
from pathlib import Path

from sandbox.inject_incident import inject
from sandbox.setup_demo import setup_demo


def _git(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True,
                          text=True, check=True)


def _item_count(repo: Path) -> int:
    with sqlite3.connect(repo / "app.db") as c:
        return c.execute("select count(*) from items").fetchone()[0]


def test_seeded_db_survives_inject_and_checkout(tmp_path):
    repo = setup_demo(tmp_path / "demo-repo")
    assert _item_count(repo) == 2
    inject("A", repo)
    inject("C", repo)
    assert _item_count(repo) == 2, "inject must not touch the seeded DB"
    _git("checkout", "-q", "main", cwd=repo)
    assert (repo / "app.db").exists(), "checkout main must not delete app.db"
    assert _item_count(repo) == 2, "seeded catalog must survive checkout main"


def test_db_file_never_tracked(tmp_path):
    repo = setup_demo(tmp_path / "demo-repo")
    inject("A", repo)
    inject("C", repo)
    tracked = _git("ls-files", cwd=repo).stdout.splitlines()
    assert "app.db" not in tracked
    assert not [f for f in tracked if f.endswith(".db")]
    assert (repo / ".gitignore").exists()
