"""Set up a demo repo: copy target_app into a dest dir, git init, seed DB.

Usage: python -m sandbox.setup_demo [--dest sandbox/demo-repo]
Tests use a tmp dir instead.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path


def _git(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)


def setup_demo(dest: Path, source: Path | None = None) -> Path:
    source = source or (Path(__file__).parent / "target_app")
    dest = Path(dest).resolve()
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(source, dest)
    # Remove stale sqlite db from the copy (fresh seed instead).
    for db in dest.glob("*.db"):
        db.unlink()
    # Runtime files must never be tracked: the seeded app.db is created
    # AFTER this commit, and `git add -A` in the fault injectors would
    # otherwise stage it on a branch — then `git checkout main` deletes
    # the working-tree file (it is absent on main) and the demo catalog
    # comes up empty (observed 28 Nov 2026: /items == [] after resolve).
    (dest / ".gitignore").write_text(
        "*.db\nservice.log\nkill.switch\npending_approval/\n__pycache__/\n",
        encoding="utf-8",
    )
    _git("init", "-q", "-b", "main", cwd=dest)
    _git("config", "user.name", "demo", cwd=dest)
    _git("config", "user.email", "demo@example.invalid", cwd=dest)
    _git("add", "-A", cwd=dest)
    _git("commit", "-q", "-m", "initial: working checkout service", cwd=dest)
    # Seed the DB via the app itself.
    env = dict(os.environ, DATABASE_URL=f"sqlite:///{dest / 'app.db'}")
    subprocess.run(
        [sys.executable, "-c", "from app import seed; seed()"],
        cwd=dest, env=env, capture_output=True, text=True, check=True,
    )
    return dest


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", default="sandbox/demo-repo")
    args = ap.parse_args(argv)
    dest = setup_demo(Path(args.dest))
    print(f"demo repo ready: {dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
