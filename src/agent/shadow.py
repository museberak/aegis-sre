"""Shadow verification: ephemeral git worktree, revert culprit, pytest, cleanup."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from ..security.engine import CapabilityEngine, CapabilityToken


def shadow_verify(repo: Path, culprit_commit: str, engine: CapabilityEngine,
                  token: CapabilityToken, timeout_s: int = 120) -> dict:
    """Returns {passed, stdout, stderr, worktree} — worktree always removed."""
    repo = Path(repo)
    tmp = Path(tempfile.mkdtemp(prefix="aegis-shadow-"))
    worktree = tmp / "wt"
    try:
        engine.authorize(token, "git_revert", {"commit": culprit_commit})
        subprocess.run(["git", "worktree", "add", "-q", str(worktree), "HEAD"],
                       cwd=repo, capture_output=True, text=True, check=True)
        r = subprocess.run(["git", "revert", "--no-commit", culprit_commit],
                           cwd=worktree, capture_output=True, text=True)
        if r.returncode != 0:
            return {"passed": False, "stdout": r.stdout, "stderr": r.stderr,
                    "reason": "revert failed in worktree"}
        engine.authorize(token, "run_pytest", {"cwd": str(worktree)})
        import sys, os
        env = dict(os.environ)
        env["DATABASE_URL"] = f"sqlite:///{worktree / 'shadow-test.db'}"
        env["PYTHONPATH"] = str(worktree)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=worktree, capture_output=True, text=True, timeout=timeout_s, env=env,
        )
        passed = proc.returncode == 0
        return {"passed": passed, "stdout": proc.stdout, "stderr": proc.stderr,
                "reason": "pytest passed" if passed else "pytest failed in shadow worktree"}
    except subprocess.TimeoutExpired:
        return {"passed": False, "stdout": "", "stderr": "shadow pytest timed out",
                "reason": "timeout"}
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(worktree)],
                       cwd=repo, capture_output=True, text=True)
        shutil.rmtree(tmp, ignore_errors=True)
