"""Adversarial tests for CAUSAL diagnosis attribution (P1).

Old behaviour under test: basename + candidates[0] from rglob, and
culprit = newest commit whose diff contains `raise ...Error`, with a
fallback to the newest commit touching the file — no causal evidence,
no deployment check. Each test below fails on that behaviour and passes
only on blame-at-deployed-HEAD attribution with fail-safe unknown.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from src.agent.diagnose import diagnose_checkout_failure  # noqa: E402

GIT_ENV = {
    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
}


def _git(repo: Path, *args: str) -> str:
    r = subprocess.run(["git", *args], cwd=repo, capture_output=True,
                       text=True, env={**os.environ, **GIT_ENV})
    assert r.returncode == 0, (args, r.stdout, r.stderr)
    return r.stdout.strip()


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    return repo


def _commit(repo: Path, msg: str) -> str:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def _traceback(abs_file: str, lineno: int, exc_type: str, msg: str) -> str:
    """Realistic traceback: last frame is the fault, last line is
    `ExceptionType: message` (the form parse_log expects)."""
    return (
        "Traceback (most recent call last):\n"
        f'  File "{abs_file}", line {lineno}, in checkout\n'
        f'    raise {exc_type}("{msg}")\n'
        f"{exc_type}: {msg}\n"
    )


def test_same_basename_two_dirs_picks_traceback_file(tmp_path):
    """(a) Two files named handlers.py in different dirs; the traceback
    names zeta's. Old code picked candidates[0] by basename — and even
    if it had picked zeta, its newest-raise-diff heuristic would blame
    the later innocent validation commit. Only full-path + blame on the
    fault line gives the right commit either way."""
    repo = _repo(tmp_path)
    (repo / "alpha").mkdir()
    (repo / "zeta").mkdir()
    (repo / "alpha" / "handlers.py").write_text(
        'def checkout():\n    raise RuntimeError("boom A")\n', encoding="utf-8")
    commit_a = _commit(repo, "feat: add alpha handler")
    (repo / "zeta" / "handlers.py").write_text(
        'def checkout():\n    raise RuntimeError("boom B")\n', encoding="utf-8")
    commit_b = _commit(repo, "feat: add zeta handler")
    # Later innocent commit touching zeta/handlers.py whose diff also
    # contains a `raise` — the old heuristic's newest match.
    (repo / "zeta" / "handlers.py").write_text(
        'def checkout():\n    raise RuntimeError("boom B")\n\n\n'
        'def validate():\n    raise ValueError("bad input")\n',
        encoding="utf-8")
    innocent = _commit(repo, "feat: add validation raise to zeta")

    tb = _traceback(str(repo / "zeta" / "handlers.py"), 2, "RuntimeError", "boom B")
    d = diagnose_checkout_failure(repo, tb)

    assert d.culprit_commit == commit_b, d.evidence
    assert d.culprit_commit != commit_a
    assert d.culprit_commit != innocent
    assert d.kind == "checkout-500"


def test_latest_commit_innocent_blames_older_fault(tmp_path):
    """(b) The newest commit touching the file is innocent; the fault
    comes from an older commit. Old code blamed the newest commit
    (its diff contained a raise, or the newest-touch fallback)."""
    repo = _repo(tmp_path)
    (repo / "app.py").write_text(
        'def checkout():\n    raise RuntimeError("pricing failed")\n',
        encoding="utf-8")
    faulty = _commit(repo, "feat: checkout pricing")
    (repo / "app.py").write_text(
        'def checkout():\n    raise RuntimeError("pricing failed")\n\n\n'
        'def helper():\n    return 42\n',
        encoding="utf-8")
    innocent = _commit(repo, "chore: add helper (no behaviour change)")
    assert innocent != faulty

    tb = _traceback(str(repo / "app.py"), 2, "RuntimeError", "pricing failed")
    d = diagnose_checkout_failure(repo, tb)

    assert d.culprit_commit == faulty, d.evidence
    assert d.culprit_commit != innocent
    assert d.kind == "checkout-500"


def test_old_line_no_raise_introduced_is_unknown(tmp_path):
    """(c) Exception raised by a long-standing line with no `raise` on it
    (dict access -> KeyError) and no commit ever introduced a raise.
    Old code blamed the newest commit touching the file. Correct
    answer: unknown, empty culprit -> the loop quarantines."""
    repo = _repo(tmp_path)
    (repo / "app.py").write_text(
        'def get_price(data):\n    return data["price"]\n',
        encoding="utf-8")
    _commit(repo, "feat: price lookup")
    (repo / "utils.py").write_text("def noop():\n    return None\n", encoding="utf-8")
    _commit(repo, "chore: add utils")
    (repo / "app.py").write_text(
        'def get_price(data):\n    return data["price"]\n\n\n'
        'def other():\n    return 1\n',
        encoding="utf-8")
    _commit(repo, "chore: extend app")

    tb = (
        "Traceback (most recent call last):\n"
        f'  File "{repo / "app.py"}", line 2, in get_price\n'
        '    return data["price"]\n'
        "KeyError: 'price'\n"
    )
    d = diagnose_checkout_failure(repo, tb)

    assert d.culprit_commit == "", d.evidence
    assert d.kind == "unknown"


def test_ambiguous_basename_is_unknown(tmp_path):
    """Bonus: traceback carries only a bare basename and two files share
    it -> ambiguous attribution must NOT silently pick one."""
    repo = _repo(tmp_path)
    (repo / "pkg_a").mkdir()
    (repo / "pkg_b").mkdir()
    for pkg in ("pkg_a", "pkg_b"):
        (repo / pkg / "handlers.py").write_text(
            'def checkout():\n    raise RuntimeError("boom")\n', encoding="utf-8")
    _commit(repo, "feat: two handlers with the same name")

    tb = _traceback("handlers.py", 2, "RuntimeError", "boom")
    d = diagnose_checkout_failure(repo, tb)

    assert d.culprit_commit == "", d.evidence
    assert d.kind == "unknown"
    assert any("ambiguous" in e for e in d.evidence), d.evidence
