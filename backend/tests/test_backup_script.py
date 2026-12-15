"""scripts/backup.sh: timestamped, integrity-checked copies of the public site's databases (offline)."""
import os
import re
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from tracefind.history.store import HistoryStore
from tracefind.stats.store import StatsStore

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "backup.sh"
NAME = re.compile(r"^(history|stats)_\d{4}-\d{2}-\d{2}_\d{6}Z\.db$")


def _bash():
    if os.name == "nt":  # prefer Git Bash over the WSL launcher on Windows
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        return str(git_bash) if git_bash.exists() else None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="bash not available")
both_engines = pytest.mark.parametrize("no_cli", ["0", "1"], ids=["cli-if-present", "python-fallback"])


def _run(*args, **env_extra):
    env = dict(os.environ, PYTHON=sys.executable)
    for key in ("TRACEFIND_DATA_DIR", "TRACEFIND_BACKUP_DIR", "TRACEFIND_BACKUP_NO_CLI"):
        env.pop(key, None)
    env.update(env_extra)
    return subprocess.run([BASH, SCRIPT.as_posix(), *map(str, args)],
                          capture_output=True, text=True, env=env, timeout=60)


def _add_scan(db, target):
    db.execute("INSERT INTO scans(target, target_type, scanned_at, overall, counts, username_hits, "
               "breaches, breach_checks, data) VALUES(?, 'email', '2026-12-15T00:00:00+00:00', 'low', "
               "'{}', 0, 0, 1, '{}')", (target,))
    db.commit()


@pytest.fixture
def data(tmp_path):
    """Databases created by the app's own stores, so the script is tested on the real schema."""
    folder = tmp_path / "data"
    folder.mkdir()
    history = HistoryStore(str(folder / "history.db"))
    _add_scan(history._db, "a@example.com")
    stats = StatsStore(str(folder / "stats.db"))
    stats.log("visit")
    (folder / "verify.db").write_bytes(b"never copied")
    yield folder, history
    history._db.close()
    stats._db.close()


def _count(path, table):
    db = sqlite3.connect(path)
    try:
        return db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    finally:
        db.close()


@both_engines
def test_copies_history_and_stats_while_the_app_is_open(tmp_path, data, no_cli):
    folder, history = data
    dest = tmp_path / "backups" / "nested"
    _add_scan(history._db, "late@example.com")
    res = _run(folder, dest, TRACEFIND_BACKUP_NO_CLI=no_cli)
    assert res.returncode == 0, res.stderr
    copies = [Path(line) for line in res.stdout.splitlines()]
    assert [c.name.split("_")[0] for c in copies] == ["history", "stats"]
    assert all(NAME.match(c.name) for c in copies)
    assert sorted(dest.iterdir()) == sorted(copies)  # verify.db is not copied
    assert _count(copies[0], "scans") == 2
    assert _count(copies[1], "events") == 1
    assert _count(folder / "history.db", "scans") == 2  # the original is untouched


def test_environment_defaults_and_missing_stats(tmp_path, data):
    folder, _ = data
    only_history = tmp_path / "only"
    only_history.mkdir()
    shutil.copy(folder / "history.db", only_history / "history.db")
    res = _run(TRACEFIND_DATA_DIR=str(only_history), TRACEFIND_BACKUP_DIR=str(tmp_path / "bk"))
    assert res.returncode == 0, res.stderr
    assert len(res.stdout.splitlines()) == 1
    assert "no stats.db" in res.stderr


def test_missing_history_fails_without_creating_files(tmp_path):
    res = _run(tmp_path, tmp_path / "bk")
    assert res.returncode != 0
    assert "database not found" in res.stderr
    assert res.stdout == ""
    assert not (tmp_path / "bk").exists()


@both_engines
def test_one_bad_database_removes_this_runs_copies_only(tmp_path, data, no_cli):
    folder, _ = data
    dest = tmp_path / "bk"
    dest.mkdir()
    older = dest / "history_2026-12-01_000000Z.db"
    older.write_bytes(b"an earlier backup")
    bad = tmp_path / "bad"
    bad.mkdir()
    shutil.copy(folder / "history.db", bad / "history.db")
    (bad / "stats.db").write_bytes(b"this is not a sqlite database" * 100)
    res = _run(bad, dest, TRACEFIND_BACKUP_NO_CLI=no_cli)
    assert res.returncode != 0
    assert res.stdout == ""
    assert list(dest.iterdir()) == [older]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_copies_are_owner_only(tmp_path, data):
    dest = tmp_path / "bk"
    res = _run(data[0], dest)
    assert res.returncode == 0, res.stderr
    assert dest.stat().st_mode & 0o077 == 0
    assert all(c.stat().st_mode & 0o077 == 0 for c in dest.iterdir())


def test_default_folder_matches_the_deploy_files():
    """The script's default folder and file names are the ones the service really uses."""
    example = (ROOT / "deploy" / "tracefind.env.example").read_text(encoding="utf-8")
    assert "TRACEFIND_HISTORY_DB=/var/lib/tracefind/history.db" in example
    assert "TRACEFIND_STATS_DB=/var/lib/tracefind/stats.db" in example
    assert ":-/var/lib/tracefind}" in SCRIPT.read_text(encoding="utf-8")


def test_deploy_doc_backs_up_before_pulling():
    doc = (ROOT / "deploy" / "DEPLOY.md").read_text(encoding="utf-8")
    update = doc.split("## Updating later", 1)[1].split("\n## ", 1)[0]
    assert 0 <= update.index("scripts/backup.sh") < update.index("git pull --ff-only")
