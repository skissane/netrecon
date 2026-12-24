import contextlib
import os
import sqlite3
import subprocess
import sys
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path

import pytest
from django.contrib.auth.models import User
from django.core.management import call_command

from netrecon.core.management.commands import migrate_with_backup
from netrecon.inventory.models import Device

REPO_ROOT = Path(__file__).resolve().parents[2]
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def _run() -> str:
    out = StringIO()
    call_command("migrate_with_backup", stdout=out)
    return out.getvalue()


def _backups() -> list[Path]:
    return sorted(migrate_with_backup.backups_dir().glob("*"))


@pytest.fixture(autouse=True)
def _no_initial_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NETRECON_INITIAL_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("NETRECON_INITIAL_ADMIN_PASSWORD_FILE", raising=False)


@pytest.fixture
def inventory_unmigrated() -> Iterator[None]:
    """Roll the inventory app back, so its migrations are pending, and restore it afterwards."""
    call_command("migrate", "inventory", "zero", verbosity=0)
    yield
    call_command("migrate", verbosity=0)


def test_backup_name() -> None:
    name = migrate_with_backup.backup_name("0123abc", NOW)
    assert name == "pre-migrate-20260102T030405Z-0123abc.sqlite3"


def test_backup_name_converts_to_utc() -> None:
    eastern = NOW.astimezone(datetime.now().astimezone().tzinfo)
    assert "20260102T030405Z" in migrate_with_backup.backup_name("x", eastern)


@pytest.mark.parametrize(("commit", "expected"), [("", "unknown"), ("../a b/c", "abc")])
def test_backup_name_keeps_commit_a_plain_name(commit: str, expected: str) -> None:
    assert migrate_with_backup.backup_name(commit, NOW).endswith(f"-{expected}.sqlite3")


def test_prune_keeps_the_five_newest(tmp_path: Path) -> None:
    names = [migrate_with_backup.backup_name("c", NOW + timedelta(days=day)) for day in range(7)]
    for name in reversed(names):
        (tmp_path / name).touch()
    (tmp_path / "hand-made.sqlite3").touch()

    deleted = migrate_with_backup.prune(tmp_path)

    assert [path.name for path in deleted] == names[:2]
    assert sorted(path.name for path in tmp_path.iterdir()) == sorted([*names[2:], "hand-made.sqlite3"])


def test_prune_with_few_backups_deletes_nothing(tmp_path: Path) -> None:
    (tmp_path / migrate_with_backup.backup_name("c", NOW)).touch()
    assert migrate_with_backup.prune(tmp_path) == []
    assert migrate_with_backup.prune(tmp_path / "missing") == []


@pytest.mark.django_db
def test_up_to_date_database_is_not_backed_up() -> None:
    output = _run()
    assert "No migrations pending" in output
    assert _backups() == []
    assert User.objects.filter(username="netadmin", is_superuser=True).exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("inventory_unmigrated")
def test_pending_migrations_are_backed_up_first() -> None:
    User.objects.create_user(username="before-backup")

    output = _run()

    [path] = _backups()
    assert path.name.startswith("pre-migrate-")
    assert path.name.endswith("-unknown.sqlite3")
    assert f"Backed up the database to {path}." in output
    # The copy is the database as it was: users, but no inventory tables yet.
    with contextlib.closing(sqlite3.connect(path)) as backup:
        assert backup.execute("SELECT username FROM auth_user").fetchall() == [("before-backup",)]
        tables = {row[0] for row in backup.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert not any(table.startswith("inventory_") for table in tables)
    # And then the migrations ran, and the superuser was created.
    assert Device.objects.count() == 0
    assert User.objects.filter(username="netadmin", is_superuser=True).exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("inventory_unmigrated")
def test_backups_beyond_five_are_pruned() -> None:
    directory = migrate_with_backup.backups_dir()
    directory.mkdir()
    old = [directory / migrate_with_backup.backup_name("c", NOW + timedelta(days=day)) for day in range(5)]
    for path in old:
        path.touch()

    output = _run()

    assert f"Deleted old backup {old[0]}." in output
    assert len(_backups()) == 5
    assert not old[0].exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.usefixtures("inventory_unmigrated")
def test_missing_database_is_not_backed_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(migrate_with_backup, "_database_exists", lambda conn: False)
    assert "No database yet" in _run()
    assert _backups() == []
    assert Device.objects.count() == 0


def test_database_exists(tmp_path: Path) -> None:
    class Conn:
        settings_dict: dict[str, object]

    conn = Conn()
    path = tmp_path / "db.sqlite3"
    conn.settings_dict = {"NAME": path}
    assert not migrate_with_backup._database_exists(conn)  # type: ignore[arg-type]
    # SharedConnection creates the file empty before SQLite opens it.
    path.touch()
    assert not migrate_with_backup._database_exists(conn)  # type: ignore[arg-type]
    sqlite3.connect(path).execute("CREATE TABLE t (x)").connection.close()
    assert migrate_with_backup._database_exists(conn)  # type: ignore[arg-type]
    conn.settings_dict = {"NAME": ":memory:"}
    assert migrate_with_backup._database_exists(conn)  # type: ignore[arg-type]


def test_end_to_end_against_a_database_file(tmp_path: Path) -> None:
    """Run the command as the migrate service does, three times."""
    env = {
        **os.environ,
        "NETRECON_DATA_DIR": str(tmp_path),
        "NETRECON_COMMIT_ID": "0123abc",
        "NETRECON_INITIAL_ADMIN_PASSWORD": "",
        "NETRECON_INITIAL_ADMIN_PASSWORD_FILE": "",
    }

    def manage(*args: str) -> str:
        result = subprocess.run(
            [sys.executable, "manage.py", *args], cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=True
        )
        return result.stdout

    assert "No database yet" in manage("migrate_with_backup")
    assert (tmp_path / "netrecon.sqlite3").exists()
    assert "No migrations pending" in manage("migrate_with_backup")
    manage("migrate", "inventory", "zero")
    assert "Backed up the database" in manage("migrate_with_backup")
    [backup] = (tmp_path / "backups").iterdir()
    assert backup.name.endswith("-0123abc.sqlite3")
