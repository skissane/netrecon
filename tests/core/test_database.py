import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest
from django.conf import settings
from django.db.utils import ConnectionHandler
from pytest_django import DjangoDbBlocker

from netrecon.core.database import SharedConnection


@pytest.fixture
def container_umask() -> Iterator[None]:
    """The umask manage.py and wsgi.py set."""
    previous = os.umask(0o007)
    yield
    os.umask(previous)


def connect_and_write(path: Path) -> dict[str, int]:
    """Write to ``path`` with the configured database settings; the modes of its files while open."""
    connections = ConnectionHandler({"default": {**settings.DATABASES["default"], "NAME": path}})
    connection = connections["default"]
    try:
        with connection.cursor() as cursor:
            cursor.execute("CREATE TABLE IF NOT EXISTS t (x)")
        return {file.name: stat.S_IMODE(file.stat().st_mode) for file in path.parent.iterdir()}
    finally:
        connection.close()


@pytest.mark.usefixtures("container_umask")
def test_new_database_is_group_writable(tmp_path: Path, django_db_blocker: DjangoDbBlocker) -> None:
    with django_db_blocker.unblock():
        modes = connect_and_write(tmp_path / "db.sqlite3")
    assert modes == {"db.sqlite3": 0o660, "db.sqlite3-wal": 0o660, "db.sqlite3-shm": 0o660}


@pytest.mark.usefixtures("container_umask")
def test_existing_database_keeps_its_mode(tmp_path: Path, django_db_blocker: DjangoDbBlocker) -> None:
    path = tmp_path / "db.sqlite3"
    path.touch()
    path.chmod(0o600)
    with django_db_blocker.unblock():
        modes = connect_and_write(path)
    assert modes["db.sqlite3"] == 0o600


@pytest.mark.parametrize("name", [":memory:", "file::memory:?cache=shared"])
def test_in_memory_database_creates_no_file(name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    SharedConnection(name, uri=True).close()
    assert list(tmp_path.iterdir()) == []
