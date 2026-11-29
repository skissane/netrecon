"""A SQLite connection whose database file the containers can share.

SQLite creates a database file with mode 0644 less the umask, so no umask makes
it group-writable, and the -wal and -shm files take the database file's mode.
The containers share the database through a group (see compose/compose.yaml),
so create the file here, empty, before SQLite opens it.

This is a connection factory (the ``factory`` database option) rather than a
database backend of our own, because other code, such as pytest-django,
recognises SQLite by the name of Django's backend.
"""

import contextlib
import os
import sqlite3
from typing import Any


class SharedConnection(sqlite3.Connection):
    """Creates a missing database file with mode 0660 less the umask."""

    def __init__(self, database: str | os.PathLike[str], *args: Any, **kwargs: Any) -> None:
        name = os.fspath(database)
        # In-memory databases and URIs are for SQLite to interpret.
        if name != ":memory:" and not name.startswith("file:"):
            with contextlib.suppress(FileExistsError):
                os.close(os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o660))
        super().__init__(database, *args, **kwargs)
