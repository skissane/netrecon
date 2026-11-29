"""Management command: migrate_with_backup.

The migrate service runs this on every ``up`` (PLAN.md section 9):

1. If the database file doesn't exist yet, there's nothing to back up.
2. Otherwise, if any migration is unapplied (what ``migrate --check`` reports),
   copy the database with ``VACUUM INTO`` to
   ``<data dir>/backups/pre-migrate-<UTC timestamp>-<commit>.sqlite3`` and
   delete all but the five newest such backups.
3. Run ``migrate --noinput``, then ``ensure_superuser``.

To roll back an upgrade, put the previous image back and copy the newest
backup over the database (README.md has the steps).
"""

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, override

from django.conf import settings
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connection
from django.db.backends.base.base import BaseDatabaseWrapper
from django.db.backends.sqlite3.creation import DatabaseCreation
from django.db.migrations.executor import MigrationExecutor

BACKUPS_KEPT = 5
BACKUP_PREFIX = "pre-migrate-"
BACKUP_SUFFIX = ".sqlite3"


class Command(BaseCommand):
    help = "Back up the database if migrations are pending, then migrate and ensure the superuser exists."

    database_existed = True

    @override
    def execute(self, *args: Any, **options: Any) -> str | None:
        # Before the system checks, which connect to the database and so create it.
        self.database_existed = _database_exists(connection)
        return super().execute(*args, **options)

    @override
    def handle(self, *args: Any, **options: Any) -> None:
        if not self.database_existed:
            self.stdout.write("No database yet, so nothing to back up.")
        elif _has_pending_migrations(connection):
            path = backup(connection, backups_dir(), settings.NETRECON_COMMIT_ID, datetime.now(UTC))
            self.stdout.write(f"Backed up the database to {path}.")
            for old in prune(backups_dir()):
                self.stdout.write(f"Deleted old backup {old}.")
        else:
            self.stdout.write("No migrations pending, so no backup needed.")
        call_command("migrate", interactive=False, stdout=self.stdout, stderr=self.stderr)
        call_command("ensure_superuser", stdout=self.stdout, stderr=self.stderr)


def backups_dir() -> Path:
    """Where backups go: /data/backups in the containers."""
    return Path(settings.NETRECON_DATA_DIR) / "backups"


def backup_name(commit: str, now: datetime) -> str:
    """The file name of a backup taken at ``now`` by the image built from ``commit``.

    The timestamp comes first, so the names sort oldest first.
    """
    timestamp = now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    # The commit comes from the environment; keep the name a plain file name.
    commit = re.sub(r"[^0-9A-Za-z]", "", commit) or "unknown"
    return f"{BACKUP_PREFIX}{timestamp}-{commit}{BACKUP_SUFFIX}"


def backup(conn: BaseDatabaseWrapper, directory: Path, commit: str, now: datetime) -> Path:
    """Copy the database into ``directory`` with ``VACUUM INTO``; return the copy's path."""
    directory.mkdir(mode=0o770, parents=True, exist_ok=True)
    path = directory / backup_name(commit, now)
    with conn.cursor() as cursor:
        # VACUUM INTO refuses to overwrite a file, so a name clash fails here.
        cursor.execute("VACUUM INTO %s", [str(path)])
    return path


def prune(directory: Path, keep: int = BACKUPS_KEPT) -> list[Path]:
    """Delete all but the ``keep`` newest backups in ``directory``; return the deleted paths.

    Only files named like a backup count, so anything else in the directory
    (such as a copy the operator made by hand) is left alone.
    """
    backups = sorted(directory.glob(f"{BACKUP_PREFIX}*{BACKUP_SUFFIX}"), key=lambda path: path.name)
    old = backups[: max(len(backups) - keep, 0)]
    for path in old:
        path.unlink()
    return old


def _database_exists(conn: BaseDatabaseWrapper) -> bool:
    """Whether the database file exists, checked before anything connects and creates it."""
    name = conn.settings_dict["NAME"]
    if DatabaseCreation.is_in_memory_db(name):
        return True
    path = Path(name)
    return path.exists() and path.stat().st_size > 0


def _has_pending_migrations(conn: BaseDatabaseWrapper) -> bool:
    """Whether ``migrate`` would apply anything, as ``migrate --check`` decides it."""
    executor = MigrationExecutor(conn)
    return bool(executor.migration_plan(executor.loader.graph.leaf_nodes()))
