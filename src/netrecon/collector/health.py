"""Health checks on what the app can see from the database and the data directory.

The admin's Health page shows them, and ``manage.py healthcheck`` prints them for
``install.py --check``, which adds the checks only the host can make (the
service, the containers, the collector's addresses and the web port).

Each check is ok, failed, or pending: pending means the stack has only just
started and the check can't pass yet, such as a source that hasn't had time to
run once since the collector started.
"""

import stat
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from netrecon.collector import runner
from netrecon.collector.scheduler import OVERRUN_GRACE, Job
from netrecon.collector.sources import arp_scan, ipv6_sweep, neigh
from netrecon.core.management.commands.ensure_superuser import DEFAULT_USERNAME
from netrecon.inventory.models import AddressSighting, CollectorHeartbeat, Device, Event, ScanRun

# The collector updates its heartbeat at least every MAX_SLEEP (30s) seconds.
HEARTBEAT_MAX_AGE = timedelta(minutes=2)
# Slack for slow starts and slow runs, on top of each source's interval and timeout.
SLACK = timedelta(minutes=1)
# How far back a collector error counts: Events can't be acknowledged in the admin yet.
RECENT_ERRORS = timedelta(hours=1)
# The data directory's and the database files' modes and group (PLAN.md section 3).
DATA_DIR_MODE = 0o2770
DATABASE_FILE_MODE = 0o660
APP_GID = 10001


class Status(StrEnum):
    OK = "ok"
    PENDING = "pending"
    FAILED = "failed"


@dataclass(frozen=True)
class Check:
    name: str
    status: Status
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Source:
    name: str
    interval: timedelta
    timeout: timedelta


def sources() -> list[Source]:
    """The collector's sources, with the intervals and timeouts runner.py gives them."""
    return [
        Source(neigh.SOURCE, settings.NETRECON_NEIGH_INTERVAL, timedelta(seconds=runner.NEIGH_TIMEOUT)),
        Source(arp_scan.SOURCE, settings.NETRECON_ARP_SCAN_INTERVAL, timedelta(seconds=runner.ARP_SCAN_TIMEOUT)),
        Source(ipv6_sweep.SOURCE, settings.NETRECON_IPV6_SWEEP_INTERVAL, timedelta(seconds=runner.IPV6_SWEEP_TIMEOUT)),
    ]


def _ago(then: datetime, now: datetime) -> str:
    seconds = max(0, round((now - then).total_seconds()))
    if seconds < 120:
        return f"{seconds}s ago"
    if seconds < 7200:
        return f"{seconds // 60} min ago"
    return f"{seconds // 3600} h ago"


def check_migrations() -> Check:
    name = "Database"
    try:
        executor = MigrationExecutor(connection)
        unapplied = executor.migration_plan(executor.loader.graph.leaf_nodes())
    except DatabaseError as error:
        return Check(name, Status.FAILED, f"Database error: {error}")
    if unapplied:
        names = ", ".join(f"{migration.app_label}.{migration.name}" for migration, _ in unapplied)
        return Check(name, Status.FAILED, f"Unapplied migrations: {names}")
    return Check(name, Status.OK, "Answers, with every migration applied")


def check_files(data_dir: Path, database: Path, gid: int = APP_GID) -> Check:
    """The data directory is setgid and group-writable, and so are the database files, so every container
    can write to them."""
    name = "Database files"
    problems: list[str] = []
    paths = [(data_dir, DATA_DIR_MODE)]
    paths += [(database.with_name(database.name + suffix), DATABASE_FILE_MODE) for suffix in ("", "-wal", "-shm")]
    for path, wanted in paths:
        try:
            info = path.stat()
        except FileNotFoundError:
            if path in (data_dir, database):
                problems.append(f"{path} is missing")
            continue
        mode = stat.S_IMODE(info.st_mode)
        if mode != wanted:
            problems.append(f"{path} has mode {mode:04o}, not {wanted:04o}")
        if info.st_gid != gid:
            problems.append(f"{path} has group {info.st_gid}, not {gid}")
    if problems:
        return Check(name, Status.FAILED, "; ".join(problems))
    return Check(name, Status.OK, f"Group-writable, in {data_dir}")


def check_admin_user() -> Check:
    name = "Admin user"
    user = get_user_model().objects.filter(username=DEFAULT_USERNAME).first()
    if user is None:
        return Check(name, Status.FAILED, f"There's no {DEFAULT_USERNAME} user")
    if not (user.is_active and user.is_staff and user.is_superuser):
        return Check(name, Status.FAILED, f"{DEFAULT_USERNAME} isn't an active superuser")
    return Check(name, Status.OK, f"{DEFAULT_USERNAME} exists")


def check_heartbeat(heartbeat: CollectorHeartbeat | None, now: datetime) -> Check:
    name = "Collector"
    if heartbeat is None:
        return Check(name, Status.PENDING, "Hasn't started yet")
    if now - heartbeat.last_alive > HEARTBEAT_MAX_AGE:
        return Check(name, Status.FAILED, f"Last alive {_ago(heartbeat.last_alive, now)}")
    started = f", started {_ago(heartbeat.started, now)}" if heartbeat.started else ""
    return Check(name, Status.OK, f"Alive {_ago(heartbeat.last_alive, now)}{started}")


def check_source(source: Source, heartbeat: CollectorHeartbeat | None, now: datetime) -> Check:
    """The source's latest run since the collector started succeeded, recently enough."""
    name = f"Source {source.name}"
    runs = ScanRun.objects.filter(source=source.name)
    stuck_since = now - source.timeout - timedelta(seconds=OVERRUN_GRACE) - SLACK
    stuck = runs.filter(status=ScanRun.Status.RUNNING, started__lt=stuck_since).order_by("started").first()
    if stuck is not None:
        return Check(name, Status.FAILED, f"A run has been going since {_ago(stuck.started, now)}")
    latest = runs.exclude(status=ScanRun.Status.RUNNING).order_by("-started").first()
    started = heartbeat.started if heartbeat else None
    if latest is None or (started is not None and latest.started < started):
        # The first run comes within the scheduler's jitter of the collector starting.
        if started is None or now < started + source.interval * Job.jitter + source.timeout + SLACK:
            return Check(name, Status.PENDING, "Hasn't run yet")
        return Check(name, Status.FAILED, f"Hasn't run since the collector started {_ago(started, now)}")
    if latest.status == ScanRun.Status.FAILED:
        return Check(name, Status.FAILED, f"Last run, {_ago(latest.started, now)}, failed: {latest.error}")
    finished = latest.finished or latest.started
    if now - finished > 2 * source.interval + source.timeout + SLACK:
        return Check(name, Status.FAILED, f"Last ran {_ago(finished, now)}, but runs every {source.interval}")
    return Check(name, Status.OK, f"Last ran {_ago(finished, now)}, with {latest.observation_count} observations")


def check_errors(now: datetime) -> Check:
    name = "Collector errors"
    errors = Event.objects.filter(kind=Event.Kind.COLLECTOR_ERROR, created__gte=now - RECENT_ERRORS)
    latest = errors.order_by("-created").first()
    if latest is None:
        return Check(name, Status.OK, "None in the last hour")
    count = errors.count()
    return Check(name, Status.FAILED, f"{count} in the last hour; the latest: {latest.detail}")


def check_sightings(pending: bool) -> Check:
    """Some devices have been seen over both IPv4 and IPv6."""
    name = "Devices"
    devices = Device.objects.count()
    families = {
        family: set(
            AddressSighting.objects.filter(family=family).values_list("interface__device", flat=True).distinct()
        )
        for family in AddressSighting.Family
    }
    ipv4, ipv6 = families[AddressSighting.Family.IPV4], families[AddressSighting.Family.IPV6]
    detail = f"{devices} devices: {len(ipv4)} seen over IPv4, {len(ipv6)} over IPv6, {len(ipv4 & ipv6)} over both"
    if ipv4 and ipv6:
        return Check(name, Status.OK, detail)
    return Check(name, Status.PENDING if pending else Status.FAILED, detail)


def run_checks(now: datetime | None = None) -> list[Check]:
    """Every check, in the order to show them."""
    now = now or timezone.now()
    checks = [check_migrations()]
    if checks[0].status != Status.OK:
        return checks
    database = Path(str(settings.DATABASES["default"]["NAME"]))
    heartbeat = CollectorHeartbeat.objects.filter(pk=1).first()
    checks += [
        check_files(Path(settings.NETRECON_DATA_DIR), database),
        check_admin_user(),
        check_heartbeat(heartbeat, now),
    ]
    source_checks = [check_source(source, heartbeat, now) for source in sources()]
    checks += source_checks
    checks.append(check_errors(now))
    checks.append(check_sightings(pending=any(check.status == Status.PENDING for check in source_checks)))
    return checks


def overall(checks: list[Check]) -> Status:
    """Failed if any check failed, else pending if any is, else ok."""
    statuses = {check.status for check in checks}
    for status in (Status.FAILED, Status.PENDING):
        if status in statuses:
            return status
    return Status.OK
