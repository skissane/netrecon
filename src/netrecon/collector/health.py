"""Health checks on what the app can see from the database and the data directory.

The admin's Health page shows them, and ``manage.py healthcheck`` prints them for
``install.py --check``, which adds the checks only the host can make (the
service, the containers, the collector's addresses and the web port).

Each check is ok, failed, pending or a warning: pending means the stack has only just
started and the check can't pass yet, such as a source that hasn't had time to
run once since the collector started. A warning doesn't fail anything: it's worth a
look but either isn't a fault in netrecon, such as an Android device that's switched
off, or works now and will break soon without intervention, such as a login that's
about to expire.
"""

import functools
import stat
from collections.abc import Callable, Collection, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

import jwt
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from netrecon.cloudflare import api, dump, published
from netrecon.cloudflare import check as cf_check
from netrecon.cloudflare import deploy as cf_deploy
from netrecon.cloudflare import rest_api as cf_rest_api
from netrecon.cloudflare import service_tokens as cf_tokens
from netrecon.cloudflare import token_paths as cf_paths
from netrecon.collector import adb_server, oui, runner, sshkey
from netrecon.collector.scheduler import OVERRUN_GRACE, first_run_window
from netrecon.collector.sources import (
    activitywatch,
    adb,
    ai_usage,
    arp_scan,
    cast,
    fingerbank,
    ipv6_sweep,
    lockdownd,
    mdns,
    mld,
    neigh,
    netbios,
    passive,
    rdns,
    ssdp,
    ssh,
    tuya,
    wsd,
)
from netrecon.core import cf_access, version
from netrecon.core.durations import format_duration
from netrecon.core.management.commands.ensure_superuser import DEFAULT_USERNAME
from netrecon.core.models import PublishedApp
from netrecon.inventory.models import (
    ActivityWatchTarget,
    AdbTarget,
    AddressSighting,
    AiUsageSample,
    AiUsageTarget,
    CollectorHeartbeat,
    Device,
    Event,
    FingerbankCache,
    FingerbankState,
    Interface,
    ScanRequest,
    ScanRun,
    SourceSchedule,
    UpdateCheckState,
)

# Slack for slow starts and slow runs, on top of each source's interval and timeout.
SLACK = timedelta(minutes=1)
# How far back an unacknowledged collector error counts.
RECENT_ERRORS = timedelta(hours=1)
# The data directory's and the database files' modes and group (PLAN.md section 3).
DATA_DIR_MODE = 0o2770
DATABASE_FILE_MODE = 0o660
# Window events newer than this with no titles mean the GNOME extension isn't
# working; TITLE_GAP allows for windows that have none.
TITLE_WINDOW = timedelta(hours=1)
TITLE_GAP = timedelta(minutes=10)
# An AI CLI login that expires sooner than this needs a fresh login.
LOGIN_EXPIRY_WARNING = timedelta(days=3)
APP_GID = 10001
CLOUDFLARE = "Cloudflare Access"
CLOUDFLARE_UNVERIFIED = "skipped: could not verify Cloudflare configuration"
CLOUDFLARE_DEPLOY = "Cloudflare deploy"
CLOUDFLARE_REST_API = "Cloudflare REST API"
CLOUDFLARE_DNS_UNREAD = "can't read DNS or Access organization"


class Status(StrEnum):
    OK = "ok"
    WARNING = "warning"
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
    """The collector's sources, with the intervals and timeouts runner.py gives them; ActivityWatch,
    AI usage and adb only once a target is set up."""
    result = [
        Source(neigh.SOURCE, settings.NETRECON_NEIGH_INTERVAL, timedelta(seconds=runner.NEIGH_TIMEOUT)),
        Source(arp_scan.SOURCE, settings.NETRECON_ARP_SCAN_INTERVAL, timedelta(seconds=runner.ARP_SCAN_TIMEOUT)),
        Source(ipv6_sweep.SOURCE, settings.NETRECON_IPV6_SWEEP_INTERVAL, timedelta(seconds=runner.IPV6_SWEEP_TIMEOUT)),
        Source(mdns.SOURCE, settings.NETRECON_MDNS_INTERVAL, timedelta(seconds=runner.MDNS_TIMEOUT)),
        Source(ssdp.SOURCE, settings.NETRECON_SSDP_INTERVAL, timedelta(seconds=runner.SSDP_TIMEOUT)),
        Source(wsd.SOURCE, settings.NETRECON_WSD_INTERVAL, timedelta(seconds=runner.WSD_TIMEOUT)),
        Source(netbios.SOURCE, settings.NETRECON_NETBIOS_INTERVAL, timedelta(seconds=runner.NETBIOS_TIMEOUT)),
        Source(rdns.SOURCE, settings.NETRECON_RDNS_INTERVAL, timedelta(seconds=runner.RDNS_TIMEOUT)),
        Source(lockdownd.SOURCE, settings.NETRECON_LOCKDOWND_INTERVAL, timedelta(seconds=runner.LOCKDOWND_TIMEOUT)),
        Source(mld.SOURCE, settings.NETRECON_MLD_INTERVAL, timedelta(seconds=runner.MLD_TIMEOUT)),
        Source(ssh.SOURCE, settings.NETRECON_SSH_INTERVAL, timedelta(seconds=runner.SSH_TIMEOUT)),
        Source(tuya.SOURCE, settings.NETRECON_TUYA_INTERVAL, timedelta(seconds=runner.TUYA_TIMEOUT)),
        Source(cast.SOURCE, settings.NETRECON_CAST_INTERVAL, timedelta(seconds=runner.CAST_TIMEOUT)),
    ]
    if activitywatch.due_targets():
        result.append(Source(activitywatch.SOURCE, settings.NETRECON_AW_INTERVAL, timedelta(seconds=runner.AW_TIMEOUT)))
    if ai_usage.due_targets():
        result.append(
            Source(ai_usage.SOURCE, settings.NETRECON_AI_USAGE_INTERVAL, timedelta(seconds=runner.AI_USAGE_TIMEOUT))
        )
    if adb.due_targets():
        result.append(Source(adb.SOURCE, settings.NETRECON_ADB_INTERVAL, timedelta(seconds=runner.ADB_TIMEOUT)))
    if settings.NETRECON_PASSIVE_ENABLED:
        result.append(
            Source(
                passive.SOURCE,
                settings.NETRECON_PASSIVE_REPORT_INTERVAL,
                settings.NETRECON_PASSIVE_FLUSH_INTERVAL,
            )
        )
    return result


def _ago(then: datetime, now: datetime) -> str:
    return f"{format_duration(now - then, whole_seconds=True)} ago"


def _in_future(when: datetime, now: datetime) -> str:
    if when <= now:
        return "due now"
    return f"in {format_duration(when - now, whole_seconds=True)}"


def _format_utc_iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _minutes(delta: timedelta) -> int:
    return max(1, round(delta.total_seconds() / 60))


def check_migrations() -> Check:
    name = "Database"
    try:
        executor = MigrationExecutor(connection)
        unapplied = executor.migration_plan(executor.loader.graph.leaf_nodes())
    except DatabaseError as error:
        return Check(name, Status.FAILED, f"database error: {error}")
    if unapplied:
        names = ", ".join(f"{migration.app_label}.{migration.name}" for migration, _ in unapplied)
        return Check(name, Status.FAILED, f"unapplied migrations: {names}")
    return Check(name, Status.OK, "all migrations applied")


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
                problems.append(f"{path} not found")
            continue
        mode = stat.S_IMODE(info.st_mode)
        if mode != wanted:
            problems.append(f"{path}: mode {mode:04o}, expected {wanted:04o}")
        if info.st_gid != gid:
            problems.append(f"{path}: group {info.st_gid}, expected {gid}")
    if problems:
        return Check(name, Status.FAILED, "; ".join(problems))
    return Check(name, Status.OK, f"{data_dir}: modes and group OK")


def check_admin_user() -> Check:
    name = "Admin user"
    user = get_user_model().objects.filter(username=DEFAULT_USERNAME).first()
    if user is None:
        return Check(name, Status.FAILED, f"user {DEFAULT_USERNAME} not found")
    if not (user.is_active and user.is_staff and user.is_superuser):
        return Check(name, Status.FAILED, f"user {DEFAULT_USERNAME} is not an active superuser")
    return Check(name, Status.OK, f"user {DEFAULT_USERNAME} exists")


def cloudflare_checks() -> list[Check]:
    """netrecon's own Cloudflare drift check, then one for each enabled published app."""
    if not settings.NETRECON_CF_API_TOKEN:
        return [Check(CLOUDFLARE, Status.OK, "skipped (no API token)")]
    # Fetched at most once, and only if a check needs it.
    routes = functools.cache(_cloudflare_routes)
    tokens = functools.cache(_service_tokens)
    details = functools.cache(_route_details)
    apps = PublishedApp.objects.filter(enabled=True)
    deploys = [check_cloudflare_deploy(routes, tokens)] if cf_access.deploy_is_enabled() else []
    rest_apis = [check_cloudflare_rest_api(routes, tokens)] if cf_access.rest_api_is_enabled() else []
    published_apps = (check_published_app(app, routes, tokens, details) for app in apps)
    return [check_cloudflare(routes, details), *deploys, *rest_apis, *published_apps]


def _cloudflare_client() -> api.Client:
    """A client whose requests share a short budget, across all pages."""
    return api.Client(settings.NETRECON_CF_API_TOKEN, fetch=api.budgeted_fetch(5))


def _cloudflare_routes() -> api.JSONObject | None:
    """The Access applications and tunnels, or None if they can't be fetched."""
    try:
        return dump.fetch_routes(_cloudflare_client())
    except api.CloudflareError, OSError:
        # Never expose API error bodies or credentials in Health.
        return None


def _service_tokens(account_id: str) -> api.JSONObject | None:
    """The account's service tokens and Access organization, or None if they can't be fetched.

    The API token may not be allowed to.
    """
    client = _cloudflare_client()
    try:
        return {
            "service_tokens": dump.fetch_service_tokens(client, account_id),
            "organization": client.get(f"/accounts/{account_id}/access/organizations"),
        }
    except api.CloudflareError, OSError:
        return None


def _route_details(account_id: str) -> api.JSONObject | None:
    """The DNS records and Access organization, or None if they can't be fetched."""
    client = _cloudflare_client()
    try:
        zones = dump.fetch_zones(client, account_id)
        return {
            "organization": client.get(f"/accounts/{account_id}/access/organizations"),
            "dns_records": [record for zone in zones for record in zone["dns_records"]],
        }
    except api.CloudflareError, OSError:
        return None


def _route_drift(
    routes: api.JSONObject,
    fetch_details: Callable[[str], api.JSONObject | None],
    hostname: str,
    port: int,
    origin: str = "",
) -> list[str] | None:
    """Problems with the hostname's DNS record and the tunnel's Access team name, or None if they can't be read."""
    details = fetch_details(str(routes["account"]["id"]))
    if details is None:
        return None
    return cf_check.route_drift({**routes, **details}, hostname, port, origin)


def check_cloudflare(
    fetch_routes: Callable[[], api.JSONObject | None],
    fetch_details: Callable[[str], api.JSONObject | None],
) -> Check:
    hosts = settings.NETRECON_PUBLIC_HOSTS
    aud = settings.NETRECON_CF_ACCESS_AUD
    user = get_user_model().objects.filter(username=DEFAULT_USERNAME).first()
    if not hosts or not aud or not user or not user.email.strip():
        return Check(CLOUDFLARE, Status.OK, "skipped: requires public hosts, Access AUD and netadmin email")
    routes = fetch_routes()
    if routes is None:
        return Check(CLOUDFLARE, Status.OK, CLOUDFLARE_UNVERIFIED)
    problems: list[str] = []
    unknown = []
    unread = False
    port = settings.NETRECON_WEB_PORT
    for host in hosts:
        drift, known = cf_check.access_drift(routes, host, [user.email], port, aud=aud)
        route = _route_drift(routes, fetch_details, host, port)
        unread = unread or route is None
        problems.extend(f"{host}: {problem}" for problem in [*drift, *(route or [])])
        if not known:
            unknown.append(host)
    if problems:
        return Check(CLOUDFLARE, Status.FAILED, "; ".join(problems))
    if unread:
        return Check(CLOUDFLARE, Status.WARNING, CLOUDFLARE_DNS_UNREAD)
    if unknown:
        return Check(CLOUDFLARE, Status.OK, f"skipped policy evaluation for {', '.join(unknown)}: unsupported rules")
    return Check(CLOUDFLARE, Status.OK, "Access AUD, netadmin policy, tunnel routes and DNS match")


def check_cloudflare_deploy(
    fetch_routes: Callable[[], api.JSONObject | None],
    fetch_tokens: Callable[[str], api.JSONObject | None],
    now: datetime | None = None,
) -> Check:
    """Whether the deploy application lets in only trusted service tokens, none expiring soon or disabled when idle."""
    path = ServicePath(cf_deploy.PATH, "deploy", "--deploy")
    aud, client_ids = settings.NETRECON_CF_DEPLOY_AUD, settings.NETRECON_CF_DEPLOY_CLIENT_IDS
    return _check_service_path(CLOUDFLARE_DEPLOY, path, fetch_routes, fetch_tokens, aud, client_ids, now)


def check_cloudflare_rest_api(
    fetch_routes: Callable[[], api.JSONObject | None],
    fetch_tokens: Callable[[str], api.JSONObject | None],
    now: datetime | None = None,
) -> Check:
    """Whether the REST API application lets in only trusted service tokens, none expiring soon or disabled when idle.

    Its policy for netrecon's users is ``netrecon-cf check``'s to judge.
    """
    path = ServicePath(cf_rest_api.PATH, "REST API", "--rest-api", identities=True)
    aud, client_ids = settings.NETRECON_CF_REST_API_AUD, settings.NETRECON_CF_REST_API_CLIENT_IDS
    return _check_service_path(CLOUDFLARE_REST_API, path, fetch_routes, fetch_tokens, aud, client_ids, now)


@dataclass(frozen=True)
class ServicePath:
    """One of netrecon's own paths with an Access application for service tokens."""

    path: str
    label: str
    # netrecon-cf apply's flag that sets it up.
    flag: str
    # Whether the application lets in people too.
    identities: bool = False


def _check_service_path(
    name: str,
    service: ServicePath,
    fetch_routes: Callable[[], api.JSONObject | None],
    fetch_tokens: Callable[[str], api.JSONObject | None],
    aud: str,
    client_ids: Collection[str],
    now: datetime | None,
) -> Check:
    """Whether netrecon's application for ``service`` lets in only trusted tokens, none expiring soon or disabled."""
    routes = fetch_routes()
    if routes is None:
        return Check(name, Status.OK, CLOUDFLARE_UNVERIFIED)
    label = service.label
    hosts = [host for host in settings.NETRECON_PUBLIC_HOSTS if cf_paths.app_aud(routes, host, service.path) == aud]
    if len(hosts) != 1:
        return Check(name, Status.FAILED, f"expected one {label} application with the {label} AUD")
    host = hosts[0]
    tokens = fetch_tokens(str(routes["account"]["id"]))
    config = routes if tokens is None else {**routes, **tokens}
    current = now or timezone.now()
    found = cf_paths.trusted_drift(
        config,
        host,
        service.path,
        label=label,
        aud=aud,
        client_ids=client_ids,
        identities=service.identities,
        now=current,
    )
    if found.problems:
        return Check(name, Status.FAILED, f"{host}: {'; '.join(found.problems)}")
    if tokens is None:
        return Check(name, Status.WARNING, f"{host}: can't list service tokens")
    warnings = []
    if found.expiring:
        notes = "; ".join(cf_tokens.expiry_note(token, current) for token in found.expiring)
        warnings.append(f"{notes}; run netrecon-cf apply {service.flag}")
    if cleanup := cf_tokens.cleanup_note(config):
        warnings.append(cleanup)
    if warnings:
        return Check(name, Status.WARNING, "; ".join(warnings))
    return Check(name, Status.OK, f"{cf_paths.domain(host, service.path)}: service auth for trusted tokens only")


def check_published_app(
    app: PublishedApp,
    fetch_routes: Callable[[], api.JSONObject | None],
    fetch_tokens: Callable[[str], api.JSONObject | None],
    fetch_details: Callable[[str], api.JSONObject | None],
    now: datetime | None = None,
) -> Check:
    """Whether Access lets the app's users and service tokens in, and the tunnel and DNS route to it."""
    name = f"Published app {app.name}"
    if app.hostname in settings.NETRECON_PUBLIC_HOSTS:
        return Check(name, Status.FAILED, f"{app.hostname} is netrecon's own hostname")
    routes = fetch_routes()
    if routes is None:
        return Check(name, Status.OK, CLOUDFLARE_UNVERIFIED)
    target = app.as_app()
    paths = [path.path for path in target.paths]
    problems, known = cf_check.access_drift(
        routes,
        app.hostname,
        app.emails,
        app.port,
        aud=app.aud or None,
        origin=app.origin,
        tunnel_access=True,
        paths=paths,
    )
    route = _route_drift(routes, fetch_details, app.hostname, app.port, app.origin)
    problems += route or []
    access_app = cf_check.check_access_app(routes, app.hostname)[1]
    warnings = [] if route is not None else [CLOUDFLARE_DNS_UNREAD]
    if access_app is not None and (target.all_tokens or cf_tokens.service_auth_policies(access_app)):
        token_problems, token_warnings = _published_app_tokens(
            target, routes, access_app, fetch_tokens, now or timezone.now()
        )
        problems += token_problems
        warnings += token_warnings
    if problems:
        return Check(name, Status.FAILED, f"{app.hostname}: {'; '.join(problems)}")
    if warnings:
        return Check(name, Status.WARNING, f"{app.hostname}: {'; '.join(warnings)}")
    if not known:
        return Check(name, Status.OK, f"skipped policy evaluation for {app.hostname}: unsupported rules")
    return Check(name, Status.OK, f"{app.hostname}: Access policies, tunnel route and DNS match")


def _published_app_tokens(
    app: published.App,
    routes: api.JSONObject,
    access_app: Mapping[str, Any],
    fetch_tokens: Callable[[str], api.JSONObject | None],
    now: datetime,
) -> tuple[list[str], list[str]]:
    """Problems with the app's Service Auth policies and tokens, and warnings, such as tokens expiring soon.

    Each service token path's application lets in only its own tokens.
    """
    tokens = fetch_tokens(str(routes["account"]["id"]))
    config = routes if tokens is None else {**routes, **tokens}
    found = cf_tokens.app_drift(config, access_app, app.service_tokens, now)
    problems = list(found.problems)
    expiring = {token.id: token for token in found.expiring}
    for path in app.paths:
        on_path = cf_paths.drift(config, app.hostname, path.path, path.tokens, aud=path.aud or None, now=now)
        problems += [f"{path.path}: {problem}" for problem in on_path.problems]
        expiring |= {token.id: token for token in on_path.expiring}
    warnings = []
    if tokens is None:
        warnings.append("can't list service tokens")
    if expiring:
        notes = "; ".join(cf_tokens.expiry_note(token, now) for token in expiring.values())
        warnings.append(f"{notes}; run netrecon-cf apply")
    if app.all_tokens and (cleanup := cf_tokens.cleanup_note(config)):
        warnings.append(cleanup)
    return problems, warnings


def check_oui(path: Path | None) -> Check:
    name = "OUI database"
    if path is None:
        return Check(name, Status.FAILED, "NETRECON_OUI_FILE not set")
    if not path.is_file():
        return Check(name, Status.FAILED, f"{path} not found")
    entries = len(oui.load_cached(path))
    if not entries:
        return Check(name, Status.FAILED, f"{path}: no entries")
    return Check(name, Status.OK, f"{path}: {entries} entries")


def check_heartbeat(heartbeat: CollectorHeartbeat | None, now: datetime) -> Check:
    name = "Collector"
    if heartbeat is None:
        return Check(name, Status.PENDING, "not started yet")
    if not heartbeat.is_fresh(now):
        return Check(name, Status.FAILED, f"last heartbeat {_ago(heartbeat.last_alive, now)}")
    started = f"; started {_ago(heartbeat.started, now)}" if heartbeat.started else ""
    return Check(name, Status.OK, f"last heartbeat {_ago(heartbeat.last_alive, now)}{started}")


def check_host(heartbeat: CollectorHeartbeat | None) -> Check:
    name = "This machine"
    macs = settings.NETRECON_HOST_MACS
    if not macs:
        return Check(name, Status.FAILED, "NETRECON_HOST_MACS not set")
    devices = sorted(set(Interface.objects.filter(mac__in=macs).values_list("device_id", flat=True)))
    if not devices:
        if heartbeat is None:
            return Check(name, Status.PENDING, "collector not started yet")
        return Check(name, Status.FAILED, "no device for NETRECON_HOST_MACS")
    if len(devices) > 1:
        return Check(name, Status.FAILED, f"NETRECON_HOST_MACS on {len(devices)} devices: {devices}")
    return Check(name, Status.OK, f"device {devices[0]}")


def check_source(source: Source, heartbeat: CollectorHeartbeat | None, now: datetime) -> Check:
    """The source's latest run since the collector started succeeded, recently enough."""
    name = f"Source {source.name}"
    runs = ScanRun.objects.filter(source=source.name)
    stuck_since = now - source.timeout - timedelta(seconds=OVERRUN_GRACE) - SLACK
    stuck = runs.filter(status=ScanRun.Status.RUNNING, started__lt=stuck_since).order_by("started").first()
    if stuck is not None:
        return Check(name, Status.FAILED, f"run stuck for {format_duration(now - stuck.started, whole_seconds=True)}")
    latest = runs.exclude(status=ScanRun.Status.RUNNING).order_by("-started").first()
    started = heartbeat.started if heartbeat else None
    if latest is None or (started is not None and latest.started < started):
        # The first run comes within the scheduler's first-run window of the collector starting.
        window = timedelta(seconds=first_run_window(source.interval.total_seconds()))
        if started is None or now < started + window + source.timeout + SLACK:
            return Check(name, Status.PENDING, "no run yet")
        return Check(name, Status.FAILED, f"no run since the collector started {_ago(started, now)}")
    duration = latest.duration(now)
    duration_suffix = f", {format_duration(duration)}" if duration is not None else ""
    duration_paren = f" ({format_duration(duration)})" if duration is not None else ""
    if latest.status == ScanRun.Status.FAILED:
        return Check(
            name,
            Status.FAILED,
            f"last run failed ({_ago(latest.started, now)}{duration_suffix}): {latest.error}",
        )
    finished = latest.finished or latest.started
    if now - finished > 2 * source.interval + source.timeout + SLACK:
        return Check(
            name,
            Status.FAILED,
            f"last run {_ago(finished, now)}{duration_paren}; interval {format_duration(source.interval)}",
        )
    return Check(
        name,
        Status.OK,
        f"last run {_ago(finished, now)}{duration_paren}, {latest.observation_count} observations",
    )


def check_fingerbank(key_file: Path, now: datetime) -> Check:
    """Whether the optional Fingerbank API key is configured and the last lookup worked."""
    name = "Fingerbank"
    try:
        key = fingerbank.read_api_key(key_file)
    except OSError as error:
        return Check(name, Status.FAILED, f"could not read API key: {error}")
    if key is None:
        return Check(name, Status.OK, "not configured (no API key)")
    state = FingerbankState.objects.filter(pk=1).first()
    if state is None or state.last_lookup_at is None:
        return Check(name, Status.OK, "API key set; no lookups yet")
    if state.rate_limited_until is not None and state.rate_limited_until > now:
        # Clears itself when the cooldown ends.
        return Check(name, Status.OK, f"API key set; rate limited for {_minutes(state.rate_limited_until - now)} min")
    if state.last_status in (FingerbankState.Status.AUTH_ERROR, FingerbankState.Status.ERROR):
        detail = f"API key set; last lookup failed ({_ago(state.last_lookup_at, now)})"
        if state.last_error:
            detail = f"{detail}: {state.last_error}"
        return Check(name, Status.FAILED, detail)
    cached = FingerbankCache.objects.filter(status=FingerbankCache.Status.OK).count()
    return Check(name, Status.OK, f"API key set; last lookup {_ago(state.last_lookup_at, now)} OK ({cached} cached)")


def check_update(heartbeat: CollectorHeartbeat | None, now: datetime) -> Check:
    """Whether a newer published netrecon image is available, and the check is running.

    A failed check against GitHub or GHCR is shown but doesn't fail: only a
    check that stopped running does."""
    name = "Version"
    current_sha = version.running_sha().strip().lower()
    if not current_sha:
        return Check(name, Status.OK, "unknown commit")
    short = version.short_sha(current_sha)
    interval = settings.NETRECON_UPDATE_CHECK_INTERVAL
    timeout = timedelta(seconds=runner.UPDATE_CHECK_TIMEOUT)
    state = UpdateCheckState.objects.filter(pk=1, running_sha=current_sha).first()
    if state is None or state.attempted_at is None:
        started = heartbeat.started if heartbeat else None
        window = timedelta(seconds=first_run_window(interval.total_seconds()))
        if started is None or now < started + window + timeout + SLACK:
            return Check(name, Status.PENDING, f"{short}; not checked yet")
        return Check(name, Status.FAILED, f"{short}; no check since the collector started {_ago(started, now)}")

    match state.status:
        case UpdateCheckState.Status.UP_TO_DATE:
            detail = f"{short} up to date"
        case UpdateCheckState.Status.UPDATE_AVAILABLE:
            detail = f"{short} -> {version.short_sha(state.target_sha)} available ({_commits(state.ahead_by)})"
        case UpdateCheckState.Status.IMAGE_PENDING:
            detail = f"{short}; {_commits(state.ahead_by)} behind, image not published"
        case UpdateCheckState.Status.DIVERGED:
            detail = f"{short} not on master"
        case _:
            detail = f"{short}; not checked yet"

    rate_limited = state.rate_limited_until is not None and state.rate_limited_until > now
    if rate_limited and state.rate_limited_until is not None:
        detail = f"{detail}; rate limited for {_minutes(state.rate_limited_until - now)} min"
    elif state.last_error:
        detail = f"{detail}; check failed {_ago(state.attempted_at, now)}: {state.last_error}"
    elif state.checked_at is not None:
        detail = f"{detail}; checked {_ago(state.checked_at, now)}"

    if not rate_limited and now - state.attempted_at > 2 * interval + timeout + SLACK:
        return Check(name, Status.FAILED, f"{detail}; interval {format_duration(interval)}")
    return Check(name, Status.OK, detail)


def _commits(count: int) -> str:
    return f"{count} commit" if count == 1 else f"{count} commits"


def check_client_key(name: str, path: Path) -> Check:
    """One of netrecon's private keys exists, readable only by the collector, with its public key beside it."""
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except FileNotFoundError:
        return Check(name, Status.PENDING, f"{path} not found")
    except OSError as error:
        return Check(name, Status.FAILED, f"{path}: {error.strerror or error}")
    if mode != sshkey.PRIVATE_MODE:
        return Check(name, Status.FAILED, f"{path}: mode {mode:04o}, expected {sshkey.PRIVATE_MODE:04o}")
    try:
        public = sshkey.read_public_key(path)
    except OSError as error:
        return Check(name, Status.FAILED, f"{sshkey.public_key_path(path)}: {error.strerror or error}")
    if public is None:
        return Check(name, Status.FAILED, f"{sshkey.public_key_path(path)} not found")
    return Check(name, Status.OK, f"{path}: OK")


def check_activitywatch_target(target: ActivityWatchTarget, now: datetime) -> Check:
    """The target's last pull worked, and its recent window events have titles."""
    name = f"ActivityWatch {target.os_user}@{target.device}"
    if target.last_attempt_at is None:
        return Check(name, Status.PENDING, "no pull yet")
    if target.last_error and target.last_error != activitywatch.NOT_LISTENING:
        return Check(
            name, Status.FAILED, f"last pull failed ({_ago(target.last_attempt_at, now)}): {target.last_error}"
        )
    parts = []
    if target.last_error:
        parts.append(f"port {target.port} {target.last_error} ({_ago(target.last_attempt_at, now)})")
    if target.last_success_at is not None:
        parts.append(f"last pull {_ago(target.last_success_at, now)}")
    if target.last_window_at is not None:
        parts.append(f"last window event {_ago(target.last_window_at, now)}")
        titled = target.last_titled_window_at
        if now - target.last_window_at <= TITLE_WINDOW and (
            titled is None or target.last_window_at - titled > TITLE_GAP
        ):
            since = f" since {_ago(titled, now)}" if titled is not None else ""
            return Check(name, Status.FAILED, f"window titles empty{since}; extension not loaded?")
    return Check(name, Status.OK, "; ".join(parts))


def check_ai_usage_target(target: AiUsageTarget, now: datetime) -> Check:
    """The target's last poll worked and its login hasn't expired; a warning if it's about to."""
    name = f"AI usage {target}"
    if target.last_attempt_at is None:
        return Check(name, Status.PENDING, "no poll yet")
    if target.last_error:
        return Check(
            name, Status.FAILED, f"last poll failed ({_ago(target.last_attempt_at, now)}): {target.last_error}"
        )
    parts = []
    if target.last_success_at is not None:
        parts.append(f"last poll {_ago(target.last_success_at, now)}")
    sample = AiUsageSample.objects.filter(target=target).order_by("-taken_at", "-pk").first()
    if sample is not None:
        if sample.cli_version:
            parts.append(sample.cli_version)
        expires = sample.login_expires_at
        if expires is not None:
            if expires <= now:
                return Check(name, Status.FAILED, "login expired")
            if expires - now < LOGIN_EXPIRY_WARNING:
                return Check(name, Status.WARNING, f"login expires {_in_future(expires, now)}")
            parts.append(f"login expires {_in_future(expires, now)}")
    return Check(name, Status.OK, "; ".join(parts))


def check_adb_target(target: AdbTarget, now: datetime) -> Check:
    """netrecon's adb connection works; a warning once it has failed as often as a source may."""
    name = f"adb {target.device}"
    if target.last_attempt_at is None:
        return Check(name, Status.PENDING, "no check yet")
    if not target.last_error:
        return Check(name, Status.OK, f"last check {_ago(target.last_attempt_at, now)}")
    detail = f"last check failed ({_ago(target.last_attempt_at, now)}): {target.last_error}"
    if target.last_success_at is not None:
        detail = f"{detail}; last OK {_ago(target.last_success_at, now)}"
    failing = target.consecutive_failures >= settings.NETRECON_SOURCE_FAILURE_THRESHOLD
    return Check(name, Status.WARNING if failing else Status.OK, detail)


def check_errors(now: datetime) -> Check:
    name = "Collector errors"
    errors = Event.objects.filter(
        kind=Event.Kind.COLLECTOR_ERROR,
        acknowledged=False,
        created__gte=now - RECENT_ERRORS,
    )
    latest = errors.order_by("-created").first()
    if latest is None:
        return Check(name, Status.OK, "none in the last hour")
    count = errors.count()
    return Check(name, Status.FAILED, f"{count} in the last hour; latest: {latest.detail}")


def check_sightings(pending: bool) -> Check:
    """Some devices have been seen over both IPv4 and IPv6."""
    name = "Devices"
    devices = Device.objects.count()
    families = {
        family: set(
            AddressSighting.objects.filter(interface__is_self=False, family=family)
            .values_list("interface__device", flat=True)
            .distinct()
        )
        for family in AddressSighting.Family
    }
    ipv4, ipv6 = families[AddressSighting.Family.IPV4], families[AddressSighting.Family.IPV6]
    detail = f"{devices} devices; seen over IPv4: {len(ipv4)}, IPv6: {len(ipv6)}, both: {len(ipv4 & ipv6)}"
    if ipv4 and ipv6:
        return Check(name, Status.OK, detail)
    return Check(name, Status.PENDING if pending else Status.FAILED, detail)


def check_cf_access_jwks() -> Check:
    """When Cloudflare Access login is enabled, the team's JWKS is reachable and has keys."""
    name = "Cloudflare Access JWKS"
    url = cf_access.jwks_url(settings.NETRECON_CF_ACCESS_TEAM_DOMAIN)
    try:
        count = cf_access.fetch_jwks_key_count()
    except jwt.PyJWTError as error:
        return Check(name, Status.FAILED, f"{url}: {error}")
    if not count:
        return Check(name, Status.FAILED, f"{url}: no signing keys")
    noun = "key" if count == 1 else "keys"
    return Check(name, Status.OK, f"{url}: {count} signing {noun}")


def check_cf_access_user() -> Check:
    """When Cloudflare Access login is enabled, netadmin has an email address no other user has."""
    name = "Cloudflare Access user"
    users = get_user_model().objects
    admin = users.filter(username=DEFAULT_USERNAME).first()
    if admin is None:
        return Check(name, Status.FAILED, f"user {DEFAULT_USERNAME} not found")
    if not admin.email:
        return Check(name, Status.FAILED, f"user {DEFAULT_USERNAME} has no email")
    if users.filter(email__iexact=admin.email).exclude(pk=admin.pk).exists():
        return Check(name, Status.FAILED, f"{admin.email}: also on another user")
    return Check(name, Status.OK, f"{admin.email}: user {DEFAULT_USERNAME}")


def run_checks(now: datetime | None = None, *, cloudflare: bool = True) -> list[Check]:
    """Every check, in the order to show them; ``cloudflare=False`` leaves out the Cloudflare drift checks."""
    now = now or timezone.now()
    checks = [check_migrations()]
    if checks[0].status != Status.OK:
        return checks
    database = Path(str(settings.DATABASES["default"]["NAME"]))
    heartbeat = CollectorHeartbeat.objects.filter(pk=1).first()
    checks += [
        check_files(Path(settings.NETRECON_DATA_DIR), database),
        check_admin_user(),
        *(cloudflare_checks() if cloudflare else []),
        check_oui(settings.NETRECON_OUI_FILE),
        check_heartbeat(heartbeat, now),
        check_host(heartbeat),
    ]
    source_checks = [check_source(source, heartbeat, now) for source in sources()]
    checks += source_checks
    checks.append(check_fingerbank(settings.NETRECON_FINGERBANK_API_KEY_FILE, now))
    checks.append(check_update(heartbeat, now))
    targets = list(ActivityWatchTarget.objects.select_related("device").filter(enabled=True).order_by("pk"))
    ai_targets = list(AiUsageTarget.objects.select_related("device").filter(enabled=True).order_by("pk"))
    if targets or ai_targets:
        checks.append(check_client_key("SSH client key", settings.NETRECON_SSH_CLIENT_KEY_FILE))
    checks += [check_activitywatch_target(target, now) for target in targets]
    checks += [check_ai_usage_target(target, now) for target in ai_targets]
    adb_targets = adb.due_targets()
    if adb_targets:
        checks.append(check_client_key("adb key", adb_server.key_path(settings.NETRECON_ADB_HOME)))
    checks += [check_adb_target(target, now) for target in adb_targets]
    checks.append(check_errors(now))
    checks.append(check_sightings(pending=any(check.status == Status.PENDING for check in source_checks)))
    if cf_access.is_enabled():
        checks.append(check_cf_access_jwks())
        checks.append(check_cf_access_user())
    return checks


def overall(checks: list[Check]) -> Status:
    """Failed if any check failed, else pending if any is, else a warning if any is, else ok."""
    statuses = {check.status for check in checks}
    for status in (Status.FAILED, Status.PENDING, Status.WARNING):
        if status in statuses:
            return status
    return Status.OK


@dataclass(frozen=True)
class SourceStatusRow:
    source: str
    state: str
    state_label: str
    backoff_label: str
    last_run_id: int | None
    last_run_status_label: str
    last_run_time: datetime | None
    last_run_time_iso: str
    last_run_ago: str
    last_run_error: str
    duration_label: str
    next_run: datetime | None
    next_run_iso: str
    next_run_label: str
    can_run_now: bool


def _state(sched: SourceSchedule, queued: bool, collector_alive: bool) -> tuple[str, str]:
    if not collector_alive:
        return "stopped", "Collector down"
    if sched.running:
        return "running", "Running"
    if queued:
        return "queued", "Queued"
    if sched.consecutive_failures > 1:
        return "backing_off", f"Backing off ({sched.consecutive_failures} failures)"
    return "idle", "Idle"


def _last_duration_label(sched: SourceSchedule, state: str, now: datetime) -> str:
    last = sched.last_run
    if state == "running" and not sched.continuous and (last is None or last.status != ScanRun.Status.RUNNING):
        # The job has started but hasn't written its ScanRun yet.
        return f"{format_duration(now - sched.started_at)} (running)" if sched.started_at is not None else "—"
    return last.duration_label(now) if last is not None else "—"


def _schedule_row(sched: SourceSchedule, *, queued: bool, collector_alive: bool, now: datetime) -> SourceStatusRow:
    state, state_label = _state(sched, queued, collector_alive)
    waiting = state in ("idle", "backing_off") and not sched.continuous
    next_due = sched.next_due if waiting else None
    last = sched.last_run
    last_run_at = (last.finished or last.started) if last is not None else None
    return SourceStatusRow(
        source=sched.source,
        state=state,
        state_label=state_label,
        backoff_label=format_duration(timedelta(seconds=sched.backoff_seconds)) if state == "backing_off" else "",
        last_run_id=last.pk if last is not None else None,
        last_run_status_label=str(last.get_status_display()) if last is not None else "",
        last_run_time=last_run_at,
        last_run_time_iso=_format_utc_iso(last_run_at) if last_run_at is not None else "",
        last_run_ago=_ago(last_run_at, now) if last_run_at is not None else "",
        last_run_error=last.error if last is not None else "",
        duration_label=_last_duration_label(sched, state, now),
        next_run=next_due,
        next_run_iso=_format_utc_iso(next_due) if next_due is not None else "",
        next_run_label=_in_future(next_due, now) if next_due is not None else "—",
        can_run_now=waiting,
    )


def source_schedule_rows(
    now: datetime | None = None, *, collector_alive: bool = True, source: str | None = None
) -> list[SourceStatusRow]:
    """Display rows for every scheduled source (or just `source`), from SourceSchedule.

    While the collector is down the stored state is stale, so no source is shown
    as running, queued or due, and none can be run."""
    now = now or timezone.now()
    schedules = SourceSchedule.objects.select_related("last_run").order_by("source")
    requests = ScanRequest.objects.filter(handled__isnull=True, target="")
    if source is not None:
        schedules = schedules.filter(source=source)
        requests = requests.filter(source=source)
    queued_sources = set(requests.values_list("source", flat=True))
    return [
        _schedule_row(sched, queued=sched.source in queued_sources, collector_alive=collector_alive, now=now)
        for sched in schedules
    ]
