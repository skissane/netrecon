import json
import os
from datetime import timedelta
from io import StringIO
from pathlib import Path

import jwt
import pytest
from django.contrib.auth.models import User
from django.core.management import CommandError, call_command
from django.test import Client
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.cloudflare import api
from netrecon.collector import health, runner, sshkey
from netrecon.collector.health import Check, Source, Status
from netrecon.collector.sources import activitywatch, fingerbank
from netrecon.core import cf_access
from netrecon.core.models import PublishedApp
from netrecon.inventory.models import (
    ActivityWatchTarget,
    AdbTarget,
    AiUsageSample,
    AiUsageTarget,
    CollectorHeartbeat,
    Event,
    FingerbankCache,
    FingerbankState,
    ScanRequest,
    ScanRun,
    SourceSchedule,
    UpdateCheckState,
)
from tests.cloudflare.fake_api import TOKEN, FakeAPI
from tests.collector.test_runner import SUBNETS
from tests.fixtures import FIXTURES
from tests.inventory.factories import T0, make_interface, make_sighting

SOURCE = Source("arp-scan", timedelta(minutes=5), timedelta(minutes=2))


def heartbeat(
    *, started: timedelta | None = timedelta(minutes=-30), alive: timedelta = timedelta(0)
) -> CollectorHeartbeat:
    return CollectorHeartbeat.objects.create(
        pk=1, last_alive=T0 + alive, started=None if started is None else T0 + started
    )


def scan_run(started: timedelta, status: ScanRun.Status = ScanRun.Status.OK, **fields: object) -> ScanRun:
    finished = None if status == ScanRun.Status.RUNNING else T0 + started + timedelta(seconds=5)
    return ScanRun.objects.create(source=SOURCE.name, started=T0 + started, finished=finished, status=status, **fields)


@pytest.mark.django_db
def test_migrations() -> None:
    assert health.check_migrations().status == Status.OK


def test_files(tmp_path: Path) -> None:
    gid = os.getgid()
    database = tmp_path / "netrecon.sqlite3"
    tmp_path.chmod(0o2770)
    database.touch(0o660)
    database.chmod(0o660)
    assert health.check_files(tmp_path, database, gid).status == Status.OK

    wal = tmp_path / "netrecon.sqlite3-wal"
    wal.touch()
    wal.chmod(0o640)
    check = health.check_files(tmp_path, database, gid)
    assert check.status == Status.FAILED
    assert check.detail == f"{wal}: mode 0640, expected 0660"

    check = health.check_files(tmp_path, tmp_path / "missing.sqlite3", gid + 1)
    assert check.status == Status.FAILED
    assert f"{tmp_path}: group {gid}, expected {gid + 1}" in check.detail
    assert f"{tmp_path / 'missing.sqlite3'} not found" in check.detail


@pytest.mark.django_db
def test_admin_user() -> None:
    assert health.check_admin_user().status == Status.FAILED
    user = User.objects.create_user(username="netadmin")
    assert health.check_admin_user().detail == "user netadmin is not an active superuser"
    user.is_staff = user.is_superuser = True
    user.save()
    assert health.check_admin_user() == Check("Admin user", Status.OK, "user netadmin exists")


def test_oui(tmp_path: Path) -> None:
    assert health.check_oui(None) == Check("OUI database", Status.FAILED, "NETRECON_OUI_FILE not set")
    missing = tmp_path / "missing.txt"
    assert health.check_oui(missing) == Check("OUI database", Status.FAILED, f"{missing} not found")
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    assert health.check_oui(empty) == Check("OUI database", Status.FAILED, f"{empty}: no entries")
    fixture = FIXTURES / "ieee_oui.txt"
    assert health.check_oui(fixture) == Check("OUI database", Status.OK, f"{fixture}: 5 entries")


@pytest.mark.django_db
def test_heartbeat() -> None:
    assert health.check_heartbeat(None, T0).status == Status.PENDING
    beat = heartbeat(alive=timedelta(seconds=-10))
    assert health.check_heartbeat(beat, T0) == Check("Collector", Status.OK, "last heartbeat 10s ago; started 30m ago")
    assert health.check_heartbeat(beat, T0 + timedelta(minutes=3)).status == Status.FAILED


@pytest.mark.django_db
def test_host(settings: Settings) -> None:
    settings.NETRECON_HOST_MACS = frozenset()
    assert health.check_host(None) == Check("This machine", Status.FAILED, "NETRECON_HOST_MACS not set")
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01", "02:00:5e:00:00:02"})
    assert health.check_host(None).status == Status.PENDING
    beat = heartbeat()
    assert health.check_host(beat) == Check("This machine", Status.FAILED, "no device for NETRECON_HOST_MACS")
    host = make_interface("02:00:5e:00:00:01")
    assert health.check_host(beat) == Check("This machine", Status.OK, f"device {host.device_id}")
    other = make_interface("02:00:5e:00:00:02")
    assert health.check_host(beat) == Check(
        "This machine", Status.FAILED, f"NETRECON_HOST_MACS on 2 devices: {[host.device_id, other.device_id]}"
    )


@pytest.mark.django_db
def test_source_ok() -> None:
    beat = heartbeat()
    scan_run(timedelta(minutes=-10), ScanRun.Status.FAILED)
    scan_run(timedelta(minutes=-5), observation_count=12)
    check = health.check_source(SOURCE, beat, T0)
    assert check == Check("Source arp-scan", Status.OK, "last run 4m 55s ago (5s), 12 observations")
    # A run in progress doesn't count, unless it's stuck.
    scan_run(timedelta(seconds=-10), ScanRun.Status.RUNNING)
    assert health.check_source(SOURCE, beat, T0).status == Status.OK


@pytest.mark.django_db
def test_source_failed() -> None:
    beat = heartbeat()
    scan_run(timedelta(minutes=-1), ScanRun.Status.FAILED, error="arp-scan isn't installed")
    check = health.check_source(SOURCE, beat, T0)
    assert check.status == Status.FAILED
    assert check.detail == "last run failed (1m ago, 5s): arp-scan isn't installed"


@pytest.mark.django_db
def test_source_stale() -> None:
    beat = heartbeat(started=timedelta(hours=-1))
    scan_run(timedelta(minutes=-20))
    check = health.check_source(SOURCE, beat, T0)
    assert check.status == Status.FAILED
    assert check.detail == "last run 19m 55s ago (5s); interval 5m"


@pytest.mark.django_db
def test_source_stuck() -> None:
    beat = heartbeat()
    scan_run(timedelta(minutes=-10), ScanRun.Status.RUNNING)
    check = health.check_source(SOURCE, beat, T0)
    assert check == Check("Source arp-scan", Status.FAILED, "run stuck for 10m")


@pytest.mark.django_db
def test_source_after_a_restart() -> None:
    # A run from before the collector started doesn't count.
    scan_run(timedelta(hours=-2))
    beat = heartbeat(started=timedelta(seconds=-20))
    assert health.check_source(SOURCE, beat, T0) == Check("Source arp-scan", Status.PENDING, "no run yet")
    # By the interval's jitter, the timeout and a minute's slack, it should have run.
    later = T0 + timedelta(minutes=3, seconds=30)
    check = health.check_source(SOURCE, beat, later)
    assert check.status == Status.FAILED
    assert check.detail == "no run since the collector started 3m 50s ago"


@pytest.mark.django_db
def test_source_with_a_long_interval_after_a_restart() -> None:
    # A tenth of 30 minutes would be 3 minutes; the first run comes within 30 seconds instead.
    source = Source("ssdp", timedelta(minutes=30), timedelta(minutes=1))
    beat = heartbeat(started=timedelta(0))
    assert health.check_source(source, beat, T0 + timedelta(minutes=2, seconds=29)).status == Status.PENDING
    assert health.check_source(source, beat, T0 + timedelta(minutes=2, seconds=31)).status == Status.FAILED


@pytest.mark.django_db
def test_source_before_the_collector_starts() -> None:
    assert health.check_source(SOURCE, None, T0).status == Status.PENDING


@pytest.mark.django_db
def test_errors() -> None:
    Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, detail="old", created=T0 - timedelta(hours=2))
    Event.objects.create(
        kind=Event.Kind.COLLECTOR_ERROR, detail="ack", created=T0 - timedelta(minutes=2), acknowledged=True
    )
    Event.objects.create(kind=Event.Kind.NEW_INTERFACE, created=T0)
    assert health.check_errors(T0).status == Status.OK
    Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, detail="first", created=T0 - timedelta(minutes=5))
    Event.objects.create(kind=Event.Kind.COLLECTOR_ERROR, detail="second", created=T0 - timedelta(minutes=1))
    assert health.check_errors(T0) == Check("Collector errors", Status.FAILED, "2 in the last hour; latest: second")


@pytest.mark.django_db
def test_sightings() -> None:
    assert health.check_sightings(pending=True).status == Status.PENDING
    assert health.check_sightings(pending=False).status == Status.FAILED
    both = make_interface("02:00:5e:00:00:01")
    make_sighting(both, "192.0.2.10")
    make_sighting(both, "fe80::1")
    make_sighting(make_interface("02:00:5e:00:00:02"), "192.0.2.11")
    check = health.check_sightings(pending=False)
    assert check == Check("Devices", Status.OK, "2 devices; seen over IPv4: 2, IPv6: 1, both: 1")


@pytest.mark.django_db
def test_sightings_ignores_self_interfaces() -> None:
    host = make_interface("02:00:5e:00:00:01", is_self=True)
    make_sighting(host, "192.0.2.10")
    make_sighting(host, "2001:db8:0:1::10")
    check = health.check_sightings(pending=True)
    assert check == Check("Devices", Status.PENDING, "1 devices; seen over IPv4: 0, IPv6: 0, both: 0")
    assert health.check_sightings(pending=False).status == Status.FAILED


def test_overall() -> None:
    ok, warning, pending, failed = (Check("x", status, "") for status in Status)
    assert health.overall([ok, ok]) == Status.OK
    assert health.overall([ok, warning]) == Status.WARNING
    assert health.overall([warning, pending]) == Status.PENDING
    assert health.overall([pending, failed, ok]) == Status.FAILED


@pytest.mark.django_db
def test_sources_follow_settings(settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    assert {"activitywatch", "ai_usage", "adb"}.isdisjoint(source.name for source in health.sources())
    device = make_interface().device
    ActivityWatchTarget.objects.create(device=device, os_user="alice", api_key="k")
    AiUsageTarget.objects.create(device=device, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE)
    AdbTarget.objects.create(device=device, transport=AdbTarget.Transport.TCP)
    settings.NETRECON_ARP_SCAN_INTERVAL = timedelta(minutes=7)
    settings.NETRECON_PASSIVE_ENABLED = True
    settings.NETRECON_PASSIVE_REPORT_INTERVAL = timedelta(minutes=6)
    settings.NETRECON_PASSIVE_FLUSH_INTERVAL = timedelta(seconds=15)
    sources = {source.name: source for source in health.sources()}
    periodic = {name: source.timeout.total_seconds() for name, source in sources.items() if name != "passive"}
    assert periodic == {
        job.name: job.timeout for job in runner.jobs() if job.name not in ("fingerbank", "update_check")
    }
    assert sources["arp-scan"].interval == timedelta(minutes=7)
    assert sources["passive"] == Source("passive", timedelta(minutes=6), timedelta(seconds=15))

    settings.NETRECON_PASSIVE_ENABLED = False
    assert "passive" not in {source.name for source in health.sources()}


@pytest.mark.django_db
def test_run_checks() -> None:
    checks = health.run_checks(T0)
    names = [check.name for check in checks]
    assert names == [
        "Database",
        "Database files",
        "Admin user",
        "Cloudflare Access",
        "OUI database",
        "Collector",
        "This machine",
        "Source neigh",
        "Source arp-scan",
        "Source ipv6_sweep",
        "Source mdns",
        "Source ssdp",
        "Source wsd",
        "Source netbios",
        "Source rdns",
        "Source lockdownd",
        "Source mld",
        "Source ssh",
        "Source tuya",
        "Source cast",
        "Source passive",
        "Fingerbank",
        "Version",
        "Collector errors",
        "Devices",
    ]
    # Nothing has run, so the sources and devices are waiting.
    assert checks[-1].status == Status.PENDING
    assert "Cloudflare Access" not in [check.name for check in health.run_checks(T0, cloudflare=False)]


@pytest.mark.django_db
def test_check_cf_access_jwks(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "0123456789abcdef"
    url = "https://example.cloudflareaccess.com/cdn-cgi/access/certs"

    monkeypatch.setattr(cf_access, "fetch_jwks_key_count", lambda: 2)
    assert health.check_cf_access_jwks() == Check("Cloudflare Access JWKS", Status.OK, f"{url}: 2 signing keys")

    monkeypatch.setattr(cf_access, "fetch_jwks_key_count", lambda: 1)
    assert health.check_cf_access_jwks() == Check("Cloudflare Access JWKS", Status.OK, f"{url}: 1 signing key")

    monkeypatch.setattr(cf_access, "fetch_jwks_key_count", lambda: 0)
    assert health.check_cf_access_jwks() == Check("Cloudflare Access JWKS", Status.FAILED, f"{url}: no signing keys")

    def fail() -> int:
        raise jwt.PyJWKClientConnectionError("timed out")

    monkeypatch.setattr(cf_access, "fetch_jwks_key_count", fail)
    check = health.check_cf_access_jwks()
    assert check.status == Status.FAILED
    assert "timed out" in check.detail


@pytest.mark.django_db
def test_check_cf_access_user() -> None:
    name = "Cloudflare Access user"
    assert health.check_cf_access_user() == Check(name, Status.FAILED, "user netadmin not found")

    netadmin = User.objects.create_superuser(username="netadmin", password="x")
    assert health.check_cf_access_user() == Check(name, Status.FAILED, "user netadmin has no email")

    netadmin.email = "admin@example.com"
    netadmin.save()
    assert health.check_cf_access_user() == Check(name, Status.OK, "admin@example.com: user netadmin")

    User.objects.create_user(username="other", email="Admin@Example.com")
    assert health.check_cf_access_user() == Check(name, Status.FAILED, "admin@example.com: also on another user")


@pytest.mark.django_db
def test_run_checks_includes_cf_access_when_enabled(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    settings.NETRECON_CF_ACCESS_TEAM_DOMAIN = "https://example.cloudflareaccess.com"
    settings.NETRECON_CF_ACCESS_AUD = "0123456789abcdef"
    monkeypatch.setattr(cf_access, "fetch_jwks_key_count", lambda: 2)
    names = [check.name for check in health.run_checks(T0)]
    assert "Cloudflare Access JWKS" in names
    assert "Cloudflare Access user" in names


@pytest.mark.django_db
def test_check_fingerbank(tmp_path: Path) -> None:
    key_file = tmp_path / "fingerbank_api_key"
    # No key configured -> OK (optional feature).
    check = health.check_fingerbank(key_file, T0)
    assert check == Check("Fingerbank", Status.OK, "not configured (no API key)")

    # Key configured, no lookups yet -> OK.
    fingerbank.write_api_key(key_file, "test-fingerbank-key-1234")
    check = health.check_fingerbank(key_file, T0)
    assert check == Check("Fingerbank", Status.OK, "API key set; no lookups yet")

    # Successful lookup with cached entry -> OK.
    FingerbankCache.objects.create(
        dhcp_fingerprint="1,3,6",
        vendor_class="",
        status=FingerbankCache.Status.OK,
        device_name="Linux",
        fetched_at=T0 - timedelta(minutes=5),
    )
    state = FingerbankState.objects.create(
        pk=1,
        last_lookup_at=T0 - timedelta(minutes=5),
        last_status=FingerbankState.Status.OK,
    )
    check = health.check_fingerbank(key_file, T0)
    assert check.status == Status.OK
    assert "1 cached" in check.detail

    # Rate limited -> OK: the cooldown clears it.
    state.rate_limited_until = T0 + timedelta(minutes=30)
    state.last_status = FingerbankState.Status.RATE_LIMITED
    state.save()
    check = health.check_fingerbank(key_file, T0)
    assert check == Check("Fingerbank", Status.OK, "API key set; rate limited for 30 min")

    # Auth error -> FAILED.
    state.rate_limited_until = None
    state.last_status = FingerbankState.Status.AUTH_ERROR
    state.last_error = "HTTP 401 authentication failed"
    state.save()
    check = health.check_fingerbank(key_file, T0)
    assert check.status == Status.FAILED
    assert "HTTP 401 authentication failed" in check.detail


@pytest.mark.django_db
def test_run_checks_stops_at_the_database(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health, "check_migrations", lambda: Check("Database", Status.FAILED, "Unapplied"))
    assert [check.name for check in health.run_checks(T0)] == ["Database"]


@pytest.mark.django_db
def test_command(monkeypatch: pytest.MonkeyPatch) -> None:
    checks = [Check("Database", Status.OK, "Fine"), Check("Collector", Status.PENDING, "Hasn't started yet")]
    monkeypatch.setattr(health, "run_checks", lambda *, cloudflare: checks)
    out = StringIO()
    call_command("healthcheck", "--json", stdout=out)
    assert json.loads(out.getvalue()) == [
        {"name": "Database", "status": "ok", "detail": "Fine"},
        {"name": "Collector", "status": "pending", "detail": "Hasn't started yet"},
    ]
    out = StringIO()
    with pytest.raises(CommandError, match="pending"):
        call_command("healthcheck", stdout=out)
    assert out.getvalue().splitlines() == ["OK       Database: Fine", "PENDING  Collector: Hasn't started yet"]


@pytest.mark.django_db
def test_command_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    checks = [Check("Database", Status.OK, "Fine"), Check("adb TV", Status.WARNING, "Off")]
    monkeypatch.setattr(health, "run_checks", lambda *, cloudflare: checks)
    out = StringIO()
    call_command("healthcheck", stdout=out)
    assert out.getvalue().splitlines() == ["OK       Database: Fine", "WARNING  adb TV: Off"]


@pytest.mark.django_db
def test_command_skips_cloudflare(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []

    def run_checks(*, cloudflare: bool) -> list[Check]:
        seen.append(cloudflare)
        return [Check("Database", Status.OK, "Fine")]

    monkeypatch.setattr(health, "run_checks", run_checks)
    call_command("healthcheck", stdout=StringIO())
    monkeypatch.setenv("NETRECON_HEALTHCHECK_SKIP_CLOUDFLARE", "1")
    call_command("healthcheck", stdout=StringIO())
    assert seen == [True, False]


@pytest.mark.django_db
def test_health_page(client: Client, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health, "run_checks", lambda: [Check("Source neigh", Status.FAILED, "It <broke>")])
    assert client.get("/admin/health/").status_code == 302
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    content = client.get("/admin/health/").content.decode()
    assert "Some checks failed." in content
    assert "It &lt;broke&gt;" in content
    assert 'href="/admin/health/"' in client.get("/admin/").content.decode()

    monkeypatch.setattr(health, "run_checks", lambda: [Check("adb TV", Status.WARNING, "Off")])
    content = client.get("/admin/health/").content.decode()
    assert "No checks failed, but some have warnings." in content
    assert "icon-alert.svg" in content


@pytest.mark.django_db
def test_record_start() -> None:
    runner.record_start()
    beat = CollectorHeartbeat.objects.get()
    assert beat.started == beat.last_alive


@pytest.mark.django_db
def test_source_schedule_rows_and_health_page(client: Client) -> None:
    idle_run = ScanRun.objects.create(
        source="arp-scan",
        started=T0 - timedelta(minutes=2),
        finished=T0 - timedelta(minutes=2) + timedelta(seconds=3.4),
        status=ScanRun.Status.OK,
        observation_count=5,
    )
    passive_run = ScanRun.objects.create(
        source="passive",
        started=T0 - timedelta(minutes=5),
        finished=T0,
        status=ScanRun.Status.OK,
        observation_count=20,
    )
    SourceSchedule.objects.create(
        source="arp-scan",
        interval=timedelta(minutes=5),
        running=False,
        next_due=T0 + timedelta(minutes=3),
        last_run=idle_run,
        updated_at=T0,
    )
    SourceSchedule.objects.create(
        source="mdns",
        interval=timedelta(minutes=10),
        running=True,
        started_at=T0 - timedelta(seconds=12),
        next_due=None,
        updated_at=T0,
    )
    SourceSchedule.objects.create(
        source="ssdp",
        interval=timedelta(minutes=10),
        running=False,
        next_due=T0 + timedelta(minutes=20),
        consecutive_failures=3,
        backoff_seconds=2400.0,
        updated_at=T0,
    )
    SourceSchedule.objects.create(
        source="wsd",
        interval=timedelta(minutes=10),
        running=False,
        next_due=T0 + timedelta(minutes=5),
        updated_at=T0,
    )
    ScanRequest.objects.create(source="wsd", requested_by="netadmin", created=T0)
    SourceSchedule.objects.create(
        source="passive",
        interval=timedelta(minutes=1),
        continuous=True,
        running=True,
        started_at=T0 - timedelta(hours=1),
        next_due=None,
        last_run=passive_run,
        updated_at=T0,
    )

    rows = {row.source: row for row in health.source_schedule_rows(T0)}
    assert (
        rows["arp-scan"].state,
        rows["arp-scan"].duration_label,
        rows["arp-scan"].next_run_label,
        rows["arp-scan"].can_run_now,
    ) == (
        "idle",
        "3.4s",
        "in 3m",
        True,
    )
    assert (rows["mdns"].state, rows["mdns"].duration_label, rows["mdns"].next_run_label, rows["mdns"].can_run_now) == (
        "running",
        "12s (running)",
        "—",
        False,
    )
    assert (rows["ssdp"].state, rows["ssdp"].backoff_label, rows["ssdp"].can_run_now) == (
        "backing_off",
        "40m",
        True,
    )
    assert (rows["wsd"].state, rows["wsd"].can_run_now) == ("queued", False)
    assert (
        rows["passive"].state,
        rows["passive"].duration_label,
        rows["passive"].next_run_label,
        rows["passive"].can_run_now,
    ) == (
        "running",
        "5m",
        "—",
        False,
    )

    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    CollectorHeartbeat.objects.create(pk=1, last_alive=timezone.now(), started=timezone.now())
    content = client.get("/admin/health/").content.decode()
    assert "Sources" in content
    assert "Run all" in content
    assert "/admin/health/run/arp-scan/" in content
    assert "/admin/health/run/passive/" not in content
    assert "3.4s" in content
    assert "Backing off (3 failures)" in content

    # With the collector down, the stored state is stale: nothing is running, queued or due.
    CollectorHeartbeat.objects.filter(pk=1).update(last_alive=timezone.now() - timedelta(minutes=10))
    content = client.get("/admin/health/").content.decode()
    assert "Collector down" in content
    assert "Run now" not in content
    assert "Run all" not in content
    down = {row.source: row for row in health.source_schedule_rows(T0, collector_alive=False)}
    assert {row.state for row in down.values()} == {"stopped"}
    assert {row.next_run_label for row in down.values()} == {"—"}
    assert not any(row.can_run_now or row.backoff_label for row in down.values())


@pytest.mark.django_db
def test_health_page_skips_schedule_queries_on_unapplied_migrations(
    client: Client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(health, "run_checks", lambda: [Check("Database", Status.FAILED, "unapplied migrations")])

    def fail_if_called(*args: object, **kwargs: object) -> list[health.SourceStatusRow]:
        raise AssertionError("source_schedule_rows should not be called when migrations are unapplied")

    monkeypatch.setattr(health, "source_schedule_rows", fail_if_called)
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))
    response = client.get("/admin/health/")
    assert response.status_code == 200
    assert "unapplied migrations" in response.content.decode()


@pytest.mark.django_db
def test_run_source_now_and_run_all_endpoints(client: Client) -> None:
    SourceSchedule.objects.create(
        source="arp-scan", interval=timedelta(minutes=5), running=False, next_due=T0, updated_at=T0
    )
    SourceSchedule.objects.create(
        source="neigh", interval=timedelta(minutes=1), running=False, next_due=T0, updated_at=T0
    )
    SourceSchedule.objects.create(
        source="mdns", interval=timedelta(minutes=10), running=True, next_due=None, updated_at=T0
    )
    SourceSchedule.objects.create(
        source="passive", interval=timedelta(minutes=1), continuous=True, running=True, next_due=None, updated_at=T0
    )

    # Unauthenticated requests redirect to login.
    assert client.post("/admin/health/run/arp-scan/").status_code == 302
    assert "/admin/login/" in client.post("/admin/health/run/arp-scan/")["Location"]
    assert client.post("/admin/health/run-all/").status_code == 302
    assert not ScanRequest.objects.exists()

    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))

    # Nothing is queued while the collector is down.
    beat = CollectorHeartbeat.objects.create(pk=1, last_alive=timezone.now() - timedelta(minutes=10))
    assert "Collector down" in client.post("/admin/health/run/arp-scan/", follow=True).content.decode()
    assert "Collector down" in client.post("/admin/health/run-all/", follow=True).content.decode()
    assert not ScanRequest.objects.exists()
    beat.last_alive = timezone.now()
    beat.save()

    # GET is rejected with 405.
    assert client.get("/admin/health/run/arp-scan/").status_code == 405
    assert client.get("/admin/health/run-all/").status_code == 405

    # Unknown, continuous, and running sources do not create ScanRequests.
    resp = client.post("/admin/health/run/unknown/", follow=True)
    assert "Unknown source: unknown" in resp.content.decode()
    resp = client.post("/admin/health/run/passive/", follow=True)
    assert "Continuous source: passive" in resp.content.decode()
    resp = client.post("/admin/health/run/mdns/", follow=True)
    assert "Already running: mdns" in resp.content.decode()
    assert not ScanRequest.objects.exists()

    # Idle source creates one ScanRequest with requested_by; repeat POST deduplicates.
    resp = client.post("/admin/health/run/arp-scan/", follow=True)
    assert "Queued arp-scan" in resp.content.decode()
    req = ScanRequest.objects.get()
    assert (req.source, req.target, req.requested_by, req.handled) == ("arp-scan", "", "netadmin", None)

    resp = client.post("/admin/health/run/arp-scan/", follow=True)
    assert "Already queued: arp-scan" in resp.content.decode()
    assert ScanRequest.objects.count() == 1

    # Run all queues only neigh (arp-scan already queued; mdns running; passive continuous).
    resp = client.post("/admin/health/run-all/", follow=True)
    assert "Queued 1 source" in resp.content.decode()
    assert set(ScanRequest.objects.values_list("source", flat=True)) == {"arp-scan", "neigh"}

    # Second run all sees nothing left to queue.
    resp = client.post("/admin/health/run-all/", follow=True)
    assert "Nothing to queue" in resp.content.decode()
    assert ScanRequest.objects.count() == 2


def test_check_ssh_client_key(tmp_path: Path) -> None:
    path = tmp_path / "ssh_client_key"
    check = health.check_client_key("SSH client key", path)
    assert (check.status, check.detail) == (Status.PENDING, f"{path} not found")
    sshkey.ensure_key(path)
    assert health.check_client_key("SSH client key", path) == Check("SSH client key", Status.OK, f"{path}: OK")
    path.chmod(0o640)
    assert health.check_client_key("SSH client key", path).detail == f"{path}: mode 0640, expected 0600"
    path.chmod(0o600)
    sshkey.public_key_path(path).unlink()
    assert health.check_client_key("SSH client key", path).detail == f"{path}.pub not found"


@pytest.mark.django_db
def test_check_activitywatch_target() -> None:
    device = make_interface().device
    device.friendly_name = "desk"
    target = ActivityWatchTarget(device=device, os_user="alice", api_key="k")
    name = "ActivityWatch alice@desk"
    assert health.check_activitywatch_target(target, T0) == Check(name, Status.PENDING, "no pull yet")

    target.last_attempt_at = T0 - timedelta(minutes=1)
    target.last_error = "host key mismatch (ssh-ed25519)"
    check = health.check_activitywatch_target(target, T0)
    assert (check.status, check.detail) == (Status.FAILED, "last pull failed (1m ago): host key mismatch (ssh-ed25519)")

    target.last_error = activitywatch.NOT_LISTENING
    check = health.check_activitywatch_target(target, T0)
    assert (check.status, check.detail) == (Status.OK, "port 5601 not listening (1m ago)")

    target.last_error = ""
    target.last_success_at = T0 - timedelta(minutes=1)
    target.last_window_at = T0 - timedelta(minutes=2)
    target.last_titled_window_at = T0 - timedelta(minutes=3)
    check = health.check_activitywatch_target(target, T0)
    assert (check.status, check.detail) == (Status.OK, "last pull 1m ago; last window event 2m ago")

    target.last_titled_window_at = T0 - timedelta(minutes=30)
    check = health.check_activitywatch_target(target, T0)
    assert (check.status, check.detail) == (Status.FAILED, "window titles empty since 30m ago; extension not loaded?")
    target.last_titled_window_at = None
    assert health.check_activitywatch_target(target, T0).detail == "window titles empty; extension not loaded?"

    # Old untitled windows don't count.
    target.last_window_at = T0 - timedelta(hours=2)
    assert health.check_activitywatch_target(target, T0).status == Status.OK


@pytest.mark.django_db
def test_run_checks_includes_activitywatch_targets(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    device = make_interface().device
    ActivityWatchTarget.objects.create(device=device, os_user="alice", api_key="k")
    ActivityWatchTarget.objects.create(device=device, os_user="bob", api_key="k", enabled=False)
    names = [check.name for check in health.run_checks(T0)]
    assert "Source activitywatch" in names
    assert "SSH client key" in names
    assert f"ActivityWatch alice@{device}" in names
    assert f"ActivityWatch bob@{device}" not in names


@pytest.mark.django_db
def test_check_ai_usage_target() -> None:
    device = make_interface().device
    device.friendly_name = "desk"
    device.save()
    target = AiUsageTarget.objects.create(device=device, os_user="alice", tool=AiUsageTarget.Tool.CLAUDE)
    name = "AI usage Claude Code alice@desk"
    assert health.check_ai_usage_target(target, T0) == Check(name, Status.PENDING, "no poll yet")

    target.last_attempt_at = T0 - timedelta(minutes=1)
    target.last_error = "auth failed"
    check = health.check_ai_usage_target(target, T0)
    assert (check.status, check.detail) == (Status.FAILED, "last poll failed (1m ago): auth failed")

    target.last_error = ""
    target.last_success_at = T0 - timedelta(minutes=1)
    assert health.check_ai_usage_target(target, T0) == Check(name, Status.OK, "last poll 1m ago")

    sample = AiUsageSample.objects.create(
        target=target, taken_at=T0, cli_version="2.1.300", login_expires_at=T0 + timedelta(days=10)
    )
    check = health.check_ai_usage_target(target, T0)
    assert (check.status, check.detail) == (Status.OK, "last poll 1m ago; 2.1.300; login expires in 10d")

    sample.login_expires_at = T0 + timedelta(days=2)
    sample.save()
    check = health.check_ai_usage_target(target, T0)
    assert (check.status, check.detail) == (Status.WARNING, "login expires in 2d")
    sample.login_expires_at = T0 - timedelta(minutes=5)
    sample.save()
    check = health.check_ai_usage_target(target, T0)
    assert (check.status, check.detail) == (Status.FAILED, "login expired")


@pytest.mark.django_db
def test_run_checks_includes_ai_usage_targets(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "ssh_client_key"
    device = make_interface().device
    AiUsageTarget.objects.create(device=device, os_user="alice", tool=AiUsageTarget.Tool.AGY)
    AiUsageTarget.objects.create(device=device, os_user="bob", tool=AiUsageTarget.Tool.AGY, enabled=False)
    names = [check.name for check in health.run_checks(T0)]
    assert "Source ai_usage" in names
    assert "SSH client key" in names
    assert f"AI usage Antigravity alice@{device}" in names
    assert f"AI usage Antigravity bob@{device}" not in names


@pytest.mark.django_db
def test_check_update(settings: Settings) -> None:
    sha_old = "1111111111111111111111111111111111111111"
    sha_new = "2222222222222222222222222222222222222222"
    settings.NETRECON_UPDATE_CHECK_INTERVAL = timedelta(hours=1)
    heartbeat = CollectorHeartbeat(pk=1, started=T0 - timedelta(minutes=1), last_alive=T0)

    settings.NETRECON_IMAGE = ""
    settings.NETRECON_COMMIT_ID = ""
    assert health.check_update(heartbeat, T0) == Check("Version", Status.OK, "unknown commit")

    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha_old}"
    assert health.check_update(heartbeat, T0) == Check("Version", Status.PENDING, "1111111; not checked yet")
    late = T0 + timedelta(hours=2)
    assert health.check_update(heartbeat, late) == Check(
        "Version", Status.FAILED, "1111111; no check since the collector started 2h 1m ago"
    )

    checked = T0 - timedelta(minutes=10)
    state = UpdateCheckState.objects.create(
        pk=1,
        status=UpdateCheckState.Status.UP_TO_DATE,
        running_sha=sha_old,
        target_sha=sha_old,
        checked_at=checked,
        attempted_at=checked,
    )
    assert health.check_update(heartbeat, T0) == Check("Version", Status.OK, "1111111 up to date; checked 10m ago")

    state.status = UpdateCheckState.Status.IMAGE_PENDING
    state.target_sha = sha_new
    state.ahead_by = 2
    state.save()
    assert health.check_update(heartbeat, T0) == Check(
        "Version", Status.OK, "1111111; 2 commits behind, image not published; checked 10m ago"
    )

    state.status = UpdateCheckState.Status.UPDATE_AVAILABLE
    state.image_available = True
    state.save()
    assert health.check_update(heartbeat, T0) == Check(
        "Version", Status.OK, "1111111 -> 2222222 available (2 commits); checked 10m ago"
    )

    # A failed check keeps the last good result and doesn't fail.
    state.attempted_at = T0 - timedelta(minutes=5)
    state.last_error = "timed out"
    state.save()
    assert health.check_update(heartbeat, T0) == Check(
        "Version", Status.OK, "1111111 -> 2222222 available (2 commits); check failed 5m ago: timed out"
    )

    state.rate_limited_until = T0 + timedelta(minutes=30)
    state.last_error = "HTTP 403 rate limited"
    state.save()
    assert health.check_update(heartbeat, T0) == Check(
        "Version", Status.OK, "1111111 -> 2222222 available (2 commits); rate limited for 30 min"
    )

    # Immediately after upgrading to sha_new, state for sha_old doesn't count.
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha_new}"
    assert health.check_update(heartbeat, T0) == Check("Version", Status.PENDING, "2222222; not checked yet")

    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha_old}"
    state.status = UpdateCheckState.Status.DIVERGED
    state.rate_limited_until = None
    state.last_error = ""
    state.save()
    assert health.check_update(heartbeat, T0) == Check("Version", Status.OK, "1111111 not on master; checked 10m ago")

    # A check that stopped running fails.
    assert health.check_update(heartbeat, T0 + timedelta(hours=3)) == Check(
        "Version", Status.FAILED, "1111111 not on master; checked 3h 10m ago; interval 1h"
    )


@pytest.mark.django_db
def test_health_page_update_banner(client: Client, settings: Settings) -> None:
    sha_old = "1111111111111111111111111111111111111111"
    sha_new = "2222222222222222222222222222222222222222"
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha_old}"
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))

    state = UpdateCheckState.objects.create(
        pk=1,
        status=UpdateCheckState.Status.IMAGE_PENDING,
        running_sha=sha_old,
        target_sha=sha_new,
        ahead_by=3,
        image_available=False,
        checked_at=timezone.now() - timedelta(minutes=5),
    )
    # Not shown while image is still pending on GHCR.
    assert "Update available" not in client.get("/admin/health/").content.decode()

    state.status = UpdateCheckState.Status.UPDATE_AVAILABLE
    state.image_available = True
    state.save()
    html = client.get("/admin/health/").content.decode()
    assert "Update available" in html
    assert "3 commits" in html
    assert f"https://github.com/skissane/netrecon/compare/{sha_old}...{sha_new}" in html

    # Not shown after upgrading to the target SHA.
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha_new}"
    assert "Update available" not in client.get("/admin/health/").content.decode()


@pytest.mark.django_db
def test_health_page_upgrade_button(client: Client, settings: Settings, tmp_path: Path) -> None:
    sha_old = "1111111111111111111111111111111111111111"
    sha_new = "2222222222222222222222222222222222222222"
    settings.NETRECON_IMAGE = f"ghcr.io/skissane/netrecon:sha-{sha_old}"
    client.force_login(User.objects.create_superuser(username="netadmin", password="x"))

    UpdateCheckState.objects.create(
        pk=1,
        status=UpdateCheckState.Status.UPDATE_AVAILABLE,
        running_sha=sha_old,
        target_sha=sha_new,
        ahead_by=2,
        image_available=True,
        checked_at=timezone.now() - timedelta(minutes=3),
    )

    # Unset NETRECON_UPGRADE_DIR: button hidden, no error message.
    settings.NETRECON_UPGRADE_DIR = None
    html = client.get("/admin/health/").content.decode()
    assert "/admin/upgrade/start/" not in html
    assert "Upgrade unavailable" not in html

    # Preflight fails: button hidden, terse reason shown.
    settings.NETRECON_UPGRADE_DIR = tmp_path
    status_path = tmp_path / "status.json"
    status_path.write_text(
        json.dumps(
            {
                "state": "idle",
                "from_sha": None,
                "to_sha": None,
                "started_at": None,
                "finished_at": None,
                "exit_code": None,
                "preflight": {
                    "ok": False,
                    "branch": "dev",
                    "dirty": False,
                    "head": sha_old,
                    "reason": "checkout is on branch 'dev'; must be on master",
                    "checked_at": timezone.now().isoformat(),
                },
            }
        ),
        encoding="utf-8",
    )
    html = client.get("/admin/health/").content.decode()
    assert "/admin/upgrade/start/" not in html
    assert "Upgrade unavailable: checkout is on branch &#x27;dev&#x27;; must be on master" in html

    # Preflight passes: POST Upgrade button shown.
    status_path.write_text(
        json.dumps(
            {
                "state": "idle",
                "from_sha": None,
                "to_sha": None,
                "started_at": None,
                "finished_at": None,
                "exit_code": None,
                "preflight": {
                    "ok": True,
                    "branch": "master",
                    "dirty": False,
                    "head": sha_old,
                    "reason": None,
                    "checked_at": timezone.now().isoformat(),
                },
            }
        ),
        encoding="utf-8",
    )
    html = client.get("/admin/health/").content.decode()
    assert 'action="/admin/upgrade/start/"' in html
    assert ">Upgrade</button>" in html

    # Active upgrade: button replaced with link to /admin/upgrade/.
    status_path.write_text(
        json.dumps(
            {
                "state": "running",
                "from_sha": sha_old,
                "to_sha": None,
                "started_at": timezone.now().isoformat(),
                "finished_at": None,
                "exit_code": None,
                "preflight": {
                    "ok": True,
                    "branch": "master",
                    "dirty": False,
                    "head": sha_old,
                    "reason": None,
                    "checked_at": timezone.now().isoformat(),
                },
            }
        ),
        encoding="utf-8",
    )
    html = client.get("/admin/health/").content.decode()
    assert "/admin/upgrade/start/" not in html
    assert 'href="/admin/upgrade/"' in html


def own_cloudflare_check() -> Check:
    return health.cloudflare_checks()[0]


@pytest.mark.django_db
def test_cloudflare_health(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAPI()

    def fetch(url: str, token: str, *, timeout: float) -> tuple[int, bytes]:
        assert 0 < timeout <= 5
        return fake(url, token)

    monkeypatch.setattr(api, "urllib_fetch", fetch)
    settings.NETRECON_CF_API_TOKEN = ""
    assert own_cloudflare_check().status == Status.OK
    settings.NETRECON_CF_API_TOKEN = TOKEN
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    settings.NETRECON_CF_ACCESS_AUD = "aaaa"
    settings.NETRECON_WEB_PORT = 8000
    assert "skipped" in own_cloudflare_check().detail
    assert not fake.requests
    user = User.objects.create(username="netadmin", email="Owner@example.com")
    policies = next(v for k, v in fake.responses.items() if k.endswith("/app-1/policies"))
    policies[0]["include"].append({"email": {"email": "partner@example.com"}})
    result = own_cloudflare_check()
    assert result.status == Status.OK
    assert result.detail == "Access AUD, netadmin policy, tunnel routes and DNS match"
    assert not any("/service_tokens" in path for path in fake.requests)
    assert len(fake.requests) == len(set(fake.requests))

    records = next(v for k, v in fake.responses.items() if k.endswith("/dns_records"))
    records[1]["proxied"] = False
    result = own_cloudflare_check()
    assert result == Check("Cloudflare Access", Status.FAILED, "netrecon.example.com: record is not proxied")
    records[1]["proxied"] = True
    zones = next(k for k in fake.responses if k.startswith("/zones?"))
    zone_list = fake.responses.pop(zones)
    result = own_cloudflare_check()
    assert result == Check("Cloudflare Access", Status.WARNING, "can't read DNS or Access organization")
    fake.responses[zones] = zone_list

    settings.NETRECON_CF_ACCESS_AUD = "changed"
    settings.NETRECON_WEB_PORT = 8080
    user.email = "missing@example.com"
    user.save()
    result = own_cloudflare_check()
    assert result.status == Status.FAILED
    assert "AUD mismatch" in result.detail
    assert "do not allow missing@example.com" in result.detail
    assert "tunnel" in result.detail

    rule = next(v for k, v in fake.responses.items() if k.endswith("/configurations"))["config"]["ingress"][0]
    rule["originRequest"] = {"access": {"required": True, "audTag": ["aaaa"], "teamName": "example"}}
    settings.NETRECON_CF_ACCESS_AUD = "aaaa"
    settings.NETRECON_WEB_PORT = 8000
    user.email = "owner@example.com"
    user.save()
    assert own_cloudflare_check().status == Status.OK
    rule["originRequest"]["access"]["teamName"] = "other"
    result = own_cloudflare_check()
    detail = "netrecon.example.com: originRequest.access.teamName 'other' does not match example.cloudflareaccess.com"
    assert result == Check("Cloudflare Access", Status.FAILED, detail)
    rule["originRequest"]["access"]["teamName"] = "example"
    rule["originRequest"]["access"]["audTag"] = ["stale"]
    result = own_cloudflare_check()
    assert result.status == Status.FAILED
    assert result.detail == "netrecon.example.com: tunnel audTag mismatch"
    rule["originRequest"] = {}
    user.email = "missing@example.com"
    user.save()

    policies[0]["include"] = [{"group": {"id": "example"}}]
    settings.NETRECON_CF_ACCESS_AUD = "changed"
    assert own_cloudflare_check().status == Status.FAILED
    settings.NETRECON_CF_ACCESS_AUD = "aaaa"
    settings.NETRECON_WEB_PORT = 8000
    assert "unsupported rules" in own_cloudflare_check().detail

    fake.responses.clear()
    result = own_cloudflare_check()
    assert result.status == Status.OK
    assert "skipped" in result.detail
    assert TOKEN not in result.detail


@pytest.mark.django_db
def test_published_app_health(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeAPI()
    monkeypatch.setattr(api, "urllib_fetch", lambda url, token, *, timeout: fake(url, token))
    settings.NETRECON_CF_API_TOKEN = TOKEN
    app = PublishedApp.objects.create(
        name="Wiki", hostname="netrecon.example.com", port=8000, allowed_emails="owner@example.com"
    )
    PublishedApp.objects.create(name="Off", hostname="off.example.com", port=1, allowed_emails="x", enabled=False)
    name = "Published app Wiki"

    def app_check() -> Check:
        own, check = health.cloudflare_checks()
        assert own.detail.startswith("skipped: requires")
        return check

    rule = next(v for k, v in fake.responses.items() if k.endswith("/configurations"))["config"]["ingress"][0]
    access = {"required": True, "audTag": ["aaaa"], "teamName": "example"}
    rule["originRequest"] = {"access": access}
    assert app_check() == Check(name, Status.OK, "netrecon.example.com: Access policies, tunnel route and DNS match")
    # The own check is skipped, so this is one fetch for both.
    assert len(fake.requests) == len(set(fake.requests))

    rule["originRequest"] = {"access": {"required": True, "audTag": ["stale"], "teamName": "example"}}
    app.allowed_emails = "owner@example.com\nother@example.com"
    app.origin = "web"
    app.save()
    detail = (
        "netrecon.example.com: Access policies do not allow other@example.com;"
        " expected one tunnel routing to web:8000; tunnel audTag mismatch"
    )
    assert app_check() == Check(name, Status.FAILED, detail)

    rule.update(service="http://web:8000", originRequest={"access": access})
    policies = next(v for k, v in fake.responses.items() if k.endswith("/app-1/policies"))
    policies[1]["include"] = [{"group": {"id": "example"}}]
    detail = "skipped policy evaluation for netrecon.example.com: unsupported rules"
    assert app_check() == Check(name, Status.OK, detail)

    fake.responses.clear()
    assert app_check() == Check(name, Status.OK, "skipped: could not verify Cloudflare configuration")
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    assert app_check() == Check(name, Status.FAILED, "netrecon.example.com is netrecon's own hostname")


@pytest.mark.django_db
def test_cloudflare_health_deadline(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    times = iter([0.0, 6.0])
    monkeypatch.setattr(api, "monotonic", lambda: next(times))

    def fetch(url: str, token: str, *, timeout: float) -> tuple[int, bytes]:
        raise AssertionError("fetched after the deadline")

    monkeypatch.setattr(api, "urllib_fetch", fetch)
    settings.NETRECON_CF_API_TOKEN = TOKEN
    settings.NETRECON_PUBLIC_HOSTS = ["netrecon.example.com"]
    settings.NETRECON_CF_ACCESS_AUD = "aaaa"
    User.objects.create(username="netadmin", email="owner@example.com")
    result = own_cloudflare_check()
    assert result.status == Status.OK
    assert result.detail == "skipped: could not verify Cloudflare configuration"


@pytest.mark.django_db
def test_check_adb_target(settings: Settings) -> None:
    settings.NETRECON_SOURCE_FAILURE_THRESHOLD = 3
    device = make_interface().device
    device.friendly_name = "TV"
    target = AdbTarget(device=device, transport=AdbTarget.Transport.TCP)
    assert health.check_adb_target(target, T0) == Check("adb TV", Status.PENDING, "no check yet")

    target.last_attempt_at = T0 - timedelta(minutes=1)
    target.last_error = "adb timed out after 5s"
    target.consecutive_failures = 2
    detail = "last check failed (1m ago): adb timed out after 5s"
    assert health.check_adb_target(target, T0) == Check("adb TV", Status.OK, detail)
    target.consecutive_failures = 3
    target.last_success_at = T0 - timedelta(minutes=4)
    assert health.check_adb_target(target, T0) == Check("adb TV", Status.WARNING, f"{detail}; last OK 4m ago")

    target.last_error = ""
    assert health.check_adb_target(target, T0) == Check("adb TV", Status.OK, "last check 1m ago")


@pytest.mark.django_db
def test_run_checks_includes_adb_targets(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_ADB_HOME = tmp_path
    tv = make_interface("02:00:5e:00:00:01").device
    tablet = make_interface("02:00:5e:00:00:02").device
    AdbTarget.objects.create(device=tv, transport=AdbTarget.Transport.TCP)
    AdbTarget.objects.create(device=tablet, transport=AdbTarget.Transport.TLS, enabled=False)
    names = [check.name for check in health.run_checks(T0)]
    assert {"Source adb", "adb key", f"adb {tv}"} <= set(names)
    assert f"adb {tablet}" not in names
