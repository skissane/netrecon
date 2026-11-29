import ipaddress
import os
import signal
import threading
from datetime import timedelta
from io import StringIO
from typing import override

import pytest
from django.core.management import call_command
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector import lan, runner
from netrecon.collector.scheduler import Job, Scheduler
from netrecon.collector.sources import arp_scan, neigh
from netrecon.collector.tools import ToolError
from netrecon.inventory.models import AddressSighting, CollectorHeartbeat, Event, Interface, ScanRun
from tests.fixtures import read_fixture


def test_stop_on_signals() -> None:
    previous = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    try:
        stop = threading.Event()
        runner.stop_on_signals(stop)
        os.kill(os.getpid(), signal.SIGTERM)
        assert stop.wait(5)
    finally:
        signal.signal(signal.SIGTERM, previous[0])
        signal.signal(signal.SIGINT, previous[1])


def test_command_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(runner, "run_once", lambda: calls.append("once"))
    call_command("collector", "--once", stdout=StringIO())
    assert calls == ["once"]


def test_command_runs_until_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    stops: list[threading.Event] = []
    monkeypatch.setattr(runner, "stop_on_signals", stops.append)
    monkeypatch.setattr(runner, "run", lambda stop: stops.append(stop))
    call_command("collector")
    assert len(stops) == 2
    assert stops[0] is stops[1]


@pytest.mark.django_db
def test_run_schedules_the_jobs(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    stop = threading.Event()
    created: list[Scheduler] = []

    class FakeScheduler(Scheduler):
        @override
        def run(self, stop: threading.Event) -> None:
            created.append(self)

    monkeypatch.setattr(runner, "Scheduler", FakeScheduler)
    runner.run(stop)
    assert [job.name for job in created[0].jobs] == ["neigh", "arp-scan"]


@pytest.mark.django_db
def test_run_closes_unfinished_scan_runs(caplog: pytest.LogCaptureFixture) -> None:
    now = timezone.now()
    ScanRun.objects.create(source="neigh", started=now)
    ScanRun.objects.create(source="neigh", started=now, status=ScanRun.Status.OK, finished=now)
    stop = threading.Event()
    stop.set()
    runner.run(stop, Scheduler([]))
    assert sorted(ScanRun.objects.values_list("status", flat=True)) == ["failed", "ok"]
    failed = ScanRun.objects.get(status="failed")
    assert failed.finished is not None
    assert "stopped before the run finished" in failed.error
    assert "Marked 1 unfinished scan runs as failed" in caplog.text
    assert "Collector stopped" in caplog.text


LAN = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
)
SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]


@pytest.fixture
def lan_found(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    monkeypatch.setattr(lan, "detect_lan_interface", lambda subnets: LAN)
    # arp-scan finds nothing, unless a test says otherwise.
    monkeypatch.setattr(arp_scan, "run", lambda interface, timeout: "")


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_discovers_neighbours(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = read_fixture("ip_neigh.json")
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: raw)
    runner.run_once()
    runner.run_once()

    assert CollectorHeartbeat.objects.get().last_alive is not None
    first, second = ScanRun.objects.filter(source="neigh").order_by("started", "pk")
    assert (first.status, first.observation_count, first.new_interface_count) == ("ok", 6, 2)
    assert (second.status, second.new_interface_count) == ("ok", 0)
    assert first.get_raw_output() == raw
    assert first.finished is not None
    assert dict(Interface.objects.values_list("mac", "is_self")) == {
        "02:00:5e:00:00:01": True,
        "02:00:5e:00:00:14": False,
    }
    assert AddressSighting.objects.filter(interface__mac="02:00:5e:00:00:14").count() == 4
    # The second pass extended the first pass's intervals.
    assert AddressSighting.objects.count() == 6


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_marks_the_collectors_own_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = '[{"dst": "192.0.2.248", "lladdr": "02:00:5e:00:00:f8", "state": ["PERMANENT"]}]'
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: raw)
    runner.run_once()
    assert Interface.objects.get().is_self


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_records_a_failed_source(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str, *, timeout: float) -> str:
        raise ToolError("ip exited with status 1: nope")

    monkeypatch.setattr(neigh, "run", fail)
    runner.run_once()
    scan = ScanRun.objects.get(source="neigh")
    assert (scan.status, scan.error) == ("failed", "ip exited with status 1: nope")
    assert scan.finished is not None
    assert not Interface.objects.exists()
    # The other sources still ran.
    assert ScanRun.objects.get(source="arp-scan").status == "ok"


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_discovers_arp_scan_replies(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = read_fixture("arp_scan.txt")
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: "[]")
    monkeypatch.setattr(arp_scan, "run", lambda interface, timeout: raw)
    runner.run_once()

    scan = ScanRun.objects.get(source="arp-scan")
    assert (scan.status, scan.observation_count, scan.new_interface_count) == ("ok", 6, 6)
    assert scan.get_raw_output() == raw
    assert Interface.objects.get(mac="02:00:5e:00:00:01").is_self
    sighting = AddressSighting.objects.get(interface__mac="02:00:5e:00:00:14")
    assert (sighting.address, sighting.sources) == ("192.0.2.20", ["arp-scan"])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_records_arp_scans_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str, *, timeout: float) -> str:
        raise ToolError("arp-scan exited with status 1: pcap_activate: You don't have permission")

    monkeypatch.setattr(neigh, "run", lambda interface, timeout: "[]")
    monkeypatch.setattr(arp_scan, "run", fail)
    runner.run_once()
    scan = ScanRun.objects.get(source="arp-scan")
    assert scan.status == "failed"
    assert scan.error == "arp-scan exited with status 1: pcap_activate: You don't have permission"


@pytest.mark.django_db
def test_run_once_without_subnets(settings: Settings, caplog: pytest.LogCaptureFixture) -> None:
    settings.NETRECON_LAN_SUBNETS = []
    runner.run_once()
    assert CollectorHeartbeat.objects.exists()
    assert not ScanRun.objects.exists()
    assert "nothing to discover" in caplog.text
    assert runner.jobs() == []


@pytest.mark.django_db
def test_run_once_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("No interface has an address in the LAN subnets (192.0.2.0/24)")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    runner.run_once()
    runner.run_once()
    # One event, not one per pass, until it's acknowledged.
    event = Event.objects.get()
    assert event.kind == Event.Kind.COLLECTOR_ERROR
    assert "192.0.2.0/24" in event.detail
    assert not ScanRun.objects.exists()
    event.acknowledged = True
    event.save()
    runner.run_once()
    assert Event.objects.count() == 2


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_neigh_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_NEIGH_INTERVAL = timedelta(seconds=90)
    timeouts: list[float] = []

    def fake_run(interface: str, *, timeout: float = 10) -> str:
        timeouts.append(timeout)
        return read_fixture("ip_neigh.json")

    monkeypatch.setattr(neigh, "run", fake_run)
    job = runner.neigh_job()
    assert (job.name, job.interval, job.timeout) == ("neigh", 90, runner.NEIGH_TIMEOUT)
    assert job.run(7)
    assert timeouts == [7]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_neigh_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str, *, timeout: float = 10) -> str:
        raise ToolError("ip exited with status 1: nope")

    monkeypatch.setattr(neigh, "run", fail)
    assert not runner.neigh_job().run(10)


@pytest.mark.django_db
def test_neigh_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.neigh_job().run(10)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_arp_scan_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_ARP_SCAN_INTERVAL = timedelta(seconds=240)
    calls: list[tuple[str, float]] = []

    def fake_run(interface: str, *, timeout: float = 120) -> str:
        calls.append((interface, timeout))
        return read_fixture("arp_scan.txt")

    monkeypatch.setattr(arp_scan, "run", fake_run)
    job = runner.arp_scan_job()
    assert (job.name, job.interval, job.timeout) == ("arp-scan", 240, runner.ARP_SCAN_TIMEOUT)
    assert job.run(7)
    assert calls == [("eth1", 7)]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_arp_scan_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str, *, timeout: float = 120) -> str:
        raise ToolError("arp-scan timed out after 120s")

    monkeypatch.setattr(arp_scan, "run", fail)
    assert not runner.arp_scan_job().run(120)


@pytest.mark.django_db
def test_arp_scan_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.arp_scan_job().run(120)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_survives_a_job_that_raises(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    def boom(timeout: float) -> bool:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner, "jobs", lambda: [Job("boom", 60, 10, boom)])
    runner.run_once()
    assert "Job boom failed" in caplog.text


@pytest.mark.django_db
def test_report_timeout() -> None:
    runner.report_timeout(Job("neigh", 60, 30, lambda timeout: True))
    assert Event.objects.get().detail == "Source neigh has run for over 30s"


@pytest.mark.django_db
def test_gap_is_a_multiple_of_the_interval(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    settings.NETRECON_NEIGH_INTERVAL = timedelta(seconds=60)
    settings.NETRECON_GAP_INTERVALS = 4
    monkeypatch.setattr(lan, "detect_lan_interface", lambda subnets: LAN)
    gaps: list[timedelta] = []

    def fake_scan(source: str, interface: lan.Link, gap: timedelta, *args: object) -> ScanRun:
        gaps.append(gap)
        return ScanRun(source=source, started=timezone.now(), status=ScanRun.Status.OK)

    monkeypatch.setattr(runner, "scan", fake_scan)
    assert runner.neigh_job().run(10)
    settings.NETRECON_ARP_SCAN_INTERVAL = timedelta(seconds=300)
    assert runner.arp_scan_job().run(10)
    assert gaps == [timedelta(minutes=4), timedelta(minutes=20)]
