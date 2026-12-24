import base64
import dataclasses
import ipaddress
import json
import math
import os
import signal
import socket
import threading
from collections.abc import Sequence
from datetime import timedelta
from io import StringIO
from pathlib import Path
from typing import override

import pytest
from django.core.management import call_command
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector import events, ingest, lan, runner, sshkey
from netrecon.collector.adb_server import AdbServer
from netrecon.collector.scheduler import Job, JobSnapshot, Scheduler
from netrecon.collector.sources import (
    activitywatch,
    adb,
    adb_pair,
    ai_usage,
    arp_scan,
    cast,
    ipv6_sweep,
    lockdownd,
    mdns,
    mld,
    neigh,
    netbios,
    nmap,
    passive,
    rdns,
    ssdp,
    ssh,
    tuya,
    update_check,
    wsd,
)
from netrecon.collector.tools import ToolError
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import (
    AdbRequest,
    AddressSighting,
    CollectorHeartbeat,
    Event,
    Fact,
    Interface,
    ScanRequest,
    ScanRun,
    SourceSchedule,
)
from tests.collector.test_scheduler import FakeClock, Recorder, Stuck, spawn_inline
from tests.fixtures import read_fixture


@pytest.fixture(autouse=True)
def _reset_collector_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "_collector_mac", None)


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
    assert [job.name for job in created[0].jobs] == [
        "neigh",
        "arp-scan",
        "ipv6_sweep",
        "mdns",
        "ssdp",
        "wsd",
        "netbios",
        "rdns",
        "lockdownd",
        "mld",
        "ssh",
        "tuya",
        "cast",
        "fingerbank",
        "activitywatch",
        "ai_usage",
        "adb",
        "update_check",
        "passive",
        "nmap",
        "adb_pair",
    ]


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
    # The IPv6 sweep finds nothing, unless a test says otherwise.
    monkeypatch.setattr(ipv6_sweep, "run", lambda interface, source, *, timeout: "")
    # mDNS finds nothing, unless a test says otherwise.
    monkeypatch.setattr(mdns, "run", lambda interface, *, timeout: "")
    # SSDP finds nothing, unless a test says otherwise.
    monkeypatch.setattr(ssdp, "run", lambda interface, *, timeout: "")
    # WSD finds nothing, unless a test says otherwise.
    monkeypatch.setattr(wsd, "run", lambda interface, *, timeout: "")
    # NetBIOS finds nothing, unless a test says otherwise.
    monkeypatch.setattr(netbios, "run", lambda interface, targets, *, timeout: "")
    # rDNS finds nothing, unless a test says otherwise.
    monkeypatch.setattr(rdns, "run", lambda interface, resolver, targets, *, timeout: "")
    # lockdownd finds nothing, unless a test says otherwise.
    monkeypatch.setattr(lockdownd, "run", lambda interface, targets, *, timeout: "")
    # MLD finds nothing, unless a test says otherwise.
    monkeypatch.setattr(mld, "run", lambda interface, *, timeout, stop=None: "")
    # SSH finds nothing, unless a test says otherwise.
    monkeypatch.setattr(ssh, "run", lambda interface, targets, *, timeout: "")
    # Tuya finds nothing, unless a test says otherwise.
    monkeypatch.setattr(tuya, "run", lambda interface, targets, *, timeout: "")
    # Cast finds nothing, unless a test says otherwise.
    monkeypatch.setattr(cast, "run", lambda interface, *, timeout, gap, self_macs: True)
    # Version check is a no-op, unless a test says otherwise.
    monkeypatch.setattr(update_check, "run", lambda running_sha, *, repo, ghcr_repo, timeout: True)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_discovers_neighbours(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = read_fixture("ip_neigh.json")
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: raw)
    runner.run_once()
    runner.run_once()

    assert CollectorHeartbeat.objects.get().last_alive is not None
    first, second = ScanRun.objects.filter(source="neigh").order_by("started", "pk")
    # 02:00:5e:00:00:01 is already created by beat() from NETRECON_HOST_MACS.
    # The fixture's two STALE entries aren't sightings.
    assert (first.status, first.observation_count, first.new_interface_count) == ("ok", 4, 1)
    assert (second.status, second.new_interface_count) == ("ok", 0)
    assert first.get_raw_output() == raw
    assert first.finished is not None
    assert set(first.interfaces.values_list("mac", flat=True)) == {"02:00:5e:00:00:01", "02:00:5e:00:00:14"}
    assert set(second.interfaces.values_list("mac", flat=True)) == {"02:00:5e:00:00:01", "02:00:5e:00:00:14"}
    assert not ScanRun.objects.filter(source="arp-scan", interfaces__isnull=False).exists()
    # The second pass's heartbeat put the collector's own MAC on the host device.
    assert dict(Interface.objects.values_list("mac", "is_self")) == {
        "02:00:5e:00:00:01": True,
        "02:00:5e:00:00:14": False,
        "02:00:5e:00:00:f8": True,
    }
    host = Interface.objects.get(mac="02:00:5e:00:00:01").device
    assert Interface.objects.get(mac="02:00:5e:00:00:f8").device == host
    assert AddressSighting.objects.filter(interface__mac="02:00:5e:00:00:14").count() == 2
    # The second pass extended the first pass's intervals.
    assert AddressSighting.objects.count() == 4


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_marks_the_collectors_own_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = '[{"dst": "192.0.2.248", "lladdr": "02:00:5e:00:00:f8", "state": ["PERMANENT"]}]'
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: raw)
    runner.run_once()
    assert Interface.objects.get(mac="02:00:5e:00:00:f8").is_self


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
    assert not scan.interfaces.exists()
    # Only the pre-seeded host interface exists; no scanned interfaces were added.
    assert list(Interface.objects.values_list("mac", flat=True)) == ["02:00:5e:00:00:01"]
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
    assert (scan.status, scan.observation_count, scan.new_interface_count) == ("ok", 6, 5)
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
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})
    runner.run_once()
    assert CollectorHeartbeat.objects.exists()
    assert not ScanRun.objects.exists()
    assert "nothing to discover" in caplog.text
    assert runner.jobs() == []
    host_iface = Interface.objects.get(mac="02:00:5e:00:00:01")
    assert host_iface.is_self
    assert list(host_iface.address_sightings.values_list("address", flat=True)) == ["192.0.2.10"]
    assert not Event.objects.exists()


@pytest.mark.django_db
def test_run_creates_host_device_on_start(settings: Settings) -> None:
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01", "02:00:5e:00:00:02"})
    settings.NETRECON_HOST_IPS = frozenset(
        {ipaddress.ip_address("192.0.2.10"), ipaddress.ip_address("2001:db8:0:1::1")}
    )
    stop = threading.Event()
    stop.set()
    runner.run(stop, Scheduler([]))
    assert Interface.objects.filter(is_self=True).count() == 2
    assert set(Interface.objects.values_list("device_id", flat=True)) == {Interface.objects.first().device_id}  # type: ignore[union-attr]
    assert set(AddressSighting.objects.values_list("address", flat=True)) == {"192.0.2.10", "2001:db8:0:1::1"}
    assert not Event.objects.exists()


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
def test_neigh_job_skips_stale_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = (
        '[{"dst": "2001:db8:0:1::20", "lladdr": "02:00:5e:00:00:14", "state": ["STALE"]},'
        ' {"dst": "2001:db8:0:1::21", "lladdr": "02:00:5e:00:00:15", "state": ["REACHABLE"]}]'
    )
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: raw)
    assert runner.neigh_job().run(10)
    assert list(AddressSighting.objects.values_list("address", flat=True)) == ["2001:db8:0:1::21"]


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


LAN6 = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(
        ipaddress.ip_interface("192.0.2.248/24"),
        ipaddress.ip_interface("fe80::f8/64"),
        ipaddress.ip_interface("fd00:db8::f8/64"),
        ipaddress.ip_interface("2001:db8:0:1::f8/64"),
        ipaddress.ip_interface("2001:db8:0:1::f9/64"),
    ),
)


def sweep_output(interface: str, source: ipaddress.IPv6Address | None, *, timeout: float) -> str:
    pings = [read_fixture("ping_all_nodes.txt")]
    if source is not None:
        pings.append(read_fixture("ping_all_nodes_global.txt"))
    sections = [f"$ ping -6 -n -i 3 -w 2 ff02::1%{interface}\n{ping}" for ping in pings]
    sections.append(f"$ ip -j neigh show dev {interface}\n{read_fixture('ip_neigh.json')}")
    return "".join(sections)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ipv6_sweep_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_IPV6_SWEEP_INTERVAL = timedelta(seconds=240)
    settings.NETRECON_LAN_IP6 = ipaddress.IPv6Address("2001:db8:0:1::f8")
    calls: list[tuple[str, ipaddress.IPv6Address | None, float]] = []

    def fake_run(interface: str, source: ipaddress.IPv6Address | None, *, timeout: float) -> str:
        calls.append((interface, source, timeout))
        return sweep_output(interface, source, timeout=timeout)

    monkeypatch.setattr(ipv6_sweep, "run", fake_run)
    job = runner.ipv6_sweep_job()
    assert (job.name, job.interval, job.timeout) == ("ipv6_sweep", 240, runner.IPV6_SWEEP_TIMEOUT)
    assert job.run(7)
    assert calls == [("eth1", ipaddress.IPv6Address("2001:db8:0:1::f8"), 7)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("ipv6_sweep", "ok", 3, 2)
    assert scan.get_raw_output().startswith("$ ping")
    sightings = AddressSighting.objects.order_by("address")
    assert [(s.interface.mac, s.address, s.sources) for s in sightings] == [
        ("02:00:5e:00:00:14", "2001:db8:0:1::20", ["ipv6_sweep"]),
        ("02:00:5e:00:00:01", "fe80::1", ["ipv6_sweep"]),
        ("02:00:5e:00:00:14", "fe80::14", ["ipv6_sweep"]),
    ]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ipv6_sweep_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str, source: ipaddress.IPv6Address | None, *, timeout: float) -> str:
        raise ToolError("ping exited with status 2: nope")

    monkeypatch.setattr(ipv6_sweep, "run", fail)
    assert not runner.ipv6_sweep_job().run(10)
    assert ScanRun.objects.get().error == "ping exited with status 2: nope"


@pytest.mark.django_db
def test_ipv6_sweep_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.ipv6_sweep_job().run(10)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ipv6_sweep_job_without_a_global_address(
    monkeypatch: pytest.MonkeyPatch, settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level("INFO")
    settings.NETRECON_LAN_IP6 = None
    sources: list[ipaddress.IPv6Address | None] = []

    def fake_run(interface: str, source: ipaddress.IPv6Address | None, *, timeout: float) -> str:
        sources.append(source)
        return sweep_output(interface, source, timeout=timeout)

    monkeypatch.setattr(ipv6_sweep, "run", fake_run)
    assert runner.ipv6_sweep_job().run(10)
    assert sources == [None]
    assert "pings only once" in caplog.text


@pytest.mark.parametrize(
    ("lan_ip6", "link", "expected"),
    [
        ("2001:db8:0:1::99", LAN6, "2001:db8:0:1::99"),
        (None, LAN6, "2001:db8:0:1::f8"),
        (None, LAN, None),
    ],
)
def test_sweep_source_address(settings: Settings, lan_ip6: str | None, link: lan.Link, expected: str | None) -> None:
    settings.NETRECON_LAN_IP6 = ipaddress.IPv6Address(lan_ip6) if lan_ip6 else None
    address = runner.sweep_source_address(link)
    assert (str(address) if address else None) == expected


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_mdns_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_MDNS_INTERVAL = timedelta(seconds=600)
    raw = read_fixture("mdns.json")
    calls: list[tuple[str, float]] = []

    def fake_run(interface: lan.Link, *, timeout: float) -> str:
        calls.append((interface.name, timeout))
        return raw

    monkeypatch.setattr(mdns, "run", fake_run)
    job = runner.mdns_job()
    assert (job.name, job.interval, job.timeout) == ("mdns", 600, runner.MDNS_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", 15)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("mdns", "ok", 5, 3)
    assert scan.get_raw_output() == raw
    assert list(
        Fact.objects.filter(interface__mac="02:00:5e:00:00:19", source="mdns")
        .order_by("key", "value")
        .values_list("key", "value")
    ) == [
        ("friendly_name", "Living Room"),
        ("hostname", "speaker.local"),
        ("model", "Nest Audio"),
        ("service", "_googlecast._tcp"),
    ]
    sighting = AddressSighting.objects.get(interface__mac="02:00:5e:00:00:19")
    assert (sighting.address, sighting.sources) == ("192.0.2.25", ["mdns"])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
@pytest.mark.parametrize(("age", "found"), [(timedelta(minutes=1), True), (timedelta(days=1), False)])
def test_mdns_job_uses_recent_sightings(monkeypatch: pytest.MonkeyPatch, age: timedelta, found: bool) -> None:
    # The fixture's neighbour table has no MAC for 192.0.2.99.
    sighting = ingest.Observation(
        mac="02:00:5e:00:00:63",
        source="arp-scan",
        seen=timezone.now() - age,
        address=ipaddress.ip_address("192.0.2.99"),
    )
    ingest.ingest([sighting], gap=timedelta(minutes=1))
    raw = read_fixture("mdns.json")
    monkeypatch.setattr(mdns, "run", lambda interface, *, timeout: raw)
    assert runner.mdns_job().run(15)
    facts = Fact.objects.filter(interface__mac="02:00:5e:00:00:63", source="mdns", key="hostname")
    assert list(facts.values_list("value", flat=True)) == (["unmapped.local"] if found else [])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_mdns_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, *, timeout: float) -> str:
        raise OSError("cannot bind multicast socket")

    monkeypatch.setattr(mdns, "run", fail)
    assert not runner.mdns_job().run(15)
    assert ScanRun.objects.get().error == "cannot bind multicast socket"


@pytest.mark.django_db
def test_mdns_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.mdns_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ssdp_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_SSDP_INTERVAL = timedelta(seconds=1200)
    raw = read_fixture("ssdp.json")
    calls: list[tuple[str, float]] = []

    def fake_run(interface: lan.Link, *, timeout: float) -> str:
        calls.append((interface.name, timeout))
        return raw

    monkeypatch.setattr(ssdp, "run", fake_run)
    job = runner.ssdp_job()
    assert (job.name, job.interval, job.timeout) == ("ssdp", 1200, runner.SSDP_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", 15)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("ssdp", "ok", 5, 4)
    assert scan.get_raw_output() == raw
    assert list(
        Fact.objects.filter(interface__mac="02:00:5e:00:00:14", source="ssdp")
        .order_by("key", "value")
        .values_list("key", "value")
    ) == [
        ("friendly_name", "Living Room TV"),
        ("manufacturer", "Example Electronics"),
        ("model", "OLED55"),
        ("model_number", "OLED55-2026"),
    ]
    sighting = AddressSighting.objects.get(interface__mac="02:00:5e:00:00:19")
    assert (sighting.address, sighting.sources) == ("192.0.2.25", ["ssdp"])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
@pytest.mark.parametrize(("age", "found"), [(timedelta(minutes=1), True), (timedelta(days=1), False)])
def test_ssdp_job_uses_recent_sightings(monkeypatch: pytest.MonkeyPatch, age: timedelta, found: bool) -> None:
    # The fixture's neighbour table has no MAC for 192.0.2.99.
    sighting = ingest.Observation(
        mac="02:00:5e:00:00:63",
        source="arp-scan",
        seen=timezone.now() - age,
        address=ipaddress.ip_address("192.0.2.99"),
    )
    ingest.ingest([sighting], gap=timedelta(minutes=1))
    raw = read_fixture("ssdp.json")
    monkeypatch.setattr(ssdp, "run", lambda interface, *, timeout: raw)
    assert runner.ssdp_job().run(15)
    facts = Fact.objects.filter(interface__mac="02:00:5e:00:00:63", source="ssdp", key="friendly_name")
    assert list(facts.values_list("value", flat=True)) == (["Unmapped Media Box"] if found else [])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ssdp_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, *, timeout: float) -> str:
        raise OSError("cannot bind multicast socket")

    monkeypatch.setattr(ssdp, "run", fail)
    assert not runner.ssdp_job().run(15)
    assert ScanRun.objects.get().error == "cannot bind multicast socket"


@pytest.mark.django_db
def test_ssdp_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.ssdp_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_wsd_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_WSD_INTERVAL = timedelta(seconds=1200)
    raw = read_fixture("wsd.json")
    calls: list[tuple[str, float]] = []

    def fake_run(interface: lan.Link, *, timeout: float) -> str:
        calls.append((interface.name, timeout))
        return raw

    monkeypatch.setattr(wsd, "run", fake_run)
    job = runner.wsd_job()
    assert (job.name, job.interval, job.timeout) == ("wsd", 1200, runner.WSD_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", 15)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("wsd", "ok", 5, 4)
    assert scan.get_raw_output() == raw
    assert list(
        Fact.objects.filter(interface__mac="02:00:5e:00:00:14", source="wsd")
        .order_by("key", "value")
        .values_list("key", "value")
    ) == [
        ("friendly_name", "Study PC"),
        ("hostname", "DESK-PC"),
        ("manufacturer", "Example Systems"),
        ("model", "Desktop Tower"),
        ("workgroup", "WORKGROUP"),
    ]
    sighting = AddressSighting.objects.get(interface__mac="02:00:5e:00:00:19")
    assert (sighting.address, sighting.sources) == ("192.0.2.25", ["wsd"])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
@pytest.mark.parametrize(("age", "found"), [(timedelta(minutes=1), True), (timedelta(days=1), False)])
def test_wsd_job_uses_recent_sightings(monkeypatch: pytest.MonkeyPatch, age: timedelta, found: bool) -> None:
    # The fixture's neighbour table has no MAC for 192.0.2.99.
    sighting = ingest.Observation(
        mac="02:00:5e:00:00:63",
        source="arp-scan",
        seen=timezone.now() - age,
        address=ipaddress.ip_address("192.0.2.99"),
    )
    ingest.ingest([sighting], gap=timedelta(minutes=1))
    raw = read_fixture("wsd.json")
    monkeypatch.setattr(wsd, "run", lambda interface, *, timeout: raw)
    assert runner.wsd_job().run(15)
    facts = Fact.objects.filter(interface__mac="02:00:5e:00:00:63", source="wsd", key="hostname")
    assert list(facts.values_list("value", flat=True)) == (["UNMAPPED-PC"] if found else [])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_wsd_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, *, timeout: float) -> str:
        raise OSError("cannot bind multicast socket")

    monkeypatch.setattr(wsd, "run", fail)
    assert not runner.wsd_job().run(15)
    assert ScanRun.objects.get().error == "cannot bind multicast socket"


@pytest.mark.django_db
def test_wsd_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.wsd_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_netbios_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_NETBIOS_INTERVAL = timedelta(seconds=1200)
    # Seed a recent IPv4 sighting, a recent IPv6 sighting, and a stale IPv4 sighting.
    now = timezone.now()
    ingest.ingest(
        [
            ingest.Observation(
                mac="02:00:5e:00:00:14",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.20"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:14",
                source="ipv6_sweep",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("2001:db8:0:1::20"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:99",
                source="arp-scan",
                seen=now - timedelta(days=1),
                address=ipaddress.ip_address("192.0.2.150"),
            ),
        ],
        gap=timedelta(minutes=1),
    )

    raw = read_fixture("netbios.json")
    calls: list[tuple[str, list[ipaddress.IPv4Address], float]] = []

    def fake_run(
        interface: lan.Link,
        targets: list[ipaddress.IPv4Address],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        calls.append((interface.name, list(targets), timeout))
        return raw

    monkeypatch.setattr(netbios, "run", fake_run)
    job = runner.netbios_job()
    assert (job.name, job.interval, job.timeout) == ("netbios", 1200, runner.NETBIOS_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", [ipaddress.IPv4Address("192.0.2.20")], 15)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("netbios", "ok", 2, 1)
    assert scan.get_raw_output() == raw
    assert list(
        Fact.objects.filter(interface__mac="02:00:5e:00:00:14", source="netbios")
        .order_by("key", "value")
        .values_list("key", "value")
    ) == [
        ("hostname", "DESKTOP-LAB"),
        ("workgroup", "WORKGROUP"),
    ]
    sighting = AddressSighting.objects.get(interface__mac="02:00:5e:00:00:19")
    assert (sighting.address, sighting.sources) == ("192.0.2.25", ["netbios"])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
@pytest.mark.parametrize(("age", "found"), [(timedelta(minutes=1), True), (timedelta(days=1), False)])
def test_netbios_job_uses_recent_sightings(monkeypatch: pytest.MonkeyPatch, age: timedelta, found: bool) -> None:
    # The fixture's neighbour table has no MAC for 192.0.2.99.
    sighting = ingest.Observation(
        mac="02:00:5e:00:00:63",
        source="arp-scan",
        seen=timezone.now() - age,
        address=ipaddress.ip_address("192.0.2.99"),
    )
    ingest.ingest([sighting], gap=timedelta(minutes=1))
    raw = read_fixture("netbios.json")
    monkeypatch.setattr(netbios, "run", lambda interface, targets, *, host=None, timeout: raw)
    assert runner.netbios_job().run(15)
    facts = Fact.objects.filter(interface__mac="02:00:5e:00:00:63", source="netbios", key="hostname")
    assert list(facts.values_list("value", flat=True)) == (["UNMAPPED-BOX"] if found else [])


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_netbios_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(
        interface: lan.Link,
        targets: list[ipaddress.IPv4Address],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        raise OSError("cannot bind UDP socket")

    monkeypatch.setattr(netbios, "run", fail)
    assert not runner.netbios_job().run(15)
    assert ScanRun.objects.get().error == "cannot bind UDP socket"


@pytest.mark.django_db
def test_netbios_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.netbios_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_lockdownd_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LOCKDOWND_INTERVAL = timedelta(seconds=1200)
    now = timezone.now()
    ingest.ingest(
        [
            ingest.Observation(
                mac="02:00:5e:00:00:28",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.40"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:63",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.99"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:99",
                source="arp-scan",
                seen=now - timedelta(days=1),
                address=ipaddress.ip_address("192.0.2.150"),
            ),
        ],
        gap=timedelta(minutes=1),
    )
    raw = read_fixture("lockdownd.json")
    calls: list[tuple[str, list[ipaddress.IPv4Address], float]] = []

    def fake_run(interface: lan.Link, targets: list[ipaddress.IPv4Address], *, timeout: float) -> str:
        calls.append((interface.name, sorted(targets), timeout))
        return raw

    monkeypatch.setattr(lockdownd, "run", fake_run)
    job = runner.lockdownd_job()
    assert (job.name, job.interval, job.timeout) == ("lockdownd", 1200, runner.LOCKDOWND_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", [ipaddress.IPv4Address("192.0.2.40"), ipaddress.IPv4Address("192.0.2.99")], 15)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("lockdownd", "ok", 4, 2)
    assert scan.get_raw_output() == raw
    facts = Fact.objects.filter(source="lockdownd", key="model").order_by("interface__mac")
    assert list(facts.values_list("interface__mac", "value")) == [
        ("02:00:5e:00:00:28", "iPhone17,5"),
        ("02:00:5e:00:00:63", "iPad16,3"),
    ]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_lockdownd_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, targets: list[ipaddress.IPv4Address], *, timeout: float) -> str:
        raise OSError("cannot read neighbours")

    monkeypatch.setattr(lockdownd, "run", fail)
    assert not runner.lockdownd_job().run(15)
    assert ScanRun.objects.get().error == "cannot read neighbours"


@pytest.mark.django_db
def test_lockdownd_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.lockdownd_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_rdns_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_RDNS_INTERVAL = timedelta(seconds=1200)
    settings.NETRECON_RDNS_RESOLVER = ipaddress.IPv4Address("192.0.2.1")
    now = timezone.now()
    ingest.ingest(
        [
            ingest.Observation(
                mac="02:00:5e:00:00:14",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.20"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:14",
                source="ipv6_sweep",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("2001:db8:0:1::20"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:19",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.25"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:99",
                source="arp-scan",
                seen=now - timedelta(days=1),
                address=ipaddress.ip_address("192.0.2.150"),
            ),
        ],
        gap=timedelta(minutes=1),
    )

    raw = read_fixture("rdns.json")
    calls: list[tuple[str, IPAddress | None, list[IPAddress], float]] = []

    def fake_run(interface: lan.Link, resolver: IPAddress | None, targets: list[IPAddress], *, timeout: float) -> str:
        calls.append((interface.name, resolver, list(targets), timeout))
        return raw

    monkeypatch.setattr(rdns, "run", fake_run)
    job = runner.rdns_job()
    assert (job.name, job.interval, job.timeout) == ("rdns", 1200, runner.RDNS_TIMEOUT)
    assert job.run(15)
    assert calls == [
        (
            "eth1",
            ipaddress.IPv4Address("192.0.2.1"),
            [ipaddress.IPv4Address("192.0.2.20"), ipaddress.IPv4Address("192.0.2.25")],
            15,
        )
    ]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("rdns", "ok", 2, 0)
    assert scan.get_raw_output() == raw
    assert list(
        Fact.objects.filter(source="rdns")
        .order_by("interface__mac", "key", "value")
        .values_list("interface__mac", "key", "value")
    ) == [
        ("02:00:5e:00:00:14", "hostname", "laptop.lan"),
        ("02:00:5e:00:00:19", "hostname", "printer.lan"),
    ]
    # rDNS does not add itself to AddressSighting.sources.
    assert not any("rdns" in sighting.sources for sighting in AddressSighting.objects.all())


@pytest.mark.django_db
def test_rdns_job_without_resolver(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    settings.NETRECON_RDNS_RESOLVER = None
    monkeypatch.setattr(lan, "detect_lan_interface", lambda subnets: LAN)
    assert runner.rdns_job().run(15)
    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count) == ("rdns", "ok", 0)
    assert '"resolver": null' in scan.get_raw_output()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_rdns_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, resolver: IPAddress | None, targets: list[IPAddress], *, timeout: float) -> str:
        raise OSError("cannot bind UDP socket")

    monkeypatch.setattr(rdns, "run", fail)
    assert not runner.rdns_job().run(15)
    assert ScanRun.objects.get().error == "cannot bind UDP socket"


@pytest.mark.django_db
def test_rdns_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.rdns_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_repeated_source_failures_raise_collector_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str, *, timeout: float = 10) -> str:
        raise ToolError("ip exited with status 1: broken")

    monkeypatch.setattr(neigh, "run", fail)
    job = runner.neigh_job()
    assert not job.run(10)
    assert not job.run(10)
    assert not Event.objects.filter(kind=Event.Kind.COLLECTOR_ERROR).exists()
    assert not job.run(10)
    event = Event.objects.get(kind=Event.Kind.COLLECTOR_ERROR)
    assert event.detail == "neigh: failed 3 times in a row: ip exited with status 1: broken"


@pytest.mark.django_db
def test_neigh_job_checks_prefix_mismatch_for_interface_and_neighbours(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    configured = ipaddress.IPv6Network("2001:db8:0:1::/64")
    settings.NETRECON_LAN_SUBNET6 = configured
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24"), configured]
    # Collector has both its fixed address (old prefix) and a new SLAAC prefix.
    link = lan.Link(
        name="eth1",
        mac="02:00:5e:00:00:f8",
        addresses=(
            ipaddress.ip_interface("192.0.2.248/24"),
            ipaddress.ip_interface("2001:db8:0:1::f8/64"),
            ipaddress.ip_interface("2001:db8:0:2::f8/64"),
        ),
    )
    monkeypatch.setattr(lan, "detect_lan_interface", lambda subnets: link)
    raw = '[{"dst": "2001:db8:0:3::20", "lladdr": "02:00:5e:00:00:14", "state": ["REACHABLE"]}]'
    monkeypatch.setattr(neigh, "run", lambda interface, timeout: raw)

    assert runner.neigh_job().run(10)
    mismatch_details = sorted(Event.objects.filter(kind=Event.Kind.PREFIX_MISMATCH).values_list("detail", flat=True))
    assert len(mismatch_details) == 2
    assert "2001:db8:0:2::/64" in mismatch_details[0]
    assert "2001:db8:0:3::/64" in mismatch_details[1]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_passive_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_PASSIVE_FLUSH_INTERVAL = timedelta(seconds=5)
    settings.NETRECON_PASSIVE_REPORT_INTERVAL = timedelta(seconds=120)
    settings.NETRECON_PASSIVE_GAP = timedelta(minutes=45)
    stop = threading.Event()
    calls: list[tuple[str, timedelta, timedelta, timedelta, set[str]]] = []

    def fake_run(
        interface: lan.Link,
        stop_event: threading.Event,
        *,
        flush_interval: timedelta,
        report_interval: timedelta,
        gap: timedelta,
        self_macs: set[str],
        configured_subnet6: ipaddress.IPv6Network | None,
        subnet4: ipaddress.IPv4Network | None,
    ) -> bool:
        assert stop_event is stop
        assert subnet4 == settings.NETRECON_LAN_SUBNET
        calls.append((interface.name, flush_interval, report_interval, gap, set(self_macs)))
        return True

    monkeypatch.setattr(passive, "run", fake_run)
    job = runner.passive_job(stop)
    assert (job.name, job.interval, job.timeout, job.jitter) == (
        "passive",
        runner.PASSIVE_RETRY_INTERVAL,
        math.inf,
        0.0,
    )
    assert job.run(job.timeout)
    assert calls == [
        (
            "eth1",
            timedelta(seconds=5),
            timedelta(seconds=120),
            timedelta(minutes=45),
            {"02:00:5e:00:00:01", "02:00:5e:00:00:f8"},
        )
    ]


@pytest.mark.django_db
def test_passive_job_omitted_when_disabled(settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    settings.NETRECON_PASSIVE_ENABLED = False
    assert "passive" not in [job.name for job in runner.jobs(threading.Event())]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_mld_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_MLD_INTERVAL = timedelta(seconds=600)
    raw = read_fixture("mld.json")
    stop = threading.Event()
    calls: list[tuple[str, float, threading.Event | None]] = []
    ipv6_only_checks: list[bool] = []

    def fake_run(interface: lan.Link, *, timeout: float, stop: threading.Event | None = None) -> str:
        calls.append((interface.name, timeout, stop))
        return raw

    monkeypatch.setattr(mld, "run", fake_run)
    monkeypatch.setattr(events, "check_ipv6_only", lambda: ipv6_only_checks.append(True))

    job = runner.mld_job(stop)
    assert (job.name, job.interval, job.timeout) == ("mld", 600, runner.MLD_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", 15, stop)]
    assert ipv6_only_checks == [True]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("mld", "ok", 3, 3)
    assert scan.get_raw_output() == raw
    sightings = AddressSighting.objects.order_by("address")
    assert [(s.interface.mac, s.address, s.sources) for s in sightings] == [
        ("02:00:5e:00:00:14", "fe80::14", ["mld"]),
        ("02:00:5e:00:00:19", "fe80::19", ["mld"]),
    ]
    assert Interface.objects.filter(mac="02:00:5e:00:00:20").exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_mld_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, *, timeout: float, stop: threading.Event | None = None) -> str:
        raise PermissionError("operation not permitted")

    monkeypatch.setattr(mld, "run", fail)
    assert not runner.mld_job().run(15)
    assert ScanRun.objects.get().error == "operation not permitted"


@pytest.mark.django_db
def test_mld_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.mld_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ssh_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_SSH_INTERVAL = timedelta(seconds=1200)
    now = timezone.now()
    ingest.ingest(
        [
            ingest.Observation(
                mac="02:00:5e:00:00:28",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.40"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:29",
                source="ipv6_sweep",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("2001:db8:0:1::41"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:01",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.10"),
            ),
        ],
        gap=timedelta(minutes=1),
        self_macs={"02:00:5e:00:00:01"},
    )

    raw = read_fixture("ssh.json")
    calls: list[tuple[str, set[IPAddress], float]] = []

    def fake_run(
        interface: lan.Link,
        targets: list[IPAddress],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        calls.append((interface.name, set(targets), timeout))
        return raw

    monkeypatch.setattr(ssh, "run", fake_run)
    job = runner.ssh_job()
    assert (job.name, job.interval, job.timeout) == ("ssh", 1200, runner.SSH_TIMEOUT)
    assert job.run(30)
    assert calls == [
        (
            "eth1",
            {ipaddress.ip_address("192.0.2.40"), ipaddress.ip_address("2001:db8:0:1::41")},
            30,
        )
    ]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("ssh", "ok", 3, 1)
    assert scan.get_raw_output() == raw
    facts = dict(Fact.objects.filter(interface__mac="02:00:5e:00:00:28", source="ssh").values_list("key", "value"))
    assert facts["banner"] == "SSH-2.0-OpenSSH_9.9"
    assert facts["hostkey_ed25519"].startswith("SHA256:")


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ssh_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(
        interface: lan.Link,
        targets: list[IPAddress],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        raise ToolError("ssh-keyscan not found")

    monkeypatch.setattr(ssh, "run", fail)
    assert not runner.ssh_job().run(30)
    assert ScanRun.objects.get().error == "ssh-keyscan not found"


@pytest.mark.django_db
def test_ssh_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.ssh_job().run(30)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_tuya_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_TUYA_INTERVAL = timedelta(seconds=1200)
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})
    now = timezone.now()
    ingest.ingest(
        [
            ingest.Observation(
                mac="02:00:5e:00:00:32",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.50"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:01",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.11"),
            ),
            ingest.Observation(
                mac="02:00:5e:00:00:34",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.10"),
            ),
        ],
        gap=timedelta(minutes=1),
        self_macs={"02:00:5e:00:00:01"},
    )

    raw = read_fixture("tuya.json")
    calls: list[tuple[str, list[ipaddress.IPv4Address], float]] = []

    def fake_run(
        interface: lan.Link,
        targets: list[ipaddress.IPv4Address],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        calls.append((interface.name, list(targets), timeout))
        return raw

    monkeypatch.setattr(tuya, "run", fake_run)
    job = runner.tuya_job()
    assert (job.name, job.interval, job.timeout) == ("tuya", 1200, runner.TUYA_TIMEOUT)
    assert job.run(15)
    assert calls == [("eth1", [ipaddress.IPv4Address("192.0.2.50")], 15)]

    scan = ScanRun.objects.get()
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("tuya", "ok", 2, 1)
    assert scan.get_raw_output() == raw
    assert list(
        Fact.objects.filter(interface__mac="02:00:5e:00:00:33", source="tuya")
        .order_by("key")
        .values_list("key", "value")
    ) == [
        ("discovery_method", "probe"),
        ("framing", "6699"),
        ("protocol_version", "3.5"),
    ]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_tuya_job_fails_when_its_source_does(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: lan.Link, targets: list[ipaddress.IPv4Address], *, timeout: float) -> str:
        raise OSError("network unreachable")

    monkeypatch.setattr(tuya, "run", fail)
    assert not runner.tuya_job().run(15)
    assert ScanRun.objects.get().error == "network unreachable"


@pytest.mark.django_db
def test_tuya_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.tuya_job().run(15)


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_cast_job_calls_cast_run(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_CAST_INTERVAL = timedelta(seconds=90)
    calls: list[tuple[str, float, timedelta, set[str]]] = []

    def fake_run(interface: lan.Link, *, timeout: float, gap: timedelta, self_macs: set[str]) -> bool:
        calls.append((interface.name, timeout, gap, set(self_macs)))
        return True

    monkeypatch.setattr(cast, "run", fake_run)
    job = runner.cast_job()
    assert (job.name, job.interval, job.timeout) == ("cast", 90, runner.CAST_TIMEOUT)
    assert job.run(20)
    assert calls == [("eth1", 20, timedelta(seconds=270), {"02:00:5e:00:00:01", "02:00:5e:00:00:f8"})]


@pytest.mark.django_db
def test_cast_job_fails_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("nope")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    assert not runner.cast_job().run(15)


@pytest.mark.django_db
def test_sync_schedule_persists_snapshots_and_links_last_run() -> None:
    now = timezone.now()
    older = ScanRun.objects.create(
        source="neigh",
        started=now - timedelta(minutes=5),
        finished=now - timedelta(minutes=5) + timedelta(seconds=1),
        status=ScanRun.Status.OK,
    )
    newer = ScanRun.objects.create(
        source="neigh",
        started=now - timedelta(minutes=1),
        finished=now - timedelta(minutes=1) + timedelta(seconds=2),
        status=ScanRun.Status.OK,
    )
    assert older.pk != newer.pk

    snap = JobSnapshot(
        name="neigh",
        interval=timedelta(seconds=60),
        continuous=False,
        running=False,
        started_at=None,
        next_due=now + timedelta(seconds=60),
        failures=2,
        backoff_seconds=120.0,
    )
    runner.sync_schedule([snap])
    row = SourceSchedule.objects.get(source="neigh")
    assert row.interval == timedelta(seconds=60)
    assert row.continuous is False
    assert row.running is False
    assert row.next_due == snap.next_due
    assert row.consecutive_failures == 2
    assert row.backoff_seconds == 120.0
    assert row.last_run == newer


@pytest.mark.django_db
def test_run_prunes_stale_source_schedules(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS
    now = timezone.now()
    SourceSchedule.objects.create(source="obsolete-source", interval=timedelta(minutes=5), updated_at=now)
    SourceSchedule.objects.create(source="neigh", interval=timedelta(minutes=1), updated_at=now)

    class FakeScheduler(Scheduler):
        @override
        def run(self, stop: threading.Event) -> None:
            pass

    monkeypatch.setattr(runner, "Scheduler", FakeScheduler)
    runner.run(threading.Event())
    assert not SourceSchedule.objects.filter(source="obsolete-source").exists()
    assert SourceSchedule.objects.filter(source="neigh").exists()


@pytest.mark.django_db
def test_poll_scan_requests_triggers_deduplicates_and_ignores() -> None:
    now = timezone.now()
    clock = FakeClock()
    idle_rec = Recorder(clock)
    stuck = Stuck()

    def spawn(name: str, target: object) -> object:
        if name in ("busy", "passive"):
            return stuck
        assert callable(target)
        return spawn_inline(name, target)

    sched = Scheduler(
        [
            Job("idle", interval=300, timeout=10, run=idle_rec, jitter=0.0),
            Job("busy", interval=300, timeout=30, run=lambda timeout: True, jitter=0.0),
            Job("passive", interval=60, timeout=math.inf, run=lambda timeout: True, jitter=0.0),
        ],
        clock=clock,
        spawn=spawn,  # type: ignore[arg-type]
        random_fraction=lambda: 0.0,
    )
    # Initial step runs idle once (now idle until t=300), and starts busy + passive.
    sched.step()
    assert idle_rec.times == [0]

    # No pending requests -> returns 0 with no writes.
    assert runner.poll_scan_requests(sched) == 0

    req_idle_1 = ScanRequest.objects.create(source="idle", requested_by="admin", created=now)
    req_idle_2 = ScanRequest.objects.create(source="idle", requested_by="admin", created=now + timedelta(seconds=1))
    req_busy = ScanRequest.objects.create(source="busy", requested_by="admin", created=now)
    req_busy_late = ScanRequest.objects.create(
        source="busy", requested_by="admin", created=timezone.now() + timedelta(seconds=5)
    )
    req_passive = ScanRequest.objects.create(source="passive", requested_by="admin", created=now)
    req_unknown = ScanRequest.objects.create(source="unknown", requested_by="admin", created=now)
    req_targeted = ScanRequest.objects.create(source="nmap", target="192.0.2.10", requested_by="admin", created=now)

    clock.time += 10
    assert runner.poll_scan_requests(sched) == 5

    for req in (req_idle_1, req_idle_2, req_busy, req_passive, req_unknown, req_targeted):
        req.refresh_from_db()

    assert req_idle_1.handled is not None
    assert req_idle_1.outcome == ScanRequest.Outcome.TRIGGERED
    assert req_idle_1.status == ScanRequest.Status.OK
    assert req_idle_2.handled is not None
    assert req_idle_2.outcome == ScanRequest.Outcome.IGNORED
    assert req_idle_2.status == ScanRequest.Status.IGNORED
    # busy started after req_busy, so that run serves it; req_busy_late waits for the next run.
    assert req_busy.handled is not None
    assert req_busy.outcome == ScanRequest.Outcome.TRIGGERED
    req_busy_late.refresh_from_db()
    assert req_busy_late.handled is None
    assert req_passive.handled is not None
    assert req_passive.outcome == ScanRequest.Outcome.IGNORED
    assert req_unknown.handled is not None
    assert req_unknown.outcome == ScanRequest.Outcome.IGNORED
    # Targeted request (reserved for #32) is left untouched.
    assert req_targeted.handled is None
    assert req_targeted.outcome == ""
    assert req_targeted.status == ScanRequest.Status.PENDING

    # Next step runs idle immediately.
    sched.step()
    assert idle_rec.times == [0, 10]


@pytest.mark.django_db
def test_passive_updates_source_schedule_last_run() -> None:
    now = timezone.now()
    sched = SourceSchedule.objects.create(
        source=passive.SOURCE, interval=timedelta(minutes=1), continuous=True, running=True, updated_at=now
    )
    stop = threading.Event()
    stop.set()
    s1, s2 = socket.socketpair()
    try:
        s2.close()
        assert passive.run(
            LAN,
            stop,
            flush_interval=timedelta(seconds=5),
            report_interval=timedelta(minutes=5),
            gap=timedelta(minutes=15),
            open_socket=lambda _name: s1,
        )
    finally:
        s1.close()
    sched.refresh_from_db()
    assert sched.last_run is not None
    assert sched.last_run.source == passive.SOURCE
    assert sched.last_run.status == ScanRun.Status.OK


@pytest.mark.django_db
def test_drop_stale_scan_requests_ignores_only_pending_whole_source_requests() -> None:
    now = timezone.now()
    stale = ScanRequest.objects.create(source="neigh", created=now)
    targeted = ScanRequest.objects.create(source="nmap", target="192.0.2.10", created=now)
    runner.drop_stale_scan_requests()
    stale.refresh_from_db()
    targeted.refresh_from_db()
    assert stale.handled is not None
    assert stale.outcome == ScanRequest.Outcome.IGNORED
    assert stale.status == ScanRequest.Status.IGNORED
    assert targeted.handled is None


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_idle_makes_no_scan_run(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    def should_not_run(*_args: object, **_kwargs: object) -> str:
        nonlocal called
        called = True
        return ""

    monkeypatch.setattr(nmap, "run", should_not_run)
    job = runner.nmap_job()
    assert job.on_demand is True
    assert job.run(30) is True
    assert called is False
    assert not ScanRun.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_runs_pending_request_and_ingests_facts(monkeypatch: pytest.MonkeyPatch) -> None:
    now = timezone.now()
    ingest.ingest(
        [
            ingest.Observation(
                mac="02:00:5e:00:00:14",
                source="arp-scan",
                seen=now - timedelta(minutes=1),
                address=ipaddress.ip_address("192.0.2.20"),
            )
        ],
        gap=timedelta(minutes=5),
    )
    iface = Interface.objects.get(mac="02:00:5e:00:00:14")
    req = ScanRequest.objects.create(
        source=nmap.SOURCE,
        target="192.0.2.20",
        profile=ScanRequest.Profile.STANDARD,
        device=iface.device,
        interface=iface,
        requested_by="netadmin",
        created=now,
    )

    raw = read_fixture("nmap_ipv4.xml")
    calls: list[tuple[str, IPAddress, str, float]] = []

    def fake_run(interface: str, target: IPAddress, *, profile: str, timeout: float) -> str:
        calls.append((interface, target, profile, timeout))
        return raw

    monkeypatch.setattr(nmap, "run", fake_run)
    assert runner.nmap_job().run(120) is True
    assert calls == [("eth1", ipaddress.IPv4Address("192.0.2.20"), "standard", 120)]

    req.refresh_from_db()
    assert req.status == ScanRequest.Status.OK
    assert req.outcome == ScanRequest.Outcome.TRIGGERED
    assert req.started is not None
    assert req.finished is not None
    assert req.handled is not None
    assert req.result_summary == "3 open ports (22/tcp, 80/tcp, 443/tcp); OS: Linux 5.4 - 5.15 (96%)"
    assert req.scan_run is not None

    scan = req.scan_run
    assert (scan.source, scan.status, scan.observation_count, scan.new_interface_count) == ("nmap", "ok", 1, 0)
    assert scan.get_raw_output() == raw
    assert list(scan.interfaces.values_list("mac", flat=True)) == ["02:00:5e:00:00:14"]
    assert set(Fact.objects.filter(interface=iface, source="nmap").values_list("key", "value")) == {
        ("device_type", "general purpose"),
        ("hostname", "server.example.lan"),
        ("os", "Linux 4.15 - 5.19 (92%)"),
        ("os", "Linux 5.4 - 5.15 (96%)"),
        ("service", "22/tcp ssh (OpenSSH 9.6p1 Ubuntu Linux)"),
        ("service", "443/tcp https"),
        ("service", "80/tcp http (nginx 1.24.0)"),
    }


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_records_tool_failure_without_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    req = ScanRequest.objects.create(
        source=nmap.SOURCE,
        target="192.0.2.20",
        profile=ScanRequest.Profile.STANDARD,
        created=timezone.now(),
    )

    def fail(interface: str, target: IPAddress, *, profile: str, timeout: float) -> str:
        raise ToolError("nmap timed out after 120s")

    monkeypatch.setattr(nmap, "run", fail)
    # Returns True so the polling job does not back off.
    assert runner.nmap_job().run(120) is True

    req.refresh_from_db()
    assert req.status == ScanRequest.Status.FAILED
    assert req.finished is not None
    assert req.result_summary == "nmap timed out after 120s"
    assert req.scan_run is not None
    assert req.scan_run.status == ScanRun.Status.FAILED
    assert req.scan_run.error == "nmap timed out after 120s"


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_rejects_invalid_target_without_scan_run() -> None:
    req = ScanRequest.objects.create(
        source=nmap.SOURCE,
        target="198.51.100.50",
        profile=ScanRequest.Profile.STANDARD,
        created=timezone.now(),
    )
    assert runner.nmap_job().run(120) is True
    req.refresh_from_db()
    assert req.status == ScanRequest.Status.FAILED
    assert req.scan_run is None
    assert "outside LAN subnets" in req.result_summary
    assert not ScanRun.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_fails_request_on_unexpected_error(monkeypatch: pytest.MonkeyPatch) -> None:
    req = ScanRequest.objects.create(source=nmap.SOURCE, target="192.0.2.20", created=timezone.now())

    def boom() -> None:
        raise RuntimeError("database is locked")

    monkeypatch.setattr(runner, "find_lan_interface", boom)
    assert runner.nmap_job().run(120) is True
    req.refresh_from_db()
    assert req.status == ScanRequest.Status.FAILED
    assert req.finished is not None
    assert req.result_summary == "database is locked"


@pytest.mark.django_db
def test_mark_unfinished_runs_fails_running_scan_requests_only() -> None:
    now = timezone.now()
    running_req = ScanRequest.objects.create(
        source=nmap.SOURCE, target="192.0.2.20", status=ScanRequest.Status.RUNNING, started=now, created=now
    )
    pending_req = ScanRequest.objects.create(
        source=nmap.SOURCE, target="192.0.2.21", status=ScanRequest.Status.PENDING, created=now
    )
    runner.mark_unfinished_runs()
    running_req.refresh_from_db()
    pending_req.refresh_from_db()
    assert running_req.status == ScanRequest.Status.FAILED
    assert running_req.finished is not None
    assert "stopped before the scan finished" in running_req.result_summary
    assert pending_req.status == ScanRequest.Status.PENDING
    assert pending_req.finished is None


@pytest.mark.django_db
def test_on_demand_job_excluded_from_snapshots_and_trigger_now() -> None:
    sched = Scheduler(
        [
            Job("neigh", interval=60, timeout=10, run=lambda timeout: True, jitter=0.0),
            Job("nmap", interval=5, timeout=180, run=lambda timeout: True, jitter=0.0, on_demand=True),
        ],
        clock=FakeClock(),
        spawn=spawn_inline,
        random_fraction=lambda: 0.0,
    )
    assert [snap.name for snap in sched.snapshots()] == ["neigh"]
    assert sched.trigger_now("nmap") is False
    assert sched.running_since("nmap") is None


@pytest.mark.django_db
def test_activitywatch_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_AW_INTERVAL = timedelta(seconds=120)
    calls: list[float] = []

    def fake_run(*, timeout: float, puller: activitywatch.Puller) -> bool:
        calls.append(timeout)
        return True

    monkeypatch.setattr(activitywatch, "run", fake_run)
    job = runner.activitywatch_job()
    assert (job.name, job.interval, job.timeout) == ("activitywatch", 120, runner.AW_TIMEOUT)
    assert job.run(20)
    assert calls == [20]


@pytest.mark.django_db
def test_ai_usage_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_AI_USAGE_INTERVAL = timedelta(seconds=600)
    calls: list[float] = []

    def fake_run(*, timeout: float, prober: ai_usage.Prober) -> bool:
        calls.append(timeout)
        return True

    monkeypatch.setattr(ai_usage, "run", fake_run)
    job = runner.ai_usage_job()
    assert (job.name, job.interval, job.timeout) == ("ai_usage", 600, runner.AI_USAGE_TIMEOUT)
    assert job.run(20)
    assert calls == [20]


def test_ai_usage_job_host_address(monkeypatch: pytest.MonkeyPatch) -> None:
    host_addresses: list[ai_usage.HostAddress] = []

    def fake_prober(key_file: object, host_address: ai_usage.HostAddress) -> ai_usage.Prober:
        host_addresses.append(host_address)
        return lambda target, deadline: ""

    monkeypatch.setattr(ai_usage, "ssh_prober", fake_prober)
    monkeypatch.setattr(ai_usage, "run", lambda *, timeout, prober: True)
    runner.ai_usage_job().run(5)
    host_address = host_addresses[0]

    gateway = lan.HostGateway(interface="eth0", address=ipaddress.IPv4Address("198.51.100.1"))
    monkeypatch.setattr(runner, "find_lan_interface", lambda: LAN)
    monkeypatch.setattr(runner, "find_host_gateway", lambda interface: gateway)
    assert host_address() == gateway.address
    monkeypatch.setattr(runner, "find_host_gateway", lambda interface: None)
    with pytest.raises(activitywatch.PullError, match="^this machine: no bridge gateway$"):
        host_address()
    monkeypatch.setattr(runner, "find_lan_interface", lambda: None)
    with pytest.raises(activitywatch.PullError, match="^this machine: no LAN interface$"):
        host_address()


def test_adb_job(monkeypatch: pytest.MonkeyPatch, settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_ADB_INTERVAL = timedelta(seconds=90)
    settings.NETRECON_GAP_INTERVALS = 3
    settings.NETRECON_ADB_HOME = tmp_path / "adb"
    service = adb.TlsService(serial="EXAMPLE0001", addresses=(), port=40001)
    found: list[Sequence[adb.TlsService]] = []

    def fake_run(server: adb.Adb, *, timeout: float, gap: timedelta, discover: adb.Discover) -> bool:
        assert isinstance(server, AdbServer)
        assert (server.home, timeout, gap) == (tmp_path / "adb", 20, timedelta(seconds=270))
        found.append(discover(3.0))
        return True

    monkeypatch.setattr(adb, "run", fake_run)
    monkeypatch.setattr(adb, "discover_tls", lambda interface, window, service_type: [service])
    job = runner.adb_job(AdbServer(settings.NETRECON_ADB_HOME))
    assert (job.name, job.interval, job.timeout) == ("adb", 90, runner.ADB_TIMEOUT)
    monkeypatch.setattr(runner, "find_lan_interface", lambda: LAN)
    assert job.run(20)
    monkeypatch.setattr(runner, "find_lan_interface", lambda: None)
    assert job.run(20)
    assert found == [[service], []]


def test_adb_pair_job(monkeypatch: pytest.MonkeyPatch, settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_ADB_INTERVAL = timedelta(seconds=90)
    settings.NETRECON_GAP_INTERVALS = 3
    server = AdbServer(tmp_path / "adb")
    calls: list[tuple[adb.Adb, float, timedelta]] = []

    def fake_process(server: adb.Adb, *, timeout: float, gap: timedelta, discover: object) -> None:
        assert discover is runner.discover_adb
        calls.append((server, timeout, gap))

    monkeypatch.setattr(adb_pair, "process_one", fake_process)
    job = runner.adb_pair_job(server)
    assert (job.name, job.interval, job.timeout, job.on_demand) == ("adb_pair", 2, runner.ADB_PAIR_TIMEOUT, True)
    assert job.run(20)
    assert calls == [(server, 20, timedelta(seconds=270))]


@pytest.mark.django_db
def test_mark_unfinished_runs_fails_adb_requests() -> None:
    pending = AdbRequest.objects.create(kind="pair", address="192.0.2.30", port=37123, code="123456")
    done = AdbRequest.objects.create(kind="find", status="ok")
    runner.mark_unfinished_runs()
    pending.refresh_from_db()
    done.refresh_from_db()
    assert (pending.status, pending.message, pending.code) == ("failed", "collector restarted", "")
    assert pending.finished is not None
    assert done.status == "ok"


@pytest.mark.django_db
def test_run_creates_ssh_client_key(settings: Settings) -> None:
    stop = threading.Event()
    stop.set()
    runner.run(stop, Scheduler([]))
    assert sshkey.read_public_key(settings.NETRECON_SSH_CLIENT_KEY_FILE) is not None


@pytest.mark.django_db
def test_ensure_ssh_client_key_reports_errors(settings: Settings, tmp_path: Path) -> None:
    settings.NETRECON_SSH_CLIENT_KEY_FILE = tmp_path / "missing" / "ssh_client_key"
    runner.ensure_ssh_client_key()
    assert "Could not create SSH client key" in Event.objects.get().detail


@pytest.mark.django_db
def test_update_check_job(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    sha = "0123456789abcdef0123456789abcdef01234567"
    settings.NETRECON_UPDATE_CHECK_INTERVAL = timedelta(seconds=1800)
    settings.NETRECON_IMAGE = f"ghcr.io/example/netrecon:sha-{sha}"
    settings.NETRECON_GITHUB_REPO = "skissane/netrecon"
    calls: list[tuple[str, str, str, float]] = []

    def fake_run(running_sha: str, *, repo: str, ghcr_repo: str, timeout: float) -> bool:
        calls.append((running_sha, repo, ghcr_repo, timeout))
        return True

    monkeypatch.setattr(update_check, "run", fake_run)
    job = runner.update_check_job()
    assert (job.name, job.interval, job.timeout) == ("update_check", 1800, runner.UPDATE_CHECK_TIMEOUT)
    assert job.run(15)
    assert calls == [(sha, "skissane/netrecon", "example/netrecon", 15)]


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_find_host_gateway_skips_when_unset_and_does_not_raise_collector_error(
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(runner, "_last_host_gateway_state", None)
    interface = runner.find_lan_interface()
    assert interface is not None

    # With NETRECON_HOST_MACS empty, detect_host_gateway is not called at all.
    settings.NETRECON_HOST_MACS = frozenset()
    monkeypatch.setattr(
        lan,
        "detect_host_gateway",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("should not be called")),
    )
    assert runner.find_host_gateway(interface) is None

    # ToolError logs once on state change and creates no collector_error Event.
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    monkeypatch.setattr(
        lan,
        "detect_host_gateway",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ToolError("ip route failed")),
    )
    caplog.clear()
    with caplog.at_level("WARNING"):
        assert runner.find_host_gateway(interface) is None
        assert runner.find_host_gateway(interface) is None
    assert caplog.text.count("host gateway:") == 1
    assert not Event.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_ssh_job_probes_host_via_bridge_gateway(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    host_mac = "02:00:5e:00:00:01"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})
    ingest.sync_host(settings.NETRECON_HOST_MACS, settings.NETRECON_HOST_IPS)

    bridge_gw = lan.HostGateway(interface="eth0", address=ipaddress.IPv4Address("198.51.100.1"))
    monkeypatch.setattr(runner, "find_host_gateway", lambda _iface: bridge_gw)

    raw = json.dumps(
        {
            "replies": [],
            "host": {
                "address": "198.51.100.1",
                "banner": base64.b64encode(b"SSH-2.0-OpenSSH_9.9\r\n").decode("ascii"),
                "kexinit": None,
                "hostkey": None,
            },
            "neighbours": [],
        }
    )
    seen_hosts: list[ipaddress.IPv4Address | None] = []

    def fake_run(
        interface: lan.Link,
        targets: list[IPAddress],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        seen_hosts.append(host)
        return raw

    monkeypatch.setattr(ssh, "run", fake_run)
    assert runner.ssh_job().run(30)
    assert seen_hosts == [bridge_gw.address]
    assert dict(Fact.objects.filter(interface__mac=host_mac, source="ssh").values_list("key", "value")) == {
        "banner": "SSH-2.0-OpenSSH_9.9"
    }
    assert not AddressSighting.objects.filter(address="198.51.100.1").exists()
    assert not Event.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_netbios_job_probes_host_via_bridge_gateway(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    host_mac = "02:00:5e:00:00:01"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})
    ingest.sync_host(settings.NETRECON_HOST_MACS)

    bridge_gw = lan.HostGateway(interface="eth0", address=ipaddress.IPv4Address("198.51.100.1"))
    monkeypatch.setattr(runner, "find_host_gateway", lambda _iface: bridge_gw)

    fixture = json.loads(read_fixture("netbios.json"))
    raw = json.dumps(
        {
            "responses": [],
            "host": {"address": "198.51.100.1", "packet": fixture["responses"][0]["packet"]},
            "neighbours": [],
        }
    )
    seen_hosts: list[ipaddress.IPv4Address | None] = []

    def fake_run(
        interface: lan.Link,
        targets: list[ipaddress.IPv4Address],
        *,
        host: ipaddress.IPv4Address | None = None,
        timeout: float,
    ) -> str:
        seen_hosts.append(host)
        return raw

    monkeypatch.setattr(netbios, "run", fake_run)
    assert runner.netbios_job().run(15)
    assert seen_hosts == [bridge_gw.address]
    assert Fact.objects.filter(interface__mac=host_mac, source="netbios", key="hostname").exists()
    assert not AddressSighting.objects.filter(address="198.51.100.1").exists()
    assert not Event.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_scans_host_via_bridge_and_ignores_xml_mac(
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
) -> None:
    host_mac = "02:00:5e:00:00:01"
    settings.NETRECON_HOST_MACS = frozenset({host_mac})
    host_device = ingest.sync_host(settings.NETRECON_HOST_MACS)
    assert host_device is not None
    host_iface = Interface.objects.get(mac=host_mac)

    bridge_gw = lan.HostGateway(interface="eth0", address=ipaddress.IPv4Address("198.51.100.1"))
    monkeypatch.setattr(runner, "find_host_gateway", lambda _iface: bridge_gw)

    calls: list[tuple[str, IPAddress]] = []

    def fake_nmap_run(interface: str, target: IPAddress, *, profile: str, timeout: float) -> str:
        calls.append((interface, target))
        return read_fixture("nmap_ipv4.xml")

    monkeypatch.setattr(nmap, "run", fake_nmap_run)
    req = ScanRequest.objects.create(
        source=nmap.SOURCE,
        target=nmap.HOST_TARGET,
        profile=ScanRequest.Profile.STANDARD,
        device=host_device,
        interface=host_iface,
        status=ScanRequest.Status.PENDING,
        created=timezone.now(),
    )

    assert runner.process_one_nmap_request(180.0)
    assert calls == [("eth0", ipaddress.IPv4Address("198.51.100.1"))]
    req.refresh_from_db()
    assert req.status == ScanRequest.Status.OK
    assert Fact.objects.filter(interface=host_iface, source="nmap", key="service").exists()
    # XML MAC (02:00:5e:00:00:20) and bridge/XML IP must NOT be recorded.
    assert not Interface.objects.filter(mac="02:00:5e:00:00:20").exists()
    assert not AddressSighting.objects.exists()
    assert not Event.objects.exists()


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_host_target_fails_without_bridge_gateway(
    monkeypatch: pytest.MonkeyPatch,
    settings: Settings,
) -> None:
    settings.NETRECON_HOST_MACS = frozenset({"02:00:5e:00:00:01"})
    host_device = ingest.sync_host(settings.NETRECON_HOST_MACS)
    assert host_device is not None
    monkeypatch.setattr(runner, "find_host_gateway", lambda _iface: None)

    req = ScanRequest.objects.create(
        source=nmap.SOURCE,
        target=nmap.HOST_TARGET,
        profile=ScanRequest.Profile.STANDARD,
        device=host_device,
        status=ScanRequest.Status.PENDING,
        created=timezone.now(),
    )
    assert runner.process_one_nmap_request(180.0)
    req.refresh_from_db()
    assert req.status == ScanRequest.Status.FAILED
    assert req.result_summary == "no bridge gateway to this machine"
    assert not ScanRun.objects.exists()


def _failed_nmap_summary(target: str) -> str:
    req = ScanRequest.objects.create(source=nmap.SOURCE, target=target, created=timezone.now())
    assert runner.nmap_job().run(120) is True
    req.refresh_from_db()
    assert req.status == ScanRequest.Status.FAILED
    assert req.scan_run is None
    return req.result_summary


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_without_an_interface_or_host_mac(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    monkeypatch.setattr(runner, "find_lan_interface", lambda: None)
    assert _failed_nmap_summary("192.0.2.20") == "no LAN interface"
    assert _failed_nmap_summary(nmap.HOST_TARGET) == "no LAN interface"
    settings.NETRECON_HOST_MACS = frozenset()
    assert _failed_nmap_summary(nmap.HOST_TARGET) == "NETRECON_HOST_MACS not set"


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_nmap_job_on_an_interface_without_a_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "find_lan_interface", lambda: dataclasses.replace(LAN, mac=None))
    monkeypatch.setattr(nmap, "run", lambda interface, target, *, profile, timeout: read_fixture("nmap_no_ports.xml"))
    req = ScanRequest.objects.create(source=nmap.SOURCE, target="192.0.2.40", created=timezone.now())
    assert runner.nmap_job().run(120) is True
    req.refresh_from_db()
    assert req.status == ScanRequest.Status.OK
