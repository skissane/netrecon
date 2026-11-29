import ipaddress
import os
import signal
import threading
from io import StringIO

import pytest
from django.core.management import call_command
from pytest_django.fixtures import Settings

from netrecon.collector import lan, runner
from netrecon.collector.sources import neigh
from netrecon.collector.tools import ToolError
from netrecon.inventory.models import AddressSighting, CollectorHeartbeat, Event, Interface, ScanRun
from tests.fixtures import read_fixture


def test_run_calls_work_until_stopped() -> None:
    stop = threading.Event()
    calls = []

    def work() -> None:
        calls.append(1)
        if len(calls) == 3:
            stop.set()

    runner.run(stop, 0, work)
    assert len(calls) == 3


def test_run_survives_failing_pass(caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    calls = []

    def work() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("boom")
        stop.set()

    runner.run(stop, 0, work)
    assert len(calls) == 2
    assert "Collector pass failed" in caplog.text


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
    calls: list[float] = []
    monkeypatch.setattr(runner, "run_once", calls.append)
    call_command("collector", "--once", "--interval", "30", stdout=StringIO())
    assert calls == [30]


def test_command_loops_until_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(stop: threading.Event, interval: float, work: object = None) -> None:
        assert interval == 5
        stop.set()

    monkeypatch.setattr(runner, "stop_on_signals", lambda stop: None)
    monkeypatch.setattr(runner, "run", fake_run)
    call_command("collector", "--interval", "5")


def test_run_defaults_to_run_once(monkeypatch: pytest.MonkeyPatch) -> None:
    stop = threading.Event()
    calls = []

    def fake_run_once(interval: float) -> None:
        calls.append(interval)
        stop.set()

    monkeypatch.setattr(runner, "run_once", fake_run_once)
    runner.run(stop, 0)
    assert calls == [0]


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


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_discovers_neighbours(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = read_fixture("ip_neigh.json")
    monkeypatch.setattr(neigh, "run", lambda interface: raw)
    runner.run_once(60)
    runner.run_once(60)

    assert CollectorHeartbeat.objects.get().last_alive is not None
    first, second = ScanRun.objects.order_by("started", "pk")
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
    monkeypatch.setattr(neigh, "run", lambda interface: raw)
    runner.run_once(60)
    assert Interface.objects.get().is_self


@pytest.mark.django_db
@pytest.mark.usefixtures("lan_found")
def test_run_once_records_a_failed_source(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(interface: str) -> str:
        raise ToolError("ip exited with status 1: nope")

    monkeypatch.setattr(neigh, "run", fail)
    runner.run_once(60)
    scan = ScanRun.objects.get()
    assert (scan.status, scan.error) == ("failed", "ip exited with status 1: nope")
    assert scan.finished is not None
    assert not Interface.objects.exists()


@pytest.mark.django_db
def test_run_once_without_subnets(settings: Settings, caplog: pytest.LogCaptureFixture) -> None:
    settings.NETRECON_LAN_SUBNETS = []
    runner.run_once(60)
    assert CollectorHeartbeat.objects.exists()
    assert not ScanRun.objects.exists()
    assert "nothing to discover" in caplog.text


@pytest.mark.django_db
def test_run_once_without_lan_interface(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = SUBNETS

    def not_found(subnets: object) -> lan.Link:
        raise lan.LanInterfaceNotFound("No interface has an address in the LAN subnets (192.0.2.0/24)")

    monkeypatch.setattr(lan, "detect_lan_interface", not_found)
    runner.run_once(60)
    runner.run_once(60)
    # One event, not one per pass, until it's acknowledged.
    event = Event.objects.get()
    assert event.kind == Event.Kind.COLLECTOR_ERROR
    assert "192.0.2.0/24" in event.detail
    assert not ScanRun.objects.exists()
    event.acknowledged = True
    event.save()
    runner.run_once(60)
    assert Event.objects.count() == 2
