import ipaddress
import logging
import time
from collections.abc import Sequence
from datetime import timedelta
from typing import override

import pytest
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector.sources import adb, adb_pair
from netrecon.collector.sources.adb import ProbeError, TlsService
from netrecon.inventory.models import AdbRequest, AdbTarget, Fact, Interface, ScanRun
from tests.collector.sources.test_adb import SHELL, TCP, FakeAdb
from tests.inventory.factories import make_interface, make_sighting

ADDRESS = ipaddress.ip_address("192.0.2.30")
TLS = "192.0.2.30:40001"
GAP = timedelta(minutes=3)
CODE = "123456"
PAIRED = "Successfully paired to 192.0.2.30:37123 [guid=adb-EXAMPLE-0001-aB3dE6]\n"
SERVICE = TlsService("EXAMPLE-0001", (ADDRESS,), 40001)


class PairingAdb(FakeAdb):
    """``FakeAdb`` that also pairs, and can ask for permission: ``prompts`` is how many times
    ``adb devices`` shows the device waiting before someone accepts (-1 for never)."""

    def __init__(self, reachable: dict[str, str] | None = None, *, paired: str = PAIRED, prompts: int = 0) -> None:
        super().__init__(reachable)
        self.paired = paired
        self.prompts = prompts
        self.started = False

    @override
    def start(self, *, timeout: float) -> None:
        super().start(timeout=timeout)
        self.started = True

    @override
    def run(self, *args: str, timeout: float) -> str:
        assert self.started
        # The code is no longer in the database by the time adb runs.
        assert not AdbRequest.objects.exclude(code="").exists()
        match args:
            case ("pair", endpoint, code):
                self.calls.append(f"pair {endpoint} {code}")
                return self.paired
            case ("connect", name) if self.prompts:
                self.calls.append(f"connect {name}")
                self.connections[name] = "unauthorized"
                return f"failed to authenticate to {name}\n"
            case ("devices", "-l") if "unauthorized" in self.connections.values():
                output = super().run(*args, timeout=timeout)
                self.prompts -= 1
                if self.prompts == 0:
                    self.connections = dict.fromkeys(self.connections, "device")
                return output
        return super().run(*args, timeout=timeout)


class Browser:
    """mDNS where each browse finds the next of ``results``, and the last one from then on."""

    def __init__(self, *results: Sequence[TlsService]) -> None:
        self.results = list(results)
        self.service_types: list[str] = []

    def __call__(self, window: float, service_type: str = adb.TLS_SERVICE_TYPE) -> list[TlsService]:
        self.service_types.append(service_type)
        return list(self.results.pop(0) if len(self.results) > 1 else self.results[0])


@pytest.fixture(autouse=True)
def _lan(settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]
    settings.NETRECON_HOST_IPS = frozenset({ipaddress.ip_address("192.0.2.10")})


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Sleeping moves the clock on instead of waiting. The list holds the time."""
    now = [time.monotonic()]

    def sleep(seconds: float) -> None:
        now[0] += seconds

    monkeypatch.setattr(time, "sleep", sleep)
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    return now


@pytest.fixture
def interface(db: None) -> Interface:
    now = timezone.now()
    interface = make_interface("02:00:5e:00:00:30", first_seen=now)
    make_sighting(interface, "192.0.2.30", first_seen=now)
    return interface


def process(server: FakeAdb, browser: Browser | None = None, **fields: object) -> AdbRequest:
    """Make a request, have the collector carry it out, and return it."""
    request = AdbRequest.objects.create(**fields)
    adb_pair.process_one(server, timeout=90, gap=GAP, discover=browser or Browser([]))
    request.refresh_from_db()
    assert request.finished is not None
    assert request.code == ""
    return request


def pair(server: FakeAdb, browser: Browser | None = None) -> AdbRequest:
    return process(server, browser, kind="pair", address="192.0.2.30", port=37123, code=CODE)


def connect(server: FakeAdb, address: str = "192.0.2.30") -> AdbRequest:
    return process(server, kind="connect", address=address)


# --- Parsing -----------------------------------------------------------------


def test_parse_pair() -> None:
    assert adb_pair.parse_pair(PAIRED) == "EXAMPLE-0001"
    assert adb_pair.parse_pair("Successfully paired to 192.0.2.30:37123 [guid=something]\n") == ""
    with pytest.raises(ProbeError, match="^Wrong password or connection was dropped.$"):
        adb_pair.parse_pair("Failed: Wrong password or connection was dropped.\n")
    with pytest.raises(ProbeError, match="^adb pair: no output$"):
        adb_pair.parse_pair("")


@pytest.mark.parametrize(
    ("address", "error"),
    [
        ("tv.example.com", "invalid address: 'tv.example.com'"),
        ("198.51.100.1", "outside LAN subnets: 198.51.100.1"),
        ("192.0.2.10", "this machine: 192.0.2.10"),
        ("fe80::30", "not IPv4: fe80::30"),
    ],
)
def test_parse_target_rejects(address: str, error: str) -> None:
    with pytest.raises(ValueError, match=f"^{error}$"):
        adb_pair.parse_target(address)


# --- Finding -----------------------------------------------------------------


@pytest.mark.django_db
def test_nothing_requested() -> None:
    server = PairingAdb()
    adb_pair.process_one(server, timeout=90, gap=GAP, discover=Browser([]))
    assert not server.started


@pytest.mark.django_db
def test_find() -> None:
    elsewhere = ipaddress.ip_address("198.51.100.1")
    browser = Browser([TlsService("EXAMPLE-0001", (elsewhere, ADDRESS), 37123), TlsService("", (ADDRESS,), 37123)])
    request = process(PairingAdb(), browser, kind="find")
    assert (request.status, request.message, request.found) == ("ok", "", [["192.0.2.30", 37123]])
    assert browser.service_types == [adb.PAIRING_SERVICE_TYPE]

    request = process(PairingAdb(), kind="find")
    assert (request.status, request.message, request.found) == ("ok", "no device is showing a pairing code", [])


# --- Pairing -----------------------------------------------------------------


def test_pair(interface: Interface, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    server = PairingAdb({TLS: SHELL})
    # The device takes a moment to advertise its port.
    browser = Browser([], [SERVICE])
    request = pair(server, browser)
    assert (request.status, request.message) == ("ok", "paired")
    assert server.calls == [f"pair 192.0.2.30:37123 {CODE}", f"connect {TLS}", f"shell {TLS}"]
    assert browser.service_types == [adb.TLS_SERVICE_TYPE] * 2
    target = AdbTarget.objects.get()
    assert (target.device, target.transport, target.serial) == (interface.device, "tls", "EXAMPLE-0001")
    assert target.last_success_at is not None
    assert Fact.objects.filter(source="adb", key="model", value="Example TV [4K]").exists()
    assert CODE not in caplog.text


def test_pair_without_connecting(interface: Interface) -> None:
    request = pair(PairingAdb())
    assert (request.status, request.message) == ("ok", "paired; not connected: wireless debugging not advertised")
    target = AdbTarget.objects.get()
    assert (target.enabled, target.last_error) == (True, "wireless debugging not advertised")


def test_pair_replaces_the_devices_target(interface: Interface) -> None:
    AdbTarget.objects.create(device=interface.device, transport="tcp", serial="EXAMPLE-0009", enabled=False)
    pair(PairingAdb({TLS: SHELL}), Browser([SERVICE]))
    target = AdbTarget.objects.get()
    assert (target.transport, target.serial, target.enabled) == ("tls", "EXAMPLE-0001", True)


def test_pair_wrong_code(interface: Interface) -> None:
    request = pair(PairingAdb(paired="Failed: Wrong password or connection was dropped.\n"))
    assert (request.status, request.message) == ("failed", "Wrong password or connection was dropped.")
    assert not AdbTarget.objects.exists()


def test_pair_without_a_code(interface: Interface) -> None:
    request = process(PairingAdb(), kind="pair", address="192.0.2.30", port=37123)
    assert (request.status, request.message) == ("failed", "no port or pairing code")


# --- Connecting --------------------------------------------------------------


def test_connect_after_the_prompt(interface: Interface, monkeypatch: pytest.MonkeyPatch) -> None:
    server = PairingAdb({TCP: SHELL}, prompts=3)
    messages = []
    run = server.run

    def recording_run(*args: str, timeout: float) -> str:
        messages.append(AdbRequest.objects.get().message)
        return run(*args, timeout=timeout)

    monkeypatch.setattr(server, "run", recording_run)
    request = connect(server)
    assert (request.status, request.message) == ("ok", "connected")
    # Asked once, however long it takes.
    assert server.calls == [f"connect {TCP}", f"shell {TCP}"]
    assert set(messages) == {"accept the prompt on the device, if it shows one"}
    target = AdbTarget.objects.get()
    assert (target.device, target.transport, target.serial) == (interface.device, "tcp", "EXAMPLE-0001")
    assert not ScanRun.objects.exists()


def test_connect_not_accepted(interface: Interface, clock: list[float]) -> None:
    started = clock[0]
    server = PairingAdb({TCP: SHELL}, prompts=-1)
    request = connect(server)
    assert (request.status, request.message) == ("failed", "not accepted on the device")
    assert server.calls == [f"connect {TCP}"]
    assert 85 <= clock[0] - started <= 90
    assert not AdbTarget.objects.exists()


def test_connect_refused(interface: Interface) -> None:
    request = connect(PairingAdb())
    assert (request.status, request.message) == ("failed", f"failed to connect to '{TCP}': Connection refused")


def test_connect_checks_the_address(interface: Interface) -> None:
    server = PairingAdb({TCP: SHELL})
    assert connect(server, "198.51.100.1").message == "outside LAN subnets: 198.51.100.1"
    assert connect(server, "192.0.2.31").message == "no device seen at 192.0.2.31"
    interface.device.friendly_name = "Example TV"
    interface.device.ignored = True
    interface.device.save()
    assert connect(server).message == "Example TV is ignored"
    assert server.calls == []


def test_failures_are_recorded(interface: Interface, monkeypatch: pytest.MonkeyPatch) -> None:
    server = PairingAdb()
    server.start_error = "adb not found"
    request = connect(server)
    assert (request.status, request.message) == ("failed", "adb not found")

    def broken(address: str) -> None:
        raise RuntimeError

    monkeypatch.setattr(adb_pair, "parse_target", broken)
    request = connect(server)
    assert (request.status, request.message) == ("failed", "RuntimeError")


# --- Alongside the adb job -----------------------------------------------------


def _check(server: FakeAdb) -> bool:
    return adb.run(server, timeout=30, gap=GAP, discover=Browser([]))


def test_adb_job_leaves_a_device_being_paired_alone(interface: Interface) -> None:
    request = AdbRequest.objects.create(kind="connect", address="192.0.2.30", status="running")
    server = FakeAdb(connections={TCP: "unauthorized", "192.0.2.31:5555": "device"})
    # Stopping the server would drop the connection.
    assert _check(server)
    assert not server.stopped

    other = make_interface("02:00:5e:00:00:32", first_seen=timezone.now())
    AdbTarget.objects.create(device=other.device, transport="tcp")
    assert _check(server)
    assert server.connections == {TCP: "unauthorized"}

    request.status = AdbRequest.Status.FAILED
    request.save()
    assert _check(server)
    assert server.connections == {}
