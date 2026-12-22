import ipaddress
import socket
import time
from collections.abc import Callable, Sequence
from datetime import timedelta
from typing import override

import pytest
import zeroconf
from django.utils import timezone
from pytest_django.fixtures import Settings

from netrecon.collector import lan
from netrecon.collector.sources import adb, mdns
from netrecon.collector.sources.adb import ProbeError, TlsService
from netrecon.collector.tools import ToolError
from netrecon.inventory.models import AdbTarget, AddressSighting, Event, Fact, ScanRun
from tests.fixtures import read_fixture
from tests.inventory.factories import make_interface, make_sighting

MAC = "02:00:5e:00:00:30"
ADDRESS = ipaddress.ip_address("192.0.2.30")
TCP = "192.0.2.30:5555"
# Older devices end lines with CRLF.
SHELL = read_fixture("adb_shell.txt").replace("\n", "\r\n")
GAP = timedelta(minutes=3)


class FakeAdb(adb.Adb):
    """adb with ``connections``; connecting to a name in ``reachable`` works, and running a command on it prints
    its value."""

    def __init__(self, reachable: dict[str, str] | None = None, connections: dict[str, str] | None = None) -> None:
        self.reachable = reachable or {}
        self.connections = connections or {}
        self.calls: list[str] = []
        self.start_error = ""
        self.stopped = False

    @override
    def start(self, *, timeout: float) -> None:
        if self.start_error:
            raise ToolError(self.start_error)

    @override
    def stop(self) -> None:
        self.stopped = True

    @override
    def run(self, *args: str, timeout: float) -> str:
        assert timeout > 0
        match args:
            case ("devices", "-l"):
                lines = [f"{name}  {state} transport_id:1" for name, state in self.connections.items()]
                return "\n".join(["List of devices attached", *lines, ""])
            case ("connect", name):
                self.calls.append(f"connect {name}")
                if name not in self.reachable:
                    return f"failed to connect to '{name}': Connection refused\n"
                self.connections[name] = "device"
                return f"connected to {name}\n"
            case ("disconnect", name):
                self.calls.append(f"disconnect {name}")
                if self.connections.pop(name, None) is None:
                    raise ToolError(f"adb exited with status 1: error: no such device '{name}'")
                return f"disconnected {name}\n"
            case ("-s", name, "shell", "-n", adb.COMMAND):
                self.calls.append(f"shell {name}")
                if name not in self.reachable:
                    raise ToolError("adb timed out after 5s")
                return self.reachable[name]
            case _:
                raise AssertionError(args)


def no_services(window: float) -> list[TlsService]:
    raise AssertionError("mDNS not needed")


def advertising(*services: TlsService) -> Callable[[float], Sequence[TlsService]]:
    return lambda window: services


def make_target(
    mac: str = MAC, address: str | None = "192.0.2.30", *, transport: str = "tcp", **fields: object
) -> AdbTarget:
    now = timezone.now()
    interface = make_interface(mac, first_seen=now)
    if address is not None:
        make_sighting(interface, address, first_seen=now)
    return AdbTarget.objects.create(device=interface.device, transport=transport, **fields)


def check(fake: FakeAdb, discover: adb.Discover = no_services) -> bool:
    return adb.run(fake, timeout=30, gap=GAP, discover=discover)


# --- Parsing -----------------------------------------------------------------


def test_parse_devices() -> None:
    assert adb.parse_devices(read_fixture("adb_devices.txt")) == {
        "192.0.2.30:5555": "device",
        "192.0.2.31:40001": "offline",
        "192.0.2.32:5555": "unauthorized",
        "[2001:db8:0:1::30]:5555": "device",
        "emulator-5554": "device",
    }
    assert adb.parse_devices("* daemon started successfully\nList of devices attached\n\n") == {}


def test_parse_connect() -> None:
    adb.parse_connect("connected to 192.0.2.30:5555\n")
    adb.parse_connect("already connected to 192.0.2.30:5555\n")
    with pytest.raises(ProbeError, match="^unauthorized; accept the prompt on the device$"):
        adb.parse_connect("failed to authenticate to 192.0.2.30:5555\n")
    with pytest.raises(ProbeError, match="^failed to connect to '192.0.2.30:5555': Connection refused$"):
        adb.parse_connect("failed to connect to '192.0.2.30:5555': Connection refused\nmore\n")
    with pytest.raises(ProbeError, match="^adb connect: no output$"):
        adb.parse_connect("")


def test_parse_shell() -> None:
    properties = adb.parse_shell(SHELL)
    assert properties == {
        "ro.build.version.release": "14",
        "ro.product.manufacturer": "Example",
        "ro.product.model": "Example TV [4K]",
        "ro.serialno": "EXAMPLE-0001",
    }
    assert adb.device_facts(properties) == (
        ("manufacturer", "Example"),
        ("model", "Example TV [4K]"),
        ("os", "Android 14"),
        ("serial", "EXAMPLE-0001"),
    )
    assert adb.device_facts({"ro.serialno": "unknown"}) == ()
    with pytest.raises(ProbeError, match="^unexpected output: sh: date: not found$"):
        adb.parse_shell("sh: date: not found\n")
    with pytest.raises(ProbeError, match="^unexpected output: none$"):
        adb.parse_shell("")


def _service_info(name: str, port: int | None = 40001) -> zeroconf.ServiceInfo:
    return zeroconf.ServiceInfo(
        adb.TLS_SERVICE_TYPE,
        f"{name}.{adb.TLS_SERVICE_TYPE}",
        port=port,
        addresses=[socket.inet_pton(socket.AF_INET, "192.0.2.30")],
    )


def test_tls_service() -> None:
    assert adb.tls_service(_service_info("adb-EXAMPLE-0001-aB3dE6")) == TlsService("EXAMPLE-0001", (ADDRESS,), 40001)
    assert adb.tls_service(_service_info("something")) == TlsService("", (ADDRESS,), 40001)
    assert adb.tls_service(_service_info("adb-EXAMPLE-0001-aB3dE6", port=None)) is None


@pytest.mark.parametrize("name", ["192.0.2.30:5555", "[2001:db8:0:1::30]:5555"])
def test_connection_name(name: str) -> None:
    address = adb.connection_address(name)
    assert address is not None
    assert adb.connection_name(address, 5555) == name


@pytest.mark.parametrize("name", ["emulator-5554", "EXAMPLE0001", "adb-EXAMPLE:x"])
def test_connection_address_not_a_network_connection(name: str) -> None:
    assert adb.connection_address(name) is None


# --- I/O -----------------------------------------------------------------------


def test_discover_tls(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    link = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=())
    infos = [_service_info("adb-EXAMPLE0001-aB3dE6"), _service_info("adb-EXAMPLE0002-aB3dE6", port=None)]
    monkeypatch.setattr(mdns, "browse", lambda interface, service_type, *, window: infos)
    assert adb.discover_tls(link, 3) == [TlsService("EXAMPLE0001", (ADDRESS,), 40001)]
    # An interface without addresses.
    monkeypatch.undo()
    assert adb.discover_tls(link, 3) == []
    assert "adb: mDNS browse failed" in caplog.text


def test_tls_endpoint(settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]
    device = adb.Device(target_id=1, transport="tls", serial="EXAMPLE0001", mac=MAC, address=ADDRESS)
    elsewhere = ipaddress.ip_address("198.51.100.1")
    moved = ipaddress.ip_address("192.0.2.40")
    link_local = ipaddress.ip_address("fe80::30")

    assert adb.tls_endpoint(device, [TlsService("EXAMPLE0001", (ADDRESS,), 40001)]) == (ADDRESS, 40001)
    assert adb.tls_endpoint(device, [TlsService("", (ADDRESS,), 40001)]) == (ADDRESS, 40001)
    # The serial finds it at an address no source has seen yet, but only on the LAN.
    services = [TlsService("EXAMPLE0002", (ADDRESS,), 1), TlsService("EXAMPLE0001", (link_local, elsewhere, moved), 2)]
    assert adb.tls_endpoint(device, services) == (moved, 2)
    for useless in ([], [TlsService("EXAMPLE0002", (ADDRESS,), 1)], [TlsService("EXAMPLE0001", (elsewhere,), 1)]):
        with pytest.raises(ProbeError, match="^wireless debugging not advertised$"):
            adb.tls_endpoint(device, useless)


def test_probe_after_deadline() -> None:
    fake = FakeAdb({TCP: SHELL})
    device = adb.Device(target_id=1, transport="tcp", serial="", mac=MAC, address=ADDRESS)
    assert adb.probe(fake, device, [], time.monotonic() - 1).error == "timed out"
    assert fake.calls == []


# --- Running ---------------------------------------------------------------------


@pytest.mark.django_db
def test_run_without_targets() -> None:
    make_target(enabled=False)
    ignored = make_target("02:00:5e:00:00:31", "192.0.2.31")
    ignored.device.ignored = True
    ignored.device.save()
    fake = FakeAdb()
    assert check(fake)
    assert fake.stopped
    assert not ScanRun.objects.exists()


@pytest.mark.django_db
def test_run_connects_then_keeps_the_connection() -> None:
    target = make_target(consecutive_failures=2, last_error="x")
    fake = FakeAdb({TCP: SHELL})
    assert check(fake)
    assert fake.calls == [f"connect {TCP}", f"shell {TCP}"]
    target.refresh_from_db()
    assert (target.serial, target.last_error, target.consecutive_failures) == ("EXAMPLE-0001", "", 0)
    assert target.last_success_at is not None
    assert target.last_success_at == target.last_attempt_at
    assert dict(Fact.objects.filter(interface__mac=MAC, source="adb").values_list("key", "value")) == {
        "manufacturer": "Example",
        "model": "Example TV [4K]",
        "os": "Android 14",
        "serial": "EXAMPLE-0001",
    }
    assert AddressSighting.objects.get().sources == ["adb"]
    scan = ScanRun.objects.get()
    assert (scan.status, scan.observation_count) == (ScanRun.Status.OK, 1)
    assert scan.get_raw_output() == f"device {target.device_id} (tcp): ok"
    assert [interface.mac for interface in scan.interfaces.all()] == [MAC]

    fake.calls.clear()
    assert check(fake)
    assert fake.calls == [f"shell {TCP}"]


@pytest.mark.django_db
def test_run_without_a_serial() -> None:
    target = make_target()
    assert check(FakeAdb({TCP: "1767225600\n[ro.serialno]: [unknown]\n"}))
    target.refresh_from_db()
    assert (target.serial, target.last_error) == ("", "")
    assert target.last_success_at is not None


@pytest.mark.django_db
def test_run_device_failures_dont_fail_the_run() -> None:
    off = make_target()
    unseen = make_target("02:00:5e:00:00:31", None)
    fake = FakeAdb()
    for failures in (1, 2, 3):
        assert check(fake)
        off.refresh_from_db()
        assert off.consecutive_failures == failures
    unseen.refresh_from_db()
    assert off.last_error == f"failed to connect to '{TCP}': Connection refused"
    assert off.last_success_at is None
    assert off.last_attempt_at is not None
    assert unseen.last_error == "no LAN address seen"
    assert not ScanRun.objects.exclude(status=ScanRun.Status.OK).exists()
    assert not Event.objects.filter(kind=Event.Kind.COLLECTOR_ERROR).exists()


@pytest.mark.django_db
def test_run_reconnects_a_dead_connection() -> None:
    target = make_target()
    fake = FakeAdb({TCP: SHELL}, {TCP: "offline"})
    assert check(fake)
    assert fake.calls == [f"disconnect {TCP}", f"connect {TCP}", f"shell {TCP}"]

    # adb still thinks it's there, but it doesn't answer.
    fake = FakeAdb({}, {TCP: "device"})
    assert check(fake)
    assert fake.calls == [f"shell {TCP}", f"disconnect {TCP}", f"connect {TCP}"]
    target.refresh_from_db()
    assert target.last_error == f"failed to connect to '{TCP}': Connection refused"


@pytest.mark.django_db
@pytest.mark.parametrize("state", ["unauthorized", "authorizing"])
def test_run_leaves_the_prompt_up(state: str) -> None:
    target = make_target()
    fake = FakeAdb({TCP: SHELL}, {TCP: state})
    assert check(fake)
    assert fake.calls == []
    target.refresh_from_db()
    assert target.last_error == adb.UNAUTHORIZED


@pytest.mark.django_db
def test_run_rejects_another_serial() -> None:
    target = make_target(serial="EXAMPLE-0002")
    fake = FakeAdb({TCP: SHELL})
    assert check(fake)
    target.refresh_from_db()
    assert target.last_error == "serial EXAMPLE-0001, expected EXAMPLE-0002"
    assert target.serial == "EXAMPLE-0002"
    assert fake.connections == {}
    assert not Fact.objects.exists()


@pytest.mark.django_db
def test_run_address_now_on_another_device() -> None:
    target = make_target()
    other = make_interface("02:00:5e:00:00:31")
    make_sighting(other, "192.0.2.30", first_seen=timezone.now() + timedelta(seconds=1))
    fake = FakeAdb({TCP: SHELL}, {TCP: "device"})
    assert check(fake)
    target.refresh_from_db()
    assert target.last_error == "192.0.2.30 now on another device"
    assert fake.calls == [f"disconnect {TCP}"]


@pytest.mark.django_db
def test_run_drops_connections_without_a_target() -> None:
    make_target()
    fake = FakeAdb({TCP: SHELL}, {TCP: "device", "192.0.2.31:5555": "device", "emulator-5554": "device"})
    assert check(fake)
    assert set(fake.connections) == {TCP, "emulator-5554"}


@pytest.mark.django_db
def test_run_tls() -> None:
    target = make_target(transport="tls")
    name = "192.0.2.30:40001"
    fake = FakeAdb({name: SHELL})
    assert check(fake, advertising())
    target.refresh_from_db()
    assert target.last_error == "wireless debugging not advertised"

    assert check(fake, advertising(TlsService("EXAMPLE-0001", (ADDRESS,), 40001)))
    target.refresh_from_db()
    assert (target.last_error, target.serial) == ("", "EXAMPLE-0001")

    # Connected, so mDNS isn't needed, and a failure is reported rather than mistaken for not being advertised.
    assert check(fake)
    fake.reachable.clear()
    assert check(fake)
    target.refresh_from_db()
    assert target.last_error == "adb timed out after 5s"
    assert fake.connections == {}


@pytest.mark.django_db
def test_run_tls_at_a_new_address(settings: Settings) -> None:
    settings.NETRECON_LAN_SUBNETS = [ipaddress.ip_network("192.0.2.0/24")]
    target = make_target(transport="tls", serial="EXAMPLE-0001")
    moved = ipaddress.ip_address("192.0.2.40")
    assert check(FakeAdb({"192.0.2.40:40001": SHELL}), advertising(TlsService("EXAMPLE-0001", (moved,), 40001)))
    target.refresh_from_db()
    assert target.last_error == ""
    # Which interface has the new address is for other sources to say.
    assert AddressSighting.objects.get().sources == []
    assert Fact.objects.filter(interface__mac=MAC, source="adb").count() == 4


@pytest.mark.django_db
def test_run_fails_without_adb() -> None:
    target = make_target()
    fake = FakeAdb()
    fake.start_error = "adb not found"
    for _ in range(3):
        assert not check(fake)
    scan = ScanRun.objects.latest("pk")
    assert (scan.status, scan.error) == (ScanRun.Status.FAILED, "adb not found")
    assert scan.finished is not None
    target.refresh_from_db()
    assert target.last_attempt_at is None
    assert Event.objects.get(kind=Event.Kind.COLLECTOR_ERROR).detail == "adb: failed 3 times in a row: adb not found"
