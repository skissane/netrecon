"""Source: whether netrecon's adb connection to each paired Android device works.

Each run makes sure netrecon's adb server (``adb_server.py``) is connected to
every ``AdbTarget``, runs one command on it, and records the outcome on the
target. A device that doesn't answer doesn't fail the run: TVs sleep, reboot and
drop their connection. Only adb itself not working does.

Three layers are kept apart:
- Parsing: ``parse_devices``, ``parse_connect``, ``parse_shell`` and
  ``tls_service``, pure functions.
- I/O: ``probe`` connects to one device and runs the command on it.
- Storing: ``run`` updates the targets and ingests their facts.
"""

import contextlib
import dataclasses
import ipaddress
import logging
import re
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Protocol

import zeroconf
from django.conf import settings
from django.db.models import F
from django.utils import timezone

from netrecon.collector import events, ingest, lan
from netrecon.collector.sources import activitywatch, mdns
from netrecon.collector.tools import ToolError
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import AdbRequest, AdbTarget, AddressSighting, ScanRun

logger = logging.getLogger(__name__)

SOURCE = "adb"
TCP_PORT = 5555
TLS_SERVICE_TYPE = "_adb-tls-connect._tcp.local."
PAIRING_SERVICE_TYPE = "_adb-tls-pairing._tcp.local."
COMMAND = "date +%s; getprop"
UNAUTHORIZED = "unauthorized; accept the prompt on the device"

_MAX_ERROR = 300
_MAX_VALUE = 200
START_TIMEOUT = 5.0
LIST_TIMEOUT = 5.0
MDNS_WINDOW = 3.0
# adb gives up on an address that doesn't answer after 10 seconds.
CONNECT_TIMEOUT = 12.0
_SHELL_TIMEOUT = 5.0
_WORKERS = 8

_PROPERTY_RE = re.compile(r"\[([^\]]+)\]: \[(.*)\]")
_INSTANCE_RE = re.compile(r"adb-(.+)-[^-]+")

# States in which adb is waiting for someone to accept the prompt on the device.
WAITING_STATES = frozenset({"unauthorized", "authorizing"})


class ProbeError(Exception):
    """Why a device couldn't be checked, for ``AdbTarget.last_error``."""


# --- Parsing -------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TlsService:
    """A device advertising Android 11+ wireless debugging, or pairing for it, over mDNS."""

    serial: str
    addresses: tuple[IPAddress, ...]
    port: int


def parse_devices(text: str) -> dict[str, str]:
    """``adb devices -l``: each connection's name (``192.0.2.10:5555``) and state (``device``, ``offline``, ...)."""
    devices = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 2 or line.startswith(("*", "List of devices")):
            continue
        devices[fields[0]] = fields[1]
    return devices


def parse_connect(text: str) -> None:
    """``adb connect``, which exits with 0 whatever happens. Raises ``ProbeError`` if it didn't connect."""
    message = text.strip()
    if message.startswith(("connected to ", "already connected to ")):
        return
    if message.startswith("failed to authenticate"):
        raise ProbeError(UNAUTHORIZED)
    raise ProbeError(first_line(message) or "adb connect: no output")


def parse_shell(text: str) -> dict[str, str]:
    """``COMMAND``'s output: a Unix time, then ``[property]: [value]`` lines. Raises ``ProbeError`` if it isn't that."""
    lines = text.strip().splitlines()
    if not lines or not lines[0].strip().isdecimal():
        raise ProbeError(f"unexpected output: {first_line(text) or 'none'}")
    matches = (_PROPERTY_RE.fullmatch(line.strip()) for line in lines[1:])
    return {match[1]: match[2].strip()[:_MAX_VALUE] for match in matches if match is not None}


def device_serial(properties: Mapping[str, str]) -> str:
    serial = properties.get("ro.serialno", "")
    return "" if serial == "unknown" else serial


def device_facts(properties: Mapping[str, str]) -> tuple[tuple[str, str], ...]:
    release = properties.get("ro.build.version.release", "")
    facts = {
        "manufacturer": properties.get("ro.product.manufacturer", ""),
        "model": properties.get("ro.product.model", ""),
        "os": f"Android {release}" if release else "",
        "serial": device_serial(properties),
    }
    return tuple((key, value) for key, value in facts.items() if value)


def instance_serial(name: str) -> str:
    """The serial in ``adb-<serial>-<suffix>``, which names a device's mDNS services and is its pairing GUID."""
    match = _INSTANCE_RE.fullmatch(name)
    return match[1] if match is not None else ""


def tls_service(info: zeroconf.ServiceInfo) -> TlsService | None:
    """A resolved ``_adb-tls-connect._tcp`` or ``_adb-tls-pairing._tcp`` instance."""
    if not info.port:
        return None
    return TlsService(
        serial=instance_serial(info.name.removesuffix(f".{info.type}")),
        addresses=mdns.service_info_to_record(info).addresses,
        port=info.port,
    )


def connection_name(address: IPAddress, port: int) -> str:
    """How adb names a network connection."""
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def connection_address(name: str) -> IPAddress | None:
    """The address in a network connection's name; None for a USB device or an emulator."""
    host, separator, _port = name.rpartition(":")
    if not separator:
        return None
    try:
        return ipaddress.ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        return None


def first_line(text: str) -> str:
    lines = text.strip().splitlines()
    return lines[0].strip()[:_MAX_ERROR] if lines else ""


# --- I/O -------------------------------------------------------------------------


class Adb(Protocol):
    """An ``adb_server.AdbServer``, or a stand-in for one in the tests."""

    def start(self, *, timeout: float) -> None: ...

    def stop(self) -> None: ...

    def run(self, *args: str, timeout: float) -> str: ...


# Browses for wireless debugging services for up to this many seconds.
Discover = Callable[[float], Sequence[TlsService]]


@dataclasses.dataclass(frozen=True)
class Device:
    """What ``probe`` needs to know about a target, so that it doesn't use the database."""

    target_id: int
    transport: str
    serial: str
    mac: str
    address: IPAddress
    # adb's existing connection to it, if any.
    connection: str | None = None
    state: str = ""


@dataclasses.dataclass(frozen=True)
class Result:
    device: Device
    properties: Mapping[str, str] = dataclasses.field(default_factory=dict)
    # The address it answered at.
    address: IPAddress | None = None
    error: str = ""


def discover_tls(interface: lan.Link, window: float, service_type: str = TLS_SERVICE_TYPE) -> list[TlsService]:
    """The devices advertising ``service_type`` on ``interface``; empty if mDNS doesn't work."""
    try:
        infos = mdns.browse(interface, service_type, window=window)
    except (OSError, ValueError, zeroconf.Error) as e:
        logger.warning("adb: mDNS browse failed: %s", e)
        return []
    return [service for info in infos if (service := tls_service(info)) is not None]


def tls_endpoint(device: Device, services: Sequence[TlsService]) -> tuple[IPAddress, int]:
    """Where ``device`` is listening: the port changes whenever wireless debugging is switched on."""
    for service in services:
        if device.address in service.addresses and (not device.serial or service.serial in ("", device.serial)):
            return device.address, service.port
    for service in services:
        if device.serial and service.serial == device.serial:
            for address in service.addresses:
                # Anyone on the LAN can answer mDNS, so don't be sent elsewhere.
                if address.version == 4 and any(address in subnet for subnet in settings.NETRECON_LAN_SUBNETS):
                    return address, service.port
    raise ProbeError("wireless debugging not advertised")


@dataclasses.dataclass(frozen=True)
class _Prober:
    """One device's check, with every adb command bounded by ``deadline``. Methods raise ``ProbeError``."""

    adb: Adb
    device: Device
    deadline: float

    def command(self, *args: str, limit: float) -> str:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProbeError("timed out")
        try:
            return self.adb.run(*args, timeout=min(limit, remaining))
        except ToolError as e:
            raise ProbeError(first_line(str(e))) from None

    def disconnect(self, connection: str) -> None:
        # It may already be gone.
        with contextlib.suppress(ProbeError):
            self.command("disconnect", connection, limit=LIST_TIMEOUT)

    def check(self, connection: str) -> Result:
        output = self.command("-s", connection, "shell", "-n", COMMAND, limit=_SHELL_TIMEOUT)
        properties = parse_shell(output)
        serial = device_serial(properties)
        expected = self.device.serial
        if expected and serial and serial != expected:
            self.disconnect(connection)
            raise ProbeError(f"serial {serial}, expected {expected}")
        return Result(self.device, properties, connection_address(connection))

    def check_existing(self) -> Result | None:
        """The result over adb's existing connection, or ``None`` if a new one is needed."""
        connection = self.device.connection
        if connection is None:
            return None
        if self.device.state != "device":
            self.disconnect(connection)
            return None
        try:
            return self.check(connection)
        except ProbeError:
            self.disconnect(connection)
            if self.device.transport == AdbTarget.Transport.TLS:
                # The port was only looked up for devices without a connection, so reconnect next time.
                raise
            return None

    def connect(self, services: Sequence[TlsService]) -> str:
        if self.device.transport == AdbTarget.Transport.TLS:
            address, port = tls_endpoint(self.device, services)
        else:
            address, port = self.device.address, TCP_PORT
        connection = connection_name(address, port)
        parse_connect(self.command("connect", connection, limit=CONNECT_TIMEOUT))
        return connection


def probe(adb: Adb, device: Device, services: Sequence[TlsService], deadline: float) -> Result:
    """Check ``device`` over its existing connection, or a new one if that doesn't work."""
    if device.state in WAITING_STATES:
        # Connecting again would show the prompt again.
        return Result(device, error=UNAUTHORIZED)
    prober = _Prober(adb, device, deadline)
    try:
        return prober.check_existing() or prober.check(prober.connect(services))
    except ProbeError as e:
        return Result(device, error=str(e)[:_MAX_ERROR])


# --- Running -----------------------------------------------------------------------


def due_targets() -> list[AdbTarget]:
    """Enabled targets on devices that aren't ignored."""
    return list(AdbTarget.objects.select_related("device").filter(enabled=True, device__ignored=False).order_by("pk"))


def active_addresses() -> set[IPAddress]:
    """Devices that ``adb_pair.py`` is about to connect to, or is connecting to."""
    addresses = AdbRequest.objects.filter(status__in=AdbRequest.ACTIVE).values_list("address", flat=True)
    return {ipaddress.ip_address(address) for address in addresses if address is not None}


def locate(target: AdbTarget, connections: Mapping[str, str]) -> Device:
    """``target``'s latest address and adb's connection to it. Raises ``ProbeError`` if it has no address of its own."""
    address = activitywatch.target_address(target.device)
    if address is None:
        raise ProbeError("no LAN address seen")
    latest = (
        AddressSighting.objects.select_related("interface")
        .filter(address=str(address))
        .order_by("-last_seen", "-pk")
        .first()
    )
    if latest is None or latest.interface.device_id != target.device_id:
        raise ProbeError(f"{address} now on another device")
    connection = next((name for name in connections if connection_address(name) == address), None)
    return Device(
        target_id=target.pk,
        transport=target.transport,
        serial=target.serial,
        mac=latest.interface.mac,
        address=address,
        connection=connection,
        state=connections.get(connection, "") if connection is not None else "",
    )


def _record(target: AdbTarget, now: datetime, result: Result | None, error: str) -> None:
    # An update, since the target may have been deleted or edited meanwhile.
    row = AdbTarget.objects.filter(pk=target.pk)
    if error or result is None:
        row.update(
            last_attempt_at=now, last_error=error[:_MAX_ERROR], consecutive_failures=F("consecutive_failures") + 1
        )
        return
    row.update(last_attempt_at=now, last_success_at=now, last_error="", consecutive_failures=0)
    if serial := device_serial(result.properties):
        row.filter(serial="").update(serial=serial)


def _check_targets(
    adb: Adb, targets: Sequence[AdbTarget], pairing: Collection[IPAddress], discover: Discover, deadline: float
) -> dict[int, Result | str]:
    """Each target's result, or why it wasn't probed, by primary key."""
    adb.start(timeout=START_TIMEOUT)
    connections = parse_devices(adb.run("devices", "-l", timeout=LIST_TIMEOUT))
    results: dict[int, Result | str] = {}
    devices: list[Device] = []
    for target in targets:
        try:
            devices.append(locate(target, connections))
        except ProbeError as e:
            results[target.pk] = str(e)

    # Left from a target that has been removed or disabled, or has moved.
    wanted = {device.connection for device in devices}
    for name in connections:
        address = connection_address(name)
        if name not in wanted and address is not None and address not in pairing:
            with contextlib.suppress(ToolError):
                adb.run("disconnect", name, timeout=LIST_TIMEOUT)

    services: Sequence[TlsService] = ()
    if any(
        device.transport == AdbTarget.Transport.TLS and device.state not in ("device", *WAITING_STATES)
        for device in devices
    ):
        services = discover(MDNS_WINDOW)
    if devices:
        with ThreadPoolExecutor(max_workers=min(_WORKERS, len(devices)), thread_name_prefix="adb") as pool:
            for result in pool.map(lambda device: probe(adb, device, services, deadline), devices):
                results[result.device.target_id] = result
    return results


def store(
    targets: Sequence[AdbTarget], results: Mapping[int, Result | str]
) -> tuple[list[str], list[ingest.Observation]]:
    """Record each target's result, returning the output lines and what to ingest."""
    now = timezone.now()
    lines: list[str] = []
    observations: list[ingest.Observation] = []
    for target in targets:
        outcome = results[target.pk]
        result = outcome if isinstance(outcome, Result) else None
        error = outcome.error if isinstance(outcome, Result) else outcome
        _record(target, now, result, error)
        lines.append(f"device {target.device_id} ({target.transport}): {error or 'ok'}")
        if result is not None and not error:
            device = result.device
            observations.append(
                ingest.Observation(
                    mac=device.mac,
                    source=SOURCE,
                    seen=now,
                    address=device.address if result.address == device.address else None,
                    facts=device_facts(result.properties),
                )
            )
    return lines, observations


def run(adb: Adb, *, timeout: float, gap: timedelta, discover: Discover) -> bool:
    """Check every due target, recording a ``ScanRun`` if there are any."""
    pairing = active_addresses()
    targets = due_targets()
    if not targets:
        if not pairing:
            adb.stop()
        return True
    started = timezone.now()
    scan = ScanRun.objects.create(source=SOURCE, started=started)
    deadline = time.monotonic() + timeout
    lines: list[str] = []
    try:
        results = _check_targets(adb, targets, pairing, discover, deadline)
        lines, observations = store(targets, results)
        ingested = ingest.ingest(observations, gap=gap)
    except Exception as exc:
        logger.exception("Source %s failed", SOURCE)
        scan.status = ScanRun.Status.FAILED
        scan.error = str(exc) or type(exc).__name__
    else:
        scan.status = ScanRun.Status.OK
        scan.observation_count = ingested.observations
        scan.interfaces.set(ingested.interface_ids)
        logger.info("Source %s: %s", SOURCE, "; ".join(lines))
    scan.set_raw_output("\n".join(lines))
    scan.finished = timezone.now()
    scan.save()
    if scan.status == ScanRun.Status.FAILED:
        events.check_source_failures(SOURCE)
    return scan.status == ScanRun.Status.OK
