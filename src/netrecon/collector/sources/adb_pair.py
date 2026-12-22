"""Pairing with, or first connecting to, an Android device over adb.

Unlike the ``adb`` source, which checks devices that already have an
``AdbTarget``, this runs only when the Android page asks: the page saves an
``AdbRequest``, the collector polls for it and records the outcome on it, and
a device that lets netrecon in gets an ``AdbTarget``.

- Wireless debugging (Android 11+): ``adb pair`` with the code the device shows,
  then a connection to the port it advertises over mDNS.
- Network debugging (port 5555): ``adb connect``, then waiting for someone to
  accept the prompt on the device.
"""

import ipaddress
import logging
import re
import time
from datetime import timedelta
from typing import Protocol

from django.conf import settings
from django.utils import timezone

from netrecon.collector import ingest
from netrecon.collector.sources import adb, nmap
from netrecon.collector.sources.adb import ProbeError
from netrecon.collector.tools import ToolError
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import AdbRequest, AdbTarget, AddressSighting, Device

logger = logging.getLogger(__name__)

NAME = "adb_pair"

_MAX_MESSAGE = 300
_PAIR_TIMEOUT = 20.0
# How long a newly paired device has to advertise its port and answer.
_FIRST_CONNECT_TIMEOUT = 20.0
_POLL = 2.0

_PAIRED_RE = re.compile(r"Successfully paired to \S+ \[guid=(\S+)\]")


class Discover(Protocol):
    """Browses for up to ``window`` seconds for devices advertising ``service_type``."""

    def __call__(self, window: float, service_type: str = ...) -> list[adb.TlsService]: ...


# --- Parsing -------------------------------------------------------------------


def parse_target(raw_address: str) -> ipaddress.IPv4Address:
    """An IPv4 address on the LAN. Raises ``ValueError`` if it isn't one."""
    address = nmap.validate_target(raw_address, settings.NETRECON_LAN_SUBNETS, host_ips=settings.NETRECON_HOST_IPS)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"not IPv4: {address}")
    return address


def parse_pair(text: str) -> str:
    """``adb pair``, which exits with 0 whatever happens: the device's serial, or "" if its GUID doesn't have one.

    Raises ``ProbeError`` if it didn't pair."""
    message = adb.first_line(text)
    match = _PAIRED_RE.match(message)
    if match is None:
        raise ProbeError(message.removeprefix("Failed: ") or "adb pair: no output")
    return adb.instance_serial(match[1])


# --- Running -------------------------------------------------------------------


def _locate(address: IPAddress) -> tuple[Device, str]:
    """The device last seen at ``address``, and its MAC there."""
    sighting = (
        AddressSighting.objects.select_related("interface__device")
        .filter(address=str(address))
        .order_by("-last_seen", "-pk")
        .first()
    )
    if sighting is None:
        raise ProbeError(f"no device seen at {address}")
    device = sighting.interface.device
    if device.ignored:
        raise ProbeError(f"{device} is ignored")
    return device, sighting.interface.mac


def _save_target(device: Device, transport: str, serial: str) -> AdbTarget:
    target, _created = AdbTarget.objects.update_or_create(
        device=device, defaults={"transport": transport, "serial": serial, "enabled": True}
    )
    return target


def _store(target: AdbTarget, result: adb.Result, gap: timedelta) -> None:
    _lines, observations = adb.store([target], {target.pk: result})
    ingest.ingest(observations, gap=gap)


def _find(req: AdbRequest, discover: Discover) -> str:
    found: list[tuple[str, int]] = []
    for service in discover(adb.MDNS_WINDOW, adb.PAIRING_SERVICE_TYPE):
        for address in service.addresses:
            try:
                found.append((str(parse_target(str(address))), service.port))
            except ValueError:
                continue
    AdbRequest.objects.filter(pk=req.pk).update(found=sorted(set(found)))
    return "" if found else "no device is showing a pairing code"


def _pair(server: adb.Adb, req: AdbRequest, address: IPAddress, gap: timedelta, discover: Discover) -> str:
    if req.port is None or not req.code:
        raise ProbeError("no port or pairing code")
    device, mac = _locate(address)
    endpoint = adb.connection_name(address, req.port)
    serial = parse_pair(server.run("pair", endpoint, req.code, timeout=_PAIR_TIMEOUT))
    # Pairing lasts, so keep the target even if connecting has to wait for the adb job.
    target = _save_target(device, AdbTarget.Transport.TLS, serial)
    probed = adb.Device(target_id=target.pk, transport=target.transport, serial=serial, mac=mac, address=address)
    deadline = time.monotonic() + _FIRST_CONNECT_TIMEOUT
    while True:
        services = discover(adb.MDNS_WINDOW, adb.TLS_SERVICE_TYPE)
        result = adb.probe(server, probed, services, deadline)
        if not result.error or time.monotonic() + adb.MDNS_WINDOW >= deadline:
            break
        time.sleep(_POLL)
    _store(target, result, gap)
    return f"paired; not connected: {result.error}" if result.error else "paired"


def _connect(server: adb.Adb, req: AdbRequest, address: IPAddress, gap: timedelta, deadline: float) -> str:
    device, mac = _locate(address)
    connection = adb.connection_name(address, adb.TCP_PORT)
    # Before connecting, since adb itself waits a while for the answer.
    AdbRequest.objects.filter(pk=req.pk).update(message="accept the prompt on the device, if it shows one")
    while True:
        state = adb.parse_devices(server.run("devices", "-l", timeout=adb.LIST_TIMEOUT)).get(connection)
        # Connecting again while the device waits would show the prompt again.
        if state not in adb.WAITING_STATES:
            probed = adb.Device(
                target_id=0,
                transport=AdbTarget.Transport.TCP,
                serial="",
                mac=mac,
                address=address,
                connection=connection if state is not None else None,
                state=state or "",
            )
            result = adb.probe(server, probed, (), deadline)
            if not result.error:
                serial = adb.device_serial(result.properties)
                _store(_save_target(device, AdbTarget.Transport.TCP, serial), result, gap)
                return "connected"
            if result.error != adb.UNAUTHORIZED:
                raise ProbeError(result.error)
        if time.monotonic() + _POLL >= deadline:
            raise ProbeError("not accepted on the device")
        time.sleep(_POLL)


def _run(server: adb.Adb, req: AdbRequest, timeout: float, gap: timedelta, discover: Discover) -> str:
    if req.kind == AdbRequest.Kind.FIND:
        return _find(req, discover)
    deadline = time.monotonic() + timeout
    try:
        address = parse_target(req.address or "")
    except ValueError as e:
        raise ProbeError(str(e)) from None
    server.start(timeout=adb.START_TIMEOUT)
    if req.kind == AdbRequest.Kind.PAIR:
        return _pair(server, req, address, gap, discover)
    return _connect(server, req, address, gap, deadline)


def process_one(server: adb.Adb, *, timeout: float, gap: timedelta, discover: Discover) -> None:
    """Carry out the oldest pending request, if any, and record how it went."""
    req = AdbRequest.objects.filter(status=AdbRequest.Status.PENDING).order_by("created", "pk").first()
    if req is None:
        return
    # From here the code is only in memory.
    AdbRequest.objects.filter(pk=req.pk).update(status=AdbRequest.Status.RUNNING, code="")
    status = AdbRequest.Status.FAILED
    try:
        message = _run(server, req, timeout, gap, discover)
        status = AdbRequest.Status.OK
    except (ProbeError, ToolError) as e:
        message = str(e)
    except Exception as e:
        logger.exception("adb %s failed", req.kind)
        message = str(e) or type(e).__name__
    logger.info("adb %s %s: %s", req.kind, req.address or "", message or status)
    AdbRequest.objects.filter(pk=req.pk).update(status=status, message=message[:_MAX_MESSAGE], finished=timezone.now())
