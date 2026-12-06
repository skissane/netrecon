"""Source: Apple lockdownd (TCP 62078) on iPhones, iPads and similar devices.

Connects to port 62078 on each known IPv4 address on the LAN, sends a
``QueryType`` request and an unpaired ``GetValue`` request, and records the
device's name, model and OS version as facts keyed by source ``lockdownd``.
Each message is a 4-byte big-endian length followed by a plist.

It never sends ``Pair`` or ``StartSession``: the two requests need no trust
and show nothing on the device.
"""

import base64
import binascii
import concurrent.futures
import dataclasses
import ipaddress
import json
import logging
import plistlib
import socket
import struct
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from netrecon.collector import lan
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "lockdownd"

LOCKDOWND_PORT = 62078
LOCKDOWN_TYPE = "com.apple.mobile.lockdown"
LABEL = "netrecon"

# Operational bounds.
MAX_TARGETS = 512
MAX_REPLY_BYTES = 64 * 1024
MAX_WORKERS = 32
HOST_TIMEOUT = 3.0
_PROBE_WINDOW = 20.0
_NEIGH_RESERVE = 5.0
_MAX_VALUE_CHARS = 256

# GetValue keys recorded as facts, and the fact keys they become.
_VALUE_FACTS: tuple[tuple[str, str], ...] = (
    ("DeviceName", "friendly_name"),
    ("ProductType", "model"),
    ("HardwareModel", "hardware_model"),
    ("CPUArchitecture", "cpu_architecture"),
    ("DeviceClass", "device_class"),
    ("BuildVersion", "os_build"),
)


class ProtocolError(Exception):
    """A lockdownd peer sent something that isn't a length-prefixed plist."""


@dataclasses.dataclass(frozen=True)
class LockdownResponse:
    """One device's parsed replies."""

    address: ipaddress.IPv4Address
    values: Mapping[str, Any]


def encode_message(payload: Mapping[str, Any]) -> bytes:
    """A request as lockdownd frames it: a 4-byte big-endian length, then an XML plist."""
    data = plistlib.dumps(dict(payload), fmt=plistlib.FMT_XML)
    return struct.pack(">I", len(data)) + data


def request(name: str) -> bytes:
    return encode_message({"Label": LABEL, "Request": name})


def decode_plist(data: bytes) -> dict[str, Any] | None:
    """Decode a reply body (XML or binary plist), or None if it isn't a
    plist dictionary. plistlib refuses XML entity declarations."""
    try:
        value = plistlib.loads(data)
    except Exception:  # Untrusted bytes: any decode failure means "not a plist".
        return None
    return value if isinstance(value, dict) else None


def is_lockdown(reply: Mapping[str, Any] | None) -> bool:
    """Whether a QueryType reply comes from lockdownd."""
    return reply is not None and reply.get("Type") == LOCKDOWN_TYPE


def _clean(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > _MAX_VALUE_CHARS or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    return text


def response_facts(values: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """Sorted ``(key, value)`` facts from an unpaired GetValue reply's ``Value``."""
    facts: set[tuple[str, str]] = {("service", LOCKDOWN_TYPE)}
    for value_key, fact_key in _VALUE_FACTS:
        text = _clean(values.get(value_key))
        if text is not None:
            facts.add((fact_key, text))
    os_parts = [part for part in (_clean(values.get("ProductName")), _clean(values.get("ProductVersion"))) if part]
    if os_parts:
        facts.add(("os", " ".join(os_parts)))
    return tuple(sorted(facts))


def parse_reply(address: ipaddress.IPv4Address, query_type: bytes, get_value: bytes | None) -> LockdownResponse | None:
    """Parse one device's QueryType and GetValue reply bodies. A QueryType
    reply that isn't lockdownd's drops the device; a missing or refused
    GetValue leaves its values empty."""
    if not is_lockdown(decode_plist(query_type)):
        return None
    values: Mapping[str, Any] = {}
    reply = decode_plist(get_value) if get_value is not None else None
    if reply is not None and isinstance(reply.get("Value"), dict):
        values = reply["Value"]
    return LockdownResponse(address=address, values=values)


def observations(
    responses: Sequence[LockdownResponse],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate responses with neighbour-table entries and recent sightings.
    Responses from addresses with no known MAC are dropped."""
    ip_to_mac: dict[IPAddress, str] = dict(known or {})
    for neighbour in neighbours:
        if neighbour.address is not None:
            ip_to_mac[neighbour.address] = neighbour.mac

    result: list[Observation] = []
    unmapped = 0
    for response in responses:
        mac = ip_to_mac.get(response.address)
        if mac is None:
            unmapped += 1
            continue
        result.append(
            Observation(
                mac=mac,
                source=SOURCE,
                seen=seen,
                address=response.address,
                facts=response_facts(response.values),
            )
        )
    if unmapped:
        logger.info("lockdownd: %d of %d replies have no known MAC", unmapped, len(responses))
    return result


def _parse_ipv4(text: object) -> ipaddress.IPv4Address | None:
    if not isinstance(text, str):
        return None
    try:
        address = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    return address if isinstance(address, ipaddress.IPv4Address) else None


def _b64(value: object) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error, ValueError:
        return None


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table."""
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("lockdownd: invalid JSON output")
        return []
    if not isinstance(payload, dict):
        logger.warning("lockdownd: output is not a JSON object")
        return []
    raw_replies = payload.get("replies", [])
    raw_neighbours = payload.get("neighbours", [])
    if not isinstance(raw_replies, list) or not isinstance(raw_neighbours, list):
        logger.warning("lockdownd: malformed output")
        return []

    responses: list[LockdownResponse] = []
    for entry in raw_replies:
        if not isinstance(entry, dict):
            continue
        address = _parse_ipv4(entry.get("address"))
        query_type = _b64(entry.get("query_type"))
        get_value = _b64(entry.get("get_value")) if entry.get("get_value") is not None else None
        if address is None or query_type is None:
            logger.warning("lockdownd: skipping malformed reply %r", entry)
            continue
        response = parse_reply(address, query_type, get_value)
        if response is not None:
            responses.append(response)

    neighbours = neigh.parse(json.dumps(raw_neighbours), seen)
    return observations(responses, neighbours, seen, known)


def _recv_exact(sock: socket.socket, length: int, deadline: float) -> bytes:
    """Read exactly ``length`` bytes by ``deadline``, so a peer that trickles
    bytes can't hold the probe open."""
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out")
        sock.settimeout(remaining)
        chunk = sock.recv(min(length - len(data), 16384))
        if not chunk:
            raise ProtocolError("closed mid-message")
        data.extend(chunk)
    return bytes(data)


def exchange(sock: socket.socket, message: bytes, deadline: float) -> bytes:
    """Send one framed request and read one framed reply body by ``deadline``."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out")
    sock.settimeout(remaining)
    sock.sendall(message)
    (length,) = struct.unpack(">I", _recv_exact(sock, 4, deadline))
    if length == 0 or length > MAX_REPLY_BYTES:
        raise ProtocolError(f"reply length {length}")
    return _recv_exact(sock, length, deadline)


def probe(
    address: ipaddress.IPv4Address,
    deadline: float,
    source: ipaddress.IPv4Address | None = None,
) -> tuple[bytes, bytes | None] | None:
    """Send QueryType and, if lockdownd answers, GetValue to ``address``.
    Returns the raw reply bodies, or None if nothing lockdownd-like answered."""
    host_deadline = min(deadline, time.monotonic() + HOST_TIMEOUT)
    remaining = host_deadline - time.monotonic()
    if remaining <= 0:
        return None
    bind = (str(source), 0) if source is not None else None
    try:
        with socket.create_connection((str(address), LOCKDOWND_PORT), timeout=remaining, source_address=bind) as sock:
            query_type = exchange(sock, request("QueryType"), host_deadline)
            if not is_lockdown(decode_plist(query_type)):
                return None
            try:
                get_value: bytes | None = exchange(sock, request("GetValue"), host_deadline)
            except (OSError, ProtocolError) as error:
                logger.debug("lockdownd: GetValue %s: %s", address, error)
                get_value = None
            return query_type, get_value
    except (OSError, ProtocolError) as error:
        logger.debug("lockdownd: %s: %s", address, error)
        return None


def _filter_targets(interface: lan.Link, targets: Sequence[ipaddress.IPv4Address]) -> list[ipaddress.IPv4Address]:
    """Deduplicated targets within ``interface``'s IPv4 subnets, without its own
    addresses or the network and broadcast addresses, capped at ``MAX_TARGETS``."""
    v4 = [addr for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)]
    own = {addr.ip for addr in v4}
    networks = [addr.network for addr in v4]
    result: list[ipaddress.IPv4Address] = []
    for target in dict.fromkeys(targets):
        if target in own:
            continue
        if not any(target in net and target not in (net.network_address, net.broadcast_address) for net in networks):
            continue
        if len(result) >= MAX_TARGETS:
            logger.warning("lockdownd: over %d targets; probing the first %d", MAX_TARGETS, MAX_TARGETS)
            break
        result.append(target)
    return result


def query(
    interface: lan.Link,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    timeout: float = _PROBE_WINDOW,
) -> list[tuple[ipaddress.IPv4Address, bytes, bytes | None]]:
    """Probe ``targets`` on ``interface`` concurrently, all within ``timeout`` seconds."""
    source = next((addr.ip for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)), None)
    if source is None:
        return []
    filtered = _filter_targets(interface, targets)
    if not filtered:
        return []
    deadline = time.monotonic() + timeout
    results: list[tuple[ipaddress.IPv4Address, bytes, bytes | None]] = []
    # Every probe ends by ``deadline``, so the pool's shutdown can't outlast it.
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="lockdownd") as pool:
        futures = {pool.submit(probe, target, deadline, source): target for target in filtered}
        for future, target in futures.items():
            reply = future.result()
            if reply is not None:
                results.append((target, *reply))
    return results


def _remaining(deadline: float, reserve: float = 0.0) -> float:
    return max(0.0, deadline - time.monotonic() - reserve)


def run(
    interface: lan.Link,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    timeout: float = 30.0,
) -> str:
    """Probe ``targets`` within ``timeout``, read the neighbour table, and
    return both as JSON."""
    deadline = time.monotonic() + timeout
    budget = min(_PROBE_WINDOW, _remaining(deadline, _NEIGH_RESERVE))
    replies = query(interface, targets, timeout=budget) if budget > 0 else []

    neigh_raw = neigh.run(interface.name, timeout=max(1.0, _remaining(deadline)))
    payload = {
        "replies": [
            {
                "address": str(address),
                "query_type": base64.b64encode(query_type).decode("ascii"),
                "get_value": base64.b64encode(get_value).decode("ascii") if get_value is not None else None,
            }
            for address, query_type, get_value in replies
        ],
        "neighbours": json.loads(neigh_raw) if neigh_raw.strip() else [],
    }
    return json.dumps(payload, indent=2) + "\n"
