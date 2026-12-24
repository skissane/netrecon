"""Source: NetBIOS Name Service (NBSTAT) node status discovery.

Sends RFC 1002 NBSTAT (Node Status Request) queries over a plain IPv4 UDP
socket to port 137 for each known IPv4 address on the LAN, parses the NBSTAT
responses, and records NetBIOS computer names (``hostname``) and workgroups
(``workgroup``) as facts keyed by source ``netbios``.
"""

import base64
import binascii
import dataclasses
import ipaddress
import json
import logging
import secrets
import selectors
import socket
import struct
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from netrecon.collector import correlate, lan, probing
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import neigh
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "netbios"

NETBIOS_NS_PORT = 137
NBSTAT_TYPE = 0x0021
NBSTAT_CLASS = 0x0001

# RFC 1002 header and name-entry flag masks.
FLAG_RESPONSE = 0x8000
FLAG_RCODE_MASK = 0x000F
NAME_FLAG_GROUP = 0x8000
NAME_FLAG_DEREGISTER = 0x1000
NAME_FLAG_CONFLICT = 0x0800

# NetBIOS name suffixes (16th byte of a NetBIOS name).
SUFFIX_WORKSTATION = 0x00
SUFFIX_FILE_SERVER = 0x20
SUFFIX_BROWSER_ELECTIONS = 0x1E

# Operational bounds.
MAX_TARGETS = 512
MAX_RESPONSES = 512
_QUERY_WINDOW = 2.0
_NEIGH_RESERVE = 5.0
_RECV_BUFFER_BYTES = 4096


@dataclasses.dataclass(frozen=True)
class NetbiosName:
    """One name entry from an RFC 1002 NBSTAT response."""

    name: str
    suffix: int
    is_group: bool
    flags: int


@dataclasses.dataclass(frozen=True)
class NetbiosResponse:
    """One parsed RFC 1002 NBSTAT response."""

    address: ipaddress.IPv4Address
    trn_id: int
    names: tuple[NetbiosName, ...]


def encode_netbios_name(name: bytes) -> bytes:
    """First-level encode a 16-byte NetBIOS name per RFC 1001/1002.

    Each byte is split into two 4-bit nibbles, each added to ``0x41`` (``'A'``),
    and wrapped in a 32-byte label with a trailing NUL root label (34 bytes).
    """
    if len(name) != 16:
        raise ValueError(f"NetBIOS name must be exactly 16 bytes, got {len(name)}")
    encoded = bytearray(34)
    encoded[0] = 0x20
    for index, byte in enumerate(name):
        encoded[1 + index * 2] = 0x41 + (byte >> 4)
        encoded[2 + index * 2] = 0x41 + (byte & 0x0F)
    encoded[33] = 0x00
    return bytes(encoded)


def build_nbstat_query(trn_id: int) -> bytes:
    """Build a 50-byte RFC 1002 NBSTAT wildcard (``*``) query packet."""
    if not (0 <= trn_id <= 0xFFFF):
        raise ValueError(f"Transaction ID must be in 0..65535, got {trn_id}")
    header = struct.pack("!HHHHHH", trn_id, 0x0000, 1, 0, 0, 0)
    question_name = encode_netbios_name(b"*" + b"\x00" * 15)
    question_tail = struct.pack("!HH", NBSTAT_TYPE, NBSTAT_CLASS)
    return header + question_name + question_tail


def _skip_dns_name(packet: bytes, offset: int) -> int | None:
    """Advance past an RFC 1002/1035 domain name (including compression pointers)."""
    length = len(packet)
    while offset < length:
        label_len = packet[offset]
        if label_len == 0:
            return offset + 1
        label_type = label_len & 0xC0
        if label_type == 0xC0:
            if offset + 2 > length:
                return None
            return offset + 2
        if label_type != 0:
            return None
        offset += 1 + label_len
        if offset > length:
            return None
    return None


def parse_nbstat_response(packet: bytes, address: ipaddress.IPv4Address) -> NetbiosResponse | None:
    """Parse an RFC 1002 NBSTAT response packet into a ``NetbiosResponse``."""
    if len(packet) < 12:
        return None
    trn_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", packet, 0)
    if not (flags & FLAG_RESPONSE) or (flags & FLAG_RCODE_MASK) != 0 or ancount < 1:
        return None

    offset = 12
    for _ in range(qdcount):
        next_offset = _skip_dns_name(packet, offset)
        if next_offset is None or next_offset + 4 > len(packet):
            return None
        offset = next_offset + 4

    for _ in range(ancount):
        next_offset = _skip_dns_name(packet, offset)
        if next_offset is None or next_offset + 10 > len(packet):
            return None
        rr_type, rr_class, _ttl, rdlength = struct.unpack_from("!HHIH", packet, next_offset)
        rdata_start = next_offset + 10
        rdata_end = rdata_start + rdlength
        if rdata_end > len(packet):
            return None
        if rr_type == NBSTAT_TYPE and rr_class == NBSTAT_CLASS:
            if rdlength < 1:
                return None
            num_names = packet[rdata_start]
            table_end = rdata_start + 1 + num_names * 18
            if table_end > rdata_end:
                return None

            names: list[NetbiosName] = []
            for index in range(num_names):
                entry_offset = rdata_start + 1 + index * 18
                raw_name = packet[entry_offset : entry_offset + 15]
                suffix = packet[entry_offset + 15]
                (name_flags,) = struct.unpack_from("!H", packet, entry_offset + 16)
                decoded = raw_name.decode("cp1252", errors="replace").rstrip(" \x00")
                names.append(
                    NetbiosName(
                        name=decoded,
                        suffix=suffix,
                        is_group=bool(name_flags & NAME_FLAG_GROUP),
                        flags=name_flags,
                    )
                )

            # The statistics after the name table (UNIT_ID and counters) are
            # ignored: UNIT_ID can name another adapter than the one queried.
            return NetbiosResponse(address=address, trn_id=trn_id, names=tuple(names))
        offset = rdata_end

    return None


def response_facts(response: NetbiosResponse) -> tuple[tuple[str, str], ...]:
    """Extract deduplicated, sorted ``(key, value)`` facts from a ``NetbiosResponse``."""
    hostnames: list[str] = []
    workgroups_primary: list[str] = []
    workgroups_fallback: list[str] = []

    for entry in response.names:
        if entry.flags & (NAME_FLAG_DEREGISTER | NAME_FLAG_CONFLICT):
            continue
        if not entry.name or any(ord(ch) < 0x20 for ch in entry.name):
            continue
        if not entry.is_group:
            if entry.suffix in (SUFFIX_WORKSTATION, SUFFIX_FILE_SERVER):
                hostnames.append(entry.name)
        elif entry.suffix == SUFFIX_WORKSTATION:
            workgroups_primary.append(entry.name)
        elif entry.suffix == SUFFIX_BROWSER_ELECTIONS:
            workgroups_fallback.append(entry.name)

    facts: list[tuple[str, str]] = []
    seen_hostnames: set[str] = set()
    for name in hostnames:
        folded = name.casefold()
        if folded not in seen_hostnames:
            seen_hostnames.add(folded)
            facts.append(("hostname", name))

    seen_workgroups: set[str] = set()
    for name in workgroups_primary or workgroups_fallback:
        folded = name.casefold()
        if folded not in seen_workgroups:
            seen_workgroups.add(folded)
            facts.append(("workgroup", name))

    return tuple(sorted(facts))


def observations(
    responses: Sequence[NetbiosResponse],
    neighbours: Sequence[Observation],
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
) -> list[Observation]:
    """Correlate NetBIOS responses with neighbour-table entries and recent
    sightings to produce observations with MACs, addresses, and deduplicated
    facts per MAC. Responses from addresses with no known MAC are dropped."""
    return correlate.observe_by_mac(
        [((response.address,), response_facts(response)) for response in responses],
        correlate.macs_by_address(neighbours, known),
        source=SOURCE,
        seen=seen,
        label="NetBIOS responses",
    )


def host_observation(response: NetbiosResponse, host_mac: str, seen: datetime) -> Observation | None:
    """One NetBIOS observation attributed directly to the host's primary MAC,
    with no address sighting (the probe used the bridge gateway, not a LAN IP)."""
    facts = response_facts(response)
    if not facts:
        return None
    return Observation(
        mac=host_mac,
        source=SOURCE,
        seen=seen,
        address=None,
        facts=facts,
    )


def _parse_response_entry(entry: object) -> NetbiosResponse | None:
    if not isinstance(entry, dict):
        logger.warning("Skipping malformed NetBIOS response %r: expected an object", entry)
        return None
    raw_address = entry.get("address")
    raw_packet = entry.get("packet")
    if not isinstance(raw_address, str) or not isinstance(raw_packet, str):
        logger.warning("Skipping malformed NetBIOS response %r: wrong field types", entry)
        return None
    address = probing.parse_ipv4(raw_address)
    if address is None:
        logger.warning("Skipping unparseable NetBIOS responder address %r", raw_address)
        return None
    try:
        packet_bytes = base64.b64decode(raw_packet, validate=True)
    except binascii.Error, ValueError:
        logger.warning("Skipping NetBIOS response from %s: invalid base64 packet", address)
        return None
    return parse_nbstat_response(packet_bytes, address)


def parse(
    text: str,
    seen: datetime,
    known: Mapping[IPAddress, str] | None = None,
    *,
    host_mac: str | None = None,
) -> list[Observation]:
    """Parse ``run``'s JSON output into observations. ``known`` maps addresses
    to MACs for those not in the neighbour table; ``host_mac`` receives any
    ``"host"`` probe reply without recording an address sighting."""
    payload = probing.load_output(text, "NetBIOS", {"responses": list, "neighbours": list})

    parsed_responses: list[NetbiosResponse] = []
    for entry in payload["responses"]:
        parsed_response = _parse_response_entry(entry)
        if parsed_response is not None:
            parsed_responses.append(parsed_response)

    neighbours = neigh.parse(json.dumps(payload["neighbours"]), seen)
    result = observations(parsed_responses, neighbours, seen, known)
    raw_host = payload.get("host")
    if raw_host is not None and host_mac is not None:
        host_response = _parse_response_entry(raw_host)
        if host_response is not None:
            obs = host_observation(host_response, host_mac, seen)
            if obs is not None:
                result.append(obs)
    return result


def _exchange(
    sock: socket.socket,
    targets: Sequence[ipaddress.IPv4Address],
    deadline: float,
) -> list[tuple[ipaddress.IPv4Address, bytes]]:
    """Send NBSTAT queries to ``targets`` over ``sock`` and collect matching
    ``(sender_ip, packet_bytes)`` replies until ``deadline``."""
    responses: list[tuple[ipaddress.IPv4Address, bytes]] = []
    with selectors.DefaultSelector() as selector:
        # Blocking sends, bounded by the deadline, so a full send buffer
        # delays queries rather than dropping them.
        base_trn_id = secrets.randbits(16)
        pending: dict[ipaddress.IPv4Address, int] = {}
        for index, target in enumerate(targets):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            trn_id = (base_trn_id + index) & 0xFFFF
            sock.settimeout(remaining)
            try:
                sock.sendto(build_nbstat_query(trn_id), (str(target), NETBIOS_NS_PORT))
            except TimeoutError:
                break
            except OSError as error:
                logger.debug("NetBIOS sendto %s failed: %s", target, error)
                continue
            pending[target] = trn_id
        if len(pending) < len(targets):
            logger.warning("NetBIOS: %d of %d queries not sent", len(targets) - len(pending), len(targets))

        if not pending:
            return responses

        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ)
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready = selector.select(timeout=remaining)
            if not ready:
                break
            for key, _mask in ready:
                recv_sock: Any = key.fileobj
                try:
                    data, sender = recv_sock.recvfrom(_RECV_BUFFER_BYTES)
                except OSError:
                    continue
                sender_ip = probing.parse_ipv4(str(sender[0]))
                if sender_ip is None:
                    continue
                expected_trn_id = pending.get(sender_ip)
                if expected_trn_id is None or len(data) < 2:
                    continue
                (reply_trn_id,) = struct.unpack_from("!H", data, 0)
                if reply_trn_id != expected_trn_id:
                    continue
                pending.pop(sender_ip)
                responses.append((sender_ip, data))
                if len(responses) >= MAX_RESPONSES:
                    logger.warning("NetBIOS: stopped at %d responses", MAX_RESPONSES)
                    return responses

    return responses


def query(
    interface: lan.Link,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    timeout: float = _QUERY_WINDOW,
) -> list[tuple[ipaddress.IPv4Address, bytes]]:
    """Send NBSTAT queries to ``targets`` on ``interface`` over a plain IPv4
    UDP socket and collect ``(sender_ip, packet_bytes)`` replies within
    ``timeout`` seconds."""
    ipv4 = probing.ipv4_address(interface)
    if ipv4 is None:
        return []
    filtered = probing.ipv4_targets(interface, targets, limit=MAX_TARGETS, label="NetBIOS")
    if not filtered:
        return []

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.bind((str(ipv4), 0))
        return _exchange(sock, filtered, time.monotonic() + timeout)


def query_host(address: ipaddress.IPv4Address, *, timeout: float = _QUERY_WINDOW) -> bytes | None:
    """Send one NBSTAT query to the host over the Docker bridge gateway
    (binding to ``0.0.0.0``) and return the reply packet, or ``None``."""
    if timeout <= 0:
        return None
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
        sock.bind(("0.0.0.0", 0))
        replies = _exchange(sock, [address], time.monotonic() + timeout)
    return replies[0][1] if replies else None


def run(
    interface: lan.Link,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    host: ipaddress.IPv4Address | None = None,
    timeout: float = 30.0,
) -> str:
    """Query ``targets`` on ``interface`` via NBSTAT within ``timeout``,
    optionally also querying the host via ``host`` (its Docker bridge
    gateway), read the neighbour table, and return all as JSON."""
    deadline = time.monotonic() + timeout
    query_budget = min(_QUERY_WINDOW, probing.remaining(deadline, _NEIGH_RESERVE))
    raw_responses = query(interface, targets, timeout=query_budget) if query_budget > 0 else []

    host_packet: bytes | None = None
    if host is not None:
        host_budget = min(_QUERY_WINDOW, probing.remaining(deadline, _NEIGH_RESERVE))
        if host_budget > 0:
            host_packet = query_host(host, timeout=host_budget)

    neighbours = neigh.table(interface.name, timeout=max(1.0, probing.remaining(deadline)))
    payload: dict[str, object] = {
        "responses": [
            {"address": str(address), "packet": base64.b64encode(packet).decode("ascii")}
            for address, packet in raw_responses
        ],
        "host": (
            {"address": str(host), "packet": base64.b64encode(host_packet).decode("ascii")}
            if host is not None and host_packet is not None
            else None
        ),
        "neighbours": neighbours,
    }
    return json.dumps(payload, indent=2) + "\n"
