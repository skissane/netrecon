"""Source: reverse DNS (PTR) hostname discovery.

Sends RFC 1035 DNS ``PTR`` queries over UDP port 53 to a configurable resolver
(defaulting to ``NETRECON_LAN_GATEWAY``) for recently observed addresses,
parses the responses, and records discovered hostnames as facts
keyed by source ``rdns``.
"""

import base64
import binascii
import contextlib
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

from netrecon.collector import lan
from netrecon.collector.ingest import Observation
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "rdns"

DNS_PORT = 53
DNS_TYPE_PTR = 12
DNS_CLASS_IN = 1

# RFC 1035 header flag masks.
FLAG_RESPONSE = 0x8000
FLAG_RECURSION_DESIRED = 0x0100
FLAG_RCODE_MASK = 0x000F

# RFC 1035 name bounds.
_MAX_DNS_NAME_BYTES = 255
_MAX_DNS_LABEL_BYTES = 63
_MAX_DNS_LABELS = 128

# Operational bounds.
MAX_TARGETS = 512
MAX_RESPONSES = 512
MAX_IN_FLIGHT = 16
_QUERY_TIMEOUT = 10.0
# How long one query keeps its slot in the window without an answer.
_PER_QUERY_TIMEOUT = 2.0
_RECV_BUFFER_BYTES = 4096


@dataclasses.dataclass(frozen=True)
class RdnsResponse:
    """One parsed DNS PTR response."""

    address: IPAddress
    query_id: int
    hostnames: tuple[str, ...]


def encode_dns_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 wire format (length-prefixed labels
    terminated by a zero root label)."""
    stripped = name.removesuffix(".")
    if not stripped:
        raise ValueError("DNS name must not be empty")
    encoded = bytearray()
    for label in stripped.split("."):
        try:
            raw_label = label.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError(f"DNS label must be ASCII: {label!r}") from error
        if not (1 <= len(raw_label) <= _MAX_DNS_LABEL_BYTES):
            raise ValueError(f"DNS label length must be 1..{_MAX_DNS_LABEL_BYTES}, got {len(raw_label)}")
        encoded.append(len(raw_label))
        encoded.extend(raw_label)
    encoded.append(0)
    if len(encoded) > _MAX_DNS_NAME_BYTES:
        raise ValueError(f"DNS name exceeds {_MAX_DNS_NAME_BYTES} wire bytes: {len(encoded)}")
    return bytes(encoded)


def build_ptr_query(address: IPAddress, query_id: int) -> bytes:
    """Build an RFC 1035 DNS PTR query packet for ``address``."""
    if not (0 <= query_id <= 0xFFFF):
        raise ValueError(f"Query ID must be in 0..65535, got {query_id}")
    header = struct.pack("!HHHHHH", query_id, FLAG_RECURSION_DESIRED, 1, 0, 0, 0)
    question_name = encode_dns_name(address.reverse_pointer)
    question_tail = struct.pack("!HH", DNS_TYPE_PTR, DNS_CLASS_IN)
    return header + question_name + question_tail


def decode_dns_name(packet: bytes, offset: int) -> tuple[str, int] | None:
    """Decode an RFC 1035 domain name (including compression pointers) starting
    at ``offset``, returning ``(name, next_offset)`` or ``None`` if malformed."""
    length = len(packet)
    if offset < 0 or offset >= length:
        return None

    labels: list[str] = []
    visited: set[int] = set()
    pos = offset
    next_offset: int | None = None
    wire_bytes = 0

    while pos < length:
        if pos in visited:
            return None
        visited.add(pos)

        label_len = packet[pos]
        if label_len == 0:
            wire_bytes += 1
            if wire_bytes > _MAX_DNS_NAME_BYTES:
                return None
            if next_offset is None:
                next_offset = pos + 1
            return ".".join(labels), next_offset

        label_type = label_len & 0xC0
        if label_type == 0xC0:
            if pos + 2 > length:
                return None
            pointer = ((label_len & 0x3F) << 8) | packet[pos + 1]
            if pointer >= length or pointer in visited:
                return None
            if next_offset is None:
                next_offset = pos + 2
            pos = pointer
            continue

        if label_type != 0:
            return None

        label_start = pos + 1
        label_end = label_start + label_len
        if label_end > length:
            return None
        wire_bytes += 1 + label_len
        if wire_bytes >= _MAX_DNS_NAME_BYTES or len(labels) >= _MAX_DNS_LABELS:
            return None
        labels.append(packet[label_start:label_end].decode("utf-8", errors="replace"))
        pos = label_end

    return None


def parse_ptr_response(packet: bytes, address: IPAddress) -> RdnsResponse | None:
    """Parse an RFC 1035 DNS PTR response packet into an ``RdnsResponse``."""
    if len(packet) < 12:
        return None
    query_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack_from("!HHHHHH", packet, 0)
    if not (flags & FLAG_RESPONSE) or (flags & FLAG_RCODE_MASK) != 0 or ancount < 1:
        return None

    expected_qname = address.reverse_pointer.casefold()
    offset = 12
    for index in range(qdcount):
        decoded_question = decode_dns_name(packet, offset)
        if decoded_question is None:
            return None
        qname, next_offset = decoded_question
        if next_offset + 4 > len(packet):
            return None
        if index == 0 and qname.rstrip(".").casefold() != expected_qname:
            return None
        offset = next_offset + 4

    hostnames: list[str] = []
    for _ in range(ancount):
        decoded_rr = decode_dns_name(packet, offset)
        if decoded_rr is None:
            return None
        _rr_name, next_offset = decoded_rr
        if next_offset + 10 > len(packet):
            return None
        rr_type, rr_class, _ttl, rdlength = struct.unpack_from("!HHIH", packet, next_offset)
        rdata_start = next_offset + 10
        rdata_end = rdata_start + rdlength
        if rdata_end > len(packet):
            return None
        if rr_type == DNS_TYPE_PTR and rr_class == DNS_CLASS_IN:
            decoded_ptr = decode_dns_name(packet, rdata_start)
            if decoded_ptr is None:
                return None
            ptr_name, ptr_end = decoded_ptr
            if ptr_end > rdata_end:
                return None
            hostname = ptr_name.rstrip(".")
            if hostname and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in hostname):
                hostnames.append(hostname)
        offset = rdata_end

    if not hostnames:
        return None
    return RdnsResponse(address=address, query_id=query_id, hostnames=tuple(hostnames))


def response_facts(response: RdnsResponse) -> tuple[tuple[str, str], ...]:
    """Extract deduplicated, sorted ``(key, value)`` facts from an ``RdnsResponse``."""
    facts: list[tuple[str, str]] = []
    seen_hostnames: set[str] = set()
    for name in response.hostnames:
        folded = name.casefold()
        if folded not in seen_hostnames:
            seen_hostnames.add(folded)
            facts.append(("hostname", name))
    return tuple(sorted(facts))


def observations(
    responses: Sequence[RdnsResponse],
    seen: datetime,
    known: Mapping[IPAddress, str],
) -> list[Observation]:
    """Correlate rDNS responses with known IP-to-MAC mappings to produce
    observations with deduplicated facts per MAC. Responses for addresses with
    no known MAC are dropped, and ``address`` is left ``None`` because only the
    resolver answered."""
    facts_by_mac: dict[str, dict[tuple[str, str], tuple[str, str]]] = {}
    unmapped = 0
    for response in responses:
        mac = known.get(response.address)
        if mac is None:
            unmapped += 1
            continue
        mac_facts = facts_by_mac.setdefault(mac, {})
        for key, value in response_facts(response):
            folded_key = (key, value.casefold())
            mac_facts.setdefault(folded_key, (key, value))

    if unmapped:
        logger.info("%d of %d rDNS responses have no known MAC", unmapped, len(responses))

    result: list[Observation] = []
    for mac, mac_facts in facts_by_mac.items():
        sorted_facts = tuple(sorted(mac_facts.values()))
        if sorted_facts:
            result.append(
                Observation(
                    mac=mac,
                    source=SOURCE,
                    seen=seen,
                    address=None,
                    facts=sorted_facts,
                )
            )
    return result


def _parse_ip(text: str) -> IPAddress | None:
    cleaned = text.strip().split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def parse(text: str, seen: datetime, known: Mapping[IPAddress, str] | None = None) -> list[Observation]:
    """Parse ``run``'s JSON output into observations using ``known`` IP-to-MAC
    mappings."""
    if not text.strip():
        return []
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("Skipping rDNS output: invalid JSON")
        return []
    if not isinstance(payload, dict):
        logger.warning("Skipping rDNS output: expected a JSON object")
        return []
    raw_responses = payload.get("responses", [])
    if not isinstance(raw_responses, list):
        logger.warning("Skipping rDNS output: 'responses' is not a list")
        return []

    parsed_responses: list[RdnsResponse] = []
    for entry in raw_responses:
        if not isinstance(entry, dict):
            logger.warning("Skipping malformed rDNS response %r: expected an object", entry)
            continue
        raw_address = entry.get("address")
        raw_packet = entry.get("packet")
        if not isinstance(raw_address, str) or not isinstance(raw_packet, str):
            logger.warning("Skipping malformed rDNS response %r: wrong field types", entry)
            continue
        address = _parse_ip(raw_address)
        if address is None:
            logger.warning("Skipping unparseable rDNS target address %r", raw_address)
            continue
        try:
            packet_bytes = base64.b64decode(raw_packet, validate=True)
        except binascii.Error, ValueError:
            logger.warning("Skipping rDNS response for %s: invalid base64 packet", address)
            continue
        parsed_response = parse_ptr_response(packet_bytes, address)
        if parsed_response is not None:
            parsed_responses.append(parsed_response)

    return observations(parsed_responses, seen, known or {})


def _filter_targets(targets: Sequence[IPAddress]) -> list[IPAddress]:
    """Keep deduplicated targets suitable for PTR lookups, excluding
    link-local, multicast, loopback, and unspecified addresses, capped at
    ``MAX_TARGETS``."""
    filtered: list[IPAddress] = []
    seen: set[IPAddress] = set()
    for target in targets:
        if target in seen:
            continue
        if target.is_link_local or target.is_multicast or target.is_loopback or target.is_unspecified:
            continue
        if len(filtered) >= MAX_TARGETS:
            logger.warning("rDNS: more than %d targets; querying the first %d", MAX_TARGETS, MAX_TARGETS)
            break
        seen.add(target)
        filtered.append(target)
    return filtered


def _bind_address(interface: lan.Link, resolver: IPAddress) -> IPAddress | None:
    """The LAN interface address on ``resolver``'s subnet, or ``None`` if the
    resolver is off-LAN and should be reached via the default route."""
    for addr in interface.addresses:
        if addr.version == resolver.version and resolver in addr.network:
            return addr.ip
    return None


def query(
    interface: lan.Link,
    resolver: IPAddress,
    targets: Sequence[IPAddress],
    *,
    timeout: float = _QUERY_TIMEOUT,
) -> list[tuple[IPAddress, bytes]]:
    """Send DNS PTR queries for ``targets`` to ``resolver`` over UDP port 53
    and collect ``(target_address, packet_bytes)`` replies within ``timeout``
    seconds."""
    filtered = _filter_targets(targets)
    if not filtered:
        return []

    family = socket.AF_INET if resolver.version == 4 else socket.AF_INET6
    bind_ip = _bind_address(interface, resolver)
    resolver_str = str(resolver)

    responses: list[tuple[IPAddress, bytes]] = []
    with contextlib.ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM, socket.IPPROTO_UDP))
        if bind_ip is not None:
            sock.bind((str(bind_ip), 0))
        sock.setblocking(False)
        selector.register(sock, selectors.EVENT_READ)

        deadline = time.monotonic() + timeout
        base_id = secrets.randbits(16)
        # Query ID -> (target, time its slot expires).
        pending: dict[int, tuple[IPAddress, float]] = {}
        next_index = 0
        send_errors = 0
        unanswered = 0

        def fill_window() -> None:
            nonlocal next_index, send_errors
            while next_index < len(filtered) and len(pending) < MAX_IN_FLIGHT:
                now = time.monotonic()
                if deadline - now <= 0:
                    break
                target = filtered[next_index]
                query_id = (base_id + next_index) & 0xFFFF
                next_index += 1
                try:
                    sock.sendto(build_ptr_query(target, query_id), (resolver_str, DNS_PORT))
                except OSError as error:
                    logger.debug("rDNS sendto %s failed: %s", resolver, error)
                    send_errors += 1
                    continue
                pending[query_id] = (target, now + _PER_QUERY_TIMEOUT)

        fill_window()
        while pending:
            now = time.monotonic()
            wait_until = min(deadline, min(expires for _target, expires in pending.values()))
            if deadline - now <= 0:
                break
            ready = selector.select(timeout=max(0.0, wait_until - now))
            if not ready:
                if wait_until >= deadline:
                    break
                # Unanswered queries give up their slots to the next targets.
                expired = [query_id for query_id, (_target, expires) in pending.items() if expires <= wait_until]
                for query_id in expired:
                    del pending[query_id]
                unanswered += len(expired)
                fill_window()
                continue
            for key, _mask in ready:
                recv_sock: Any = key.fileobj
                try:
                    data, sender = recv_sock.recvfrom(_RECV_BUFFER_BYTES)
                except OSError:
                    continue
                sender_ip = _parse_ip(str(sender[0]))
                if sender_ip != resolver or sender[1] != DNS_PORT or len(data) < 2:
                    continue
                (reply_id,) = struct.unpack_from("!H", data, 0)
                entry = pending.pop(reply_id, None)
                if entry is None:
                    continue
                responses.append((entry[0], data))
                if len(responses) >= MAX_RESPONSES:
                    logger.warning("rDNS: stopped at %d responses", MAX_RESPONSES)
                    return responses
                fill_window()

        unanswered += len(pending)
        if unanswered:
            logger.info("rDNS: %d of %d queries unanswered", unanswered, len(filtered))
        unsent = send_errors + (len(filtered) - next_index)
        if unsent:
            logger.warning("rDNS: %d of %d queries not sent", unsent, len(filtered))

    return responses


def run(
    interface: lan.Link,
    resolver: IPAddress | None,
    targets: Sequence[IPAddress],
    *,
    timeout: float = 30.0,
) -> str:
    """Query ``resolver`` for PTR records of ``targets`` within ``timeout`` and
    return the raw responses as JSON."""
    if resolver is None:
        logger.info("rDNS: no resolver configured; skipping")
        return json.dumps({"resolver": None, "responses": []}, indent=2) + "\n"

    query_budget = min(_QUERY_TIMEOUT, timeout)
    raw_responses = query(interface, resolver, targets, timeout=query_budget) if query_budget > 0 else []
    payload = {
        "resolver": str(resolver),
        "responses": [
            {"address": str(address), "packet": base64.b64encode(packet).decode("ascii")}
            for address, packet in raw_responses
        ],
    }
    return json.dumps(payload, indent=2) + "\n"
