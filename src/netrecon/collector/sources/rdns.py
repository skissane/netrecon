"""Source: reverse DNS (PTR) hostname discovery.

Sends RFC 1035 DNS ``PTR`` queries over UDP port 53 to a configurable resolver
(defaulting to ``NETRECON_LAN_GATEWAY``) for recently observed addresses,
parses the responses, and records discovered hostnames as facts
keyed by source ``rdns``.
"""

import base64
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

from netrecon.collector import dns, lan, probing
from netrecon.collector.ingest import Observation
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

SOURCE = "rdns"

DNS_PORT = 53

# RFC 1035 header flag.
FLAG_RECURSION_DESIRED = 0x0100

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


def build_ptr_query(address: IPAddress, query_id: int) -> bytes:
    """Build an RFC 1035 DNS PTR query packet for ``address``."""
    if not (0 <= query_id <= 0xFFFF):
        raise ValueError(f"Query ID must be in 0..65535, got {query_id}")
    header = struct.pack("!HHHHHH", query_id, FLAG_RECURSION_DESIRED, 1, 0, 0, 0)
    question_name = dns.encode_name(address.reverse_pointer)
    question_tail = struct.pack("!HH", dns.TYPE_PTR, dns.CLASS_IN)
    return header + question_name + question_tail


def parse_ptr_response(packet: bytes, address: IPAddress) -> RdnsResponse | None:
    """Parse an RFC 1035 DNS PTR response packet into an ``RdnsResponse``."""
    try:
        response = dns.read_response(packet)
        if response is None:
            return None
        answers = list(response.records(response.answer_count))
    except dns.MalformedMessage:
        return None
    if response.questions and response.questions[0].rstrip(".").casefold() != address.reverse_pointer.casefold():
        return None

    hostnames: list[str] = []
    for record in answers:
        if record.type != dns.TYPE_PTR or record.raw_class != dns.CLASS_IN:
            continue
        decoded = dns.decode_name(packet, record.start)
        if decoded is None or decoded[1] > record.end:
            return None
        hostname = decoded[0].rstrip(".")
        if hostname and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in hostname):
            hostnames.append(hostname)
    if not hostnames:
        return None
    return RdnsResponse(address=address, query_id=response.query_id, hostnames=tuple(hostnames))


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
    payload = probing.load_output(text, "rDNS", {"responses": list})

    parsed_responses: list[RdnsResponse] = []
    for entry in payload["responses"]:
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
        except ValueError:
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
