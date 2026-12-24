"""Send UDP multicast queries on the LAN interface and collect unicast replies.

Shared by the SSDP and WS-Discovery sources, which both query
``239.255.255.250`` and ``ff02::c`` and read the answers for a fixed window.
"""

import contextlib
import ipaddress
import logging
import selectors
import socket
import time
from collections.abc import Iterator, Sequence
from typing import Any

from netrecon.collector import lan, xmlfetch
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

RECV_BUFFER_BYTES = 65535
HOPS = 2


def _open_v4(address: ipaddress.IPv4Address) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(str(address)))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, HOPS)
        sock.bind((str(address), 0))
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def _open_v6(ifindex: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, ifindex)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, HOPS)
        sock.bind(("::", 0))
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def query(
    interface: lan.Link,
    *,
    port: int,
    group_v4: str,
    group_v6: str,
    packets_v4: Sequence[bytes],
    packets_v6: Sequence[bytes],
    timeout: float,
    max_responses: int,
    label: str,
) -> list[tuple[IPAddress, str]]:
    """Send ``packets_v4`` to ``group_v4`` and ``packets_v6`` to ``group_v6`` on
    ``interface``, then collect ``(sender_ip, text)`` replies for up to
    ``timeout`` seconds.

    A family that fails to send is logged and skipped; the call raises only if
    every family fails.
    """
    ipv4 = next((addr.ip for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)), None)
    has_ipv6 = any(isinstance(addr.ip, ipaddress.IPv6Address) for addr in interface.addresses)
    if ipv4 is None and not has_ipv6:
        raise ValueError(f"Interface {interface.name} has no IPv4 or IPv6 addresses")

    responses: list[tuple[IPAddress, str]] = []
    with contextlib.ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        registered = 0
        error: OSError | None = None

        if ipv4 is not None:
            try:
                sock4 = stack.enter_context(_open_v4(ipv4))
                for packet in packets_v4:
                    sock4.sendto(packet, (group_v4, port))
            except OSError as exc:
                logger.warning("%s: IPv4 query failed: %s", label, exc)
                error = exc
            else:
                selector.register(sock4, selectors.EVENT_READ)
                registered += 1

        if has_ipv6:
            try:
                ifindex = socket.if_nametoindex(interface.name)
                sock6 = stack.enter_context(_open_v6(ifindex))
                for packet in packets_v6:
                    sock6.sendto(packet, (group_v6, port, 0, ifindex))
            except OSError as exc:
                logger.warning("%s: IPv6 query failed: %s", label, exc)
                error = exc
            else:
                selector.register(sock6, selectors.EVENT_READ)
                registered += 1

        if not registered:
            if error is not None:
                raise error
            return responses

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready = selector.select(timeout=remaining)
            if not ready:
                break
            for key, _mask in ready:
                sock: Any = key.fileobj
                try:
                    data, sender = sock.recvfrom(RECV_BUFFER_BYTES)
                except OSError:
                    continue
                sender_ip = xmlfetch.parse_address(str(sender[0]))
                if sender_ip is not None:
                    responses.append((sender_ip, data.decode("utf-8", errors="replace")))
                if len(responses) >= max_responses:
                    logger.warning("%s: stopped at %d responses", label, max_responses)
                    return responses

    return responses


def parse_replies(entries: Sequence[object], label: str) -> Iterator[tuple[IPAddress, str]]:
    """``query``'s replies back from the JSON objects a source saved them as."""
    for entry in entries:
        if not isinstance(entry, dict):
            logger.warning("Skipping malformed %s response %r: expected an object", label, entry)
            continue
        raw_address = entry.get("address")
        raw_text = entry.get("raw")
        if not isinstance(raw_address, str) or not isinstance(raw_text, str):
            logger.warning("Skipping malformed %s response %r: wrong field types", label, entry)
            continue
        address = xmlfetch.parse_address(raw_address)
        if address is None:
            logger.warning("Skipping unparseable %s responder address %r", label, raw_address)
            continue
        yield address, raw_text
