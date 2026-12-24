"""Shared by the sources that query devices and return their raw replies as JSON:
time budgets, target selection, deadline-bound TCP I/O, and reading the JSON back.
"""

import base64
import binascii
import concurrent.futures
import ipaddress
import json
import logging
import socket
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from netrecon.collector import lan
from netrecon.inventory.addresses import IPAddress

logger = logging.getLogger(__name__)

_RECV_CHUNK_BYTES = 16384


class ProtocolError(Exception):
    """A peer sent something that doesn't fit the protocol."""


def remaining(deadline: float, reserve: float = 0.0) -> float:
    """Seconds until ``deadline``, less ``reserve``, and never negative."""
    return max(0.0, deadline - time.monotonic() - reserve)


# --- Reading a source's JSON output ----------------------------------------------


def load_output(text: str, label: str, fields: Mapping[str, type[list[Any]] | type[dict[str, Any]]]) -> dict[str, Any]:
    """The JSON object a source's ``run`` returned, with each of ``fields``
    present and of its type. A missing field is empty. If the output is blank or
    malformed, every field is empty."""
    empty: dict[str, Any] = {name: kind() for name, kind in fields.items()}
    if not text.strip():
        return empty
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("Skipping %s output: invalid JSON", label)
        return empty
    if not isinstance(payload, dict):
        logger.warning("Skipping %s output: expected a JSON object", label)
        return empty
    result = empty | payload
    for name, kind in fields.items():
        if not isinstance(result[name], kind):
            logger.warning("Skipping %s output: %r is not %s", label, name, "a list" if kind is list else "an object")
            return empty
    return result


def parse_ip(value: object) -> IPAddress | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def parse_ipv4(value: object) -> ipaddress.IPv4Address | None:
    address = parse_ip(value)
    return address if isinstance(address, ipaddress.IPv4Address) else None


def decode_base64(value: object) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value, validate=True)
    except binascii.Error, ValueError:
        return None


# --- Choosing and probing targets --------------------------------------------------


def ipv4_address(interface: lan.Link) -> ipaddress.IPv4Address | None:
    """The first of ``interface``'s IPv4 addresses."""
    return next((addr.ip for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)), None)


def ipv4_targets(
    interface: lan.Link, targets: Sequence[ipaddress.IPv4Address], *, limit: int, label: str
) -> list[ipaddress.IPv4Address]:
    """Deduplicated targets within ``interface``'s IPv4 subnets, without its own
    addresses or the network and broadcast addresses, capped at ``limit``."""
    v4 = [addr for addr in interface.addresses if isinstance(addr.ip, ipaddress.IPv4Address)]
    own = {addr.ip for addr in v4}
    networks = [addr.network for addr in v4]
    result: list[ipaddress.IPv4Address] = []
    for target in dict.fromkeys(targets):
        if target in own:
            continue
        if not any(target in net and target not in (net.network_address, net.broadcast_address) for net in networks):
            continue
        if len(result) >= limit:
            logger.warning("%s: more than %d targets; querying the first %d", label, limit, limit)
            break
        result.append(target)
    return result


def probe_all[Target: IPAddress, Reply](
    probe: Callable[[Target], Reply | None], targets: Sequence[Target], *, max_workers: int, name: str
) -> list[tuple[Target, Reply]]:
    """Run ``probe`` on ``targets`` concurrently, returning the replies in the
    targets' order. ``probe`` must keep to its own deadline: this waits for every
    call to return."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=name) as pool:
        replies = list(pool.map(probe, targets))
    return [(target, reply) for target, reply in zip(targets, replies, strict=True) if reply is not None]


# --- TCP I/O by a deadline -----------------------------------------------------------


def _set_timeout(sock: socket.socket, deadline: float) -> None:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("timed out")
    sock.settimeout(left)


def send(sock: socket.socket, data: bytes, deadline: float) -> None:
    _set_timeout(sock, deadline)
    sock.sendall(data)


def recv(sock: socket.socket, limit: int, deadline: float) -> bytes:
    _set_timeout(sock, deadline)
    return sock.recv(limit)


def recv_exact(sock: socket.socket, length: int, deadline: float) -> bytes:
    """Read exactly ``length`` bytes by ``deadline``, so a peer that trickles
    bytes can't hold the probe open."""
    data = bytearray()
    while len(data) < length:
        chunk = recv(sock, min(length - len(data), _RECV_CHUNK_BYTES), deadline)
        if not chunk:
            raise ProtocolError("closed mid-message")
        data.extend(chunk)
    return bytes(data)
