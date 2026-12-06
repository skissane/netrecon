"""Source: active MLDv2 General Query.

Sends an ICMPv6 MLDv2 General Query (type 130) to the IPv6 all-nodes multicast
group ``ff02::1`` on the LAN interface, captures the resulting MLDv1 and MLDv2
Listener Reports via an ``AF_PACKET`` raw socket (reusing ``passive``'s socket
capture and ``packets.parse_mld_report``), and records each responder's MAC and
source IPv6 address.

MLDv1 hosts suppress their report for a group another host has already
reported, so a host that only speaks MLDv1 and shares all its groups with
others may not be seen.
"""

import base64
import ipaddress
import json
import logging
import socket
import struct
import threading
import time
from collections.abc import Callable, Sequence
from datetime import datetime

from netrecon.collector import lan, packets
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import passive
from netrecon.collector.tools import run_tool
from netrecon.inventory.addresses import normalize_mac

logger = logging.getLogger(__name__)

SOURCE = packets.MLD_SOURCE

ALL_NODES_IPV6 = ipaddress.IPv6Address("ff02::1")
ALL_NODES_MAC = "33:33:00:00:00:01"

# 2 seconds (< 32768, so encoded directly in milliseconds in MLDv1 and MLDv2).
DEFAULT_MAX_RESPONSE_MS = 2000

# Capture window: Max Response Delay plus 2 s margin for Wi-Fi / slow responders.
_CAPTURE_WINDOW = 4.0

# How long ``ip -6 route`` may take.
_ROUTE_TIMEOUT = 5.0

# Bound memory and ScanRun.raw_output size on busy networks.
MAX_REPORTS = 512

# RFC 2710 / RFC 3810 mandate Hop Limit 1 and the Router Alert Hop-by-Hop option
# (0x0000). The S (Suppress Router-Side Processing) bit stops routers updating
# their timers, but not querier election (RFC 3810 5.1.7): see ``run``.
_MLD_HOP_LIMIT = 1
_SUPPRESS_ROUTER_FLAG = 0x08
_ROUTER_ALERT_HOPOPTS = struct.pack("!BBBBHBB", packets.IPPROTO_ICMPV6, 0, 5, 2, 0, 1, 0)


def _mac_bytes(mac: str) -> bytes:
    normalized = normalize_mac(mac)
    return bytes(int(part, 16) for part in normalized.split(":"))


def _internet_checksum(data: bytes) -> int:
    """RFC 1071 16-bit one's complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(int(word) for word in struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_mld_query_icmpv6(
    src_ip: ipaddress.IPv6Address,
    *,
    max_response_ms: int = DEFAULT_MAX_RESPONSE_MS,
    suppress_router: bool = True,
) -> bytes:
    """Build a 28-byte RFC 3810 MLDv2 General Query ICMPv6 message."""
    if not src_ip.is_link_local:
        raise ValueError(f"MLD query source address must be link-local, not {src_ip}")
    if not 0 <= max_response_ms < 32768:
        raise ValueError(f"max_response_ms must be between 0 and 32767, not {max_response_ms}")

    resv_s_qrv = _SUPPRESS_ROUTER_FLAG if suppress_router else 0
    body = bytearray(
        struct.pack(
            "!BBHHH16sBBH",
            packets.ICMPV6_MLD_QUERY,
            0,
            0,
            max_response_ms,
            0,
            b"\x00" * 16,
            resv_s_qrv,
            0,
            0,
        )
    )
    pseudo = struct.pack(
        "!16s16sI3xB",
        src_ip.packed,
        ALL_NODES_IPV6.packed,
        len(body),
        packets.IPPROTO_ICMPV6,
    )
    struct.pack_into("!H", body, 2, _internet_checksum(pseudo + body))
    return bytes(body)


def build_mld_query_frame(
    src_mac: str,
    src_ip: ipaddress.IPv6Address,
    *,
    max_response_ms: int = DEFAULT_MAX_RESPONSE_MS,
    suppress_router: bool = True,
) -> bytes:
    """Build a complete 90-byte Ethernet + IPv6 + Hop-by-Hop Router Alert +
    MLDv2 General Query frame addressed to ``ff02::1``."""
    icmpv6 = build_mld_query_icmpv6(
        src_ip,
        max_response_ms=max_response_ms,
        suppress_router=suppress_router,
    )
    ipv6_payload = _ROUTER_ALERT_HOPOPTS + icmpv6
    ipv6_header = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(ipv6_payload),
        packets.IPPROTO_HOPOPTS,
        _MLD_HOP_LIMIT,
        src_ip.packed,
        ALL_NODES_IPV6.packed,
    )
    eth_header = _mac_bytes(ALL_NODES_MAC) + _mac_bytes(src_mac) + struct.pack("!H", packets.ETH_P_IPV6)
    return eth_header + ipv6_header + ipv6_payload


def observations(reports: Sequence[packets.MldReport], seen: datetime) -> list[Observation]:
    """Turn parsed MLD reports into deduplicated ``Observation`` records."""
    addresses_by_mac: dict[str, list[ipaddress.IPv6Address]] = {}
    for report in reports:
        addrs = addresses_by_mac.setdefault(report.src_mac, [])
        if packets.is_usable_unicast_ip(report.src_ip) and report.src_ip not in addrs:
            addrs.append(report.src_ip)

    result: list[Observation] = []
    for mac, addrs in addresses_by_mac.items():
        if not addrs:
            result.append(Observation(mac=mac, source=SOURCE, seen=seen, address=None))
        else:
            for addr in addrs:
                result.append(Observation(mac=mac, source=SOURCE, seen=seen, address=addr))
    return result


def parse(text: str, seen: datetime) -> list[Observation]:
    """Parse JSON produced by ``run`` into ``Observation`` records."""
    if not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        logger.warning("MLD output is not valid JSON")
        return []
    if not isinstance(data, dict):
        logger.warning("MLD output is not a JSON object")
        return []
    raw_frames = data.get("frames", [])
    if not isinstance(raw_frames, list):
        logger.warning("MLD output 'frames' field is not a list")
        return []

    reports: list[packets.MldReport] = []
    for entry in raw_frames:
        if not isinstance(entry, str):
            logger.warning("Skipping non-string MLD frame entry")
            continue
        try:
            frame = base64.b64decode(entry, validate=True)
        except ValueError:
            logger.warning("Skipping malformed base64 MLD frame")
            continue
        report = packets.parse_mld_report(frame)
        if report is None:
            logger.warning("Skipping non-MLD or malformed captured frame")
            continue
        reports.append(report)
    return observations(reports, seen)


def _link_local_ipv6(interface: lan.Link) -> ipaddress.IPv6Address | None:
    for address in interface.addresses:
        if isinstance(address.ip, ipaddress.IPv6Address) and address.ip.is_link_local:
            return address.ip
    return None


def _open_mld_socket(interface_name: str) -> socket.socket:
    return passive.open_capture_socket(interface_name, bpf_filter=passive.build_mld_bpf())


def query(
    interface: lan.Link,
    *,
    timeout: float = _CAPTURE_WINDOW,
    stop: threading.Event | None = None,
    open_socket: Callable[[str], socket.socket] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> tuple[ipaddress.IPv6Address | None, list[bytes]]:
    """Send an MLDv2 General Query on ``interface`` and return
    ``(query_source_ip, captured_report_frames)``."""
    src_ip = _link_local_ipv6(interface)
    if interface.mac is None or src_ip is None:
        logger.info("Skipping MLD query on %s: need both a MAC and a link-local IPv6 address", interface.name)
        return None, []

    frame = build_mld_query_frame(interface.mac, src_ip)
    stop_event = stop if stop is not None else threading.Event()
    opener = open_socket or _open_mld_socket
    captured: list[bytes] = []

    with opener(interface.name) as sock:
        sock.send(frame)
        for raw_frame, _seen in passive.capture_frames(
            sock,
            stop_event,
            timeout=timeout,
            monotonic=monotonic,
        ):
            if packets.parse_mld_report(raw_frame) is None:
                continue
            captured.append(raw_frame)
            if len(captured) >= MAX_REPORTS:
                logger.warning("MLD capture reached %d-report cap on %s", MAX_REPORTS, interface.name)
                break

    return src_ip, captured


def parse_default_routers(text: str, interface_name: str) -> list[ipaddress.IPv6Address]:
    """Link-local next hops of the IPv6 default routes via ``interface_name``,
    from ``ip -j -6 route show default`` output."""
    routers: list[ipaddress.IPv6Address] = []
    for route in json.loads(text):
        hops = route.get("nexthops") or [route]
        for hop in hops:
            if hop.get("dev") != interface_name or "gateway" not in hop:
                continue
            gateway = ipaddress.ip_address(hop["gateway"])
            if isinstance(gateway, ipaddress.IPv6Address) and gateway.is_link_local and gateway not in routers:
                routers.append(gateway)
    return routers


def default_routers(interface_name: str, *, timeout: float = _ROUTE_TIMEOUT) -> list[ipaddress.IPv6Address]:
    """Link-local addresses of the IPv6 default routers on ``interface_name``."""
    return parse_default_routers(
        run_tool(["ip", "-j", "-6", "route", "show", "default"], timeout=timeout), interface_name
    )


def run(
    interface: lan.Link,
    *,
    timeout: float = 30.0,
    stop: threading.Event | None = None,
    open_socket: Callable[[str], socket.socket] | None = None,
    routers: Callable[[str], list[ipaddress.IPv6Address]] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
) -> str:
    """Send an MLDv2 General Query on ``interface`` and return JSON of the
    captured MLD report frames.

    The lowest-addressed querier wins MLD querier election, even with the S
    flag set, so the query is skipped when a default router's link-local
    address is higher than ours: the router would hand us the querier role.
    """
    deadline = monotonic() + max(0.0, timeout)
    src_ip = _link_local_ipv6(interface)
    if src_ip is not None:
        find_routers = routers or (lambda name: default_routers(name, timeout=min(_ROUTE_TIMEOUT, max(0.0, timeout))))
        higher = [router for router in find_routers(interface.name) if router > src_ip]
        if higher:
            logger.info("Skipping MLD query on %s: router %s would yield querier role", interface.name, higher[0])
            payload: dict[str, object] = {
                "query_source": None,
                "skipped": f"router {higher[0]} would yield querier role",
                "frames": [],
            }
            return json.dumps(payload, indent=2) + "\n"
    window = min(_CAPTURE_WINDOW, max(0.0, deadline - monotonic()))
    src_ip, frames = query(interface, timeout=window, stop=stop, open_socket=open_socket)
    payload = {
        "query_source": str(src_ip) if src_ip is not None else None,
        "frames": [base64.b64encode(frame).decode("ascii") for frame in frames],
    }
    return json.dumps(payload, indent=2) + "\n"
