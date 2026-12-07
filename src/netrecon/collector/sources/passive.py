"""Source: long-running passive LAN sniffer.

Captures broadcast and multicast traffic on the LAN interface using a Linux
``AF_PACKET`` raw socket with ``PACKET_MR_ALLMULTI`` and a classic BPF filter
(requiring only ``CAP_NET_RAW``), parses ARP, DHCPv4, NDP, MLDv1/v2, and
unsolicited mDNS frames via ``packets.parse_frame``, coalesces observations in
memory, and flushes them to SQLite in periodic batches.

``open_capture_socket`` and ``capture_frames`` are reusable by the active MLD
query source.
"""

import contextlib
import ctypes
import dataclasses
import ipaddress
import logging
import selectors
import socket
import struct
import threading
import time
from collections.abc import Callable, Collection, Iterator
from datetime import datetime, timedelta

from django.utils import timezone

from netrecon.collector import events, ingest, lan, packets
from netrecon.collector.sources import tuya
from netrecon.inventory.addresses import IPAddress
from netrecon.inventory.models import ScanRun, SourceSchedule

logger = logging.getLogger(__name__)

SOURCE = "passive"

# Linux packet-socket constants, guarded so the module imports on macOS too.
_ETH_P_ALL = 0x0003
_SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
_PACKET_ADD_MEMBERSHIP = 1
_PACKET_MR_ALLMULTI = 2
_SO_ATTACH_FILTER = 26

# Classic BPF opcodes (Linux <linux/filter.h>).
_BPF_LD = 0x00
_BPF_LDX = 0x01
_BPF_JMP = 0x05
_BPF_RET = 0x06
_BPF_H = 0x08
_BPF_B = 0x10
_BPF_ABS = 0x20
_BPF_IND = 0x40
_BPF_MSH = 0xA0
_BPF_JEQ = 0x10
_BPF_JSET = 0x40
_BPF_K = 0x00

_RECV_BUFFER_BYTES = 65535
_POLL_INTERVAL = 0.5
MAX_BATCH_OBSERVATIONS = 500


def _bpf_stmt(code: int, k: int) -> bytes:
    return struct.pack("=HBBI", code, 0, 0, k)


def _bpf_jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return struct.pack("=HBBI", code, jt, jf, k)


def build_passive_bpf() -> bytes:
    """Classic BPF program passing only ARP, VLAN-tagged frames, non-fragmented
    IPv4 UDP on ports 67/68/5353/6666/6667/7000, and IPv6 ICMPv6 / Hop-by-Hop /
    UDP 5353."""
    ld_h_abs = _BPF_LD | _BPF_H | _BPF_ABS
    ld_b_abs = _BPF_LD | _BPF_B | _BPF_ABS
    ld_h_ind = _BPF_LD | _BPF_H | _BPF_IND
    ldx_b_msh = _BPF_LDX | _BPF_B | _BPF_MSH
    jeq = _BPF_JMP | _BPF_JEQ | _BPF_K
    jset = _BPF_JMP | _BPF_JSET | _BPF_K
    ret = _BPF_RET | _BPF_K

    instructions = [
        # 0: EtherType at byte 12.
        _bpf_stmt(ld_h_abs, 12),
        # 1..3: ARP or VLAN-tagged frames -> ACCEPT (28).
        _bpf_jump(jeq, packets.ETH_P_ARP, 26, 0),
        _bpf_jump(jeq, packets.ETH_P_8021Q, 25, 0),
        _bpf_jump(jeq, packets.ETH_P_8021AD, 24, 0),
        # 4: IPv4 -> 5, else check IPv6 at 21.
        _bpf_jump(jeq, packets.ETH_P_IP, 0, 16),
        # 5..6: IPv4 protocol must be UDP (17), else REJECT (29).
        _bpf_stmt(ld_b_abs, 23),
        _bpf_jump(jeq, packets.IPPROTO_UDP, 0, 22),
        # 7..8: Reject fragmented IPv4 packets (non-zero fragment offset).
        _bpf_stmt(ld_h_abs, 20),
        _bpf_jump(jset, 0x1FFF, 20, 0),
        # 9..13: UDP source port (67, 68, 5353 -> ACCEPT at 28).
        _bpf_stmt(ldx_b_msh, 14),
        _bpf_stmt(ld_h_ind, 14),
        _bpf_jump(jeq, packets.DHCP_SERVER_PORT, 16, 0),
        _bpf_jump(jeq, packets.DHCP_CLIENT_PORT, 15, 0),
        _bpf_jump(jeq, packets.MDNS_PORT, 14, 0),
        # 14..20: UDP destination port (67, 68, 5353, 6666, 6667, 7000 -> ACCEPT at 28, else REJECT at 29).
        _bpf_stmt(ld_h_ind, 16),
        _bpf_jump(jeq, packets.DHCP_SERVER_PORT, 12, 0),
        _bpf_jump(jeq, packets.DHCP_CLIENT_PORT, 11, 0),
        _bpf_jump(jeq, packets.MDNS_PORT, 10, 0),
        _bpf_jump(jeq, tuya.BROADCAST_PORT_V31, 9, 0),
        _bpf_jump(jeq, tuya.BROADCAST_PORT_V33, 8, 0),
        _bpf_jump(jeq, tuya.BROADCAST_PORT_V35, 7, 8),
        # 21: IPv6 -> 22, else REJECT (29).
        _bpf_jump(jeq, packets.ETH_P_IPV6, 0, 7),
        # 22..25: IPv6 next header: ICMPv6 (58) or Hop-by-Hop (0) -> ACCEPT (28), UDP (17) -> 26, else REJECT (29).
        _bpf_stmt(ld_b_abs, 20),
        _bpf_jump(jeq, packets.IPPROTO_ICMPV6, 4, 0),
        _bpf_jump(jeq, packets.IPPROTO_HOPOPTS, 3, 0),
        _bpf_jump(jeq, packets.IPPROTO_UDP, 0, 3),
        # 26..27: IPv6 UDP destination port == 5353 -> ACCEPT (28), else REJECT (29).
        _bpf_stmt(ld_h_abs, 56),
        _bpf_jump(jeq, packets.MDNS_PORT, 0, 1),
        # 28: ACCEPT.
        _bpf_stmt(ret, _RECV_BUFFER_BYTES),
        # 29: REJECT.
        _bpf_stmt(ret, 0),
    ]
    return b"".join(instructions)


def build_mld_bpf() -> bytes:
    """Classic BPF program passing only VLAN-tagged frames and IPv6 frames
    whose next header is ICMPv6 (58) or Hop-by-Hop Options (0)."""
    ld_h_abs = _BPF_LD | _BPF_H | _BPF_ABS
    ld_b_abs = _BPF_LD | _BPF_B | _BPF_ABS
    jeq = _BPF_JMP | _BPF_JEQ | _BPF_K
    ret = _BPF_RET | _BPF_K

    instructions = [
        # 0: EtherType at byte 12.
        _bpf_stmt(ld_h_abs, 12),
        # 1..2: VLAN-tagged frames -> ACCEPT (7).
        _bpf_jump(jeq, packets.ETH_P_8021Q, 5, 0),
        _bpf_jump(jeq, packets.ETH_P_8021AD, 4, 0),
        # 3: IPv6 -> 4, else REJECT (8).
        _bpf_jump(jeq, packets.ETH_P_IPV6, 0, 4),
        # 4..6: IPv6 next header: ICMPv6 (58) or Hop-by-Hop (0) -> ACCEPT (7), else REJECT (8).
        _bpf_stmt(ld_b_abs, 20),
        _bpf_jump(jeq, packets.IPPROTO_ICMPV6, 1, 0),
        _bpf_jump(jeq, packets.IPPROTO_HOPOPTS, 0, 1),
        # 7: ACCEPT.
        _bpf_stmt(ret, _RECV_BUFFER_BYTES),
        # 8: REJECT.
        _bpf_stmt(ret, 0),
    ]
    return b"".join(instructions)


def open_capture_socket(interface_name: str, *, bpf_filter: bytes | None = None) -> socket.socket:
    """Open a non-blocking ``AF_PACKET`` raw socket on ``interface_name`` with
    ``PACKET_MR_ALLMULTI`` and an optional classic BPF filter."""
    af_packet: int | None = getattr(socket, "AF_PACKET", None)
    if af_packet is None:
        raise OSError("AF_PACKET raw sockets are only supported on Linux")

    sock = socket.socket(af_packet, socket.SOCK_RAW, socket.htons(_ETH_P_ALL))
    try:
        sock.bind((interface_name, 0))
        ifindex = socket.if_nametoindex(interface_name)
        mreq = struct.pack("iHH8s", ifindex, _PACKET_MR_ALLMULTI, 0, b"")
        sock.setsockopt(_SOL_PACKET, _PACKET_ADD_MEMBERSHIP, mreq)
        if bpf_filter is not None:
            if len(bpf_filter) % 8 != 0:
                raise ValueError("BPF filter length must be a multiple of 8 bytes")
            buf = ctypes.create_string_buffer(bpf_filter)
            fprog = struct.pack("HP", len(bpf_filter) // 8, ctypes.addressof(buf))
            sock.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER, fprog)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def capture_frames(
    sock: socket.socket,
    stop: threading.Event,
    *,
    timeout: float | None = None,
    poll_interval: float = _POLL_INTERVAL,
    monotonic: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], datetime] = timezone.now,
    on_idle: Callable[[], None] | None = None,
) -> Iterator[tuple[bytes, datetime]]:
    """Yield ``(frame_bytes, seen_utc)`` from ``sock`` until ``stop`` is set or
    ``timeout`` seconds elapse.

    Calls ``on_idle`` (if provided) whenever ``select`` wakes without incoming
    frames, so callers can flush batches on quiet networks.
    """
    deadline = monotonic() + timeout if timeout is not None else None
    with contextlib.ExitStack() as stack:
        selector = stack.enter_context(selectors.DefaultSelector())
        selector.register(sock, selectors.EVENT_READ)
        while not stop.is_set():
            wait = poll_interval
            if deadline is not None:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    break
                wait = min(wait, remaining)
            ready = selector.select(timeout=max(0.0, wait))
            if not ready:
                if on_idle is not None and not stop.is_set():
                    on_idle()
                continue
            while not stop.is_set():
                if deadline is not None and monotonic() >= deadline:
                    return
                try:
                    frame = sock.recv(_RECV_BUFFER_BYTES)
                except BlockingIOError:
                    break
                if not frame:
                    return
                yield frame, wall_clock()


@dataclasses.dataclass
class _PendingObservation:
    seen: datetime
    facts: set[tuple[str, str]]


class ObservationBatch:
    """In-memory coalescer for passive observations between database flushes."""

    def __init__(self, *, max_observations: int = MAX_BATCH_OBSERVATIONS) -> None:
        self.max_observations = max_observations
        self._entries: dict[tuple[str, str, IPAddress | None], _PendingObservation] = {}
        self._ra_prefixes: set[ipaddress.IPv6Network] = set()

    @property
    def is_empty(self) -> bool:
        return not self._entries and not self._ra_prefixes

    @property
    def size(self) -> int:
        return len(self._entries)

    @property
    def is_full(self) -> bool:
        return len(self._entries) >= self.max_observations

    def add(self, result: packets.ParseResult) -> None:
        for obs in result.observations:
            key = (obs.mac, obs.source, obs.address)
            pending = self._entries.get(key)
            if pending is None:
                self._entries[key] = _PendingObservation(seen=obs.seen, facts=set(obs.facts))
            else:
                if obs.seen > pending.seen:
                    pending.seen = obs.seen
                if obs.facts:
                    pending.facts.update(obs.facts)
        if result.ra_prefixes:
            self._ra_prefixes.update(result.ra_prefixes)

    def drain(self) -> tuple[list[ingest.Observation], list[ipaddress.IPv6Network]]:
        observations = [
            ingest.Observation(
                mac=mac,
                source=source,
                seen=pending.seen,
                address=address,
                facts=tuple(sorted(pending.facts)),
            )
            for (mac, source, address), pending in self._entries.items()
        ]
        prefixes = sorted(self._ra_prefixes)
        self._entries.clear()
        self._ra_prefixes.clear()
        return observations, prefixes


def restrict_ipv4(result: packets.ParseResult, subnet: ipaddress.IPv4Network | None) -> packets.ParseResult:
    """Drop IPv4 addresses outside ``subnet`` (all of them if it's None),
    keeping the MAC and facts, so link-local or stray addresses aren't
    recorded or queried by other sources."""
    if not any(isinstance(obs.address, ipaddress.IPv4Address) for obs in result.observations):
        return result
    observations = tuple(
        dataclasses.replace(obs, address=None)
        if isinstance(obs.address, ipaddress.IPv4Address) and (subnet is None or obs.address not in subnet)
        else obs
        for obs in result.observations
    )
    return dataclasses.replace(result, observations=observations)


def _open_passive_socket(interface_name: str) -> socket.socket:
    return open_capture_socket(interface_name, bpf_filter=build_passive_bpf())


def run(
    interface: lan.Link,
    stop: threading.Event,
    *,
    flush_interval: timedelta,
    report_interval: timedelta,
    gap: timedelta,
    self_macs: Collection[str] = (),
    configured_subnet6: ipaddress.IPv6Network | None = None,
    subnet4: ipaddress.IPv4Network | None = None,
    open_socket: Callable[[str], socket.socket] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    wall_clock: Callable[[], datetime] = timezone.now,
    poll_interval: float = _POLL_INTERVAL,
) -> bool:
    """Capture and ingest passive LAN traffic on ``interface`` until ``stop`` is
    set. Returns ``True`` on clean shutdown, ``False`` on fatal error."""
    window_started = wall_clock()
    window_observations = 0
    window_new_interfaces = 0
    window_interface_ids: set[int] = set()
    reported_any = False

    batch = ObservationBatch()
    flush_seconds = flush_interval.total_seconds()
    report_seconds = report_interval.total_seconds()
    start_mono = monotonic()
    next_flush = start_mono + flush_seconds
    # Emit the first summary after one flush interval so health checks see the
    # sniffer alive promptly after startup, then report every report_interval.
    next_report = start_mono + min(flush_seconds, report_seconds)

    def flush() -> None:
        nonlocal window_observations, window_new_interfaces, next_flush
        next_flush = monotonic() + flush_seconds
        if batch.is_empty:
            return
        observations, prefixes = batch.drain()
        if observations:
            result = ingest.ingest(observations, gap=gap, self_macs=self_macs)
            window_observations += result.observations
            window_new_interfaces += result.new_interfaces
            window_interface_ids.update(result.interface_ids)
        if prefixes:
            events.check_prefix_mismatch(
                configured_subnet6,
                [prefix.network_address for prefix in prefixes],
                now=wall_clock(),
            )

    def emit_report() -> None:
        nonlocal window_started, window_observations, window_new_interfaces, next_report, reported_any
        flush()
        now = wall_clock()
        scan = ScanRun.objects.create(
            source=SOURCE,
            started=window_started,
            finished=now,
            status=ScanRun.Status.OK,
            observation_count=window_observations,
            new_interface_count=window_new_interfaces,
        )
        if window_interface_ids:
            scan.interfaces.set(window_interface_ids)
        SourceSchedule.objects.filter(source=SOURCE).update(last_run=scan)
        logger.info(
            "Source %s: %d observations, %d new interfaces",
            SOURCE,
            window_observations,
            window_new_interfaces,
        )
        window_started = now
        window_observations = 0
        window_new_interfaces = 0
        window_interface_ids.clear()
        next_report = monotonic() + report_seconds
        reported_any = True

    def maybe_flush_and_report() -> None:
        now_mono = monotonic()
        if batch.is_full or now_mono >= next_flush:
            flush()
        if now_mono >= next_report:
            emit_report()

    opener = open_socket or _open_passive_socket
    try:
        with opener(interface.name) as sock:
            for frame, seen in capture_frames(
                sock,
                stop,
                poll_interval=poll_interval,
                monotonic=monotonic,
                wall_clock=wall_clock,
                on_idle=maybe_flush_and_report,
            ):
                batch.add(restrict_ipv4(packets.parse_frame(frame, seen), subnet4))
                maybe_flush_and_report()
        flush()
        if window_observations > 0 or not reported_any:
            emit_report()
    except Exception as exc:
        logger.exception("Source %s failed", SOURCE)
        scan = ScanRun.objects.create(
            source=SOURCE,
            started=window_started,
            finished=wall_clock(),
            status=ScanRun.Status.FAILED,
            error=str(exc) or type(exc).__name__,
        )
        SourceSchedule.objects.filter(source=SOURCE).update(last_run=scan)
        events.check_source_failures(SOURCE)
        return False
    return True
