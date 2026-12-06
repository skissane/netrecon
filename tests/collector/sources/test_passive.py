import ipaddress
import socket
import struct
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from netrecon.collector import lan, packets
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import passive
from netrecon.inventory.models import AddressSighting, Event, Fact, Interface, ScanRun
from tests.collector.sources.test_tuya import build_6667_broadcast
from tests.collector.test_packets import (
    MAC_A,
    MAC_B,
    MAC_BCAST,
    MAC_MCAST,
    MAC_ROUTER,
    build_arp,
    build_dhcp,
    build_eth,
    build_ipv4,
    build_ipv6,
    build_udp,
    dhcp_opt,
    ndp_lladdr_opt,
    ndp_prefix_opt,
)

T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)
LAN = lan.Link(name="eth1", mac="02:00:5e:00:00:f8", addresses=(ipaddress.ip_interface("192.0.2.248/24"),))


def test_build_passive_bpf_is_well_formed() -> None:
    prog = passive.build_passive_bpf()
    assert len(prog) % 8 == 0
    insns = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    count = len(insns)
    assert count == 30
    for idx, (code, jt, jf, _k) in enumerate(insns):
        if (code & 0x07) == passive._BPF_JMP:
            assert idx + 1 + jt < count
            assert idx + 1 + jf < count
    # Ends with ACCEPT then REJECT.
    assert insns[-2] == (passive._BPF_RET | passive._BPF_K, 0, 0, passive._RECV_BUFFER_BYTES)
    assert insns[-1] == (passive._BPF_RET | passive._BPF_K, 0, 0, 0)


def test_observation_batch_coalesces_and_caps() -> None:
    batch = passive.ObservationBatch(max_observations=2)
    assert batch.is_empty
    t1 = T0 + timedelta(seconds=3)
    batch.add(
        packets.ParseResult(
            observations=(
                Observation(
                    mac=MAC_A,
                    source="dhcp",
                    seen=T0,
                    address=ipaddress.IPv4Address("192.0.2.10"),
                    facts=(("hostname", "phone"),),
                ),
            )
        )
    )
    batch.add(
        packets.ParseResult(
            observations=(
                Observation(
                    mac=MAC_A,
                    source="dhcp",
                    seen=t1,
                    address=ipaddress.IPv4Address("192.0.2.10"),
                    facts=(("vendor_class", "android-dhcp-14"),),
                ),
            ),
            ra_prefixes=(ipaddress.IPv6Network("2001:db8:0:2::/64"),),
        )
    )
    assert (batch.size, batch.is_full) == (1, False)

    batch.add(
        packets.ParseResult(
            observations=(Observation(mac=MAC_B, source="arp", seen=t1, address=ipaddress.IPv4Address("192.0.2.20")),)
        )
    )
    assert (batch.size, batch.is_full) == (2, True)

    observations, prefixes = batch.drain()
    assert batch.is_empty
    assert len(observations) == 2
    by_mac = {obs.mac: obs for obs in observations}
    assert by_mac[MAC_A].seen == t1
    assert by_mac[MAC_A].facts == (("hostname", "phone"), ("vendor_class", "android-dhcp-14"))
    assert prefixes == [ipaddress.IPv6Network("2001:db8:0:2::/64")]


def test_open_capture_socket_requires_af_packet(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delattr(socket, "AF_PACKET", raising=False)
    with pytest.raises(OSError, match="AF_PACKET"):
        passive.open_capture_socket("eth0")


def test_open_capture_socket_configures_allmulti_and_bpf(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, Any]] = []

    class FakeSocket:
        def bind(self, addr: object) -> None:
            calls.append(("bind", addr))

        def setsockopt(self, level: int, optname: int, value: bytes) -> None:
            calls.append(("setsockopt", (level, optname, len(value))))

        def setblocking(self, flag: bool) -> None:
            calls.append(("setblocking", flag))

        def close(self) -> None:
            calls.append(("close", None))

    fake = FakeSocket()
    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "socket", lambda family, kind, proto: fake)
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 7)

    sock: object = passive.open_capture_socket("eth1", bpf_filter=passive.build_passive_bpf())
    assert sock is fake
    assert calls[0] == ("bind", ("eth1", 0))
    assert calls[1] == ("setsockopt", (passive._SOL_PACKET, passive._PACKET_ADD_MEMBERSHIP, 16))
    assert calls[2][0] == "setsockopt"
    assert calls[2][1][:2] == (socket.SOL_SOCKET, passive._SO_ATTACH_FILTER)
    assert calls[3] == ("setblocking", False)


def test_open_capture_socket_closes_and_raises_when_bpf_attach_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    closed: list[bool] = []

    class FakeSocket:
        def bind(self, addr: object) -> None:
            pass

        def setsockopt(self, level: int, optname: int, value: bytes) -> None:
            if optname == passive._SO_ATTACH_FILTER:
                raise OSError("invalid argument")

        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "socket", lambda family, kind, proto: FakeSocket())
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 7)
    with pytest.raises(OSError, match="invalid argument"):
        passive.open_capture_socket("eth1", bpf_filter=passive.build_passive_bpf())
    assert closed == [True]


def test_capture_frames_receives_and_calls_on_idle() -> None:
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.setblocking(False)
    stop = threading.Event()
    idle_calls = 0

    def on_idle() -> None:
        nonlocal idle_calls
        idle_calls += 1
        if idle_calls == 1:
            sender.send(b"frame-2")
        else:
            stop.set()

    with sender, receiver:
        sender.send(b"frame-1")
        received = [
            frame
            for frame, _seen in passive.capture_frames(
                receiver,
                stop,
                poll_interval=0.01,
                wall_clock=lambda: T0,
                on_idle=on_idle,
            )
        ]
    assert received == [b"frame-1", b"frame-2"]
    assert idle_calls >= 2


def test_capture_frames_stops_at_deadline_while_frames_keep_arriving() -> None:
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.setblocking(False)
    clock = iter([0.0, 0.0, 0.5, 0.9, 1.0])

    with sender, receiver:
        for n in range(3):
            sender.send(f"frame-{n}".encode())
        received = [
            frame
            for frame, _seen in passive.capture_frames(
                receiver, threading.Event(), timeout=1.0, monotonic=lambda: next(clock), wall_clock=lambda: T0
            )
        ]
    assert received == [b"frame-0", b"frame-1"]


@pytest.mark.django_db
def test_passive_run_ingests_batches_reports_and_checks_prefixes() -> None:
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.setblocking(False)
    stop = threading.Event()

    arp_frame = build_eth(
        MAC_A, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.1")
    )
    dhcp_frame = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4(
            "0.0.0.0",
            "255.255.255.255",
            packets.IPPROTO_UDP,
            build_udp(
                68, 67, build_dhcp(MAC_A, dhcp_opt(12, b"pixel-phone") + dhcp_opt(55, b"\x01\x03\x06") + b"\xff")
            ),
        ),
    )
    ra_icmp = (
        struct.pack("!BBHBBHII", packets.ICMPV6_NDP_RA, 0, 0, 64, 0, 1800, 0, 0)
        + ndp_lladdr_opt(1, MAC_ROUTER)
        + ndp_prefix_opt("2001:db8:0:2::", 64)
    )
    ra_frame = build_eth(MAC_ROUTER, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("fe80::1", "ff02::1", 58, ra_icmp))

    now_mono = [100.0]

    def fake_monotonic() -> float:
        now_mono[0] += 6.0
        if now_mono[0] > 140.0:
            stop.set()
        return now_mono[0]

    def fake_wall() -> datetime:
        return T0 + timedelta(seconds=now_mono[0] - 100.0)

    with sender:
        sender.send(arp_frame)
        sender.send(dhcp_frame)
        sender.send(ra_frame)
        ok = passive.run(
            LAN,
            stop,
            flush_interval=timedelta(seconds=10),
            report_interval=timedelta(seconds=20),
            gap=timedelta(minutes=5),
            self_macs={"02:00:5e:00:00:f8"},
            configured_subnet6=ipaddress.IPv6Network("2001:db8:0:1::/64"),
            subnet4=ipaddress.IPv4Network("192.0.2.0/24"),
            open_socket=lambda _name: receiver,
            monotonic=fake_monotonic,
            wall_clock=fake_wall,
            poll_interval=0.01,
        )

    assert ok
    assert Interface.objects.filter(mac=MAC_A).exists()
    assert Interface.objects.filter(mac=MAC_ROUTER).exists()
    assert AddressSighting.objects.filter(interface__mac=MAC_A, address="192.0.2.10").exists()
    assert list(
        Fact.objects.filter(interface__mac=MAC_A, source="dhcp").order_by("key").values_list("key", "value")
    ) == [("dhcp_fingerprint", "1,3,6"), ("hostname", "pixel-phone")]
    assert Event.objects.filter(kind=Event.Kind.PREFIX_MISMATCH, detail__contains="2001:db8:0:2::/64").exists()

    runs = list(ScanRun.objects.filter(source="passive").order_by("started"))
    assert len(runs) >= 2
    assert all(run.status == ScanRun.Status.OK for run in runs)
    assert sum(run.observation_count for run in runs) == 3
    seen_macs = {mac for run in runs for mac in run.interfaces.values_list("mac", flat=True)}
    assert seen_macs == {MAC_A, MAC_ROUTER}


@pytest.mark.parametrize(
    ("subnet", "expected"),
    [
        (ipaddress.IPv4Network("192.0.2.0/24"), ["192.0.2.10", None, None, "2001:db8:0:1::10"]),
        (None, [None, None, None, "2001:db8:0:1::10"]),
    ],
)
def test_restrict_ipv4_drops_off_subnet_addresses(
    subnet: ipaddress.IPv4Network | None, expected: list[str | None]
) -> None:
    addresses = ["192.0.2.10", "169.254.1.2", None, "2001:db8:0:1::10"]
    result = packets.ParseResult(
        observations=tuple(
            Observation(
                mac=MAC_A,
                source="arp",
                seen=T0,
                address=ipaddress.ip_address(address) if address else None,
                facts=(("hostname", "h"),),
            )
            for address in addresses
        )
    )
    restricted = passive.restrict_ipv4(result, subnet)
    assert [str(obs.address) if obs.address else None for obs in restricted.observations] == expected
    assert all(obs.facts == (("hostname", "h"),) for obs in restricted.observations)


@pytest.mark.django_db
def test_passive_run_records_failed_scan_run_on_socket_error() -> None:
    def fail(_name: str) -> socket.socket:
        raise PermissionError("operation not permitted")

    ok = passive.run(
        LAN,
        threading.Event(),
        flush_interval=timedelta(seconds=10),
        report_interval=timedelta(seconds=300),
        gap=timedelta(minutes=15),
        open_socket=fail,
    )
    assert not ok
    run = ScanRun.objects.get(source="passive")
    assert run.status == ScanRun.Status.FAILED
    assert "operation not permitted" in run.error


@pytest.mark.django_db
def test_passive_run_coalesces_tuya_broadcasts() -> None:
    sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    receiver.setblocking(False)
    stop = threading.Event()

    tuya_payload = build_6667_broadcast(
        {
            "ip": "192.0.2.50",
            "gwId": "bfexampledeviceid001",
            "productKey": "keyexample33",
            "version": "3.3",
            "ablilty": 0,
        }
    )
    tuya_frame = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.50", "255.255.255.255", packets.IPPROTO_UDP, build_udp(50000, 6667, tuya_payload)),
    )

    now_mono = [100.0]

    def fake_monotonic() -> float:
        now_mono[0] += 6.0
        if now_mono[0] > 120.0:
            stop.set()
        return now_mono[0]

    def fake_wall() -> datetime:
        return T0 + timedelta(seconds=now_mono[0] - 100.0)

    with sender:
        sender.send(tuya_frame)
        sender.send(tuya_frame)
        ok = passive.run(
            LAN,
            stop,
            flush_interval=timedelta(seconds=10),
            report_interval=timedelta(seconds=20),
            gap=timedelta(minutes=5),
            subnet4=ipaddress.IPv4Network("192.0.2.0/24"),
            open_socket=lambda _name: receiver,
            monotonic=fake_monotonic,
            wall_clock=fake_wall,
            poll_interval=0.01,
        )

    assert ok
    assert AddressSighting.objects.filter(interface__mac=MAC_A, address="192.0.2.50").exists()
    assert list(
        Fact.objects.filter(interface__mac=MAC_A, source="tuya").order_by("key").values_list("key", "value")
    ) == [
        ("device_id", "bfexampledeviceid001"),
        ("discovery_method", "broadcast"),
        ("framing", "55aa"),
        ("product_key", "keyexample33"),
        ("protocol_version", "3.3"),
    ]
