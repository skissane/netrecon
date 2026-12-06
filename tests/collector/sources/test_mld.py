import base64
import ipaddress
import json
import socket
import struct
import threading
from datetime import UTC, datetime

import pytest

from netrecon.collector import lan, packets
from netrecon.collector.sources import mld, passive
from tests.collector.test_packets import MAC_A, MAC_B, MAC_BCAST, MAC_MCAST, build_arp, build_eth, build_ipv6
from tests.fixtures import read_fixture

T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)

LAN_V6 = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(
        ipaddress.ip_interface("192.0.2.248/24"),
        ipaddress.ip_interface("fe80::f8/64"),
        ipaddress.ip_interface("2001:db8:0:1::f8/64"),
    ),
)

LAN_V4_ONLY = lan.Link(
    name="eth1",
    mac="02:00:5e:00:00:f8",
    addresses=(ipaddress.ip_interface("192.0.2.248/24"),),
)

_HOP_BY_HOP_ROUTER_ALERT = b"\x00\x00\x05\x02\x00\x00\x01\x00"


def _make_mldv1_report(mac: str, src_ip: str, group: str = "ff02::1:ff00:10") -> bytes:
    icmp = struct.pack("!BBHHH16s", packets.ICMPV6_MLDV1_REPORT, 0, 0, 0, 0, ipaddress.IPv6Address(group).packed)
    return build_eth(
        mac,
        MAC_MCAST,
        packets.ETH_P_IPV6,
        build_ipv6(
            src_ip, group, packets.IPPROTO_ICMPV6, icmp, hop_limit=1, ext_headers=[(0, _HOP_BY_HOP_ROUTER_ALERT)]
        ),
    )


def _make_mldv2_report(mac: str, src_ip: str, group: str = "ff02::fb") -> bytes:
    rec = struct.pack("!BBH16s", 4, 0, 0, ipaddress.IPv6Address(group).packed)
    icmp = struct.pack("!BBHHH", packets.ICMPV6_MLDV2_REPORT, 0, 0, 0, 1) + rec
    return build_eth(
        mac,
        "33:33:00:00:00:16",
        packets.ETH_P_IPV6,
        build_ipv6(
            src_ip,
            "ff02::16",
            packets.IPPROTO_ICMPV6,
            icmp,
            hop_limit=1,
            ext_headers=[(0, _HOP_BY_HOP_ROUTER_ALERT)],
        ),
    )


def test_build_mld_query_frame_layout_and_checksum() -> None:
    src_ip = ipaddress.IPv6Address("fe80::f8")
    frame = mld.build_mld_query_frame("02:00:5e:00:00:f8", src_ip, max_response_ms=2500)
    assert len(frame) == 90

    # Ethernet header (14 bytes).
    assert frame[0:6] == bytes.fromhex("333300000001")
    assert frame[6:12] == bytes.fromhex("02005e0000f8")
    assert struct.unpack_from("!H", frame, 12) == (packets.ETH_P_IPV6,)

    # IPv6 header (40 bytes).
    vtf, payload_len, next_header, hop_limit = struct.unpack_from("!IHBB", frame, 14)
    assert vtf >> 28 == 6
    assert payload_len == 36
    assert next_header == packets.IPPROTO_HOPOPTS
    assert hop_limit == 1
    assert ipaddress.IPv6Address(frame[22:38]) == src_ip
    assert ipaddress.IPv6Address(frame[38:54]) == mld.ALL_NODES_IPV6

    # Hop-by-Hop Router Alert option (8 bytes).
    assert frame[54:62] == b"\x3a\x00\x05\x02\x00\x00\x01\x00"

    # ICMPv6 MLDv2 General Query (28 bytes).
    icmp = frame[62:90]
    icmp_type, icmp_code, checksum, mrc, reserved, group, resv_s_qrv, qqic, num_sources = struct.unpack(
        "!BBHHH16sBBH", icmp
    )
    assert (icmp_type, icmp_code) == (packets.ICMPV6_MLD_QUERY, 0)
    assert checksum != 0
    assert (mrc, reserved) == (2500, 0)
    assert ipaddress.IPv6Address(group) == ipaddress.IPv6Address("::")
    assert (resv_s_qrv, qqic, num_sources) == (0x08, 0, 0)

    # RFC 4443: checksum over IPv6 pseudo-header + ICMPv6 message including checksum must be 0.
    pseudo = struct.pack("!16s16sI3xB", src_ip.packed, mld.ALL_NODES_IPV6.packed, len(icmp), packets.IPPROTO_ICMPV6)
    assert mld._internet_checksum(pseudo + icmp) == 0

    # suppress_router=False clears the S bit.
    no_s = mld.build_mld_query_icmpv6(src_ip, suppress_router=False)
    assert no_s[24] == 0x00


@pytest.mark.parametrize("bad_ip", ["2001:db8:0:1::1", "::", "ff02::1"])
def test_build_mld_query_rejects_non_link_local_source(bad_ip: str) -> None:
    with pytest.raises(ValueError, match="link-local"):
        mld.build_mld_query_icmpv6(ipaddress.IPv6Address(bad_ip))


@pytest.mark.parametrize("bad_ms", [-1, 32768, 65535])
def test_build_mld_query_rejects_out_of_range_max_response_ms(bad_ms: int) -> None:
    with pytest.raises(ValueError, match="max_response_ms"):
        mld.build_mld_query_icmpv6(ipaddress.IPv6Address("fe80::1"), max_response_ms=bad_ms)


def test_build_mld_bpf_is_well_formed() -> None:
    prog = passive.build_mld_bpf()
    assert len(prog) % 8 == 0
    insns = [struct.unpack_from("=HBBI", prog, i) for i in range(0, len(prog), 8)]
    count = len(insns)
    assert count == 9
    for idx, (code, jt, jf, _k) in enumerate(insns):
        if (code & 0x07) == passive._BPF_JMP:
            assert idx + 1 + jt < count
            assert idx + 1 + jf < count
    assert insns[-2] == (passive._BPF_RET | passive._BPF_K, 0, 0, passive._RECV_BUFFER_BYTES)
    assert insns[-1] == (passive._BPF_RET | passive._BPF_K, 0, 0, 0)


def test_parse_fixture_deduplicates_and_handles_unspecified() -> None:
    obs = mld.parse(read_fixture("mld.json"), T0)
    assert [(o.mac, o.source, str(o.address) if o.address is not None else None, o.seen) for o in obs] == [
        ("02:00:5e:00:00:14", "mld", "fe80::14", T0),
        ("02:00:5e:00:00:19", "mld", "fe80::19", T0),
        ("02:00:5e:00:00:20", "mld", None, T0),
    ]


def test_observations_drops_none_even_when_unspecified_arrives_first() -> None:
    reports = [
        packets.MldReport(src_mac=MAC_A, src_ip=ipaddress.IPv6Address("::"), version=2, multicast_addresses=()),
        packets.MldReport(src_mac=MAC_A, src_ip=ipaddress.IPv6Address("fe80::10"), version=1, multicast_addresses=()),
        packets.MldReport(src_mac=MAC_A, src_ip=ipaddress.IPv6Address("fe80::11"), version=1, multicast_addresses=()),
    ]
    obs = mld.observations(reports, T0)
    assert [(o.mac, str(o.address)) for o in obs] == [(MAC_A, "fe80::10"), (MAC_A, "fe80::11")]


def test_parse_handles_empty_and_malformed_inputs(caplog: pytest.LogCaptureFixture) -> None:
    assert mld.parse("", T0) == []
    assert mld.parse("not json", T0) == []
    assert mld.parse("[]", T0) == []
    assert mld.parse('{"frames": "nope"}', T0) == []

    good = base64.b64encode(_make_mldv1_report(MAC_A, "fe80::10")).decode("ascii")
    non_mld = base64.b64encode(
        build_eth(MAC_A, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.1"))
    ).decode("ascii")
    mixed = json.dumps({"query_source": "fe80::f8", "frames": [123, "!!!not-base64!!!", non_mld, good]})
    obs = mld.parse(mixed, T0)
    assert [(o.mac, str(o.address)) for o in obs] == [(MAC_A, "fe80::10")]
    assert "Skipping" in caplog.text


def test_query_sends_mldv2_query_and_captures_only_reports() -> None:
    peer, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.setblocking(False)
    peer.setblocking(True)
    peer.settimeout(2.0)

    report_v1 = _make_mldv1_report(MAC_A, "fe80::10")
    report_v2 = _make_mldv2_report(MAC_B, "fe80::20")
    arp_frame = build_eth(
        MAC_A, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.1")
    )
    sent_frames: list[bytes] = []

    def responder() -> None:
        query_frame = peer.recv(4096)
        sent_frames.append(query_frame)
        # Echo our own query plus an unrelated ARP frame and two real reports.
        peer.send(query_frame)
        peer.send(arp_frame)
        peer.send(report_v1)
        peer.send(report_v2)

    thread = threading.Thread(target=responder, daemon=True)
    thread.start()
    with peer:
        src_ip, captured = mld.query(LAN_V6, timeout=0.15, open_socket=lambda _name: client)
    thread.join(timeout=2.0)

    assert src_ip == ipaddress.IPv6Address("fe80::f8")
    assert len(sent_frames) == 1
    assert sent_frames[0] == mld.build_mld_query_frame("02:00:5e:00:00:f8", ipaddress.IPv6Address("fe80::f8"))
    assert captured == [report_v1, report_v2]


def test_query_caps_at_max_reports(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setattr(mld, "MAX_REPORTS", 2)
    peer, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.setblocking(False)
    report = _make_mldv1_report(MAC_A, "fe80::10")

    with peer:
        for _ in range(4):
            peer.send(report)
        _src_ip, captured = mld.query(LAN_V6, timeout=1.0, open_socket=lambda _name: client)

    assert len(captured) == 2
    assert "2-report cap" in caplog.text


def test_query_stops_early_when_stop_event_is_set() -> None:
    peer, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.setblocking(False)
    stop = threading.Event()
    stop.set()

    with peer:
        src_ip, captured = mld.query(LAN_V6, timeout=5.0, stop=stop, open_socket=lambda _name: client)

    assert src_ip == ipaddress.IPv6Address("fe80::f8")
    assert captured == []


def test_run_returns_empty_json_without_link_local_ipv6(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")
    raw = mld.run(LAN_V4_ONLY, timeout=1.0)
    assert json.loads(raw) == {"query_source": None, "frames": []}
    assert mld.parse(raw, T0) == []
    assert "Skipping MLD query" in caplog.text


def test_run_round_trips_through_parse() -> None:
    peer, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.setblocking(False)
    report = _make_mldv2_report(MAC_A, "fe80::10")

    with peer:
        peer.send(report)
        raw = mld.run(LAN_V6, timeout=0.1, open_socket=lambda _name: client, routers=lambda _name: [])

    obs = mld.parse(raw, T0)
    assert [(o.mac, o.source, str(o.address)) for o in obs] == [(MAC_A, "mld", "fe80::10")]


ROUTES = json.dumps(
    [
        {"dst": "default", "gateway": "fe80::1", "dev": "eth1", "protocol": "ra", "metric": 1024, "flags": []},
        {"dst": "default", "gateway": "fe80::99", "dev": "eth9", "protocol": "ra", "metric": 1024, "flags": []},
        {
            "dst": "default",
            "protocol": "ra",
            "metric": 1024,
            "flags": [],
            "nexthops": [
                {"gateway": "fe80::1", "dev": "eth1", "weight": 1, "flags": []},
                {"gateway": "fe80::200", "dev": "eth1", "weight": 1, "flags": []},
                {"gateway": "2001:db8::1", "dev": "eth1", "weight": 1, "flags": []},
            ],
        },
        {"dst": "default", "dev": "eth1", "protocol": "kernel", "metric": 1024, "flags": []},
    ]
)


def test_parse_default_routers() -> None:
    assert mld.parse_default_routers(ROUTES, "eth1") == [
        ipaddress.IPv6Address("fe80::1"),
        ipaddress.IPv6Address("fe80::200"),
    ]
    assert mld.parse_default_routers("[]", "eth1") == []


def test_default_routers_runs_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], float]] = []

    def fake_run_tool(args: list[str], *, timeout: float) -> str:
        calls.append((args, timeout))
        return ROUTES

    monkeypatch.setattr(mld, "run_tool", fake_run_tool)
    assert mld.default_routers("eth9", timeout=2.0) == [ipaddress.IPv6Address("fe80::99")]
    assert calls == [(["ip", "-j", "-6", "route", "show", "default"], 2.0)]


def test_run_skips_when_router_would_yield_querier_role(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("INFO")

    def no_socket(_name: str) -> socket.socket:
        raise AssertionError("query sent")

    routers = [ipaddress.IPv6Address("fe80::1"), ipaddress.IPv6Address("fe80::1f8")]
    raw = mld.run(LAN_V6, timeout=1.0, open_socket=no_socket, routers=lambda _name: routers)

    assert json.loads(raw) == {
        "query_source": None,
        "skipped": "router fe80::1f8 would yield querier role",
        "frames": [],
    }
    assert mld.parse(raw, T0) == []
    assert "router fe80::1f8 would yield querier role" in caplog.text


def test_run_queries_when_routers_win_querier_election() -> None:
    peer, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    client.setblocking(False)
    seen: list[str] = []

    def routers(name: str) -> list[ipaddress.IPv6Address]:
        seen.append(name)
        return [ipaddress.IPv6Address("fe80::1")]

    with peer:
        raw = mld.run(LAN_V6, timeout=0.1, open_socket=lambda _name: client, routers=routers)

    assert seen == ["eth1"]
    assert json.loads(raw)["query_source"] == "fe80::f8"
