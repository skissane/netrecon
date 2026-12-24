import ipaddress
import json
import struct
from datetime import UTC, datetime

import pytest

from netrecon.collector import dns, packets
from netrecon.collector.sources import mdns, tuya
from tests.collector.sources.test_tuya import build_6667_broadcast, build_6699_frame

T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)

MAC_A = "02:00:5e:00:00:10"
MAC_B = "02:00:5e:00:00:20"
MAC_ROUTER = "02:00:5e:00:00:01"
MAC_BCAST = "ff:ff:ff:ff:ff:ff"
MAC_MCAST = "33:33:00:00:00:01"


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(part, 16) for part in mac.split(":"))


def build_eth(src_mac: str, dst_mac: str, ethertype: int, payload: bytes, *, vlans: tuple[int, ...] = ()) -> bytes:
    header = bytearray(_mac_bytes(dst_mac) + _mac_bytes(src_mac))
    for vid in vlans:
        header.extend(struct.pack("!HH", packets.ETH_P_8021Q, vid))
    header.extend(struct.pack("!H", ethertype))
    return bytes(header) + payload


def build_ipv4(
    src: str,
    dst: str,
    proto: int,
    payload: bytes,
    *,
    flags_frag: int = 0,
    options: bytes = b"",
    padding: bytes = b"",
) -> bytes:
    ihl = (20 + len(options)) // 4
    total_len = 20 + len(options) + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl,
        0,
        total_len,
        0,
        flags_frag,
        64,
        proto,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return header + options + payload + padding


def build_ipv6(
    src: str,
    dst: str,
    next_header: int,
    payload: bytes,
    *,
    hop_limit: int = 255,
    ext_headers: list[tuple[int, bytes]] | None = None,
) -> bytes:
    body = payload
    nh = next_header
    for ext_proto, ext_body in reversed(ext_headers or []):
        # Replace first byte (next header) of the extension header.
        body = bytes([nh]) + ext_body[1:] + body
        nh = ext_proto
    header = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(body),
        nh,
        hop_limit,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return header + body


def build_udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def build_arp(oper: int, sha: str, spa: str, tha: str, tpa: str) -> bytes:
    return struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        packets.ETH_P_IP,
        6,
        4,
        oper,
        _mac_bytes(sha),
        ipaddress.IPv4Address(spa).packed,
        _mac_bytes(tha),
        ipaddress.IPv4Address(tpa).packed,
    )


def build_dhcp(
    chaddr: str,
    options: bytes,
    *,
    op: int = 1,
    ciaddr: str = "0.0.0.0",
    yiaddr: str = "0.0.0.0",
    magic: bytes = b"\x63\x82\x53\x63",
) -> bytes:
    header = bytearray(236)
    header[0] = op
    header[1] = 1
    header[2] = 6
    header[12:16] = ipaddress.IPv4Address(ciaddr).packed
    header[16:20] = ipaddress.IPv4Address(yiaddr).packed
    header[28:34] = _mac_bytes(chaddr)
    return bytes(header) + magic + options


def dhcp_opt(code: int, value: bytes) -> bytes:
    return bytes([code, len(value)]) + value


def ndp_lladdr_opt(opt_type: int, mac: str) -> bytes:
    return bytes([opt_type, 1]) + _mac_bytes(mac)


def ndp_prefix_opt(prefix: str, prefix_len: int) -> bytes:
    return struct.pack("!BBBBIII16s", 3, 4, prefix_len, 0xC0, 86400, 14400, 0, ipaddress.IPv6Address(prefix).packed)


def _dns_rr(name: bytes, rr_type: int, rr_class: int, ttl: int, rdata: bytes) -> bytes:
    return name + struct.pack("!HHIH", rr_type, rr_class, ttl, len(rdata)) + rdata


def _dns_txt(entries: list[bytes]) -> bytes:
    return b"".join(bytes([len(e)]) + e for e in entries)


def test_arp_request_reply_and_gratuitous() -> None:
    req = build_eth(
        MAC_A, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", "00:00:00:00:00:00", "192.0.2.1")
    )
    res = packets.parse_frame(req, T0)
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert (obs.mac, obs.source, str(obs.address), obs.seen) == (MAC_A, "arp", "192.0.2.10", T0)

    grat = build_eth(MAC_A, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.10"))
    assert len(packets.parse_frame(grat, T0).observations) == 1

    reply = build_eth(MAC_B, MAC_A, packets.ETH_P_ARP, build_arp(2, MAC_B, "192.0.2.20", MAC_A, "192.0.2.10"))
    obs2 = packets.parse_frame(reply, T0).observations[0]
    assert (obs2.mac, str(obs2.address)) == (MAC_B, "192.0.2.20")


def test_arp_probe_records_mac_without_address() -> None:
    probe = build_eth(
        MAC_A, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "0.0.0.0", "00:00:00:00:00:00", "192.0.2.50")
    )
    res = packets.parse_frame(probe, T0)
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert (obs.mac, obs.source, obs.address) == (MAC_A, "arp", None)


def test_vlan_tagged_arp() -> None:
    frame = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_ARP,
        build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.1"),
        vlans=(10,),
    )
    res = packets.parse_frame(frame, T0)
    assert len(res.observations) == 1
    assert str(res.observations[0].address) == "192.0.2.10"


def test_dhcp_request_options_12_60_55() -> None:
    opts = (
        dhcp_opt(53, b"\x03")
        + b"\x00"  # PAD option
        + dhcp_opt(12, b"my-phone\x00")
        + dhcp_opt(60, b"android-dhcp-14")
        + dhcp_opt(55, bytes([1, 3, 6, 15, 26, 28, 51, 58, 59]))
        + b"\xff"
    )
    dhcp = build_dhcp(MAC_A, opts, ciaddr="192.0.2.42")
    frame = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.42", "255.255.255.255", packets.IPPROTO_UDP, build_udp(68, 67, dhcp), padding=b"\x00\x00"),
    )
    res = packets.parse_frame(frame, T0)
    assert len(res.observations) == 1
    obs = res.observations[0]
    assert (obs.mac, obs.source, str(obs.address)) == (MAC_A, "dhcp", "192.0.2.42")
    assert obs.facts == (
        ("dhcp_fingerprint", "1,3,6,15,26,28,51,58,59"),
        ("hostname", "my-phone"),
        ("vendor_class", "android-dhcp-14"),
    )


def test_dhcp_discover_unspecified_ciaddr_and_broadcast_ack() -> None:
    discover = build_dhcp(MAC_A, dhcp_opt(53, b"\x01") + dhcp_opt(12, b"tablet") + b"\xff")
    frame_disc = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("0.0.0.0", "255.255.255.255", packets.IPPROTO_UDP, build_udp(68, 67, discover)),
    )
    obs = packets.parse_frame(frame_disc, T0).observations[0]
    assert (obs.mac, obs.address, obs.facts) == (MAC_A, None, (("hostname", "tablet"),))

    ack = build_dhcp(MAC_A, dhcp_opt(53, b"\x05") + b"\xff", op=2, yiaddr="192.0.2.77")
    frame_ack = build_eth(
        MAC_ROUTER,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.1", "255.255.255.255", packets.IPPROTO_UDP, build_udp(67, 68, ack)),
    )
    obs_ack = packets.parse_frame(frame_ack, T0).observations[0]
    assert (obs_ack.mac, obs_ack.source, str(obs_ack.address), obs_ack.facts) == (MAC_A, "dhcp", "192.0.2.77", ())

    # DHCPOFFER (msg type 2) is ignored.
    offer = build_dhcp(MAC_A, dhcp_opt(53, b"\x02") + b"\xff", op=2, yiaddr="192.0.2.77")
    frame_offer = build_eth(
        MAC_ROUTER,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.1", "255.255.255.255", packets.IPPROTO_UDP, build_udp(67, 68, offer)),
    )
    assert packets.parse_frame(frame_offer, T0).observations == ()


def test_dhcp_rejects_bad_magic_and_control_chars() -> None:
    bad_magic = build_dhcp(MAC_A, dhcp_opt(12, b"host") + b"\xff", magic=b"\x00\x00\x00\x00")
    frame = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("0.0.0.0", "255.255.255.255", packets.IPPROTO_UDP, build_udp(68, 67, bad_magic)),
    )
    assert packets.parse_frame(frame, T0).observations == ()

    bad_opts = dhcp_opt(12, b"bad\nname") + dhcp_opt(60, b"\xff\xfe") + b"\xff"
    frame2 = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("0.0.0.0", "255.255.255.255", packets.IPPROTO_UDP, build_udp(68, 67, build_dhcp(MAC_A, bad_opts))),
    )
    obs = packets.parse_frame(frame2, T0).observations[0]
    assert obs.facts == ()


def _dhcp_frame(opts: bytes, *, mac: str = MAC_A) -> bytes:
    dhcp = build_dhcp(mac, dhcp_opt(53, b"\x03") + opts + b"\xff")
    return build_eth(
        mac,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("0.0.0.0", "255.255.255.255", packets.IPPROTO_UDP, build_udp(68, 67, dhcp)),
    )


def test_dhcp_option_81_wire_format() -> None:
    # E=1 (0x04) root-terminated FQDN -> hostname + fqdn.
    wire_fqdn = b"\x04\x00\x00\x07win-box\x04home\x03lan\x00"
    obs = packets.parse_frame(_dhcp_frame(dhcp_opt(81, wire_fqdn)), T0).observations[0]
    assert obs.facts == (("fqdn", "win-box.home.lan"), ("hostname", "win-box"))

    # E=1 partial single-label name without trailing NUL -> hostname only.
    wire_partial = b"\x04\x00\x00\x06laptop"
    obs_partial = packets.parse_frame(_dhcp_frame(dhcp_opt(81, wire_partial)), T0).observations[0]
    assert obs_partial.facts == (("hostname", "laptop"),)


def test_dhcp_option_81_ascii_format() -> None:
    # E=0 ASCII FQDN with trailing dot -> hostname + fqdn (dot stripped).
    ascii_fqdn = b"\x00\x00\x00linux-host.example.lan."
    obs = packets.parse_frame(_dhcp_frame(dhcp_opt(81, ascii_fqdn)), T0).observations[0]
    assert obs.facts == (("fqdn", "linux-host.example.lan"), ("hostname", "linux-host"))

    # E=0 ASCII single-label name -> hostname only.
    ascii_single = b"\x00\x00\x00workstation"
    obs_single = packets.parse_frame(_dhcp_frame(dhcp_opt(81, ascii_single)), T0).observations[0]
    assert obs_single.facts == (("hostname", "workstation"),)


def test_dhcp_option_81_deduplicates_with_option_12() -> None:
    opts = dhcp_opt(12, b"win-box") + dhcp_opt(81, b"\x04\x00\x00\x07win-box\x03lan\x00")
    obs = packets.parse_frame(_dhcp_frame(opts), T0).observations[0]
    assert obs.facts == (("fqdn", "win-box.lan"), ("hostname", "win-box"))


@pytest.mark.parametrize(
    "bad_opt_81",
    [
        b"",  # empty
        b"\x04\x00",  # truncated header (< 3 bytes)
        b"\x04\x00\x00",  # header only, no name
        b"\x04\x00\x00\x00",  # root label only (empty name)
        b"\x04\x00\x00\x08short",  # truncated wire label
        b"\x04\x00\x00\xc0\x0c",  # DNS compression pointer (rejected by RFC 4702)
        b"\x04\x00\x00\x04host\x00\x01x",  # trailing bytes after root label
        b"\x04\x00\x00\x04ho\x00t\x00",  # NUL inside wire label
        b"\x04\x00\x00\x04ho\nt\x00",  # control character inside wire label
        b"\x00\x00\x00bad\x01name",  # control character in ASCII
        b"\x00\x00\x00.leading.dot",  # leading dot
        b"\x00\x00\x00double..dot",  # consecutive dots
        b"\x00\x00\x00192.0.2.50",  # IPv4 literal
    ],
)
def test_dhcp_option_81_malformed_ignored_without_dropping_other_options(bad_opt_81: bytes) -> None:
    opts = dhcp_opt(81, bad_opt_81) + dhcp_opt(60, b"MSFT 5.0")
    obs = packets.parse_frame(_dhcp_frame(opts), T0).observations[0]
    assert obs.facts == (("vendor_class", "MSFT 5.0"),)


def test_ndp_rs_and_ra_with_prefix() -> None:
    rs_icmp = struct.pack("!BBHI", packets.ICMPV6_NDP_RS, 0, 0, 0) + ndp_lladdr_opt(1, MAC_A)
    rs_frame = build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("fe80::10", "ff02::2", 58, rs_icmp))
    res_rs = packets.parse_frame(rs_frame, T0)
    assert len(res_rs.observations) == 1
    assert (res_rs.observations[0].mac, res_rs.observations[0].source, str(res_rs.observations[0].address)) == (
        MAC_A,
        "ndp",
        "fe80::10",
    )

    ra_icmp = (
        struct.pack("!BBHBBHII", packets.ICMPV6_NDP_RA, 0, 0, 64, 0, 1800, 0, 0)
        + ndp_lladdr_opt(1, MAC_ROUTER)
        + ndp_prefix_opt("2001:db8:0:2::", 64)
        + ndp_prefix_opt("fe80::", 64)  # link-local prefix should be ignored
    )
    ra_frame = build_eth(MAC_ROUTER, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("fe80::1", "ff02::1", 58, ra_icmp))
    res_ra = packets.parse_frame(ra_frame, T0)
    assert (res_ra.observations[0].mac, str(res_ra.observations[0].address)) == (MAC_ROUTER, "fe80::1")
    assert res_ra.ra_prefixes == (ipaddress.IPv6Network("2001:db8:0:2::/64"),)


def test_ndp_ns_normal_and_dad_and_na() -> None:
    # DAD NS: source ::, target 2001:db8:0:1::42 -> attributes target to eth_src_mac.
    dad_icmp = struct.pack("!BBHI16s", packets.ICMPV6_NDP_NS, 0, 0, 0, ipaddress.IPv6Address("2001:db8:0:1::42").packed)
    dad_frame = build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("::", "ff02::1:ff00:42", 58, dad_icmp))
    obs_dad = packets.parse_frame(dad_frame, T0).observations[0]
    assert (obs_dad.mac, obs_dad.source, str(obs_dad.address)) == (MAC_A, "ndp", "2001:db8:0:1::42")

    # Normal NS: source fe80::10 asking for 2001:db8:0:1::1 -> records fe80::10, NOT target.
    ns_icmp = struct.pack(
        "!BBHI16s", packets.ICMPV6_NDP_NS, 0, 0, 0, ipaddress.IPv6Address("2001:db8:0:1::1").packed
    ) + ndp_lladdr_opt(1, MAC_A)
    ns_frame = build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("fe80::10", "ff02::1:ff00:1", 58, ns_icmp))
    obs_ns = packets.parse_frame(ns_frame, T0).observations[0]
    assert (obs_ns.mac, str(obs_ns.address)) == (MAC_A, "fe80::10")

    # NA: target 2001:db8:0:1::20 with TLLA.
    na_icmp = struct.pack(
        "!BBHI16s", packets.ICMPV6_NDP_NA, 0, 0, 0x60000000, ipaddress.IPv6Address("2001:db8:0:1::20").packed
    ) + ndp_lladdr_opt(2, MAC_B)
    na_frame = build_eth(MAC_B, MAC_A, packets.ETH_P_IPV6, build_ipv6("fe80::20", "fe80::10", 58, na_icmp))
    obs_na = packets.parse_frame(na_frame, T0).observations[0]
    assert (obs_na.mac, str(obs_na.address)) == (MAC_B, "2001:db8:0:1::20")


def test_ndp_rejects_bad_hop_limit_and_handles_zero_length_option() -> None:
    ns_icmp = struct.pack("!BBHI16s", packets.ICMPV6_NDP_NS, 0, 0, 0, ipaddress.IPv6Address("2001:db8:0:1::42").packed)
    bad_hop = build_eth(
        MAC_A, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("::", "ff02::1:ff00:42", 58, ns_icmp, hop_limit=64)
    )
    assert packets.parse_frame(bad_hop, T0).observations == ()

    # Zero-length option must terminate cleanly without hanging.
    zero_opt_ra = struct.pack("!BBHBBHII", packets.ICMPV6_NDP_RA, 0, 0, 64, 0, 1800, 0, 0) + b"\x01\x00\x00\x00"
    ra_frame = build_eth(MAC_ROUTER, MAC_MCAST, packets.ETH_P_IPV6, build_ipv6("fe80::1", "ff02::1", 58, zero_opt_ra))
    res = packets.parse_frame(ra_frame, T0)
    assert (res.observations[0].mac, str(res.observations[0].address)) == (MAC_ROUTER, "fe80::1")


def test_mldv1_and_mldv2_behind_hop_by_hop_header() -> None:
    # 8-byte Hop-by-Hop Router Alert option header (next_header byte filled by build_ipv6).
    hop_by_hop = b"\x00\x00\x05\x02\x00\x00\x01\x00"

    mldv1_icmp = struct.pack(
        "!BBHHH16s", packets.ICMPV6_MLDV1_REPORT, 0, 0, 0, 0, ipaddress.IPv6Address("ff02::1:ff00:10").packed
    )
    frame_v1 = build_eth(
        MAC_A,
        MAC_MCAST,
        packets.ETH_P_IPV6,
        build_ipv6("fe80::10", "ff02::1:ff00:10", 58, mldv1_icmp, hop_limit=1, ext_headers=[(0, hop_by_hop)]),
    )
    report_v1 = packets.parse_mld_report(frame_v1)
    assert report_v1 == packets.MldReport(
        src_mac=MAC_A,
        src_ip=ipaddress.IPv6Address("fe80::10"),
        version=1,
        multicast_addresses=(ipaddress.IPv6Address("ff02::1:ff00:10"),),
    )
    obs_v1 = packets.parse_frame(frame_v1, T0).observations[0]
    assert (obs_v1.mac, obs_v1.source, str(obs_v1.address)) == (MAC_A, "mld", "fe80::10")

    rec1 = struct.pack("!BBH16s", 4, 0, 0, ipaddress.IPv6Address("ff02::fb").packed)
    rec2 = (
        struct.pack("!BBH16s", 2, 1, 1, ipaddress.IPv6Address("ff02::1:ff00:20").packed)
        + ipaddress.IPv6Address("2001:db8::1").packed
        + b"\x00\x00\x00\x00"  # 1 * 4 bytes aux data
    )
    mldv2_icmp = struct.pack("!BBHHH", packets.ICMPV6_MLDV2_REPORT, 0, 0, 0, 2) + rec1 + rec2
    frame_v2 = build_eth(
        MAC_B,
        MAC_MCAST,
        packets.ETH_P_IPV6,
        build_ipv6("::", "ff02::16", 58, mldv2_icmp, hop_limit=1, ext_headers=[(0, hop_by_hop)]),
    )
    report_v2 = packets.parse_mld_report(frame_v2)
    assert report_v2 == packets.MldReport(
        src_mac=MAC_B,
        src_ip=ipaddress.IPv6Address("::"),
        version=2,
        multicast_addresses=(ipaddress.IPv6Address("ff02::fb"), ipaddress.IPv6Address("ff02::1:ff00:20")),
    )
    obs_v2 = packets.parse_frame(frame_v2, T0).observations[0]
    assert (obs_v2.mac, obs_v2.source, obs_v2.address) == (MAC_B, "mld", None)


def test_mdns_service_announcement_matches_record_facts() -> None:
    svc_name = dns.encode_name("_googlecast._tcp.local")
    inst_name = dns.encode_name("Living Room._googlecast._tcp.local")
    host_name = dns.encode_name("speaker.local")

    # Use cache-flush bit (0x8001) on SRV, TXT, A, AAAA.
    ptr_rr = _dns_rr(svc_name, 12, 1, 120, inst_name)
    srv_rr = _dns_rr(inst_name, 33, 0x8001, 120, struct.pack("!HHH", 0, 0, 8009) + host_name)
    txt_rr = _dns_rr(inst_name, 16, 0x8001, 120, _dns_txt([b"fn=Living Room", b"md=Nest Audio", b"flagonly"]))
    a_rr = _dns_rr(host_name, 1, 0x8001, 120, ipaddress.IPv4Address("192.0.2.25").packed)
    aaaa_rr = _dns_rr(host_name, 28, 0x8001, 120, ipaddress.IPv6Address("2001:db8:0:1::25").packed)
    goodbye_rr = _dns_rr(dns.encode_name("gone.local"), 1, 0x8001, 0, ipaddress.IPv4Address("192.0.2.99").packed)

    dns_msg = struct.pack("!HHHHHH", 0, 0x8400, 0, 4, 0, 2) + ptr_rr + srv_rr + txt_rr + a_rr + aaaa_rr + goodbye_rr
    frame = build_eth(
        MAC_A,
        MAC_MCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.25", "224.0.0.251", packets.IPPROTO_UDP, build_udp(5353, 5353, dns_msg)),
    )
    res = packets.parse_frame(frame, T0)
    assert [(o.mac, o.source, str(o.address)) for o in res.observations] == [
        (MAC_A, "mdns", "192.0.2.25"),
        (MAC_A, "mdns", "2001:db8:0:1::25"),
    ]
    expected_facts = mdns.record_facts(
        mdns.MdnsRecord(
            service_type="_googlecast._tcp.local.",
            instance="Living Room._googlecast._tcp.local.",
            hostname="speaker.local.",
            addresses=(ipaddress.IPv4Address("192.0.2.25"), ipaddress.IPv6Address("2001:db8:0:1::25")),
            txt=(("fn", "Living Room"), ("md", "Nest Audio")),
        )
    )
    assert res.observations[0].facts == expected_facts
    assert res.observations[1].facts == ()


def test_mdns_ipv6_host_only_and_sleep_proxy_guard() -> None:
    host_name = dns.encode_name("phone.local")
    aaaa_rr = _dns_rr(host_name, 28, 0x8001, 120, ipaddress.IPv6Address("2001:db8:0:1::30").packed)
    dns_msg = struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + aaaa_rr

    # Direct announcement from the phone itself.
    direct = build_eth(
        MAC_A,
        MAC_MCAST,
        packets.ETH_P_IPV6,
        build_ipv6("2001:db8:0:1::30", "ff02::fb", 17, build_udp(5353, 5353, dns_msg), hop_limit=255),
    )
    obs = packets.parse_frame(direct, T0).observations[0]
    assert (obs.mac, obs.source, str(obs.address), obs.facts) == (
        MAC_A,
        "mdns",
        "2001:db8:0:1::30",
        (("hostname", "phone.local"),),
    )

    # Bonjour Sleep Proxy (MAC_B / 2001:db8:0:1::99) announcing phone.local -> must NOT inherit phone's facts or IP.
    proxied = build_eth(
        MAC_B,
        MAC_MCAST,
        packets.ETH_P_IPV6,
        build_ipv6("2001:db8:0:1::99", "ff02::fb", 17, build_udp(5353, 5353, dns_msg), hop_limit=255),
    )
    proxy_res = packets.parse_frame(proxied, T0)
    assert len(proxy_res.observations) == 1
    assert (proxy_res.observations[0].mac, str(proxy_res.observations[0].address), proxy_res.observations[0].facts) == (
        MAC_B,
        "2001:db8:0:1::99",
        (),
    )


def test_mdns_sleep_proxy_srv_and_txt_without_addresses_are_ignored() -> None:
    instance = dns.encode_name("Laptop._smb._tcp.local")
    srv_rr = _dns_rr(instance, 33, 0x8001, 120, struct.pack("!HHH", 0, 0, 445) + dns.encode_name("laptop.local"))
    txt_rr = _dns_rr(instance, 16, 0x8001, 4500, _dns_txt([b"model=MacBookPro"]))
    dns_msg = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0) + srv_rr + txt_rr
    proxied = build_eth(
        MAC_B,
        MAC_MCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.99", "224.0.0.251", packets.IPPROTO_UDP, build_udp(5353, 5353, dns_msg)),
    )
    res = packets.parse_frame(proxied, T0)
    assert [(obs.mac, str(obs.address), obs.facts) for obs in res.observations] == [(MAC_B, "192.0.2.99", ())]


def test_mdns_ignores_queries_and_cyclic_pointers() -> None:
    # Query packet (QR=0).
    q_msg = struct.pack("!HHHHHH", 0, 0x0000, 1, 0, 0, 0) + dns.encode_name("phone.local") + struct.pack("!HH", 1, 1)
    q_frame = build_eth(
        MAC_A,
        MAC_MCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.10", "224.0.0.251", packets.IPPROTO_UDP, build_udp(5353, 5353, q_msg)),
    )
    assert packets.parse_frame(q_frame, T0).observations == ()

    # Cyclic compression pointer pointing to offset 12 (itself).
    cyclic = (
        struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 120, 4)
        + b"\xc0\x00\x02\x0a"
    )
    c_frame = build_eth(
        MAC_A,
        MAC_MCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.10", "224.0.0.251", packets.IPPROTO_UDP, build_udp(5353, 5353, cyclic)),
    )
    assert packets.parse_frame(c_frame, T0).observations == ()


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"\x00" * 13,
        build_eth(MAC_MCAST, MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.1")),
        build_eth(
            "00:00:00:00:00:00", MAC_BCAST, packets.ETH_P_ARP, build_arp(1, MAC_A, "192.0.2.10", MAC_BCAST, "192.0.2.1")
        ),
        build_eth(MAC_A, MAC_BCAST, 0x9999, b"\x00" * 32),
        build_eth(MAC_A, MAC_BCAST, packets.ETH_P_IP, b"\x45" * 10),
        build_eth(
            MAC_A,
            MAC_BCAST,
            packets.ETH_P_IP,
            build_ipv4(
                "192.0.2.10", "192.0.2.1", packets.IPPROTO_UDP, build_udp(68, 67, b"\x00" * 240), flags_frag=0x2000
            ),
        ),
        build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, b"\x60" * 20),
        build_eth(
            MAC_A,
            MAC_MCAST,
            packets.ETH_P_IPV6,
            build_ipv6(
                "fe80::10",
                "ff02::1",
                58,
                b"\x87\x00\x00\x00" + b"\x00" * 20,
                ext_headers=[(packets.IPPROTO_FRAGMENT, struct.pack("!BBHI", 58, 0, 0x0001, 1))],
            ),
        ),
    ],
)
def test_malformed_or_unsupported_frames_return_empty(frame: bytes) -> None:
    assert packets.parse_frame(frame, T0) == packets.ParseResult()
    assert packets.parse_mld_report(frame) is None


def test_tuya_udp_broadcasts_6666_6667_7000() -> None:
    # Port 6666 (v3.1 plaintext)
    body_31 = json.dumps({"ip": "192.0.2.50", "gwId": "id31", "productKey": "pk31", "version": "3.1"}).encode()
    frame_6666 = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4(
            "192.0.2.50",
            "255.255.255.255",
            packets.IPPROTO_UDP,
            build_udp(49152, 6666, tuya.pack_55aa(0x00, struct.pack(">I", 0) + body_31)),
        ),
    )
    obs_31 = packets.parse_frame(frame_6666, T0).observations[0]
    assert (obs_31.mac, obs_31.source, str(obs_31.address)) == (MAC_A, "tuya", "192.0.2.50")
    assert ("protocol_version", "3.1") in obs_31.facts

    # Port 6667 (v3.3 AES-ECB)
    payload_33 = build_6667_broadcast(
        {"ip": "192.0.2.51", "gwId": "id33", "productKey": "pk33", "version": "3.3", "ablilty": 0}
    )
    frame_6667 = build_eth(
        MAC_B,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.51", "255.255.255.255", packets.IPPROTO_UDP, build_udp(49153, 6667, payload_33)),
    )
    obs_33 = packets.parse_frame(frame_6667, T0).observations[0]
    assert (obs_33.mac, obs_33.source, str(obs_33.address)) == (MAC_B, "tuya", "192.0.2.51")
    assert ("device_id", "id33") in obs_33.facts
    assert ("framing", "55aa") in obs_33.facts

    # Port 7000 (v3.5 AES-GCM)
    body_35 = json.dumps({"ip": "192.0.2.52", "gwId": "id35", "productKey": "pk35", "version": "3.5"}).encode()
    payload_35 = build_6699_frame(struct.pack(">I", 0) + body_35, cmd=0x13)
    frame_7000 = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.52", "255.255.255.255", packets.IPPROTO_UDP, build_udp(49154, 7000, payload_35)),
    )
    obs_35 = packets.parse_frame(frame_7000, T0).observations[0]
    assert (obs_35.mac, obs_35.source, str(obs_35.address)) == (MAC_A, "tuya", "192.0.2.52")
    assert ("framing", "6699") in obs_35.facts
    assert ("protocol_version", "3.5") in obs_35.facts

    # Garbage on port 6667 is ignored cleanly.
    garbage = build_eth(
        MAC_A,
        MAC_BCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.50", "255.255.255.255", packets.IPPROTO_UDP, build_udp(49155, 6667, b"garbage")),
    )
    assert packets.parse_frame(garbage, T0) == packets.ParseResult()


def _ipv6_frame(next_header: int, payload: bytes, *, src: str = "fe80::10", hop_limit: int = 255) -> bytes:
    packet = build_ipv6(src, "ff02::1", next_header, payload, hop_limit=hop_limit)
    return build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, packet)


def test_ipv6_extension_header_limits() -> None:
    hop_by_hop = b"\x00\x00\x05\x02\x00\x00\x01\x00"
    rs = struct.pack("!BBHI", packets.ICMPV6_NDP_RS, 0, 0, 0)

    def observed(ext_headers: list[tuple[int, bytes]]) -> int:
        packet = build_ipv6("fe80::10", "ff02::2", 58, rs, ext_headers=ext_headers)
        frame = build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, packet)
        return len(packets.parse_frame(frame, T0).observations)

    assert observed([(packets.IPPROTO_HOPOPTS, hop_by_hop)] * 8) == 1
    assert observed([(packets.IPPROTO_HOPOPTS, hop_by_hop)] * 9) == 0
    # Longer than the packet.
    assert observed([(packets.IPPROTO_HOPOPTS, b"\x00\xff" + hop_by_hop[2:])]) == 0


@pytest.mark.parametrize(
    "frame",
    [
        build_eth(MAC_A, MAC_MCAST, packets.ETH_P_IPV6, b"\x40" + b"\x00" * 39),
        # The IPv6 payload is shorter than its header says.
        _ipv6_frame(58, b"\x85" + b"\x00" * 7)[:-1],
        # TCP, and UDP to a port nothing reads.
        _ipv6_frame(6, b"\x00" * 20),
        _ipv6_frame(packets.IPPROTO_UDP, build_udp(1000, 1001, b"x")),
        build_eth(MAC_A, MAC_BCAST, packets.ETH_P_IP, build_ipv4("192.0.2.10", "192.0.2.1", 6, b"\x00" * 20)),
        build_eth(
            MAC_A,
            MAC_BCAST,
            packets.ETH_P_IP,
            build_ipv4("192.0.2.10", "192.0.2.1", packets.IPPROTO_UDP, build_udp(1000, 1001, b"x")),
        ),
        # An ICMPv6 echo request.
        _ipv6_frame(58, b"\x80" + b"\x00" * 7),
        # A neighbour advertisement without a target, and one for a multicast target.
        _ipv6_frame(58, struct.pack("!BBHI", packets.ICMPV6_NDP_NA, 0, 0, 0)),
        _ipv6_frame(
            58,
            struct.pack("!BBHI16s", packets.ICMPV6_NDP_NA, 0, 0, 0, ipaddress.IPv6Address("ff02::1").packed),
        ),
    ],
)
def test_frames_that_say_nothing(frame: bytes) -> None:
    assert packets.parse_frame(frame, T0) == packets.ParseResult()


def _dhcp_payload_frame(payload: bytes) -> bytes:
    udp = build_udp(68, 67, payload)
    return build_eth(
        MAC_A, MAC_BCAST, packets.ETH_P_IP, build_ipv4("0.0.0.0", "255.255.255.255", packets.IPPROTO_UDP, udp)
    )


def test_dhcp_rejects_short_non_ethernet_and_multicast_clients() -> None:
    message = build_dhcp(MAC_A, b"\xff")
    assert len(packets.parse_frame(_dhcp_payload_frame(message), T0).observations) == 1
    for payload in (
        message[:200],
        message[:1] + b"\x06" + message[2:],
        build_dhcp(MAC_MCAST, b"\xff"),
    ):
        assert packets.parse_frame(_dhcp_payload_frame(payload), T0) == packets.ParseResult()


def test_dhcp_keeps_options_before_a_truncated_one() -> None:
    options = dhcp_opt(12, b"laptop") + b"\x3c\x09MSFT"
    (observation,) = packets.parse_frame(_dhcp_payload_frame(build_dhcp(MAC_A, options)), T0).observations
    assert observation.facts == (("hostname", "laptop"),)


def test_ndp_skips_unusable_options() -> None:
    mtu = struct.pack("!BBHI", 5, 1, 0, 1500)
    rs = struct.pack("!BBHI", packets.ICMPV6_NDP_RS, 0, 0, 0) + ndp_lladdr_opt(1, MAC_MCAST) + mtu
    (observation,) = packets.parse_frame(_ipv6_frame(58, rs), T0).observations
    assert observation.mac == MAC_A


def test_mldv2_stops_at_a_truncated_record_and_skips_repeats() -> None:
    group = ipaddress.IPv6Address("ff02::fb")
    record = struct.pack("!BBH16s", 4, 0, 0, group.packed)
    unicast = struct.pack("!BBH16s", 4, 0, 0, ipaddress.IPv6Address("2001:db8::1").packed)
    header = struct.pack("!BBHHH", packets.ICMPV6_MLDV2_REPORT, 0, 0, 0, 4)
    # A record cut short, and one whose sources are.
    for rest in (record[:10], struct.pack("!BBH16s", 4, 0, 2, ipaddress.IPv6Address("ff02::fc").packed)):
        report = packets.parse_mld_report(_ipv6_frame(58, header + record * 2 + unicast + rest, hop_limit=1))
        assert report is not None
        assert report.multicast_addresses == (group,)


def test_mdns_skips_unusable_records() -> None:
    host = dns.encode_name("phone.local")
    address = ipaddress.IPv4Address("192.0.2.25").packed
    answers = [
        _dns_rr(host, dns.TYPE_A, 1, 120, address),
        _dns_rr(host, dns.TYPE_A, 1, 120, address),
        _dns_rr(host, dns.TYPE_A, 1, 120, ipaddress.IPv4Address("224.0.0.1").packed),
        _dns_rr(host, dns.TYPE_TXT, 1, 120, b"\x00"),
        # NSEC, which mDNS responders often add.
        _dns_rr(host, 47, 1, 120, b"\x00"),
    ]
    message = struct.pack("!HHHHHH", 0, 0x8400, 0, len(answers), 0, 0) + b"".join(answers)
    frame = build_eth(
        MAC_A,
        MAC_MCAST,
        packets.ETH_P_IP,
        build_ipv4("192.0.2.25", "224.0.0.251", packets.IPPROTO_UDP, build_udp(5353, 5353, message)),
    )
    (observation,) = packets.parse_frame(frame, T0).observations
    assert str(observation.address) == "192.0.2.25"
    assert observation.facts == (("hostname", "phone.local"),)
