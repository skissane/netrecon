"""Pure, stateless packet parsers for passive LAN discovery.

Parses Ethernet frames (with optional 802.1Q VLAN tags) for ARP, DHCPv4,
ICMPv6 NDP (RS/RA/NS/NA including DAD), MLDv1/v2 reports, and unsolicited
mDNS announcements, turning them into ``Observation`` records.

No socket I/O lives here, so the parsers can be unit-tested directly against
synthetic packets and reused by the active MLD query source.
"""

import dataclasses
import ipaddress
import struct
from datetime import datetime

from netrecon.collector.ingest import Observation
from netrecon.collector.sources import mdns, rdns, tuya
from netrecon.inventory.addresses import IPAddress, Scope, address_scope, is_unicast_mac

# Source names recorded on observations emitted by the passive parsers.
ARP_SOURCE = "arp"
DHCP_SOURCE = "dhcp"
NDP_SOURCE = "ndp"
MLD_SOURCE = "mld"

# Ethernet framing constants.
ETH_HEADER_LEN = 14
ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_8021Q = 0x8100
ETH_P_IPV6 = 0x86DD
ETH_P_8021AD = 0x88A8
_VLAN_ETHERTYPES = frozenset({ETH_P_8021Q, ETH_P_8021AD})
_MAX_VLAN_TAGS = 2

# IP protocol / next-header numbers.
IPPROTO_HOPOPTS = 0
IPPROTO_UDP = 17
IPPROTO_ROUTING = 43
IPPROTO_FRAGMENT = 44
IPPROTO_ICMPV6 = 58
IPPROTO_DSTOPTS = 60
_MAX_IPV6_EXT_HEADERS = 8

# UDP ports and mDNS multicast groups.
DHCP_SERVER_PORT = 67
DHCP_CLIENT_PORT = 68
MDNS_PORT = 5353
MDNS_IPV4 = ipaddress.IPv4Address("224.0.0.251")
MDNS_IPV6 = ipaddress.IPv6Address("ff02::fb")

# ARP constants.
_ARP_HEADER_LEN = 28
_ARP_HTYPE_ETHERNET = 1
_ARP_OPER_REQUEST = 1
_ARP_OPER_REPLY = 2

# DHCPv4 constants.
_DHCP_MIN_LEN = 240
_DHCP_MAGIC_COOKIE = b"\x63\x82\x53\x63"
_DHCP_OP_REQUEST = 1
_DHCP_OP_REPLY = 2
_DHCP_OPT_PAD = 0
_DHCP_OPT_HOSTNAME = 12
_DHCP_OPT_MSG_TYPE = 53
_DHCP_OPT_PARAM_REQ_LIST = 55
_DHCP_OPT_VENDOR_CLASS = 60
_DHCP_OPT_FQDN = 81
_DHCP_OPT_END = 255
_DHCP_FQDN_FLAG_E = 0x04
_DHCP_FQDN_MAX_WIRE_LEN = 255
_DHCP_MSG_ACK = 5

# ICMPv6 types and NDP option types.
ICMPV6_MLD_QUERY = 130
ICMPV6_MLDV1_REPORT = 131
ICMPV6_NDP_RS = 133
ICMPV6_NDP_RA = 134
ICMPV6_NDP_NS = 135
ICMPV6_NDP_NA = 136
ICMPV6_MLDV2_REPORT = 143
_NDP_HOP_LIMIT = 255
_NDP_OPT_SLLA = 1
_NDP_OPT_TLLA = 2
_NDP_OPT_PREFIX_INFO = 3

# DNS record types used in mDNS announcements.
_DNS_TYPE_A = 1
_DNS_TYPE_PTR = 12
_DNS_TYPE_TXT = 16
_DNS_TYPE_AAAA = 28
_DNS_TYPE_SRV = 33
_DNS_CLASS_MASK = 0x7FFF
_MDNS_META_SERVICE = "_services._dns-sd._udp.local"

_IPV4_BROADCAST = ipaddress.IPv4Address("255.255.255.255")


@dataclasses.dataclass(frozen=True)
class MldReport:
    """One parsed MLDv1 or MLDv2 listener report."""

    src_mac: str
    src_ip: ipaddress.IPv6Address
    version: int
    multicast_addresses: tuple[ipaddress.IPv6Address, ...]


@dataclasses.dataclass(frozen=True)
class ParseResult:
    """Observations and IPv6 RA prefixes extracted from a single Ethernet frame."""

    observations: tuple[Observation, ...] = ()
    ra_prefixes: tuple[ipaddress.IPv6Network, ...] = ()


@dataclasses.dataclass(frozen=True)
class _EthernetFrame:
    src_mac: str
    dst_mac: str
    ethertype: int
    payload: bytes


@dataclasses.dataclass(frozen=True)
class _Ipv6Packet:
    src_ip: ipaddress.IPv6Address
    dst_ip: ipaddress.IPv6Address
    hop_limit: int
    next_header: int
    payload: bytes


def _format_mac(raw: bytes) -> str:
    return ":".join(f"{octet:02x}" for octet in raw)


def is_usable_unicast_ip(address: IPAddress) -> bool:
    if address.is_unspecified or address.is_multicast or address.is_loopback:
        return False
    return address != _IPV4_BROADCAST


def _clean_text(raw: bytes) -> str | None:
    """Decode a UTF-8 DHCP string, stripping NULs and surrounding whitespace
    and rejecting control characters."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    cleaned = text.replace("\x00", "").strip()
    if not cleaned:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None
    return cleaned


def _parse_ethernet(frame: bytes) -> _EthernetFrame | None:
    if len(frame) < ETH_HEADER_LEN:
        return None
    dst_mac = _format_mac(frame[0:6])
    src_mac = _format_mac(frame[6:12])
    if not is_unicast_mac(src_mac):
        return None
    (ethertype,) = struct.unpack_from("!H", frame, 12)
    offset = ETH_HEADER_LEN
    for _ in range(_MAX_VLAN_TAGS):
        if ethertype not in _VLAN_ETHERTYPES:
            break
        if offset + 4 > len(frame):
            return None
        (ethertype,) = struct.unpack_from("!H", frame, offset + 2)
        offset += 4
    if ethertype in _VLAN_ETHERTYPES:
        return None
    return _EthernetFrame(src_mac=src_mac, dst_mac=dst_mac, ethertype=ethertype, payload=frame[offset:])


def _parse_ipv4(payload: bytes) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address, int, bytes] | None:
    if len(payload) < 20:
        return None
    version = payload[0] >> 4
    ihl = (payload[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or ihl > len(payload):
        return None
    (total_len,) = struct.unpack_from("!H", payload, 2)
    if total_len < ihl or total_len > len(payload):
        return None
    (flags_frag,) = struct.unpack_from("!H", payload, 6)
    # Skip fragmented packets (More Fragments or non-zero fragment offset).
    if flags_frag & 0x3FFF:
        return None
    proto = payload[9]
    src_ip = ipaddress.IPv4Address(payload[12:16])
    dst_ip = ipaddress.IPv4Address(payload[16:20])
    return src_ip, dst_ip, proto, payload[ihl:total_len]


def _parse_ipv6(payload: bytes) -> _Ipv6Packet | None:
    if len(payload) < 40:
        return None
    if (payload[0] >> 4) != 6:
        return None
    (payload_len,) = struct.unpack_from("!H", payload, 4)
    if 40 + payload_len > len(payload):
        return None
    next_header = payload[6]
    hop_limit = payload[7]
    src_ip = ipaddress.IPv6Address(payload[8:24])
    dst_ip = ipaddress.IPv6Address(payload[24:40])
    body = payload[40 : 40 + payload_len]

    pos = 0
    for _ in range(_MAX_IPV6_EXT_HEADERS):
        if next_header in (IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS):
            if pos + 2 > len(body):
                return None
            next_header = body[pos]
            ext_len = (body[pos + 1] + 1) * 8
            if pos + ext_len > len(body):
                return None
            pos += ext_len
        elif next_header == IPPROTO_FRAGMENT:
            if pos + 8 > len(body):
                return None
            next_header = body[pos]
            (frag_off_flags,) = struct.unpack_from("!H", body, pos + 2)
            # Skip fragmented packets (non-zero offset or More Fragments bit).
            if frag_off_flags & 0xFFF9:
                return None
            pos += 8
        else:
            break
    else:
        if next_header in (IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT):
            return None

    return _Ipv6Packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        hop_limit=hop_limit,
        next_header=next_header,
        payload=body[pos:],
    )


def _parse_udp(payload: bytes) -> tuple[int, int, bytes] | None:
    if len(payload) < 8:
        return None
    src_port, dst_port, udp_len, _checksum = struct.unpack_from("!HHHH", payload, 0)
    if udp_len < 8 or udp_len > len(payload):
        return None
    return src_port, dst_port, payload[8:udp_len]


def _parse_arp(payload: bytes, seen: datetime) -> ParseResult:
    if len(payload) < _ARP_HEADER_LEN:
        return ParseResult()
    htype, ptype, hlen, plen, oper = struct.unpack_from("!HHBBH", payload, 0)
    if htype != _ARP_HTYPE_ETHERNET or ptype != ETH_P_IP or hlen != 6 or plen != 4:
        return ParseResult()
    if oper not in (_ARP_OPER_REQUEST, _ARP_OPER_REPLY):
        return ParseResult()
    sha = _format_mac(payload[8:14])
    if not is_unicast_mac(sha):
        return ParseResult()
    spa = ipaddress.IPv4Address(payload[14:18])
    tpa = ipaddress.IPv4Address(payload[24:28])
    if is_usable_unicast_ip(spa):
        return ParseResult(observations=(Observation(mac=sha, source=ARP_SOURCE, seen=seen, address=spa),))
    # RFC 5227 ARP probe: record the waking MAC without claiming the target IP.
    if oper == _ARP_OPER_REQUEST and spa.is_unspecified and is_usable_unicast_ip(tpa):
        return ParseResult(observations=(Observation(mac=sha, source=ARP_SOURCE, seen=seen, address=None),))
    return ParseResult()


def _decode_dhcp_fqdn_wire(raw: bytes) -> str | None:
    """Decode a DHCP option 81 domain name in RFC 1035 wire format (E=1).

    Accepts both root-terminated FQDNs (trailing ``\\x00``) and partial names
    without a trailing root label (RFC 4702 section 2.3.1). Rejects compression
    pointers, trailing bytes after the root label, truncated labels, NULs, and
    control characters.
    """
    if not raw or len(raw) > _DHCP_FQDN_MAX_WIRE_LEN:
        return None
    labels: list[str] = []
    pos = 0
    while pos < len(raw):
        label_len = raw[pos]
        pos += 1
        if label_len == 0:
            if pos != len(raw):
                return None
            break
        if label_len & 0xC0:
            return None
        if pos + label_len > len(raw):
            return None
        raw_label = raw[pos : pos + label_len]
        pos += label_len
        if b"\x00" in raw_label:
            return None
        label = _clean_text(raw_label)
        if label is None or "." in label:
            return None
        labels.append(label)
    if not labels:
        return None
    return ".".join(labels)


def _parse_dhcp_fqdn(opt_val: bytes) -> tuple[str, str | None] | None:
    """Parse DHCPv4 option 81 (Client FQDN, RFC 4702).

    Returns ``(hostname, fqdn)`` where ``fqdn`` is ``None`` for single-label
    names, or ``None`` if the option is truncated or malformed.
    """
    if len(opt_val) < 4:
        return None
    flags = opt_val[0]
    raw_name = opt_val[3:]
    if flags & _DHCP_FQDN_FLAG_E:
        name = _decode_dhcp_fqdn_wire(raw_name)
    else:
        cleaned = _clean_text(raw_name)
        name = cleaned.rstrip(".") if cleaned is not None else None
    if not name or name.startswith(".") or ".." in name:
        return None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return None
    if "." in name:
        first_label = name.split(".", 1)[0]
        if not first_label:
            return None
        return first_label, name
    return name, None


def _parse_dhcpv4(payload: bytes, seen: datetime) -> ParseResult:
    if len(payload) < _DHCP_MIN_LEN:
        return ParseResult()
    op, htype, hlen = payload[0], payload[1], payload[2]
    if htype != _ARP_HTYPE_ETHERNET or hlen != 6:
        return ParseResult()
    if payload[236:240] != _DHCP_MAGIC_COOKIE:
        return ParseResult()
    chaddr = _format_mac(payload[28:34])
    if not is_unicast_mac(chaddr):
        return ParseResult()
    ciaddr = ipaddress.IPv4Address(payload[12:16])
    yiaddr = ipaddress.IPv4Address(payload[16:20])

    msg_type: int | None = None
    facts: set[tuple[str, str]] = set()
    pos = _DHCP_MIN_LEN
    while pos < len(payload):
        opt = payload[pos]
        pos += 1
        if opt == _DHCP_OPT_PAD:
            continue
        if opt == _DHCP_OPT_END:
            break
        if pos >= len(payload):
            break
        opt_len = payload[pos]
        pos += 1
        if pos + opt_len > len(payload):
            break
        opt_val = payload[pos : pos + opt_len]
        pos += opt_len

        if opt == _DHCP_OPT_MSG_TYPE and opt_len == 1:
            msg_type = opt_val[0]
        elif opt == _DHCP_OPT_HOSTNAME:
            hostname = _clean_text(opt_val)
            if hostname is not None:
                facts.add(("hostname", hostname))
        elif opt == _DHCP_OPT_VENDOR_CLASS:
            vendor_class = _clean_text(opt_val)
            if vendor_class is not None:
                facts.add(("vendor_class", vendor_class))
        elif opt == _DHCP_OPT_PARAM_REQ_LIST and opt_val:
            facts.add(("dhcp_fingerprint", ",".join(str(code) for code in opt_val)))
        elif opt == _DHCP_OPT_FQDN:
            parsed_fqdn = _parse_dhcp_fqdn(opt_val)
            if parsed_fqdn is not None:
                hostname, fqdn = parsed_fqdn
                facts.add(("hostname", hostname))
                if fqdn is not None:
                    facts.add(("fqdn", fqdn))

    if op == _DHCP_OP_REQUEST:
        address = ciaddr if is_usable_unicast_ip(ciaddr) else None
        return ParseResult(
            observations=(
                Observation(
                    mac=chaddr,
                    source=DHCP_SOURCE,
                    seen=seen,
                    address=address,
                    facts=tuple(sorted(facts)),
                ),
            )
        )
    if op == _DHCP_OP_REPLY and msg_type == _DHCP_MSG_ACK and is_usable_unicast_ip(yiaddr):
        return ParseResult(observations=(Observation(mac=chaddr, source=DHCP_SOURCE, seen=seen, address=yiaddr),))
    return ParseResult()


@dataclasses.dataclass(frozen=True)
class _NdpOptions:
    slla: str | None = None
    tlla: str | None = None
    prefixes: tuple[ipaddress.IPv6Network, ...] = ()


def _parse_ndp_options(data: bytes, offset: int) -> _NdpOptions:
    slla: str | None = None
    tlla: str | None = None
    prefixes: list[ipaddress.IPv6Network] = []
    pos = offset
    while pos + 2 <= len(data):
        opt_type = data[pos]
        opt_units = data[pos + 1]
        if opt_units == 0:
            break
        opt_len = opt_units * 8
        if pos + opt_len > len(data):
            break
        if opt_type == _NDP_OPT_SLLA and opt_len >= 8 and slla is None:
            candidate = _format_mac(data[pos + 2 : pos + 8])
            if is_unicast_mac(candidate):
                slla = candidate
        elif opt_type == _NDP_OPT_TLLA and opt_len >= 8 and tlla is None:
            candidate = _format_mac(data[pos + 2 : pos + 8])
            if is_unicast_mac(candidate):
                tlla = candidate
        elif opt_type == _NDP_OPT_PREFIX_INFO and opt_len == 32:
            prefix_len = data[pos + 2]
            prefix_addr = ipaddress.IPv6Address(data[pos + 16 : pos + 32])
            if (
                0 < prefix_len <= 128
                and is_usable_unicast_ip(prefix_addr)
                and address_scope(prefix_addr) == Scope.GLOBAL
            ):
                prefix = ipaddress.IPv6Network((prefix_addr, prefix_len), strict=False)
                if prefix not in prefixes:
                    prefixes.append(prefix)
        pos += opt_len
    return _NdpOptions(slla=slla, tlla=tlla, prefixes=tuple(prefixes))


def _parse_ndp(eth_src_mac: str, packet: _Ipv6Packet, seen: datetime) -> ParseResult:
    if packet.hop_limit != _NDP_HOP_LIMIT:
        return ParseResult()
    icmp = packet.payload
    if len(icmp) < 8:
        return ParseResult()
    icmp_type, icmp_code = icmp[0], icmp[1]
    if icmp_code != 0:
        return ParseResult()

    if icmp_type == ICMPV6_NDP_RS:
        options = _parse_ndp_options(icmp, 8)
        mac = options.slla or eth_src_mac
        address = packet.src_ip if is_usable_unicast_ip(packet.src_ip) else None
        return ParseResult(observations=(Observation(mac=mac, source=NDP_SOURCE, seen=seen, address=address),))

    if icmp_type == ICMPV6_NDP_RA:
        if len(icmp) < 16:
            return ParseResult()
        options = _parse_ndp_options(icmp, 16)
        mac = options.slla or eth_src_mac
        address = packet.src_ip if is_usable_unicast_ip(packet.src_ip) else None
        return ParseResult(
            observations=(Observation(mac=mac, source=NDP_SOURCE, seen=seen, address=address),),
            ra_prefixes=options.prefixes,
        )

    if icmp_type == ICMPV6_NDP_NS:
        if len(icmp) < 24:
            return ParseResult()
        target = ipaddress.IPv6Address(icmp[8:24])
        if packet.src_ip.is_unspecified:
            # Duplicate Address Detection (RFC 4862): target is the sender's tentative address.
            if is_usable_unicast_ip(target):
                return ParseResult(
                    observations=(Observation(mac=eth_src_mac, source=NDP_SOURCE, seen=seen, address=target),)
                )
            return ParseResult()
        options = _parse_ndp_options(icmp, 24)
        mac = options.slla or eth_src_mac
        if is_usable_unicast_ip(packet.src_ip):
            return ParseResult(
                observations=(Observation(mac=mac, source=NDP_SOURCE, seen=seen, address=packet.src_ip),)
            )
        return ParseResult()

    if icmp_type == ICMPV6_NDP_NA:
        if len(icmp) < 24:
            return ParseResult()
        target = ipaddress.IPv6Address(icmp[8:24])
        if not is_usable_unicast_ip(target):
            return ParseResult()
        options = _parse_ndp_options(icmp, 24)
        mac = options.tlla or eth_src_mac
        return ParseResult(observations=(Observation(mac=mac, source=NDP_SOURCE, seen=seen, address=target),))

    return ParseResult()


def _parse_mld_icmpv6(eth_src_mac: str, packet: _Ipv6Packet) -> MldReport | None:
    icmp = packet.payload
    if len(icmp) < 8:
        return None
    icmp_type, icmp_code = icmp[0], icmp[1]
    if icmp_code != 0:
        return None

    if icmp_type == ICMPV6_MLDV1_REPORT:
        if len(icmp) < 24:
            return None
        group = ipaddress.IPv6Address(icmp[8:24])
        groups = (group,) if group.is_multicast else ()
        return MldReport(src_mac=eth_src_mac, src_ip=packet.src_ip, version=1, multicast_addresses=groups)

    if icmp_type == ICMPV6_MLDV2_REPORT:
        (num_records,) = struct.unpack_from("!H", icmp, 6)
        pos = 8
        mcasts: list[ipaddress.IPv6Address] = []
        for _ in range(num_records):
            if pos + 20 > len(icmp):
                break
            aux_data_len = icmp[pos + 1]
            (num_sources,) = struct.unpack_from("!H", icmp, pos + 2)
            rec_size = 20 + num_sources * 16 + aux_data_len * 4
            if pos + rec_size > len(icmp):
                break
            group = ipaddress.IPv6Address(icmp[pos + 4 : pos + 20])
            if group.is_multicast and group not in mcasts:
                mcasts.append(group)
            pos += rec_size
        return MldReport(src_mac=eth_src_mac, src_ip=packet.src_ip, version=2, multicast_addresses=tuple(mcasts))

    return None


def parse_mld_report(frame: bytes) -> MldReport | None:
    """Parse an MLDv1 or MLDv2 listener report from a raw Ethernet frame.

    Reusable by the active MLD query source so both passive and active MLD
    capture share one parser.
    """
    eth = _parse_ethernet(frame)
    if eth is None or eth.ethertype != ETH_P_IPV6:
        return None
    ipv6 = _parse_ipv6(eth.payload)
    if ipv6 is None or ipv6.next_header != IPPROTO_ICMPV6:
        return None
    return _parse_mld_icmpv6(eth.src_mac, ipv6)


def _infer_service_type(instance: str) -> str:
    """Infer ``_service._proto.local.`` from a DNS-SD instance name when no PTR
    record appeared in the same packet."""
    labels = instance.rstrip(".").split(".")
    if len(labels) >= 4 and labels[-1].lower() == "local" and labels[-2].lower() in ("_tcp", "_udp"):
        if labels[-3].startswith("_"):
            return ".".join(labels[-3:]) + "."
    return ""


def _parse_txt_rdata(data: bytes) -> tuple[tuple[str, str], ...]:
    properties: dict[bytes, bytes | None] = {}
    pos = 0
    while pos < len(data):
        slen = data[pos]
        pos += 1
        if pos + slen > len(data):
            break
        entry = data[pos : pos + slen]
        pos += slen
        if not entry:
            continue
        if b"=" in entry:
            key, value = entry.split(b"=", 1)
            properties[key] = value
        else:
            properties[entry] = None
    return mdns.decode_txt(properties)


def _parse_mdns_records(payload: bytes) -> list[mdns.MdnsRecord]:
    if len(payload) < 12:
        return []
    _query_id, flags, qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHHHH", payload, 0)
    if not (flags & rdns.FLAG_RESPONSE) or (flags & rdns.FLAG_RCODE_MASK) != 0:
        return []
    if ancount + arcount == 0:
        return []

    offset = 12
    for _ in range(qdcount):
        decoded = rdns.decode_dns_name(payload, offset)
        if decoded is None:
            return []
        _qname, next_offset = decoded
        if next_offset + 4 > len(payload):
            return []
        offset = next_offset + 4

    addresses_by_host: dict[str, list[IPAddress]] = {}
    host_display: dict[str, str] = {}
    service_by_instance: dict[str, str] = {}
    instance_display: dict[str, str] = {}
    target_by_instance: dict[str, str] = {}
    txt_by_instance: dict[str, list[tuple[str, str]]] = {}

    total_rrs = ancount + nscount + arcount
    for index in range(total_rrs):
        decoded_rr = rdns.decode_dns_name(payload, offset)
        if decoded_rr is None:
            return []
        rr_name, next_offset = decoded_rr
        if next_offset + 10 > len(payload):
            return []
        rr_type, rr_class_raw, ttl, rdlength = struct.unpack_from("!HHIH", payload, next_offset)
        rdata_start = next_offset + 10
        rdata_end = rdata_start + rdlength
        if rdata_end > len(payload):
            return []
        offset = rdata_end

        # Skip authority section RRs, non-IN classes, and TTL=0 goodbye records.
        if ancount <= index < ancount + nscount:
            continue
        if (rr_class_raw & _DNS_CLASS_MASK) != rdns.DNS_CLASS_IN or ttl == 0:
            continue

        folded_owner = rr_name.rstrip(".").casefold()
        if not folded_owner:
            continue

        if rr_type == _DNS_TYPE_A and rdlength == 4:
            ip4 = ipaddress.IPv4Address(payload[rdata_start:rdata_end])
            if is_usable_unicast_ip(ip4):
                host_display.setdefault(folded_owner, rr_name)
                addrs = addresses_by_host.setdefault(folded_owner, [])
                if ip4 not in addrs:
                    addrs.append(ip4)
        elif rr_type == _DNS_TYPE_AAAA and rdlength == 16:
            ip6 = ipaddress.IPv6Address(payload[rdata_start:rdata_end])
            if is_usable_unicast_ip(ip6):
                host_display.setdefault(folded_owner, rr_name)
                addrs = addresses_by_host.setdefault(folded_owner, [])
                if ip6 not in addrs:
                    addrs.append(ip6)
        elif rr_type == _DNS_TYPE_PTR:
            if folded_owner == _MDNS_META_SERVICE:
                continue
            decoded_ptr = rdns.decode_dns_name(payload, rdata_start)
            if decoded_ptr is None or decoded_ptr[1] > rdata_end:
                continue
            instance = decoded_ptr[0]
            folded_instance = instance.rstrip(".").casefold()
            if folded_instance:
                instance_display.setdefault(folded_instance, instance)
                service_by_instance.setdefault(folded_instance, rr_name)
        elif rr_type == _DNS_TYPE_SRV and rdlength >= 6:
            decoded_srv = rdns.decode_dns_name(payload, rdata_start + 6)
            if decoded_srv is None or decoded_srv[1] > rdata_end:
                continue
            target = decoded_srv[0]
            if target:
                instance_display.setdefault(folded_owner, rr_name)
                target_by_instance[folded_owner] = target
        elif rr_type == _DNS_TYPE_TXT:
            parsed_txt = _parse_txt_rdata(payload[rdata_start:rdata_end])
            if parsed_txt:
                instance_display.setdefault(folded_owner, rr_name)
                txt_by_instance.setdefault(folded_owner, []).extend(parsed_txt)

    records: list[mdns.MdnsRecord] = []
    covered_hosts: set[str] = set()
    for folded_instance, instance in instance_display.items():
        service_type = service_by_instance.get(folded_instance) or _infer_service_type(instance)
        hostname = target_by_instance.get(folded_instance, "")
        folded_host = hostname.rstrip(".").casefold()
        host_addrs: tuple[IPAddress, ...] = ()
        if folded_host and folded_host in addresses_by_host:
            host_addrs = tuple(addresses_by_host[folded_host])
            covered_hosts.add(folded_host)
        txt = tuple(txt_by_instance.get(folded_instance, ()))
        if service_type or hostname or txt:
            records.append(
                mdns.MdnsRecord(
                    service_type=service_type,
                    instance=instance,
                    hostname=hostname,
                    addresses=host_addrs,
                    txt=txt,
                )
            )

    for folded_host, addrs in addresses_by_host.items():
        if folded_host not in covered_hosts:
            records.append(mdns.MdnsRecord(hostname=host_display[folded_host], addresses=tuple(addrs)))

    return records


def _parse_mdns(eth_src_mac: str, ip_src: IPAddress, payload: bytes, seen: datetime) -> ParseResult:
    records = _parse_mdns_records(payload)
    if not records:
        return ParseResult()

    addresses: list[IPAddress] = []
    if is_usable_unicast_ip(ip_src):
        addresses.append(ip_src)

    facts: set[tuple[str, str]] = set()
    for record in records:
        # Sleep Proxy guard: use only records whose host addresses are in the
        # packet and include the sender's IP, so a proxy answering for a
        # sleeping device doesn't inherit its hostname, services or IP.
        if ip_src not in record.addresses:
            continue
        facts.update(mdns.record_facts(record))
        for addr in record.addresses:
            if addr not in addresses:
                addresses.append(addr)

    sorted_facts = tuple(sorted(facts))
    if not addresses:
        if not sorted_facts:
            return ParseResult()
        return ParseResult(
            observations=(
                Observation(mac=eth_src_mac, source=mdns.SOURCE, seen=seen, address=None, facts=sorted_facts),
            )
        )

    observations = tuple(
        Observation(
            mac=eth_src_mac,
            source=mdns.SOURCE,
            seen=seen,
            address=addr,
            facts=sorted_facts if idx == 0 else (),
        )
        for idx, addr in enumerate(addresses)
    )
    return ParseResult(observations=observations)


def _parse_tuya(
    eth_src_mac: str,
    ip_src: ipaddress.IPv4Address,
    dst_port: int,
    payload: bytes,
    seen: datetime,
) -> ParseResult:
    broadcast = tuya.parse_broadcast(dst_port, payload)
    if broadcast is None:
        return ParseResult()
    address = ip_src if is_usable_unicast_ip(ip_src) else None
    return ParseResult(
        observations=(
            Observation(
                mac=eth_src_mac,
                source=tuya.SOURCE,
                seen=seen,
                address=address,
                facts=tuya.broadcast_facts(broadcast),
            ),
        )
    )


def parse_frame(frame: bytes, seen: datetime) -> ParseResult:
    """Parse one raw Ethernet frame into passive discovery observations and any
    IPv6 Router Advertisement prefixes."""
    eth = _parse_ethernet(frame)
    if eth is None:
        return ParseResult()

    if eth.ethertype == ETH_P_ARP:
        return _parse_arp(eth.payload, seen)

    if eth.ethertype == ETH_P_IP:
        ipv4 = _parse_ipv4(eth.payload)
        if ipv4 is None:
            return ParseResult()
        src_ip, dst_ip, proto, l4 = ipv4
        if proto != IPPROTO_UDP:
            return ParseResult()
        udp = _parse_udp(l4)
        if udp is None:
            return ParseResult()
        src_port, dst_port, udp_payload = udp
        if (src_port, dst_port) in ((DHCP_CLIENT_PORT, DHCP_SERVER_PORT), (DHCP_SERVER_PORT, DHCP_CLIENT_PORT)):
            return _parse_dhcpv4(udp_payload, seen)
        if dst_port == MDNS_PORT and dst_ip == MDNS_IPV4:
            return _parse_mdns(eth.src_mac, src_ip, udp_payload, seen)
        if dst_port in tuya.BROADCAST_PORTS:
            return _parse_tuya(eth.src_mac, src_ip, dst_port, udp_payload, seen)
        return ParseResult()

    if eth.ethertype == ETH_P_IPV6:
        ipv6 = _parse_ipv6(eth.payload)
        if ipv6 is None:
            return ParseResult()
        if ipv6.next_header == IPPROTO_ICMPV6:
            if not ipv6.payload:
                return ParseResult()
            icmp_type = ipv6.payload[0]
            if icmp_type in (ICMPV6_NDP_RS, ICMPV6_NDP_RA, ICMPV6_NDP_NS, ICMPV6_NDP_NA):
                return _parse_ndp(eth.src_mac, ipv6, seen)
            if icmp_type in (ICMPV6_MLDV1_REPORT, ICMPV6_MLDV2_REPORT):
                report = _parse_mld_icmpv6(eth.src_mac, ipv6)
                if report is None:
                    return ParseResult()
                address = report.src_ip if is_usable_unicast_ip(report.src_ip) else None
                return ParseResult(
                    observations=(Observation(mac=report.src_mac, source=MLD_SOURCE, seen=seen, address=address),)
                )
            return ParseResult()
        if ipv6.next_header == IPPROTO_UDP:
            udp = _parse_udp(ipv6.payload)
            if udp is None:
                return ParseResult()
            _src_port, dst_port, udp_payload = udp
            if dst_port == MDNS_PORT and ipv6.dst_ip == MDNS_IPV6:
                return _parse_mdns(eth.src_mac, ipv6.src_ip, udp_payload, seen)
        return ParseResult()

    return ParseResult()
