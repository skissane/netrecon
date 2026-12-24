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
from collections.abc import Iterator, Sequence
from datetime import datetime

from netrecon.collector import dns
from netrecon.collector.ingest import Observation
from netrecon.collector.sources import mdns, tuya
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
# Where the options start in each kind of NDP message.
_NDP_OPTIONS_START = {ICMPV6_NDP_RS: 8, ICMPV6_NDP_RA: 16, ICMPV6_NDP_NS: 24, ICMPV6_NDP_NA: 24}
_NDP_OPT_SLLA = 1
_NDP_OPT_TLLA = 2
_NDP_OPT_PREFIX_INFO = 3

# Clears the cache-flush bit in an mDNS record's class.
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


def _skip_ipv6_extensions(next_header: int, body: bytes) -> tuple[int, int] | None:
    """The upper-layer protocol and its offset in ``body``, or None if the
    extension headers are truncated, too many or mark a fragment."""
    pos = 0
    for _ in range(_MAX_IPV6_EXT_HEADERS):
        if next_header in (IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS):
            if pos + 2 > len(body):
                return None
            ext_len = (body[pos + 1] + 1) * 8
        elif next_header == IPPROTO_FRAGMENT:
            ext_len = 8
        else:
            return next_header, pos
        if pos + ext_len > len(body):
            return None
        if next_header == IPPROTO_FRAGMENT:
            (frag_off_flags,) = struct.unpack_from("!H", body, pos + 2)
            # Skip fragmented packets (non-zero offset or More Fragments bit).
            if frag_off_flags & 0xFFF9:
                return None
        next_header = body[pos]
        pos += ext_len
    if next_header in (IPPROTO_HOPOPTS, IPPROTO_ROUTING, IPPROTO_DSTOPTS, IPPROTO_FRAGMENT):
        return None
    return next_header, pos


def _parse_ipv6(payload: bytes) -> _Ipv6Packet | None:
    if len(payload) < 40:
        return None
    if (payload[0] >> 4) != 6:
        return None
    (payload_len,) = struct.unpack_from("!H", payload, 4)
    if 40 + payload_len > len(payload):
        return None
    body = payload[40 : 40 + payload_len]
    upper = _skip_ipv6_extensions(payload[6], body)
    if upper is None:
        return None
    next_header, pos = upper
    return _Ipv6Packet(
        src_ip=ipaddress.IPv6Address(payload[8:24]),
        dst_ip=ipaddress.IPv6Address(payload[24:40]),
        hop_limit=payload[7],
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


def _dhcp_options(payload: bytes) -> Iterator[tuple[int, bytes]]:
    """Each DHCPv4 option's code and value, up to the end option or a truncated one."""
    pos = _DHCP_MIN_LEN
    while pos < len(payload):
        opt = payload[pos]
        pos += 1
        if opt == _DHCP_OPT_PAD:
            continue
        if opt == _DHCP_OPT_END or pos >= len(payload):
            return
        opt_len = payload[pos]
        pos += 1
        if pos + opt_len > len(payload):
            return
        yield opt, payload[pos : pos + opt_len]
        pos += opt_len


def _dhcp_facts(options: Sequence[tuple[int, bytes]]) -> tuple[tuple[str, str], ...]:
    """What a client's DHCPv4 options say about it, as sorted ``(key, value)`` facts."""
    facts: set[tuple[str, str]] = set()
    for opt, value in options:
        if opt == _DHCP_OPT_HOSTNAME:
            hostname = _clean_text(value)
            if hostname is not None:
                facts.add(("hostname", hostname))
        elif opt == _DHCP_OPT_VENDOR_CLASS:
            vendor_class = _clean_text(value)
            if vendor_class is not None:
                facts.add(("vendor_class", vendor_class))
        elif opt == _DHCP_OPT_PARAM_REQ_LIST and value:
            facts.add(("dhcp_fingerprint", ",".join(str(code) for code in value)))
        elif opt == _DHCP_OPT_FQDN:
            parsed_fqdn = _parse_dhcp_fqdn(value)
            if parsed_fqdn is not None:
                hostname, fqdn = parsed_fqdn
                facts.add(("hostname", hostname))
                if fqdn is not None:
                    facts.add(("fqdn", fqdn))
    return tuple(sorted(facts))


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
    options = list(_dhcp_options(payload))

    if op == _DHCP_OP_REQUEST:
        address = ciaddr if is_usable_unicast_ip(ciaddr) else None
        return ParseResult(
            observations=(
                Observation(
                    mac=chaddr,
                    source=DHCP_SOURCE,
                    seen=seen,
                    address=address,
                    facts=_dhcp_facts(options),
                ),
            )
        )
    msg_types = [value[0] for opt, value in options if opt == _DHCP_OPT_MSG_TYPE and len(value) == 1]
    if op == _DHCP_OP_REPLY and msg_types[-1:] == [_DHCP_MSG_ACK] and is_usable_unicast_ip(yiaddr):
        return ParseResult(observations=(Observation(mac=chaddr, source=DHCP_SOURCE, seen=seen, address=yiaddr),))
    return ParseResult()


@dataclasses.dataclass(frozen=True)
class _NdpOptions:
    slla: str | None = None
    tlla: str | None = None
    prefixes: tuple[ipaddress.IPv6Network, ...] = ()


def _ndp_options(data: bytes, offset: int) -> Iterator[tuple[int, bytes]]:
    """Each NDP option's type and bytes (header included), up to a truncated or zero-length one."""
    pos = offset
    while pos + 2 <= len(data):
        opt_len = data[pos + 1] * 8
        if opt_len == 0 or pos + opt_len > len(data):
            return
        yield data[pos], data[pos : pos + opt_len]
        pos += opt_len


def _parse_prefix_info(option: bytes) -> ipaddress.IPv6Network | None:
    """The prefix in an NDP Prefix Information option, if it's a global one."""
    prefix_len = option[2]
    address = ipaddress.IPv6Address(option[16:32])
    if not 0 < prefix_len <= 128 or not is_usable_unicast_ip(address) or address_scope(address) != Scope.GLOBAL:
        return None
    return ipaddress.IPv6Network((address, prefix_len), strict=False)


def _parse_ndp_options(data: bytes, offset: int) -> _NdpOptions:
    # The first valid address for each of the two link-layer address options.
    macs: dict[int, str] = {}
    prefixes: list[ipaddress.IPv6Network] = []
    for opt_type, option in _ndp_options(data, offset):
        if opt_type in (_NDP_OPT_SLLA, _NDP_OPT_TLLA):
            mac = _format_mac(option[2:8])
            if is_unicast_mac(mac):
                macs.setdefault(opt_type, mac)
        elif opt_type == _NDP_OPT_PREFIX_INFO and len(option) == 32:
            prefix = _parse_prefix_info(option)
            if prefix is not None and prefix not in prefixes:
                prefixes.append(prefix)
    return _NdpOptions(slla=macs.get(_NDP_OPT_SLLA), tlla=macs.get(_NDP_OPT_TLLA), prefixes=tuple(prefixes))


def _parse_ndp(eth_src_mac: str, packet: _Ipv6Packet, seen: datetime) -> ParseResult:
    icmp = packet.payload
    if packet.hop_limit != _NDP_HOP_LIMIT or len(icmp) < 8 or icmp[1] != 0:
        return ParseResult()
    icmp_type = icmp[0]
    options_start = _NDP_OPTIONS_START.get(icmp_type)
    if options_start is None or len(icmp) < options_start:
        return ParseResult()
    options = _parse_ndp_options(icmp, options_start)

    if icmp_type in (ICMPV6_NDP_RS, ICMPV6_NDP_RA):
        mac = options.slla or eth_src_mac
        address = packet.src_ip if is_usable_unicast_ip(packet.src_ip) else None
        return ParseResult(
            observations=(Observation(mac=mac, source=NDP_SOURCE, seen=seen, address=address),),
            ra_prefixes=options.prefixes if icmp_type == ICMPV6_NDP_RA else (),
        )

    target = ipaddress.IPv6Address(icmp[8:24])
    if icmp_type == ICMPV6_NDP_NA:
        mac, address = options.tlla or eth_src_mac, target
    elif packet.src_ip.is_unspecified:
        # Duplicate Address Detection (RFC 4862): target is the sender's tentative address.
        mac, address = eth_src_mac, target
    else:
        mac, address = options.slla or eth_src_mac, packet.src_ip
    if not is_usable_unicast_ip(address):
        return ParseResult()
    return ParseResult(observations=(Observation(mac=mac, source=NDP_SOURCE, seen=seen, address=address),))


def _mldv2_groups(icmp: bytes) -> tuple[ipaddress.IPv6Address, ...]:
    """The distinct multicast groups in an MLDv2 report, up to a truncated record."""
    (num_records,) = struct.unpack_from("!H", icmp, 6)
    pos = 8
    groups: list[ipaddress.IPv6Address] = []
    for _ in range(num_records):
        if pos + 20 > len(icmp):
            break
        aux_data_len = icmp[pos + 1]
        (num_sources,) = struct.unpack_from("!H", icmp, pos + 2)
        rec_size = 20 + num_sources * 16 + aux_data_len * 4
        if pos + rec_size > len(icmp):
            break
        group = ipaddress.IPv6Address(icmp[pos + 4 : pos + 20])
        if group.is_multicast and group not in groups:
            groups.append(group)
        pos += rec_size
    return tuple(groups)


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
        return MldReport(src_mac=eth_src_mac, src_ip=packet.src_ip, version=2, multicast_addresses=_mldv2_groups(icmp))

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


def _fold_name(name: str) -> str:
    return name.rstrip(".").casefold()


class _MdnsPacket:
    """The hosts and service instances in one mDNS packet's records, keyed by case-folded name."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._host_names: dict[str, str] = {}
        self._addresses: dict[str, list[IPAddress]] = {}
        self._instance_names: dict[str, str] = {}
        self._services: dict[str, str] = {}
        self._targets: dict[str, str] = {}
        self._txt: dict[str, list[tuple[str, str]]] = {}

    def add(self, record: dns.Record) -> None:
        owner = _fold_name(record.name)
        # A TTL of 0 is a goodbye.
        if not owner or (record.raw_class & _DNS_CLASS_MASK) != dns.CLASS_IN or record.ttl == 0:
            return
        rdata = self._payload[record.start : record.end]
        if record.type == dns.TYPE_A and len(rdata) == 4:
            self._add_address(owner, record.name, ipaddress.IPv4Address(rdata))
        elif record.type == dns.TYPE_AAAA and len(rdata) == 16:
            self._add_address(owner, record.name, ipaddress.IPv6Address(rdata))
        elif record.type == dns.TYPE_PTR and owner != _MDNS_META_SERVICE:
            instance = self._name_in(record, 0)
            folded_instance = _fold_name(instance)
            if folded_instance:
                self._instance_names.setdefault(folded_instance, instance)
                self._services.setdefault(folded_instance, record.name)
        elif record.type == dns.TYPE_SRV and len(rdata) >= 6:
            target = self._name_in(record, 6)
            if target:
                self._instance_names.setdefault(owner, record.name)
                self._targets[owner] = target
        elif record.type == dns.TYPE_TXT:
            txt = _parse_txt_rdata(rdata)
            if txt:
                self._instance_names.setdefault(owner, record.name)
                self._txt.setdefault(owner, []).extend(txt)

    def _add_address(self, owner: str, name: str, address: IPAddress) -> None:
        if not is_usable_unicast_ip(address):
            return
        self._host_names.setdefault(owner, name)
        addresses = self._addresses.setdefault(owner, [])
        if address not in addresses:
            addresses.append(address)

    def _name_in(self, record: dns.Record, offset: int) -> str:
        """The name ``offset`` bytes into the record's data, or "" if it's malformed."""
        decoded = dns.decode_name(self._payload, record.start + offset)
        return decoded[0] if decoded is not None and decoded[1] <= record.end else ""

    def records(self) -> list[mdns.MdnsRecord]:
        """A record for each service instance, then one for each host without any."""
        records: list[mdns.MdnsRecord] = []
        covered_hosts: set[str] = set()
        for folded_instance, instance in self._instance_names.items():
            service_type = self._services.get(folded_instance) or _infer_service_type(instance)
            hostname = self._targets.get(folded_instance, "")
            folded_host = _fold_name(hostname)
            covered_hosts.add(folded_host)
            txt = tuple(self._txt.get(folded_instance, ()))
            if service_type or hostname or txt:
                records.append(
                    mdns.MdnsRecord(
                        service_type=service_type,
                        instance=instance,
                        hostname=hostname,
                        addresses=tuple(self._addresses.get(folded_host, ())),
                        txt=txt,
                    )
                )
        for folded_host, addresses in self._addresses.items():
            if folded_host not in covered_hosts:
                records.append(mdns.MdnsRecord(hostname=self._host_names[folded_host], addresses=tuple(addresses)))
        return records


def _parse_mdns_records(payload: bytes) -> list[mdns.MdnsRecord]:
    try:
        response = dns.read_response(payload)
        if response is None:
            return []
        answers, authority = response.answer_count, response.authority_count
        records = list(response.records(answers + authority + response.additional_count))
    except dns.MalformedMessage:
        return []
    packet = _MdnsPacket(payload)
    for record in records[:answers] + records[answers + authority :]:
        packet.add(record)
    return packet.records()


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


def _parse_ipv4_frame(eth: _EthernetFrame, seen: datetime) -> ParseResult:
    ipv4 = _parse_ipv4(eth.payload)
    if ipv4 is None:
        return ParseResult()
    src_ip, dst_ip, proto, l4 = ipv4
    udp = _parse_udp(l4) if proto == IPPROTO_UDP else None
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


def _parse_icmpv6(eth_src_mac: str, packet: _Ipv6Packet, seen: datetime) -> ParseResult:
    if packet.payload and packet.payload[0] in _NDP_OPTIONS_START:
        return _parse_ndp(eth_src_mac, packet, seen)
    report = _parse_mld_icmpv6(eth_src_mac, packet)
    if report is None:
        return ParseResult()
    address = report.src_ip if is_usable_unicast_ip(report.src_ip) else None
    return ParseResult(observations=(Observation(mac=report.src_mac, source=MLD_SOURCE, seen=seen, address=address),))


def _parse_ipv6_frame(eth: _EthernetFrame, seen: datetime) -> ParseResult:
    ipv6 = _parse_ipv6(eth.payload)
    if ipv6 is None:
        return ParseResult()
    if ipv6.next_header == IPPROTO_ICMPV6:
        return _parse_icmpv6(eth.src_mac, ipv6, seen)
    udp = _parse_udp(ipv6.payload) if ipv6.next_header == IPPROTO_UDP else None
    if udp is None:
        return ParseResult()
    _src_port, dst_port, udp_payload = udp
    if dst_port == MDNS_PORT and ipv6.dst_ip == MDNS_IPV6:
        return _parse_mdns(eth.src_mac, ipv6.src_ip, udp_payload, seen)
    return ParseResult()


def parse_frame(frame: bytes, seen: datetime) -> ParseResult:
    """Parse one raw Ethernet frame into passive discovery observations and any
    IPv6 Router Advertisement prefixes."""
    eth = _parse_ethernet(frame)
    if eth is None:
        return ParseResult()
    if eth.ethertype == ETH_P_ARP:
        return _parse_arp(eth.payload, seen)
    if eth.ethertype == ETH_P_IP:
        return _parse_ipv4_frame(eth, seen)
    if eth.ethertype == ETH_P_IPV6:
        return _parse_ipv6_frame(eth, seen)
    return ParseResult()
