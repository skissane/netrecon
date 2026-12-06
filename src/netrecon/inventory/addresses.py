"""Small pure helpers for MAC and IP addresses, shared by the sources, ingest
and the models."""

import ipaddress
import re
from enum import StrEnum

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")

_IPV4_LINK_LOCAL = ipaddress.IPv4Network("169.254.0.0/16")
_IPV6_LINK_LOCAL = ipaddress.IPv6Network("fe80::/10")
_IPV6_ULA = ipaddress.IPv6Network("fc00::/7")


class Scope(StrEnum):
    GLOBAL = "global"
    LINK_LOCAL = "link-local"
    ULA = "ula"


def normalize_mac(mac: str) -> str:
    """``mac`` as six lowercase, colon-separated octets. Raises ValueError if it
    isn't a 48-bit MAC address in that form (hyphens are accepted too)."""
    normalized = mac.strip().lower().replace("-", ":")
    if not _MAC_RE.fullmatch(normalized):
        raise ValueError(f"Not a MAC address: {mac!r}")
    return normalized


def is_unicast_mac(mac: str) -> bool:
    """False for the multicast and broadcast MACs (the I/G bit set) and for
    the all-zero MAC, which never belong to a device."""
    first_octet = int(mac[:2], 16)
    return not first_octet & 0x01 and mac != "00:00:00:00:00:00"


def is_locally_administered(mac: str) -> bool:
    """True when the U/L bit is set, which usually means the MAC is randomised."""
    return bool(int(mac[:2], 16) & 0x02)


def address_scope(address: IPAddress) -> Scope:
    """The scope of ``address``: link-local, unique local (IPv6 only) or global."""
    if address.version == 4:
        return Scope.LINK_LOCAL if address in _IPV4_LINK_LOCAL else Scope.GLOBAL
    if address in _IPV6_LINK_LOCAL:
        return Scope.LINK_LOCAL
    if address in _IPV6_ULA:
        return Scope.ULA
    return Scope.GLOBAL


def address_sort_key(address: str) -> tuple[int, IPAddress]:
    """Sort key that puts IPv4 addresses before IPv6, then numerically."""
    ip = ipaddress.ip_address(address)
    return ip.version, ip
