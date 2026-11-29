"""Pure helpers for MAC and IP addresses, shared by the models and the sources."""

import ipaddress
import re
from enum import StrEnum

# The usual MAC notations: 02:00:5e:00:00:01 (or with hyphens, and with
# single-digit octets as some tools print them), 0200.5e00.0001 and
# 02005e000001.
_MAC = re.compile(
    r"[0-9a-f]{1,2}([:-])[0-9a-f]{1,2}(\1[0-9a-f]{1,2}){4}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{12}"
)

# fc00::/7, the IPv6 unique local addresses.
_ULA = ipaddress.IPv6Network("fc00::/7")


def normalize_mac(mac: str) -> str:
    """``mac`` in lower case, as six colon-separated pairs of hex digits.

    Accepts colons or hyphens (with single-digit octets, as some tools print
    them), Cisco-style dots, or bare hex digits. Raises ``ValueError`` for
    anything else.
    """
    text = mac.strip().lower()
    if not _MAC.fullmatch(text):
        raise ValueError(f"Not a MAC address: {mac!r}")
    if ":" in text or "-" in text:
        digits = "".join(octet.zfill(2) for octet in re.split(r"[:-]", text))
    else:
        digits = text.replace(".", "")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def is_locally_administered(mac: str) -> bool:
    """Whether ``mac`` has the locally administered bit set (the
    second-least-significant bit of the first octet), as randomised MACs do."""
    return bool(int(normalize_mac(mac)[:2], 16) & 0x02)


class Scope(StrEnum):
    """The scope of an address, as AddressSighting stores it."""

    GLOBAL = "global"
    LINK_LOCAL = "link_local"
    ULA = "ula"


def address_family(address: str) -> int:
    """4 or 6. Raises ``ValueError`` if ``address`` isn't an IP address."""
    return ipaddress.ip_address(address).version


def address_scope(address: str) -> Scope:
    """Link-local (169.254.0.0/16, fe80::/10), unique local (fc00::/7) or
    global (everything else, including private IPv4 addresses). Raises
    ``ValueError`` if ``address`` isn't an IP address."""
    ip = ipaddress.ip_address(address)
    if ip.is_link_local:
        return Scope.LINK_LOCAL
    if isinstance(ip, ipaddress.IPv6Address) and ip in _ULA:
        return Scope.ULA
    return Scope.GLOBAL
