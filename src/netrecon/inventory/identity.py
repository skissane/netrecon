"""Identity evidence in facts: what says which machine an interface belongs to.

Merge suggestions and shared MACs (#315) both read it. Self-announced
hostnames and SSH host keys are strong evidence; an mDNS model, a DHCP
fingerprint and an SSH client's hassh only support it.
"""

import contextlib
import ipaddress
import re
from collections.abc import Iterable
from datetime import UTC, datetime

from django.db.models import Q

from netrecon.inventory.models import Device

# Default names that many separate devices share (iOS 16 and later name every
# iPhone "iPhone"), compared with spaces and underscores as hyphens. "mac" is
# also what macOS sends over DHCP for a Wi-Fi private address.
IGNORED_HOSTNAMES = frozenset(
    {
        "localhost",
        "android",
        "imac",
        "ipad",
        "iphone",
        "ipod",
        "ipod-touch",
        "mac",
        "mac-mini",
        "mac-studio",
        "macbook",
        "macbook-air",
        "macbook-pro",
    }
)
# macOS publishes many short-lived mDNS names like <uuid>.local.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")

# Facts in which a device names itself, as (source, key).
HOSTNAME_FACTS = frozenset(
    {
        ("mdns", "hostname"),
        ("netbios", "hostname"),
        ("wsd", "hostname"),
        ("lockdownd", "friendly_name"),
        ("dhcp", "hostname"),
    }
)
# Supporting evidence, as (source, key): the token kind is the key.
SUPPORTING_FACTS = frozenset({("mdns", "model"), ("dhcp", "dhcp_fingerprint"), ("ssh", "hassh")})

HOSTNAME = "hostname"
# NetBIOS cuts a name to 15 characters, so ALEX-MACBOOK-PR is alex-macbook-pro-m3.
NETBIOS_NAME_LENGTH = 15

# (kind, value): kind is "hostname", an SSH host key's fact key
# ("hostkey_ed25519"), or a supporting fact's key.
type Token = tuple[str, str]


def normalize_hostname(value: str) -> str:
    """Casefold and keep only the first label, so an mDNS name
    (``desk-pc.local``), a reverse DNS name (``desk-pc.lan``) and a WSD
    computer name (``DESK-PC``) match. An IP address literal normalises to
    the empty string."""
    name = value.strip().rstrip(".").casefold()
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(name)
        return ""
    return name.split(".", 1)[0]


def is_ignored_hostname(name: str) -> bool:
    """Whether a normalised hostname is a default or throwaway name that says nothing."""
    return not name or re.sub(r"[\s_]+", "-", name) in IGNORED_HOSTNAMES or _UUID.fullmatch(name) is not None


def same_hostname(first: str, second: str) -> bool:
    """Whether two normalised hostnames name one machine, one perhaps cut short by NetBIOS."""
    if first == second:
        return True
    short, long = sorted((first, second), key=len)
    return len(short) == NETBIOS_NAME_LENGTH and long.startswith(short)


def full_hostnames(tokens: Iterable[Token]) -> dict[Token, Token]:
    """Each 15-character hostname token mapped to the one longer hostname among
    ``tokens`` that it's the start of, if there is exactly one."""
    names = {value for kind, value in tokens if kind == HOSTNAME}
    mapping: dict[Token, Token] = {}
    for name in names:
        if len(name) != NETBIOS_NAME_LENGTH:
            continue
        longer = [other for other in names if len(other) > len(name) and other.startswith(name)]
        if len(longer) == 1:
            mapping[HOSTNAME, name] = (HOSTNAME, longer[0])
    return mapping


def is_hostkey_fingerprint(value: str) -> bool:
    return value.startswith("SHA256:") and len(value) > len("SHA256:")


def is_strong(token: Token) -> bool:
    return token[0] == HOSTNAME or token[0].startswith("hostkey_")


def token(source: str, key: str, value: str) -> Token | None:
    """The identity evidence in one fact, if any."""
    if (source, key) in HOSTNAME_FACTS:
        name = normalize_hostname(value)
        return None if is_ignored_hostname(name) else (HOSTNAME, name)
    value = value.strip()
    if source == "ssh" and key.startswith("hostkey_"):
        return (key, value) if is_hostkey_fingerprint(value) else None
    if (source, key) in SUPPORTING_FACTS and value:
        return key, value
    return None


def facts_q(prefix: str = "") -> Q:
    """Matches facts that can hold identity evidence; ``prefix`` is a lookup path to the fact."""
    pairs = HOSTNAME_FACTS | SUPPORTING_FACTS
    q = Q(**{f"{prefix}source": "ssh", f"{prefix}key__startswith": "hostkey_"})
    for source, key in sorted(pairs):
        q |= Q(**{f"{prefix}source": source, f"{prefix}key": key})
    return q


def describe(token: Token) -> str:
    kind, value = token
    if kind.startswith("hostkey_"):
        return f"host key {value}"
    if kind == "dhcp_fingerprint":
        return f"DHCP fingerprint {value}"
    return f"{kind} {value}"


def append_note(existing: str, entry: str, *, now: datetime) -> str:
    timestamp = f"{now.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    line = f"{timestamp}: {entry}"
    trimmed = existing.rstrip()
    return f"{trimmed}\n{line}" if trimmed else line


def device_label(device: Device) -> str:
    if device.friendly_name:
        return f'Device {device.pk} ("{device.friendly_name}")'
    return f"Device {device.pk}"
