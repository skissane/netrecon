"""Finding the LAN interface inside the collector container.

The container has two interfaces, on the default network and on the macvlan,
and their names aren't fixed. The LAN one is the one with an address in
``NETRECON_LAN_SUBNET`` (or ``NETRECON_LAN_SUBNET6``).
"""

import dataclasses
import ipaddress
import json
from collections.abc import Iterable, Sequence
from typing import Any

from netrecon.collector.tools import run_tool
from netrecon.inventory.addresses import normalize_mac

type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
type IPInterface = ipaddress.IPv4Interface | ipaddress.IPv6Interface


class LanInterfaceNotFound(Exception):
    """No interface has an address in the LAN subnets."""


@dataclasses.dataclass(frozen=True)
class Link:
    """One interface from ``ip -j addr show``."""

    name: str
    mac: str | None
    addresses: tuple[IPInterface, ...]


def parse_ip_addr(text: str) -> list[Link]:
    """Parse ``ip -j addr show`` output."""
    links = []
    entries: list[dict[str, Any]] = json.loads(text)
    for entry in entries:
        mac: str | None = None
        if entry.get("link_type") == "ether" and "address" in entry:
            mac = normalize_mac(entry["address"])
        addresses = tuple(
            ipaddress.ip_interface(f"{info['local']}/{info['prefixlen']}")
            for info in entry.get("addr_info", [])
            if info.get("family") in ("inet", "inet6") and "local" in info
        )
        links.append(Link(name=entry["ifname"], mac=mac, addresses=addresses))
    return links


def find_lan_interface(links: Iterable[Link], subnets: Sequence[IPNetwork]) -> Link:
    """The first link with an address in one of ``subnets`` and a MAC."""
    for link in links:
        if link.mac is None:
            continue
        if any(address.ip in subnet for address in link.addresses for subnet in subnets):
            return link
    wanted = ", ".join(str(subnet) for subnet in subnets)
    raise LanInterfaceNotFound(f"No interface has an address in the LAN subnets ({wanted})")


def detect_lan_interface(subnets: Sequence[IPNetwork], *, timeout: float = 10) -> Link:
    """Run ``ip -j addr show`` and find the LAN interface in its output."""
    return find_lan_interface(parse_ip_addr(run_tool(["ip", "-j", "addr", "show"], timeout=timeout)), subnets)
