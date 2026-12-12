"""Finding the LAN interface and host bridge gateway inside the collector container.

The container has two interfaces, on the default network and on the macvlan,
and their names aren't fixed. The LAN one is the one with an address in
``NETRECON_LAN_SUBNET`` (or ``NETRECON_LAN_SUBNET6``); the host's address on
the default (bridge) network is the IPv4 default gateway on the other interface,
or, when the default route goes via the LAN instead (Compose's ``gw_priority``
doesn't always take effect), the first address of that interface's network,
which Docker's IPAM makes the bridge's gateway unless told otherwise.
"""

import dataclasses
import ipaddress
import json
from collections.abc import Iterable, Sequence
from typing import Any

from netrecon.collector.tools import run_tool
from netrecon.inventory.addresses import IPAddress, normalize_mac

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


@dataclasses.dataclass(frozen=True)
class HostGateway:
    """The host's IPv4 address on the collector's non-LAN (bridge) network."""

    interface: str
    address: ipaddress.IPv4Address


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


def parse_host_gateway(
    route_json: str,
    links: Iterable[Link],
    lan_link: Link,
    lan_subnets: Sequence[IPNetwork],
    lan_gateway: IPAddress | None = None,
) -> HostGateway | None:
    """Find the host's IPv4 bridge gateway from ``ip -j route show default``.

    Returns the first IPv4 default route whose device is not ``lan_link``, whose
    gateway lies inside an IPv4 network on that device (and is not the device's
    own address), and whose gateway is neither inside ``lan_subnets`` nor equal
    to ``lan_gateway``. Returns ``None`` when no route passes every check.
    """
    if not route_json.strip():
        return None
    entries: object = json.loads(route_json)
    if not isinstance(entries, list):
        return None
    links_by_name = {link.name: link for link in links}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if entry.get("dst", "default") != "default":
            continue
        dev = entry.get("dev")
        raw_gateway = entry.get("gateway")
        if not isinstance(dev, str) or not isinstance(raw_gateway, str) or dev == lan_link.name:
            continue
        try:
            gateway = ipaddress.ip_address(raw_gateway)
        except ValueError:
            continue
        if not isinstance(gateway, ipaddress.IPv4Address):
            continue
        if lan_gateway is not None and gateway == lan_gateway:
            continue
        if any(gateway in subnet for subnet in lan_subnets):
            continue
        link = links_by_name.get(dev)
        if link is None:
            continue
        if not any(
            isinstance(addr.ip, ipaddress.IPv4Address) and gateway in addr.network and gateway != addr.ip
            for addr in link.addresses
        ):
            continue
        return HostGateway(interface=dev, address=gateway)
    return None


def bridge_first_address(
    links: Iterable[Link],
    lan_link: Link,
    lan_subnets: Sequence[IPNetwork],
    lan_gateway: IPAddress | None = None,
) -> HostGateway | None:
    """The first address of the IPv4 network on a non-LAN Ethernet link: Docker's
    default bridge gateway. For when no default route goes via the bridge."""
    for link in links:
        if link.name == lan_link.name or link.mac is None:
            continue
        for addr in link.addresses:
            if not isinstance(addr, ipaddress.IPv4Interface) or addr.network.num_addresses < 4:
                continue
            gateway = addr.network.network_address + 1
            if gateway == addr.ip or gateway == lan_gateway or any(gateway in subnet for subnet in lan_subnets):
                continue
            return HostGateway(interface=link.name, address=gateway)
    return None


def detect_host_gateway(
    lan_link: Link,
    lan_subnets: Sequence[IPNetwork],
    lan_gateway: IPAddress | None = None,
    *,
    timeout: float = 10,
) -> HostGateway | None:
    """Run ``ip -j route show default`` and ``ip -j addr show`` and return
    the host's IPv4 bridge gateway (from the default route, else the bridge
    network's first address), or ``None`` if there isn't a valid one."""
    route_json = run_tool(["ip", "-j", "route", "show", "default"], timeout=timeout)
    links = parse_ip_addr(run_tool(["ip", "-j", "addr", "show"], timeout=timeout))
    return parse_host_gateway(route_json, links, lan_link, lan_subnets, lan_gateway) or bridge_first_address(
        links, lan_link, lan_subnets, lan_gateway
    )
