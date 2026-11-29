#!/usr/bin/env python3
"""Install netrecon on this host (PLAN.md section 9).

Run it as ``sudo ./install/install.py`` from a checkout of the repository.
So far it only detects the network and, with ``--dry-run``, prints the env file
it would write; writing files and starting the service come next (issue #18).

It uses only the standard library and runs on the host's own Python, so it must
keep working on Python 3.12 (Ubuntu 24.04's): ruff checks it against 3.12.
"""

import argparse
import dataclasses
import ipaddress
import json
import os
import secrets
import select
import socket
import struct
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

REPO_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = Path("/etc/opt/netrecon/netrecon.env")
DATA_DIR = "/var/opt/netrecon/db"
IMAGE_REPOSITORY = "ghcr.io/skissane/netrecon"
WEB_PORT = 8000

# The env file's keys, in the order install.py writes them.
ENV_KEYS = (
    "NETRECON_IMAGE",
    "NETRECON_DATA_DIR",
    "NETRECON_TIME_ZONE",
    "NETRECON_WEB_PORT",
    "NETRECON_LAN_INTERFACE",
    "NETRECON_LAN_SUBNET",
    "NETRECON_LAN_GATEWAY",
    "NETRECON_LAN_IP_RANGE",
    "NETRECON_LAN_SUBNET6",
    "NETRECON_LAN_MAC",
    "NETRECON_LAN_IP6",
    "NETRECON_HOST_MACS",
)

# Probing more addresses than this for ARP replies would take too long, and a
# range this big is almost certainly a mistake.
MAX_RANGE_ADDRESSES = 64


class InstallError(Exception):
    """Something stops the install; the message says what, for the user."""


# --- Parsing `ip -j` output -----------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Route:
    """One default route from ``ip -j route show default``."""

    interface: str
    gateway: ipaddress.IPv4Address | None
    metric: int


@dataclasses.dataclass(frozen=True)
class Address:
    """One entry of an interface's ``addr_info``."""

    interface: ipaddress.IPv4Interface | ipaddress.IPv6Interface
    scope: str
    temporary: bool
    deprecated: bool
    tentative: bool


@dataclasses.dataclass(frozen=True)
class Link:
    """One interface from ``ip -j addr show dev <if>``."""

    name: str
    link_type: str
    mac: str | None
    addresses: tuple[Address, ...]


def parse_routes(text: str) -> list[Route]:
    """Parse ``ip -j route show default`` output into its IPv4 default routes."""
    routes = []
    entries: list[dict[str, Any]] = json.loads(text) if text.strip() else []
    for entry in entries:
        if entry.get("dst") != "default" or "dev" not in entry:
            continue
        gateway = entry.get("gateway")
        routes.append(
            Route(
                interface=entry["dev"],
                gateway=ipaddress.IPv4Address(gateway) if gateway else None,
                metric=int(entry.get("metric", 0)),
            )
        )
    return routes


def parse_link(text: str) -> Link:
    """Parse ``ip -j addr show dev <if>`` output, which has one interface."""
    entries: list[dict[str, Any]] = json.loads(text)
    if len(entries) != 1:
        raise InstallError(f"Expected one interface from `ip -j addr show dev`, got {len(entries)}")
    entry = entries[0]
    link_type = entry.get("link_type", "")
    mac = entry.get("address") if link_type == "ether" else None
    addresses = tuple(
        Address(
            interface=ipaddress.ip_interface(f"{info['local']}/{info['prefixlen']}"),
            scope=info.get("scope", ""),
            temporary=bool(info.get("temporary")),
            deprecated=bool(info.get("deprecated")),
            tentative=bool(info.get("tentative")),
        )
        for info in entry.get("addr_info", [])
        if info.get("family") in ("inet", "inet6") and "local" in info
    )
    return Link(name=entry["ifname"], link_type=link_type, mac=mac.lower() if mac else None, addresses=addresses)


# --- Working out the network --------------------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Overrides:
    """The command-line flags that replace a detected value."""

    interface: str | None = None
    gateway: ipaddress.IPv4Address | None = None
    ipv6_prefix: ipaddress.IPv6Network | None = None


@dataclasses.dataclass(frozen=True)
class Network:
    """What install.py detected about the LAN, with the overrides applied."""

    interface: str
    mac: str
    subnet: ipaddress.IPv4Network
    gateway: ipaddress.IPv4Address
    host_ip: ipaddress.IPv4Address
    host_ips: tuple[ipaddress.IPv4Address, ...]
    subnet6: ipaddress.IPv6Network
    host_ip6s: tuple[ipaddress.IPv6Address, ...]


def choose_route(routes: Sequence[Route], interface: str | None) -> Route | None:
    """The default route with the lowest metric, on ``interface`` if it's given."""
    candidates = [route for route in routes if interface is None or route.interface == interface]
    return min(candidates, key=lambda route: route.metric, default=None)


def _ipv4_interface(link: Link, gateway: ipaddress.IPv4Address | None) -> ipaddress.IPv4Interface:
    """The link's global IPv4 address, preferring the one on the gateway's subnet."""
    candidates = [
        address.interface
        for address in link.addresses
        if isinstance(address.interface, ipaddress.IPv4Interface) and address.scope == "global"
    ]
    if not candidates:
        raise InstallError(f"{link.name} has no global IPv4 address")
    for candidate in candidates:
        if gateway is not None and gateway in candidate.network:
            return candidate
    return candidates[0]


def _ipv6_prefix(link: Link) -> ipaddress.IPv6Network | None:
    """The /64 of the link's stable global IPv6 address, preferring a global unicast one over a ULA.

    Temporary (privacy) addresses are skipped, since they come and go.
    Every SLAAC address is marked ``dynamic``, so that says nothing about whether the prefix will last (see
    docs/spike.md); a change of prefix is handled separately (issue #23).
    """
    candidates = [
        address.interface
        for address in link.addresses
        if isinstance(address.interface, ipaddress.IPv6Interface)
        and address.scope == "global"
        and address.interface.network.prefixlen == 64
        and not (address.temporary or address.deprecated or address.tentative)
    ]
    global_unicast = ipaddress.IPv6Network("2000::/3")
    candidates.sort(key=lambda interface: interface.ip not in global_unicast)
    return candidates[0].network if candidates else None


def detect_network(link: Link, route: Route | None, overrides: Overrides) -> Network:
    """Work out the LAN's settings from the interface and its default route."""
    if link.link_type != "ether" or link.mac is None:
        raise InstallError(f"{link.name} isn't an Ethernet interface (its link type is {link.link_type!r})")
    gateway = overrides.gateway or (route.gateway if route else None)
    ipv4 = _ipv4_interface(link, gateway)
    if gateway is None:
        raise InstallError(f"{link.name} has no default route with a gateway: give one with --gateway")
    if gateway not in ipv4.network:
        raise InstallError(f"The gateway {gateway} isn't in {link.name}'s subnet {ipv4.network}")
    subnet6 = overrides.ipv6_prefix or _ipv6_prefix(link)
    if subnet6 is None:
        raise InstallError(
            f"{link.name} has no stable global IPv6 address, and netrecon needs IPv6 on the LAN: "
            "give the LAN's /64 with --ipv6-prefix"
        )
    return Network(
        interface=link.name,
        mac=link.mac,
        subnet=ipv4.network,
        gateway=gateway,
        host_ip=ipv4.ip,
        host_ips=tuple(
            address.interface.ip for address in link.addresses if isinstance(address.interface, ipaddress.IPv4Interface)
        ),
        subnet6=subnet6,
        host_ip6s=tuple(
            address.interface.ip for address in link.addresses if isinstance(address.interface, ipaddress.IPv6Interface)
        ),
    )


def parse_ip_range(text: str, network: Network) -> ipaddress.IPv4Network:
    """Check the collector's IP range (CIDR) fits the LAN and holds none of its known addresses."""
    try:
        ip_range = ipaddress.IPv4Network(text.strip())
    except ValueError as error:
        raise InstallError(f"{text.strip()!r} isn't an IPv4 range in CIDR form, such as a /29: {error}") from None
    if not ip_range.subnet_of(network.subnet) or ip_range == network.subnet:
        raise InstallError(f"The IP range {ip_range} must be a smaller block inside the subnet {network.subnet}")
    if ip_range.num_addresses > MAX_RANGE_ADDRESSES:
        raise InstallError(f"The IP range {ip_range} is too big: the collector needs only one address")
    taken = [network.gateway, *network.host_ips, network.subnet.network_address, network.subnet.broadcast_address]
    for address in taken:
        if address in ip_range:
            raise InstallError(f"The IP range {ip_range} contains {address}, which is already in use")
    return ip_range


def parse_ipv6_prefix(text: str) -> ipaddress.IPv6Network:
    """Parse ``--ipv6-prefix``, which must be a /64."""
    try:
        prefix = ipaddress.IPv6Network(text)
    except ValueError as error:
        raise InstallError(f"--ipv6-prefix {text!r} isn't an IPv6 prefix: {error}") from None
    if prefix.prefixlen != 64:
        raise InstallError(f"--ipv6-prefix must be a /64, not a /{prefix.prefixlen}")
    return prefix


# --- Generating the collector's own addresses ---------------------------------------------------------------------


def generate_mac(token_bytes: Callable[[int], bytes] = secrets.token_bytes) -> str:
    """A random unicast, locally administered MAC address."""
    octets = bytearray(token_bytes(6))
    octets[0] = (octets[0] | 0x02) & ~0x01 & 0xFF
    return ":".join(f"{octet:02x}" for octet in octets)


def _reserved_interface_id(interface_id: int) -> bool:
    """Interface identifiers a host mustn't pick (RFC 5453), plus ``::1``, which routers often use."""
    return interface_id in (0, 1) or interface_id >= 0xFDFF_FFFF_FFFF_FF80


def generate_ip6(
    prefix: ipaddress.IPv6Network,
    avoid: Iterable[ipaddress.IPv6Address] = (),
    randbits: Callable[[int], int] = secrets.randbits,
) -> ipaddress.IPv6Address:
    """An address in the /64 ``prefix`` with a random interface identifier, never ``::1``."""
    avoided = set(avoid)
    while True:
        interface_id = randbits(64)
        address = prefix.network_address + interface_id
        if not _reserved_interface_id(interface_id) and address not in avoided:
            return address


# --- Probing the IP range with ARP --------------------------------------------------------------------------------

ETH_P_ARP = 0x0806
BROADCAST_MAC = b"\xff" * 6


def _mac_bytes(mac: str) -> bytes:
    return bytes(int(octet, 16) for octet in mac.split(":"))


def arp_request(source_mac: str, source_ip: ipaddress.IPv4Address, target: ipaddress.IPv4Address) -> bytes:
    """An Ethernet frame carrying an ARP request for ``target``."""
    sender = _mac_bytes(source_mac)
    ethernet = BROADCAST_MAC + sender + struct.pack("!H", ETH_P_ARP)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + sender + source_ip.packed + b"\x00" * 6 + target.packed
    return ethernet + arp


def parse_arp_reply(frame: bytes) -> tuple[ipaddress.IPv4Address, str] | None:
    """The sender's IP and MAC from an Ethernet frame carrying an ARP reply, or None for any other frame."""
    if len(frame) < 42 or struct.unpack("!H", frame[12:14])[0] != ETH_P_ARP:
        return None
    hardware, protocol, hardware_len, protocol_len, operation = struct.unpack("!HHBBH", frame[14:22])
    if (hardware, protocol, hardware_len, protocol_len, operation) != (1, 0x0800, 6, 4, 2):
        return None
    mac = ":".join(f"{octet:02x}" for octet in frame[22:28])
    return ipaddress.IPv4Address(frame[28:32]), mac


def arp_probe(
    interface: str,
    source_mac: str,
    source_ip: ipaddress.IPv4Address,
    targets: Sequence[ipaddress.IPv4Address],
    *,
    wait: float = 2.0,
) -> dict[ipaddress.IPv4Address, str]:
    """Send an ARP request (twice) to each of ``targets`` and return those that answer, with their MACs.

    Needs a raw socket, so root or ``CAP_NET_RAW``: raises PermissionError otherwise.
    """
    wanted = set(targets)
    answered: dict[ipaddress.IPv4Address, str] = {}
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP)) as sock:
        sock.bind((interface, 0))
        for _ in range(2):
            for target in targets:
                sock.send(arp_request(source_mac, source_ip, target))
        deadline = time.monotonic() + wait
        while (remaining := deadline - time.monotonic()) > 0:
            readable, _, _ = select.select([sock], [], [], remaining)
            if not readable:
                break
            reply = parse_arp_reply(sock.recv(65535))
            if reply is not None and reply[0] in wanted:
                answered[reply[0]] = reply[1]
    return answered


# --- The env file -------------------------------------------------------------------------------------------------


def parse_env_file(text: str) -> dict[str, str]:
    """Parse ``KEY=value`` lines, skipping blank lines and comments."""
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def render_env_file(values: Mapping[str, str]) -> str:
    """The env file's text: the known keys in order, then any others the file already had."""
    lines = [
        "# netrecon's settings for this host, written by install.py.",
        "# Kept on later runs unless install.py is given --reconfigure; see compose/example.env.",
    ]
    known = [key for key in ENV_KEYS if key in values]
    extra = sorted(key for key in values if key not in ENV_KEYS)
    lines.extend(f"{key}={values[key]}" for key in [*known, *extra])
    return "\n".join(lines) + "\n"


def time_zone_from_localtime(target: str) -> str | None:
    """The zone name from the target of the ``/etc/localtime`` symlink, such as ``Etc/UTC``."""
    marker = "/zoneinfo/"
    if marker not in target:
        return None
    return target.split(marker, 1)[1].removeprefix("posix/") or None


# --- Talking to the host ------------------------------------------------------------------------------------------


class System:
    """Everything install.py reads from or does to the host, so tests can replace it."""

    def run(self, args: Sequence[str]) -> str:
        """Run a command and return its output, raising InstallError if it can't run or fails."""
        try:
            result = subprocess.run(list(args), capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            raise InstallError(f"{args[0]} isn't installed") from None
        except subprocess.TimeoutExpired:
            raise InstallError(f"`{' '.join(args)}` took too long") from None
        if result.returncode != 0:
            detail = result.stderr.strip() or f"exit status {result.returncode}"
            raise InstallError(f"`{' '.join(args)}` failed: {detail}")
        return result.stdout

    def is_wireless(self, interface: str) -> bool:
        return Path("/sys/class/net", interface, "wireless").exists()

    def time_zone(self) -> str | None:
        try:
            zone = time_zone_from_localtime(os.readlink("/etc/localtime"))
        except OSError:
            zone = None
        if zone is None:
            try:
                zone = Path("/etc/timezone").read_text().strip() or None
            except OSError:
                zone = None
        return zone

    def read_env_file(self, path: Path) -> dict[str, str] | None:
        try:
            return parse_env_file(path.read_text())
        except FileNotFoundError:
            return None

    def arp_probe(
        self,
        interface: str,
        source_mac: str,
        source_ip: ipaddress.IPv4Address,
        targets: Sequence[ipaddress.IPv4Address],
    ) -> dict[ipaddress.IPv4Address, str]:
        return arp_probe(interface, source_mac, source_ip, targets)

    def interactive(self) -> bool:
        return sys.stdin.isatty()

    def ask(self, prompt: str) -> str:
        # On stderr, like the rest of the conversation, so stdout has only the env file.
        print(prompt, end="", file=sys.stderr, flush=True)
        return input()

    def warn(self, message: str) -> None:
        print(f"install.py: warning: {message}", file=sys.stderr)


# --- Putting it together ------------------------------------------------------------------------------------------


def preflight(system: System) -> None:
    """Check Docker and its Compose plugin are installed and the daemon is running."""
    system.run(["docker", "version", "--format", "{{.Server.Version}}"])
    system.run(["docker", "compose", "version", "--short"])


def find_network(system: System, overrides: Overrides) -> Network:
    """Detect the LAN interface and its settings."""
    route = choose_route(parse_routes(system.run(["ip", "-j", "route", "show", "default"])), overrides.interface)
    interface = overrides.interface or (route.interface if route else None)
    if interface is None:
        raise InstallError("There's no IPv4 default route, so give the LAN interface with --interface")
    if system.is_wireless(interface):
        raise InstallError(
            f"{interface} is a Wi-Fi interface, and netrecon supports only wired ones for now: "
            "macvlan doesn't work over Wi-Fi, and ipvlan support isn't written yet"
        )
    link = parse_link(system.run(["ip", "-j", "addr", "show", "dev", interface]))
    return detect_network(link, route, overrides)


def choose_ip_range(
    system: System, network: Network, given: str | None, previous: str | None, *, yes: bool, dry_run: bool
) -> ipaddress.IPv4Network:
    """The collector's IP range: from ``--ip-range`` or asked for, then checked with ARP and confirmed."""
    if given is None:
        if not system.interactive():
            raise InstallError("Give the collector's IP range with --ip-range (there's no terminal to ask on)")
        print(
            "The collector needs a small block of addresses for its own, outside the router's DHCP pool.\n"
            "install.py can't see the router's settings, so check them for the pool's range first.",
            file=sys.stderr,
        )
        hint = f" [{previous}]" if previous else f" (a block inside {network.subnet}, such as a /29)"
        given = system.ask(f"IP range for the collector{hint}: ").strip() or previous
        if not given:
            raise InstallError("No IP range given")
    ip_range = parse_ip_range(given, network)
    targets = list(ip_range)
    try:
        answered = system.arp_probe(network.interface, network.mac, network.host_ip, targets)
    except PermissionError:
        if not dry_run:
            raise InstallError("Checking the IP range with ARP needs root: run install.py with sudo") from None
        system.warn(f"Not checking {ip_range} with ARP, which needs root")
    else:
        if answered:
            found = ", ".join(f"{ip} ({mac})" for ip, mac in sorted(answered.items()))
            raise InstallError(f"Addresses in the IP range {ip_range} are already in use: {found}")
    if not yes:
        if not system.interactive():
            raise InstallError(f"Confirm the IP range {ip_range} with --yes (there's no terminal to ask on)")
        answer = system.ask(
            f"Nothing in {ip_range} answers ARP, but a device that's switched off won't either.\n"
            f"Is {ip_range} outside the router's DHCP pool? [y/N] "
        )
        if answer.strip().lower() not in ("y", "yes"):
            raise InstallError("Stopped: choose another IP range")
    return ip_range


def build_env(
    system: System,
    network: Network,
    *,
    existing: Mapping[str, str] | None,
    reconfigure: bool,
    ip_range: str | None,
    yes: bool,
    dry_run: bool,
    commit: str,
) -> dict[str, str]:
    """The env file's values.

    An existing env file is kept, with only the values it's missing filled in, unless ``reconfigure`` is set.
    """
    previous = existing or {}
    values = dict(previous) if existing is not None and not reconfigure else {}
    for key in ENV_KEYS:
        if key in values:
            continue
        match key:
            case "NETRECON_IMAGE":
                values[key] = f"{IMAGE_REPOSITORY}:sha-{commit}"
            case "NETRECON_DATA_DIR":
                values[key] = DATA_DIR
            case "NETRECON_TIME_ZONE":
                zone = system.time_zone()
                if zone is None:
                    system.warn("Couldn't find the host's time zone, so using UTC")
                values[key] = zone or "UTC"
            case "NETRECON_WEB_PORT":
                values[key] = str(WEB_PORT)
            case "NETRECON_LAN_INTERFACE":
                values[key] = network.interface
            case "NETRECON_LAN_SUBNET":
                values[key] = str(network.subnet)
            case "NETRECON_LAN_GATEWAY":
                values[key] = str(network.gateway)
            case "NETRECON_LAN_IP_RANGE":
                chosen = choose_ip_range(system, network, ip_range, previous.get(key), yes=yes, dry_run=dry_run)
                values[key] = str(chosen)
            case "NETRECON_LAN_SUBNET6":
                values[key] = str(network.subnet6)
            case "NETRECON_LAN_MAC":
                values[key] = generate_mac()
            case "NETRECON_LAN_IP6":
                values[key] = str(generate_ip6(network.subnet6, avoid=network.host_ip6s))
            case "NETRECON_HOST_MACS":
                values[key] = network.mac
            case _:
                raise AssertionError(key)
    return values


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="install.py",
        description="Install netrecon on this host. So far only --dry-run is implemented.",
    )
    parser.add_argument("--dry-run", action="store_true", help="print the env file it would write, and change nothing")
    parser.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    parser.add_argument(
        "--reconfigure",
        action="store_true",
        help="detect everything again and generate new collector addresses, instead of keeping the env file",
    )
    parser.add_argument("--interface", help="the LAN interface (default: the one with the default route)")
    parser.add_argument("--gateway", help="the LAN's IPv4 gateway (default: from the default route)")
    parser.add_argument(
        "--ip-range",
        help="the collector's IPv4 range in CIDR form, outside the router's DHCP pool (asked for if not given)",
    )
    parser.add_argument("--ipv6-prefix", help="the LAN's IPv6 /64 (default: from the interface's global address)")
    parser.add_argument("--env-file", type=Path, default=ENV_FILE, help=f"the env file (default: {ENV_FILE})")
    return parser.parse_args(argv)


def run(args: argparse.Namespace, system: System) -> str:
    """Do what the arguments ask, returning the env file's text."""
    if not args.dry_run:
        raise InstallError("Only --dry-run is implemented so far: installing comes with issue #18")
    existing = system.read_env_file(args.env_file)
    overridden = [flag for flag in ("interface", "gateway", "ipv6_prefix") if getattr(args, flag)]
    if existing is not None and "NETRECON_LAN_IP_RANGE" in existing and args.ip_range:
        overridden.append("ip_range")
    if existing is not None and not args.reconfigure and overridden:
        flags = ", ".join("--" + flag.replace("_", "-") for flag in overridden)
        raise InstallError(f"{args.env_file} already exists, so {flags} need --reconfigure too")
    try:
        gateway = ipaddress.IPv4Address(args.gateway) if args.gateway else None
    except ValueError as error:
        raise InstallError(f"--gateway: {error}") from None
    overrides = Overrides(
        interface=args.interface,
        gateway=gateway,
        ipv6_prefix=parse_ipv6_prefix(args.ipv6_prefix) if args.ipv6_prefix else None,
    )
    preflight(system)
    network = find_network(system, overrides)
    commit = system.run(["git", "-C", str(REPO_DIR), "rev-parse", "HEAD"]).strip()
    values = build_env(
        system,
        network,
        existing=existing,
        reconfigure=args.reconfigure,
        ip_range=args.ip_range,
        yes=args.yes,
        dry_run=args.dry_run,
        commit=commit,
    )
    return render_env_file(values)


def main(argv: Sequence[str] | None = None, system: System | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        text = run(args, system or System())
    except InstallError as error:
        print(f"install.py: error: {error}", file=sys.stderr)
        return 1
    print(f"# Would write {args.env_file}:")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
